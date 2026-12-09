using System;
using System.Linq;
using System.Linq.Expressions;
using System.Reflection;

namespace Cause.SecurityManagement.Core.Services.Secrets;

/// <summary>
/// Query helpers to find the row that holds a <see cref="StoredSecret"/>.
/// </summary>
public static class StoredSecretQueryableExtensions
{
    private static readonly MethodInfo StartsWithMethod = typeof(string).GetMethod(nameof(string.StartsWith), [typeof(string)]);

    /// <summary>
    /// Keeps the rows whose column holds the hash of <paramref name="presented"/>, or holds it as is when the column
    /// is not in the hashed form. The values reach the query as parameters, never as literals. The database
    /// comparison can be looser than an ordinal one, for example a MariaDB collation that ignores case and trailing
    /// spaces. The library's repositories confirm a hashed row with <see cref="StoredSecret.Matches"/>, and accept a
    /// row stored as is that the database matched, as version 11.1 did, with a warning when the ordinal comparison
    /// disagrees; a host repository chooses its own rule, and <see cref="StoredSecret.Matches"/> is the strict one.
    /// </summary>
    /// <typeparam name="T">The entity type.</typeparam>
    /// <param name="source">The rows to search.</param>
    /// <param name="column">The column that holds the stored value.</param>
    /// <param name="presented">The value received from the client.</param>
    /// <returns>The candidate rows; no row when the value is not acceptable.</returns>
    public static IQueryable<T> WhereStoredSecretMatches<T>(this IQueryable<T> source, Expression<Func<T, string>> column, string presented)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(column);

        if (!StoredSecret.IsAcceptablePresentedValue(presented))
            return source.Where(_ => false);

        var values = Expression.Constant(new SecretValues(StoredSecret.Hash(presented), presented));
        var stored = column.Body;
        var matchesHash = Expression.Equal(stored, Expression.Property(values, nameof(SecretValues.Hashed)));
        var matchesClear = Expression.AndAlso(
            Expression.Equal(stored, Expression.Property(values, nameof(SecretValues.Presented))),
            Expression.Not(Expression.Call(stored, StartsWithMethod, Expression.Constant(StoredSecret.Prefix))));

        var predicate = Expression.Lambda<Func<T, bool>>(Expression.OrElse(matchesHash, matchesClear), column.Parameters);
        return source.Where(predicate);
    }

    private sealed record SecretValues(string Hashed, string Presented);
}
