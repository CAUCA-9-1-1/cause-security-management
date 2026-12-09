using System;
using System.Linq;
using Microsoft.Extensions.Logging;

namespace Cause.SecurityManagement.Core.Services.Secrets;

/// <summary>
/// Confirms a row that <see cref="StoredSecretQueryableExtensions.WhereStoredSecretMatches{T}"/> returned. A hashed
/// stored value must match exactly, and a value that starts with the prefix of a hashed value in any casing is never
/// accepted. A value stored as is keeps the rule of version 11.1: the row the database matched
/// is accepted, even when its collation ignored a difference of case or of trailing spaces.
/// </summary>
internal static class DatabaseMatchedStoredSecret
{
    internal static bool IsConfirmed(ILogger logger, Guid ownerId, params (string Stored, string Presented)[] comparedValues)
    {
        if (comparedValues.Any(value => StoredSecret.Matches(value.Stored, value.Presented)))
            return true;

        if (comparedValues.Any(value => value.Stored != null && StoredSecret.StartsWithPrefix(value.Stored)))
            return false;

        logger.LogWarning("A stored value in the previous format of {OwnerId} matched only through the database comparison, which ignores case or trailing spaces; the row is accepted.", ownerId);
        return true;
    }
}
