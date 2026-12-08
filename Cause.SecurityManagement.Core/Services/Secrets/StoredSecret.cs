using System;
using System.Security.Cryptography;
using System.Text;

namespace Cause.SecurityManagement.Core.Services.Secrets;

/// <summary>
/// The stored form of a secret that is only ever compared, such as a session token or an API key: the
/// <see cref="Prefix"/> followed by the SHA-256 digest of the value, as 64 lower-case hexadecimal characters.
/// A stored value without the prefix is a value that was stored as is and is still accepted when compared.
/// </summary>
public static class StoredSecret
{
    /// <summary>The marker that starts every hashed stored value.</summary>
    public const string Prefix = "sha256:";

    /// <summary>
    /// Computes the stored form of a value.
    /// </summary>
    /// <param name="presented">The value to store.</param>
    /// <returns>The <see cref="Prefix"/> followed by 64 lower-case hexadecimal characters.</returns>
    /// <exception cref="ArgumentException">The value is <c>null</c>, blank, or starts with <see cref="Prefix"/>.</exception>
    public static string Hash(string presented)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(presented);
        if (StartsWithPrefix(presented))
            throw new ArgumentException("The value already looks like a stored hash.", nameof(presented));

        return Prefix + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(presented)));
    }

    /// <summary>
    /// Whether a stored value is in the hashed form.
    /// </summary>
    /// <param name="stored">The stored value.</param>
    /// <returns><c>true</c> when the value starts with <see cref="Prefix"/>, compared ordinally.</returns>
    public static bool IsHashed(string stored)
    {
        return stored != null && stored.StartsWith(Prefix, StringComparison.Ordinal);
    }

    /// <summary>
    /// Whether a value received from a client can be compared with a stored value. A value that starts with
    /// <see cref="Prefix"/> is never acceptable, so that a stored hash cannot be used in place of the secret.
    /// </summary>
    /// <param name="presented">The value received from the client.</param>
    /// <returns><c>false</c> when the value is <c>null</c>, blank, or starts with <see cref="Prefix"/> in any casing.</returns>
    public static bool IsAcceptablePresentedValue(string presented)
    {
        return !string.IsNullOrWhiteSpace(presented) && !StartsWithPrefix(presented);
    }

    /// <summary>
    /// Compares a stored value with a value received from a client, in constant time.
    /// </summary>
    /// <param name="stored">
    /// The stored value, hashed or as is. Trailing spaces, such as the padding of a fixed-length column, are ignored.
    /// </param>
    /// <param name="presented">The value received from the client.</param>
    /// <returns>
    /// <c>true</c> when the stored value is the hash of the presented value, or, when the stored value is not
    /// hashed, equal to it. Always <c>false</c> for an empty stored value or an unacceptable presented value.
    /// </returns>
    public static bool Matches(string stored, string presented)
    {
        var trimmedStored = stored?.TrimEnd();
        if (string.IsNullOrEmpty(trimmedStored) || !IsAcceptablePresentedValue(presented))
            return false;

        var expected = IsHashed(trimmedStored) ? Hash(presented) : presented;
        return CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(trimmedStored), Encoding.UTF8.GetBytes(expected));
    }

    internal static bool StartsWithPrefix(string value)
    {
        return value.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase);
    }
}
