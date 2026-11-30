using System;
using System.Security.Cryptography;
using System.Text;

namespace Cause.SecurityManagement.Core.Services;

internal static class TokenFingerprint
{
    private const int FingerprintLength = 8;
    private const string MissingValueFingerprint = "none";

    public static string Of(string value)
    {
        if (string.IsNullOrEmpty(value))
            return MissingValueFingerprint;

        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(value));
        return Convert.ToHexString(hash)[..FingerprintLength].ToLowerInvariant();
    }
}
