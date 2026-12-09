using System;
using System.Security.Cryptography;
using System.Text;

namespace Cause.SecurityManagement.Core.Services.Passwords;

internal static class LegacyPasswordHash
{
    private const int EncodedLength = 64;

    internal static string Encode(string password, string applicationName)
    {
        var key = Encoding.UTF8.GetBytes(applicationName);
        return Convert.ToHexString(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(password)));
    }

    internal static bool IsLegacyFormat(string stored)
    {
        return stored.Length == EncodedLength && stored.AsSpan().IndexOfAnyExcept("0123456789abcdefABCDEF") < 0;
    }
}
