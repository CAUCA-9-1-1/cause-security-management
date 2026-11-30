using System;

namespace Cause.SecurityManagement.Core.Services;

public class InvalidTokenUserException : Exception
{
    public InvalidTokenUserException(string token, string refreshToken, string userId)
        : base($"UserId='{userId}' extracted from a token with fingerprint '{TokenFingerprint.Of(token)}' is unknown, invalid or not allowed. Refresh token fingerprint='{TokenFingerprint.Of(refreshToken)}'.")
    {
        UserId = userId;
    }

    public string UserId { get; }
}
