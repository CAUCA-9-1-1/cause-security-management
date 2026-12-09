using System;

namespace Cause.SecurityManagement.Core.Services;

public class InvalidTokenUserException : Exception
{
    public InvalidTokenUserException(string token, string refreshToken, string userId)
        : this(token, refreshToken, userId, null)
    {
    }

    /// <summary>
    /// Refuses a session of the entity, keeping the cause, for example a session row deleted while it was refreshed.
    /// </summary>
    /// <param name="token">The access token received from the client; only its fingerprint is kept.</param>
    /// <param name="refreshToken">The refresh token received from the client; only its fingerprint is kept.</param>
    /// <param name="userId">The entity of the session.</param>
    /// <param name="innerException">The cause of the refusal.</param>
    public InvalidTokenUserException(string token, string refreshToken, string userId, Exception innerException)
        : base($"UserId='{userId}' extracted from a token with fingerprint '{TokenFingerprint.Of(token)}' is unknown, invalid or not allowed. Refresh token fingerprint='{TokenFingerprint.Of(refreshToken)}'.", innerException)
    {
        UserId = userId;
    }

    public string UserId { get; }
}
