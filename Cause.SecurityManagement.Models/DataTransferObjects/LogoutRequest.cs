namespace Cause.SecurityManagement.Models.DataTransferObjects;

/// <summary>
/// The optional body of a logout request.
/// </summary>
public record LogoutRequest
{
    /// <summary>
    /// The refresh token of the session to end; optional. It also ends the session when the access token presented
    /// with the request is no longer the one stored for it, for example after another tab refreshed it.
    /// </summary>
    public string RefreshToken { get; init; }
}
