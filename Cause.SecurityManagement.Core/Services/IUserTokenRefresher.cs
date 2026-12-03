using System;
using System.Threading;
using System.Threading.Tasks;

namespace Cause.SecurityManagement.Core.Services;

public interface IUserTokenRefresher : IEntityTokenRefresher;

public interface IEntityTokenRefresher
{
    Task<string> GetNewAccessTokenAsync(string token, string refreshToken, CancellationToken cancellationToken = default);

    /// <summary>
    /// Ends a session of the entity: deletes its token rows whose access token matches
    /// <paramref name="presentedAccessToken"/> or whose refresh token matches <paramref name="presentedRefreshToken"/>.
    /// Nothing happens when no row matches. An access token already given stays valid until it expires.
    /// </summary>
    /// <param name="entityId">The entity whose session ends.</param>
    /// <param name="presentedAccessToken">The access token of the session.</param>
    /// <param name="presentedRefreshToken">The refresh token of the session; optional.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    Task EndSessionAsync(Guid entityId, string presentedAccessToken, string presentedRefreshToken, CancellationToken cancellationToken = default);
}