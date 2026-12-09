using Cause.SecurityManagement.Models;
using System.Threading;
using System.Threading.Tasks;
using System;

namespace Cause.SecurityManagement.Core.Repositories;

public interface IEntityTokenRepository<T> : IUnitOfWorkRepository where T : BaseToken
{
    /// <summary>
    /// Finds the entity's token row whose refresh token matches <paramref name="refreshToken"/>, whether the row holds
    /// it hashed or as is. A blank value, or a value that looks like a stored hash, matches no row.
    /// </summary>
    /// <param name="idUser">The entity that owns the row.</param>
    /// <param name="refreshToken">The refresh token received from the client.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    /// <returns>The tracked row, or <c>null</c>.</returns>
    Task<T> GetTokenAsync(Guid idUser, string refreshToken, CancellationToken cancellationToken = default);
    Task AddTokenAsync(T token, CancellationToken cancellationToken = default);
    Task RemoveExistingTokenAsync(Guid entityId, string issuer, CancellationToken cancellationToken = default);

    /// <summary>
    /// Deletes the entity's token rows of <paramref name="issuer"/> that expired before <paramref name="now"/>. Rows
    /// of another issuer, such as another API that shares the database, and rows with no issuer are kept; a blank
    /// issuer deletes nothing.
    /// </summary>
    /// <param name="entityId">The entity whose rows are deleted; rows of other entities are kept.</param>
    /// <param name="issuer">The issuer of the rows to delete, compared with <see cref="BaseToken.ForIssuer"/>.</param>
    /// <param name="now">The current time, on the clock used to compute <see cref="BaseToken.ExpiresOn"/>.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    Task RemoveExpiredTokensAsync(Guid entityId, string issuer, DateTime now, CancellationToken cancellationToken = default);

    /// <summary>
    /// Deletes the entity's token rows whose access token matches <paramref name="presentedAccessToken"/> or whose
    /// refresh token matches <paramref name="presentedRefreshToken"/>, whether the row holds the value hashed or as is.
    /// A blank value, or a value that looks like a stored hash, matches no row.
    /// </summary>
    /// <param name="entityId">The entity whose session ends.</param>
    /// <param name="presentedAccessToken">The access token received from the client.</param>
    /// <param name="presentedRefreshToken">The refresh token received from the client; optional.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    Task RemoveSessionAsync(Guid entityId, string presentedAccessToken, string presentedRefreshToken, CancellationToken cancellationToken = default);
}