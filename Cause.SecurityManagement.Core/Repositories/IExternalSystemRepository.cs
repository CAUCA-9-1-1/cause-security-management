using Cause.SecurityManagement.Models;
using System;
using System.Threading;
using System.Threading.Tasks;

namespace Cause.SecurityManagement.Core.Repositories
{
    public interface IExternalSystemRepository
    {
        Task<ExternalSystem> GetByIdAsync(Guid idExternalSystem, CancellationToken cancellationToken = default);

        /// <summary>
        /// Finds the active token-bound system whose API key is <paramref name="apiKey"/>. The key may be stored
        /// hashed or as is. A blank key, or a key that looks like a stored hash, matches nothing.
        /// </summary>
        /// <param name="apiKey">The key received from the client.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>The system, or <c>null</c> when none matches.</returns>
        /// <exception cref="Authentication.Exceptions.DuplicateApiKeyException">More than one system matches.</exception>
        Task<ExternalSystem> GetByApiKeyAsync(string apiKey, CancellationToken cancellationToken = default);
        Task<ExternalSystem> GetByCertificateSubjectAsync(string certificateSubject, CancellationToken cancellationToken = default);

        /// <summary>
        /// Finds the session row of a system by its refresh token. The row may hold the refresh token hashed or as is.
        /// </summary>
        /// <param name="idExternalSystem">The system.</param>
        /// <param name="refreshToken">The refresh token received from the client.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>The tracked row, or <c>null</c> when none matches.</returns>
        Task<ExternalSystemToken> GetCurrentTokenAsync(Guid idExternalSystem, string refreshToken, CancellationToken cancellationToken = default);
        Task AddTokenAsync(ExternalSystemToken token, CancellationToken cancellationToken = default);

        /// <summary>
        /// Deletes the session rows of a system written for <paramref name="issuer"/> that expired before
        /// <paramref name="now"/>. Rows of another issuer and rows with no issuer are kept; a blank issuer deletes
        /// nothing.
        /// </summary>
        /// <param name="idExternalSystem">The system.</param>
        /// <param name="issuer">The issuer of the rows to delete, compared with <see cref="BaseToken.ForIssuer"/>.</param>
        /// <param name="now">The current time, on the clock used to compute <see cref="BaseToken.ExpiresOn"/>.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        Task RemoveExpiredTokensAsync(Guid idExternalSystem, string issuer, DateTime now, CancellationToken cancellationToken = default);

        /// <summary>
        /// Deletes every session row of a system.
        /// </summary>
        /// <param name="idExternalSystem">The system.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        Task RemoveAllTokensAsync(Guid idExternalSystem, CancellationToken cancellationToken = default);

        /// <summary>
        /// Reads the stored API key of the system again, bypassing the tracked entities, and compares it with the
        /// presented key.
        /// </summary>
        /// <param name="idExternalSystem">The system.</param>
        /// <param name="presentedApiKey">The key received from the client.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns><c>true</c> when the system is still active, still a token system and its stored key still matches.</returns>
        Task<bool> ApiKeyStillMatchesAsync(Guid idExternalSystem, string presentedApiKey, CancellationToken cancellationToken = default);

        /// <summary>
        /// Deletes one session row.
        /// </summary>
        /// <param name="idExternalSystemToken">The session row.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        Task RemoveTokenAsync(Guid idExternalSystemToken, CancellationToken cancellationToken = default);

        /// <summary>
        /// Replaces the stored API key of a system, only when it still holds <paramref name="currentStoredKey"/>, so
        /// that a key replaced in the meantime is never overwritten. The login that upgrades a key stored as is to its
        /// hash relies on it: when a management call replaced the key after the login read it, the new key is kept.
        /// That login then fails like an unknown key, because <see cref="ApiKeyStillMatchesAsync"/> no longer matches.
        /// </summary>
        /// <param name="idExternalSystem">The system.</param>
        /// <param name="currentStoredKey">The stored key that was read.</param>
        /// <param name="newStoredKey">The stored key to write.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns><c>false</c> when the stored key is no longer <paramref name="currentStoredKey"/>.</returns>
        Task<bool> UpdateApiKeyAsync(Guid idExternalSystem, string currentStoredKey, string newStoredKey, CancellationToken cancellationToken = default);
        Task SaveChangesAsync(CancellationToken cancellationToken = default);
    }
}
