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
        /// Deletes the session rows of a system that expired before <paramref name="now"/>.
        /// </summary>
        /// <param name="idExternalSystem">The system.</param>
        /// <param name="now">The current time.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        Task RemoveExpiredTokensAsync(Guid idExternalSystem, DateTime now, CancellationToken cancellationToken = default);

        /// <summary>
        /// Deletes every session row of a system.
        /// </summary>
        /// <param name="idExternalSystem">The system.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        Task RemoveAllTokensAsync(Guid idExternalSystem, CancellationToken cancellationToken = default);
        Task SaveChangesAsync(CancellationToken cancellationToken = default);
    }
}
