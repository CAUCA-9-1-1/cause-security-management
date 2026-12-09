using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Models.DataTransferObjects.Management;

namespace Cause.SecurityManagement.Core.Services.Management
{
    /// <summary>
    /// Lists, creates and deactivates external systems and replaces their API keys. An API key is only ever
    /// returned by the call that generates it. Every action is logged with the caller and the system, never with
    /// a key.
    /// </summary>
    public interface IExternalSystemManagementService
    {
        /// <summary>Lists every system, with no API key.</summary>
        Task<List<ExternalSystemDto>> ListAsync(CancellationToken cancellationToken = default);

        /// <summary>
        /// Creates an active token system with a new random API key. The key is stored hashed once
        /// <see cref="Secrets.IStoredSecretFormatPolicy.WritesNewFormats"/> is <c>true</c>, and as is before that.
        /// </summary>
        /// <param name="name">The name of the system.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns><see cref="ExternalSystemKeyOutcome.Generated"/> with the new system and its key in clear, or <see cref="ExternalSystemKeyOutcome.NameAlreadyUsed"/>.</returns>
        Task<ExternalSystemKeyResult> CreateTokenSystemAsync(string name, CancellationToken cancellationToken = default);

        /// <summary>
        /// Replaces the API key of an active token system, then ends all of its sessions.
        /// </summary>
        /// <param name="externalSystemId">The system.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>The outcome, with the new key in clear when it was generated.</returns>
        Task<ExternalSystemKeyResult> GenerateNewKeyAsync(Guid externalSystemId, CancellationToken cancellationToken = default);

        /// <summary>
        /// Deactivates a system, then ends all of its sessions. Deactivating an inactive system succeeds.
        /// </summary>
        /// <param name="externalSystemId">The system.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns><c>false</c> when no system has this identifier.</returns>
        Task<bool> DeactivateAsync(Guid externalSystemId, CancellationToken cancellationToken = default);
    }
}
