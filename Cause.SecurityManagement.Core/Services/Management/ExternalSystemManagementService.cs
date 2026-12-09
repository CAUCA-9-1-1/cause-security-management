using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.DataTransferObjects.Management;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Cause.SecurityManagement.Core.Services.Management
{
    /// <summary>
    /// Lists, creates and deactivates external systems and replaces their API keys. The change is saved first and the
    /// sessions are deleted right after, without the request cancellation token. A login that matched the old key or
    /// the active system before the save removes its own session when it sees the change, see
    /// <see cref="Core.Services.ExternalSystemAuthenticationService"/>.
    /// </summary>
    /// <typeparam name="TUser">The user type of the security context.</typeparam>
    /// <param name="context">The security context.</param>
    /// <param name="repository">Ends the sessions of a system.</param>
    /// <param name="storedSecretFormatPolicy">Tells whether new keys are stored hashed.</param>
    /// <param name="currentUserService">Identifies the caller in the logs.</param>
    /// <param name="logger">Logs every action; optional.</param>
    public class ExternalSystemManagementService<TUser>(
        ISecurityContext<TUser> context,
        IExternalSystemRepository repository,
        IStoredSecretFormatPolicy storedSecretFormatPolicy,
        ICurrentUserService currentUserService,
        ILogger<ExternalSystemManagementService<TUser>> logger = null)
        : IExternalSystemManagementService
        where TUser : User, new()
    {
        private const int KeySizeInBytes = 32;

        private readonly ILogger<ExternalSystemManagementService<TUser>> logger = logger ?? NullLogger<ExternalSystemManagementService<TUser>>.Instance;

        public async Task<List<ExternalSystemDto>> ListAsync(CancellationToken cancellationToken = default)
        {
            var externalSystems = await context.ExternalSystems.AsNoTracking()
                .OrderBy(externalSystem => externalSystem.Name)
                .ThenBy(externalSystem => externalSystem.Id)
                .Select(externalSystem => new ExternalSystemDto
                {
                    Id = externalSystem.Id,
                    Name = externalSystem.Name,
                    AuthenticationType = externalSystem.AuthenticationType,
                    CertificateSubjectDn = externalSystem.CertificateSubjectDn,
                    IsActive = externalSystem.IsActive,
                })
                .ToListAsync(cancellationToken);
            LogAction("listed the external systems", null);
            return externalSystems;
        }

        public async Task<ExternalSystemKeyResult> CreateTokenSystemAsync(string name, CancellationToken cancellationToken = default)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(name);

            var trimmedName = name.Trim();
            var lowerCaseName = trimmedName.ToLowerInvariant();
            if (await context.ExternalSystems.AsNoTracking().AnyAsync(candidate => candidate.Name.Trim().ToLower() == lowerCaseName, cancellationToken))
                return new ExternalSystemKeyResult(ExternalSystemKeyOutcome.NameAlreadyUsed);

            var apiKey = GenerateApiKey();
            var externalSystem = new ExternalSystem
            {
                Name = trimmedName,
                AuthenticationType = ExternalSystemAuthenticationType.Token,
                IsActive = true,
                ApiKey = ToStoredKey(apiKey),
            };
            context.ExternalSystems.Add(externalSystem);
            await context.SaveChangesAsync(cancellationToken);

            LogAction("created a token external system", externalSystem.Id);
            return new ExternalSystemKeyResult(
                ExternalSystemKeyOutcome.Generated,
                new ExternalSystemKeyDto { Id = externalSystem.Id, Name = externalSystem.Name, ApiKey = apiKey });
        }

        public async Task<ExternalSystemKeyResult> GenerateNewKeyAsync(Guid externalSystemId, CancellationToken cancellationToken = default)
        {
            var externalSystem = await context.ExternalSystems.FirstOrDefaultAsync(candidate => candidate.Id == externalSystemId, cancellationToken);
            if (externalSystem == null)
                return new ExternalSystemKeyResult(ExternalSystemKeyOutcome.NotFound);
            if (externalSystem.AuthenticationType != ExternalSystemAuthenticationType.Token)
                return new ExternalSystemKeyResult(ExternalSystemKeyOutcome.CertificateSystem);
            if (!externalSystem.IsActive)
                return new ExternalSystemKeyResult(ExternalSystemKeyOutcome.InactiveSystem);

            var apiKey = GenerateApiKey();
            externalSystem.ApiKey = ToStoredKey(apiKey);
            await context.SaveChangesAsync(cancellationToken);
            await repository.RemoveAllTokensAsync(externalSystem.Id, CancellationToken.None);

            LogAction("generated a new API key and ended the sessions", externalSystem.Id);
            return new ExternalSystemKeyResult(
                ExternalSystemKeyOutcome.Generated,
                new ExternalSystemKeyDto { Id = externalSystem.Id, Name = externalSystem.Name, ApiKey = apiKey });
        }

        public async Task<bool> DeactivateAsync(Guid externalSystemId, CancellationToken cancellationToken = default)
        {
            var externalSystem = await context.ExternalSystems.FirstOrDefaultAsync(candidate => candidate.Id == externalSystemId, cancellationToken);
            if (externalSystem == null)
                return false;

            externalSystem.IsActive = false;
            await context.SaveChangesAsync(cancellationToken);
            await repository.RemoveAllTokensAsync(externalSystem.Id, CancellationToken.None);

            LogAction("deactivated the external system and ended its sessions", externalSystem.Id);
            return true;
        }

        private static string GenerateApiKey()
        {
            return Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(KeySizeInBytes));
        }

        private void LogAction(string action, Guid? externalSystemId)
        {
            logger.LogInformation(
                "User {CallerId} ({CallerName}) {Action}. External system: {ExternalSystemId}.",
                currentUserService.GetUserId(),
                currentUserService.GetAuthentifiedUserIdentifier(),
                action,
                externalSystemId);
        }

        private string ToStoredKey(string apiKey)
        {
            return storedSecretFormatPolicy.WritesNewFormats ? StoredSecret.Hash(apiKey) : apiKey;
        }
    }
}
