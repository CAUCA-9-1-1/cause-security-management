using Cause.SecurityManagement.Models;
using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Core.Authentication.Exceptions;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Secrets;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Cause.SecurityManagement.Core.Repositories
{
    public class ExternalSystemRepository<TUser> : IExternalSystemRepository
        where TUser : User, new()
    {
        private readonly ISecurityContext<TUser> context;
        private readonly ILogger logger;

        public ExternalSystemRepository(IScopedDbContextProvider<TUser> contextProvider, ILogger<ExternalSystemRepository<TUser>> logger = null)
        {
            this.context = contextProvider.GetContext();
            this.logger = logger ?? NullLogger<ExternalSystemRepository<TUser>>.Instance;
        }

        public async Task AddTokenAsync(ExternalSystemToken token, CancellationToken cancellationToken = default)
        {
            context.Add(token);
            await SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }

        public async Task<ExternalSystem> GetByApiKeyAsync(string apiKey, CancellationToken cancellationToken = default)
        {
            if (string.IsNullOrWhiteSpace(apiKey))
                return null;

            var candidates = await context.ExternalSystems
                .Where(externalSystem => externalSystem.IsActive
                    && externalSystem.AuthenticationType == ExternalSystemAuthenticationType.Token)
                .WhereStoredSecretMatches(externalSystem => externalSystem.ApiKey, apiKey)
                .OrderBy(externalSystem => externalSystem.Id)
                .ToListAsync(cancellationToken)
                .ConfigureAwait(false);
            var matchingExternalSystems = candidates
                .Where(externalSystem => DatabaseMatchedStoredSecret.IsConfirmed(logger, externalSystem.Id, (externalSystem.ApiKey, apiKey)))
                .ToList();

            if (matchingExternalSystems.Count > 1)
            {
                throw new DuplicateApiKeyException(matchingExternalSystems.Select(externalSystem => externalSystem.Id));
            }

            return matchingExternalSystems.FirstOrDefault();
        }

        public async Task<ExternalSystem> GetByCertificateSubjectAsync(string certificateSubject, CancellationToken cancellationToken = default)
        {
            var matchingExternalSystems = await context.ExternalSystems
                .Where(externalSystem => externalSystem.CertificateSubjectDn == certificateSubject && externalSystem.IsActive
                    && externalSystem.AuthenticationType == ExternalSystemAuthenticationType.Certificate)
                .Take(2)
                .ToListAsync(cancellationToken)
                .ConfigureAwait(false);

            if (matchingExternalSystems.Count > 1)
            {
                throw new DuplicateCertificateSubjectException(certificateSubject);
            }

            return matchingExternalSystems.FirstOrDefault();
        }

        public Task<ExternalSystem> GetByIdAsync(Guid idExternalSystem, CancellationToken cancellationToken = default)
        {
            return context.ExternalSystems
                .FirstOrDefaultAsync(system => system.Id == idExternalSystem && system.IsActive, cancellationToken);
        }

        public async Task<ExternalSystemToken> GetCurrentTokenAsync(Guid idExternalSystem, string refreshToken, CancellationToken cancellationToken = default)
        {
            var candidates = await context.ExternalSystemTokens
                .Where(externalSystemToken => externalSystemToken.IdExternalSystem == idExternalSystem)
                .WhereStoredSecretMatches(externalSystemToken => externalSystemToken.RefreshToken, refreshToken)
                .ToListAsync(cancellationToken)
                .ConfigureAwait(false);
            return candidates.FirstOrDefault(externalSystemToken => DatabaseMatchedStoredSecret.IsConfirmed(logger, idExternalSystem, (externalSystemToken.RefreshToken, refreshToken)));
        }

        public async Task RemoveExpiredTokensAsync(Guid idExternalSystem, string issuer, DateTime now, CancellationToken cancellationToken = default)
        {
            if (string.IsNullOrEmpty(issuer))
                return;

            await context.ExternalSystemTokens
                .Where(externalSystemToken => externalSystemToken.IdExternalSystem == idExternalSystem && externalSystemToken.ForIssuer == issuer && externalSystemToken.ExpiresOn < now)
                .ExecuteDeleteAsync(cancellationToken)
                .ConfigureAwait(false);
        }

        public async Task<bool> ApiKeyStillMatchesAsync(Guid idExternalSystem, string presentedApiKey, CancellationToken cancellationToken = default)
        {
            var storedApiKeys = await context.ExternalSystems.AsNoTracking()
                .Where(externalSystem => externalSystem.Id == idExternalSystem && externalSystem.IsActive
                    && externalSystem.AuthenticationType == ExternalSystemAuthenticationType.Token)
                .WhereStoredSecretMatches(externalSystem => externalSystem.ApiKey, presentedApiKey)
                .Select(externalSystem => externalSystem.ApiKey)
                .ToListAsync(cancellationToken)
                .ConfigureAwait(false);
            return storedApiKeys.Exists(storedApiKey => DatabaseMatchedStoredSecret.IsConfirmed(logger, idExternalSystem, (storedApiKey, presentedApiKey)));
        }

        public async Task RemoveTokenAsync(Guid idExternalSystemToken, CancellationToken cancellationToken = default)
        {
            await context.ExternalSystemTokens
                .Where(externalSystemToken => externalSystemToken.Id == idExternalSystemToken)
                .ExecuteDeleteAsync(cancellationToken)
                .ConfigureAwait(false);
        }

        public async Task<bool> UpdateApiKeyAsync(Guid idExternalSystem, string currentStoredKey, string newStoredKey, CancellationToken cancellationToken = default)
        {
            var updatedRows = await context.ExternalSystems
                .Where(externalSystem => externalSystem.Id == idExternalSystem && externalSystem.ApiKey == currentStoredKey)
                .ExecuteUpdateAsync(setters => setters.SetProperty(externalSystem => externalSystem.ApiKey, newStoredKey), cancellationToken)
                .ConfigureAwait(false);
            return updatedRows == 1;
        }

        public async Task RemoveAllTokensAsync(Guid idExternalSystem, CancellationToken cancellationToken = default)
        {
            await context.ExternalSystemTokens
                .Where(externalSystemToken => externalSystemToken.IdExternalSystem == idExternalSystem)
                .ExecuteDeleteAsync(cancellationToken)
                .ConfigureAwait(false);
        }

        public Task SaveChangesAsync(CancellationToken cancellationToken = default)
        {
            return context.SaveChangesAsync(cancellationToken);
        }
    }
}