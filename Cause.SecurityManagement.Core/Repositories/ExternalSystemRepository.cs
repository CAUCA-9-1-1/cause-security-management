using Cause.SecurityManagement.Models;
using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Core.Authentication.Exceptions;
using Cause.SecurityManagement.Core.Services;
using Microsoft.EntityFrameworkCore;

namespace Cause.SecurityManagement.Core.Repositories
{
    public class ExternalSystemRepository<TUser> : IExternalSystemRepository
        where TUser : User, new()
    {
        private readonly ISecurityContext<TUser> context;

        public ExternalSystemRepository(IScopedDbContextProvider<TUser> contextProvider)
        {
            this.context = contextProvider.GetContext();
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

            var matchingExternalSystems = await context.ExternalSystems
                .Where(externalSystem => externalSystem.ApiKey == apiKey && externalSystem.IsActive
                    && externalSystem.AuthenticationType == ExternalSystemAuthenticationType.Token)
                .OrderBy(externalSystem => externalSystem.Id)
                .ToListAsync(cancellationToken)
                .ConfigureAwait(false);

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

        public Task<ExternalSystemToken> GetCurrentTokenAsync(Guid idExternalSystem, string refreshToken, CancellationToken cancellationToken = default)
        {
            return context.ExternalSystemTokens
                .FirstOrDefaultAsync(t => t.IdExternalSystem == idExternalSystem && t.RefreshToken == refreshToken, cancellationToken);
        }

        public Task SaveChangesAsync(CancellationToken cancellationToken = default)
        {
            return context.SaveChangesAsync(cancellationToken);
        }
    }
}