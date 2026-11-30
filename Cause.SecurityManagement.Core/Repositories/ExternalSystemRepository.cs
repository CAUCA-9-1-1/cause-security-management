using Cause.SecurityManagement.Models;
using System;
using System.Linq;
using System.Threading.Tasks;
using Cause.SecurityManagement.Core.Authentication.Exceptions;
using Cause.SecurityManagement.Core.Services;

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

        public void AddToken(ExternalSystemToken token)
        {
            context.Add(token);
            SaveChanges();
        }

        public ExternalSystem GetByApiKey(string apiKey)
        {
            if (string.IsNullOrWhiteSpace(apiKey))
                return null;

            var matchingExternalSystems = context.ExternalSystems
                .Where(externalSystem => externalSystem.ApiKey == apiKey && externalSystem.IsActive
                    && externalSystem.AuthenticationType == ExternalSystemAuthenticationType.Token)
                .OrderBy(externalSystem => externalSystem.Id)
                .ToList();

            if (matchingExternalSystems.Count > 1)
            {
                throw new DuplicateApiKeyException(matchingExternalSystems.Select(externalSystem => externalSystem.Id));
            }

            return matchingExternalSystems.FirstOrDefault();
        }

        public ExternalSystem GetByCertificateSubject(string certificateSubject)
        {
            var matchingExternalSystems = context.ExternalSystems
                .Where(externalSystem => externalSystem.CertificateSubjectDn == certificateSubject && externalSystem.IsActive
                    && externalSystem.AuthenticationType == ExternalSystemAuthenticationType.Certificate)
                .Take(2)
                .ToList();

            if (matchingExternalSystems.Count > 1)
            {
                throw new DuplicateCertificateSubjectException(certificateSubject);
            }

            return matchingExternalSystems.FirstOrDefault();
        }

        public ExternalSystem GetById(Guid idExternalSystem)
        {
            return context.ExternalSystems
                .FirstOrDefault(system => system.Id == idExternalSystem && system.IsActive);
        }

        public ExternalSystemToken GetCurrentToken(Guid idExternalSystem, string refreshToken)
        {
            return context.ExternalSystemTokens
                .FirstOrDefault(t => t.IdExternalSystem == idExternalSystem && t.RefreshToken == refreshToken);
        }

        public void SaveChanges()
        {
            context.SaveChanges();
        }
        public Task SaveChangesAsync()
        {
            return context.SaveChangesAsync();
        }
    }
}