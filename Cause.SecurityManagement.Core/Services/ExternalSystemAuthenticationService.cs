using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Core.Repositories;
using System;
using System.Threading.Tasks;
using Cause.SecurityManagement.Core.Authentication.Exceptions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Cause.SecurityManagement.Core.Services
{
    public class ExternalSystemAuthenticationService(
        IExternalSystemRepository repository,
        ITokenReader tokenReader,
        ITokenGenerator generator,
        ILogger<ExternalSystemAuthenticationService> logger = null)
        : IExternalSystemAuthenticationService
    {
        private readonly ILogger<ExternalSystemAuthenticationService> logger = logger ?? NullLogger<ExternalSystemAuthenticationService>.Instance;

        public async Task<string> RefreshAccessTokenAsync(string token, string refreshToken)
        {
            var externalSystemId = GetIdFromExpiredToken(token);
            var externalSystemToken = repository.GetCurrentToken(externalSystemId, refreshToken);
            var externalSystem = repository.GetById(externalSystemId);

            tokenReader.ThrowExceptionWhenTokenIsNotValid(refreshToken, externalSystemToken);
            if (externalSystem == null)
                throw new InvalidTokenUserException(token, refreshToken, externalSystemId.ToString());

            var newAccessToken = generator.GenerateAccessToken(externalSystem.Id.ToString(), externalSystem.Name, SecurityRoles.ExternalSystem);
            externalSystemToken.AccessToken = newAccessToken;
            await repository.SaveChangesAsync();

            return newAccessToken;
        }

        public (ExternalSystemToken token, ExternalSystem system) Login(string secretApiKey)
        {
            if (string.IsNullOrWhiteSpace(secretApiKey))
                return (null, null);

            var externalSystemFound = FindByApiKey(secretApiKey);
            if (externalSystemFound != null)
            {
                var accessToken = generator.GenerateAccessToken(externalSystemFound.Id.ToString(), externalSystemFound.Name, SecurityRoles.ExternalSystem);
                var refreshToken = generator.GenerateRefreshToken();
                var token = GenerateExternalSystemToken(accessToken, refreshToken, externalSystemFound);
                repository.AddToken(token);
                return (token, externalSystemFound);
            }

            return (null, null);
        }

        private ExternalSystem FindByApiKey(string secretApiKey)
        {
            try
            {
                return repository.GetByApiKey(secretApiKey);
            }
            catch (DuplicateApiKeyException exception)
            {
                logger.LogError(exception,
                    "Multiple active token-bound external systems share the same API key: {ExternalSystemIds}. Give each system its own key or deactivate the duplicates.",
                    string.Join(", ", exception.ExternalSystemIds));
                throw;
            }
        }

        private ExternalSystemToken GenerateExternalSystemToken(string accessToken, string refreshToken, ExternalSystem externalSystemFound)
        {
            return new ExternalSystemToken
            {
                AccessToken = accessToken,
                RefreshToken = refreshToken,
                ExpiresOn = DateTime.Now.AddMinutes(generator.GetRefreshTokenLifeTimeInMinute()),
                IdExternalSystem = externalSystemFound.Id,
            };
        }

        private Guid GetIdFromExpiredToken(string token)
        {
            var id = tokenReader.GetSidFromExpiredToken(token);
            return Guid.TryParse(id, out var userId) ? userId : Guid.Empty;
        }
    }
}