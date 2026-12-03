using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Core.Repositories;
using System;
using System.Threading;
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

        public async Task<string> RefreshAccessTokenAsync(string token, string refreshToken, CancellationToken cancellationToken = default)
        {
            var externalSystemId = GetIdFromExpiredToken(token);
            var externalSystemToken = await repository.GetCurrentTokenAsync(externalSystemId, refreshToken, cancellationToken);
            var externalSystem = await repository.GetByIdAsync(externalSystemId, cancellationToken);

            tokenReader.ThrowExceptionWhenTokenIsNotValid(refreshToken, externalSystemToken);
            if (externalSystem == null)
                throw new InvalidTokenUserException(token, refreshToken, externalSystemId.ToString());

            var newAccessToken = generator.GenerateAccessToken(externalSystem.Id.ToString(), externalSystem.Name, SecurityRoles.ExternalSystem);
            externalSystemToken.AccessToken = newAccessToken;
            await repository.SaveChangesAsync(cancellationToken);

            return newAccessToken;
        }

        public async Task<(ExternalSystemToken token, ExternalSystem system)> LoginAsync(string secretApiKey, CancellationToken cancellationToken = default)
        {
            if (string.IsNullOrWhiteSpace(secretApiKey))
                return (null, null);

            var externalSystemFound = await FindByApiKeyAsync(secretApiKey, cancellationToken);
            if (externalSystemFound != null)
            {
                var accessToken = generator.GenerateAccessToken(externalSystemFound.Id.ToString(), externalSystemFound.Name, SecurityRoles.ExternalSystem);
                var refreshToken = generator.GenerateRefreshToken();
                var token = GenerateExternalSystemToken(accessToken, refreshToken, externalSystemFound);
                await repository.AddTokenAsync(token, cancellationToken);
                return (token, externalSystemFound);
            }

            return (null, null);
        }

        private async Task<ExternalSystem> FindByApiKeyAsync(string secretApiKey, CancellationToken cancellationToken)
        {
            try
            {
                return await repository.GetByApiKeyAsync(secretApiKey, cancellationToken);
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