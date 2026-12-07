using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.Configuration;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services.Secrets;
using System;
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Core.Authentication.Exceptions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Cause.SecurityManagement.Core.Services
{
    /// <summary>
    /// Logs in a token-bound external system with its API key and refreshes its sessions.
    /// </summary>
    /// <param name="repository">Reads the systems and stores their session rows.</param>
    /// <param name="tokenReader">Reads the expired access token and checks the stored row.</param>
    /// <param name="generator">Generates the access and refresh tokens.</param>
    /// <param name="storedSecretFormatPolicy">Tells whether API keys and session tokens are stored hashed.</param>
    /// <param name="configuration">The security configuration.</param>
    /// <param name="logger">Logs duplicate API keys and a key that could not be replaced by its hash; optional.</param>
    public class ExternalSystemAuthenticationService(
        IExternalSystemRepository repository,
        ITokenReader tokenReader,
        ITokenGenerator generator,
        IStoredSecretFormatPolicy storedSecretFormatPolicy,
        IOptions<SecurityConfiguration> configuration,
        ILogger<ExternalSystemAuthenticationService> logger = null)
        : IExternalSystemAuthenticationService
    {
        private readonly ILogger<ExternalSystemAuthenticationService> logger = logger ?? NullLogger<ExternalSystemAuthenticationService>.Instance;

        /// <summary>
        /// Gives a new access token for the session of <paramref name="refreshToken"/>. The session row is stored
        /// hashed from then on when <see cref="IStoredSecretFormatPolicy.WritesNewFormats"/> is <c>true</c>, in the
        /// same save as the new access token.
        /// </summary>
        /// <param name="token">The access token of the session, expired or not.</param>
        /// <param name="refreshToken">The refresh token of the session.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>The new access token.</returns>
        public async Task<string> RefreshAccessTokenAsync(string token, string refreshToken, CancellationToken cancellationToken = default)
        {
            var externalSystemId = GetIdFromExpiredToken(token);
            var externalSystemToken = await repository.GetCurrentTokenAsync(externalSystemId, refreshToken, cancellationToken);
            var externalSystem = await repository.GetByIdAsync(externalSystemId, cancellationToken);

            tokenReader.ThrowExceptionWhenTokenIsNotValid(refreshToken, externalSystemToken);
            if (externalSystem == null)
                throw new InvalidTokenUserException(token, refreshToken, externalSystemId.ToString());

            var newAccessToken = generator.GenerateAccessToken(externalSystem.Id.ToString(), externalSystem.Name, SecurityRoles.ExternalSystem);
            StoreTokenValues(externalSystemToken, newAccessToken, refreshToken);
            try
            {
                await repository.SaveChangesAsync(cancellationToken);
            }
            catch (DbUpdateConcurrencyException exception)
            {
                throw new InvalidTokenUserException(token, refreshToken, externalSystemId.ToString(), exception);
            }

            return newAccessToken;
        }

        /// <summary>
        /// Logs in the system whose API key is <paramref name="secretApiKey"/> and stores its new session. The row
        /// holds the hash of each token once <see cref="IStoredSecretFormatPolicy.WritesNewFormats"/> is <c>true</c>,
        /// and a key stored as is is replaced by its hash with a conditional update just before the session row is
        /// saved; when that replacement fails, a warning is logged and the login continues with the key as is. The row
        /// carries the configured issuer. When refresh tokens can expire, the system's expired rows of that issuer are
        /// deleted first. Once the session row is saved, the system is read again; when its
        /// key changed or it was deactivated in the meantime, the new row is deleted and the login fails like an
        /// unknown key.
        /// </summary>
        /// <param name="secretApiKey">The API key received from the client.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>
        /// A token that carries the tokens to give to the client, which is not the stored row, and the system; both
        /// <c>null</c> when no system matches.
        /// </returns>
        /// <exception cref="DuplicateApiKeyException">More than one active system uses the key.</exception>
        public async Task<(ExternalSystemToken token, ExternalSystem system)> LoginAsync(string secretApiKey, CancellationToken cancellationToken = default)
        {
            if (string.IsNullOrWhiteSpace(secretApiKey))
                return (null, null);

            var externalSystemFound = await FindByApiKeyAsync(secretApiKey, cancellationToken);
            if (externalSystemFound == null)
                return (null, null);

            await RemoveExpiredTokensWhenTheyCanExpireAsync(externalSystemFound.Id, cancellationToken);
            await ReplaceApiKeyStoredAsIsByItsHashAsync(externalSystemFound, secretApiKey, cancellationToken);
            var accessToken = generator.GenerateAccessToken(externalSystemFound.Id.ToString(), externalSystemFound.Name, SecurityRoles.ExternalSystem);
            var refreshToken = generator.GenerateRefreshToken();
            var storedToken = GenerateExternalSystemToken(ToStoredValue(accessToken), ToStoredValue(refreshToken), externalSystemFound);
            await repository.AddTokenAsync(storedToken, cancellationToken);
            if (!await repository.ApiKeyStillMatchesAsync(externalSystemFound.Id, secretApiKey, CancellationToken.None))
            {
                await repository.RemoveTokenAsync(storedToken.Id, CancellationToken.None);
                return (null, null);
            }

            return (CopyWithPresentedValues(storedToken, accessToken, refreshToken), externalSystemFound);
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

        private async Task RemoveExpiredTokensWhenTheyCanExpireAsync(Guid externalSystemId, CancellationToken cancellationToken)
        {
            if (configuration.Value.RefreshTokenCanExpire)
            {
                await repository.RemoveExpiredTokensAsync(externalSystemId, configuration.Value.Issuer, DateTime.Now, cancellationToken);
            }
        }

        private async Task ReplaceApiKeyStoredAsIsByItsHashAsync(ExternalSystem externalSystem, string presentedApiKey, CancellationToken cancellationToken)
        {
            if (!storedSecretFormatPolicy.WritesNewFormats || StoredSecret.IsHashed(externalSystem.ApiKey))
                return;

            try
            {
                await repository.UpdateApiKeyAsync(externalSystem.Id, externalSystem.ApiKey, StoredSecret.Hash(presentedApiKey), cancellationToken);
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                logger.LogWarning(exception, "The stored API key of external system {ExternalSystemId} could not be replaced by its hash; the login continues.", externalSystem.Id);
            }
        }

        private string ToStoredValue(string presentedValue)
        {
            return storedSecretFormatPolicy.WritesNewFormats && !string.IsNullOrEmpty(presentedValue) ? StoredSecret.Hash(presentedValue) : presentedValue;
        }

        private void StoreTokenValues(ExternalSystemToken externalSystemToken, string newAccessToken, string presentedRefreshToken)
        {
            if (!storedSecretFormatPolicy.WritesNewFormats)
            {
                externalSystemToken.AccessToken = newAccessToken;
                return;
            }

            externalSystemToken.AccessToken = StoredSecret.Hash(newAccessToken);
            if (!StoredSecret.IsHashed(externalSystemToken.RefreshToken))
                externalSystemToken.RefreshToken = StoredSecret.Hash(presentedRefreshToken);
        }

        private ExternalSystemToken GenerateExternalSystemToken(string accessToken, string refreshToken, ExternalSystem externalSystemFound)
        {
            return new ExternalSystemToken
            {
                AccessToken = accessToken,
                RefreshToken = refreshToken,
                ExpiresOn = DateTime.Now.AddMinutes(generator.GetRefreshTokenLifeTimeInMinute()),
                ForIssuer = configuration.Value.Issuer,
                IdExternalSystem = externalSystemFound.Id,
            };
        }

        private static ExternalSystemToken CopyWithPresentedValues(ExternalSystemToken storedToken, string accessToken, string refreshToken)
        {
            return new ExternalSystemToken
            {
                Id = storedToken.Id,
                AccessToken = accessToken,
                RefreshToken = refreshToken,
                ExpiresOn = storedToken.ExpiresOn,
                LoggedOn = storedToken.LoggedOn,
                ForIssuer = storedToken.ForIssuer,
                Role = storedToken.Role,
                Source = storedToken.Source,
                SpecificDeviceId = storedToken.SpecificDeviceId,
                IdExternalSystem = storedToken.IdExternalSystem,
            };
        }

        private Guid GetIdFromExpiredToken(string token)
        {
            var id = tokenReader.GetSidFromExpiredToken(token);
            return Guid.TryParse(id, out var userId) ? userId : Guid.Empty;
        }
    }
}
