using System;
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.Configuration;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services.Secrets;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Cause.SecurityManagement.Core.Services;

/// <summary>
/// Creates the tokens of an entity's new session and stores its token row.
/// </summary>
/// <typeparam name="T">The token row type.</typeparam>
/// <param name="configuration">The security configuration.</param>
/// <param name="generator">Generates the access and refresh tokens.</param>
/// <param name="repository">Stores the token row.</param>
/// <param name="storedSecretFormatPolicy">Tells whether the token values are stored hashed.</param>
/// <param name="deviceManager">Creates a device per session; optional.</param>
/// <param name="logger">Logs a stored row that the repository cannot find again; optional.</param>
public abstract class AuthenticableEntityTokenGenerator<T>(
    IOptions<SecurityConfiguration> configuration,
    ITokenGenerator generator,
    IEntityTokenRepository<T> repository,
    IStoredSecretFormatPolicy storedSecretFormatPolicy,
    IDeviceManager deviceManager = null,
    ILogger logger = null) where T : BaseToken
{
    private readonly ILogger logger = logger ?? NullLogger.Instance;

    /// <summary>
    /// Creates the tokens of a new session and stores its token row. The row holds the hash of each token once
    /// <see cref="IStoredSecretFormatPolicy.WritesNewFormats"/> is <c>true</c>, and the tokens as is before that.
    /// When refresh tokens can expire, the entity's expired rows of the configured issuer are deleted first. When the
    /// session has a refresh token, the row is then read back once through
    /// <see cref="IEntityTokenRepository{T}.GetTokenAsync"/>; a repository that cannot find it, for example one that
    /// compares the refresh token as is while hashes are stored, is logged as an error and the login continues.
    /// </summary>
    /// <param name="entity">The entity that logs in.</param>
    /// <param name="role">The role of the session.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    /// <returns>
    /// A token that carries the tokens to give to the client; it is not the stored row. The refresh token is empty
    /// for a temporary role.
    /// </returns>
    public virtual async Task<T> GenerateEntityTokenAsync(IAuthenticableEntity entity, string role, CancellationToken cancellationToken = default)
    {
        var specificDeviceId = await GenerateDeviceWhenNecessaryIdAsync(entity.Id, SecurityRoles.IsTemporaryRole(role));
        var accessToken = generator.GenerateAccessToken(entity.Id.ToString(), entity.UserName, role, AdditionalClaimsGenerator.GetCustomClaims(specificDeviceId));
        var refreshToken = SecurityRoles.IsTemporaryRole(role) ? "" : generator.GenerateRefreshToken();
        await RemoveExistingTokenWhenNeededAsync(entity, role, cancellationToken);
        await RemoveExpiredTokensWhenTheyCanExpireAsync(entity.Id, cancellationToken);
        var storedToken = GenerateEntityToken(entity.Id, ToStoredValue(accessToken), ToStoredValue(refreshToken), role, specificDeviceId);
        await repository.AddTokenAsync(storedToken, cancellationToken);
        await LogWhenStoredRowCannotBeFoundAsync(entity.Id, refreshToken, cancellationToken);
        return CopyWithPresentedValues(storedToken, entity.Id, accessToken, refreshToken);
    }

    private async Task LogWhenStoredRowCannotBeFoundAsync(Guid entityId, string refreshToken, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(refreshToken))
            return;

        if (await repository.GetTokenAsync(entityId, refreshToken, cancellationToken) == null)
        {
            logger.LogError("The token row stored for entity {EntityId} cannot be found again through {RepositoryType}.GetTokenAsync; its sessions cannot be refreshed. The repository must compare refresh tokens with StoredSecret.Matches or WhereStoredSecretMatches.",
                entityId, repository.GetType().FullName);
        }
    }

    private string ToStoredValue(string presentedValue)
    {
        return storedSecretFormatPolicy.WritesNewFormats && !string.IsNullOrEmpty(presentedValue) ? StoredSecret.Hash(presentedValue) : presentedValue;
    }

    private T CopyWithPresentedValues(T storedToken, Guid entityId, string accessToken, string refreshToken)
    {
        var token = GenerateNewEntityToken(entityId);
        token.Id = storedToken.Id;
        token.AccessToken = accessToken;
        token.RefreshToken = refreshToken;
        token.ExpiresOn = storedToken.ExpiresOn;
        token.LoggedOn = storedToken.LoggedOn;
        token.ForIssuer = storedToken.ForIssuer;
        token.Role = storedToken.Role;
        token.Source = storedToken.Source;
        token.SpecificDeviceId = storedToken.SpecificDeviceId;
        return token;
    }

    private async Task RemoveExpiredTokensWhenTheyCanExpireAsync(Guid entityId, CancellationToken cancellationToken)
    {
        if (configuration.Value.RefreshTokenCanExpire)
        {
            await repository.RemoveExpiredTokensAsync(entityId, configuration.Value.Issuer, DateTime.Now, cancellationToken);
        }
    }

    private async Task RemoveExistingTokenWhenNeededAsync(IAuthenticableEntity entity, string role, CancellationToken cancellationToken)
    {
        if (MustRemoveExistingToken(role))
        {
            await repository.RemoveExistingTokenAsync(entity.Id, configuration.Value.Issuer, cancellationToken);
        }
    }

    private bool MustRemoveExistingToken(string role)
    {
        return MustGenerateNewDevice(SecurityRoles.IsTemporaryRole(role));
    }

    public T GenerateEntityToken(Guid entityId, string accessToken, string refreshToken, string role, Guid? specificDeviceId = null)
    {
        var token = GenerateNewEntityToken(entityId);
        token.AccessToken = accessToken;
        token.RefreshToken = refreshToken;
        token.ExpiresOn = generator.GenerateRefreshTokenExpirationDate();
        token.ForIssuer = configuration.Value.Issuer;
        token.Role = role;
        token.SpecificDeviceId = specificDeviceId;
        return token;
    }

    protected abstract T GenerateNewEntityToken(Guid entityId);

    private async Task<Guid?> GenerateDeviceWhenNecessaryIdAsync(Guid entityId, bool isTemporaryRole)
    {
        return MustGenerateNewDevice(isTemporaryRole) ? await deviceManager.CreateNewDeviceAsync(entityId) : null;
    }

    private bool MustGenerateNewDevice(bool isTemporaryRole)
    {
        return !(isTemporaryRole || deviceManager == null);
    }
}