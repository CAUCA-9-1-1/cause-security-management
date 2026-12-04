using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.Configuration;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services.Secrets;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using System.Threading;
using System.Threading.Tasks;
using System;

namespace Cause.SecurityManagement.Core.Services;

/// <summary>
/// Gives a new access token to the holder of a session's refresh token, and ends sessions.
/// </summary>
/// <typeparam name="TEntity">The entity type.</typeparam>
/// <typeparam name="TEntityToken">The token row type.</typeparam>
/// <param name="tokenRepository">Reads and writes the token rows.</param>
/// <param name="entityRepository">Reads the entities.</param>
/// <param name="generator">Generates the access tokens.</param>
/// <param name="tokenReader">Reads the expired access token and checks the stored row.</param>
/// <param name="configuration">The security configuration.</param>
/// <param name="storedSecretFormatPolicy">Tells whether the token values are stored hashed.</param>
/// <param name="deviceManager">Gives the device of a session; optional.</param>
public abstract class BaseEntityTokenRefresher<TEntity, TEntityToken>(
    IEntityTokenRepository<TEntityToken> tokenRepository,
    IAuthenticableEntityRepository<TEntity> entityRepository,
    ITokenGenerator generator,
    ITokenReader tokenReader,
    IOptions<SecurityConfiguration> configuration,
    IStoredSecretFormatPolicy storedSecretFormatPolicy,
    IDeviceManager deviceManager = null
    ) : IEntityTokenRefresher
    where TEntity : IAuthenticableEntity
    where TEntityToken : BaseToken
{
    private readonly string tokenIssuer = configuration.Value.Issuer;

    /// <summary>
    /// Gives a new access token for the session of <paramref name="refreshToken"/>. The refresh token stays the same.
    /// The session row is stored hashed from then on when <see cref="IStoredSecretFormatPolicy.WritesNewFormats"/> is
    /// <c>true</c>, in the same save as the new access token.
    /// </summary>
    /// <param name="token">The access token of the session, expired or not.</param>
    /// <param name="refreshToken">The refresh token of the session.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    /// <returns>The new access token.</returns>
    /// <exception cref="InvalidTokenUserException">
    /// The entity is unknown or inactive, must reset its password, lacks the permission required to log in, the
    /// session has a temporary role, <see cref="CanRefreshToken"/> refused it, or the session ended while it was
    /// refreshed.
    /// </exception>
    /// <exception cref="Microsoft.IdentityModel.Tokens.SecurityTokenException">The tokens are blank, unknown or expired.</exception>
    public async Task<string> GetNewAccessTokenAsync(string token, string refreshToken, CancellationToken cancellationToken = default)
    {
        ThrowExceptionWhenTokenHasNoValue(token, refreshToken);

        var entityId = GetIdFromExpiredToken(token);
        var entityToken = await tokenRepository.GetTokenAsync(entityId, refreshToken, cancellationToken);
        var entity = await entityRepository.GetEntityByIdAsync(entityId, cancellationToken);

        await ThrowExceptionWhenWeCantGenerateNewTokenAsync(token, refreshToken, entityId, entity, entityToken, cancellationToken);
        await SetEntityTokenDeviceIdWhenNotSetAsync(entityToken, entityId);

        return await GenerateNewAccessTokenAsync(entity, entityToken, token, refreshToken, cancellationToken);
    }

    /// <summary>
    /// Ends a session of the entity by deleting its token row.
    /// </summary>
    /// <param name="entityId">The entity whose session ends.</param>
    /// <param name="presentedAccessToken">The access token of the session.</param>
    /// <param name="presentedRefreshToken">The refresh token of the session; optional.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    public Task EndSessionAsync(Guid entityId, string presentedAccessToken, string presentedRefreshToken, CancellationToken cancellationToken = default)
    {
        return tokenRepository.RemoveSessionAsync(entityId, presentedAccessToken, presentedRefreshToken, cancellationToken);
    }

    private async Task ThrowExceptionWhenWeCantGenerateNewTokenAsync(string token, string refreshToken, Guid userId, TEntity entity, TEntityToken entityToken, CancellationToken cancellationToken)
    {
        ThrowExceptionIfUserHasNotBeenFound(token, refreshToken, userId, entity);
        tokenReader.ThrowExceptionWhenTokenIsNotValid(refreshToken, entityToken);
        if (!await SessionCanContinueAsync(entity, entityToken, cancellationToken) || !CanRefreshToken(entity))
            throw new InvalidTokenUserException(token, refreshToken, userId.ToString());
    }

    private async Task<bool> SessionCanContinueAsync(TEntity entity, TEntityToken entityToken, CancellationToken cancellationToken)
    {
        return entity.IsActive
               && !entity.PasswordMustBeResetAfterLogin
               && !SecurityRoles.IsTemporaryRole(entityToken.Role)
               && await HasRequiredPermissionForLoginAsync(entity, cancellationToken);
    }

    /// <summary>
    /// Adds a check to a refresh. It runs after the library's own checks (active entity, no password reset pending,
    /// permission required to log in, no temporary role), which it cannot bypass.
    /// </summary>
    /// <param name="entity">The entity of the session.</param>
    /// <returns><c>false</c> to refuse the refresh.</returns>
    protected virtual bool CanRefreshToken(TEntity entity) => true;

    /// <summary>
    /// Whether the entity still holds the permission required to log in. The base implementation answers <c>true</c>.
    /// </summary>
    /// <param name="entity">The entity of the session.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    /// <returns><c>false</c> to refuse the refresh.</returns>
    protected virtual Task<bool> HasRequiredPermissionForLoginAsync(TEntity entity, CancellationToken cancellationToken) => Task.FromResult(true);

    private async Task<string> GenerateNewAccessTokenAsync(TEntity entity, TEntityToken entityToken, string presentedAccessToken, string presentedRefreshToken, CancellationToken cancellationToken)
    {
        var newAccessToken = generator.GenerateAccessToken(entity.Id.ToString(), entity.UserName, SecurityRoles.User, AdditionalClaimsGenerator.GetCustomClaims(entityToken.SpecificDeviceId));
        StoreTokenValues(entityToken, newAccessToken, presentedRefreshToken);
        SetIssuerWhenNotAlreadySet(entityToken);
        try
        {
            await tokenRepository.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateConcurrencyException exception)
        {
            throw new InvalidTokenUserException(presentedAccessToken, presentedRefreshToken, entity.Id.ToString(), exception);
        }
        return newAccessToken;
    }

    private void StoreTokenValues(TEntityToken entityToken, string newAccessToken, string presentedRefreshToken)
    {
        if (!storedSecretFormatPolicy.WritesNewFormats)
        {
            entityToken.AccessToken = newAccessToken;
            return;
        }

        entityToken.AccessToken = StoredSecret.Hash(newAccessToken);
        if (!StoredSecret.IsHashed(entityToken.RefreshToken))
            entityToken.RefreshToken = StoredSecret.Hash(presentedRefreshToken);
    }

    private void SetIssuerWhenNotAlreadySet(TEntityToken userToken)
    {
        if (string.IsNullOrWhiteSpace(userToken.ForIssuer))
        {
            userToken.ForIssuer = tokenIssuer;
        }
    }

    private static void ThrowExceptionWhenTokenHasNoValue(string token, string refreshToken)
    {
        if (string.IsNullOrWhiteSpace(token) || string.IsNullOrWhiteSpace(refreshToken))
        {
            throw new SecurityTokenException("Invalid token.");
        }
    }

    private Guid GetIdFromExpiredToken(string token)
    {
        var id = tokenReader.GetSidFromExpiredToken(token);
        return Guid.TryParse(id, out var userId) ? userId : Guid.Empty;
    }

    private async Task SetEntityTokenDeviceIdWhenNotSetAsync(TEntityToken token, Guid entityId)
    {
        if (token.SpecificDeviceId != null || deviceManager == null)
            return;

        token.SpecificDeviceId = await deviceManager.GetCurrentDeviceIdAsync(entityId);
    }

    private static void ThrowExceptionIfUserHasNotBeenFound(string token, string refreshToken, Guid userId, TEntity user)
    {
        if (user == null)
            throw new InvalidTokenUserException(token, refreshToken, userId.ToString());
    }
}