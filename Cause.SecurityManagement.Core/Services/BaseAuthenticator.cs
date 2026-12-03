using System;
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Core.Authentication.MultiFactor;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Models.ValidationCode;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services.Passwords;
using Cause.SecurityManagement.Core.Services.Secrets;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;

namespace Cause.SecurityManagement.Core.Services;

public abstract class BaseAuthenticator<TEntity, TEntityToken>(
    ICurrentUserService currentUserService,
    IAuthenticableEntityRepository<TEntity> repository,
    IAuthenticationMultiFactorHandler<TEntity> multiFactorHandler,
    IEntityTokenGenerator<TEntityToken> entityTokenGenerator,
    IPasswordHashService passwordHashService,
    IPasswordRuleValidator passwordRuleValidator,
    ILogger logger = null) : IEntityAuthenticator
    where TEntity : class, IAuthenticableEntity
    where TEntityToken : BaseToken
{
    protected readonly IAuthenticationMultiFactorHandler<TEntity> MultiFactorHandler = multiFactorHandler;

    public virtual async Task<LoginResult> LoginAsync(string userName, string password, CancellationToken cancellationToken = default)
    {
        if (!HasLoginInformation(userName, password))
            return null;
        var (entityFound, roles) = await GetEntityAsync(userName, password, cancellationToken);
        var (token, entity) = await GenerateTokenIfEntityCanLogInAsync(entityFound, roles, cancellationToken);
        if (entity == null || token == null)
            return null;
        return new LoginResult
        {
            IdUser = entity.Id,
            AccessToken = token.AccessToken,
            RefreshToken = token.RefreshToken,
            AuthorizationType = SecurityManagementOptions.AuthenticationScheme,
            ExpiredOn = token.ExpiresOn,
            MustVerifyCode = MustValidateCode(entity),
            MustChangePassword = entity.PasswordMustBeResetAfterLogin,
            Name = entity.FirstName + " " + entity.LastName,
            Username = entity.UserName,
        };
    }

    private static bool HasLoginInformation(string userName, string password) => !string.IsNullOrWhiteSpace(userName) && !string.IsNullOrWhiteSpace(password);

    protected virtual async Task<(TEntityToken token, TEntity entity)> GenerateTokenIfEntityCanLogInAsync(TEntity entityFound, string role, CancellationToken cancellationToken)
    {
        var entity = await CanLogInAsync(entityFound, cancellationToken) ? (await entityTokenGenerator.GenerateEntityTokenAsync(entityFound, role, cancellationToken), entityFound) : (null, null);
        await MultiFactorHandler.SendValidationCodeWhenNeededAsync(entity.entityFound);
        return entity;
    }

    public async Task<LoginResult> ValidateMultiFactorCodeAsync(ValidationInformation validationInformation, CancellationToken cancellationToken = default)
    {
        var (entityFound, roles) = await GetEntityAsync(currentUserService.GetUserId(), cancellationToken);
        if (entityFound != null && await MultiFactorHandler.CodeIsValidAsync(entityFound, validationInformation.ValidationCode, ValidationCodeType.MultiFactorLogin))
        {
            var (token, entity) = (await entityTokenGenerator.GenerateEntityTokenAsync(entityFound, roles, cancellationToken), entityFound);
            if (token == null)
                return null;
            return new LoginResult
            {
                IdUser = entity.Id,
                AccessToken = token.AccessToken,
                RefreshToken = token.RefreshToken,
                AuthorizationType = SecurityManagementOptions.AuthenticationScheme,
                ExpiredOn = token.ExpiresOn,
                MustVerifyCode = false,
                MustChangePassword = entity.PasswordMustBeResetAfterLogin,
                Name = entity.FirstName + " " + entity.LastName,
                Username = entity.UserName,
            };
        }
        throw new InvalidValidationCodeException("The validation code is invalid for this entity.");
    }

    public virtual async Task<BaseToken> GenerateRecoveryTokenAsync(Guid entityId, CancellationToken cancellationToken = default)
    {
        var entityFound = await repository.GetEntityByIdAsync(entityId, cancellationToken);
        if (entityFound != null)
        {
            return await entityTokenGenerator.GenerateEntityTokenAsync(entityFound, SecurityRoles.UserRecovery, cancellationToken);
        }
        return null;
    }

    protected virtual async Task<(TEntity entity, string rolesToGive)> GetEntityAsync(Guid entityId, CancellationToken cancellationToken)
    {
        var entityFound = await repository.GetEntityByIdAsync(entityId, cancellationToken);
        return (entityFound, GetSecurityRole(entityFound));
    }

    protected virtual async Task<(TEntity user, string rolesToGive)> GetEntityAsync(string userName, string password, CancellationToken cancellationToken)
    {
        var candidates = await repository.GetActiveEntitiesByUserNameAsync(userName, cancellationToken);
        if (candidates.Count == 0)
        {
            await passwordHashService.VerifyAgainstDummyAsync(password, cancellationToken);
            return (null, null);
        }

        foreach (var candidate in candidates)
        {
            var verification = await passwordHashService.VerifyAsync(candidate.Password, password, cancellationToken);
            if (verification == PasswordVerificationResult.Failed)
                continue;

            if (verification == PasswordVerificationResult.SuccessRehashNeeded)
                await TryUpgradePasswordHashAsync(candidate, password, cancellationToken);

            return (candidate, GetRoleFromUser(candidate));
        }

        return (null, null);
    }

    private async Task TryUpgradePasswordHashAsync(TEntity entity, string password, CancellationToken cancellationToken)
    {
        try
        {
            var newHash = await passwordHashService.HashAsync(password, cancellationToken);
            await repository.UpdatePasswordHashAsync(entity.Id, entity.Password, newHash, cancellationToken);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            logger?.LogWarning(exception, "The stored password of entity {EntityId} could not be upgraded to the current format; the login continues.", entity.Id);
        }
    }

    private string GetRoleFromUser(TEntity entity)
    {
        if (entity.PasswordMustBeResetAfterLogin)
            return SecurityRoles.UserPasswordSetup;

        return MustValidateCode(entity)
            ? SecurityRoles.UserLoginWithMultiFactor
            : GetSecurityRole(entity);
    }

    private static string GetSecurityRole(TEntity userFound)
    {
        return userFound.PasswordMustBeResetAfterLogin ?
            SecurityRoles.UserPasswordSetup :
            SecurityRoles.User;
    }

    public virtual bool MustValidateCode(TEntity entity)
    {
        return SecurityManagementOptions.MultiFactorAuthenticationIsActivated && entity.TwoFactorAuthenticatorEnabled;
    }

    /// <summary>
    /// Whether the current entity has a session for <paramref name="refreshToken"/>.
    /// </summary>
    /// <param name="refreshToken">The refresh token received from the client.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    /// <returns><c>false</c> for a blank value or a value that looks like a stored hash.</returns>
    public async Task<bool> IsLoggedInAsync(string refreshToken, CancellationToken cancellationToken = default)
    {
        if (!StoredSecret.IsAcceptablePresentedValue(refreshToken))
            return false;

        return await repository.HasTokenAsync(currentUserService.GetUserId(), refreshToken, cancellationToken);
    }

    public virtual async Task<bool> ChangePasswordAsync(string newPassword, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(newPassword))
            return false;

        passwordRuleValidator.EnsurePasswordMeetsRules(newPassword);

        var entity = await repository.GetEntityByIdAsync(currentUserService.GetUserId(), cancellationToken).ConfigureAwait(false);
        if (entity == null)
            return false;

        await OnPasswordChangingAsync(entity, cancellationToken).ConfigureAwait(false);
        entity.Password = await passwordHashService.HashAsync(newPassword, cancellationToken).ConfigureAwait(false);
        entity.PasswordMustBeResetAfterLogin = false;
        await repository.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await OnPasswordChangedAsync(entity, cancellationToken).ConfigureAwait(false);
        return true;
    }

    protected abstract Task OnPasswordChangingAsync(TEntity entity, CancellationToken cancellationToken);

    protected abstract Task OnPasswordChangedAsync(TEntity entity, CancellationToken cancellationToken);

    protected virtual async Task<bool> CanLogInAsync(TEntity entity, CancellationToken cancellationToken)
    {
        return entity != null && await HasRequiredPermissionToLogInAsync(entity, cancellationToken);
    }

    protected virtual Task<bool> HasRequiredPermissionToLogInAsync(TEntity entity, CancellationToken cancellationToken)
    {
        return Task.FromResult(true);
    }

    public async Task SendNewCodeAsync(ValidationCodeCommunicationType communicationType = ValidationCodeCommunicationType.Sms, CancellationToken cancellationToken = default)
    {
        var user = await repository.GetEntityByIdAsync(currentUserService.GetUserId(), cancellationToken);
        await MultiFactorHandler.SendNewValidationCodeAsync(user, communicationType);
    }

    public async Task RecoverAccountAsync(string usernameOrEmail, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(usernameOrEmail))
            return;
        var entity = await repository.GetEntityByUsernameAsync(usernameOrEmail.Trim(), cancellationToken);
        if (entity == null)
            return;
        await MultiFactorHandler.SendAccountRecoveryCodeAsync(entity);
    }

    public async Task<LoginResult> ValidateAccountRecoveryAsync(string usernameOrEmail, string validationCode, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(usernameOrEmail))
            return null;
        var entity = await repository.GetEntityByUsernameAsync(usernameOrEmail.Trim(), cancellationToken);
        return entity == null ? null : await GetValidationResultAsync(validationCode, entity, cancellationToken);
    }

    private async Task<LoginResult> GetValidationResultAsync(string validationCode, TEntity entity, CancellationToken cancellationToken)
    {
        if (await MultiFactorHandler.CodeIsValidAsync(entity, validationCode, ValidationCodeType.AccountRecovery))
        {
            var token = await GenerateRecoveryTokenAsync(entity.Id, cancellationToken);
            return GenerateRecoveryResult(token, entity);
        }

        return null;
    }

    private static LoginResult GenerateRecoveryResult(BaseToken token, TEntity entity)
    {
        return new LoginResult
        {
            AccessToken = token.AccessToken,
            RefreshToken = token.RefreshToken,
            AuthorizationType = SecurityManagementOptions.AuthenticationScheme,
            Name = entity.FirstName + " " + entity.LastName,
            ExpiredOn = token.ExpiresOn,
            IdUser = entity.Id,
            MustChangePassword = true,
            MustVerifyCode = false,
            Username = entity.UserName,
        };
    }
}