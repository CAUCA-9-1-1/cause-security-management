using System;
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Core.Authentication.MultiFactor;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.Configuration;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Models.ValidationCode;
using Cause.SecurityManagement.Core.Repositories;
using Microsoft.Extensions.Options;

namespace Cause.SecurityManagement.Core.Services;

public abstract class BaseAuthenticator<TEntity, TEntityToken>(
    ICurrentUserService currentUserService,
    IAuthenticableEntityRepository<TEntity> repository,
    IAuthenticationMultiFactorHandler<TEntity> multiFactorHandler,
    IEntityTokenGenerator<TEntityToken> entityTokenGenerator,
    IOptions<SecurityConfiguration> configuration) : IEntityAuthenticator
    where TEntity : class, IAuthenticableEntity
    where TEntityToken : BaseToken
{
    private readonly SecurityConfiguration configuration = configuration.Value;
    protected readonly IAuthenticationMultiFactorHandler<TEntity> MultiFactorHandler = multiFactorHandler;

    public virtual async Task<LoginResult> LoginAsync(string userName, string password)
    {
        if (!HasLoginInformation(userName, password))
            return null;
        var (entityFound, roles) = GetEntity(userName, password);
        var (token, entity) = await GenerateTokenIfEntityCanLogInAsync(entityFound, roles);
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

    protected virtual async Task<(TEntityToken token, TEntity entity)> GenerateTokenIfEntityCanLogInAsync(TEntity entityFound, string role)
    {
        var entity = CanLogIn(entityFound) ? (await entityTokenGenerator.GenerateEntityTokenAsync(entityFound, role), entityFound) : (null, null);
        await MultiFactorHandler.SendValidationCodeWhenNeededAsync(entity.entityFound);
        return entity;
    }

    public async Task<LoginResult> ValidateMultiFactorCodeAsync(ValidationInformation validationInformation)
    {
        var (entityFound, roles) = GetEntity(currentUserService.GetUserId());
        if (entityFound != null && await MultiFactorHandler.CodeIsValidAsync(entityFound, validationInformation.ValidationCode, ValidationCodeType.MultiFactorLogin))
        {
            var (token, entity) = (await entityTokenGenerator.GenerateEntityTokenAsync(entityFound, roles), entityFound);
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

    public virtual async Task<BaseToken> GenerateRecoveryTokenAsync(Guid entityId)
    {
        var entityFound = repository.GetEntityById(entityId);
        if (entityFound != null)
        {
            return await entityTokenGenerator.GenerateEntityTokenAsync(entityFound, SecurityRoles.UserRecovery);
        }
        return null;
    }

    protected virtual (TEntity entity, string rolesToGive) GetEntity(Guid entityId)
    {
        var entityFound = repository.GetEntityById(entityId);
        return (entityFound, GetSecurityRole(entityFound));
    }

    protected virtual (TEntity user, string rolesToGive) GetEntity(string userName, string password)
    {
        var encodedPassword = new PasswordGenerator().EncodePassword(password, configuration.PackageName);
        var entityFound = repository.GetEntity(userName, encodedPassword);
        if (entityFound == null)
            return (null, null);
        return (entityFound, GetRoleFromUser(entityFound));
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

    public bool IsLoggedIn(string refreshToken)
    {
        return repository.HasToken(currentUserService.GetUserId(), refreshToken);
    }

    public virtual async Task<bool> ChangePasswordAsync(string newPassword, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(newPassword))
            return false;

        var entity = repository.GetEntityById(currentUserService.GetUserId());
        if (entity == null)
            return false;

        await OnPasswordChangingAsync(entity, cancellationToken).ConfigureAwait(false);
        entity.Password = new PasswordGenerator().EncodePassword(newPassword, configuration.PackageName);
        entity.PasswordMustBeResetAfterLogin = false;
        repository.SaveChanges();
        await OnPasswordChangedAsync(entity, cancellationToken).ConfigureAwait(false);
        return true;
    }

    public void ChangePassword(string newPassword)
    {
        if (!ChangePasswordAsync(newPassword).GetAwaiter().GetResult())
            throw new InvalidOperationException("The password was not changed: the new password is blank or the current user is unknown or inactive.");
    }

    protected abstract Task OnPasswordChangingAsync(TEntity entity, CancellationToken cancellationToken);

    protected abstract Task OnPasswordChangedAsync(TEntity entity, CancellationToken cancellationToken);

    protected virtual bool CanLogIn(TEntity entity)
    {
        return entity != null && HasRequiredPermissionToLogIn(entity);
    }

    protected virtual bool HasRequiredPermissionToLogIn(TEntity entity)
    {
        return true;
    }

    public async Task SendNewCodeAsync(ValidationCodeCommunicationType communicationType = ValidationCodeCommunicationType.Sms)
    {
        var user = repository.GetEntityById(currentUserService.GetUserId());
        await MultiFactorHandler.SendNewValidationCodeAsync(user, communicationType);
    }

    public async Task RecoverAccountAsync(string usernameOrEmail)
    {
        if (string.IsNullOrWhiteSpace(usernameOrEmail))
            return;
        var entity = repository.GetEntityByUsername(usernameOrEmail.Trim());
        if (entity == null)
            return;
        await MultiFactorHandler.SendAccountRecoveryCodeAsync(entity);
    }

    public async Task<LoginResult> ValidateAccountRecoveryAsync(string usernameOrEmail, string validationCode)
    {
        if (string.IsNullOrWhiteSpace(usernameOrEmail))
            return null;
        var entity = repository.GetEntityByUsername(usernameOrEmail.Trim());
        return entity == null ? null : await GetValidationResultAsync(validationCode, entity);
    }

    private async Task<LoginResult> GetValidationResultAsync(string validationCode, TEntity entity)
    {
        if (await MultiFactorHandler.CodeIsValidAsync(entity, validationCode, ValidationCodeType.AccountRecovery))
        {
            var token = await GenerateRecoveryTokenAsync(entity.Id);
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