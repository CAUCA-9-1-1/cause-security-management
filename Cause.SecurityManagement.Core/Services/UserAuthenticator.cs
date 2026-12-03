using Cause.SecurityManagement.Core.Authentication.MultiFactor;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.Configuration;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services.Passwords;
using Microsoft.Extensions.Options;
using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace Cause.SecurityManagement.Core.Services;

public class UserAuthenticator<TUser>(
    ICurrentUserService currentUserService,
    IUserRepository<TUser> userRepository,
    IUserPermissionService userPermissions,
    IAuthenticationMultiFactorHandler<TUser> multiFactorHandler,
    ITokenGenerator generator,
    IUserTokenGenerator userTokenGenerator,
    IOptions<SecurityConfiguration> configuration,
    IPasswordHashService passwordHashService,
    IPasswordRuleValidator passwordRuleValidator,
    IEmailForUserModificationSender emailSender = null,
    ILogger<UserAuthenticator<TUser>> logger = null)
    : BaseAuthenticator<TUser, UserToken> (currentUserService, userRepository, multiFactorHandler, userTokenGenerator, passwordHashService, passwordRuleValidator, logger), IUserAuthenticator
    where TUser : User, new()
{
    private readonly SecurityConfiguration configuration = configuration.Value;

    public virtual UserToken GenerateUserCreationToken(Guid userId)
    {
        var accessToken = generator.GenerateAccessToken(userId.ToString(), "temporary", SecurityRoles.UserCreation);
        return userTokenGenerator.GenerateEntityToken(userId, accessToken, "", SecurityRoles.UserCreation);
    }

    protected override Task OnPasswordChangingAsync(TUser entity, CancellationToken cancellationToken)
    {
        return userRepository.RemoveAllTokensAsync(entity.Id, cancellationToken);
    }

    protected override Task OnPasswordChangedAsync(TUser entity, CancellationToken cancellationToken)
    {
        PasswordChangeFollowUp.NotifyUser(emailSender, logger, entity);
        return Task.CompletedTask;
    }

    protected override async Task<bool> HasRequiredPermissionToLogInAsync(TUser entity, CancellationToken cancellationToken)
    {
        return string.IsNullOrWhiteSpace(configuration.RequiredPermissionForLogin)
               || await userPermissions.HasPermissionAsync(entity.Id, configuration.RequiredPermissionForLogin, cancellationToken);
    }
}