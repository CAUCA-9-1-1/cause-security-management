using System;
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.Configuration;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services.Secrets;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Cause.SecurityManagement.Core.Services;

public class UserTokenGenerator<TUser>(
    IOptions<SecurityConfiguration> configuration,
    ITokenGenerator generator,
    IUserRepository<TUser> repository,
    IStoredSecretFormatPolicy storedSecretFormatPolicy,
    IDeviceManager deviceManager = null,
    ILogger<UserTokenGenerator<TUser>> logger = null) : AuthenticableEntityTokenGenerator<UserToken> (configuration, generator, repository, storedSecretFormatPolicy, deviceManager, logger), IUserTokenGenerator
    where TUser : User, new()
{
    protected override UserToken GenerateNewEntityToken(Guid entityId)
    {
        return new UserToken { IdUser = entityId };
    }

    public Task<UserToken> GenerateUserTokenAsync(User user, string role, CancellationToken cancellationToken = default)
    {
        return GenerateEntityTokenAsync(user, role, cancellationToken);
    }

    public UserToken GenerateUserToken(Guid userId, string accessToken, string refreshToken, string role, Guid? specificDeviceId = null)
    {
        return GenerateEntityToken(userId, accessToken, refreshToken, role, specificDeviceId);
    }
}