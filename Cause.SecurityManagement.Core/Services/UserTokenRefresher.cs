using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.Configuration;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services.Secrets;
using Microsoft.Extensions.Options;
using System.Threading;
using System.Threading.Tasks;

namespace Cause.SecurityManagement.Core.Services;

/// <summary>
/// Gives a new access token to a user's session and ends user sessions. A refresh is refused when the user no longer
/// holds <see cref="SecurityConfiguration.RequiredPermissionForLogin"/>, the same rule as at login.
/// </summary>
/// <typeparam name="TUser">The user type.</typeparam>
/// <param name="userRepository">Reads the users and their token rows.</param>
/// <param name="generator">Generates the access tokens.</param>
/// <param name="tokenReader">Reads the expired access token and checks the stored row.</param>
/// <param name="configuration">The security configuration.</param>
/// <param name="userPermissions">Answers whether the user holds the permission required to log in.</param>
/// <param name="storedSecretFormatPolicy">Tells whether the token values are stored hashed.</param>
/// <param name="deviceManager">Gives the device of a session; optional.</param>
public class UserTokenRefresher<TUser>(
    IUserRepository<TUser> userRepository,
    ITokenGenerator generator,
    ITokenReader tokenReader,
    IOptions<SecurityConfiguration> configuration,
    IUserPermissionService userPermissions,
    IStoredSecretFormatPolicy storedSecretFormatPolicy,
    IDeviceManager deviceManager = null)
        : BaseEntityTokenRefresher<TUser, UserToken>(userRepository, userRepository, generator, tokenReader, configuration, storedSecretFormatPolicy, deviceManager), IUserTokenRefresher
    where TUser : User, new()
{
    private readonly SecurityConfiguration securityConfiguration = configuration.Value;

    /// <inheritdoc />
    protected sealed override Task<bool> HasRequiredPermissionForLoginAsync(TUser entity, CancellationToken cancellationToken)
    {
        return userPermissions.IsHeldByAsync(entity.Id, securityConfiguration, cancellationToken);
    }
}