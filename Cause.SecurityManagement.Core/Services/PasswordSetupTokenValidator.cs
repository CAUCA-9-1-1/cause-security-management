using System;
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Models;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Cause.SecurityManagement.Core.Services;

public class PasswordSetupTokenValidator<TUser>(
    IUserRepository<TUser> userRepository,
    ICurrentUserService currentUserService) : IPasswordSetupTokenValidator
    where TUser : User, new()
{
    public async Task<bool> TryConsumePresentedTokenAsync(HttpContext httpContext, CancellationToken cancellationToken = default)
    {
        var accessToken = httpContext.ReadBearerToken();
        var userId = currentUserService.GetUserId();
        if (accessToken == null || userId == Guid.Empty)
            return false;

        return await userRepository.ConsumeTemporaryTokenAsync(userId, accessToken, cancellationToken).ConfigureAwait(false);
    }
}

public static class PasswordSetupTokenHttpContextExtensions
{
    private static int missingValidatorWarningLogged;

    internal static void ResetMissingValidatorWarning()
    {
        Interlocked.Exchange(ref missingValidatorWarningLogged, 0);
    }

    public static async Task<bool> TryConsumePresentedTemporaryTokenAsync(this HttpContext httpContext, CancellationToken cancellationToken = default)
    {
        var validator = httpContext.RequestServices.GetService<IPasswordSetupTokenValidator>();
        if (validator != null)
            return await validator.TryConsumePresentedTokenAsync(httpContext, cancellationToken).ConfigureAwait(false);

        WarnOnceThatTemporaryTokensAreNotChecked(httpContext);
        return true;
    }

    private static void WarnOnceThatTemporaryTokensAreNotChecked(HttpContext httpContext)
    {
        if (Interlocked.Exchange(ref missingValidatorWarningLogged, 1) == 1)
            return;

        httpContext.RequestServices.GetService<ILoggerFactory>()
            ?.CreateLogger(typeof(PasswordSetupTokenHttpContextExtensions).FullName)
            .LogWarning("No IPasswordSetupTokenValidator is registered: temporary password setup and recovery tokens are not checked for single use.");
    }
}
