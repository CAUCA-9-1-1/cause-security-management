using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Core;

using Cause.SecurityManagement.Core.Services;

using Microsoft.AspNetCore.Authorization;

using Microsoft.AspNetCore.Http;

using Wolverine.Http;

namespace Cause.SecurityManagement.Wolverine.ExternalSystem;

public class ExternalSystemLogonEndpoint
{
    [WolverinePost("/api/ExternalSystemAuthentication/Logon")]
    [AllowAnonymous]
    public static Task<IResult> HandleAsync(ExternalSystemLoginInformations body, IExternalSystemAuthenticationService svc, CancellationToken cancellationToken)
        => LogonAsync(body, svc, cancellationToken);

    [WolverinePost("/api/Authentication/LogonForExternalSystem")]
    [AllowAnonymous]
    public static Task<IResult> HandleLegacyAsync(ExternalSystemLoginInformations body, IExternalSystemAuthenticationService svc, CancellationToken cancellationToken)
        => LogonAsync(body, svc, cancellationToken);

    private static async Task<IResult> LogonAsync(ExternalSystemLoginInformations body, IExternalSystemAuthenticationService svc, CancellationToken cancellationToken)
    {
        var (token, system) = await svc.LoginAsync(body?.Apikey, cancellationToken);
        if (system is null || token is null) return Results.Unauthorized();
        return Results.Ok(new LoginResult
        {
            AuthorizationType = SecurityManagementOptions.AuthenticationScheme,
            ExpiredOn = token.ExpiresOn,
            AccessToken = token.AccessToken,
            RefreshToken = token.RefreshToken,
            IdUser = system.Id,
            Name = system.Name,
        });
    }
}
