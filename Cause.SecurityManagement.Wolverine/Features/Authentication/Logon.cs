using System.Text;
using System.Text.Json;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Core.Authentication.Throttling;
using Cause.SecurityManagement.Core.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Wolverine.Http;

namespace Cause.SecurityManagement.Wolverine.Features.Authentication;

public class LogonEndpoint
{
    private static readonly JsonSerializerOptions SerializationOptions = new() { PropertyNameCaseInsensitive = true };

    [WolverinePost("/api/Authentication/Logon")]
    [AllowAnonymous]
    [ProducesResponseType<LoginResult>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status429TooManyRequests)]
    [EndpointSummary("Authenticates a user and returns a login result with tokens")]
    [EndpointDescription("After 5 failed logins within 15 minutes for the same user name and client address, that pair is refused for 15 minutes with 429 and a Retry-After header in seconds. A successful login clears the failures.")]
    public static async Task<IResult> HandleAsync(
        [FromHeader(Name = "auth")] string? authorizationHeader,
        LoginInformations? body,
        IEntityAuthenticator authenticator,
        HttpContext httpContext)
    {
        var login = GetLoginFromHeader(authorizationHeader) ?? body;
        if (login is null) return Results.Unauthorized();

        var throttle = httpContext.GetAuthenticationRequestThrottle();
        var clientAddress = httpContext.GetLogonClientAddress(throttle);
        var decision = throttle.TryBeginLogon(login.UserName, clientAddress);
        if (!decision.IsAllowed)
            return httpContext.TooManyRequests(decision);

        LoginResult? result;
        try
        {
            result = await authenticator.LoginAsync(login.UserName, login.Password);
        }
        catch
        {
            throttle.ReleaseLogonAttempt(login.UserName, clientAddress, decision);
            throw;
        }

        if (result is null)
        {
            throttle.RecordFailedLogon(login.UserName, clientAddress);
            return Results.Unauthorized();
        }

        throttle.RecordSuccessfulLogon(login.UserName, clientAddress);
        return Results.Ok(result);
    }

    private static LoginInformations? GetLoginFromHeader(string? header)
    {
        if (string.IsNullOrWhiteSpace(header)) return null;
        var decoded = Uri.UnescapeDataString(Encoding.Default.GetString(Convert.FromBase64String(header)));
        return JsonSerializer.Deserialize<LoginInformations>(decoded, SerializationOptions);
    }
}
