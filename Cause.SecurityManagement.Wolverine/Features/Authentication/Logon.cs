using System.Text;
using System.Text.Json;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Core.Authentication.Throttling;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Passwords;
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
    [ProducesResponseType(StatusCodes.Status503ServiceUnavailable)]
    [EndpointSummary("Authenticates a user and returns a login result with tokens")]
    [EndpointDescription("After 5 failed logins within 15 minutes for a user name, the next attempt for that user name is accepted after 30 seconds, and each further failure doubles the wait (1, 2, 4 minutes) up to 5 minutes; other attempts get 429 with a Retry-After header giving the seconds until the next accepted attempt. A successful login, or 15 minutes without a failure, ends the slowdown. If the user name fails again within one hour after a slowdown ended, only one attempt is accepted before the slowdown resumes at the last interval reached. User names are compared on their letters and digits only, without case or accents. When the host enables the lock by client address, 5 failed logins within 15 minutes for the same user name and client address also refuse that pair for 15 minutes. When too many password checks are running for the password to be checked in time, the answer is 503 with a Retry-After header and the attempt is not counted as a failure.")]
    public static async Task<IResult> HandleAsync(
        [FromHeader(Name = "auth")] string? authorizationHeader,
        LoginInformations? body,
        IEntityAuthenticator authenticator,
        HttpContext httpContext,
        CancellationToken cancellationToken)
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
            result = await authenticator.LoginAsync(login.UserName, login.Password, cancellationToken);
        }
        catch (PasswordHashingBusyException)
        {
            throttle.ReleaseLogonAttempt(login.UserName, clientAddress, decision);
            return httpContext.PasswordHashingBusy();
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
