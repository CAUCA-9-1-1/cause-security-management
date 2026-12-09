using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Core.Authentication.Throttling;
using Cause.SecurityManagement.Core.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Wolverine.Http;

namespace Cause.SecurityManagement.Wolverine.Features.Authentication;

public class RecoverAccountEndpoint
{
    [WolverinePost("/api/Authentication/RecoverAccount")]
    [AllowAnonymous]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status429TooManyRequests)]
    [EndpointSummary("Recover account")]
    [EndpointDescription("Answers 204 whether or not the account exists. The same user name or email can be submitted 2 times within 10 minutes; further requests get 429 with a Retry-After header in seconds, also for an unknown account.")]
    public static async Task<IResult> HandleAsync(
        AccountRecoveryRequest body,
        IEntityAuthenticator authenticator,
        HttpContext httpContext,
        CancellationToken cancellationToken)
    {
        var decision = httpContext.GetAuthenticationRequestThrottle().TryStartAccountRecovery(body?.Email);
        if (!decision.IsAllowed)
            return httpContext.TooManyRequests(decision);
        if (string.IsNullOrWhiteSpace(body?.Email))
            return Results.NoContent();

        await authenticator.RecoverAccountAsync(body.Email, cancellationToken);
        return Results.NoContent();
    }
}
