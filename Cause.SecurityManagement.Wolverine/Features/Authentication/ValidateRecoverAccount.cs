using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Core.Authentication.Throttling;
using Cause.SecurityManagement.Core.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Wolverine.Http;

namespace Cause.SecurityManagement.Wolverine.Features.Authentication;

public class ValidateRecoverAccountEndpoint
{
    [WolverinePost("/api/Authentication/RecoverAccountValidation")]
    [AllowAnonymous]
    [ProducesResponseType<LoginResult>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status429TooManyRequests)]
    [EndpointSummary("Validate account recovery")]
    [EndpointDescription("Answers 400 for an invalid code. The same user name or email can be submitted 10 times within 10 minutes; further requests get 429 with a Retry-After header in seconds. A recovery code is deleted after 5 failed attempts.")]
    public static async Task<IResult> HandleAsync(
        AccountRecoveryValidationRequest body,
        IEntityAuthenticator authenticator,
        HttpContext httpContext,
        CancellationToken cancellationToken)
    {
        var throttle = httpContext.GetAuthenticationRequestThrottle();
        var decision = throttle.TryValidateAccountRecovery(body?.Email);
        if (!decision.IsAllowed)
            return httpContext.TooManyRequests(decision);
        if (string.IsNullOrWhiteSpace(body?.Email))
            return Results.BadRequest();

        var result = await authenticator.ValidateAccountRecoveryAsync(body.Email, body.ValidationCode, cancellationToken);
        if (result is null)
        {
            throttle.RecordFailedAccountRecoveryValidation();
            return Results.BadRequest();
        }
        return Results.Ok(result);
    }
}
