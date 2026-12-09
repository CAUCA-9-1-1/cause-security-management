using Cause.SecurityManagement.Core.Authentication.MultiFactor;
using Cause.SecurityManagement.Core.Authentication.Throttling;
using Cause.SecurityManagement.Core;

using Cause.SecurityManagement.Models.ValidationCode;

using Cause.SecurityManagement.Core.Services;

using Microsoft.AspNetCore.Authorization;

using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

using Wolverine.Http;

namespace Cause.SecurityManagement.Wolverine.Features.Authentication;

public class SendValidationCodeEndpoint
{
    [WolverineGet("/api/Authentication/validationCode")]
    [Authorize(Roles = SecurityRoles.UserLoginWithMultiFactor)]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status429TooManyRequests)]
    [EndpointSummary("Sends a new validation code for multi-factor authentication via the specified communication type")]
    [EndpointDescription("Requires one of the following roles: UserLoginWithMultiFactor. A user can request 2 new codes within 10 minutes; further requests get 429 with a Retry-After header in seconds.")]
    public static async Task<IResult> HandleAsync(
        ValidationCodeCommunicationType communicationType,
        IEntityAuthenticator authenticator,
        HttpContext httpContext,
        CancellationToken cancellationToken)
    {
        var decision = httpContext.GetAuthenticationRequestThrottle().TryResendValidationCode(httpContext.GetThrottledUserId());
        if (!decision.IsAllowed)
            return httpContext.TooManyRequests(decision);

        try
        {
            await authenticator.SendNewCodeAsync(communicationType, cancellationToken);
            return Results.Ok();
        }
        catch (UserValidationCodeNotFoundException)
        {
            return Results.Unauthorized();
        }
    }
}
