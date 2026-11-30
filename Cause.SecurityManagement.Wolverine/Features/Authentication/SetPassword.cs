using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Core;

using Cause.SecurityManagement.Core.Services;

using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

using Wolverine.Http;

namespace Cause.SecurityManagement.Wolverine.Features.Authentication;

public class SetPasswordEndpoint
{
    [WolverinePost("/api/Authentication/PasswordSetup")]
    [AuthorizeByRoles(SecurityRoles.UserPasswordSetup, SecurityRoles.UserRecovery)]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [EndpointSummary("Sets the password of a user who must choose a new one or who is recovering the account")]
    [EndpointDescription("Requires one of the following roles: UserPasswordSetup, UserRecovery. The token is single-use: it must still be stored for the caller (401 otherwise), and it is deleted when the password is changed. The new password cannot be blank (400). The user of the token must be known and active (401 otherwise). On success all of the user's refresh tokens are revoked and the user is notified by email when an email sender is registered.")]
    public static async Task<IResult> HandleAsync(
        PasswordChangeRequest body,
        IEntityAuthenticator authenticator,
        HttpContext httpContext,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(body?.NewPassword))
            return Results.BadRequest("The new password is required.");

        if (!await httpContext.TryConsumePresentedTemporaryTokenAsync(cancellationToken).ConfigureAwait(false))
            return Results.Unauthorized();

        return await authenticator.ChangePasswordAsync(body.NewPassword, cancellationToken).ConfigureAwait(false)
            ? Results.NoContent()
            : Results.Unauthorized();
    }
}
