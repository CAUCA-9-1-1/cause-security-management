using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Core;

using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Passwords;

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
    [ProducesResponseType<HttpValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [ProducesResponseType(StatusCodes.Status503ServiceUnavailable)]
    [EndpointSummary("Sets the password of a user who must choose a new one or who is recovering the account")]
    [EndpointDescription("Requires one of the following roles: UserPasswordSetup, UserRecovery. The token is single-use: it must still be stored for the caller (401 otherwise), and it is deleted when the password is changed. The new password cannot be blank (400) and must meet the password rules (by default at least 13 characters with a digit, a lower-case letter, an upper-case letter and a special character; a host can relax or disable them). The rules are checked before the token is used, so a refused password (400, with the translation key of every unmet rule under NewPassword) leaves the token usable. The user of the token must be known and active (401 otherwise). On success all of the user's refresh tokens are revoked and the user is notified by email when an email sender is registered. When too many password hashes are running for the new password to be hashed in time, the answer is 503 with a Retry-After header; the token was already used, so the user must restart the password setup or recovery.")]
    public static async Task<IResult> HandleAsync(
        PasswordChangeRequest body,
        IEntityAuthenticator authenticator,
        IPasswordRuleValidator passwordRuleValidator,
        HttpContext httpContext,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(body?.NewPassword))
            return Results.BadRequest("The new password is required.");

        var unmetRules = passwordRuleValidator.GetUnmetRules(body.NewPassword);
        if (unmetRules.Count > 0)
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                [nameof(PasswordChangeRequest.NewPassword)] = PasswordRuleTranslationKeys.GetKeys(unmetRules)
            });
        }

        if (!await httpContext.TryConsumePresentedTemporaryTokenAsync(cancellationToken).ConfigureAwait(false))
            return Results.Unauthorized();

        try
        {
            return await authenticator.ChangePasswordAsync(body.NewPassword, cancellationToken).ConfigureAwait(false)
                ? Results.NoContent()
                : Results.Unauthorized();
        }
        catch (PasswordHashingBusyException)
        {
            return httpContext.PasswordHashingBusy();
        }
    }
}
