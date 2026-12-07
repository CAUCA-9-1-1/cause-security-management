using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Authentication.Throttling;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Passwords;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Swashbuckle.AspNetCore.Annotations;

namespace Cause.SecurityManagement.Controllers;

[Route("api/users")]
public abstract class BaseUserManagementController<TService, TUser>(TService userService) : Controller
    where TService : IUserManagementService<TUser>
    where TUser : User, new()
{
    protected TService UserService = userService;

    [HttpDelete, Route("{userId:guid}")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [SwaggerResponse(StatusCodes.Status204NoContent, "User deleted successfully")]
    [SwaggerResponse(StatusCodes.Status401Unauthorized, "Unauthorized")]
    [SwaggerResponse(StatusCodes.Status403Forbidden, "The caller may not deactivate this user")]
    [SwaggerResponse(StatusCodes.Status404NotFound, "User not found")]
    [SwaggerOperation(
        Summary = "Deactivates (deletes) a user by their ID",
        Description = "Requires an authenticated caller (host fallback policy) allowed by CanDeactivateUser to deactivate the requested user.")]
    public virtual async Task<ActionResult> DeleteUser(Guid userId)
    {
        if (!CanDeactivateUser(userId))
            return StatusCode(StatusCodes.Status403Forbidden);

        if (await UserService.DeactivateUserAsync(userId, HttpContext.RequestAborted))
            return NoContent();
        return NotFound();
    }

    [HttpPost, Route("password"), Authorize(Roles = SecurityRoles.UserAndUserRecovery)]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [ProducesResponseType(StatusCodes.Status429TooManyRequests)]
    [SwaggerResponse(StatusCodes.Status204NoContent, "Password changed successfully")]
    [SwaggerResponse(StatusCodes.Status400BadRequest, "New password blank, password confirmation mismatch, or current password missing; or the new password does not meet the password rules, in which case the errors list the translation key of every unmet rule", typeof(ValidationProblemDetails))]
    [SwaggerResponse(StatusCodes.Status401Unauthorized, "Unauthorized, or the UserRecovery token was already used or revoked")]
    [SwaggerResponse(StatusCodes.Status403Forbidden, "The caller is authenticated but holds neither the RegularUser nor the UserRecovery role")]
    [SwaggerResponse(StatusCodes.Status404NotFound, "User not found, or current password incorrect")]
    [SwaggerResponse(StatusCodes.Status429TooManyRequests, "Too many wrong current passwords for this user; retry after the number of seconds given by the Retry-After header")]
    [ProducesResponseType(StatusCodes.Status503ServiceUnavailable)]
    [SwaggerResponse(StatusCodes.Status503ServiceUnavailable, "The server could not hash a password in time because too many password hashes are running; the attempt is not counted as a wrong current password, but a UserRecovery token was already used. The Retry-After header gives the seconds to wait")]
    [SwaggerOperation(
        Summary = "Changes the password of the calling user",
        Description = "Requires one of the following roles: RegularUser, UserRecovery. The target user is the one identified by the caller's token; the Id in the body is ignored. The new password cannot be blank and must meet the password rules (by default at least 13 characters with a digit, a lower-case letter, an upper-case letter and a special character; a host can relax or disable them). The rules are checked first: a refused password does not use the UserRecovery token and does not count as a wrong current password. The 400 for a password that breaks the rules is a ValidationProblemDetails whose Password errors are the translation keys of every unmet rule. On success the user's refresh tokens are revoked (a RegularUser keeps the session of the presented token) and the user is notified by email when an email sender is registered. A RegularUser must provide the current password unless the host accepts a missing one; a current password that is sent is always checked. After 5 wrong current passwords within 15 minutes for a user, the next check is accepted after 30 seconds, and each further failure doubles the wait (1, 2, 4 minutes) up to 5 minutes; other attempts get 429 with a Retry-After header, without the password being checked. A successful change, or 15 minutes without a failure, ends the slowdown. If the user fails again within one hour after a slowdown ended, only one attempt is accepted before the slowdown resumes at the last interval reached. A UserRecovery caller does not provide the current password, but its token is single-use.")]
    public virtual async Task<ActionResult> ChangePassword([FromBody]UserPassword userPassword)
    {
        if (string.IsNullOrWhiteSpace(userPassword?.Password))
            return BadRequest("The new password is required.");

        if (userPassword.PasswordConfirmation != userPassword.Password)
            return BadRequest("Password confirmation is different from password.");

        var unmetRules = HttpContext.GetUnmetPasswordRules(userPassword.Password);
        if (unmetRules.Count > 0)
            return this.PasswordRulesNotMet(nameof(UserPassword.Password), unmetRules);

        try
        {
            return await ChangePasswordOfCallerAsync(userPassword, HttpContext.RequestAborted);
        }
        catch (PasswordHashingBusyException)
        {
            return this.PasswordHashingBusy();
        }
    }

    private async Task<ActionResult> ChangePasswordOfCallerAsync(UserPassword userPassword, CancellationToken cancellationToken)
    {
        var userId = HttpContext.RequestServices.GetRequiredService<ICurrentUserService>().GetUserId();
        if (User.IsInRole(SecurityRoles.UserRecovery) && !User.IsInRole(SecurityRoles.User))
        {
            if (!await HttpContext.TryConsumePresentedTemporaryTokenAsync(cancellationToken))
                return Unauthorized();

            return PasswordChanged(await UserService.ChangePasswordFromRecoveryAsync(userId, userPassword.Password, cancellationToken));
        }

        if (!string.IsNullOrEmpty(userPassword.CurrentPassword))
            return await ChangeOwnPasswordCheckingCurrentPasswordAsync(userId, userPassword, cancellationToken);

        if (!SecurityManagementOptions.MissingCurrentPasswordIsAccepted(TimeProvider.System.GetUtcNow()))
            return BadRequest("Current password is required.");

        return PasswordChanged(await ChangeOwnPasswordAsync(userId, userPassword, cancellationToken));
    }

    private async Task<ActionResult> ChangeOwnPasswordCheckingCurrentPasswordAsync(Guid userId, UserPassword userPassword, CancellationToken cancellationToken)
    {
        var throttle = HttpContext.GetAuthenticationRequestThrottle();
        var decision = throttle.TryBeginCurrentPasswordCheck(userId);
        if (!decision.IsAllowed)
            return TooManyRequests(decision);

        bool changed;
        try
        {
            changed = await ChangeOwnPasswordAsync(userId, userPassword, cancellationToken);
        }
        catch
        {
            throttle.ReleaseCurrentPasswordCheck(userId, decision);
            throw;
        }

        if (!changed)
        {
            throttle.RecordFailedCurrentPasswordCheck(userId);
            return NotFound();
        }

        throttle.RecordSuccessfulCurrentPasswordCheck(userId);
        return NoContent();
    }

    private Task<bool> ChangeOwnPasswordAsync(Guid userId, UserPassword userPassword, CancellationToken cancellationToken)
    {
        return UserService.ChangeOwnPasswordAsync(userId, userPassword.Password, userPassword.CurrentPassword, HttpContext.ReadBearerToken(), cancellationToken);
    }

    private StatusCodeResult TooManyRequests(ThrottleDecision decision)
    {
        Response.SetRetryAfter(decision);
        return StatusCode(StatusCodes.Status429TooManyRequests);
    }

    [HttpPost, Route("UserNameAlreadyExist")]
    [ProducesResponseType<bool>(StatusCodes.Status200OK)]
    [SwaggerResponse(StatusCodes.Status200OK, "True if the username exists, false otherwise", typeof(bool))]
    [SwaggerOperation(Summary = "Checks if a username is already taken")]
    public virtual async Task<ActionResult> UserNameAlreadyExist([FromBody]TUser user)
    {
        return Ok(await UserService.UserNameAlreadyUsedAsync(user, HttpContext.RequestAborted));
    }

    [HttpPost, Route("EmailIsAlreadyInUse")]
    [ProducesResponseType<bool>(StatusCodes.Status200OK)]
    [SwaggerResponse(StatusCodes.Status200OK, "True if the email is in use, false otherwise", typeof(bool))]
    [SwaggerOperation(Summary = "Checks if an email address is already associated with another user")]
    public virtual async Task<ActionResult> EmailIsAlreadyInUse([FromBody] TUser user)
    {
        return Ok(await UserService.EmailIsAlreadyInUseAsync(user.Email, user.Id, HttpContext.RequestAborted));
    }

    /// <summary>Whether the current caller may deactivate <paramref name="userId"/>.</summary>
    /// <remarks>
    /// Abstract rather than defaulting to <c>true</c>, for the same reason as the row-scope hooks of
    /// <see cref="Management.BaseUserEditionController{TUser, TUserForEdition}"/>: a permissive default
    /// fails silently. A host with no scope rule returns <c>true</c> explicitly.
    /// </remarks>
    protected abstract bool CanDeactivateUser(Guid userId);

    private ActionResult PasswordChanged(bool changed)
    {
        return changed ? NoContent() : NotFound();
    }
}
