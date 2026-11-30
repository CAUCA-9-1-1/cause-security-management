using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Services;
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
    public virtual ActionResult DeleteUser(Guid userId)
    {
        if (!CanDeactivateUser(userId))
            return StatusCode(StatusCodes.Status403Forbidden);

        if (UserService.DeactivateUser(userId))
            return NoContent();
        return NotFound();
    }

    [HttpPost, Route("password"), Authorize(Roles = SecurityRoles.UserAndUserRecovery)]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [SwaggerResponse(StatusCodes.Status204NoContent, "Password changed successfully")]
    [SwaggerResponse(StatusCodes.Status400BadRequest, "New password blank, password confirmation mismatch, or current password missing")]
    [SwaggerResponse(StatusCodes.Status401Unauthorized, "Unauthorized, or the UserRecovery token was already used or revoked")]
    [SwaggerResponse(StatusCodes.Status403Forbidden, "The caller is authenticated but holds neither the RegularUser nor the UserRecovery role")]
    [SwaggerResponse(StatusCodes.Status404NotFound, "User not found, or current password incorrect")]
    [SwaggerOperation(
        Summary = "Changes the password of the calling user",
        Description = "Requires one of the following roles: RegularUser, UserRecovery. The target user is the one identified by the caller's token; the Id in the body is ignored. The new password cannot be blank. On success the user's refresh tokens are revoked (a RegularUser keeps the session of the presented token) and the user is notified by email when an email sender is registered. A RegularUser must provide the current password unless the host disabled that validation; a UserRecovery caller does not, but its token is single-use.")]
    public virtual ActionResult ChangePassword([FromBody]UserPassword userPassword)
    {
        if (string.IsNullOrWhiteSpace(userPassword?.Password))
            return BadRequest("The new password is required.");

        if (userPassword.PasswordConfirmation != userPassword.Password)
            return BadRequest("Password confirmation is different from password.");

        var userId = HttpContext.RequestServices.GetRequiredService<ICurrentUserService>().GetUserId();
        var cancellationToken = HttpContext.RequestAborted;
        if (User.IsInRole(SecurityRoles.UserRecovery) && !User.IsInRole(SecurityRoles.User))
        {
            if (!HttpContext.TryConsumePresentedTemporaryTokenAsync(cancellationToken).GetAwaiter().GetResult())
                return Unauthorized();

            return PasswordChanged(UserService.ChangePasswordFromRecoveryAsync(userId, userPassword.Password, cancellationToken).GetAwaiter().GetResult());
        }

        if (SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange
            && string.IsNullOrEmpty(userPassword.CurrentPassword))
            return BadRequest("Current password is required.");

        return PasswordChanged(UserService.ChangeOwnPasswordAsync(userId, userPassword.Password, userPassword.CurrentPassword, HttpContext.ReadBearerToken(), cancellationToken).GetAwaiter().GetResult());
    }

    [HttpPost, Route("UserNameAlreadyExist")]
    [ProducesResponseType<bool>(StatusCodes.Status200OK)]
    [SwaggerResponse(StatusCodes.Status200OK, "True if the username exists, false otherwise", typeof(bool))]
    [SwaggerOperation(Summary = "Checks if a username is already taken")]
    public virtual ActionResult UserNameAlreadyExist([FromBody]TUser user)
    {
        return Ok(UserService.UserNameAlreadyUsed(user));
    }

    [HttpPost, Route("EmailIsAlreadyInUse")]
    [ProducesResponseType<bool>(StatusCodes.Status200OK)]
    [SwaggerResponse(StatusCodes.Status200OK, "True if the email is in use, false otherwise", typeof(bool))]
    [SwaggerOperation(Summary = "Checks if an email address is already associated with another user")]
    public virtual ActionResult EmailIsAlreadyInUse([FromBody] TUser user)
    {
        return Ok(UserService.EmailIsAlreadyInUse(user.Email, user.Id));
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
