using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Core.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using System.Text.Json;
using System.Text;
using Cause.SecurityManagement.Core.Authentication.MultiFactor;
using Cause.SecurityManagement.Core.Authentication.Throttling;
using Cause.SecurityManagement.Models.ValidationCode;
using Microsoft.IdentityModel.Tokens;
using Swashbuckle.AspNetCore.Annotations;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Services.Passwords;

namespace Cause.SecurityManagement.Controllers;

public abstract class BaseAuthenticationController(
    IEntityAuthenticator authenticator,
    IEntityTokenRefresher tokenRefresher,
    ILogger<AuthenticationController> logger) : Controller
{
    protected readonly ILogger<AuthenticationController> Logger = logger;
    private static readonly JsonSerializerOptions SerializationOptions = new() { PropertyNameCaseInsensitive = true };

    [Route("[Action]"), HttpPost, AllowAnonymous]
    [ProducesResponseType<LoginResult>(StatusCodes.Status200OK)]
    [SwaggerResponse(StatusCodes.Status200OK, "The login result with tokens", typeof(LoginResult))]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status429TooManyRequests)]
    [SwaggerResponse(StatusCodes.Status401Unauthorized, "Unauthorized")]
    [SwaggerResponse(StatusCodes.Status429TooManyRequests, "Too many login attempts for this user name; retry after the number of seconds given by the Retry-After header")]
    [ProducesResponseType(StatusCodes.Status503ServiceUnavailable)]
    [SwaggerResponse(StatusCodes.Status503ServiceUnavailable, "The server could not check the password in time because too many password checks are running; retry after the number of seconds given by the Retry-After header")]
    [SwaggerOperation(
        Summary = "Authenticates a user and returns a login result with tokens",
        Description = "After 5 failed logins within 15 minutes for a user name, the next attempt for that user name is accepted after 30 seconds, and each further failure doubles the wait (1, 2, 4 minutes) up to 5 minutes; other attempts get 429 with a Retry-After header giving the seconds until the next accepted attempt. A successful login, or 15 minutes without a failure, ends the slowdown. If the user name fails again within one hour after a slowdown ended, only one attempt is accepted before the slowdown resumes at the last interval reached. User names are compared on their letters and digits only, without case or accents. When the host enables the lock by client address, 5 failed logins within 15 minutes for the same user name and client address also refuse that pair for 15 minutes.")]
    public async Task<ActionResult<LoginResult>> Logon([FromHeader(Name = "auth")] string? authorizationHeader, [FromBody] LoginInformations? loginInformations = null)
    {
        var login = GetLoginFromHeader(authorizationHeader) ?? loginInformations;
        if (login is null)
            return Unauthorized();
        return await Logon(login);
    }

    private static LoginInformations? GetLoginFromHeader(string? authorizationHeader)
    {
        if (string.IsNullOrWhiteSpace(authorizationHeader))
            return null;
        var decodedHeader = Uri.UnescapeDataString(Encoding.Default.GetString(Convert.FromBase64String(authorizationHeader)));
        return JsonSerializer.Deserialize<LoginInformations>(decodedHeader, SerializationOptions);
    }

    private async Task<ActionResult<LoginResult>> Logon(LoginInformations login)
    {
        var throttle = HttpContext.GetAuthenticationRequestThrottle();
        var clientAddress = HttpContext.GetLogonClientAddress(throttle);
        var decision = throttle.TryBeginLogon(login.UserName, clientAddress);
        if (!decision.IsAllowed)
            return TooManyRequests(decision);

        LoginResult? result;
        try
        {
            result = await authenticator.LoginAsync(login.UserName, login.Password, HttpContext.RequestAborted);
        }
        catch (PasswordHashingBusyException)
        {
            throttle.ReleaseLogonAttempt(login.UserName, clientAddress, decision);
            return this.PasswordHashingBusy();
        }
        catch
        {
            throttle.ReleaseLogonAttempt(login.UserName, clientAddress, decision);
            throw;
        }

        if (result is null)
        {
            throttle.RecordFailedLogon(login.UserName, clientAddress);
            return Unauthorized();
        }

        throttle.RecordSuccessfulLogon(login.UserName, clientAddress);
        return result;
    }

    private StatusCodeResult TooManyRequests(ThrottleDecision decision)
    {
        Response.SetRetryAfter(decision);
        return StatusCode(StatusCodes.Status429TooManyRequests);
    }

    [Route("validationCode"), HttpGet, Authorize(Roles = SecurityRoles.UserLoginWithMultiFactor)]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status429TooManyRequests)]
    [SwaggerResponse(StatusCodes.Status200OK, "Validation code sent successfully")]
    [SwaggerResponse(StatusCodes.Status401Unauthorized, "Unauthorized")]
    [SwaggerResponse(StatusCodes.Status429TooManyRequests, "Too many codes requested for this user; the Retry-After header gives the delay in seconds")]
    [SwaggerOperation(
        Summary = "Sends a new validation code for multi-factor authentication via the specified communication type",
        Description = "Requires one of the following roles: UserLoginWithMultiFactor. A user can request 2 new codes within 10 minutes; further requests get 429.")]
    public async Task<ActionResult> SendNewCodeAsync([FromQuery] ValidationCodeCommunicationType communicationType = ValidationCodeCommunicationType.Sms)
    {
        var decision = HttpContext.GetAuthenticationRequestThrottle().TryResendValidationCode(HttpContext.GetThrottledUserId());
        if (!decision.IsAllowed)
            return TooManyRequests(decision);

        try
        {
            await authenticator.SendNewCodeAsync(communicationType, HttpContext.RequestAborted);
            return Ok();
        }
        catch (UserValidationCodeNotFoundException)
        {
            return Unauthorized();
        }
    }

    [Route("ValidationCode"), HttpPost, Authorize(Roles = SecurityRoles.UserLoginWithMultiFactor)]
    [ProducesResponseType<LoginResult>(StatusCodes.Status200OK)]
    [SwaggerResponse(StatusCodes.Status200OK, "The login result with tokens", typeof(LoginResult))]
    [SwaggerResponse(StatusCodes.Status400BadRequest, "Invalid validation code")]
    [SwaggerOperation(
        Summary = "Verifies the multi-factor authentication code provided by the user",
        Description = "Requires one of the following roles: UserLoginWithMultiFactor. A code is deleted after 5 failed attempts, and after 10 failed attempts within one hour the user's codes of that type are refused until the hour has passed.")]
    public async Task<ActionResult<LoginResult>> VerifyCode([FromBody] ValidationInformation validationInformation)
    {
        try
        {
            return await authenticator.ValidateMultiFactorCodeAsync(validationInformation, HttpContext.RequestAborted);
        }
        catch (InvalidValidationCodeException exception)
        {
            return BadRequest(new { ErrorMessage = exception.Message });
        }
    }

    [HttpPost, Route("State")]
    [ProducesResponseType<bool>(StatusCodes.Status200OK)]
    [SwaggerResponse(StatusCodes.Status200OK, "True if the refresh token is valid, false otherwise", typeof(bool))]
    [SwaggerOperation(Summary = "Checks if the provided refresh token corresponds to a logged-in session")]
    public async Task<bool> GetAuthenticationState([FromBody] AuthenticationStateRequest requestBody)
    {
        return await authenticator.IsLoggedInAsync(requestBody.RefreshToken, HttpContext.RequestAborted);
    }

    [Route("Refresh"), HttpPost, AllowAnonymous]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [SwaggerResponse(StatusCodes.Status200OK, "The new access token and refresh token")]
    [SwaggerResponse(StatusCodes.Status401Unauthorized, "Unauthorized")]
    [SwaggerOperation(
        Summary = "Refreshes the user's access token using a valid refresh token",
        Description = "The refresh token does not change. Answers 401 with the Token-Invalid header when the session is unknown or was ended, when the user is unknown or inactive, must reset the password, or no longer holds the permission required to log in, or when the session has a temporary role (password setup, recovery, multi-factor validation or user creation). Answers 401 with the Refresh-Token-Expired header when the session expired.")]
    public async Task<ActionResult> GetNewAccessTokenAsync([FromBody] TokenRefreshResult tokens)
    {
        try
        {
            var newAccessToken = await tokenRefresher.GetNewAccessTokenAsync(tokens.AccessToken, tokens.RefreshToken, HttpContext.RequestAborted);
            return Ok(new { AccessToken = newAccessToken, tokens.RefreshToken });
        }
        catch (InvalidTokenException exception)
        {
            Logger.LogWarning(exception, "Could not refresh user's access token. Refresh token fingerprint: {RefreshTokenFingerprint}.", TokenFingerprint.Of(tokens.RefreshToken));
            HttpContext.Response.Headers.Append("Token-Invalid", "true");
        }
        catch (SecurityTokenExpiredException exception)
        {
            HttpContext.Response.Headers.Append("Refresh-Token-Expired", "true");
            Logger.LogWarning(exception, "Could not refresh user's access token - SecurityTokenExpiredException. Refresh token fingerprint: {RefreshTokenFingerprint}.", TokenFingerprint.Of(tokens.RefreshToken));
        }
        catch (SecurityTokenException exception)
        {
            HttpContext.Response.Headers.Append("Token-Invalid", "true");
            Logger.LogWarning(exception, "Could not refresh user's access token - SecurityTokenException. Refresh token fingerprint: {RefreshTokenFingerprint}.", TokenFingerprint.Of(tokens.RefreshToken));
        }
        catch (InvalidTokenUserException exception)
        {
            HttpContext.Response.Headers.Append("Token-Invalid", "true");
            Logger.LogWarning(exception, "Could not refresh user's access token - InvalidTokenUserException. User id: {UserId}. Refresh token fingerprint: {RefreshTokenFingerprint}.", exception.UserId, TokenFingerprint.Of(tokens.RefreshToken));
        }

        return Unauthorized();
    }

    [HttpPost, Route("RecoverAccount"), AllowAnonymous]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status429TooManyRequests)]
    [SwaggerOperation(
        Summary = "Recover account",
        Description = "Answers 204 whether or not the account exists. The same user name or email can be submitted 2 times within 10 minutes; further requests get 429, also for an unknown account.")]
    [SwaggerResponse(StatusCodes.Status204NoContent, "Recovery email has perharps been sent")]
    [SwaggerResponse(StatusCodes.Status429TooManyRequests, "Too many recovery requests for this user name or email; the Retry-After header gives the delay in seconds")]
    public async Task<ActionResult> RecoverAccountAsync([FromBody] AccountRecoveryRequest request)
    {
        var decision = HttpContext.GetAuthenticationRequestThrottle().TryStartAccountRecovery(request?.Email);
        if (!decision.IsAllowed)
            return TooManyRequests(decision);
        if (string.IsNullOrWhiteSpace(request?.Email))
            return NoContent();

        await authenticator.RecoverAccountAsync(request.Email, HttpContext.RequestAborted);
        return NoContent();
    }

    [HttpPost, Route("RecoverAccountValidation"), AllowAnonymous]
    [ProducesResponseType<LoginResult>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status429TooManyRequests)]
    [SwaggerOperation(
        Summary = "Validate account recovery",
        Description = "The same user name or email can be submitted 10 times within 10 minutes; further requests get 429. A recovery code is deleted after 5 failed attempts.")]
    [SwaggerResponse(StatusCodes.Status200OK, "Account validated", type: typeof(LoginResult))]
    [SwaggerResponse(StatusCodes.Status400BadRequest, "Invalid code")]
    [SwaggerResponse(StatusCodes.Status429TooManyRequests, "Too many validation attempts for this user name or email; the Retry-After header gives the delay in seconds")]
    public async Task<ActionResult> ValidateRecoverAccount([FromBody] AccountRecoveryValidationRequest request)
    {
        var throttle = HttpContext.GetAuthenticationRequestThrottle();
        var decision = throttle.TryValidateAccountRecovery(request?.Email);
        if (!decision.IsAllowed)
            return TooManyRequests(decision);
        if (string.IsNullOrWhiteSpace(request?.Email))
            return BadRequest();

        var result = await authenticator.ValidateAccountRecoveryAsync(request.Email, request.ValidationCode, HttpContext.RequestAborted);
        if (result is null)
        {
            throttle.RecordFailedAccountRecoveryValidation();
            return BadRequest();
        }
        return Ok(result);
    }

    [HttpPost, Route("PasswordSetup"), AuthorizeByRoles(SecurityRoles.UserPasswordSetup, SecurityRoles.UserRecovery)]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [SwaggerOperation(
        Summary = "Sets the password of a user who must choose a new one or who is recovering the account",
        Description = "Requires one of the following roles: UserPasswordSetup, UserRecovery. The token is single-use: it must still be stored for the caller, and it is deleted when the password is changed. A logged-in user changes the password with the user management password endpoint instead, which requires the current password unless the host disabled that validation. The new password cannot be blank and must meet the password rules (by default at least 13 characters with a digit, a lower-case letter, an upper-case letter and a special character; a host can relax or disable them); it is checked before the token is used, so a refused password leaves the token usable. The 400 for a password that breaks the rules is a ValidationProblemDetails whose NewPassword errors are the translation keys of every unmet rule. On success all of the user's refresh tokens are revoked and the user is notified by email when an email sender is registered.")]
    [SwaggerResponse(StatusCodes.Status204NoContent, "Password has been set")]
    [SwaggerResponse(StatusCodes.Status400BadRequest, "The new password is missing or blank, or it does not meet the password rules; in that case the errors list the translation key of every unmet rule", typeof(ValidationProblemDetails))]
    [SwaggerResponse(StatusCodes.Status401Unauthorized, "Unauthorized, the token was already used or revoked, or the user of the token is unknown or inactive")]
    [SwaggerResponse(StatusCodes.Status403Forbidden, "The caller does not hold the UserPasswordSetup or UserRecovery role")]
    [ProducesResponseType(StatusCodes.Status503ServiceUnavailable)]
    [SwaggerResponse(StatusCodes.Status503ServiceUnavailable, "The server could not hash the new password in time because too many password hashes are running; the token was already used, so the user must restart the password setup or recovery. The Retry-After header gives the seconds to wait")]
    public async Task<ActionResult> UpdatePassword([FromBody] PasswordChangeRequest request, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(request?.NewPassword))
            return BadRequest("The new password is required.");

        var unmetRules = HttpContext.GetUnmetPasswordRules(request.NewPassword);
        if (unmetRules.Count > 0)
            return this.PasswordRulesNotMet(nameof(PasswordChangeRequest.NewPassword), unmetRules);

        if (!await HttpContext.TryConsumePresentedTemporaryTokenAsync(cancellationToken).ConfigureAwait(false))
            return Unauthorized();

        try
        {
            return await authenticator.ChangePasswordAsync(request.NewPassword, cancellationToken).ConfigureAwait(false) ? NoContent() : Unauthorized();
        }
        catch (PasswordHashingBusyException)
        {
            return this.PasswordHashingBusy();
        }
    }

    [HttpPost, Route("Logout"), AuthorizeByRoles(SecurityRoles.User, SecurityRoles.UserLoginWithMultiFactor, SecurityRoles.UserPasswordSetup, SecurityRoles.UserRecovery)]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [SwaggerOperation(
        Summary = "Ends the caller's current session",
        Description = "Requires one of the following roles: RegularUser, UserLoginWithMultiFactor, UserPasswordSetup, UserRecovery. Deletes the caller's session whose access token is the bearer token of the request; the optional body refreshToken also ends the session it belongs to, for example when another tab refreshed the access token. The refresh token of the ended session can no longer be used. The access token stays valid until it expires (15 minutes by default). Answers 204 also when no session matched, for example when the session had already ended.")]
    [SwaggerResponse(StatusCodes.Status204NoContent, "The session has ended, or no session matched")]
    [SwaggerResponse(StatusCodes.Status401Unauthorized, "Unauthorized")]
    [SwaggerResponse(StatusCodes.Status403Forbidden, "The caller does not hold the RegularUser, UserLoginWithMultiFactor, UserPasswordSetup or UserRecovery role")]
    public async Task<ActionResult> Logout([FromBody(EmptyBodyBehavior = EmptyBodyBehavior.Allow)] LogoutRequest? request, CancellationToken cancellationToken = default)
    {
        var callerId = HttpContext.RequestServices.GetRequiredService<ICurrentUserService>().GetUserId();
        await tokenRefresher.EndSessionAsync(callerId, HttpContext.ReadBearerToken(), request?.RefreshToken, cancellationToken).ConfigureAwait(false);
        return NoContent();
    }
}