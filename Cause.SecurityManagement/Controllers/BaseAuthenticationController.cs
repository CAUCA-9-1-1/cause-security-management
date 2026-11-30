using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Core.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using System.Text.Json;
using System.Text;
using Cause.SecurityManagement.Core.Authentication.MultiFactor;
using Cause.SecurityManagement.Models.ValidationCode;
using Microsoft.IdentityModel.Tokens;
using Swashbuckle.AspNetCore.Annotations;
using Cause.SecurityManagement.Core;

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
    [SwaggerResponse(StatusCodes.Status401Unauthorized, "Unauthorized")]
    [SwaggerOperation(Summary = "Authenticates a user and returns a login result with tokens")]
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
        var result = await authenticator.LoginAsync(login.UserName, login.Password);
        return result is null ? Unauthorized() : result;
    }

    [Route("validationCode"), HttpGet, Authorize(Roles = SecurityRoles.UserLoginWithMultiFactor)]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [SwaggerResponse(StatusCodes.Status200OK, "Validation code sent successfully")]
    [SwaggerResponse(StatusCodes.Status401Unauthorized, "Unauthorized")]
    [SwaggerOperation(
        Summary = "Sends a new validation code for multi-factor authentication via the specified communication type",
        Description = "Requires one of the following roles: UserLoginWithMultiFactor")]
    public async Task<ActionResult> SendNewCodeAsync([FromQuery] ValidationCodeCommunicationType communicationType = ValidationCodeCommunicationType.Sms)
    {
        try
        {
            await authenticator.SendNewCodeAsync(communicationType);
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
        Description = "Requires one of the following roles: UserLoginWithMultiFactor")]
    public async Task<ActionResult<LoginResult>> VerifyCode([FromBody] ValidationInformation validationInformation)
    {
        try
        {
            return await authenticator.ValidateMultiFactorCodeAsync(validationInformation);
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
    public bool GetAuthenticationState([FromBody] AuthenticationStateRequest requestBody)
    {
        return authenticator.IsLoggedIn(requestBody.RefreshToken);
    }

    [Route("Refresh"), HttpPost, AllowAnonymous]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [SwaggerResponse(StatusCodes.Status200OK, "The new access token and refresh token")]
    [SwaggerResponse(StatusCodes.Status401Unauthorized, "Unauthorized")]
    [SwaggerOperation(Summary = "Refreshes the user's access token using a valid refresh token")]
    public async Task<ActionResult> GetNewAccessTokenAsync([FromBody] TokenRefreshResult tokens)
    {
        try
        {
            var newAccessToken = await tokenRefresher.GetNewAccessTokenAsync(tokens.AccessToken, tokens.RefreshToken);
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
    [SwaggerOperation(Summary = "Recover account")]
    [SwaggerResponse(StatusCodes.Status204NoContent, "Recovery email has perharps been sent")]
    public async Task<ActionResult> RecoverAccountAsync([FromBody] AccountRecoveryRequest request)
    {
        await authenticator.RecoverAccountAsync(request.Email);
        return NoContent();
    }

    [HttpPost, Route("RecoverAccountValidation"), AllowAnonymous]
    [ProducesResponseType<LoginResult>(StatusCodes.Status200OK)]
    [SwaggerOperation(Summary = "Validate account recovery")]
    [SwaggerResponse(StatusCodes.Status200OK, "Account validated", type: typeof(LoginResult))]
    [SwaggerResponse(StatusCodes.Status400BadRequest, "Invalid code")]
    public async Task<ActionResult> ValidateRecoverAccount([FromBody] AccountRecoveryValidationRequest request)
    {
        var result = await authenticator.ValidateAccountRecoveryAsync(request.Email, request.ValidationCode);
        return result is null ? BadRequest() : Ok(result);
    }

    [HttpPost, Route("PasswordSetup"), AuthorizeByRoles(SecurityRoles.UserPasswordSetup, SecurityRoles.UserRecovery)]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [SwaggerOperation(
        Summary = "Sets the password of a user who must choose a new one or who is recovering the account",
        Description = "Requires one of the following roles: UserPasswordSetup, UserRecovery. The token is single-use: it must still be stored for the caller, and it is deleted when the password is changed. A logged-in user changes the password with the user management password endpoint instead, which requires the current password unless the host disabled that validation. The new password cannot be blank. On success all of the user's refresh tokens are revoked and the user is notified by email when an email sender is registered.")]
    [SwaggerResponse(StatusCodes.Status204NoContent, "Password has been set")]
    [SwaggerResponse(StatusCodes.Status400BadRequest, "The new password is missing or blank")]
    [SwaggerResponse(StatusCodes.Status401Unauthorized, "Unauthorized, the token was already used or revoked, or the user of the token is unknown or inactive")]
    [SwaggerResponse(StatusCodes.Status403Forbidden, "The caller does not hold the UserPasswordSetup or UserRecovery role")]
    public async Task<ActionResult> UpdatePassword([FromBody] PasswordChangeRequest request, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(request?.NewPassword))
            return BadRequest("The new password is required.");

        if (!await HttpContext.TryConsumePresentedTemporaryTokenAsync(cancellationToken).ConfigureAwait(false))
            return Unauthorized();

        return await authenticator.ChangePasswordAsync(request.NewPassword, cancellationToken).ConfigureAwait(false) ? NoContent() : Unauthorized();
    }
}