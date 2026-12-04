using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Core.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;
using Wolverine.Http;

namespace Cause.SecurityManagement.Wolverine.ExternalSystem;

public class ExternalSystemRefreshEndpoint
{
    [WolverinePost("/api/ExternalSystemAuthentication/Refresh")]
    [AllowAnonymous]
    public static Task<IResult> HandleAsync(TokenRefreshResult body, HttpContext httpContext, IExternalSystemAuthenticationService svc, ILogger<ExternalSystemRefreshEndpoint> logger, CancellationToken cancellationToken)
        => RefreshAsync(body, httpContext, svc, logger, cancellationToken);

    [WolverinePost("/api/Authentication/RefreshForExternalSystem")]
    [AllowAnonymous]
    public static Task<IResult> HandleLegacyAsync(TokenRefreshResult body, HttpContext httpContext, IExternalSystemAuthenticationService svc, ILogger<ExternalSystemRefreshEndpoint> logger, CancellationToken cancellationToken)
        => RefreshAsync(body, httpContext, svc, logger, cancellationToken);

    private static async Task<IResult> RefreshAsync(TokenRefreshResult body, HttpContext httpContext, IExternalSystemAuthenticationService svc, ILogger<ExternalSystemRefreshEndpoint> logger, CancellationToken cancellationToken)
    {
        try
        {
            var newAccessToken = await svc.RefreshAccessTokenAsync(body.AccessToken, body.RefreshToken, cancellationToken);
            return Results.Ok(new { AccessToken = newAccessToken, body.RefreshToken });
        }
        catch (InvalidTokenException exception)
        {
            logger.LogWarning(exception, "Could not refresh external system's access token. Refresh token fingerprint: {RefreshTokenFingerprint}.", TokenFingerprint.Of(body.RefreshToken));
            httpContext.Response.Headers.Append("Token-Invalid", "true");
        }
        catch (InvalidTokenUserException exception)
        {
            logger.LogWarning(exception, "Could not refresh external system's access token - unknown or inactive external system, or session ended. External system id: {ExternalSystemId}.", exception.UserId);
            httpContext.Response.Headers.Append("Token-Invalid", "true");
        }
        catch (SecurityTokenExpiredException)
        {
            httpContext.Response.Headers.Append("Refresh-Token-Expired", "true");
        }
        catch (SecurityTokenException exception)
        {
            logger.LogWarning(exception, "Could not refresh external system's access token - SecurityTokenException. Refresh token fingerprint: {RefreshTokenFingerprint}.", TokenFingerprint.Of(body.RefreshToken));
            httpContext.Response.Headers.Append("Token-Invalid", "true");
        }

        return Results.Unauthorized();
    }
}
