using System;
using System.Globalization;
using System.IdentityModel.Tokens.Jwt;
using System.Linq;
using System.Net;
using System.Threading;
using Cause.SecurityManagement.Core.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Cause.SecurityManagement.Core.Authentication.Throttling;

internal static class AuthenticationThrottlingHttpContextExtensions
{
    private const string ForwardedForHeader = "X-Forwarded-For";
    private static AuthenticationRequestThrottle defaultThrottle;

    public static AuthenticationRequestThrottle GetAuthenticationRequestThrottle(this HttpContext httpContext)
    {
        return httpContext.RequestServices?.GetService<AuthenticationRequestThrottle>()
            ?? LazyInitializer.EnsureInitialized(ref defaultThrottle, () => CreateDefaultThrottle(httpContext));
    }

    internal static void ResetDefaultThrottle()
    {
        Interlocked.Exchange(ref defaultThrottle, null)?.Dispose();
    }

    public static IPAddress GetLogonClientAddress(this HttpContext httpContext, AuthenticationRequestThrottle throttle)
    {
        var clientAddress = httpContext.Connection.RemoteIpAddress;
        throttle.ReportWhenForwardedHeadersAreNotProcessed(clientAddress, httpContext.Request.Headers.ContainsKey(ForwardedForHeader));
        return clientAddress;
    }

    public static Guid GetThrottledUserId(this HttpContext httpContext)
    {
        var currentUserService = httpContext.RequestServices?.GetService<ICurrentUserService>();
        if (currentUserService != null)
            return currentUserService.GetUserId();

        var sid = httpContext.User?.Claims.FirstOrDefault(claim => claim.Type == JwtRegisteredClaimNames.Sid)?.Value;
        return Guid.TryParse(sid, out var userId) ? userId : Guid.Empty;
    }

    public static void SetRetryAfter(this HttpResponse response, ThrottleDecision decision)
    {
        var seconds = Math.Max(1, (long)Math.Ceiling(decision.RetryAfter.TotalSeconds));
        response.Headers.RetryAfter = seconds.ToString(CultureInfo.InvariantCulture);
    }

    public static IResult TooManyRequests(this HttpContext httpContext, ThrottleDecision decision)
    {
        httpContext.Response.SetRetryAfter(decision);
        return Results.StatusCode(StatusCodes.Status429TooManyRequests);
    }

    private static AuthenticationRequestThrottle CreateDefaultThrottle(HttpContext httpContext)
    {
        var loggerFactory = httpContext.RequestServices?.GetService<ILoggerFactory>();
        return new AuthenticationRequestThrottle(TimeProvider.System, loggerFactory?.CreateLogger<AuthenticationRequestThrottle>());
    }
}
