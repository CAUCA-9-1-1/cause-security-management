using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Security.Claims;
using Cause.SecurityManagement.Core.Authentication.Throttling;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Cause.SecurityManagement.Wolverine.Tests.Features.Authentication;

internal static class ThrottledHttpContext
{
    public static readonly IPAddress SomeClientAddress = IPAddress.Parse("192.0.2.10");

    public static DefaultHttpContext Create(AuthenticationRequestThrottle throttle, IPAddress? clientAddress = null, Guid? userId = null)
    {
        var httpContext = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().AddSingleton(throttle).BuildServiceProvider(),
        };
        httpContext.Connection.RemoteIpAddress = clientAddress ?? SomeClientAddress;
        if (userId.HasValue)
            httpContext.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(JwtRegisteredClaimNames.Sid, userId.Value.ToString())], "Test"));
        return httpContext;
    }

    public static DefaultHttpContext Create() => Create(new AuthenticationRequestThrottle());
}
