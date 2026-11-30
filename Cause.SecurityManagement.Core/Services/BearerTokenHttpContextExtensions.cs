using System;
using Microsoft.AspNetCore.Http;

namespace Cause.SecurityManagement.Core.Services;

public static class BearerTokenHttpContextExtensions
{
    private const string BearerPrefix = "Bearer ";

    public static string ReadBearerToken(this HttpContext httpContext)
    {
        var header = httpContext.Request.Headers.Authorization.ToString();
        if (!header.StartsWith(BearerPrefix, StringComparison.OrdinalIgnoreCase))
            return null;

        var token = header.Substring(BearerPrefix.Length).Trim();
        return token.Length == 0 ? null : token;
    }
}
