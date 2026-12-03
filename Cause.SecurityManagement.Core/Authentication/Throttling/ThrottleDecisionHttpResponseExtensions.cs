using System;
using System.Globalization;
using Microsoft.AspNetCore.Http;

namespace Cause.SecurityManagement.Core.Authentication.Throttling;

/// <summary>Writes the answer of a refused <see cref="ThrottleDecision"/> on an HTTP response.</summary>
public static class ThrottleDecisionHttpResponseExtensions
{
    /// <summary>
    /// Sets the <c>Retry-After</c> header to the wait of <paramref name="decision"/>, in whole seconds rounded up,
    /// at least 1. Works for MVC (<c>Response</c>) and minimal API or Wolverine (<c>httpContext.Response</c>) endpoints;
    /// the caller still sets the 429 status code.
    /// </summary>
    /// <param name="response">The response to write to.</param>
    /// <param name="decision">The refused decision.</param>
    public static void SetRetryAfter(this HttpResponse response, ThrottleDecision decision)
    {
        ArgumentNullException.ThrowIfNull(response);
        var seconds = Math.Max(1, (long)Math.Ceiling(decision.RetryAfter.TotalSeconds));
        response.Headers.RetryAfter = seconds.ToString(CultureInfo.InvariantCulture);
    }
}
