using System.Globalization;
using Microsoft.AspNetCore.Http;

namespace Cause.SecurityManagement.Core.Services.Passwords;

internal static class PasswordHashingBusyHttpExtensions
{
    internal static void SetPasswordHashingBusyRetryAfter(this HttpResponse response)
    {
        response.Headers.RetryAfter = PasswordHashingBusyException.RetryAfterSeconds.ToString(CultureInfo.InvariantCulture);
    }

    internal static IResult PasswordHashingBusy(this HttpContext httpContext)
    {
        httpContext.Response.SetPasswordHashingBusyRetryAfter();
        return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
    }
}
