using Cause.SecurityManagement.Core.Services.Passwords;
using Microsoft.AspNetCore.Mvc;

namespace Cause.SecurityManagement.Controllers;

internal static class PasswordHashingBusyResponseExtensions
{
    public static StatusCodeResult PasswordHashingBusy(this ControllerBase controller)
    {
        controller.Response.SetPasswordHashingBusyRetryAfter();
        return controller.StatusCode(StatusCodes.Status503ServiceUnavailable);
    }
}
