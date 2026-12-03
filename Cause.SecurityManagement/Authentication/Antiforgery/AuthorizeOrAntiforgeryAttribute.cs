using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Mvc;
using System.IdentityModel.Tokens.Jwt;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using System.Security.Claims;

namespace Cause.SecurityManagement.Authentication.Antiforgery;

/// <summary>
/// Action filter that lets a request reach the action only when it comes from the development environment,
/// from a mobile client, from an authenticated session or when it carries a valid antiforgery token.
/// The decision is made before the action runs; a refused request answers 401 and the action is never invoked.
/// </summary>
/// <remarks>
/// This filter protects against cross-site requests. It is not an access control mechanism.
/// </remarks>
[AttributeUsage(AttributeTargets.Method|AttributeTargets.Class)]
public class AuthorizeOrAntiforgeryAttribute : BaseAntiforgery
{
    /// <inheritdoc />
    public override async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        if (await IsRequestAllowedAsync(context))
        {
            await next();
            return;
        }

        var logger = context.HttpContext.RequestServices.GetService<ILogger<AuthorizeOrAntiforgeryAttribute>>()
                     ?? NullLogger<AuthorizeOrAntiforgeryAttribute>.Instance;
        logger.LogInformation(
            "Request to {Path} refused: no authenticated session and no valid antiforgery token.",
            context.HttpContext.Request.Path.ToString());

        context.Result = new UnauthorizedResult();
    }

    private static async Task<bool> IsRequestAllowedAsync(ActionExecutingContext context)
    {
        return IsDev(context)
               || RequestIsFromMobile(context.HttpContext.Request)
               || await IsAuthorize(context)
               || await HasAntiforgery(context);
    }

    private static async Task<bool> HasAntiforgery(ActionExecutingContext filterContext)
    {
        var antiforgery = filterContext.HttpContext.RequestServices.GetRequiredService<IAntiforgery>();

        try
        {
            await antiforgery.ValidateRequestAsync(filterContext.HttpContext);
            return true;
        }
        catch (AntiforgeryValidationException)
        {
            return false;
        }
    }

    private static async Task<bool> IsAuthorize(ActionExecutingContext filterContext)
    {
        var authResult = await filterContext.HttpContext.AuthenticateAsync();
        if (!authResult.Succeeded)
            return false;

        var user = authResult.Principal;
        return user.HasClaim(c => c.Type == JwtRegisteredClaimNames.Sid)
               || user.HasClaim(c => c.Type == ClaimTypes.Sid);
    }

    private static bool IsDev(ActionExecutingContext filterContext)
    {
        var env = filterContext.HttpContext.RequestServices.GetService<IWebHostEnvironment>();
        return env!.IsDevelopment();
    }
}
