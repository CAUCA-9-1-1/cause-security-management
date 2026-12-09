using Cause.SecurityManagement.Core.Services.Passwords;
using Microsoft.AspNetCore.Mvc;

namespace Cause.SecurityManagement.Controllers;

internal static class PasswordRuleResponseExtensions
{
    public static IReadOnlyList<PasswordRule> GetUnmetPasswordRules(this HttpContext httpContext, string? password)
    {
        return httpContext.RequestServices.GetRequiredService<IPasswordRuleValidator>().GetUnmetRules(password!);
    }

    public static void AddPasswordRuleErrors(this ControllerBase controller, string field, IReadOnlyList<PasswordRule> unmetRules)
    {
        foreach (var key in PasswordRuleTranslationKeys.GetKeys(unmetRules))
            controller.ModelState.AddModelError(field, key);
    }

    public static ActionResult PasswordRulesNotMet(this ControllerBase controller, string field, IReadOnlyList<PasswordRule> unmetRules)
    {
        controller.AddPasswordRuleErrors(field, unmetRules);
        return controller.ValidationProblem(controller.ModelState);
    }
}
