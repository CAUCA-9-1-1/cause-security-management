using System;
using Cause.SecurityManagement.Core.Services.Passwords;
using Microsoft.Extensions.Options;

namespace Cause.SecurityManagement.Tests.TestHosting;

internal static class TestPasswordRules
{
    public const string CompliantPassword = "Valid-Passw0rd-1";

    public static IPasswordRuleValidator Create(Action<PasswordRuleOptions> configure = null)
    {
        var options = new PasswordRuleOptions();
        configure?.Invoke(options);
        return new PasswordRuleValidator(Options.Create(options));
    }
}
