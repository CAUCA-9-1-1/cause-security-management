using System;

namespace Cause.SecurityManagement.Core.Services.Passwords;

/// <summary>
/// Helpers over <see cref="IPasswordRuleValidator"/> for code that writes a new password.
/// </summary>
public static class PasswordRuleValidatorExtensions
{
    /// <summary>
    /// Throws when a new password does not meet the configured rules.
    /// </summary>
    /// <param name="validator">The validator.</param>
    /// <param name="password">The clear new password.</param>
    /// <exception cref="PasswordRulesNotMetException">The password breaks at least one rule.</exception>
    public static void EnsurePasswordMeetsRules(this IPasswordRuleValidator validator, string password)
    {
        ArgumentNullException.ThrowIfNull(validator);
        var unmetRules = validator.GetUnmetRules(password);
        if (unmetRules.Count > 0)
            throw new PasswordRulesNotMetException(unmetRules);
    }
}
