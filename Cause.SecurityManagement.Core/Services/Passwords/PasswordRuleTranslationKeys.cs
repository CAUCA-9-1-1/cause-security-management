using System;
using System.Collections.Generic;
using System.Linq;

namespace Cause.SecurityManagement.Core.Services.Passwords;

/// <summary>
/// The translation keys that the library answers for each <see cref="PasswordRule"/>.
/// </summary>
public static class PasswordRuleTranslationKeys
{
    /// <summary>
    /// Gets the translation key of a rule.
    /// </summary>
    /// <param name="rule">The rule.</param>
    /// <returns>The key, for example <c>password.minimumLength</c>.</returns>
    public static string GetKey(PasswordRule rule)
    {
        return rule switch
        {
            PasswordRule.MinimumLength => "password.minimumLength",
            PasswordRule.Digit => "password.digit",
            PasswordRule.Lowercase => "password.lowercase",
            PasswordRule.Uppercase => "password.uppercase",
            PasswordRule.SpecialCharacter => "password.specialCharacter",
            _ => throw new ArgumentOutOfRangeException(nameof(rule), rule, null)
        };
    }

    /// <summary>
    /// Gets the translation keys of several rules, in the same order.
    /// </summary>
    /// <param name="rules">The rules.</param>
    /// <returns>The keys.</returns>
    public static string[] GetKeys(IEnumerable<PasswordRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        return [.. rules.Select(GetKey)];
    }
}
