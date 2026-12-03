using Microsoft.Extensions.Options;
using System;
using System.Collections.Generic;

namespace Cause.SecurityManagement.Core.Services.Passwords;

/// <summary>
/// Default <see cref="IPasswordRuleValidator"/>. Letters and digits are the ASCII ones, so that the result is the same as
/// in the front-end password field.
/// </summary>
/// <param name="options">The rules.</param>
public class PasswordRuleValidator(IOptions<PasswordRuleOptions> options) : IPasswordRuleValidator
{
    private readonly PasswordRuleOptions rules = options.Value;

    /// <inheritdoc />
    public IReadOnlyList<PasswordRule> GetUnmetRules(string password)
    {
        var unmet = new List<PasswordRule>();
        if (!rules.IsEnabled)
            return unmet;

        password ??= string.Empty;
        if (password.Length < rules.MinimumLength)
            unmet.Add(PasswordRule.MinimumLength);
        if (rules.RequireDigit && !HasAny(password, static character => character is >= '0' and <= '9'))
            unmet.Add(PasswordRule.Digit);
        if (rules.RequireLowercase && !HasAny(password, static character => character is >= 'a' and <= 'z'))
            unmet.Add(PasswordRule.Lowercase);
        if (rules.RequireUppercase && !HasAny(password, static character => character is >= 'A' and <= 'Z'))
            unmet.Add(PasswordRule.Uppercase);
        if (rules.RequireSpecialCharacter && password.AsSpan().IndexOfAny(rules.SpecialCharacters) < 0)
            unmet.Add(PasswordRule.SpecialCharacter);
        return unmet;
    }

    private static bool HasAny(string password, Func<char, bool> predicate)
    {
        foreach (var character in password)
        {
            if (predicate(character))
                return true;
        }
        return false;
    }
}
