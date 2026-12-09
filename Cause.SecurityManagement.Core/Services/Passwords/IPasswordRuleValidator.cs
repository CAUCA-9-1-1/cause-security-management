using System.Collections.Generic;

namespace Cause.SecurityManagement.Core.Services.Passwords;

/// <summary>
/// Checks a new password against the configured <see cref="PasswordRuleOptions"/>.
/// </summary>
public interface IPasswordRuleValidator
{
    /// <summary>
    /// Lists the rules that a password does not meet.
    /// </summary>
    /// <param name="password">The clear password; <c>null</c> is treated as empty.</param>
    /// <returns>The unmet rules, in the order of <see cref="PasswordRule"/>; empty when the rules are disabled.</returns>
    IReadOnlyList<PasswordRule> GetUnmetRules(string password);
}
