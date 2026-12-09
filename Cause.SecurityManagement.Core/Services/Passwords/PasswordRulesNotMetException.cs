using System;
using System.Collections.Generic;

namespace Cause.SecurityManagement.Core.Services.Passwords;

/// <summary>
/// Thrown when a new password does not meet the configured rules.
/// </summary>
public class PasswordRulesNotMetException : Exception
{
    /// <summary>
    /// Creates the exception.
    /// </summary>
    /// <param name="unmetRules">The rules that the password does not meet.</param>
    public PasswordRulesNotMetException(IReadOnlyList<PasswordRule> unmetRules)
        : base("The password does not meet the password rules.")
    {
        UnmetRules = unmetRules;
    }

    /// <summary>The rules that the password does not meet.</summary>
    public IReadOnlyList<PasswordRule> UnmetRules { get; }
}
