namespace Cause.SecurityManagement.Core.Services.Passwords;

/// <summary>
/// A rule that a new password can break.
/// </summary>
public enum PasswordRule
{
    /// <summary>The password is shorter than <see cref="PasswordRuleOptions.MinimumLength"/>.</summary>
    MinimumLength,

    /// <summary>The password has no digit from 0 to 9.</summary>
    Digit,

    /// <summary>The password has no lower-case letter from a to z.</summary>
    Lowercase,

    /// <summary>The password has no upper-case letter from A to Z.</summary>
    Uppercase,

    /// <summary>The password has no character from <see cref="PasswordRuleOptions.SpecialCharacters"/>.</summary>
    SpecialCharacter
}
