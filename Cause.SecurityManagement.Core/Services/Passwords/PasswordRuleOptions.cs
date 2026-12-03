namespace Cause.SecurityManagement.Core.Services.Passwords;

/// <summary>
/// The rules that a new password must meet. The defaults are the rules of the Cauca password selection field.
/// Existing passwords are never checked against them.
/// </summary>
public class PasswordRuleOptions
{
    /// <summary>Whether the rules are checked at all.</summary>
    public bool IsEnabled { get; set; } = true;

    /// <summary>The minimum number of UTF-16 characters.</summary>
    public int MinimumLength { get; set; } = 13;

    /// <summary>Whether a digit from 0 to 9 is required.</summary>
    public bool RequireDigit { get; set; } = true;

    /// <summary>Whether a lower-case letter from a to z is required.</summary>
    public bool RequireLowercase { get; set; } = true;

    /// <summary>Whether an upper-case letter from A to Z is required.</summary>
    public bool RequireUppercase { get; set; } = true;

    /// <summary>Whether a character from <see cref="SpecialCharacters"/> is required.</summary>
    public bool RequireSpecialCharacter { get; set; } = true;

    /// <summary>The characters that count as special.</summary>
    public string SpecialCharacters { get; set; } = "!@#$%^&*()_+-=[]{};':\"\\|,.<>/?";
}
