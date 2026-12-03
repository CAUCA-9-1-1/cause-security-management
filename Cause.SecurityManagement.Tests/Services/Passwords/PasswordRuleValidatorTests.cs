using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Services.Passwords;
using Microsoft.Extensions.Options;
using NUnit.Framework;
using System;

namespace Cause.SecurityManagement.Tests.Services.Passwords;

[TestFixture]
public class PasswordRuleValidatorTests
{
    private const string ValidPassword = "Abcdefghijk1!";

    private static PasswordRuleValidator CreateValidator(Action<SecurityManagementOptions> configure = null)
    {
        var options = new SecurityManagementOptions();
        configure?.Invoke(options);
        return new PasswordRuleValidator(Options.Create(options.PasswordRules));
    }

    [Test]
    public void GetUnmetRules_WhenPasswordMeetsEveryRule_ShouldBeEmpty()
    {
        CreateValidator().GetUnmetRules(ValidPassword).Should().BeEmpty();
    }

    [Test]
    public void GetUnmetRules_WhenPasswordHasTwelveCharacters_ShouldReportMinimumLength()
    {
        CreateValidator().GetUnmetRules("Abcdefghij1!").Should().Equal(PasswordRule.MinimumLength);
    }

    [Test]
    public void GetUnmetRules_WhenPasswordHasNoDigit_ShouldReportDigit()
    {
        CreateValidator().GetUnmetRules("Abcdefghijkl!").Should().Equal(PasswordRule.Digit);
    }

    [Test]
    public void GetUnmetRules_WhenPasswordHasNoLowercase_ShouldReportLowercase()
    {
        CreateValidator().GetUnmetRules("ABCDEFGHIJK1!").Should().Equal(PasswordRule.Lowercase);
    }

    [Test]
    public void GetUnmetRules_WhenPasswordHasNoUppercase_ShouldReportUppercase()
    {
        CreateValidator().GetUnmetRules("abcdefghijk1!").Should().Equal(PasswordRule.Uppercase);
    }

    [Test]
    public void GetUnmetRules_WhenPasswordHasNoSpecialCharacter_ShouldReportSpecialCharacter()
    {
        CreateValidator().GetUnmetRules("Abcdefghijkl1").Should().Equal(PasswordRule.SpecialCharacter);
    }

    [TestCase("Abcdefghijk1\\")]
    [TestCase("Abcdefghijk1|")]
    [TestCase("Abcdefghijk1\"")]
    public void GetUnmetRules_WhenSpecialCharacterIsBackslashPipeOrQuote_ShouldAcceptIt(string password)
    {
        CreateValidator().GetUnmetRules(password).Should().BeEmpty();
    }

    [Test]
    public void GetUnmetRules_WhenOnlyLetterIsAccentedLowercase_ShouldReportLowercase()
    {
        CreateValidator().GetUnmetRules("ABCDEFGHIJé1!").Should().Equal(PasswordRule.Lowercase);
    }

    [Test]
    public void GetUnmetRules_WhenPasswordIsNull_ShouldReportEveryRule()
    {
        CreateValidator().GetUnmetRules(null).Should().Equal(
            PasswordRule.MinimumLength, PasswordRule.Digit, PasswordRule.Lowercase, PasswordRule.Uppercase, PasswordRule.SpecialCharacter);
    }

    [Test]
    public void GetUnmetRules_WhenRulesAreDisabled_ShouldBeEmpty()
    {
        CreateValidator(options => options.DisablePasswordRules()).GetUnmetRules("a").Should().BeEmpty();
    }

    [Test]
    public void GetUnmetRules_WhenRulesAreRelaxed_ShouldCheckOnlyTheRemainingOnes()
    {
        var validator = CreateValidator(options => options.ConfigurePasswordRules(rules =>
        {
            rules.MinimumLength = 6;
            rules.RequireSpecialCharacter = false;
            rules.RequireUppercase = false;
        }));

        validator.GetUnmetRules("abcde1").Should().BeEmpty();
        validator.GetUnmetRules("abcde").Should().Equal(PasswordRule.MinimumLength, PasswordRule.Digit);
    }

    [TestCase(PasswordRule.MinimumLength, "password.minimumLength")]
    [TestCase(PasswordRule.Digit, "password.digit")]
    [TestCase(PasswordRule.Lowercase, "password.lowercase")]
    [TestCase(PasswordRule.Uppercase, "password.uppercase")]
    [TestCase(PasswordRule.SpecialCharacter, "password.specialCharacter")]
    public void GetKey_WhenCalled_ShouldReturnTheTranslationKey(PasswordRule rule, string expected)
    {
        PasswordRuleTranslationKeys.GetKey(rule).Should().Be(expected);
    }

    [Test]
    public void GetKey_WhenRuleIsUnknown_ShouldThrow()
    {
        var act = () => PasswordRuleTranslationKeys.GetKey((PasswordRule)99);

        act.Should().Throw<ArgumentOutOfRangeException>();
    }

    [Test]
    public void GetKeys_WhenCalledWithSeveralRules_ShouldReturnTheirKeysInOrder()
    {
        PasswordRuleTranslationKeys.GetKeys([PasswordRule.SpecialCharacter, PasswordRule.Digit])
            .Should().Equal("password.specialCharacter", "password.digit");
    }

    [Test]
    public void EnsurePasswordMeetsRules_WhenPasswordBreaksRules_ShouldThrowWithTheUnmetRules()
    {
        var act = () => CreateValidator().EnsurePasswordMeetsRules("abcde");

        act.Should().Throw<PasswordRulesNotMetException>().Which.UnmetRules.Should()
            .Equal(PasswordRule.MinimumLength, PasswordRule.Digit, PasswordRule.Uppercase, PasswordRule.SpecialCharacter);
    }

    [Test]
    public void EnsurePasswordMeetsRules_WhenPasswordIsCompliantOrRulesAreDisabled_ShouldNotThrow()
    {
        CreateValidator().EnsurePasswordMeetsRules(ValidPassword);
        CreateValidator(options => options.DisablePasswordRules()).EnsurePasswordMeetsRules("abc");
    }

    [Test]
    public void Exception_WhenCreated_ShouldExposeTheUnmetRules()
    {
        var exception = new PasswordRulesNotMetException([PasswordRule.Digit]);

        exception.UnmetRules.Should().Equal(PasswordRule.Digit);
    }
}
