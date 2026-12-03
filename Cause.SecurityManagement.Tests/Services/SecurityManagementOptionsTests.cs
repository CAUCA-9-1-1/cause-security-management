using System;
using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Services;

[TestFixture]
public class SecurityManagementOptionsTests
{
    private static readonly DateTimeOffset SomeDate = new(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);

    [TearDown]
    public void TearDown()
    {
        SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange = true;
        _ = new SecurityManagementOptions();
    }

    [Test]
    public void NewOptions_WhenCreated_ShouldEnableAuthenticationThrottling()
    {
        new SecurityManagementOptions().DisableAuthenticationThrottling();

        _ = new SecurityManagementOptions();

        SecurityManagementOptions.AuthenticationThrottlingIsEnabled.Should().BeTrue();
    }

    [Test]
    public void NewOptions_WhenCreated_ShouldEnableLogonThrottlingWithoutLockByClientAddress()
    {
        var options = new SecurityManagementOptions();
        options.DisableLogonThrottling();
        options.UseLogonLockByClientAddress();

        _ = new SecurityManagementOptions();

        SecurityManagementOptions.LogonThrottlingIsEnabled.Should().BeTrue();
        SecurityManagementOptions.LogonLockByClientAddressIsEnabled.Should().BeFalse();
    }

    [Test]
    public void Options_WhenDisablingLogonThrottling_ShouldKeepAuthenticationThrottlingOn()
    {
        var options = new SecurityManagementOptions();

        options.DisableLogonThrottling();

        SecurityManagementOptions.LogonThrottlingIsEnabled.Should().BeFalse();
        SecurityManagementOptions.AuthenticationThrottlingIsEnabled.Should().BeTrue();
    }

    [Test]
    public void Options_WhenUsingLogonLockByClientAddress_ShouldTurnTheLockOn()
    {
        var options = new SecurityManagementOptions();

        options.UseLogonLockByClientAddress();

        SecurityManagementOptions.LogonLockByClientAddressIsEnabled.Should().BeTrue();
    }

    [Test]
    public void Options_WhenDisablingAuthenticationThrottling_ShouldTurnThrottlingOff()
    {
        var options = new SecurityManagementOptions();

        options.DisableAuthenticationThrottling();

        SecurityManagementOptions.AuthenticationThrottlingIsEnabled.Should().BeFalse();
    }

    [Test]
    public void NewOptions_WhenCreated_ShouldValidateCurrentPasswordOnPasswordChange()
    {
        SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange = false;

        _ = new SecurityManagementOptions();

        SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange.Should().BeTrue();
    }

    [Test]
    public void Options_WhenDisablingCurrentPasswordValidation_ShouldTurnValidationOff()
    {
        var options = new SecurityManagementOptions();

        options.DisableCurrentPasswordValidationOnPasswordChange();

        SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange.Should().BeFalse();
    }

    [Test]
    public void Options_WhenUsingCurrentPasswordValidation_ShouldTurnValidationOn()
    {
        var options = new SecurityManagementOptions();
        options.DisableCurrentPasswordValidationOnPasswordChange();

        options.UseCurrentPasswordValidationOnPasswordChange();

        SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange.Should().BeTrue();
    }

    [Test]
    public void NewOptions_WhenCreated_ShouldClearTheMissingCurrentPasswordDate()
    {
        new SecurityManagementOptions().AllowMissingCurrentPasswordOnPasswordChangeUntil(SomeDate);

        _ = new SecurityManagementOptions();

        SecurityManagementOptions.MissingCurrentPasswordAcceptedUntil.Should().BeNull();
    }

    [Test]
    public void StrictMode_WhenCurrentPasswordIsMissing_ShouldNotBeAccepted()
    {
        _ = new SecurityManagementOptions();

        SecurityManagementOptions.MissingCurrentPasswordIsAccepted(SomeDate).Should().BeFalse();
    }

    [Test]
    public void DisabledValidation_WhenCurrentPasswordIsMissing_ShouldBeAccepted()
    {
        new SecurityManagementOptions().DisableCurrentPasswordValidationOnPasswordChange();

        SecurityManagementOptions.MissingCurrentPasswordIsAccepted(SomeDate).Should().BeTrue();
    }

    [Test]
    public void AcceptanceDate_WhenBeforeIt_ShouldAcceptAMissingCurrentPassword()
    {
        new SecurityManagementOptions().AllowMissingCurrentPasswordOnPasswordChangeUntil(SomeDate);

        SecurityManagementOptions.MissingCurrentPasswordIsAccepted(SomeDate.AddTicks(-1)).Should().BeTrue();
    }

    [TestCase(0)]
    [TestCase(1)]
    public void AcceptanceDate_WhenReachedOrPassed_ShouldRefuseAMissingCurrentPassword(int daysAfter)
    {
        new SecurityManagementOptions().AllowMissingCurrentPasswordOnPasswordChangeUntil(SomeDate);

        SecurityManagementOptions.MissingCurrentPasswordIsAccepted(SomeDate.AddDays(daysAfter)).Should().BeFalse();
    }

    [Test]
    public void DisabledValidationThenAcceptanceDate_WhenTheDateHasPassed_ShouldRefuseAMissingCurrentPassword()
    {
        var options = new SecurityManagementOptions();
        options.DisableCurrentPasswordValidationOnPasswordChange();

        options.AllowMissingCurrentPasswordOnPasswordChangeUntil(SomeDate);

        SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange.Should().BeTrue();
        SecurityManagementOptions.MissingCurrentPasswordIsAccepted(SomeDate.AddTicks(-1)).Should().BeTrue();
        SecurityManagementOptions.MissingCurrentPasswordIsAccepted(SomeDate.AddDays(1)).Should().BeFalse();
    }

    [Test]
    public void AcceptanceDateThenDisabledValidation_WhenTheDateHasPassed_ShouldStillAcceptAMissingCurrentPassword()
    {
        var options = new SecurityManagementOptions();
        options.AllowMissingCurrentPasswordOnPasswordChangeUntil(SomeDate);

        options.DisableCurrentPasswordValidationOnPasswordChange();

        SecurityManagementOptions.MissingCurrentPasswordAcceptedUntil.Should().BeNull();
        SecurityManagementOptions.MissingCurrentPasswordIsAccepted(SomeDate.AddYears(10)).Should().BeTrue();
    }

    [Test]
    public void Options_WhenUsingCurrentPasswordValidation_ShouldClearTheAcceptanceDate()
    {
        var options = new SecurityManagementOptions();
        options.AllowMissingCurrentPasswordOnPasswordChangeUntil(SomeDate);

        options.UseCurrentPasswordValidationOnPasswordChange();

        SecurityManagementOptions.MissingCurrentPasswordAcceptedUntil.Should().BeNull();
        SecurityManagementOptions.MissingCurrentPasswordIsAccepted(SomeDate.AddDays(-1)).Should().BeFalse();
    }
}
