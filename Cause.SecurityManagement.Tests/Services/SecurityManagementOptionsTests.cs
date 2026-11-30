using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Services;

[TestFixture]
public class SecurityManagementOptionsTests
{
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
}
