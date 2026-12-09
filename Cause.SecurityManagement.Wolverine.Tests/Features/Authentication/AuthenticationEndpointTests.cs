using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.DependencyInjection;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Passwords;
using Microsoft.Extensions.Options;
using Cause.SecurityManagement.Wolverine.Features.Authentication;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using NUnit.Framework;

namespace Cause.SecurityManagement.Wolverine.Tests.Features.Authentication;

[TestFixture]
public class GetAuthenticationStateEndpointTests
{
    private IEntityAuthenticator authenticator = null!;

    [SetUp]
    public void SetUp() => authenticator = Substitute.For<IEntityAuthenticator>();

    [Test]
    public async Task WhenLoggedIn_ShouldReturnTrue()
    {
        authenticator.IsLoggedInAsync("tok", Arg.Any<CancellationToken>()).Returns(true);

        var result = await GetAuthenticationStateEndpoint.HandleAsync(new AuthenticationStateRequest { RefreshToken = "tok" }, authenticator, CancellationToken.None);

        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.Ok<bool>>()
            .Which.Value.Should().BeTrue();
    }

    [Test]
    public async Task WhenNotLoggedIn_ShouldReturnFalse()
    {
        authenticator.IsLoggedInAsync("tok", Arg.Any<CancellationToken>()).Returns(false);

        var result = await GetAuthenticationStateEndpoint.HandleAsync(new AuthenticationStateRequest { RefreshToken = "tok" }, authenticator, CancellationToken.None);

        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.Ok<bool>>()
            .Which.Value.Should().BeFalse();
    }
}

[TestFixture]
public class RecoverAccountEndpointTests
{
    private IEntityAuthenticator authenticator = null!;

    [SetUp]
    public void SetUp() => authenticator = Substitute.For<IEntityAuthenticator>();

    [Test]
    public async Task WhenRecovering_ShouldDelegateAndReturnNoContent()
    {
        var result = await RecoverAccountEndpoint.HandleAsync(new AccountRecoveryRequest { Email = "x@y.com" }, authenticator, ThrottledHttpContext.Create(), CancellationToken.None);

        await authenticator.Received(1).RecoverAccountAsync("x@y.com", Arg.Any<CancellationToken>());
        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.NoContent>();
    }
}

[TestFixture]
public class ValidateRecoverAccountEndpointTests
{
    private IEntityAuthenticator authenticator = null!;

    [SetUp]
    public void SetUp() => authenticator = Substitute.For<IEntityAuthenticator>();

    [Test]
    public async Task WithValidCode_WhenValidating_ShouldReturnLoginResult()
    {
        var expected = new LoginResult { MustChangePassword = true };
        authenticator.ValidateAccountRecoveryAsync("user", "code", Arg.Any<CancellationToken>()).Returns(expected);

        var result = await ValidateRecoverAccountEndpoint.HandleAsync(
            new AccountRecoveryValidationRequest { Email = "user", ValidationCode = "code" }, authenticator, ThrottledHttpContext.Create(), CancellationToken.None);

        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.Ok<LoginResult>>()
            .Which.Value.Should().Be(expected);
    }

    [Test]
    public async Task WithInvalidCode_WhenValidating_ShouldReturnBadRequest()
    {
        authenticator.ValidateAccountRecoveryAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns((LoginResult?)null);

        var result = await ValidateRecoverAccountEndpoint.HandleAsync(
            new AccountRecoveryValidationRequest { Email = "user", ValidationCode = "bad" }, authenticator, ThrottledHttpContext.Create(), CancellationToken.None);

        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.BadRequest>();
    }
}

[TestFixture]
public class SetPasswordEndpointTests
{
    private IEntityAuthenticator authenticator = null!;
    private IPasswordSetupTokenValidator tokenValidator = null!;
    private DefaultHttpContext httpContext = null!;
    private IPasswordRuleValidator ruleValidator = null!;

    [SetUp]
    public void SetUp()
    {
        authenticator = Substitute.For<IEntityAuthenticator>();
        tokenValidator = Substitute.For<IPasswordSetupTokenValidator>();
        ruleValidator = new PasswordRuleValidator(Options.Create(new PasswordRuleOptions()));
        tokenValidator.TryConsumePresentedTokenAsync(Arg.Any<HttpContext>(), Arg.Any<CancellationToken>()).Returns(true);
        httpContext = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().AddSingleton(tokenValidator).BuildServiceProvider(),
        };
    }

    [Test]
    public async Task WhenChangingPassword_ShouldDelegateAndReturnNoContent()
    {
        authenticator.ChangePasswordAsync("Valid-Passw0rd-1", Arg.Any<CancellationToken>()).Returns(true);
        using var cancellation = new CancellationTokenSource();

        var result = await SetPasswordEndpoint.HandleAsync(new PasswordChangeRequest { NewPassword = "Valid-Passw0rd-1" }, authenticator, ruleValidator, httpContext, cancellation.Token);

        await authenticator.Received(1).ChangePasswordAsync("Valid-Passw0rd-1", cancellation.Token);
        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.NoContent>();
    }

    [TestCase(null)]
    [TestCase("")]
    [TestCase("   ")]
    public async Task BlankPassword_WhenChangingPassword_ShouldReturnBadRequestWithoutChangingIt(string? blankPassword)
    {
        var result = await SetPasswordEndpoint.HandleAsync(new PasswordChangeRequest { NewPassword = blankPassword! }, authenticator, ruleValidator, httpContext, CancellationToken.None);

        result.Should().BeAssignableTo<IStatusCodeHttpResult>()
            .Which.StatusCode.Should().Be(StatusCodes.Status400BadRequest);
        await authenticator.DidNotReceive().ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task PasswordHashingBusy_WhenChangingPassword_ShouldAnswerServiceUnavailableWithRetryAfter()
    {
        authenticator.ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).ThrowsAsync(new PasswordHashingBusyException());

        var result = await SetPasswordEndpoint.HandleAsync(new PasswordChangeRequest { NewPassword = "Valid-Passw0rd-1" }, authenticator, ruleValidator, httpContext, CancellationToken.None);

        result.Should().BeAssignableTo<IStatusCodeHttpResult>()
            .Which.StatusCode.Should().Be(StatusCodes.Status503ServiceUnavailable);
        httpContext.Response.Headers.RetryAfter.ToString().Should().Be("5");
    }

    [Test]
    public async Task UnknownOrInactiveUser_WhenChangingPassword_ShouldReturnUnauthorized()
    {
        authenticator.ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(false);

        var result = await SetPasswordEndpoint.HandleAsync(new PasswordChangeRequest { NewPassword = "Valid-Passw0rd-1" }, authenticator, ruleValidator, httpContext, CancellationToken.None);

        result.Should().BeAssignableTo<IStatusCodeHttpResult>()
            .Which.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
    }

    [Test]
    public async Task TokenNoLongerStored_WhenChangingPassword_ShouldReturnUnauthorizedWithoutChangingIt()
    {
        tokenValidator.TryConsumePresentedTokenAsync(Arg.Any<HttpContext>(), Arg.Any<CancellationToken>()).Returns(false);

        var result = await SetPasswordEndpoint.HandleAsync(new PasswordChangeRequest { NewPassword = "Valid-Passw0rd-1" }, authenticator, ruleValidator, httpContext, CancellationToken.None);

        result.Should().BeAssignableTo<IStatusCodeHttpResult>()
            .Which.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
        await authenticator.DidNotReceive().ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WeakPassword_WhenChangingPassword_ShouldReturnTheKeysOfEveryUnmetRuleWithoutUsingTheTokenOrChangingIt()
    {
        var result = await SetPasswordEndpoint.HandleAsync(new PasswordChangeRequest { NewPassword = "abc" }, authenticator, ruleValidator, httpContext, CancellationToken.None);

        result.Should().BeOfType<ProblemHttpResult>().Which.ProblemDetails.Should()
            .BeOfType<HttpValidationProblemDetails>().Which.Errors["NewPassword"].Should()
            .BeEquivalentTo("password.minimumLength", "password.digit", "password.uppercase", "password.specialCharacter");
        await tokenValidator.DidNotReceive().TryConsumePresentedTokenAsync(Arg.Any<HttpContext>(), Arg.Any<CancellationToken>());
        await authenticator.DidNotReceive().ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WeakPassword_WhenRulesAreDisabled_ShouldChangeIt()
    {
        var disabledRules = new PasswordRuleValidator(Options.Create(new PasswordRuleOptions { IsEnabled = false }));
        authenticator.ChangePasswordAsync("abc", Arg.Any<CancellationToken>()).Returns(true);

        var result = await SetPasswordEndpoint.HandleAsync(new PasswordChangeRequest { NewPassword = "abc" }, authenticator, disabledRules, httpContext, CancellationToken.None);

        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.NoContent>();
    }

    [Test]
    public async Task ShortPassword_WhenTheMinimumLengthIsRelaxed_ShouldChangeIt()
    {
        var relaxedRules = new PasswordRuleValidator(Options.Create(new PasswordRuleOptions { MinimumLength = 8 }));
        authenticator.ChangePasswordAsync("Abcd-123", Arg.Any<CancellationToken>()).Returns(true);

        var result = await SetPasswordEndpoint.HandleAsync(new PasswordChangeRequest { NewPassword = "Abcd-123" }, authenticator, relaxedRules, httpContext, CancellationToken.None);

        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.NoContent>();
    }

    [Test]
    public async Task TokenUsedOnce_WhenChangingPasswordAgainWithTheSameToken_ShouldReturnUnauthorized()
    {
        authenticator.ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(true);
        tokenValidator.TryConsumePresentedTokenAsync(Arg.Any<HttpContext>(), Arg.Any<CancellationToken>()).Returns(true, false);

        var first = await SetPasswordEndpoint.HandleAsync(new PasswordChangeRequest { NewPassword = "Valid-Passw0rd-1" }, authenticator, ruleValidator, httpContext, CancellationToken.None);
        var second = await SetPasswordEndpoint.HandleAsync(new PasswordChangeRequest { NewPassword = "Other-Passw0rd-2" }, authenticator, ruleValidator, httpContext, CancellationToken.None);

        first.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.NoContent>();
        second.Should().BeAssignableTo<IStatusCodeHttpResult>().Which.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
    }

    [Test]
    public void PasswordSetupEndpoint_WhenCheckingAuthorization_ShouldAcceptOnlyPasswordSetupAndRecoveryRoles()
    {
        var attribute = typeof(SetPasswordEndpoint)
            .GetMethod(nameof(SetPasswordEndpoint.HandleAsync))!
            .GetCustomAttributes(typeof(AuthorizeByRolesAttribute), false)
            .Cast<AuthorizeByRolesAttribute>()
            .Single();

        attribute.Roles!.Split(',').Should().BeEquivalentTo(SecurityRoles.UserPasswordSetup, SecurityRoles.UserRecovery);
    }
}
