using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.DependencyInjection;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Wolverine.Features.Authentication;
using NSubstitute;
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

    [SetUp]
    public void SetUp()
    {
        authenticator = Substitute.For<IEntityAuthenticator>();
        tokenValidator = Substitute.For<IPasswordSetupTokenValidator>();
        tokenValidator.TryConsumePresentedTokenAsync(Arg.Any<HttpContext>(), Arg.Any<CancellationToken>()).Returns(true);
        httpContext = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().AddSingleton(tokenValidator).BuildServiceProvider(),
        };
    }

    [Test]
    public async Task WhenChangingPassword_ShouldDelegateAndReturnNoContent()
    {
        authenticator.ChangePasswordAsync("newPass", Arg.Any<CancellationToken>()).Returns(true);
        using var cancellation = new CancellationTokenSource();

        var result = await SetPasswordEndpoint.HandleAsync(new PasswordChangeRequest { NewPassword = "newPass" }, authenticator, httpContext, cancellation.Token);

        await authenticator.Received(1).ChangePasswordAsync("newPass", cancellation.Token);
        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.NoContent>();
    }

    [TestCase(null)]
    [TestCase("")]
    [TestCase("   ")]
    public async Task BlankPassword_WhenChangingPassword_ShouldReturnBadRequestWithoutChangingIt(string? blankPassword)
    {
        var result = await SetPasswordEndpoint.HandleAsync(new PasswordChangeRequest { NewPassword = blankPassword! }, authenticator, httpContext, CancellationToken.None);

        result.Should().BeAssignableTo<IStatusCodeHttpResult>()
            .Which.StatusCode.Should().Be(StatusCodes.Status400BadRequest);
        await authenticator.DidNotReceive().ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task UnknownOrInactiveUser_WhenChangingPassword_ShouldReturnUnauthorized()
    {
        authenticator.ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(false);

        var result = await SetPasswordEndpoint.HandleAsync(new PasswordChangeRequest { NewPassword = "newPass" }, authenticator, httpContext, CancellationToken.None);

        result.Should().BeAssignableTo<IStatusCodeHttpResult>()
            .Which.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
    }

    [Test]
    public async Task TokenNoLongerStored_WhenChangingPassword_ShouldReturnUnauthorizedWithoutChangingIt()
    {
        tokenValidator.TryConsumePresentedTokenAsync(Arg.Any<HttpContext>(), Arg.Any<CancellationToken>()).Returns(false);

        var result = await SetPasswordEndpoint.HandleAsync(new PasswordChangeRequest { NewPassword = "newPass" }, authenticator, httpContext, CancellationToken.None);

        result.Should().BeAssignableTo<IStatusCodeHttpResult>()
            .Which.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
        await authenticator.DidNotReceive().ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task TokenUsedOnce_WhenChangingPasswordAgainWithTheSameToken_ShouldReturnUnauthorized()
    {
        authenticator.ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(true);
        tokenValidator.TryConsumePresentedTokenAsync(Arg.Any<HttpContext>(), Arg.Any<CancellationToken>()).Returns(true, false);

        var first = await SetPasswordEndpoint.HandleAsync(new PasswordChangeRequest { NewPassword = "newPass" }, authenticator, httpContext, CancellationToken.None);
        var second = await SetPasswordEndpoint.HandleAsync(new PasswordChangeRequest { NewPassword = "otherPass" }, authenticator, httpContext, CancellationToken.None);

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
