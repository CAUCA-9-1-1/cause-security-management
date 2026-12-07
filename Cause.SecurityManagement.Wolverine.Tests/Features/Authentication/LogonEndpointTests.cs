using System.Text;
using System.Text.Json;
using AwesomeAssertions;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Core.Authentication.Throttling;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Passwords;
using Microsoft.AspNetCore.Http;
using Cause.SecurityManagement.Wolverine.Features.Authentication;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using NUnit.Framework;

namespace Cause.SecurityManagement.Wolverine.Tests.Features.Authentication;

[TestFixture]
public class LogonEndpointTests
{
    private IEntityAuthenticator authenticator = null!;

    private readonly LoginInformations loginInfo = new() { UserName = "user", Password = "pass" };

    [SetUp]
    public void SetUp()
    {
        authenticator = Substitute.For<IEntityAuthenticator>();
    }

    [Test]
    public async Task WithoutBodyAndHeader_WhenLogon_ShouldReturnUnauthorized()
    {
        var result = await LogonEndpoint.HandleAsync(null, null, authenticator, ThrottledHttpContext.Create(), CancellationToken.None);

        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.UnauthorizedHttpResult>();
    }

    [Test]
    public async Task WithNullResultFromAuthenticator_WhenLogon_ShouldReturnUnauthorized()
    {
        authenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns((LoginResult?)null);

        var result = await LogonEndpoint.HandleAsync(null, loginInfo, authenticator, ThrottledHttpContext.Create(), CancellationToken.None);

        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.UnauthorizedHttpResult>();
    }

    [Test]
    public async Task WithValidBody_WhenLogon_ShouldReturnOkWithLoginResult()
    {
        var expected = new LoginResult { AccessToken = "tok" };
        authenticator.LoginAsync(loginInfo.UserName, loginInfo.Password, Arg.Any<CancellationToken>()).Returns(expected);

        var result = await LogonEndpoint.HandleAsync(null, loginInfo, authenticator, ThrottledHttpContext.Create(), CancellationToken.None);

        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.Ok<LoginResult>>()
            .Which.Value.Should().Be(expected);
    }

    [Test]
    public async Task WithValidHeader_WhenLogon_ShouldDecodeAndCallAuthenticator()
    {
        var expected = new LoginResult { AccessToken = "tok" };
        authenticator.LoginAsync(loginInfo.UserName, loginInfo.Password, Arg.Any<CancellationToken>()).Returns(expected);
        var header = Convert.ToBase64String(Encoding.Default.GetBytes(Uri.EscapeDataString(JsonSerializer.Serialize(loginInfo))));

        var result = await LogonEndpoint.HandleAsync(header, null, authenticator, ThrottledHttpContext.Create(), CancellationToken.None);

        await authenticator.Received(1).LoginAsync(loginInfo.UserName, loginInfo.Password, Arg.Any<CancellationToken>());
        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.Ok<LoginResult>>();
    }

    [Test]
    public async Task PasswordHashingBusy_WhenLogon_ShouldAnswerServiceUnavailableWithRetryAfter()
    {
        authenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).ThrowsAsync(new PasswordHashingBusyException());
        var httpContext = ThrottledHttpContext.Create();

        var result = await LogonEndpoint.HandleAsync(null, loginInfo, authenticator, httpContext, CancellationToken.None);

        result.Should().BeAssignableTo<IStatusCodeHttpResult>()
            .Which.StatusCode.Should().Be(StatusCodes.Status503ServiceUnavailable);
        httpContext.Response.Headers.RetryAfter.ToString().Should().Be("5");
    }

    [Test]
    public async Task SixBusyLogons_WhenLogonAgain_ShouldNotBeSlowedDown()
    {
        using var throttle = new AuthenticationRequestThrottle();
        authenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).ThrowsAsync(new PasswordHashingBusyException());
        for (var attempt = 0; attempt < 6; attempt++)
            await LogonEndpoint.HandleAsync(null, loginInfo, authenticator, ThrottledHttpContext.Create(throttle), CancellationToken.None);
        authenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns((LoginResult?)null);

        var result = await LogonEndpoint.HandleAsync(null, loginInfo, authenticator, ThrottledHttpContext.Create(throttle), CancellationToken.None);

        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.UnauthorizedHttpResult>();
    }
}
