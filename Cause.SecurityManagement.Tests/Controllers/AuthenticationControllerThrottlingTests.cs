using System;
using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Security.Claims;
using System.Threading.Tasks;
using AwesomeAssertions;
using Cause.SecurityManagement.Controllers;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Authentication.Throttling;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Models.ValidationCode;
using Cause.SecurityManagement.Tests.TestHosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Controllers;

[TestFixture]
public class AuthenticationControllerThrottlingTests
{
    private static readonly IPAddress SomeClientAddress = IPAddress.Parse("192.0.2.10");
    private readonly LoginInformations someLogin = new() { UserName = "aUserName", Password = "aPassword" };

    private IUserAuthenticator userAuthenticator;
    private ManualTimeProvider timeProvider;
    private AuthenticationRequestThrottle throttle;
    private CapturingLogger<AuthenticationRequestThrottle> throttleLogger;
    private AuthenticationController controller;

    [SetUp]
    public void SetUpTest()
    {
        _ = new SecurityManagementOptions();
        AuthenticationRequestThrottle.ResetUnprocessedForwardedHeadersReport();
        AuthenticationThrottlingHttpContextExtensions.ResetDefaultThrottle();
        userAuthenticator = Substitute.For<IUserAuthenticator>();
        userAuthenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>()).Returns((LoginResult)null);
        timeProvider = new ManualTimeProvider();
        throttleLogger = new CapturingLogger<AuthenticationRequestThrottle>();
        throttle = new AuthenticationRequestThrottle(timeProvider, throttleLogger);
        controller = new AuthenticationController(
            Substitute.For<ICurrentUserService>(),
            userAuthenticator,
            Substitute.For<IUserTokenRefresher>(),
            Substitute.For<IMobileVersionValidator>(),
            Substitute.For<ILogger<AuthenticationController>>());
        UseNewRequest();
    }

    [TearDown]
    public void TearDownTest()
    {
        throttle.Dispose();
        AuthenticationRequestThrottle.ResetUnprocessedForwardedHeadersReport();
        AuthenticationThrottlingHttpContextExtensions.ResetDefaultThrottle();
        _ = new SecurityManagementOptions();
    }

    [Test]
    public async Task FiveFailedLogons_WhenLoggingOnAgainFromSameAddress_ShouldAnswerTooManyRequestsWithoutCallingAuthenticator()
    {
        await FailLogonsAsync(5);
        UseNewRequest();

        var result = await controller.Logon(null, someLogin);

        ShouldBeTooManyRequests(result.Result, "900");
        await userAuthenticator.Received(5).LoginAsync(Arg.Any<string>(), Arg.Any<string>());
        throttleLogger.Warnings.Should().ContainSingle()
            .Which.Should().Contain(SomeClientAddress.ToString()).And.NotContain(someLogin.UserName);
    }

    [Test]
    public async Task FiveFailedLogons_WhenLoggingOnFromAnotherAddress_ShouldCallAuthenticator()
    {
        await FailLogonsAsync(5);
        UseNewRequest(IPAddress.Parse("198.51.100.20"));

        var result = await controller.Logon(null, someLogin);

        result.Result.Should().BeOfType<UnauthorizedResult>();
        await userAuthenticator.Received(6).LoginAsync(Arg.Any<string>(), Arg.Any<string>());
    }

    [Test]
    public async Task FailedLogonsWithDifferentCase_WhenLoggingOnAgain_ShouldShareTheSameLock()
    {
        await FailLogonsAsync(4);
        UseNewRequest();
        await controller.Logon(null, new LoginInformations { UserName = " AUSERNAME ", Password = "aPassword" });
        UseNewRequest();

        var result = await controller.Logon(null, someLogin);

        ShouldBeTooManyRequests(result.Result, "900");
    }

    [Test]
    public async Task FourFailedLogonsThenSuccess_WhenFailingTwiceMore_ShouldStillCallAuthenticator()
    {
        await FailLogonsAsync(4);
        userAuthenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>()).Returns(new LoginResult());
        UseNewRequest();
        await controller.Logon(null, someLogin);
        userAuthenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>()).Returns((LoginResult)null);
        await FailLogonsAsync(2);
        UseNewRequest();

        var result = await controller.Logon(null, someLogin);

        result.Result.Should().BeOfType<UnauthorizedResult>();
    }

    [Test]
    public async Task LockedLogon_WhenLockDurationHasPassed_ShouldCallAuthenticatorAgain()
    {
        await FailLogonsAsync(5);
        timeProvider.Advance(TimeSpan.FromMinutes(15));
        UseNewRequest();

        var result = await controller.Logon(null, someLogin);

        result.Result.Should().BeOfType<UnauthorizedResult>();
        await userAuthenticator.Received(6).LoginAsync(Arg.Any<string>(), Arg.Any<string>());
    }

    [TestCase("someone@example.test")]
    [TestCase("nobody@example.test")]
    public async Task TwoRecoveryRequests_WhenRequestingAThirdTime_ShouldAnswerTooManyRequests(string email)
    {
        var request = new AccountRecoveryRequest { Email = email };
        await controller.RecoverAccountAsync(request);
        timeProvider.Advance(TimeSpan.FromMinutes(2));
        UseNewRequest();
        await controller.RecoverAccountAsync(request);
        UseNewRequest();

        var result = await controller.RecoverAccountAsync(request);

        ShouldBeTooManyRequests(result, "480");
        await userAuthenticator.Received(2).RecoverAccountAsync(Arg.Any<string>());
        throttleLogger.Warnings.Should().ContainSingle()
            .Which.Should().NotContain(email);
    }

    [Test]
    public async Task ThrottledRecovery_WhenDelayIsFractional_ShouldRoundRetryAfterUp()
    {
        var request = new AccountRecoveryRequest { Email = "someone@example.test" };
        await controller.RecoverAccountAsync(request);
        await controller.RecoverAccountAsync(request);
        timeProvider.Advance(TimeSpan.FromSeconds(30.4));
        UseNewRequest();

        var result = await controller.RecoverAccountAsync(request);

        ShouldBeTooManyRequests(result, "570");
    }

    [Test]
    public async Task UnknownAccount_WhenRecoveringOnce_ShouldAnswerNoContent()
    {
        var result = await controller.RecoverAccountAsync(new AccountRecoveryRequest { Email = "nobody@example.test" });

        result.Should().BeOfType<NoContentResult>();
    }

    [Test]
    public async Task ThrottledRecovery_WhenAnotherEmailIsSubmitted_ShouldAnswerNoContent()
    {
        var request = new AccountRecoveryRequest { Email = "someone@example.test" };
        for (var attempt = 0; attempt < 3; attempt++)
        {
            UseNewRequest();
            await controller.RecoverAccountAsync(request);
        }
        UseNewRequest();

        var result = await controller.RecoverAccountAsync(new AccountRecoveryRequest { Email = "other@example.test" });

        result.Should().BeOfType<NoContentResult>();
    }

    [Test]
    public async Task ThrottledRecovery_WhenWindowHasPassed_ShouldAnswerNoContent()
    {
        var request = new AccountRecoveryRequest { Email = "someone@example.test" };
        for (var attempt = 0; attempt < 3; attempt++)
        {
            UseNewRequest();
            await controller.RecoverAccountAsync(request);
        }
        timeProvider.Advance(TimeSpan.FromMinutes(10));
        UseNewRequest();

        var result = await controller.RecoverAccountAsync(request);

        result.Should().BeOfType<NoContentResult>();
    }

    [Test]
    public async Task TenRecoveryValidations_WhenValidatingAnEleventhTime_ShouldAnswerTooManyRequests()
    {
        var request = new AccountRecoveryValidationRequest { Email = "someone@example.test", ValidationCode = "00000000" };
        for (var attempt = 0; attempt < 10; attempt++)
        {
            UseNewRequest();
            await controller.ValidateRecoverAccount(request);
        }
        UseNewRequest();

        var result = await controller.ValidateRecoverAccount(request);

        ShouldBeTooManyRequests(result, "600");
        await userAuthenticator.Received(10).ValidateAccountRecoveryAsync(Arg.Any<string>(), Arg.Any<string>());
    }

    [Test]
    public async Task TwoResends_WhenResendingAThirdTime_ShouldAnswerTooManyRequests()
    {
        var someUserId = Guid.NewGuid();
        await ResendAsync(someUserId, 2);
        UseNewRequest(userId: someUserId);

        var result = await controller.SendNewCodeAsync();

        ShouldBeTooManyRequests(result, "600");
        await userAuthenticator.Received(2).SendNewCodeAsync(Arg.Any<ValidationCodeCommunicationType>());
    }

    [Test]
    public async Task TwoResendsByAnotherUser_WhenResending_ShouldAnswerOk()
    {
        await ResendAsync(Guid.NewGuid(), 2);
        UseNewRequest(userId: Guid.NewGuid());

        var result = await controller.SendNewCodeAsync();

        result.Should().BeOfType<OkResult>();
    }

    [Test]
    public async Task ThrottlingDisabled_WhenExceedingEveryLimit_ShouldNeverAnswerTooManyRequests()
    {
        new SecurityManagementOptions().DisableAuthenticationThrottling();
        var someUserId = Guid.NewGuid();
        var recovery = new AccountRecoveryRequest { Email = "someone@example.test" };
        await FailLogonsAsync(5);
        for (var attempt = 0; attempt < 2; attempt++)
            await controller.RecoverAccountAsync(recovery);
        await ResendAsync(someUserId, 2);
        UseNewRequest(userId: someUserId);

        var logonResult = await controller.Logon(null, someLogin);
        var recoveryResult = await controller.RecoverAccountAsync(recovery);
        var resendResult = await controller.SendNewCodeAsync();

        logonResult.Result.Should().BeOfType<UnauthorizedResult>();
        recoveryResult.Should().BeOfType<NoContentResult>();
        resendResult.Should().BeOfType<OkResult>();
    }

    [Test]
    public async Task InternalAddressWithForwardedForHeader_WhenLoggingOn_ShouldLogAnErrorAboutForwardedHeaders()
    {
        UseNewRequest(IPAddress.Parse("10.1.2.3"));
        controller.HttpContext.Request.Headers["X-Forwarded-For"] = "203.0.113.99";

        await controller.Logon(null, someLogin);

        throttleLogger.Errors.Should().ContainSingle()
            .Which.Should().Contain("forwarded headers are not processed").And.NotContain("203.0.113.99");
    }

    [Test]
    public async Task ManyFailedRecoveryValidations_WhenThrottlingIsDisabled_ShouldStillLogAnError()
    {
        new SecurityManagementOptions().DisableAuthenticationThrottling();

        for (var attempt = 0; attempt < 201; attempt++)
            await controller.ValidateRecoverAccount(new AccountRecoveryValidationRequest { Email = "someone@example.test", ValidationCode = "00000000" });

        throttleLogger.Errors.Should().ContainSingle()
            .Which.Should().Contain("account recovery validations failed");
    }

    [Test]
    public async Task FiveLogonsThatThrow_WhenLoggingOnWithTheRightPassword_ShouldCallAuthenticator()
    {
        userAuthenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>()).ThrowsAsync(new InvalidOperationException("unavailable"));
        for (var attempt = 0; attempt < 5; attempt++)
        {
            UseNewRequest();
            var failingLogon = () => controller.Logon(null, someLogin);
            await failingLogon.Should().ThrowAsync<InvalidOperationException>();
        }
        userAuthenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>()).Returns(new LoginResult());
        UseNewRequest();

        var result = await controller.Logon(null, someLogin);

        result.Value.Should().BeOfType<LoginResult>();
    }

    [Test]
    public async Task FourFailedLogonsThenOneThatThrows_WhenLoggingOnAgain_ShouldCallAuthenticator()
    {
        await FailLogonsAsync(4);
        userAuthenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>()).ThrowsAsync(new InvalidOperationException("unavailable"));
        UseNewRequest();
        var failingLogon = () => controller.Logon(null, someLogin);
        await failingLogon.Should().ThrowAsync<InvalidOperationException>();
        userAuthenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>()).Returns((LoginResult)null);
        UseNewRequest();

        var result = await controller.Logon(null, someLogin);

        result.Result.Should().BeOfType<UnauthorizedResult>();
    }

    [TestCase(null)]
    [TestCase("   ")]
    public async Task BlankEmail_WhenRecoveringAccount_ShouldAnswerNoContentWithoutCallingAuthenticator(string blankEmail)
    {
        var result = await controller.RecoverAccountAsync(new AccountRecoveryRequest { Email = blankEmail });

        result.Should().BeOfType<NoContentResult>();
        await userAuthenticator.DidNotReceive().RecoverAccountAsync(Arg.Any<string>());
    }

    [TestCase(null)]
    [TestCase("   ")]
    public async Task BlankEmail_WhenValidatingAccountRecovery_ShouldAnswerBadRequestWithoutCallingAuthenticator(string blankEmail)
    {
        var result = await controller.ValidateRecoverAccount(new AccountRecoveryValidationRequest { Email = blankEmail, ValidationCode = "12345678" });

        result.Should().BeOfType<BadRequestResult>();
        await userAuthenticator.DidNotReceive().ValidateAccountRecoveryAsync(Arg.Any<string>(), Arg.Any<string>());
    }

    [Test]
    public async Task HostWithoutRegisteredThrottle_WhenRecoveringAccount_ShouldAnswerNoContent()
    {
        controller.ControllerContext = new ControllerContext
        {
            HttpContext = new DefaultHttpContext { RequestServices = new ServiceCollection().BuildServiceProvider() }
        };

        var result = await controller.RecoverAccountAsync(new AccountRecoveryRequest { Email = Guid.NewGuid() + "@example.test" });

        result.Should().BeOfType<NoContentResult>();
    }

    private void UseNewRequest(IPAddress clientAddress = null, Guid? userId = null)
    {
        var httpContext = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().AddSingleton(throttle).BuildServiceProvider()
        };
        httpContext.Connection.RemoteIpAddress = clientAddress ?? SomeClientAddress;
        if (userId.HasValue)
            httpContext.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(JwtRegisteredClaimNames.Sid, userId.Value.ToString())], "Test"));
        controller.ControllerContext = new ControllerContext { HttpContext = httpContext };
    }

    private async Task FailLogonsAsync(int count)
    {
        for (var attempt = 0; attempt < count; attempt++)
        {
            UseNewRequest();
            await controller.Logon(null, someLogin);
        }
    }

    private async Task ResendAsync(Guid userId, int count)
    {
        for (var attempt = 0; attempt < count; attempt++)
        {
            UseNewRequest(userId: userId);
            await controller.SendNewCodeAsync();
        }
    }

    private void ShouldBeTooManyRequests(IActionResult result, string expectedRetryAfter)
    {
        result.Should().BeOfType<StatusCodeResult>()
            .Which.StatusCode.Should().Be(StatusCodes.Status429TooManyRequests);
        controller.Response.Headers.RetryAfter.ToString().Should().Be(expectedRetryAfter);
    }
}
