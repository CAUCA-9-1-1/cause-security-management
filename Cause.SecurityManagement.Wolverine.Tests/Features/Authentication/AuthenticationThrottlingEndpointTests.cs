using System.Net;
using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Authentication.Throttling;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Models.ValidationCode;
using Cause.SecurityManagement.Wolverine.Features.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using NUnit.Framework;

namespace Cause.SecurityManagement.Wolverine.Tests.Features.Authentication;

[TestFixture]
public class AuthenticationThrottlingEndpointTests
{
    private IEntityAuthenticator authenticator = null!;
    private ManualTimeProvider timeProvider = null!;
    private AuthenticationRequestThrottle throttle = null!;
    private readonly LoginInformations someLogin = new() { UserName = "someUser", Password = "wrongPassword" };

    [SetUp]
    public void SetUp()
    {
        _ = new SecurityManagementOptions();
        AuthenticationRequestThrottle.ResetUnprocessedForwardedHeadersReport();
        authenticator = Substitute.For<IEntityAuthenticator>();
        timeProvider = new ManualTimeProvider();
        throttle = new AuthenticationRequestThrottle(timeProvider);
    }

    [TearDown]
    public void TearDown()
    {
        throttle.Dispose();
        AuthenticationRequestThrottle.ResetUnprocessedForwardedHeadersReport();
        _ = new SecurityManagementOptions();
    }

    [Test]
    public async Task FiveFailedLogons_WhenLoggingOnAgainWithinThirtySeconds_ShouldAnswerTooManyRequestsWithoutCallingAuthenticator()
    {
        authenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns((LoginResult?)null);
        await FailLogonsAsync(5, ThrottledHttpContext.SomeClientAddress);
        timeProvider.Advance(TimeSpan.FromSeconds(10));
        var httpContext = ThrottledHttpContext.Create(throttle);

        var result = await LogonEndpoint.HandleAsync(null, someLogin, authenticator, httpContext, CancellationToken.None);

        ShouldBeTooManyRequests(result, httpContext, "20");
        await authenticator.Received(5).LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task FiveFailedLogons_WhenLoggingOnFromAnotherAddress_ShouldAlsoBeSlowedDown()
    {
        authenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns((LoginResult?)null);
        await FailLogonsAsync(5, ThrottledHttpContext.SomeClientAddress);
        var httpContext = ThrottledHttpContext.Create(throttle, IPAddress.Parse("198.51.100.20"));

        var result = await LogonEndpoint.HandleAsync(null, someLogin, authenticator, httpContext, CancellationToken.None);

        ShouldBeTooManyRequests(result, httpContext, "30");
    }

    [Test]
    public async Task SlowedDownLogon_WhenTheOpeningIsUsedAndFails_ShouldDoubleTheRetryAfter()
    {
        authenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns((LoginResult?)null);
        await FailLogonsAsync(5, ThrottledHttpContext.SomeClientAddress);
        timeProvider.Advance(TimeSpan.FromSeconds(30));
        await FailLogonsAsync(1, ThrottledHttpContext.SomeClientAddress);
        var httpContext = ThrottledHttpContext.Create(throttle);

        var result = await LogonEndpoint.HandleAsync(null, new LoginInformations { UserName = "SÖMEUSER", Password = "wrongPassword" }, authenticator, httpContext, CancellationToken.None);

        ShouldBeTooManyRequests(result, httpContext, "60");
    }

    [Test]
    public async Task LockByClientAddressOn_WhenTheSameAddressRetriesAfterThirtySeconds_ShouldBeLocked()
    {
        new SecurityManagementOptions().UseLogonLockByClientAddress();
        authenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns((LoginResult?)null);
        await FailLogonsAsync(5, ThrottledHttpContext.SomeClientAddress);
        timeProvider.Advance(TimeSpan.FromSeconds(30));
        var httpContext = ThrottledHttpContext.Create(throttle);

        var result = await LogonEndpoint.HandleAsync(null, someLogin, authenticator, httpContext, CancellationToken.None);

        ShouldBeTooManyRequests(result, httpContext, "870");
    }

    [Test]
    public async Task LockByClientAddressOn_WhenAnotherAddressRetriesAfterThirtySeconds_ShouldCallAuthenticator()
    {
        new SecurityManagementOptions().UseLogonLockByClientAddress();
        authenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns((LoginResult?)null);
        await FailLogonsAsync(5, ThrottledHttpContext.SomeClientAddress);
        timeProvider.Advance(TimeSpan.FromSeconds(30));

        var result = await LogonEndpoint.HandleAsync(null, someLogin, authenticator, ThrottledHttpContext.Create(throttle, IPAddress.Parse("198.51.100.20")), CancellationToken.None);

        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.UnauthorizedHttpResult>();
        await authenticator.Received(6).LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task LogonThrottlingDisabled_WhenExceedingLogonAndRecoveryLimits_ShouldOnlyLimitRecovery()
    {
        new SecurityManagementOptions().DisableLogonThrottling();
        authenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns((LoginResult?)null);
        var recovery = new AccountRecoveryRequest { Email = "someone@example.test" };
        await FailLogonsAsync(6, ThrottledHttpContext.SomeClientAddress);
        for (var attempt = 0; attempt < 2; attempt++)
            await RecoverAccountEndpoint.HandleAsync(recovery, authenticator, ThrottledHttpContext.Create(throttle), CancellationToken.None);
        var recoveryContext = ThrottledHttpContext.Create(throttle);

        var logonResult = await LogonEndpoint.HandleAsync(null, someLogin, authenticator, ThrottledHttpContext.Create(throttle), CancellationToken.None);
        var recoveryResult = await RecoverAccountEndpoint.HandleAsync(recovery, authenticator, recoveryContext, CancellationToken.None);

        logonResult.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.UnauthorizedHttpResult>();
        ShouldBeTooManyRequests(recoveryResult, recoveryContext, "600");
    }

    [Test]
    public async Task FourFailedLogonsThenSuccess_WhenFailingAgain_ShouldStillCallAuthenticator()
    {
        authenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns((LoginResult?)null);
        await FailLogonsAsync(4, ThrottledHttpContext.SomeClientAddress);
        authenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(new LoginResult());
        await LogonEndpoint.HandleAsync(null, someLogin, authenticator, ThrottledHttpContext.Create(throttle), CancellationToken.None);
        authenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns((LoginResult?)null);
        await FailLogonsAsync(4, ThrottledHttpContext.SomeClientAddress);

        var result = await LogonEndpoint.HandleAsync(null, someLogin, authenticator, ThrottledHttpContext.Create(throttle), CancellationToken.None);

        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.UnauthorizedHttpResult>();
    }

    [Test]
    public async Task SlowedDownLogon_WhenThirtySecondsHavePassed_ShouldCallAuthenticatorAgain()
    {
        authenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns((LoginResult?)null);
        await FailLogonsAsync(5, ThrottledHttpContext.SomeClientAddress);
        timeProvider.Advance(TimeSpan.FromSeconds(30));

        var result = await LogonEndpoint.HandleAsync(null, someLogin, authenticator, ThrottledHttpContext.Create(throttle), CancellationToken.None);

        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.UnauthorizedHttpResult>();
        await authenticator.Received(6).LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task TwoRecoveryRequests_WhenRequestingAThirdTime_ShouldAnswerTooManyRequestsWithoutCallingAuthenticator()
    {
        var request = new AccountRecoveryRequest { Email = "someone@example.test" };
        await RecoverAccountEndpoint.HandleAsync(request, authenticator, ThrottledHttpContext.Create(throttle), CancellationToken.None);
        timeProvider.Advance(TimeSpan.FromMinutes(1));
        await RecoverAccountEndpoint.HandleAsync(new AccountRecoveryRequest { Email = " SomeOne@Example.test " }, authenticator, ThrottledHttpContext.Create(throttle), CancellationToken.None);
        var httpContext = ThrottledHttpContext.Create(throttle);

        var result = await RecoverAccountEndpoint.HandleAsync(request, authenticator, httpContext, CancellationToken.None);

        ShouldBeTooManyRequests(result, httpContext, "540");
        await authenticator.Received(2).RecoverAccountAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task ThrottledRecovery_WhenWindowHasPassed_ShouldAnswerNoContent()
    {
        var request = new AccountRecoveryRequest { Email = "someone@example.test" };
        for (var attempt = 0; attempt < 3; attempt++)
            await RecoverAccountEndpoint.HandleAsync(request, authenticator, ThrottledHttpContext.Create(throttle), CancellationToken.None);
        timeProvider.Advance(TimeSpan.FromMinutes(10));

        var result = await RecoverAccountEndpoint.HandleAsync(request, authenticator, ThrottledHttpContext.Create(throttle), CancellationToken.None);

        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.NoContent>();
    }

    [Test]
    public async Task TenRecoveryValidations_WhenValidatingAnEleventhTime_ShouldAnswerTooManyRequests()
    {
        var request = new AccountRecoveryValidationRequest { Email = "someone@example.test", ValidationCode = "00000000" };
        for (var attempt = 0; attempt < 10; attempt++)
            await ValidateRecoverAccountEndpoint.HandleAsync(request, authenticator, ThrottledHttpContext.Create(throttle), CancellationToken.None);
        var httpContext = ThrottledHttpContext.Create(throttle);

        var result = await ValidateRecoverAccountEndpoint.HandleAsync(request, authenticator, httpContext, CancellationToken.None);

        ShouldBeTooManyRequests(result, httpContext, "600");
        await authenticator.Received(10).ValidateAccountRecoveryAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task TwoResends_WhenResendingAThirdTime_ShouldAnswerTooManyRequests()
    {
        var someUserId = Guid.NewGuid();
        await SendValidationCodeEndpoint.HandleAsync(ValidationCodeCommunicationType.Sms, authenticator, ThrottledHttpContext.Create(throttle, userId: someUserId), CancellationToken.None);
        await SendValidationCodeEndpoint.HandleAsync(ValidationCodeCommunicationType.Sms, authenticator, ThrottledHttpContext.Create(throttle, userId: someUserId), CancellationToken.None);
        var httpContext = ThrottledHttpContext.Create(throttle, userId: someUserId);

        var result = await SendValidationCodeEndpoint.HandleAsync(ValidationCodeCommunicationType.Sms, authenticator, httpContext, CancellationToken.None);

        ShouldBeTooManyRequests(result, httpContext, "600");
        await authenticator.Received(2).SendNewCodeAsync(Arg.Any<ValidationCodeCommunicationType>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task TwoResendsByAnotherUser_WhenResending_ShouldAnswerOk()
    {
        var otherUserId = Guid.NewGuid();
        await SendValidationCodeEndpoint.HandleAsync(ValidationCodeCommunicationType.Sms, authenticator, ThrottledHttpContext.Create(throttle, userId: otherUserId), CancellationToken.None);
        await SendValidationCodeEndpoint.HandleAsync(ValidationCodeCommunicationType.Sms, authenticator, ThrottledHttpContext.Create(throttle, userId: otherUserId), CancellationToken.None);

        var result = await SendValidationCodeEndpoint.HandleAsync(ValidationCodeCommunicationType.Sms, authenticator, ThrottledHttpContext.Create(throttle, userId: Guid.NewGuid()), CancellationToken.None);

        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.Ok>();
    }

    [Test]
    public async Task ThrottlingDisabled_WhenExceedingEveryLimit_ShouldNeverAnswerTooManyRequests()
    {
        new SecurityManagementOptions().DisableAuthenticationThrottling();
        authenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns((LoginResult?)null);
        var recovery = new AccountRecoveryRequest { Email = "someone@example.test" };
        await FailLogonsAsync(5, ThrottledHttpContext.SomeClientAddress);
        for (var attempt = 0; attempt < 2; attempt++)
            await RecoverAccountEndpoint.HandleAsync(recovery, authenticator, ThrottledHttpContext.Create(throttle), CancellationToken.None);

        var logonResult = await LogonEndpoint.HandleAsync(null, someLogin, authenticator, ThrottledHttpContext.Create(throttle), CancellationToken.None);
        var recoveryResult = await RecoverAccountEndpoint.HandleAsync(recovery, authenticator, ThrottledHttpContext.Create(throttle), CancellationToken.None);

        logonResult.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.UnauthorizedHttpResult>();
        recoveryResult.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.NoContent>();
    }

    [Test]
    public async Task InternalAddressWithForwardedForHeader_WhenLockByClientAddressIsOn_ShouldLogAnErrorAndStillLogOn()
    {
        new SecurityManagementOptions().UseLogonLockByClientAddress();
        var throttleLogger = Substitute.For<ILogger<AuthenticationRequestThrottle>>();
        using var loggingThrottle = new AuthenticationRequestThrottle(timeProvider, throttleLogger);
        authenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(new LoginResult());
        var httpContext = ThrottledHttpContext.Create(loggingThrottle, IPAddress.Parse("10.1.2.3"));
        httpContext.Request.Headers["X-Forwarded-For"] = "203.0.113.99";

        var result = await LogonEndpoint.HandleAsync(null, someLogin, authenticator, httpContext, CancellationToken.None);

        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.Ok<LoginResult>>();
        throttleLogger.ReceivedCalls()
            .Where(call => call.GetMethodInfo().Name == nameof(ILogger.Log))
            .Select(call => call.GetArguments()[0])
            .Should().ContainSingle().Which.Should().Be(LogLevel.Error);
    }

    [Test]
    public async Task InternalAddressWithForwardedForHeader_WhenLockByClientAddressIsOff_ShouldNotLog()
    {
        var throttleLogger = Substitute.For<ILogger<AuthenticationRequestThrottle>>();
        using var loggingThrottle = new AuthenticationRequestThrottle(timeProvider, throttleLogger);
        authenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(new LoginResult());
        var httpContext = ThrottledHttpContext.Create(loggingThrottle, IPAddress.Parse("10.1.2.3"));
        httpContext.Request.Headers["X-Forwarded-For"] = "203.0.113.99";

        await LogonEndpoint.HandleAsync(null, someLogin, authenticator, httpContext, CancellationToken.None);

        throttleLogger.ReceivedCalls().Should().NotContain(call => call.GetMethodInfo().Name == nameof(ILogger.Log));
    }

    [Test]
    public async Task FiveLogonsThatThrow_WhenLoggingOnWithTheRightPassword_ShouldCallAuthenticator()
    {
        authenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).ThrowsAsync(new InvalidOperationException("unavailable"));
        for (var attempt = 0; attempt < 5; attempt++)
        {
            var failingLogon = () => LogonEndpoint.HandleAsync(null, someLogin, authenticator, ThrottledHttpContext.Create(throttle), CancellationToken.None);
            await failingLogon.Should().ThrowAsync<InvalidOperationException>();
        }
        authenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(new LoginResult());

        var result = await LogonEndpoint.HandleAsync(null, someLogin, authenticator, ThrottledHttpContext.Create(throttle), CancellationToken.None);

        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.Ok<LoginResult>>();
    }

    [TestCase(null)]
    [TestCase("   ")]
    public async Task BlankEmail_WhenRecoveringAccount_ShouldAnswerNoContentWithoutCallingAuthenticator(string? blankEmail)
    {
        var result = await RecoverAccountEndpoint.HandleAsync(new AccountRecoveryRequest { Email = blankEmail! }, authenticator, ThrottledHttpContext.Create(throttle), CancellationToken.None);

        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.NoContent>();
        await authenticator.DidNotReceive().RecoverAccountAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [TestCase(null)]
    [TestCase("   ")]
    public async Task BlankEmail_WhenValidatingAccountRecovery_ShouldAnswerBadRequestWithoutCallingAuthenticator(string? blankEmail)
    {
        var result = await ValidateRecoverAccountEndpoint.HandleAsync(
            new AccountRecoveryValidationRequest { Email = blankEmail!, ValidationCode = "12345678" }, authenticator, ThrottledHttpContext.Create(throttle), CancellationToken.None);

        result.Should().BeOfType<Microsoft.AspNetCore.Http.HttpResults.BadRequest>();
        await authenticator.DidNotReceive().ValidateAccountRecoveryAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    private async Task FailLogonsAsync(int count, IPAddress clientAddress)
    {
        for (var attempt = 0; attempt < count; attempt++)
            await LogonEndpoint.HandleAsync(null, someLogin, authenticator, ThrottledHttpContext.Create(throttle, clientAddress), CancellationToken.None);
    }

    private static void ShouldBeTooManyRequests(IResult result, HttpContext httpContext, string expectedRetryAfter)
    {
        result.Should().BeAssignableTo<IStatusCodeHttpResult>()
            .Which.StatusCode.Should().Be(StatusCodes.Status429TooManyRequests);
        httpContext.Response.Headers.RetryAfter.ToString().Should().Be(expectedRetryAfter);
    }
}
