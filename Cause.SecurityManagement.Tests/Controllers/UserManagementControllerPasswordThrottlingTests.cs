using System;
using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Security.Claims;
using System.Threading;
using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Authentication.Throttling;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Tests.TestHosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Controllers;

[TestFixture]
public class UserManagementControllerPasswordThrottlingTests
{
    private const string WrongPassword = "wrongPassword";
    private const string RightPassword = "rightPassword";
    private readonly Guid someUserId = Guid.Parse("3f6c1d2b-8e47-4b90-9c15-27d4f8a1b6e3");

    private IUserManagementService<User> userService;
    private ICurrentUserService currentUserService;
    private ManualTimeProvider timeProvider;
    private CapturingLogger<AuthenticationRequestThrottle> throttleLogger;
    private AuthenticationRequestThrottle throttle;
    private TestableUserManagementController controller;

    [SetUp]
    public void SetUpTest()
    {
        _ = new SecurityManagementOptions();
        AuthenticationThrottlingHttpContextExtensions.ResetDefaultThrottle();
        userService = Substitute.For<IUserManagementService<User>>();
        userService.ChangeOwnPasswordAsync(Arg.Any<Guid>(), Arg.Any<string>(), WrongPassword, Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(false);
        userService.ChangeOwnPasswordAsync(Arg.Any<Guid>(), Arg.Any<string>(), RightPassword, Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(true);
        currentUserService = Substitute.For<ICurrentUserService>();
        timeProvider = new ManualTimeProvider();
        throttleLogger = new CapturingLogger<AuthenticationRequestThrottle>();
        throttle = new AuthenticationRequestThrottle(timeProvider, throttleLogger);
        controller = new TestableUserManagementController(userService, new TestDeactivationPolicy());
        UseNewRequest(someUserId);
    }

    [TearDown]
    public void TearDownTest()
    {
        throttle.Dispose();
        AuthenticationThrottlingHttpContextExtensions.ResetDefaultThrottle();
        _ = new SecurityManagementOptions();
    }

    [Test]
    public void FiveWrongCurrentPasswords_WhenTryingAgainImmediately_ShouldAnswerTooManyRequestsWithoutCallingService()
    {
        FailCurrentPasswordChecks(someUserId, 5);
        timeProvider.Advance(TimeSpan.FromSeconds(10));
        UseNewRequest(someUserId);

        var result = controller.ChangePassword(CreateBody(RightPassword));

        ShouldBeTooManyRequests(result, "20");
        userService.ReceivedWithAnyArgs(5).ChangeOwnPasswordAsync(default, default, default, default, default);
    }

    [Test]
    public void FourWrongCurrentPasswords_WhenTryingAgainImmediately_ShouldCallService()
    {
        FailCurrentPasswordChecks(someUserId, 4);
        UseNewRequest(someUserId);

        var result = controller.ChangePassword(CreateBody(WrongPassword));

        result.Should().BeOfType<NotFoundResult>();
    }

    [Test]
    public void SlowedDownPasswordChange_WhenEachOpeningIsUsed_ShouldDoubleTheWaitUpToFiveMinutes()
    {
        FailCurrentPasswordChecks(someUserId, 5);
        var observedWaits = new string[6];
        var waitBeforeOpening = TimeSpan.FromSeconds(30);

        for (var opening = 0; opening < observedWaits.Length; opening++)
        {
            timeProvider.Advance(waitBeforeOpening);
            FailCurrentPasswordChecks(someUserId, 1);
            UseNewRequest(someUserId);
            controller.ChangePassword(CreateBody(WrongPassword));
            observedWaits[opening] = controller.Response.Headers.RetryAfter.ToString();
            waitBeforeOpening = TimeSpan.FromSeconds(int.Parse(observedWaits[opening]));
        }

        observedWaits.Should().Equal("60", "120", "240", "300", "300", "300");
    }

    [Test]
    public void SlowedDownPasswordChange_WhenThirtySecondsHavePassed_ShouldAcceptOneAttemptThenAnswerTooManyRequests()
    {
        FailCurrentPasswordChecks(someUserId, 5);
        timeProvider.Advance(TimeSpan.FromSeconds(30));
        UseNewRequest(someUserId);

        var acceptedResult = controller.ChangePassword(CreateBody(WrongPassword));
        UseNewRequest(someUserId);
        var refusedResult = controller.ChangePassword(CreateBody(RightPassword));

        acceptedResult.Should().BeOfType<NotFoundResult>();
        ShouldBeTooManyRequests(refusedResult, "60");
        userService.ReceivedWithAnyArgs(6).ChangeOwnPasswordAsync(default, default, default, default, default);
    }

    [Test]
    public void FiveWrongCurrentPasswords_WhenAnotherUserChangesPassword_ShouldCallService()
    {
        var anotherUserId = Guid.NewGuid();
        FailCurrentPasswordChecks(someUserId, 5);
        UseNewRequest(anotherUserId);

        var result = controller.ChangePassword(CreateBody(WrongPassword));

        result.Should().BeOfType<NotFoundResult>();
        userService.Received(1).ChangeOwnPasswordAsync(anotherUserId, Arg.Any<string>(), WrongPassword, Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public void FiveFailedLogonsOfTheUser_WhenChangingPassword_ShouldCallService()
    {
        var clientAddress = IPAddress.Parse("192.0.2.10");
        for (var failure = 0; failure < 5; failure++)
        {
            throttle.TryBeginLogon(someUserId.ToString("N"), clientAddress);
            throttle.RecordFailedLogon(someUserId.ToString("N"), clientAddress);
        }
        UseNewRequest(someUserId);

        var result = controller.ChangePassword(CreateBody(WrongPassword));

        result.Should().BeOfType<NotFoundResult>();
    }

    [Test]
    public void FiveWrongCurrentPasswords_WhenTheUserLogsOn_ShouldNotBeSlowedDown()
    {
        FailCurrentPasswordChecks(someUserId, 5);

        var decision = throttle.TryBeginLogon(someUserId.ToString("N"), IPAddress.Parse("192.0.2.10"));

        decision.IsAllowed.Should().BeTrue();
    }

    [Test]
    public void FourWrongCurrentPasswordsThenSuccess_WhenFailingTwiceMore_ShouldStillCallService()
    {
        FailCurrentPasswordChecks(someUserId, 4);
        UseNewRequest(someUserId);
        controller.ChangePassword(CreateBody(RightPassword));
        FailCurrentPasswordChecks(someUserId, 2);
        UseNewRequest(someUserId);

        var result = controller.ChangePassword(CreateBody(WrongPassword));

        result.Should().BeOfType<NotFoundResult>();
    }

    [Test]
    public void FourWrongCurrentPasswords_WhenFifteenMinutesPassBeforeTheNextFailures_ShouldStillCallService()
    {
        FailCurrentPasswordChecks(someUserId, 4);
        timeProvider.Advance(TimeSpan.FromMinutes(15));
        FailCurrentPasswordChecks(someUserId, 4);
        UseNewRequest(someUserId);

        var result = controller.ChangePassword(CreateBody(WrongPassword));

        result.Should().BeOfType<NotFoundResult>();
    }

    [Test]
    public void ThrottlingDisabled_WhenFailingSixTimes_ShouldCallServiceEveryTime()
    {
        new SecurityManagementOptions().DisableAuthenticationThrottling();
        FailCurrentPasswordChecks(someUserId, 5);
        UseNewRequest(someUserId);

        var result = controller.ChangePassword(CreateBody(WrongPassword));

        result.Should().BeOfType<NotFoundResult>();
        userService.ReceivedWithAnyArgs(6).ChangeOwnPasswordAsync(default, default, default, default, default);
        throttleLogger.Warnings.Should().BeEmpty();
    }

    [Test]
    public void FiveWrongCurrentPasswords_WhenTheSlowdownStarts_ShouldWarnOnceWithTheUserIdOnly()
    {
        FailCurrentPasswordChecks(someUserId, 7);

        throttleLogger.Warnings.Should().ContainSingle()
            .Which.Should().Contain("slowed down").And.Contain(someUserId.ToString()).And.NotContain(WrongPassword);
    }

    [Test]
    public void FiveChecksThatThrow_WhenChangingWithTheRightPassword_ShouldCallService()
    {
        userService.ChangeOwnPasswordAsync(Arg.Any<Guid>(), Arg.Any<string>(), WrongPassword, Arg.Any<string>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new InvalidOperationException("unavailable"));
        for (var attempt = 0; attempt < 5; attempt++)
        {
            UseNewRequest(someUserId);
            var failingChange = () => controller.ChangePassword(CreateBody(WrongPassword));
            failingChange.Should().Throw<InvalidOperationException>();
        }
        UseNewRequest(someUserId);

        var result = controller.ChangePassword(CreateBody(RightPassword));

        result.Should().BeOfType<NoContentResult>();
    }

    [Test]
    public void MissingCurrentPassword_WhenRefused_ShouldAnswerBadRequestWithoutConsumingTheLimit()
    {
        for (var attempt = 0; attempt < 6; attempt++)
        {
            UseNewRequest(someUserId);
            controller.ChangePassword(CreateBody(null)).Should().BeOfType<BadRequestObjectResult>();
        }
        UseNewRequest(someUserId);

        var result = controller.ChangePassword(CreateBody(WrongPassword));

        result.Should().BeOfType<NotFoundResult>();
    }

    [Test]
    public void MissingCurrentPassword_WhenAcceptedAndServiceFailsSixTimes_ShouldNeverAnswerTooManyRequests()
    {
        new SecurityManagementOptions().DisableCurrentPasswordValidationOnPasswordChange();
        userService.ChangeOwnPasswordAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Is<string>(value => value == null), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(false);
        for (var attempt = 0; attempt < 5; attempt++)
        {
            UseNewRequest(someUserId);
            controller.ChangePassword(CreateBody(null));
        }
        UseNewRequest(someUserId);

        var result = controller.ChangePassword(CreateBody(null));

        result.Should().BeOfType<NotFoundResult>();
        userService.ReceivedWithAnyArgs(6).ChangeOwnPasswordAsync(default, default, default, default, default);
    }

    [Test]
    public void WrongCurrentPassword_WhenMissingValuesAreAccepted_ShouldStillCountTowardTheLimit()
    {
        new SecurityManagementOptions().DisableCurrentPasswordValidationOnPasswordChange();
        FailCurrentPasswordChecks(someUserId, 5);
        UseNewRequest(someUserId);

        var result = controller.ChangePassword(CreateBody(WrongPassword));

        ShouldBeTooManyRequests(result, "30");
    }

    [Test]
    public void MissingCurrentPassword_WhenBeforeTheAcceptanceDate_ShouldCallService()
    {
        new SecurityManagementOptions().AllowMissingCurrentPasswordOnPasswordChangeUntil(DateTimeOffset.UtcNow.AddDays(1));
        userService.ChangeOwnPasswordAsync(someUserId, Arg.Any<string>(), Arg.Is<string>(value => value == null), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(true);
        UseNewRequest(someUserId);

        var result = controller.ChangePassword(CreateBody(null));

        result.Should().BeOfType<NoContentResult>();
    }

    [Test]
    public void MissingCurrentPassword_WhenTheAcceptanceDateHasPassed_ShouldAnswerBadRequest()
    {
        new SecurityManagementOptions().AllowMissingCurrentPasswordOnPasswordChangeUntil(DateTimeOffset.UtcNow.AddDays(-1));
        UseNewRequest(someUserId);

        var result = controller.ChangePassword(CreateBody(null));

        result.Should().BeOfType<BadRequestObjectResult>();
        userService.DidNotReceiveWithAnyArgs().ChangeOwnPasswordAsync(default, default, default, default, default);
    }

    private void UseNewRequest(Guid userId)
    {
        currentUserService.GetUserId().Returns(userId);
        var httpContext = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection()
                .AddSingleton(throttle)
                .AddSingleton(currentUserService)
                .BuildServiceProvider(),
            User = new ClaimsPrincipal(new ClaimsIdentity(
                [new Claim(JwtRegisteredClaimNames.Sid, userId.ToString()), new Claim(ClaimTypes.Role, SecurityRoles.User)], "Test")),
        };
        controller.ControllerContext = new ControllerContext { HttpContext = httpContext };
    }

    private void FailCurrentPasswordChecks(Guid userId, int count)
    {
        for (var attempt = 0; attempt < count; attempt++)
        {
            UseNewRequest(userId);
            controller.ChangePassword(CreateBody(WrongPassword));
        }
    }

    private static UserPassword CreateBody(string currentPassword)
    {
        return new UserPassword
        {
            CurrentPassword = currentPassword,
            Password = "newPassword",
            PasswordConfirmation = "newPassword",
        };
    }

    private void ShouldBeTooManyRequests(ActionResult result, string expectedRetryAfter)
    {
        result.Should().BeOfType<StatusCodeResult>()
            .Which.StatusCode.Should().Be(StatusCodes.Status429TooManyRequests);
        controller.Response.Headers.RetryAfter.ToString().Should().Be(expectedRetryAfter);
    }
}
