using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Cause.SecurityManagement.Controllers;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Controllers;

[TestFixture]
public class RefreshFailureLoggingTests
{
    private const string AccessToken = "access-token-value-that-must-stay-private";
    private const string RefreshToken = "refresh-token-value-that-must-stay-private";
    private const string SomeUserId = "11111111-2222-3333-4444-555555555555";

    private readonly TokenRefreshResult tokens = new() { AccessToken = AccessToken, RefreshToken = RefreshToken };

    public static IEnumerable<TestCaseData> UserRefreshFailures
    {
        get
        {
            yield return new TestCaseData(new InvalidTokenException(AccessToken, new Exception()));
            yield return new TestCaseData(new SecurityTokenExpiredException());
            yield return new TestCaseData(new SecurityTokenException());
            yield return new TestCaseData(new InvalidTokenUserException(AccessToken, RefreshToken, SomeUserId));
        }
    }

    public static IEnumerable<TestCaseData> ExternalSystemRefreshFailures
    {
        get
        {
            yield return new TestCaseData(new InvalidTokenException(AccessToken, new Exception()));
            yield return new TestCaseData(new SecurityTokenException());
        }
    }

    [TestCaseSource(nameof(UserRefreshFailures))]
    public async Task UserRefreshFailure_WhenRefreshingThroughController_ShouldNotLogAnyTokenValue(Exception failure)
    {
        var logger = new CapturingLogger<AuthenticationController>();
        var controller = CreateUserController(logger, failure);

        await controller.GetNewAccessTokenAsync(tokens);

        logger.CapturedText.Should().NotBeEmpty();
        logger.CapturedText.Should().NotContain(AccessToken).And.NotContain(RefreshToken);
    }

    [Test]
    public async Task UnknownUser_WhenRefreshingThroughController_ShouldLogTheUserId()
    {
        var logger = new CapturingLogger<AuthenticationController>();
        var controller = CreateUserController(logger, new InvalidTokenUserException(AccessToken, RefreshToken, SomeUserId));

        await controller.GetNewAccessTokenAsync(tokens);

        logger.CapturedText.Should().Contain(SomeUserId);
    }

    [Test]
    public async Task CancelledRequest_WhenRefreshingThroughController_ShouldRethrowAndLogNothing()
    {
        var logger = new CapturingLogger<AuthenticationController>();
        var controller = CreateUserController(logger, new OperationCanceledException());

        var act = () => controller.GetNewAccessTokenAsync(tokens);

        await act.Should().ThrowAsync<OperationCanceledException>();
        logger.CapturedText.Should().BeEmpty();
    }

    [TestCaseSource(nameof(ExternalSystemRefreshFailures))]
    public async Task ExternalSystemRefreshFailure_WhenRefreshingThroughController_ShouldNotLogAnyTokenValue(Exception failure)
    {
        var logger = new CapturingLogger<ExternalSystemAuthenticationController>();
        var service = Substitute.For<IExternalSystemAuthenticationService>();
        service.RefreshAccessTokenAsync(AccessToken, RefreshToken, Arg.Any<CancellationToken>()).ThrowsAsync(failure);
        var controller = new ExternalSystemAuthenticationController(service, logger)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
        };

        await controller.RefreshForExternalSystemAsync(tokens);

        logger.CapturedText.Should().NotBeEmpty();
        logger.CapturedText.Should().NotContain(AccessToken).And.NotContain(RefreshToken);
    }

    private static AuthenticationController CreateUserController(ILogger<AuthenticationController> logger, Exception failure)
    {
        var userTokenRefresher = Substitute.For<IUserTokenRefresher>();
        userTokenRefresher.GetNewAccessTokenAsync(AccessToken, RefreshToken, Arg.Any<CancellationToken>()).ThrowsAsync(failure);
        return new AuthenticationController(
            Substitute.For<ICurrentUserService>(),
            Substitute.For<IUserAuthenticator>(),
            userTokenRefresher,
            Substitute.For<IMobileVersionValidator>(),
            logger)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
        };
    }

    private sealed class CapturingLogger<T> : ILogger<T>
    {
        private readonly List<string> entries = [];

        public string CapturedText => string.Join(Environment.NewLine, entries);

        public IDisposable BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception exception, Func<TState, Exception, string> formatter)
        {
            entries.Add(formatter(state, exception));
            if (exception != null)
                entries.Add(exception.ToString());
        }
    }
}
