using AwesomeAssertions;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Wolverine.ExternalSystem;
using Cause.SecurityManagement.Wolverine.Features.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using NUnit.Framework;

namespace Cause.SecurityManagement.Wolverine.Tests.Features;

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
    public async Task UserRefreshFailure_WhenRefreshingThroughEndpoint_ShouldNotLogAnyTokenValue(Exception failure)
    {
        var logger = new CapturingLogger<RefreshEndpoint>();
        var tokenRefresher = Substitute.For<IEntityTokenRefresher>();
        tokenRefresher.GetNewAccessTokenAsync(AccessToken, RefreshToken, Arg.Any<CancellationToken>()).ThrowsAsync(failure);

        await RefreshEndpoint.HandleAsync(tokens, new DefaultHttpContext(), tokenRefresher, logger, CancellationToken.None);

        logger.CapturedText.Should().NotBeEmpty();
        logger.CapturedText.Should().NotContain(AccessToken).And.NotContain(RefreshToken);
    }

    [Test]
    public async Task UnknownUser_WhenRefreshingThroughEndpoint_ShouldLogTheUserId()
    {
        var logger = new CapturingLogger<RefreshEndpoint>();
        var tokenRefresher = Substitute.For<IEntityTokenRefresher>();
        tokenRefresher.GetNewAccessTokenAsync(AccessToken, RefreshToken, Arg.Any<CancellationToken>())
            .ThrowsAsync(new InvalidTokenUserException(AccessToken, RefreshToken, SomeUserId));

        await RefreshEndpoint.HandleAsync(tokens, new DefaultHttpContext(), tokenRefresher, logger, CancellationToken.None);

        logger.CapturedText.Should().Contain(SomeUserId);
    }

    [Test]
    public async Task CancelledRequest_WhenRefreshingThroughEndpoint_ShouldRethrowAndLogNothing()
    {
        var logger = new CapturingLogger<RefreshEndpoint>();
        var tokenRefresher = Substitute.For<IEntityTokenRefresher>();
        tokenRefresher.GetNewAccessTokenAsync(AccessToken, RefreshToken, Arg.Any<CancellationToken>()).ThrowsAsync(new OperationCanceledException());

        var act = () => RefreshEndpoint.HandleAsync(tokens, new DefaultHttpContext(), tokenRefresher, logger, CancellationToken.None);

        await act.Should().ThrowAsync<OperationCanceledException>();
        logger.CapturedText.Should().BeEmpty();
    }

    [TestCaseSource(nameof(ExternalSystemRefreshFailures))]
    public async Task ExternalSystemRefreshFailure_WhenRefreshingThroughEndpoint_ShouldNotLogAnyTokenValue(Exception failure)
    {
        var logger = new CapturingLogger<ExternalSystemRefreshEndpoint>();
        var service = Substitute.For<IExternalSystemAuthenticationService>();
        service.RefreshAccessTokenAsync(AccessToken, RefreshToken, Arg.Any<CancellationToken>()).ThrowsAsync(failure);

        await ExternalSystemRefreshEndpoint.HandleAsync(tokens, new DefaultHttpContext(), service, logger, CancellationToken.None);

        logger.CapturedText.Should().NotBeEmpty();
        logger.CapturedText.Should().NotContain(AccessToken).And.NotContain(RefreshToken);
    }

    private sealed class CapturingLogger<T> : ILogger<T>
    {
        private readonly List<string> entries = [];

        public string CapturedText => string.Join(Environment.NewLine, entries);

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            entries.Add(formatter(state, exception));
            if (exception != null)
                entries.Add(exception.ToString());
        }
    }
}
