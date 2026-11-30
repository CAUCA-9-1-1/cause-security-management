using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Models;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using NSubstitute;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Services;

[TestFixture]
public class PasswordSetupTokenValidatorTests
{
    private readonly Guid someUserId = Guid.NewGuid();
    private IUserRepository<User> userRepository;
    private ICurrentUserService currentUserService;
    private PasswordSetupTokenValidator<User> validator;

    [SetUp]
    public void SetUp()
    {
        userRepository = Substitute.For<IUserRepository<User>>();
        currentUserService = Substitute.For<ICurrentUserService>();
        currentUserService.GetUserId().Returns(someUserId);
        validator = new PasswordSetupTokenValidator<User>(userRepository, currentUserService);
    }

    [Test]
    public async Task StoredToken_WhenValidating_ShouldBeActive()
    {
        userRepository.ConsumeTemporaryTokenAsync(someUserId, "someToken", Arg.Any<CancellationToken>()).Returns(true);

        var result = await validator.TryConsumePresentedTokenAsync(CreateContext("Bearer someToken"));

        result.Should().BeTrue();
    }

    [Test]
    public async Task TokenNotStoredAnymore_WhenValidating_ShouldNotBeActive()
    {
        userRepository.ConsumeTemporaryTokenAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(false);

        var result = await validator.TryConsumePresentedTokenAsync(CreateContext("Bearer someToken"));

        result.Should().BeFalse();
    }

    [TestCase(null)]
    [TestCase("")]
    [TestCase("Basic someToken")]
    [TestCase("Bearer ")]
    public async Task MissingOrUnsupportedAuthorizationHeader_WhenValidating_ShouldNotBeActiveWithoutQueryingTheStore(string header)
    {
        var result = await validator.TryConsumePresentedTokenAsync(CreateContext(header));

        result.Should().BeFalse();
        await userRepository.DidNotReceive().ConsumeTemporaryTokenAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task UnknownCurrentUser_WhenValidating_ShouldNotBeActiveWithoutQueryingTheStore()
    {
        currentUserService.GetUserId().Returns(Guid.Empty);

        var result = await validator.TryConsumePresentedTokenAsync(CreateContext("Bearer someToken"));

        result.Should().BeFalse();
        await userRepository.DidNotReceive().ConsumeTemporaryTokenAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task NoValidatorRegistered_WhenCheckingThePresentedToken_ShouldNotBlockTheRequest()
    {
        var context = new DefaultHttpContext { RequestServices = new ServiceCollection().BuildServiceProvider() };

        var result = await context.TryConsumePresentedTemporaryTokenAsync();

        result.Should().BeTrue();
    }

    [Test]
    public async Task NoValidatorRegistered_WhenCheckingTwice_ShouldLogASingleWarningWithoutRequestData()
    {
        PasswordSetupTokenHttpContextExtensions.ResetMissingValidatorWarning();
        var logger = Substitute.For<ILogger>();
        var loggerFactory = Substitute.For<ILoggerFactory>();
        loggerFactory.CreateLogger(Arg.Any<string>()).Returns(logger);
        var context = new DefaultHttpContext { RequestServices = new ServiceCollection().AddSingleton(loggerFactory).BuildServiceProvider() };
        context.Request.Headers.Authorization = "Bearer secretToken";

        var first = await context.TryConsumePresentedTemporaryTokenAsync();
        var second = await context.TryConsumePresentedTemporaryTokenAsync();

        first.Should().BeTrue();
        second.Should().BeTrue();
        var warnings = logger.ReceivedCalls()
            .Where(call => call.GetMethodInfo().Name == nameof(ILogger.Log) && (LogLevel)call.GetArguments()[0] == LogLevel.Warning)
            .ToList();
        warnings.Should().HaveCount(1);
        warnings[0].GetArguments()[2]!.ToString().Should().NotContain("secretToken");
    }

    private static DefaultHttpContext CreateContext(string authorizationHeader)
    {
        var context = new DefaultHttpContext();
        if (authorizationHeader != null)
            context.Request.Headers.Authorization = authorizationHeader;
        return context;
    }
}
