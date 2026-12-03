using System;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Cause.SecurityManagement.Controllers;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Authentication.MultiFactor;
using Cause.SecurityManagement.Core.Authentication.Throttling;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Models.ValidationCode;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using NSubstitute;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Authentication.Throttling;

[TestFixture]
public class SharedThrottleRegistrationTests
{
    private IUserValidationCodeRepository validationCodeRepository;
    private ServiceProvider provider;
    private IServiceScope scope;

    [SetUp]
    public void SetUpTest()
    {
        validationCodeRepository = Substitute.For<IUserValidationCodeRepository>();
        var services = new ServiceCollection();
        services.InjectSecurityServices<User>();
        services.AddScoped(_ => validationCodeRepository);
        provider = services.BuildServiceProvider();
        scope = provider.CreateScope();
    }

    [TearDown]
    public void TearDownTest()
    {
        scope.Dispose();
        provider.Dispose();
        AuthenticationThrottlingHttpContextExtensions.ResetDefaultThrottle();
        _ = new SecurityManagementOptions();
    }

    [Test]
    public void InjectedThrottle_WhenResolvedByTheHostAndByAnEndpoint_ShouldBeTheSameInstance()
    {
        var hostThrottle = provider.GetRequiredService<AuthenticationRequestThrottle>();
        var httpContext = new DefaultHttpContext { RequestServices = scope.ServiceProvider };

        var endpointThrottle = httpContext.GetAuthenticationRequestThrottle();

        endpointThrottle.Should().BeSameAs(hostThrottle);
        scope.ServiceProvider.GetRequiredService<AuthenticationRequestThrottle>().Should().BeSameAs(hostThrottle);
    }

    [Test]
    public void InjectedLimiter_WhenResolvedFromTheRootAndAScope_ShouldBeTheSameInstance()
    {
        var hostLimiter = provider.GetRequiredService<ValidationCodeAttemptLimiter>();

        var scopedLimiter = scope.ServiceProvider.GetRequiredService<ValidationCodeAttemptLimiter>();

        scopedLimiter.Should().BeSameAs(hostLimiter);
    }

    [Test]
    public async Task TwoRecoveriesStartedByTheHost_WhenTheLibraryRecoversTheSameAccount_ShouldAnswerTooManyRequests()
    {
        var hostThrottle = provider.GetRequiredService<AuthenticationRequestThrottle>();
        hostThrottle.TryStartAccountRecovery("someone@example.test");
        hostThrottle.TryStartAccountRecovery("someone@example.test");
        var authenticator = Substitute.For<IUserAuthenticator>();
        var controller = CreateAuthenticationController(authenticator);

        var result = await controller.RecoverAccountAsync(new AccountRecoveryRequest { Email = "someone@example.test" });

        result.Should().BeOfType<StatusCodeResult>()
            .Which.StatusCode.Should().Be(StatusCodes.Status429TooManyRequests);
        controller.Response.Headers.RetryAfter.ToString().Should().Be("600");
        await authenticator.DidNotReceive().RecoverAccountAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task HourlyCapUsedByTheHost_WhenTheLibraryChecksACode_ShouldRefuseWithoutReadingTheCode()
    {
        var user = new User { Id = Guid.NewGuid() };
        var hostLimiter = provider.GetRequiredService<ValidationCodeAttemptLimiter>();
        for (var attempt = 0; attempt < ValidationCodeAttemptLimiter.MaximumFailuresPerHour; attempt++)
        {
            hostLimiter.RecordNewCode(user.Id, ValidationCodeType.MultiFactorLogin);
            hostLimiter.BeginAttempt(user.Id, ValidationCodeType.MultiFactorLogin, codeCanBeDeleted: true);
        }
        var handler = scope.ServiceProvider.GetRequiredService<IAuthenticationMultiFactorHandler<User>>();

        var isValid = await handler.CodeIsValidAsync(user, "123456", ValidationCodeType.MultiFactorLogin);

        isValid.Should().BeFalse();
        await validationCodeRepository.DidNotReceive().ConsumeValidCodeAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<ValidationCodeType>(), Arg.Any<CancellationToken>());
    }

    private AuthenticationController CreateAuthenticationController(IUserAuthenticator authenticator)
    {
        var controller = new AuthenticationController(
            Substitute.For<ICurrentUserService>(),
            authenticator,
            Substitute.For<IUserTokenRefresher>(),
            Substitute.For<IMobileVersionValidator>(),
            Substitute.For<ILogger<AuthenticationController>>());
        controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext { RequestServices = scope.ServiceProvider } };
        return controller;
    }
}
