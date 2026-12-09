using System;
using System.Threading.Tasks;
using System.Threading;
using Cause.SecurityManagement.Controllers;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Authentication.Exceptions;
using AwesomeAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Controllers;

[TestFixture]
public class ExternalSystemAuthenticationControllerTests
{
    private ExternalSystemAuthenticationController controller;    
    private IExternalSystemAuthenticationService externalSystemAuthenticationService;
    private readonly ExternalSystemLoginInformations externalSystemLoginInformations = new()
    {
        Apikey = "anApiKey"
    };

    [SetUp]
    public void Setup()
    {
        externalSystemAuthenticationService = Substitute.For<IExternalSystemAuthenticationService>();
        controller = new ExternalSystemAuthenticationController(externalSystemAuthenticationService, Substitute.For<ILogger<ExternalSystemAuthenticationController>>())
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() },
        };
    }

    [Test]
    public async Task WithoutLoginInformations_WhenLogonForExternalSystem_ShouldReturnUnauthorize()
    {
        var result = await controller.Logon(null);

        result.Should().BeOfType<ActionResult<LoginResult>>();
        result.Result.Should().BeOfType<UnauthorizedResult>();
        result.Value.Should().Be(null);
    }

    [Test]
    public async Task WithInvalidLoginInformations_WhenLogonForExternalSystem_ShouldReturnUnauthorize()
    {
        var result = await controller.Logon(externalSystemLoginInformations);

        result.Should().BeOfType<ActionResult<LoginResult>>();
        result.Result.Should().BeOfType<UnauthorizedResult>();
        result.Value.Should().Be(null);
    }

    [Test]
    public async Task WithoutHeaderAuthorization_WhenLogonForExternalSystem_ShouldBeAccepted()
    {
        SetupValidExternalSystemLogin();

        var result = await controller.Logon(externalSystemLoginInformations);

        result.Should().BeOfType<ActionResult<LoginResult>>();
        result.Result.Should().Be(null);
        result.Value.Should().BeOfType<LoginResult>();
    }

    [Test]
    public async Task WithValidHeaderAuthorization_WhenLogonForExternalSystem_ShouldBeAccepted()
    {
        SetAuthorizationHeader("Bearer aToken");
        SetupValidExternalSystemLogin();

        var result = await controller.Logon(externalSystemLoginInformations);

        result.Should().BeOfType<ActionResult<LoginResult>>();
        result.Result.Should().Be(null);
        result.Value.Should().BeOfType<LoginResult>();
    }

    [Test]
    public async Task WithInvalidHeaderAuthorization_WhenLogonForExternalSystem_ShouldBeAccepted()
    {
        SetAuthorizationHeader("aToken");
        SetupValidExternalSystemLogin();

        var result = await controller.Logon(externalSystemLoginInformations);

        result.Should().BeOfType<ActionResult<LoginResult>>();
        result.Result.Should().Be(null);
        result.Value.Should().BeOfType<LoginResult>();
    }

    private void SetupValidExternalSystemLogin()
    {
        var aToken = new ExternalSystemToken();
        var aExternalSystem = new ExternalSystem();

        externalSystemAuthenticationService.LoginAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns((aToken, aExternalSystem));
    }

    private void SetAuthorizationHeader(string value)
    {
        var httpContext = new DefaultHttpContext();
        httpContext.Request.Headers["Authorization"] = value;
    }

    [Test]
    public async Task SeveralSystemsSharingTheApiKey_WhenLogonForExternalSystem_ShouldLetTheExceptionSurfaceAsAServerError()
    {
        externalSystemAuthenticationService.LoginAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new DuplicateApiKeyException([Guid.NewGuid(), Guid.NewGuid()]));

        var act = () => controller.Logon(externalSystemLoginInformations);

        await act.Should().ThrowAsync<DuplicateApiKeyException>();
    }

    [Test]
    public async Task UnknownOrInactiveSystem_WhenRefreshingForExternalSystem_ShouldReturnUnauthorizeAndFlagTheTokenAsInvalid()
    {
        var systemId = Guid.NewGuid().ToString();
        externalSystemAuthenticationService.RefreshAccessTokenAsync("access", "refresh", Arg.Any<CancellationToken>())
            .ThrowsAsync(new InvalidTokenUserException("access", "refresh", systemId));
        controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() };

        var result = await controller.RefreshForExternalSystemAsync(new TokenRefreshResult { AccessToken = "access", RefreshToken = "refresh" });

        result.Should().BeOfType<UnauthorizedResult>();
        controller.HttpContext.Response.Headers.Should().ContainKey("Token-Invalid");
    }
}