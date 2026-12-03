using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Linq;
using System.Security.Claims;
using System.Text;
using Cause.SecurityManagement.Core;
using System.Text.Json;
using System.Threading;
using Cause.SecurityManagement.Controllers;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Core.Services;
using AwesomeAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using NSubstitute;
using NUnit.Framework;
using System.Threading.Tasks;
using Cause.SecurityManagement.Core.Authentication.MultiFactor;
using Cause.SecurityManagement.Core.Authentication.Throttling;
using Cause.SecurityManagement.Models.ValidationCode;
using NSubstitute.ExceptionExtensions;
using Microsoft.IdentityModel.Tokens;
using Cause.SecurityManagement.Tests.TestHosting;

namespace Cause.SecurityManagement.Tests.Controllers;

[TestFixture]
public class AuthenticationControllerTests
{
    private ICurrentUserService currentUserService;
    private IUserAuthenticator userAuthenticator;
    private IUserTokenRefresher userTokenRefresher;
    private IMobileVersionValidator mobileVersionValidator;
    private ILogger<AuthenticationController> logger;
    private AuthenticationController controller;
    private IPasswordSetupTokenValidator passwordSetupTokenValidator;

    private readonly LoginInformations loginInformations = new()
    {
        UserName = "aUserName",
        Password = "aPassword",
    };

    [SetUp]
    public void SetUpTest()
    {
        currentUserService = Substitute.For<ICurrentUserService>();
        userAuthenticator = Substitute.For<IUserAuthenticator>();
        userTokenRefresher = Substitute.For<IUserTokenRefresher>();
        mobileVersionValidator = Substitute.For<IMobileVersionValidator>();
        logger = Substitute.For<ILogger<AuthenticationController>>();
        passwordSetupTokenValidator = Substitute.For<IPasswordSetupTokenValidator>();
        passwordSetupTokenValidator.TryConsumePresentedTokenAsync(Arg.Any<HttpContext>(), Arg.Any<CancellationToken>()).Returns(true);
        controller = new AuthenticationController(currentUserService, userAuthenticator, userTokenRefresher, mobileVersionValidator, logger)
        {
            ControllerContext = new ControllerContext
            {
                HttpContext = new DefaultHttpContext
                {
                    RequestServices = new ServiceCollection()
                        .AddSingleton(passwordSetupTokenValidator)
                        .AddSingleton(new AuthenticationRequestThrottle())
                        .AddSingleton(TestPasswordRules.Create())
                        .BuildServiceProvider()
                }
            }
        };
    }

    [Test]
    public async Task SomeUser_WhenRequestingNewValidationCode_ShouldAskAuthenticationServiceToSendCode()
    {
        var result = await controller.SendNewCodeAsync();

        result.Should().BeOfType<OkResult>();
        await userAuthenticator.Received(1).SendNewCodeAsync(Arg.Is(ValidationCodeCommunicationType.Sms), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task SomeUserWithVoiceCommunicationType_WhenRequestingNewValidationCode_ShouldAskAuthenticationServiceToSendCode()
    {
        var result = await controller.SendNewCodeAsync(ValidationCodeCommunicationType.Voice);

        result.Should().BeOfType<OkResult>();
        await userAuthenticator.Received(1).SendNewCodeAsync(Arg.Is(ValidationCodeCommunicationType.Voice), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task UserWithoutKnownValidationCode_WhenRequestingNewValidationCode_ShouldReturnError()
    {
        userAuthenticator.When(mock => mock.SendNewCodeAsync()).Do((_) => throw new UserValidationCodeNotFoundException());

        var result = await controller.SendNewCodeAsync();

        result.Should().BeOfType<UnauthorizedResult>();
    }

    [Test]
    public async Task WithoutLoginInformation_WhenLogon_ShouldReturnUnauthorize()
    {
        var result = await controller.Logon(null, null);

        result.Should().BeOfType<ActionResult<LoginResult>>();
        result.Result.Should().BeOfType<UnauthorizedResult>();
        result.Value.Should().Be(null);
    }

    [Test]
    public async Task WithInvalidInformation_WhenLogon_ShouldReturnUnauthorize()
    {
        var result = await controller.Logon(null, loginInformations);

        result.Should().BeOfType<ActionResult<LoginResult>>();
        result.Result.Should().BeOfType<UnauthorizedResult>();
        result.Value.Should().Be(null);
    }

    [Test]
    public async Task WithoutHeaderAuthorization_WhenLogon_ShouldBeAccepted()
    {
        SetupValidUserLogin();

        var result = await controller.Logon(null, loginInformations);

        await userAuthenticator.Received(1).LoginAsync(Arg.Is(loginInformations.UserName), Arg.Is(loginInformations.Password), Arg.Any<CancellationToken>());
        result.Should().BeOfType<ActionResult<LoginResult>>();
        result.Result.Should().Be(null);
        result.Value.Should().BeOfType<LoginResult>();
    }

    [Test]
    public async Task WithoutHeaderAuthorization_WhenLogonThroughHeader_ShouldBeAccepted()
    {
        SetupValidUserLogin();
        var loginInformationHeader = Convert.ToBase64String(Encoding.Default.GetBytes(Uri.EscapeDataString(JsonSerializer.Serialize(loginInformations))));

        var result = await controller.Logon(loginInformationHeader, null);

        await userAuthenticator.Received(1).LoginAsync(Arg.Is(loginInformations.UserName), Arg.Is(loginInformations.Password), Arg.Any<CancellationToken>());
        result.Should().BeOfType<ActionResult<LoginResult>>();
        result.Result.Should().Be(null);
        result.Value.Should().BeOfType<LoginResult>();
    }

    [Test]
    public async Task WithValidHeaderAuthorization_WhenLogon_ShouldBeAccepted()
    {
        SetAuthorizationHeader("Bearer aToken");
        SetupValidUserLogin();

        var result = await controller.Logon(null, loginInformations);

        result.Should().BeOfType<ActionResult<LoginResult>>();
        result.Result.Should().Be(null);
        result.Value.Should().BeOfType<LoginResult>();
    }

    [Test]
    public async Task WithInvalidHeaderAuthorization_WhenLogon_ShouldBeAccepted()
    {
        SetAuthorizationHeader("aToken");
        SetupValidUserLogin();

        var result = await controller.Logon(null, loginInformations);

        result.Should().BeOfType<ActionResult<LoginResult>>();
        result.Result.Should().Be(null);
        result.Value.Should().BeOfType<LoginResult>();
    }

    [Test]
    public async Task WithValidInformation_WhenGettingNewAccessToken_ShouldReturnNewToken()
    {
        var requestData = new TokenRefreshResult { AccessToken = "oldToken", RefreshToken = "SomeRefreshToken" };
        var newAccessToken = "newToken";
        userTokenRefresher.GetNewAccessTokenAsync(Arg.Is(requestData.AccessToken), Arg.Is(requestData.RefreshToken), Arg.Any<CancellationToken>()).Returns(newAccessToken);

        var result = await controller.GetNewAccessTokenAsync(requestData);

        result.Should().BeOfType<OkObjectResult>();
        (result as OkObjectResult)!.Value.Should().BeEquivalentTo(new { AccessToken = newAccessToken, requestData.RefreshToken });
    }

    [Test]
    public async Task UnauthorizedUser_WhenCheckingState_ShouldNotBeAuthorized()
    {
        var someRefreshToken = "twi108";
        userAuthenticator.IsLoggedInAsync(Arg.Is(someRefreshToken), Arg.Any<CancellationToken>()).Returns(false);

        var result = await controller.GetAuthenticationState(new() { RefreshToken = someRefreshToken });

        result.Should().BeFalse();
    }

    [Test]
    public async Task AuthorizedUser_WhenCheckingState_ShouldBeAuthorized()
    {
        var someRefreshToken = "twi108";
        userAuthenticator.IsLoggedInAsync(Arg.Is(someRefreshToken), Arg.Any<CancellationToken>()).Returns(true);

        var result = await controller.GetAuthenticationState(new() { RefreshToken = someRefreshToken });

        result.Should().BeTrue();
    }

    [Test]
    public async Task SomeUser_WhenChangingTemporaryPassword_ShouldUpdateIt()
    {
        var somePassword = "Valid-Passw0rd-1";
        var someUserId = Guid.NewGuid();
        var someRequest = new PasswordChangeRequest { NewPassword = somePassword };
        currentUserService.GetUserId().Returns(someUserId);
        userAuthenticator.ChangePasswordAsync(Arg.Is(somePassword), Arg.Any<CancellationToken>()).Returns(true);

        var result = await controller.UpdatePassword(someRequest);

        await userAuthenticator.Received(1).ChangePasswordAsync(Arg.Is(somePassword), Arg.Any<CancellationToken>());
        result.Should().BeOfType<NoContentResult>();
    }

    [TestCase(null)]
    [TestCase("")]
    [TestCase("   ")]
    public async Task BlankPassword_WhenChangingTemporaryPassword_ShouldReturnBadRequestWithoutChangingIt(string blankPassword)
    {
        var someRequest = new PasswordChangeRequest { NewPassword = blankPassword };

        var result = await controller.UpdatePassword(someRequest);

        result.Should().BeOfType<BadRequestObjectResult>();
        await userAuthenticator.DidNotReceive().ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task MissingRequestBody_WhenChangingTemporaryPassword_ShouldReturnBadRequest()
    {
        var result = await controller.UpdatePassword(null);

        result.Should().BeOfType<BadRequestObjectResult>();
        await userAuthenticator.DidNotReceive().ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task TokenNoLongerStored_WhenChangingTemporaryPassword_ShouldReturnUnauthorizedWithoutChangingIt()
    {
        passwordSetupTokenValidator.TryConsumePresentedTokenAsync(Arg.Any<HttpContext>(), Arg.Any<CancellationToken>()).Returns(false);

        var result = await controller.UpdatePassword(new PasswordChangeRequest { NewPassword = "Valid-Passw0rd-1" });

        result.Should().BeOfType<UnauthorizedResult>();
        await userAuthenticator.DidNotReceive().ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task UnknownOrInactiveUser_WhenChangingTemporaryPassword_ShouldReturnUnauthorized()
    {
        userAuthenticator.ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(false);

        var result = await controller.UpdatePassword(new PasswordChangeRequest { NewPassword = "Valid-Passw0rd-1" });

        result.Should().BeOfType<UnauthorizedResult>();
    }

    [Test]
    public async Task SomeUser_WhenRecoveringAccount_ShouldSendRecoveryEmail()
    {
        var someEmail = "anEmail";
        var someRequest = new AccountRecoveryRequest { Email = someEmail };

        var result = await controller.RecoverAccountAsync(someRequest);

        await userAuthenticator.Received(1).RecoverAccountAsync(Arg.Is(someEmail), Arg.Any<CancellationToken>());
        result.Should().BeOfType<NoContentResult>();
    }

    [Test]
    public async Task SomeUser_WhenValidatingRecoveryAccountWithValidCode_ShouldReturnLoginResult()
    {
        var someEmail = "anEmail";
        var someValidationCode = "aCode";
        var someRequest = new AccountRecoveryValidationRequest { Email = someEmail, ValidationCode = someValidationCode };
        var someLoginResult = new LoginResult();
        userAuthenticator.ValidateAccountRecoveryAsync(Arg.Is(someEmail), Arg.Is(someValidationCode), Arg.Any<CancellationToken>()).Returns(someLoginResult);

        var result = await controller.ValidateRecoverAccount(someRequest);

        result.Should().BeOfType<OkObjectResult>().Which.Value.Should().Be(someLoginResult);
    }

    [Test]
    public async Task SomeUser_WhenValidatingRecoveryAccountWithInvalidCode_ShouldReturnBadRequest()
    {
        var someEmail = "anEmail";
        var someValidationCode = "aCode";
        var someRequest = new AccountRecoveryValidationRequest { Email = someEmail, ValidationCode = someValidationCode };
        userAuthenticator.ValidateAccountRecoveryAsync(Arg.Is(someEmail), Arg.Is(someValidationCode), Arg.Any<CancellationToken>()).Returns((LoginResult)null);

        var result = await controller.ValidateRecoverAccount(someRequest);

        result.Should().BeOfType<BadRequestResult>();
    }

    public static IEnumerable<TestCaseData> PossibleRefreshingExceptions
    {
        get
        {
            yield return new TestCaseData(new InvalidTokenException("bla", new Exception()), "Token-Invalid", "true");
            yield return new TestCaseData(new SecurityTokenExpiredException("bla", new Exception()), "Refresh-Token-Expired", "true");
            yield return new TestCaseData(new SecurityTokenException("bla", new Exception()), "Token-Invalid", "true");
            yield return new TestCaseData(new InvalidTokenUserException("bla", "blo", "bli"), "Token-Invalid", "true");
        }
    }

    [TestCaseSource(nameof(PossibleRefreshingExceptions))]
    public async Task WithInvalidInformation_WhenGettingNewAccessToken_ShouldBeUnauthorized(Exception exception, string expectedHeader, string expectedHeaderValue)
    {
        var requestData = new TokenRefreshResult { AccessToken = "oldToken", RefreshToken = "SomeRefreshToken" };
        userTokenRefresher.GetNewAccessTokenAsync(Arg.Is(requestData.AccessToken), Arg.Is(requestData.RefreshToken), Arg.Any<CancellationToken>()).ThrowsAsync(exception);

        var result = await controller.GetNewAccessTokenAsync(requestData);

        result.Should().BeOfType<UnauthorizedResult>();
        controller.Response.Headers.TryGetValue(expectedHeader, out var resultHeaderValue);
        resultHeaderValue.Should().BeEquivalentTo(expectedHeaderValue);
    }

    [Test]
    public async Task CallerWithBearerAndRefreshToken_WhenLoggingOut_EndsTheSessionAndAnswersNoContent()
    {
        var callerId = Guid.NewGuid();
        SetCaller(callerId, "Bearer some-access-token");

        var result = await controller.Logout(new LogoutRequest { RefreshToken = "some-refresh-token" });

        result.Should().BeOfType<NoContentResult>();
        await userTokenRefresher.Received(1).EndSessionAsync(callerId, "some-access-token", "some-refresh-token", Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task CallerWithoutBody_WhenLoggingOut_EndsTheSessionOfTheBearerToken()
    {
        var callerId = Guid.NewGuid();
        SetCaller(callerId, "Bearer some-access-token");

        var result = await controller.Logout(null);

        result.Should().BeOfType<NoContentResult>();
        await userTokenRefresher.Received(1).EndSessionAsync(callerId, "some-access-token", null, Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task CallerWithoutSid_WhenLoggingOut_AnswersNoContentWithoutAnEntity()
    {
        SetCaller(null, "Bearer some-access-token");

        var result = await controller.Logout(null);

        result.Should().BeOfType<NoContentResult>();
        await userTokenRefresher.Received(1).EndSessionAsync(Guid.Empty, "some-access-token", null, Arg.Any<CancellationToken>());
    }

    [Test]
    public void LogoutAction_ShouldBeAPostAllowedToEverySessionRole()
    {
        var action = typeof(BaseAuthenticationController).GetMethod(nameof(BaseAuthenticationController.Logout));

        var route = action!.GetCustomAttributes(typeof(RouteAttribute), true).Cast<RouteAttribute>().Single();
        var roles = action.GetCustomAttributes(typeof(AuthorizeByRolesAttribute), true).Cast<AuthorizeByRolesAttribute>().Single();

        route.Template.Should().Be("Logout");
        action.GetCustomAttributes(typeof(HttpPostAttribute), true).Should().ContainSingle();
        roles.Roles!.Split(',').Should().BeEquivalentTo(SecurityRoles.User, SecurityRoles.UserLoginWithMultiFactor, SecurityRoles.UserPasswordSetup, SecurityRoles.UserRecovery);
    }

    private void SetCaller(Guid? callerId, string authorizationHeader)
    {
        var claims = callerId == null ? Array.Empty<Claim>() : [new Claim(JwtRegisteredClaimNames.Sid, callerId.ToString())];
        controller.ControllerContext.HttpContext.User = new ClaimsPrincipal(new ClaimsIdentity(claims, "Test"));
        controller.ControllerContext.HttpContext.Request.Headers.Authorization = authorizationHeader;
    }

    private void SetupValidUserLogin()
    {
        var someLoginResult = new LoginResult();

        userAuthenticator.LoginAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(someLoginResult);
    }

    private void SetAuthorizationHeader(string value)
    {
        var httpContext = new DefaultHttpContext();
        httpContext.Request.Headers["Authorization"] = value;
    }
}