using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Threading;
using System.Reflection;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Threading.Tasks;
using AwesomeAssertions;
using Cause.SecurityManagement.Controllers;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Authentication.Throttling;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Passwords;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Tests.TestHosting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ApplicationParts;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NSubstitute;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Controllers;

[TestFixture]
public class BaseUserManagementControllerEndpointTests
{
    private IUserManagementService<User> userService;
    private TestDeactivationPolicy deactivationPolicy;
    private IPasswordSetupTokenValidator tokenValidator;
    private AuthenticationRequestThrottle throttle;
    private IPasswordRuleValidator passwordRules;
    private IHost host;
    private bool validateCurrentPasswordBeforeTest;

    [SetUp]
    public async Task SetUpAsync()
    {
        validateCurrentPasswordBeforeTest = SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange;
        SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange = true;
        userService = Substitute.For<IUserManagementService<User>>();
        deactivationPolicy = new TestDeactivationPolicy();
        tokenValidator = Substitute.For<IPasswordSetupTokenValidator>();
        tokenValidator.TryConsumePresentedTokenAsync(Arg.Any<Microsoft.AspNetCore.Http.HttpContext>(), Arg.Any<CancellationToken>()).Returns(true);
        throttle = new AuthenticationRequestThrottle();
        passwordRules = TestPasswordRules.Create();
        host = await CreateHostAsync();
    }

    [TearDown]
    public async Task TearDownAsync()
    {
        SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange = validateCurrentPasswordBeforeTest;
        await host.StopAsync();
        host.Dispose();
        throttle.Dispose();
    }

    [Test]
    public async Task ListRoute_WhenCalledWithGet_ShouldNotBeRouted()
    {
        var response = await SendAsync(HttpMethod.Get, "api/users");

        response.StatusCode.Should().BeOneOf(HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed);
        userService.DidNotReceive().GetActiveUsers();
    }

    [Test]
    public async Task UserRoute_WhenCalledWithGet_ShouldNotBeRouted()
    {
        var userId = Guid.NewGuid();
        userService.GetUserAsync(userId, Arg.Any<CancellationToken>()).Returns(new User { Id = userId });

        var response = await SendAsync(HttpMethod.Get, $"api/users/{userId}");

        response.StatusCode.Should().BeOneOf(HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed);
        await userService.DidNotReceive().GetUserAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task UserNameAlreadyExistRoute_WhenCalledWithPost_ShouldStillBeRouted()
    {
        userService.UserNameAlreadyUsedAsync(Arg.Any<User>(), Arg.Any<CancellationToken>()).Returns(true);

        var response = await SendAsync(HttpMethod.Post, "api/users/UserNameAlreadyExist", JsonContent.Create(new User()));

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        await userService.Received(1).UserNameAlreadyUsedAsync(Arg.Any<User>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task SaveUserRoute_WhenCalledWithPost_ShouldNotBeRouted()
    {
        var response = await SendAsync(HttpMethod.Post, "api/users", JsonContent.Create(new User()));

        response.StatusCode.Should().BeOneOf(HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed);
        await userService.DidNotReceive().UpdateUserAsync(Arg.Any<User>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task GroupsRoute_WhenCalledWithGet_ShouldNotBeRouted()
    {
        var userId = Guid.NewGuid();

        var response = await SendAsync(HttpMethod.Get, $"api/users/{userId}/groups");

        response.StatusCode.Should().BeOneOf(HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed);
        userService.DidNotReceive().GetGroups(Arg.Any<Guid>());
    }

    [Test]
    public async Task GroupRoute_WhenCalledWithPost_ShouldNotBeRouted()
    {
        var response = await SendAsync(HttpMethod.Post, "api/users/group", JsonContent.Create(new UserGroup()));

        response.StatusCode.Should().BeOneOf(HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed);
        userService.DidNotReceive().AddGroup(Arg.Any<UserGroup>());
    }

    [Test]
    public async Task RemoveGroupRoute_WhenCalledWithDelete_ShouldNotBeRouted()
    {
        var response = await SendAsync(HttpMethod.Delete, $"api/users/groups/{Guid.NewGuid()}");

        response.StatusCode.Should().BeOneOf(HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed);
        userService.DidNotReceive().RemoveGroup(Arg.Any<Guid>());
    }

    [Test]
    public async Task PermissionRoute_WhenCalledWithPost_ShouldNotBeRouted()
    {
        var response = await SendAsync(HttpMethod.Post, "api/users/permission", JsonContent.Create(new UserPermission()));

        response.StatusCode.Should().BeOneOf(HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed);
        userService.DidNotReceive().UpdatePermission(Arg.Any<UserPermission>());
    }

    [Test]
    public async Task RemovePermissionRoute_WhenCalledWithDelete_ShouldNotBeRouted()
    {
        var response = await SendAsync(HttpMethod.Delete, $"api/users/permissions/{Guid.NewGuid()}");

        response.StatusCode.Should().BeOneOf(HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed);
        userService.DidNotReceive().RemovePermission(Arg.Any<Guid>());
    }

    [Test]
    public async Task PermissionsRoute_WhenCalledWithGet_ShouldNotBeRouted()
    {
        var response = await SendAsync(HttpMethod.Get, $"api/users/{Guid.NewGuid()}/permissions");

        response.StatusCode.Should().BeOneOf(HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed);
        userService.DidNotReceive().GetPermissionsForUser(Arg.Any<Guid>());
    }

    [Test]
    public async Task DeleteUser_WhenHostRefuses_ShouldReturnForbiddenWithoutDeactivating()
    {
        var userId = Guid.NewGuid();
        deactivationPolicy.Allowed = false;

        var response = await SendAsync(HttpMethod.Delete, $"api/users/{userId}");

        response.StatusCode.Should().Be(HttpStatusCode.Forbidden);
        await userService.DidNotReceive().DeactivateUserAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task DeleteUser_WhenHostAllows_ShouldDeactivateUser()
    {
        var userId = Guid.NewGuid();
        deactivationPolicy.Allowed = true;
        userService.DeactivateUserAsync(userId, Arg.Any<CancellationToken>()).Returns(true);

        var response = await SendAsync(HttpMethod.Delete, $"api/users/{userId}");

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        await userService.Received(1).DeactivateUserAsync(userId, Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task ChangePassword_WhenBodyTargetsAnotherUser_ShouldChangePasswordOfTokenUser()
    {
        var tokenUserId = Guid.NewGuid();
        var otherUserId = Guid.NewGuid();
        userService.ChangeOwnPasswordAsync(tokenUserId, "Valid-Passw0rd-1", "currentPassword", Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(true);

        var response = await SendAsync(HttpMethod.Post, "api/users/password",
            CreatePasswordBody(otherUserId, "currentPassword"), SecurityRoles.User, tokenUserId);

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        await userService.Received(1).ChangeOwnPasswordAsync(tokenUserId, "Valid-Passw0rd-1", "currentPassword", Arg.Any<string>(), Arg.Any<CancellationToken>());
        await userService.DidNotReceive().ChangeOwnPasswordAsync(otherUserId, Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task ChangePassword_WhenRegularUserOmitsCurrentPassword_ShouldReturnBadRequest()
    {
        var response = await SendAsync(HttpMethod.Post, "api/users/password",
            CreatePasswordBody(Guid.NewGuid(), null), SecurityRoles.User, Guid.NewGuid());

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        await userService.DidNotReceive().ChangeOwnPasswordAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
        await userService.DidNotReceive().ChangePasswordFromRecoveryAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task ChangePassword_WhenValidationIsDisabledAndCurrentPasswordIsOmitted_ShouldChangePassword()
    {
        SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange = false;
        var tokenUserId = Guid.NewGuid();
        userService.ChangeOwnPasswordAsync(tokenUserId, "Valid-Passw0rd-1", Arg.Is<string>(value => value == null), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(true);

        var response = await SendAsync(HttpMethod.Post, "api/users/password",
            CreatePasswordBody(Guid.Empty, null), SecurityRoles.User, tokenUserId);

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        await userService.Received(1).ChangeOwnPasswordAsync(tokenUserId, "Valid-Passw0rd-1", Arg.Is<string>(value => value == null), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task ChangePassword_WhenServiceReturnsFalse_ShouldReturnNotFound()
    {
        var tokenUserId = Guid.NewGuid();
        userService.ChangeOwnPasswordAsync(tokenUserId, "Valid-Passw0rd-1", "wrongPassword", Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(false);

        var response = await SendAsync(HttpMethod.Post, "api/users/password",
            CreatePasswordBody(Guid.Empty, "wrongPassword"), SecurityRoles.User, tokenUserId);

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Test]
    public async Task ChangePassword_WhenFiveWrongCurrentPasswordsWereSent_ShouldReturnTooManyRequestsWithRetryAfter()
    {
        var tokenUserId = Guid.NewGuid();
        userService.ChangeOwnPasswordAsync(tokenUserId, "Valid-Passw0rd-1", "wrongPassword", Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(false);
        for (var attempt = 0; attempt < 5; attempt++)
            await SendAsync(HttpMethod.Post, "api/users/password", CreatePasswordBody(Guid.Empty, "wrongPassword"), SecurityRoles.User, tokenUserId);

        var response = await SendAsync(HttpMethod.Post, "api/users/password",
            CreatePasswordBody(Guid.Empty, "wrongPassword"), SecurityRoles.User, tokenUserId);

        response.StatusCode.Should().Be(HttpStatusCode.TooManyRequests);
        response.Headers.RetryAfter.Should().NotBeNull();
        response.Headers.RetryAfter.Delta.Should().BeGreaterThan(TimeSpan.Zero);
        await userService.Received(5).ChangeOwnPasswordAsync(tokenUserId, Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task ChangePassword_WhenPasswordConfirmationDiffers_ShouldReturnBadRequest()
    {
        var body = JsonContent.Create(new UserPassword
        {
            CurrentPassword = "currentPassword",
            Password = "Valid-Passw0rd-1",
            PasswordConfirmation = "Other-Passw0rd-2",
        });

        var response = await SendAsync(HttpMethod.Post, "api/users/password", body, SecurityRoles.User, Guid.NewGuid());

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        await userService.DidNotReceive().ChangeOwnPasswordAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task ChangePassword_WhenRecoveryCallerOmitsCurrentPassword_ShouldChangePasswordOfTokenUser()
    {
        var tokenUserId = Guid.NewGuid();
        userService.ChangePasswordFromRecoveryAsync(tokenUserId, "Valid-Passw0rd-1", Arg.Any<CancellationToken>()).Returns(true);

        var response = await SendAsync(HttpMethod.Post, "api/users/password",
            CreatePasswordBody(Guid.NewGuid(), null), SecurityRoles.UserRecovery, tokenUserId);

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        await userService.Received(1).ChangePasswordFromRecoveryAsync(tokenUserId, "Valid-Passw0rd-1", Arg.Any<CancellationToken>());
        await userService.DidNotReceive().ChangeOwnPasswordAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task ChangePassword_WhenCallerHoldsBothUserAndRecoveryRoles_ShouldRequireCurrentPassword()
    {
        var role = $"{SecurityRoles.User},{SecurityRoles.UserRecovery}";

        var response = await SendAsync(HttpMethod.Post, "api/users/password",
            CreatePasswordBody(Guid.NewGuid(), null), role, Guid.NewGuid());

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        await userService.DidNotReceive().ChangePasswordFromRecoveryAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task ChangePassword_WhenRecoveryTokenIsNoLongerStored_ShouldReturnUnauthorizedWithoutCallingService()
    {
        tokenValidator.TryConsumePresentedTokenAsync(Arg.Any<Microsoft.AspNetCore.Http.HttpContext>(), Arg.Any<CancellationToken>()).Returns(false);

        var response = await SendAsync(HttpMethod.Post, "api/users/password",
            CreatePasswordBody(Guid.NewGuid(), null), SecurityRoles.UserRecovery, Guid.NewGuid());

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        await userService.DidNotReceive().ChangePasswordFromRecoveryAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task ChangePassword_WhenRegularUserChangesPassword_ShouldNotRequireTemporaryToken()
    {
        tokenValidator.TryConsumePresentedTokenAsync(Arg.Any<Microsoft.AspNetCore.Http.HttpContext>(), Arg.Any<CancellationToken>()).Returns(false);
        var tokenUserId = Guid.NewGuid();
        userService.ChangeOwnPasswordAsync(tokenUserId, "Valid-Passw0rd-1", "currentPassword", Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(true);

        var response = await SendAsync(HttpMethod.Post, "api/users/password",
            CreatePasswordBody(Guid.NewGuid(), "currentPassword"), SecurityRoles.User, tokenUserId);

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
    }

    [Test]
    public async Task ChangePassword_WhenRegularUserPresentsBearerToken_ShouldPassItToTheServiceToKeepTheSession()
    {
        var tokenUserId = Guid.NewGuid();
        userService.ChangeOwnPasswordAsync(tokenUserId, "Valid-Passw0rd-1", "currentPassword", "someAccessToken", Arg.Any<CancellationToken>()).Returns(true);

        var response = await SendAsync(HttpMethod.Post, "api/users/password",
            CreatePasswordBody(Guid.NewGuid(), "currentPassword"), SecurityRoles.User, tokenUserId, "someAccessToken");

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        await userService.Received(1).ChangeOwnPasswordAsync(tokenUserId, "Valid-Passw0rd-1", "currentPassword", "someAccessToken", Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task ChangePassword_WhenRegularUserPresentsNoBearerToken_ShouldPassNoTokenToTheService()
    {
        var tokenUserId = Guid.NewGuid();
        userService.ChangeOwnPasswordAsync(tokenUserId, "Valid-Passw0rd-1", "currentPassword", Arg.Is<string>(value => value == null), Arg.Any<CancellationToken>()).Returns(true);

        var response = await SendAsync(HttpMethod.Post, "api/users/password",
            CreatePasswordBody(Guid.NewGuid(), "currentPassword"), SecurityRoles.User, tokenUserId);

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        await userService.Received(1).ChangeOwnPasswordAsync(tokenUserId, "Valid-Passw0rd-1", "currentPassword", Arg.Is<string>(value => value == null), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task ChangePassword_WhenRecoveryCallerPresentsBearerToken_ShouldNotKeepAnySession()
    {
        var tokenUserId = Guid.NewGuid();
        userService.ChangePasswordFromRecoveryAsync(tokenUserId, "Valid-Passw0rd-1", Arg.Any<CancellationToken>()).Returns(true);

        var response = await SendAsync(HttpMethod.Post, "api/users/password",
            CreatePasswordBody(Guid.NewGuid(), null), SecurityRoles.UserRecovery, tokenUserId, "someRecoveryToken");

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        await userService.Received(1).ChangePasswordFromRecoveryAsync(tokenUserId, "Valid-Passw0rd-1", Arg.Any<CancellationToken>());
        await userService.DidNotReceive().ChangeOwnPasswordAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task ChangePassword_WhenBodyIsMissing_ShouldReturnBadRequest()
    {
        var response = await SendAsync(HttpMethod.Post, "api/users/password",
            JsonContent.Create<UserPassword>(null), SecurityRoles.User, Guid.NewGuid());

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        await userService.DidNotReceive().ChangeOwnPasswordAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [TestCase(null)]
    [TestCase("")]
    [TestCase("   ")]
    public async Task ChangePassword_WhenNewPasswordIsBlank_ShouldReturnBadRequestWithoutCallingService(string blankPassword)
    {
        var body = JsonContent.Create(new UserPassword
        {
            CurrentPassword = "currentPassword",
            Password = blankPassword,
            PasswordConfirmation = blankPassword,
        });

        var response = await SendAsync(HttpMethod.Post, "api/users/password", body, SecurityRoles.User, Guid.NewGuid());

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        await userService.DidNotReceive().ChangeOwnPasswordAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
        await userService.DidNotReceive().ChangePasswordFromRecoveryAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task ChangePassword_WhenRecoveryCallerSendsBlankPassword_ShouldReturnBadRequestWithoutCallingService()
    {
        var body = JsonContent.Create(new UserPassword { Password = " ", PasswordConfirmation = " " });

        var response = await SendAsync(HttpMethod.Post, "api/users/password", body, SecurityRoles.UserRecovery, Guid.NewGuid());

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        await userService.DidNotReceive().ChangePasswordFromRecoveryAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task ChangePassword_WhenNewPasswordBreaksTheRules_ShouldAnswerTheUnmetRulesWithoutCallingTheService()
    {
        var response = await SendAsync(HttpMethod.Post, "api/users/password", CreatePasswordBody(Guid.NewGuid(), "currentPassword", "abc"), SecurityRoles.User, Guid.NewGuid());
        var problem = await response.Content.ReadFromJsonAsync<ValidationProblemDetails>();

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        problem.Errors["Password"].Should().BeEquivalentTo("password.minimumLength", "password.digit", "password.uppercase", "password.specialCharacter");
        await userService.DidNotReceive().ChangeOwnPasswordAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task ChangePassword_WhenNewPasswordBreaksTheRulesManyTimes_ShouldNotCountAsWrongCurrentPasswords()
    {
        var tokenUserId = Guid.NewGuid();
        userService.ChangeOwnPasswordAsync(tokenUserId, Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(false);
        for (var attempt = 0; attempt < 6; attempt++)
        {
            var weakResponse = await SendAsync(HttpMethod.Post, "api/users/password", CreatePasswordBody(Guid.NewGuid(), "currentPassword", "abc"), SecurityRoles.User, tokenUserId);
            weakResponse.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        }

        var response = await SendAsync(HttpMethod.Post, "api/users/password", CreatePasswordBody(Guid.NewGuid(), "wrongPassword"), SecurityRoles.User, tokenUserId);

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
        await userService.Received(1).ChangeOwnPasswordAsync(tokenUserId, Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task ChangePassword_WhenRecoveryCallerNewPasswordBreaksTheRules_ShouldNotConsumeTheTokenNorCallTheService()
    {
        var response = await SendAsync(HttpMethod.Post, "api/users/password", CreatePasswordBody(Guid.NewGuid(), null, "abc"), SecurityRoles.UserRecovery, Guid.NewGuid());
        var problem = await response.Content.ReadFromJsonAsync<ValidationProblemDetails>();

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        problem.Errors["Password"].Should().HaveCount(4);
        await tokenValidator.DidNotReceive().TryConsumePresentedTokenAsync(Arg.Any<Microsoft.AspNetCore.Http.HttpContext>(), Arg.Any<CancellationToken>());
        await userService.DidNotReceive().ChangePasswordFromRecoveryAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task ChangePassword_WhenRulesAreDisabled_ShouldAcceptAWeakPassword()
    {
        await RestartHostWithAsync(TestPasswordRules.Create(options => options.IsEnabled = false));
        var tokenUserId = Guid.NewGuid();
        userService.ChangeOwnPasswordAsync(tokenUserId, "abc", "currentPassword", Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(true);

        var response = await SendAsync(HttpMethod.Post, "api/users/password", CreatePasswordBody(Guid.NewGuid(), "currentPassword", "abc"), SecurityRoles.User, tokenUserId);

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
    }

    [Test]
    public async Task ChangePassword_WhenTheMinimumLengthIsRelaxed_ShouldAcceptAShorterPassword()
    {
        await RestartHostWithAsync(TestPasswordRules.Create(options => options.MinimumLength = 8));
        var tokenUserId = Guid.NewGuid();
        userService.ChangeOwnPasswordAsync(tokenUserId, "Abcd-123", "currentPassword", Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(true);

        var response = await SendAsync(HttpMethod.Post, "api/users/password", CreatePasswordBody(Guid.NewGuid(), "currentPassword", "Abcd-123"), SecurityRoles.User, tokenUserId);

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
    }

    private async Task RestartHostWithAsync(IPasswordRuleValidator rules)
    {
        await host.StopAsync();
        host.Dispose();
        passwordRules = rules;
        host = await CreateHostAsync();
    }

    private static JsonContent CreatePasswordBody(Guid bodyUserId, string currentPassword, string newPassword)
    {
        return JsonContent.Create(new UserPassword
        {
            Id = bodyUserId,
            CurrentPassword = currentPassword,
            Password = newPassword,
            PasswordConfirmation = newPassword,
        });
    }

    private static JsonContent CreatePasswordBody(Guid bodyUserId, string currentPassword)
    {
        return JsonContent.Create(new UserPassword
        {
            Id = bodyUserId,
            CurrentPassword = currentPassword,
            Password = "Valid-Passw0rd-1",
            PasswordConfirmation = "Valid-Passw0rd-1",
        });
    }

    private async Task<HttpResponseMessage> SendAsync(
        HttpMethod method,
        string path,
        HttpContent content = null,
        string role = SecurityRoles.User,
        Guid? userId = null,
        string bearerToken = null)
    {
        using var client = host.GetTestServer().CreateClient();
        using var request = new HttpRequestMessage(method, path) { Content = content };
        request.Headers.Add(HeaderAuthenticationHandler.RoleHeader, role);
        request.Headers.Add(HeaderAuthenticationHandler.SidHeader, (userId ?? Guid.NewGuid()).ToString());
        if (bearerToken != null)
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", bearerToken);
        return await client.SendAsync(request);
    }

    private async Task<IHost> CreateHostAsync()
    {
        var builder = new HostBuilder().ConfigureWebHost(webBuilder =>
        {
            webBuilder.UseTestServer();
            webBuilder.ConfigureServices(services =>
            {
                services.AddSingleton(userService);
                services.AddSingleton(deactivationPolicy);
                services.AddSingleton(tokenValidator);
                services.AddSingleton(throttle);
                services.AddSingleton(passwordRules);
                services.AddSingleton(Substitute.For<IUserPermissionRepository>());
                services.AddHttpContextAccessor();
                services.AddScoped<ICurrentUserService, CurrentUserService>();
                services.AddAuthentication(HeaderAuthenticationHandler.SchemeName)
                    .AddScheme<AuthenticationSchemeOptions, HeaderAuthenticationHandler>(HeaderAuthenticationHandler.SchemeName, _ => { });
                services.AddAuthorization();
                services.AddControllers()
                    .ConfigureApplicationPartManager(manager =>
                    {
                        manager.ApplicationParts.Clear();
                        manager.ApplicationParts.Add(new SingleControllerPart(typeof(TestableUserManagementController)));
                    });
            });
            webBuilder.Configure(app =>
            {
                app.UseRouting();
                app.UseAuthentication();
                app.UseAuthorization();
                app.UseEndpoints(endpoints => endpoints.MapControllers());
            });
        });
        return await builder.StartAsync();
    }
}

public sealed class TestDeactivationPolicy
{
    public bool Allowed { get; set; }
}

public sealed class TestableUserManagementController(IUserManagementService<User> service, TestDeactivationPolicy policy)
    : BaseUserManagementController<IUserManagementService<User>, User>(service)
{
    protected override bool CanDeactivateUser(Guid userId) => policy.Allowed;
}
