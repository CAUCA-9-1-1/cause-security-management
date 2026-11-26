using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Reflection;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Threading.Tasks;
using AwesomeAssertions;
using Cause.SecurityManagement.Controllers;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.DataTransferObjects;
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
    private const string TestScheme = "TestScheme";

    private IUserManagementService<User> userService;
    private TestDeactivationPolicy deactivationPolicy;
    private IHost host;
    private bool validateCurrentPasswordBeforeTest;

    [SetUp]
    public async Task SetUpAsync()
    {
        validateCurrentPasswordBeforeTest = SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange;
        SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange = true;
        userService = Substitute.For<IUserManagementService<User>>();
        deactivationPolicy = new TestDeactivationPolicy();
        host = await CreateHostAsync();
    }

    [TearDown]
    public async Task TearDownAsync()
    {
        SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange = validateCurrentPasswordBeforeTest;
        await host.StopAsync();
        host.Dispose();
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
        userService.GetUser(userId).Returns(new User { Id = userId });

        var response = await SendAsync(HttpMethod.Get, $"api/users/{userId}");

        response.StatusCode.Should().BeOneOf(HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed);
        userService.DidNotReceive().GetUser(Arg.Any<Guid>());
    }

    [Test]
    public async Task UserNameAlreadyExistRoute_WhenCalledWithPost_ShouldStillBeRouted()
    {
        userService.UserNameAlreadyUsed(Arg.Any<User>()).Returns(true);

        var response = await SendAsync(HttpMethod.Post, "api/users/UserNameAlreadyExist", JsonContent.Create(new User()));

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        userService.Received(1).UserNameAlreadyUsed(Arg.Any<User>());
    }

    [Test]
    public async Task SaveUserRoute_WhenCalledWithPost_ShouldNotBeRouted()
    {
        var response = await SendAsync(HttpMethod.Post, "api/users", JsonContent.Create(new User()));

        response.StatusCode.Should().BeOneOf(HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed);
        userService.DidNotReceive().UpdateUser(Arg.Any<User>());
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
        userService.DidNotReceive().DeactivateUser(Arg.Any<Guid>());
    }

    [Test]
    public async Task DeleteUser_WhenHostAllows_ShouldDeactivateUser()
    {
        var userId = Guid.NewGuid();
        deactivationPolicy.Allowed = true;
        userService.DeactivateUser(userId).Returns(true);

        var response = await SendAsync(HttpMethod.Delete, $"api/users/{userId}");

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        userService.Received(1).DeactivateUser(userId);
    }

    [Test]
    public async Task ChangePassword_WhenBodyTargetsAnotherUser_ShouldChangePasswordOfTokenUser()
    {
        var tokenUserId = Guid.NewGuid();
        var otherUserId = Guid.NewGuid();
        userService.ChangePassword(tokenUserId, "newPassword", false, "currentPassword").Returns(true);

        var response = await SendAsync(HttpMethod.Post, "api/users/password",
            CreatePasswordBody(otherUserId, "currentPassword"), SecurityRoles.User, tokenUserId);

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        userService.Received(1).ChangePassword(tokenUserId, "newPassword", false, "currentPassword");
        userService.DidNotReceive().ChangePassword(otherUserId, Arg.Any<string>(), Arg.Any<bool>(), Arg.Any<string>());
    }

    [Test]
    public async Task ChangePassword_WhenRegularUserOmitsCurrentPassword_ShouldReturnBadRequest()
    {
        var response = await SendAsync(HttpMethod.Post, "api/users/password",
            CreatePasswordBody(Guid.NewGuid(), null), SecurityRoles.User, Guid.NewGuid());

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        userService.DidNotReceive().ChangePassword(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<bool>(), Arg.Any<string>());
        userService.DidNotReceive().ChangePasswordFromRecovery(Arg.Any<Guid>(), Arg.Any<string>());
    }

    [Test]
    public async Task ChangePassword_WhenValidationIsDisabledAndCurrentPasswordIsOmitted_ShouldChangePassword()
    {
        SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange = false;
        var tokenUserId = Guid.NewGuid();
        userService.ChangePassword(tokenUserId, "newPassword", false, null).Returns(true);

        var response = await SendAsync(HttpMethod.Post, "api/users/password",
            CreatePasswordBody(Guid.Empty, null), SecurityRoles.User, tokenUserId);

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        userService.Received(1).ChangePassword(tokenUserId, "newPassword", false, null);
    }

    [Test]
    public async Task ChangePassword_WhenServiceReturnsFalse_ShouldReturnNotFound()
    {
        var tokenUserId = Guid.NewGuid();
        userService.ChangePassword(tokenUserId, "newPassword", false, "wrongPassword").Returns(false);

        var response = await SendAsync(HttpMethod.Post, "api/users/password",
            CreatePasswordBody(Guid.Empty, "wrongPassword"), SecurityRoles.User, tokenUserId);

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Test]
    public async Task ChangePassword_WhenPasswordConfirmationDiffers_ShouldReturnBadRequest()
    {
        var body = JsonContent.Create(new UserPassword
        {
            CurrentPassword = "currentPassword",
            Password = "newPassword",
            PasswordConfirmation = "otherPassword",
        });

        var response = await SendAsync(HttpMethod.Post, "api/users/password", body, SecurityRoles.User, Guid.NewGuid());

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        userService.DidNotReceive().ChangePassword(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<bool>(), Arg.Any<string>());
    }

    [Test]
    public async Task ChangePassword_WhenRecoveryCallerOmitsCurrentPassword_ShouldChangePasswordOfTokenUser()
    {
        var tokenUserId = Guid.NewGuid();
        userService.ChangePasswordFromRecovery(tokenUserId, "newPassword").Returns(true);

        var response = await SendAsync(HttpMethod.Post, "api/users/password",
            CreatePasswordBody(Guid.NewGuid(), null), SecurityRoles.UserRecovery, tokenUserId);

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        userService.Received(1).ChangePasswordFromRecovery(tokenUserId, "newPassword");
        userService.DidNotReceive().ChangePassword(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<bool>(), Arg.Any<string>());
    }

    [Test]
    public async Task ChangePassword_WhenCallerHoldsBothUserAndRecoveryRoles_ShouldRequireCurrentPassword()
    {
        var role = $"{SecurityRoles.User},{SecurityRoles.UserRecovery}";

        var response = await SendAsync(HttpMethod.Post, "api/users/password",
            CreatePasswordBody(Guid.NewGuid(), null), role, Guid.NewGuid());

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        userService.DidNotReceive().ChangePasswordFromRecovery(Arg.Any<Guid>(), Arg.Any<string>());
    }

    private static JsonContent CreatePasswordBody(Guid bodyUserId, string currentPassword)
    {
        return JsonContent.Create(new UserPassword
        {
            Id = bodyUserId,
            CurrentPassword = currentPassword,
            Password = "newPassword",
            PasswordConfirmation = "newPassword",
        });
    }

    private async Task<HttpResponseMessage> SendAsync(
        HttpMethod method,
        string path,
        HttpContent content = null,
        string role = SecurityRoles.User,
        Guid? userId = null)
    {
        using var client = host.GetTestServer().CreateClient();
        using var request = new HttpRequestMessage(method, path) { Content = content };
        request.Headers.Add("X-Test-Role", role);
        request.Headers.Add("X-Test-Sid", (userId ?? Guid.NewGuid()).ToString());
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
                services.AddSingleton(Substitute.For<IUserPermissionRepository>());
                services.AddHttpContextAccessor();
                services.AddScoped<ICurrentUserService, CurrentUserService>();
                services.AddAuthentication(TestScheme)
                    .AddScheme<AuthenticationSchemeOptions, HeaderAuthenticationHandler>(TestScheme, _ => { });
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

    private sealed class SingleControllerPart(Type controllerType) : ApplicationPart, IApplicationPartTypeProvider
    {
        public override string Name => nameof(SingleControllerPart);

        public IEnumerable<TypeInfo> Types => [controllerType.GetTypeInfo()];
    }

    private sealed class HeaderAuthenticationHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory loggerFactory,
        UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, loggerFactory, encoder)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            if (!Request.Headers.TryGetValue("X-Test-Role", out var role))
                return Task.FromResult(AuthenticateResult.NoResult());

            var claims = new List<Claim>();
            foreach (var singleRole in role.ToString().Split(','))
                claims.Add(new Claim(ClaimTypes.Role, singleRole));
            if (Request.Headers.TryGetValue("X-Test-Sid", out var sid))
                claims.Add(new Claim(JwtRegisteredClaimNames.Sid, sid.ToString()));

            var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, TestScheme));
            return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(principal, TestScheme)));
        }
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
