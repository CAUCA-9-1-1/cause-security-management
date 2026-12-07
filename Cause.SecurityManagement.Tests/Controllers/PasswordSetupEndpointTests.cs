using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Cause.SecurityManagement.Controllers;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Passwords;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Tests.TestHosting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Controllers;

[TestFixture]
public class PasswordSetupEndpointTests
{
    private const string PasswordSetupRoute = "api/Authentication/PasswordSetup";
    private const string SomeBearerToken = "some.temporary.token";

    private readonly Guid someUserId = Guid.NewGuid();
    private IUserAuthenticator authenticator;
    private IUserRepository<User> userRepository;
    private HashSet<string> storedTemporaryTokens;
    private IHost host;

    [SetUp]
    public async Task SetUpAsync()
    {
        storedTemporaryTokens = [SomeBearerToken];
        authenticator = Substitute.For<IUserAuthenticator>();
        authenticator.ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(true);
        userRepository = Substitute.For<IUserRepository<User>>();
        userRepository
            .ConsumeTemporaryTokenAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(call => Task.FromResult(call.ArgAt<Guid>(0) == someUserId && storedTemporaryTokens.Remove(call.ArgAt<string>(1))));
        host = await CreateHostAsync();
    }

    [TearDown]
    public async Task TearDownAsync()
    {
        await host.StopAsync();
        host.Dispose();
    }

    [TestCase(SecurityRoles.UserPasswordSetup)]
    [TestCase(SecurityRoles.UserRecovery)]
    public async Task TemporaryRole_WhenSettingPassword_ShouldReturnNoContent(string role)
    {
        var response = await SendAsync(role, TestPasswordRules.CompliantPassword);

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        await authenticator.Received(1).ChangePasswordAsync(TestPasswordRules.CompliantPassword, Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task RegularUser_WhenSettingPassword_ShouldReturnForbiddenWithoutChangingPassword()
    {
        var response = await SendAsync(SecurityRoles.User, TestPasswordRules.CompliantPassword);

        response.StatusCode.Should().Be(HttpStatusCode.Forbidden);
        await authenticator.DidNotReceive().ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task NoToken_WhenSettingPassword_ShouldReturnUnauthorized()
    {
        var response = await SendAsync(null, TestPasswordRules.CompliantPassword);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        await authenticator.DidNotReceive().ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [TestCase(SecurityRoles.UserPasswordSetup, null)]
    [TestCase(SecurityRoles.UserPasswordSetup, "")]
    [TestCase(SecurityRoles.UserRecovery, "   ")]
    public async Task BlankPassword_WhenSettingPassword_ShouldReturnBadRequestWithoutChangingPassword(string role, string blankPassword)
    {
        var response = await SendAsync(role, blankPassword);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        await authenticator.DidNotReceive().ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task UnknownUser_WhenSettingPassword_ShouldReturnUnauthorizedInsteadOfServerError()
    {
        authenticator.ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(false);

        var response = await SendAsync(SecurityRoles.UserPasswordSetup, TestPasswordRules.CompliantPassword);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Test]
    public async Task TokenUsedOnce_WhenSettingPasswordAgainWithTheSameToken_ShouldReturnUnauthorized()
    {
        var firstResponse = await SendAsync(SecurityRoles.UserPasswordSetup, TestPasswordRules.CompliantPassword);
        var secondResponse = await SendAsync(SecurityRoles.UserPasswordSetup, "Another-Passw0rd-2");

        firstResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);
        secondResponse.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        await authenticator.Received(1).ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task TokenNoLongerStored_WhenSettingPassword_ShouldReturnUnauthorizedWithoutChangingPassword()
    {
        storedTemporaryTokens.Clear();

        var response = await SendAsync(SecurityRoles.UserRecovery, TestPasswordRules.CompliantPassword);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        await authenticator.DidNotReceive().ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
    }
    [Test]
    public async Task WeakPassword_WhenSettingPassword_ShouldAnswerTheUnmetRulesWithoutConsumingTheTokenThenAcceptACompliantOne()
    {
        var weakResponse = await SendAsync(SecurityRoles.UserPasswordSetup, "abc");
        var problem = await weakResponse.Content.ReadFromJsonAsync<ValidationProblemDetails>();
        var compliantResponse = await SendAsync(SecurityRoles.UserPasswordSetup, TestPasswordRules.CompliantPassword);

        weakResponse.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        problem.Errors["NewPassword"].Should().BeEquivalentTo("password.minimumLength", "password.digit", "password.uppercase", "password.specialCharacter");
        compliantResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);
        await authenticator.Received(1).ChangePasswordAsync(TestPasswordRules.CompliantPassword, Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WeakPassword_WhenSettingPasswordWithRecoveryRole_ShouldKeepTheTokenStored()
    {
        var response = await SendAsync(SecurityRoles.UserRecovery, "abc");

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        storedTemporaryTokens.Should().Contain(SomeBearerToken);
        await authenticator.DidNotReceive().ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
    }


    [Test]
    public async Task PasswordHashingBusy_WhenSettingPassword_ShouldAnswerServiceUnavailableWithRetryAfter()
    {
        authenticator.ChangePasswordAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).ThrowsAsync(new PasswordHashingBusyException());

        var response = await SendAsync(SecurityRoles.UserPasswordSetup, TestPasswordRules.CompliantPassword);

        response.StatusCode.Should().Be(HttpStatusCode.ServiceUnavailable);
        response.Headers.RetryAfter.Delta.Should().Be(TimeSpan.FromSeconds(5));
    }

    private async Task<HttpResponseMessage> SendAsync(string role, string newPassword)
    {
        using var client = host.GetTestServer().CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, PasswordSetupRoute)
        {
            Content = JsonContent.Create(new PasswordChangeRequest { NewPassword = newPassword }),
        };
        request.Headers.Add("Authorization", $"Bearer {SomeBearerToken}");
        if (role != null)
        {
            request.Headers.Add(HeaderAuthenticationHandler.RoleHeader, role);
            request.Headers.Add(HeaderAuthenticationHandler.SidHeader, someUserId.ToString());
        }

        return await client.SendAsync(request);
    }

    private async Task<IHost> CreateHostAsync()
    {
        var currentUserService = Substitute.For<ICurrentUserService>();
        currentUserService.GetUserId().Returns(someUserId);
        var builder = new HostBuilder().ConfigureWebHost(webBuilder =>
        {
            webBuilder.UseTestServer();
            webBuilder.ConfigureServices(services =>
            {
                services.AddSingleton(authenticator);
                services.AddSingleton(currentUserService);
                services.AddSingleton(userRepository);
                services.AddSingleton(TestPasswordRules.Create());
                services.AddSingleton<IPasswordSetupTokenValidator, PasswordSetupTokenValidator<User>>();
                services.AddSingleton(Substitute.For<IUserTokenRefresher>());
                services.AddSingleton(Substitute.For<IMobileVersionValidator>());
                services.AddSingleton(Substitute.For<ILogger<AuthenticationController>>());
                services.AddAuthentication(HeaderAuthenticationHandler.SchemeName)
                    .AddScheme<AuthenticationSchemeOptions, HeaderAuthenticationHandler>(HeaderAuthenticationHandler.SchemeName, _ => { });
                services.AddAuthorization();
                services.AddControllers()
                    .ConfigureApplicationPartManager(manager =>
                    {
                        manager.ApplicationParts.Clear();
                        manager.ApplicationParts.Add(new SingleControllerPart(typeof(AuthenticationController)));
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
