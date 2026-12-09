using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using AwesomeAssertions;
using Cause.SecurityManagement.Authentication;
using Cause.SecurityManagement.Controllers;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Authentication;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Integration.Tests.Infrastructure;
using Cause.SecurityManagement.Integration.Tests.TestData;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.Configuration;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.ApplicationParts;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using NUnit.Framework;

namespace Cause.SecurityManagement.Integration.Tests.Authentication;

/// <summary>
/// Drives <c>POST api/Authentication/Logout</c> through real MVC, JwtBearer authentication and PostgreSQL or MariaDB.
/// </summary>
[TestFixture(DatabaseProvider.PostgreSql)]
[TestFixture(DatabaseProvider.MariaDb)]
public class LogoutEndToEndTests(DatabaseProvider databaseProvider)
{
    private const string UserPassword = "Logout-Pass-1!";

    private static readonly SecurityConfiguration Configuration = new()
    {
        PackageName = "LogoutEndToEnd",
        Issuer = "logout-issuer",
        SecretKey = "logout-end-to-end-secret-key-32chars!",
        RefreshTokenCanExpire = true,
    };

    private IHost host = null!;
    private HttpClient client = null!;

    [SetUp]
    public async Task SetUpAsync()
    {
        host = await CreateHostAsync();
        client = host.GetTestServer().CreateClient();
    }

    [TearDown]
    public async Task TearDownAsync()
    {
        client.Dispose();
        await host.StopAsync();
        host.Dispose();
    }

    private async Task<IHost> CreateHostAsync()
    {
        var builder = new HostBuilder().ConfigureWebHost(webBuilder =>
        {
            webBuilder.UseTestServer();
            webBuilder.ConfigureServices(services =>
            {
                services.AddRouting();
                services.AddScoped(_ => DatabaseFixture.CreateContext(databaseProvider));
                services.AddScoped<ISecurityContext<TestUser>>(provider => provider.GetRequiredService<TestSecurityContext>());
                services.Configure<SecurityConfiguration>(options =>
                {
                    options.PackageName = Configuration.PackageName;
                    options.Issuer = Configuration.Issuer;
                    options.SecretKey = Configuration.SecretKey;
                    options.RefreshTokenCanExpire = Configuration.RefreshTokenCanExpire;
                    options.WriteNewStoredSecretFormatsFrom = DateTimeOffset.UnixEpoch;
                });
                services.AddTokenAuthentication(Configuration);
                services.AddAuthorizationForRegularUser();
                services.InjectSecurityServices<TestUser>();
                services.AddControllers()
                    .ConfigureApplicationPartManager(manager =>
                    {
                        manager.ApplicationParts.Clear();
                        manager.ApplicationParts.Add(new ControllerTypesPart(typeof(AuthenticationController)));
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

    private async Task<(Guid UserId, LoginResult Login)> LogOnNewUserAsync()
    {
        Guid userId;
        string userName;
        await using (var seedContext = DatabaseFixture.CreateContext(databaseProvider))
        {
            var user = new UserBuilder(seedContext, Configuration.PackageName).WithPassword(UserPassword).Build();
            userId = user.Id;
            userName = user.UserName;
        }

        using var response = await client.PostAsJsonAsync("api/Authentication/Logon", new LoginInformations { UserName = userName, Password = UserPassword });
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var login = await response.Content.ReadFromJsonAsync<LoginResult>();
        return (userId, login!);
    }

    private async Task<HttpResponseMessage> LogOutAsync(string? bearerToken, HttpContent? content = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "api/Authentication/Logout") { Content = content };
        if (bearerToken != null)
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken);
        return await client.SendAsync(request);
    }

    private List<UserToken> ReadStoredTokens(Guid userId)
    {
        using var verificationContext = DatabaseFixture.CreateContext(databaseProvider);
        return verificationContext.UserTokens.AsNoTracking().Where(token => token.IdUser == userId).ToList();
    }

    [Test]
    public async Task AnonymousCaller_WhenLoggingOut_IsRefusedWith401()
    {
        using var response = await LogOutAsync(null);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [TestCase(SecurityRoles.ExternalSystem)]
    [TestCase(SecurityRoles.UserCreation)]
    public async Task CallerWithoutASessionRole_WhenLoggingOut_IsRefusedWith403(string role)
    {
        var accessToken = new TokenGenerator(Options.Create(Configuration)).GenerateAccessToken(Guid.NewGuid().ToString(), "some-caller", role);

        using var response = await LogOutAsync(accessToken);

        response.StatusCode.Should().Be(HttpStatusCode.Forbidden);
    }

    [Test]
    public async Task RegularUserWithoutBody_WhenLoggingOut_AnswersNoContentAndDeletesTheSession()
    {
        var (userId, login) = await LogOnNewUserAsync();
        ReadStoredTokens(userId).Should().ContainSingle();

        using var response = await LogOutAsync(login.AccessToken);

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        response.Content.Headers.ContentType.Should().BeNull();
        ReadStoredTokens(userId).Should().BeEmpty();
    }

    [Test]
    public async Task SessionRefreshedInAnotherTab_WhenLoggingOutWithTheRefreshToken_DeletesThatSession()
    {
        var (userId, login) = await LogOnNewUserAsync();
        // A JWT issued in the same second as the login would be identical; wait so the refresh replaces the stored access token.
        await Task.Delay(TimeSpan.FromSeconds(1.1));
        using (var refresh = await client.PostAsJsonAsync("api/Authentication/Refresh", new TokenRefreshResult { AccessToken = login.AccessToken, RefreshToken = login.RefreshToken }))
            refresh.StatusCode.Should().Be(HttpStatusCode.OK);
        ReadStoredTokens(userId).Single().AccessToken.Should().NotBe(StoredSecret.Hash(login.AccessToken));

        using var response = await LogOutAsync(login.AccessToken, JsonContent.Create(new LogoutRequest { RefreshToken = login.RefreshToken }));

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        ReadStoredTokens(userId).Should().BeEmpty();
    }

    [Test]
    public async Task SessionAlreadyEnded_WhenLoggingOutAgain_AnswersNoContent()
    {
        var (userId, login) = await LogOnNewUserAsync();
        using (var first = await LogOutAsync(login.AccessToken))
            first.StatusCode.Should().Be(HttpStatusCode.NoContent);

        using var second = await LogOutAsync(login.AccessToken, JsonContent.Create(new LogoutRequest { RefreshToken = login.RefreshToken }));

        second.StatusCode.Should().Be(HttpStatusCode.NoContent);
        ReadStoredTokens(userId).Should().BeEmpty();
    }

    [Test]
    public async Task EndedSession_WhenRefreshing_IsRefused()
    {
        var (_, login) = await LogOnNewUserAsync();
        using (var logout = await LogOutAsync(login.AccessToken))
            logout.StatusCode.Should().Be(HttpStatusCode.NoContent);

        using var refresh = await client.PostAsJsonAsync("api/Authentication/Refresh", new TokenRefreshResult { AccessToken = login.AccessToken, RefreshToken = login.RefreshToken });

        refresh.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    private sealed class ControllerTypesPart(params Type[] controllerTypes) : ApplicationPart, IApplicationPartTypeProvider
    {
        public override string Name => nameof(ControllerTypesPart);

        public IEnumerable<System.Reflection.TypeInfo> Types => controllerTypes.Select(type => System.Reflection.IntrospectionExtensions.GetTypeInfo(type));
    }
}
