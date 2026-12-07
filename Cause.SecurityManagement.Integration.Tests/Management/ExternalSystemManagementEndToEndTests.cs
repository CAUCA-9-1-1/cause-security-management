using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Encodings.Web;
using AwesomeAssertions;
using Cause.SecurityManagement.Controllers.Management;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Authentication;
using Cause.SecurityManagement.Core.Services.Management;
using Cause.SecurityManagement.Models.Configuration;
using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Integration.Tests.Infrastructure;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.DataTransferObjects.Management;
using FluentValidation;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NUnit.Framework;

namespace Cause.SecurityManagement.Integration.Tests.Management;

[UserWithPermission(ExternalSystemManagementEndToEndTests.ManagementTag)]
public class HostExternalSystemManagementController(
    IExternalSystemManagementService service,
    IValidator<ExternalSystemCreationDto> validator)
    : BaseExternalSystemManagementController(service, validator)
{
    protected override Task<bool> CanManageExternalSystemsAsync(CancellationToken cancellationToken)
        => Task.FromResult(!HttpContext.Request.Headers.ContainsKey("X-Hook-Deny"));
}

/// <summary>A host that wrote only the hook, to prove the role requirement of the base controller stands alone.</summary>
[Route("NoPermissionAttributeExternalSystemManagement")]
public class HostWithoutPermissionAttributeExternalSystemManagementController(
    IExternalSystemManagementService service,
    IValidator<ExternalSystemCreationDto> validator)
    : BaseExternalSystemManagementController(service, validator)
{
    protected override Task<bool> CanManageExternalSystemsAsync(CancellationToken cancellationToken)
        => Task.FromResult(true);
}

/// <summary>
/// Drives a host subclass of <see cref="BaseExternalSystemManagementController"/> that carries
/// <see cref="UserWithPermissionAttribute"/>, through a real MVC pipeline, the permission gate and PostgreSQL.
/// </summary>
[TestFixture]
public class ExternalSystemManagementEndToEndTests
{
    internal const string ManagementTag = "CanManageExternalSystems";
    private const string TestScheme = "TestScheme";

    private TestSecurityContext context = null!;
    private IHost host = null!;

    [SetUp]
    public async Task SetUpAsync()
    {
        context = DatabaseFixture.CreateContext();
        host = await new HostBuilder().ConfigureWebHost(webBuilder =>
        {
            webBuilder.UseTestServer();
            webBuilder.ConfigureServices(services =>
            {
                services.AddRouting();
                services.AddControllers().AddApplicationPart(typeof(HostExternalSystemManagementController).Assembly);
                services.AddSingleton<ISecurityContext<TestUser>>(context);
                services.AddSingleton(context);
                services.AddAuthentication(TestScheme)
                    .AddScheme<AuthenticationSchemeOptions, HeaderAuthenticationHandler>(TestScheme, _ => { });
                services.AddAuthorizationForRegularUser();
                services.AddPermissionBasedAuthorization();
                services.Configure<SecurityConfiguration>(options => options.WriteNewStoredSecretFormatsFrom = DateTimeOffset.UnixEpoch);
                services.InjectSecurityServices<TestUser>();
            });
            webBuilder.Configure(app =>
            {
                app.UseRouting();
                app.UseAuthentication();
                app.UseAuthorization();
                app.UseEndpoints(endpoints => endpoints.MapControllers());
            });
        }).StartAsync();
    }

    [TearDown]
    public async Task TearDownAsync()
    {
        await host.StopAsync();
        host.Dispose();
        await context.DisposeAsync();
    }

    private HttpClient CreateClient(Guid? callerId, string role = SecurityRoles.User)
    {
        var client = host.GetTestServer().CreateClient();
        if (callerId != null)
        {
            client.DefaultRequestHeaders.Add("X-Test-Role", role);
            client.DefaultRequestHeaders.Add("X-Test-Sid", callerId.Value.ToString());
        }

        return client;
    }

    private Guid SeedCallerWithPermission()
    {
        var user = new TestUser
        {
            UserName = $"user_{Guid.NewGuid():N}",
            Password = "x",
            Email = $"{Guid.NewGuid():N}@test.com",
            FirstName = "Test",
            LastName = "User",
            IsActive = true,
        };
        var module = new Module { Id = Guid.NewGuid(), Name = $"module_{Guid.NewGuid():N}", Tag = $"mod_{Guid.NewGuid():N}" };
        var permission = new ModulePermission { Id = Guid.NewGuid(), IdModule = module.Id, Tag = ManagementTag, Name = $"name_{Guid.NewGuid():N}" };
        context.Users.Add(user);
        context.Modules.Add(module);
        context.ModulePermissions.Add(permission);
        context.UserPermissions.Add(new UserPermission { Id = Guid.NewGuid(), IdUser = user.Id, IdModulePermission = permission.Id, IsAllowed = true });
        context.SaveChanges();
        return user.Id;
    }

    private static ExternalSystem ReadStoredSystem(Guid systemId)
    {
        using var verificationContext = DatabaseFixture.CreateContext();
        return verificationContext.ExternalSystems.AsNoTracking().Single(system => system.Id == systemId);
    }

    [Test]
    public async Task CallerWithThePermissionWhenTheHookRefuses_WhenCallingAnyAction_ShouldGet403AndChangeNothing()
    {
        var callerId = SeedCallerWithPermission();
        using var client = CreateClient(callerId);
        client.DefaultRequestHeaders.Add("X-Hook-Deny", "1");
        var systemId = Guid.NewGuid();

        var responses = new[]
        {
            await client.GetAsync("/ExternalSystemManagement"),
            await client.PostAsJsonAsync("/ExternalSystemManagement", new ExternalSystemCreationDto { Name = "Hook refused system" }),
            await client.PostAsync($"/ExternalSystemManagement/{systemId}/key", null),
            await client.DeleteAsync($"/ExternalSystemManagement/{systemId}"),
        };

        responses.Should().OnlyContain(response => response.StatusCode == HttpStatusCode.Forbidden);
        using var verificationContext = DatabaseFixture.CreateContext();
        verificationContext.ExternalSystems.AsNoTracking().Any(system => system.Name == "Hook refused system").Should().BeFalse();
    }

    [TestCase(SecurityRoles.ExternalSystem)]
    [TestCase(SecurityRoles.ApiCertificate)]
    [TestCase(SecurityRoles.UserCreation)]
    [TestCase(SecurityRoles.UserRecovery)]
    [TestCase(SecurityRoles.UserPasswordSetup)]
    [TestCase(SecurityRoles.UserLoginWithMultiFactor)]
    public async Task NonHumanOrTemporaryCaller_WhenTheHostHasOnlyTheHook_ShouldGet403OnEveryAction(string role)
    {
        using var client = CreateClient(Guid.NewGuid(), role);
        const string route = "/NoPermissionAttributeExternalSystemManagement";
        var systemId = Guid.NewGuid();

        var responses = new[]
        {
            await client.GetAsync(route),
            await client.PostAsJsonAsync(route, new ExternalSystemCreationDto { Name = "Refused by role" }),
            await client.PostAsync($"{route}/{systemId}/key", null),
            await client.DeleteAsync($"{route}/{systemId}"),
        };

        responses.Should().OnlyContain(response => response.StatusCode == HttpStatusCode.Forbidden);
    }

    [Test]
    public async Task RegularUser_WhenTheHostHasOnlyTheHookAndItAccepts_ShouldReachTheEndpoints()
    {
        using var client = CreateClient(Guid.NewGuid());

        var response = await client.GetAsync("/NoPermissionAttributeExternalSystemManagement");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Test]
    public async Task ExternalSystemCaller_EvenWithTheSidOfAUserHoldingThePermission_ShouldGet403()
    {
        using var client = CreateClient(SeedCallerWithPermission(), SecurityRoles.ExternalSystem);

        var response = await client.GetAsync("/ExternalSystemManagement");

        response.StatusCode.Should().Be(HttpStatusCode.Forbidden);
    }

    [Test]
    public async Task AnonymousCaller_WhenListing_ShouldBeRefusedWith401()
    {
        using var client = CreateClient(null);

        var response = await client.GetAsync("/ExternalSystemManagement");

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Test]
    public async Task CallerWithoutThePermission_WhenCreating_ShouldBeRefusedWith403AndCreateNothing()
    {
        var callerId = Guid.NewGuid();
        using var client = CreateClient(callerId);

        var response = await client.PostAsJsonAsync("/ExternalSystemManagement", new ExternalSystemCreationDto { Name = "Refused system" });

        response.StatusCode.Should().Be(HttpStatusCode.Forbidden);
        using var verificationContext = DatabaseFixture.CreateContext();
        verificationContext.ExternalSystems.AsNoTracking().Any(system => system.Name == "Refused system").Should().BeFalse();
    }

    [Test]
    public async Task CallerWithThePermission_WhenCreating_ShouldGet201WithTheKeyOnceAndNoStore()
    {
        using var client = CreateClient(SeedCallerWithPermission());

        var response = await client.PostAsJsonAsync("/ExternalSystemManagement", new ExternalSystemCreationDto { Name = "Created over HTTP" });

        response.StatusCode.Should().Be(HttpStatusCode.Created);
        response.Headers.CacheControl!.NoStore.Should().BeTrue();
        var key = (await response.Content.ReadFromJsonAsync<ExternalSystemKeyDto>())!;
        key.ApiKey.Should().HaveLength(43);
        ReadStoredSystem(key.Id).ApiKey.Should().Be(StoredSecret.Hash(key.ApiKey));

        var list = await client.GetStringAsync("/ExternalSystemManagement");
        list.Should().Contain(key.Id.ToString()).And.NotContain(key.ApiKey).And.NotContain(StoredSecret.Prefix);
    }

    [Test]
    public async Task CallerWithThePermission_WhenCreatingWithATooLongName_ShouldGet400()
    {
        using var client = CreateClient(SeedCallerWithPermission());

        var response = await client.PostAsJsonAsync("/ExternalSystemManagement", new ExternalSystemCreationDto { Name = new string('a', 51) });

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Test]
    public async Task CallerWithThePermission_WhenGeneratingAKey_ShouldGet200NoStoreAnd404ForAnUnknownSystem()
    {
        using var client = CreateClient(SeedCallerWithPermission());
        var created = (await (await client.PostAsJsonAsync("/ExternalSystemManagement", new ExternalSystemCreationDto { Name = "Rotated over HTTP" }))
            .Content.ReadFromJsonAsync<ExternalSystemKeyDto>())!;

        var response = await client.PostAsync($"/ExternalSystemManagement/{created.Id}/key", null);
        var unknownResponse = await client.PostAsync($"/ExternalSystemManagement/{Guid.NewGuid()}/key", null);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        response.Headers.CacheControl!.NoStore.Should().BeTrue();
        var newKey = (await response.Content.ReadFromJsonAsync<ExternalSystemKeyDto>())!;
        newKey.ApiKey.Should().NotBe(created.ApiKey);
        unknownResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Test]
    public async Task CallerWithThePermission_WhenDeactivatingThenAskingForAKey_ShouldGet204Then409()
    {
        using var client = CreateClient(SeedCallerWithPermission());
        var created = (await (await client.PostAsJsonAsync("/ExternalSystemManagement", new ExternalSystemCreationDto { Name = "Deactivated over HTTP" }))
            .Content.ReadFromJsonAsync<ExternalSystemKeyDto>())!;

        var firstDelete = await client.DeleteAsync($"/ExternalSystemManagement/{created.Id}");
        var secondDelete = await client.DeleteAsync($"/ExternalSystemManagement/{created.Id}");
        var keyRequest = await client.PostAsync($"/ExternalSystemManagement/{created.Id}/key", null);
        var unknownDelete = await client.DeleteAsync($"/ExternalSystemManagement/{Guid.NewGuid()}");

        firstDelete.StatusCode.Should().Be(HttpStatusCode.NoContent);
        secondDelete.StatusCode.Should().Be(HttpStatusCode.NoContent);
        keyRequest.StatusCode.Should().Be(HttpStatusCode.Conflict);
        unknownDelete.StatusCode.Should().Be(HttpStatusCode.NotFound);
        ReadStoredSystem(created.Id).IsActive.Should().BeFalse();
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

            var claims = new List<Claim> { new(ClaimTypes.Role, role.ToString()) };
            if (Request.Headers.TryGetValue("X-Test-Sid", out var sid))
                claims.Add(new Claim(JwtRegisteredClaimNames.Sid, sid.ToString()));

            var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, TestScheme));
            return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(principal, TestScheme)));
        }
    }
}
