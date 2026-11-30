using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Threading.Tasks;
using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Authentication;
using Cause.SecurityManagement.Models;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Authentication;

[TestFixture]
public class DefaultPolicyFollowsFallbackPolicyTests
{
    private const string TestScheme = "TestScheme";

    private static AuthorizationOptions ResolveOptions(Action<IServiceCollection> configure)
    {
        var services = new ServiceCollection();
        configure(services);
        using var provider = services.BuildServiceProvider();
        return provider.GetRequiredService<IOptions<AuthorizationOptions>>().Value;
    }

    private static IHostBuilder BuildHost(Action<IServiceCollection> configureAuthorization)
    {
        return new HostBuilder().ConfigureWebHost(webBuilder =>
        {
            webBuilder.UseTestServer();
            webBuilder.ConfigureServices(services =>
            {
                services.AddRouting();
                services.AddAuthentication(TestScheme)
                    .AddScheme<AuthenticationSchemeOptions, HeaderAuthenticationHandler>(TestScheme, _ => { });
                services.AddAuthorization();
                services.InjectSecurityServices<User>();
                configureAuthorization(services);
            });
            webBuilder.Configure(app =>
            {
                app.UseRouting();
                app.UseAuthentication();
                app.UseAuthorization();
                app.UseEndpoints(endpoints =>
                {
                    endpoints.MapGet("/bare", Ok).RequireAuthorization();
                    endpoints.MapGet("/temporary", Ok)
                        .RequireAuthorization(new AuthorizeAttribute { Roles = SecurityRoles.UserLoginWithMultiFactor });
                    endpoints.MapGet("/anonymous", Ok).RequireAuthorization().AllowAnonymous();
                });
            });
        });
    }

    private static Task Ok(HttpContext context) => context.Response.WriteAsync("ok");

    private static async Task<HttpStatusCode> GetAsync(IHost host, string path, string role = null)
    {
        using var client = host.GetTestServer().CreateClient();
        if (role is not null)
            client.DefaultRequestHeaders.Add("X-Test-Role", role);

        var response = await client.GetAsync(path);
        return response.StatusCode;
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
            var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, TestScheme));
            return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(principal, TestScheme)));
        }
    }

    [TestFixture]
    public class PostConfigureBehavior
    {
        [Test]
        public void FallbackPolicyIsSet_WhenPostConfiguring_ShouldUseItAsDefaultPolicy()
        {
            var options = new AuthorizationOptions
            {
                FallbackPolicy = new AuthorizationPolicyBuilder().RequireRole(SecurityRoles.User).Build()
            };

            new DefaultPolicyFollowsFallbackPolicy().PostConfigure(Options.DefaultName, options);

            options.DefaultPolicy.Should().BeSameAs(options.FallbackPolicy);
        }

        [Test]
        public void FallbackPolicyIsNull_WhenPostConfiguring_ShouldKeepTheDefaultPolicy()
        {
            var options = new AuthorizationOptions();
            var originalDefaultPolicy = options.DefaultPolicy;

            new DefaultPolicyFollowsFallbackPolicy().PostConfigure(Options.DefaultName, options);

            options.FallbackPolicy.Should().BeNull();
            options.DefaultPolicy.Should().BeSameAs(originalDefaultPolicy);
        }

        [Test]
        public void SecurityServicesInjected_WhenCalledTwice_ShouldRegisterThePostConfigurationOnce()
        {
            var services = new ServiceCollection();

            services.InjectSecurityServices<User>();
            services.InjectSecurityServices<User>();

            services.Count(descriptor => descriptor.ImplementationType == typeof(DefaultPolicyFollowsFallbackPolicy))
                .Should().Be(1);
        }

        [Test]
        public void SecurityServicesInjectedBeforeAuthorization_WhenResolvingOptions_ShouldFollowTheFallbackPolicy()
        {
            var options = ResolveOptions(services =>
            {
                services.InjectSecurityServices<User>();
                services.AddAuthorizationForRegularUser();
            });

            options.DefaultPolicy.Should().BeSameAs(options.FallbackPolicy);
        }

        [Test]
        public void SecurityServicesInjectedAfterAuthorization_WhenResolvingOptions_ShouldFollowTheFallbackPolicy()
        {
            var options = ResolveOptions(services =>
            {
                services.AddAuthorizationForExternalSystem();
                services.InjectSecurityServices<User>();
            });

            options.DefaultPolicy.Should().BeSameAs(options.FallbackPolicy);
        }

        [Test]
        public void HostBuildsItsOwnFallbackPolicy_WhenResolvingOptions_ShouldFollowIt()
        {
            var options = ResolveOptions(services =>
            {
                services.InjectSecurityServices<User>();
                services.AddAuthorization(authorization => authorization.FallbackPolicy =
                    new AuthorizationPolicyBuilder().RequireRole(SecurityRoles.User).Build());
            });

            options.DefaultPolicy.Should().BeSameAs(options.FallbackPolicy);
        }
    }

    [TestFixture]
    public class HostWithRegularUserFallbackPolicy
    {
        private IHost host;

        [SetUp]
        public async Task SetUpHostAsync()
        {
            host = await BuildHost(services => services.AddAuthorizationForRegularUser()).StartAsync();
        }

        [TearDown]
        public async Task TearDownHostAsync()
        {
            await host.StopAsync();
            host.Dispose();
        }

        [Test]
        public async Task RegularUser_WhenCallingBareAuthorizeEndpoint_ShouldReturnOk()
        {
            var status = await GetAsync(host, "/bare", SecurityRoles.User);

            status.Should().Be(HttpStatusCode.OK);
        }

        [TestCase(SecurityRoles.UserLoginWithMultiFactor)]
        [TestCase(SecurityRoles.UserPasswordSetup)]
        [TestCase(SecurityRoles.UserRecovery)]
        [TestCase(SecurityRoles.UserCreation)]
        [TestCase(SecurityRoles.ExternalSystem)]
        public async Task PrincipalWithoutRegularUserRole_WhenCallingBareAuthorizeEndpoint_ShouldReturnForbidden(string role)
        {
            var status = await GetAsync(host, "/bare", role);

            status.Should().Be(HttpStatusCode.Forbidden);
        }

        [Test]
        public async Task NoCredentials_WhenCallingBareAuthorizeEndpoint_ShouldReturnUnauthorized()
        {
            var status = await GetAsync(host, "/bare");

            status.Should().Be(HttpStatusCode.Unauthorized);
        }

        [Test]
        public async Task MultiFactorPrincipal_WhenCallingEndpointNamingThatRole_ShouldReturnOk()
        {
            var status = await GetAsync(host, "/temporary", SecurityRoles.UserLoginWithMultiFactor);

            status.Should().Be(HttpStatusCode.OK);
        }

        [Test]
        public async Task NoCredentials_WhenCallingAnonymousEndpoint_ShouldReturnOk()
        {
            var status = await GetAsync(host, "/anonymous");

            status.Should().Be(HttpStatusCode.OK);
        }
    }

    [TestFixture]
    public class HostWithoutFallbackPolicy
    {
        private IHost host;

        [SetUp]
        public async Task SetUpHostAsync()
        {
            host = await BuildHost(_ => { }).StartAsync();
        }

        [TearDown]
        public async Task TearDownHostAsync()
        {
            await host.StopAsync();
            host.Dispose();
        }

        [Test]
        public async Task AnyAuthenticatedPrincipal_WhenCallingBareAuthorizeEndpoint_ShouldReturnOk()
        {
            var status = await GetAsync(host, "/bare", SecurityRoles.UserLoginWithMultiFactor);

            status.Should().Be(HttpStatusCode.OK, "without a FallbackPolicy the framework default policy applies unchanged");
        }

        [Test]
        public async Task NoCredentials_WhenCallingBareAuthorizeEndpoint_ShouldReturnUnauthorized()
        {
            var status = await GetAsync(host, "/bare");

            status.Should().Be(HttpStatusCode.Unauthorized);
        }
    }
}
