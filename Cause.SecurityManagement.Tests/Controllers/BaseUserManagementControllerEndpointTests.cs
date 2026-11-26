using System;
using System.Collections.Generic;
using System.Net;
using System.Reflection;
using System.Threading.Tasks;
using AwesomeAssertions;
using Cause.SecurityManagement.Controllers;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Models;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ApplicationParts;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using NSubstitute;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Controllers;

[TestFixture]
public class BaseUserManagementControllerEndpointTests
{
    private IUserManagementService<User> userService;
    private IHost host;

    [SetUp]
    public async Task SetUpAsync()
    {
        userService = Substitute.For<IUserManagementService<User>>();
        userService.GetGroups(Arg.Any<Guid>()).Returns(new List<UserGroup>());
        host = await CreateHostAsync();
    }

    [TearDown]
    public async Task TearDownAsync()
    {
        await host.StopAsync();
        host.Dispose();
    }

    [Test]
    public async Task ListRoute_WhenCalledWithGet_ShouldNotBeRouted()
    {
        var status = await GetAsync("api/users");

        status.Should().BeOneOf(HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed);
        userService.DidNotReceive().GetActiveUsers();
    }

    [Test]
    public async Task UserRoute_WhenCalledWithGet_ShouldNotBeRouted()
    {
        var userId = Guid.NewGuid();
        userService.GetUser(userId).Returns(new User { Id = userId });

        var status = await GetAsync($"api/users/{userId}");

        status.Should().BeOneOf(HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed);
        userService.DidNotReceive().GetUser(Arg.Any<Guid>());
    }

    [Test]
    public async Task GroupsRoute_WhenCalledWithGet_ShouldStillBeRouted()
    {
        var userId = Guid.NewGuid();

        var status = await GetAsync($"api/users/{userId}/groups");

        status.Should().Be(HttpStatusCode.OK);
        userService.Received(1).GetGroups(userId);
    }

    private async Task<HttpStatusCode> GetAsync(string path)
    {
        using var client = host.GetTestServer().CreateClient();
        var response = await client.GetAsync(path);
        return response.StatusCode;
    }

    private async Task<IHost> CreateHostAsync()
    {
        var builder = new HostBuilder().ConfigureWebHost(webBuilder =>
        {
            webBuilder.UseTestServer();
            webBuilder.ConfigureServices(services =>
            {
                services.AddSingleton(userService);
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
}

public sealed class TestableUserManagementController(IUserManagementService<User> service)
    : BaseUserManagementController<IUserManagementService<User>, User>(service);
