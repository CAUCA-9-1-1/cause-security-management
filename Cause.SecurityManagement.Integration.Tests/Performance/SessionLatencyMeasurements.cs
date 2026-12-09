using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using AwesomeAssertions;
using Cause.SecurityManagement.Authentication;
using Cause.SecurityManagement.Controllers;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Authentication;
using Cause.SecurityManagement.Integration.Tests.Infrastructure;
using Cause.SecurityManagement.Integration.Tests.TestData;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.Configuration;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ApplicationParts;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using NUnit.Framework;

namespace Cause.SecurityManagement.Integration.Tests.Performance;

[TestFixture]
[Explicit("Measurement harness: run on demand with --filter Category=Performance")]
[Category("Performance")]
public class SessionLatencyMeasurements
{
    private const int WarmUpCalls = 20;
    private const int MeasuredCalls = 200;
    private const string UserPassword = "Perf0rmance!Pass";

    private static readonly SecurityConfiguration Configuration = new()
    {
        PackageName = "PerformanceMeasurements",
        Issuer = "performance-issuer",
        SecretKey = "performance-secret-key-must-be-32chars!",
        RefreshTokenCanExpire = true,
    };

    private IHost host = null!;
    private HttpClient client = null!;
    private LoginInformations login = null!;
    private TokenRefreshResult session = null!;

    [OneTimeSetUp]
    public async Task SetUpAsync()
    {
        SeedUserWithGatedPermission();
        host = await CreateHostAsync();
        client = host.GetTestServer().CreateClient();
        session = await LogOnAsync();
    }

    [OneTimeTearDown]
    public async Task TearDownAsync()
    {
        client?.Dispose();
        if (host is not null)
        {
            await host.StopAsync();
            host.Dispose();
        }
    }

    [Test]
    public async Task SessionOperations_WhenCalledOverHttp_ShouldReportLatencyAndAllocations()
    {
        var measurements = new[]
        {
            await MeasureAsync("Logon", () => SendAsync(CreateLogonRequest())),
            await MeasureAsync("Refresh", () => SendAsync(CreateRefreshRequest())),
            await MeasureAsync("Permission-gated GET", () => SendAsync(CreateGatedRequest())),
        };

        TestContext.Out.WriteLine(BuildMarkdownTable(measurements));
    }

    private void SeedUserWithGatedPermission()
    {
        using var seedContext = DatabaseFixture.CreateContext();
        var userBuilder = new UserBuilder(seedContext, Configuration.PackageName).WithPassword(UserPassword);
        var user = userBuilder.Build();
        login = new LoginInformations { UserName = user.UserName, Password = userBuilder.PlainPassword };

        var module = new Module { Id = Guid.NewGuid(), Name = $"module_{Guid.NewGuid():N}", Tag = $"mod_{Guid.NewGuid():N}" };
        seedContext.Modules.Add(module);
        var permission = new ModulePermission
        {
            Id = Guid.NewGuid(),
            IdModule = module.Id,
            Tag = GatedPerformanceController.PermissionTag,
            Name = $"name_{Guid.NewGuid():N}",
        };
        seedContext.ModulePermissions.Add(permission);
        seedContext.UserPermissions.Add(new UserPermission
        {
            Id = Guid.NewGuid(),
            IdUser = user.Id,
            IdModulePermission = permission.Id,
            IsAllowed = true,
        });
        seedContext.SaveChanges();
    }

    private static async Task<IHost> CreateHostAsync()
    {
        var builder = new HostBuilder().ConfigureWebHost(webBuilder =>
        {
            webBuilder.UseTestServer();
            webBuilder.ConfigureServices(services =>
            {
                services.AddRouting();
                services.AddScoped(_ => DatabaseFixture.CreateContext());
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
                services.AddPermissionBasedAuthorization();
                services.InjectSecurityServices<TestUser>();
                services.AddControllers()
                    .ConfigureApplicationPartManager(manager =>
                    {
                        manager.ApplicationParts.Clear();
                        manager.ApplicationParts.Add(new ControllerTypesPart(typeof(AuthenticationController), typeof(GatedPerformanceController)));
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

    private async Task<TokenRefreshResult> LogOnAsync()
    {
        using var response = await client.SendAsync(CreateLogonRequest());
        response.StatusCode.Should().Be(HttpStatusCode.OK, "the seeded user must be able to log on before anything is measured");
        var result = await response.Content.ReadFromJsonAsync<LoginResult>();
        return new TokenRefreshResult { AccessToken = result!.AccessToken, RefreshToken = result.RefreshToken };
    }

    private HttpRequestMessage CreateLogonRequest()
        => new(HttpMethod.Post, "api/Authentication/Logon") { Content = JsonContent.Create(login) };

    private HttpRequestMessage CreateRefreshRequest()
        => new(HttpMethod.Post, "api/Authentication/Refresh") { Content = JsonContent.Create(session) };

    private HttpRequestMessage CreateGatedRequest()
    {
        var request = new HttpRequestMessage(HttpMethod.Get, GatedPerformanceController.Route);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", session.AccessToken);
        return request;
    }

    private async Task<HttpStatusCode> SendAsync(HttpRequestMessage request)
    {
        using (request)
        {
            using var response = await client.SendAsync(request);
            await response.Content.ReadAsStringAsync();
            return response.StatusCode;
        }
    }

    private static async Task<Measurement> MeasureAsync(string operation, Func<Task<HttpStatusCode>> call)
    {
        var failures = new List<HttpStatusCode>();

        for (var index = 0; index < WarmUpCalls; index++)
            RecordWhenFailed(await call(), failures);

        var elapsedMilliseconds = new double[MeasuredCalls];
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        var allocatedBefore = GC.GetTotalAllocatedBytes(true);

        for (var index = 0; index < MeasuredCalls; index++)
        {
            var start = Stopwatch.GetTimestamp();
            var status = await call();
            elapsedMilliseconds[index] = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
            RecordWhenFailed(status, failures);
        }

        var allocatedBytes = GC.GetTotalAllocatedBytes(true) - allocatedBefore;
        failures.Should().BeEmpty($"every {operation} call must succeed for the measurement to mean anything");

        Array.Sort(elapsedMilliseconds);
        return new Measurement(
            operation,
            Percentile(elapsedMilliseconds, 0.5),
            Percentile(elapsedMilliseconds, 0.95),
            elapsedMilliseconds[^1],
            allocatedBytes / MeasuredCalls);
    }

    private static void RecordWhenFailed(HttpStatusCode status, List<HttpStatusCode> failures)
    {
        if (status != HttpStatusCode.OK)
            failures.Add(status);
    }

    private static double Percentile(double[] sortedValues, double fraction)
    {
        var rank = (int)Math.Ceiling(fraction * sortedValues.Length);
        return sortedValues[Math.Max(rank, 1) - 1];
    }

    private static string BuildMarkdownTable(IEnumerable<Measurement> measurements)
    {
        var table = new StringBuilder();
        table.AppendLine().AppendLine($"Session latency over HTTP, {WarmUpCalls} warm-up calls then {MeasuredCalls} measured calls per operation.").AppendLine();
        table.AppendLine("| Operation | median ms | p95 ms | max ms | alloc/op |");
        table.AppendLine("|---|---:|---:|---:|---:|");
        foreach (var measurement in measurements)
        {
            table.AppendLine(string.Create(
                CultureInfo.InvariantCulture,
                $"| {measurement.Operation} | {measurement.MedianMilliseconds:F2} | {measurement.P95Milliseconds:F2} | {measurement.MaxMilliseconds:F2} | {measurement.AllocatedBytesPerCall / 1024.0:F1} KiB |"));
        }

        return table.ToString();
    }

    private sealed record Measurement(
        string Operation,
        double MedianMilliseconds,
        double P95Milliseconds,
        double MaxMilliseconds,
        long AllocatedBytesPerCall);

    private sealed class ControllerTypesPart(params Type[] controllerTypes) : ApplicationPart, IApplicationPartTypeProvider
    {
        public override string Name => nameof(ControllerTypesPart);

        public IEnumerable<System.Reflection.TypeInfo> Types => controllerTypes.Select(type => System.Reflection.IntrospectionExtensions.GetTypeInfo(type));
    }
}

[ApiController]
[UserWithPermission(PermissionTag)]
public sealed class GatedPerformanceController : ControllerBase
{
    public const string PermissionTag = "PerformanceGatedRead";
    public const string Route = "performance/gated";

    [HttpGet(Route)]
    public ActionResult Get() => Ok();
}
