using Microsoft.EntityFrameworkCore;
using Testcontainers.MariaDb;

namespace Cause.SecurityManagement.Integration.Tests.Infrastructure;

/// <summary>
/// A MariaDB server whose database and tables use the latin1_swedish_ci collation of the production CAD schema:
/// comparisons ignore case and trailing spaces. Started on first use and stopped by <see cref="DatabaseFixture"/>.
/// </summary>
internal static class MariaDbDatabase
{
    internal const string Collation = "latin1_swedish_ci";

    private static readonly MariaDbServerVersion ServerVersion = new(new Version(11, 4));
    private static readonly SemaphoreSlim StartLock = new(1, 1);
    private static MariaDbContainer? container;

    internal static DbContextOptions<TestSecurityContext> CreateOptions()
    {
        EnsureStarted();
        return new DbContextOptionsBuilder<TestSecurityContext>()
            .UseMySql(container!.GetConnectionString(), ServerVersion)
            .Options;
    }

    internal static async Task StopAsync()
    {
        if (container != null)
            await container.DisposeAsync();
        container = null;
    }

    private static void EnsureStarted()
    {
        if (container != null)
            return;

        StartLock.Wait();
        try
        {
            if (container == null)
                StartAsync().GetAwaiter().GetResult();
        }
        finally
        {
            StartLock.Release();
        }
    }

    private static async Task StartAsync()
    {
        var startedContainer = new MariaDbBuilder("mariadb:11.4")
            .WithCommand("--character-set-server=latin1", $"--collation-server={Collation}")
            .Build();
        await startedContainer.StartAsync();

        var options = new DbContextOptionsBuilder<TestSecurityContext>()
            .UseMySql(startedContainer.GetConnectionString(), ServerVersion)
            .Options;
        await using var context = new TestSecurityContext(options);
        await context.Database.EnsureCreatedAsync();
        container = startedContainer;
    }
}
