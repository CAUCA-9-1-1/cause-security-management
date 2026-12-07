using Cause.SecurityManagement.Core.Authentication.MultiFactor;
using Cause.SecurityManagement.Core;

using Cause.SecurityManagement.Models.Configuration;

using Cause.SecurityManagement.Core.Services;

using Cause.SecurityManagement.Core.Services.Passwords;

using Cause.SecurityManagement.Core.Services.Secrets;

using Microsoft.AspNetCore.Identity;

using Microsoft.Extensions.Options;

using Microsoft.AspNetCore.Http;

using Microsoft.EntityFrameworkCore;

using Microsoft.Extensions.DependencyInjection;

using Microsoft.Extensions.DependencyInjection.Extensions;

using NUnit.Framework;

namespace Cause.SecurityManagement.Integration.Tests.Infrastructure;

/// <summary>
/// Base class for all integration tests. Creates a fresh ServiceProvider and DbContext per test.
/// Uses TestContainers PostgreSQL (started once for the whole assembly by DatabaseFixture); a fixture can pass
/// <see cref="DatabaseProvider.MariaDb"/> to run against MariaDB instead.
/// </summary>
public abstract class IntegrationTestBase(DatabaseProvider provider = DatabaseProvider.PostgreSql)
{
    protected const int LowIterationCount = 1_000;

    protected DatabaseProvider Provider { get; } = provider;

    protected TestSecurityContext Context { get; private set; } = null!;
    protected TestCurrentUserService CurrentUserService { get; private set; } = null!;
    protected TestValidationCodeSender ValidationCodeSender { get; private set; } = null!;
    protected IServiceProvider ServiceProvider { get; private set; } = null!;
    protected SwitchableStoredSecretFormatPolicy StoredSecretFormatPolicy { get; private set; } = null!;
    private IServiceScope _scope = null!;

    protected static readonly SecurityConfiguration TestConfiguration = new()
    {
        PackageName = "IntegrationTests",
        Issuer = "test-issuer",
        SecretKey = "integration-test-secret-key-must-be-32chars!",
        RefreshTokenCanExpire = true,
        WriteNewStoredSecretFormatsFrom = DateTimeOffset.UnixEpoch,
    };

    [SetUp]
    public virtual void SetUp()
    {
        // Reset static state before each test
        SecurityManagementOptions.MultiFactorAuthenticationIsActivated = false;

        Context = DatabaseFixture.CreateContext(Provider);
        CurrentUserService = new TestCurrentUserService();
        ValidationCodeSender = new TestValidationCodeSender();
        StoredSecretFormatPolicy = new SwitchableStoredSecretFormatPolicy(TestConfiguration.WriteNewStoredSecretFormatsFrom);

        var services = new ServiceCollection();
        ConfigureServices(services);
        ServiceProvider = services.BuildServiceProvider();
        _scope = ServiceProvider.CreateScope();

        // UseMultiFactorAuthentication() sets the static flag to true when registering.
        // Reset it here so each test starts with MFA disabled; tests that need it set it explicitly.
        SecurityManagementOptions.MultiFactorAuthenticationIsActivated = false;
    }

    [TearDown]
    public virtual async Task TearDownAsync()
    {
        // Reset static state after each test
        SecurityManagementOptions.MultiFactorAuthenticationIsActivated = false;

        _scope?.Dispose();
        await Context.DisposeAsync();

        if (ServiceProvider is IAsyncDisposable asyncDisposable)
            await asyncDisposable.DisposeAsync();
    }

    protected virtual void ConfigureServices(IServiceCollection services)
    {
        // Context registered as both its concrete type and the interface
        services.AddSingleton<ISecurityContext<TestUser>>(Context);
        services.AddSingleton(Context);

        // No real HTTP context in tests — use the stub accessor
        services.TryAddSingleton<IHttpContextAccessor, HttpContextAccessor>();

        // Security configuration
        services.Configure<SecurityConfiguration>(_ =>
        {
            _.PackageName = TestConfiguration.PackageName;
            _.Issuer = TestConfiguration.Issuer;
            _.SecretKey = TestConfiguration.SecretKey;
            _.RefreshTokenCanExpire = TestConfiguration.RefreshTokenCanExpire;
            _.WriteNewStoredSecretFormatsFrom = TestConfiguration.WriteNewStoredSecretFormatsFrom;
        });

        // Wire up all security services (uses InjectSecurityServices internally)
        services.InjectSecurityServices<TestUser>(opts =>
            opts.UseMultiFactorAuthentication<TestValidationCodeSender>());

        services.Replace(ServiceDescriptor.Singleton<IStoredSecretFormatPolicy>(StoredSecretFormatPolicy));

        services.Replace(ServiceDescriptor.Singleton<IPasswordHashService>(provider => new PasswordHashService(
            provider.GetRequiredService<IStoredSecretFormatPolicy>(),
            provider.GetRequiredService<IOptions<SecurityConfiguration>>(),
            LowIterationCount)));

        // Override the sender with our capturing test double (singleton so tests can read LastSentCode)
        services.AddSingleton<IAuthenticationValidationCodeSender<TestUser>>(ValidationCodeSender);

        // Override ICurrentUserService with our pre-configurable test double
        services.AddSingleton<ICurrentUserService>(CurrentUserService);
    }

    protected TestSecurityContext CreateVerificationContext()
        => DatabaseFixture.CreateContext(Provider);

    protected T Resolve<T>() where T : notnull
        => _scope.ServiceProvider.GetRequiredService<T>();

    protected string EncodeLegacyPassword(string password)
        => LegacyPasswordHash.Encode(password, TestConfiguration.PackageName);

    protected async Task<bool> PasswordVerifiesAsync(string? storedHash, string password)
        => await Resolve<IPasswordHashService>().VerifyAsync(storedHash!, password) != PasswordVerificationResult.Failed;

    protected DbContextOptions<TestSecurityContext> CreateDbOptions()
        => new DbContextOptionsBuilder<TestSecurityContext>()
            .UseNpgsql(DatabaseFixture.ConnectionString)
            .Options;
}
