using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Tests.TestHosting;
using Microsoft.Extensions.DependencyInjection;
using NUnit.Framework;
using System;

namespace Cause.SecurityManagement.Tests.Services.Secrets;

[TestFixture]
public class StoredSecretFormatPolicyTests
{
    private ManualTimeProvider timeProvider;

    [SetUp]
    public void SetUp()
    {
        timeProvider = new ManualTimeProvider();
    }

    [TearDown]
    public void TearDown()
    {
        _ = new SecurityManagementOptions();
    }

    [Test]
    public void WritesNewFormats_WhenNoDateIsSet_ShouldBeTrue()
    {
        var policy = new StoredSecretFormatPolicy(timeProvider);

        policy.WritesNewFormats.Should().BeTrue();
    }

    [Test]
    public void WritesNewFormats_WhenBeforeTheDate_ShouldBeFalse()
    {
        var policy = new StoredSecretFormatPolicy(timeProvider, timeProvider.GetUtcNow().AddDays(7));

        policy.WritesNewFormats.Should().BeFalse();
    }

    [Test]
    public void WritesNewFormats_WhenTheDateIsReached_ShouldBeTrue()
    {
        var policy = new StoredSecretFormatPolicy(timeProvider, timeProvider.GetUtcNow().AddDays(7));

        timeProvider.Advance(TimeSpan.FromDays(7));

        policy.WritesNewFormats.Should().BeTrue();
    }

    [Test]
    public void DelayConfiguredAtRegistration_WhenResolved_ShouldWriteThePreviousFormatsUntilTheDate()
    {
        using var provider = BuildProvider(options => options.DelayStoredSecretUpgradeUntil(timeProvider.GetUtcNow().AddDays(7)));

        var policy = provider.GetRequiredService<IStoredSecretFormatPolicy>();

        policy.WritesNewFormats.Should().BeFalse();
        timeProvider.Advance(TimeSpan.FromDays(7));
        policy.WritesNewFormats.Should().BeTrue();
    }

    [Test]
    public void DelayConfiguredAtRegistration_WhenAnotherOptionsInstanceAndRegistrationFollow_ShouldBeKept()
    {
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(timeProvider);
        services.InjectSecurityServices<User>(options => options.DelayStoredSecretUpgradeUntil(timeProvider.GetUtcNow().AddDays(7)));
        _ = new SecurityManagementOptions();
        services.InjectSecurityServices<User>();
        using var provider = services.BuildServiceProvider();

        provider.GetRequiredService<IStoredSecretFormatPolicy>().WritesNewFormats.Should().BeFalse();
    }

    [Test]
    public void NoDelayConfigured_WhenAnotherProviderDelaysTheUpgrade_ShouldWriteTheCurrentFormats()
    {
        using var delayedProvider = BuildProvider(options => options.DelayStoredSecretUpgradeUntil(timeProvider.GetUtcNow().AddDays(7)));
        using var provider = BuildProvider(null);

        provider.GetRequiredService<IStoredSecretFormatPolicy>().WritesNewFormats.Should().BeTrue();
        delayedProvider.GetRequiredService<IStoredSecretFormatPolicy>().WritesNewFormats.Should().BeFalse();
    }

    private ServiceProvider BuildProvider(Action<SecurityManagementOptions> configure)
    {
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(timeProvider);
        services.InjectSecurityServices<User>(configure);
        return services.BuildServiceProvider();
    }
}
