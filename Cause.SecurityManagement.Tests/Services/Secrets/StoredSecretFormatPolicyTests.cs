using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.Configuration;
using Cause.SecurityManagement.Tests.TestHosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NUnit.Framework;
using System;
using System.Collections.Generic;

namespace Cause.SecurityManagement.Tests.Services.Secrets;

[TestFixture]
public class StoredSecretFormatPolicyTests
{
    private ManualTimeProvider timeProvider;
    private CapturingLogger<StoredSecretFormatPolicy> logger;

    [SetUp]
    public void SetUp()
    {
        timeProvider = new ManualTimeProvider();
        logger = new CapturingLogger<StoredSecretFormatPolicy>();
    }

    [TearDown]
    public void TearDown()
    {
        _ = new SecurityManagementOptions();
    }

    [Test]
    public void NoDateConfigured_WhenAskingTheFormat_ShouldWriteThePreviousFormatsAndSaySo()
    {
        var policy = CreatePolicy(null);

        policy.WritesNewFormats.Should().BeFalse();
        timeProvider.Advance(TimeSpan.FromDays(3650));
        policy.WritesNewFormats.Should().BeFalse();
        logger.Informations.Should().ContainSingle().Which.Should().Contain("previous formats").And.Contain("not set");
    }

    [Test]
    public void FutureDate_WhenBeforeTheDate_ShouldWriteThePreviousFormatsAndLogTheDate()
    {
        var from = timeProvider.GetUtcNow().AddDays(7);

        var policy = CreatePolicy(from);

        policy.WritesNewFormats.Should().BeFalse();
        logger.Informations.Should().ContainSingle().Which.Should().Contain("previous formats until").And.Contain(from.ToString("O"));
    }

    [Test]
    public void FutureDate_WhenTheDateIsReached_ShouldWriteTheCurrentFormats()
    {
        var policy = CreatePolicy(timeProvider.GetUtcNow().AddDays(7));

        timeProvider.Advance(TimeSpan.FromDays(7));

        policy.WritesNewFormats.Should().BeTrue();
    }

    [Test]
    public void PastDate_WhenAskingTheFormat_ShouldWriteTheCurrentFormatsAndLogSinceWhen()
    {
        var from = timeProvider.GetUtcNow().AddDays(-1);

        var policy = CreatePolicy(from);

        policy.WritesNewFormats.Should().BeTrue();
        logger.Informations.Should().ContainSingle().Which.Should().Contain("current formats since").And.Contain(from.ToString("O"));
    }

    [Test]
    public void DateInTheHostConfigurationSection_WhenResolved_ShouldBeBoundAndRead()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string> { ["APIConfig:WriteNewStoredSecretFormatsFrom"] = "2020-01-15T00:00:00-05:00" })
            .Build();
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(timeProvider);
        services.Configure<SecurityConfiguration>(configuration.GetSection("APIConfig"));
        services.InjectSecurityServices<User>();
        using var provider = services.BuildServiceProvider();

        provider.GetRequiredService<IOptions<SecurityConfiguration>>().Value.WriteNewStoredSecretFormatsFrom
            .Should().Be(new DateTimeOffset(2020, 1, 15, 0, 0, 0, TimeSpan.FromHours(-5)));
        provider.GetRequiredService<IStoredSecretFormatPolicy>().WritesNewFormats.Should().BeTrue();
    }

    [Test]
    public void NoConfiguration_WhenResolvedFromInjectSecurityServices_ShouldWriteThePreviousFormats()
    {
        using var provider = BuildProvider();

        provider.GetRequiredService<IStoredSecretFormatPolicy>().WritesNewFormats.Should().BeFalse();
    }

    [Test]
    public void TwoInjectSecurityServicesCalls_WhenTheDateIsConfigured_ShouldBothReadTheSameConfiguration()
    {
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(timeProvider);
        services.InjectSecurityServices<User>(options => options.DisablePasswordRules());
        services.Configure<SecurityConfiguration>(configuration => configuration.WriteNewStoredSecretFormatsFrom = timeProvider.GetUtcNow().AddDays(-1));
        services.InjectSecurityServices<User>();
        using var provider = services.BuildServiceProvider();

        provider.GetRequiredService<IStoredSecretFormatPolicy>().WritesNewFormats.Should().BeTrue();
        provider.GetServices<IStoredSecretFormatPolicy>().Should().ContainSingle();
    }

    [Test]
    public void ResolvedFromInjectSecurityServices_WhenResolvedTwice_ShouldLogTheFormatOnce()
    {
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(timeProvider);
        services.AddSingleton<ILogger<StoredSecretFormatPolicy>>(logger);
        services.InjectSecurityServices<User>();
        using var provider = services.BuildServiceProvider();

        _ = provider.GetRequiredService<IStoredSecretFormatPolicy>();
        _ = provider.GetRequiredService<IStoredSecretFormatPolicy>();

        logger.Informations.Should().ContainSingle();
    }

    private StoredSecretFormatPolicy CreatePolicy(DateTimeOffset? writeNewFormatsFrom)
    {
        return new StoredSecretFormatPolicy(timeProvider, Options.Create(new SecurityConfiguration { WriteNewStoredSecretFormatsFrom = writeNewFormatsFrom }), logger);
    }

    private ServiceProvider BuildProvider()
    {
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(timeProvider);
        services.InjectSecurityServices<User>();
        return services.BuildServiceProvider();
    }
}
