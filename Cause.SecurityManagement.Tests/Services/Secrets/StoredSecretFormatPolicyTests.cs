using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Tests.TestHosting;
using NUnit.Framework;
using System;

namespace Cause.SecurityManagement.Tests.Services.Secrets;

[TestFixture]
public class StoredSecretFormatPolicyTests
{
    private ManualTimeProvider timeProvider;
    private StoredSecretFormatPolicy policy;

    [SetUp]
    public void SetUp()
    {
        _ = new SecurityManagementOptions();
        timeProvider = new ManualTimeProvider();
        policy = new StoredSecretFormatPolicy(timeProvider);
    }

    [TearDown]
    public void TearDown()
    {
        _ = new SecurityManagementOptions();
    }

    [Test]
    public void WritesNewFormats_WhenNoDateIsSet_ShouldBeTrue()
    {
        policy.WritesNewFormats.Should().BeTrue();
    }

    [Test]
    public void WritesNewFormats_WhenBeforeTheDate_ShouldBeFalse()
    {
        new SecurityManagementOptions().DelayStoredSecretUpgradeUntil(timeProvider.GetUtcNow().AddDays(7));

        policy.WritesNewFormats.Should().BeFalse();
    }

    [Test]
    public void WritesNewFormats_WhenTheDateIsReached_ShouldBeTrue()
    {
        new SecurityManagementOptions().DelayStoredSecretUpgradeUntil(timeProvider.GetUtcNow().AddDays(7));

        timeProvider.Advance(TimeSpan.FromDays(7));

        policy.WritesNewFormats.Should().BeTrue();
    }

    [Test]
    public void NewOptions_WhenCreated_ShouldClearTheDate()
    {
        new SecurityManagementOptions().DelayStoredSecretUpgradeUntil(timeProvider.GetUtcNow().AddDays(7));

        _ = new SecurityManagementOptions();

        SecurityManagementOptions.StoredSecretUpgradeDelayedUntil.Should().BeNull();
    }
}
