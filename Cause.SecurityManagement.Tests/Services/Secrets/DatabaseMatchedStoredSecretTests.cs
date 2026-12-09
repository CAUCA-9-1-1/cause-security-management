using AwesomeAssertions;
using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Tests.TestHosting;
using NUnit.Framework;
using System;

namespace Cause.SecurityManagement.Tests.Services.Secrets;

[TestFixture]
public class DatabaseMatchedStoredSecretTests
{
    private const string Secret = "Refresh-Token-Value";

    private readonly Guid ownerId = Guid.NewGuid();
    private CapturingLogger<DatabaseMatchedStoredSecretTests> logger;

    [SetUp]
    public void SetUp()
    {
        logger = new CapturingLogger<DatabaseMatchedStoredSecretTests>();
    }

    [Test]
    public void ClearValue_WhenItMatchesOrdinally_ShouldBeConfirmedWithoutWarning()
    {
        var confirmed = DatabaseMatchedStoredSecret.IsConfirmed(logger, ownerId, (Secret, Secret));

        confirmed.Should().BeTrue();
        logger.Warnings.Should().BeEmpty();
    }

    [TestCase("refresh-token-value")]
    [TestCase("REFRESH-TOKEN-VALUE")]
    public void ClearValue_WhenOnlyTheDatabaseCollationMatchedIt_ShouldBeConfirmedWithAWarningNamingTheOwnerOnly(string stored)
    {
        var confirmed = DatabaseMatchedStoredSecret.IsConfirmed(logger, ownerId, (stored, Secret));

        confirmed.Should().BeTrue();
        logger.Warnings.Should().ContainSingle()
            .Which.Should().Contain(ownerId.ToString()).And.NotContain(Secret).And.NotContain(stored);
    }

    [Test]
    public void HashedValue_WhenTheHashDiffersByCase_ShouldNotBeConfirmed()
    {
        var stored = StoredSecret.Hash(Secret).ToUpperInvariant().Replace("SHA256:", StoredSecret.Prefix);

        var confirmed = DatabaseMatchedStoredSecret.IsConfirmed(logger, ownerId, (stored, Secret));

        confirmed.Should().BeFalse();
        logger.Warnings.Should().BeEmpty();
    }

    [Test]
    public void ValueWithThePrefixInAnotherCasing_WhenItsHashIsThatOfThePresentedValue_ShouldNotBeConfirmed()
    {
        var stored = "SHA256:" + StoredSecret.Hash(Secret)[StoredSecret.Prefix.Length..];

        var confirmed = DatabaseMatchedStoredSecret.IsConfirmed(logger, ownerId, (stored, Secret));

        confirmed.Should().BeFalse();
        logger.Warnings.Should().BeEmpty();
    }

    [Test]
    public void SessionRow_WhenOnlyTheRefreshTokenMatchesOrdinally_ShouldBeConfirmedWithoutWarning()
    {
        var confirmed = DatabaseMatchedStoredSecret.IsConfirmed(logger, ownerId, ("other-access", "presented-access"), (Secret, Secret));

        confirmed.Should().BeTrue();
        logger.Warnings.Should().BeEmpty();
    }
}
