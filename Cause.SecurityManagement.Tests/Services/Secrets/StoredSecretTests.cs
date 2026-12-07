using AwesomeAssertions;
using Cause.SecurityManagement.Core.Services.Secrets;
using NUnit.Framework;
using System;
using System.Linq;

namespace Cause.SecurityManagement.Tests.Services.Secrets;

[TestFixture]
public class StoredSecretTests
{
    private const string Secret = "refresh-token-value";

    [Test]
    public void Hash_WhenValueIsValid_ShouldReturnPrefixAndSeventyOneCharactersInLowerCase()
    {
        var hashed = StoredSecret.Hash(Secret);

        hashed.Should().StartWith("sha256:");
        hashed.Should().HaveLength(71);
        hashed.Should().Be(hashed.ToLowerInvariant());
    }

    [TestCase(null)]
    [TestCase("")]
    [TestCase("   ")]
    [TestCase("sha256:abc")]
    [TestCase("SHA256:abc")]
    public void Hash_WhenValueIsBlankOrPrefixed_ShouldThrow(string presented)
    {
        var act = () => StoredSecret.Hash(presented);

        act.Should().Throw<ArgumentException>();
    }

    [TestCase("sha256:abc", true)]
    [TestCase("SHA256:abc", false)]
    [TestCase("abc", false)]
    [TestCase(null, false)]
    public void IsHashed_WhenCalled_ShouldCompareThePrefixOrdinally(string stored, bool expected)
    {
        StoredSecret.IsHashed(stored).Should().Be(expected);
    }

    [TestCase("token", true)]
    [TestCase(null, false)]
    [TestCase("", false)]
    [TestCase(" ", false)]
    [TestCase("sha256:abc", false)]
    [TestCase("SHA256:abc", false)]
    public void IsAcceptablePresentedValue_WhenCalled_ShouldRejectBlankAndPrefixedValues(string presented, bool expected)
    {
        StoredSecret.IsAcceptablePresentedValue(presented).Should().Be(expected);
    }

    [Test]
    public void Matches_WhenStoredValueIsTheHash_ShouldReturnTrue()
    {
        StoredSecret.Matches(StoredSecret.Hash(Secret), Secret).Should().BeTrue();
    }

    [Test]
    public void Matches_WhenStoredValueIsClearAndEqual_ShouldReturnTrue()
    {
        StoredSecret.Matches(Secret, Secret).Should().BeTrue();
    }

    [Test]
    public void Matches_WhenValuesDiffer_ShouldReturnFalse()
    {
        StoredSecret.Matches(StoredSecret.Hash(Secret), "another-value").Should().BeFalse();
        StoredSecret.Matches(Secret, "another-value").Should().BeFalse();
    }

    [TestCase(null)]
    [TestCase("")]
    public void Matches_WhenStoredValueIsEmpty_ShouldReturnFalse(string stored)
    {
        StoredSecret.Matches(stored, "").Should().BeFalse();
        StoredSecret.Matches(stored, Secret).Should().BeFalse();
    }

    [Test]
    public void Matches_WhenPresentedValueIsTheStoredHash_ShouldReturnFalse()
    {
        var hashed = StoredSecret.Hash(Secret);

        StoredSecret.Matches(hashed, hashed).Should().BeFalse();
    }

    [Test]
    public void Hash_WhenCalledTwice_ShouldReturnTheSameValue()
    {
        Enumerable.Repeat(Secret, 2).Select(StoredSecret.Hash).Distinct().Should().HaveCount(1);
    }

    [TestCase(" ")]
    [TestCase("    ")]
    public void Matches_WhenTheStoredValueIsPaddedWithTrailingSpaces_ShouldIgnoreThePadding(string padding)
    {
        StoredSecret.Matches(Secret + padding, Secret).Should().BeTrue();
        StoredSecret.Matches(StoredSecret.Hash(Secret) + padding, Secret).Should().BeTrue();
    }

    [Test]
    public void Matches_WhenTheStoredValueIsOnlySpaces_ShouldBeFalse()
    {
        StoredSecret.Matches("   ", Secret).Should().BeFalse();
    }
}
