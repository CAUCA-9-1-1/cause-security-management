using System;
using AwesomeAssertions;
using Cause.SecurityManagement.Core.Services;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Services;

[TestFixture]
public class InvalidTokenExceptionsTests
{
    private const string AccessToken = "access-token-value-that-must-stay-private";
    private const string RefreshToken = "refresh-token-value-that-must-stay-private";

    [Test]
    public void SomeToken_WhenCreatingInvalidTokenException_ShouldNotExposeTheTokenInTheMessage()
    {
        var exception = new InvalidTokenException(AccessToken, new Exception());

        exception.Message.Should().NotContain(AccessToken);
    }

    [Test]
    public void SomeTokens_WhenCreatingInvalidTokenUserException_ShouldNotExposeTheTokensButKeepTheUserId()
    {
        var exception = new InvalidTokenUserException(AccessToken, RefreshToken, "some-user-id");

        exception.Message.Should().NotContain(AccessToken).And.NotContain(RefreshToken);
        exception.Message.Should().Contain("some-user-id");
        exception.UserId.Should().Be("some-user-id");
    }

    [Test]
    public void SameToken_WhenComputingFingerprintTwice_ShouldGiveTheSameEightHexCharacters()
    {
        var first = TokenFingerprint.Of(RefreshToken);
        var second = TokenFingerprint.Of(RefreshToken);

        first.Should().Be(second);
        first.Should().MatchRegex("^[0-9a-f]{8}$");
    }

    [Test]
    public void DifferentTokens_WhenComputingFingerprint_ShouldGiveDifferentFingerprints()
    {
        TokenFingerprint.Of(AccessToken).Should().NotBe(TokenFingerprint.Of(RefreshToken));
    }

    [TestCase(null)]
    [TestCase("")]
    public void MissingToken_WhenComputingFingerprint_ShouldGiveNone(string token)
    {
        TokenFingerprint.Of(token).Should().Be("none");
    }
}
