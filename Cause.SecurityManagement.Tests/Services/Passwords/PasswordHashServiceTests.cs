using AwesomeAssertions;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Passwords;
using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Models.Configuration;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using NSubstitute;
using NUnit.Framework;
using System;
using System.Buffers.Binary;
using System.Threading;
using System.Threading.Tasks;

namespace Cause.SecurityManagement.Tests.Services.Passwords;

[TestFixture]
public class PasswordHashServiceTests
{
    private const string PackageName = "TestPackage";
    private const string Password = "Correct-Horse-Battery-9";
    private const int LowIterationCount = 1_000;

    private IStoredSecretFormatPolicy policy;
    private IOptions<SecurityConfiguration> configuration;
    private PasswordHashingGate gate;

    [SetUp]
    public void SetUp()
    {
        gate = new PasswordHashingGate(2, TimeSpan.FromMinutes(1));
        policy = Substitute.For<IStoredSecretFormatPolicy>();
        policy.WritesNewFormats.Returns(true);
        configuration = Options.Create(new SecurityConfiguration { PackageName = PackageName });
    }

    [TearDown]
    public void TearDown()
    {
        gate.Dispose();
    }

    private PasswordHashService CreateService(int iterationCount = LowIterationCount)
    {
        return new PasswordHashService(policy, configuration, gate, iterationCount);
    }

    private static string LegacyHash(string password)
    {
        return LegacyPasswordHash.Encode(password, PackageName);
    }

    private static string BuildVersionThreeHash(uint iterationCount)
    {
        var bytes = new byte[13 + 16 + 32];
        bytes[0] = 0x01;
        BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(1, 4), 2);
        BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(5, 4), iterationCount);
        BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(9, 4), 16);
        return Convert.ToBase64String(bytes);
    }

    [Test]
    public async Task HashAsync_WhenNewFormatsAreWritten_ShouldReturnTheEightyFourCharacterFormatAtTheDefaultIterationCount()
    {
        var service = new PasswordHashService(policy, configuration);

        var hash = await service.HashAsync(Password);

        hash.Should().HaveLength(84);
        hash.Should().StartWith("AQAAAA");
        (await service.VerifyAsync(hash, Password)).Should().Be(PasswordVerificationResult.Success);
    }

    [Test]
    public async Task HashAsync_WhenCalledTwice_ShouldUseADifferentSalt()
    {
        var service = CreateService();

        var first = await service.HashAsync(Password);
        var second = await service.HashAsync(Password);

        first.Should().NotBe(second);
    }

    [Test]
    public async Task HashAsync_WhenNewFormatsAreNotWritten_ShouldReturnTheLegacyHash()
    {
        policy.WritesNewFormats.Returns(false);

        var hash = await CreateService().HashAsync(Password);

        hash.Should().HaveLength(64);
        hash.Should().Be(LegacyHash(Password));
        hash.Should().Be(hash.ToUpperInvariant());
    }

    [Test]
    public async Task VerifyAsync_WhenLegacyHashMatchesAndNewFormatsAreWritten_ShouldAskForARehash()
    {
        var result = await CreateService().VerifyAsync(LegacyHash(Password), Password);

        result.Should().Be(PasswordVerificationResult.SuccessRehashNeeded);
    }

    [Test]
    public async Task VerifyAsync_WhenLegacyHashMatchesAndNewFormatsAreNotWritten_ShouldSucceedWithoutRehash()
    {
        policy.WritesNewFormats.Returns(false);

        var result = await CreateService().VerifyAsync(LegacyHash(Password), Password);

        result.Should().Be(PasswordVerificationResult.Success);
    }

    [Test]
    public async Task VerifyAsync_WhenLegacyHashIsStoredInLowerCase_ShouldMatch()
    {
        var result = await CreateService().VerifyAsync(LegacyHash(Password).ToLowerInvariant(), Password);

        result.Should().Be(PasswordVerificationResult.SuccessRehashNeeded);
    }

    [Test]
    public async Task VerifyAsync_WhenLegacyHashDoesNotMatch_ShouldFail()
    {
        var result = await CreateService().VerifyAsync(LegacyHash(Password), "Another-Password-1!");

        result.Should().Be(PasswordVerificationResult.Failed);
    }

    [TestCase(null)]
    [TestCase("")]
    public async Task VerifyAsync_WhenStoredHashIsEmpty_ShouldFail(string stored)
    {
        (await CreateService().VerifyAsync(stored, "")).Should().Be(PasswordVerificationResult.Failed);
        (await CreateService().VerifyAsync(stored, Password)).Should().Be(PasswordVerificationResult.Failed);
    }

    [TestCase("not base 64 at all !!")]
    [TestCase("AAAA")]
    [TestCase("c29tZXRoaW5nIHRoYXQgaXMgbm90IGEgaGFzaA==")]
    [TestCase(null)]
    public async Task VerifyAsync_WhenStoredHashIsNotAnAcceptableFormat_ShouldRunTheDummyVerifyThroughTheGate(string stored)
    {
        stored ??= BuildVersionThreeHash(PasswordHashService.MaximumAcceptedIterationCount + 1);
        var service = CreateService();
        var permits = gate.Concurrency;
        for (var index = 0; index < permits; index++)
            await gate.WaitAsync();
        try
        {
            using var source = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));

            var act = () => service.VerifyAsync(stored, Password, source.Token);

            await act.Should().ThrowAsync<OperationCanceledException>("a refused stored value must cost the same hash work as a wrong password");
        }
        finally
        {
            gate.Release(permits);
        }
    }

    [TestCase("not base 64 at all !!")]
    [TestCase("AAAA")]
    [TestCase("c29tZXRoaW5nIHRoYXQgaXMgbm90IGEgaGFzaA==")]
    public async Task VerifyAsync_WhenStoredHashIsGarbage_ShouldFail(string stored)
    {
        var result = await CreateService().VerifyAsync(stored, Password);

        result.Should().Be(PasswordVerificationResult.Failed);
    }

    [Test]
    public async Task VerifyAsync_WhenIterationCountIsAboveTheCap_ShouldFailWithoutComputingTheStoredIterations()
    {
        var stored = BuildVersionThreeHash(PasswordHashService.MaximumAcceptedIterationCount + 1);
        var startedAt = System.Diagnostics.Stopwatch.GetTimestamp();

        var result = await CreateService().VerifyAsync(stored, Password);

        result.Should().Be(PasswordVerificationResult.Failed);
        System.Diagnostics.Stopwatch.GetElapsedTime(startedAt).Should().BeLessThan(TimeSpan.FromSeconds(1));
    }

    [Test]
    public async Task VerifyAsync_WhenVersionThreeHashMatches_ShouldSucceed()
    {
        var service = CreateService();
        var stored = await service.HashAsync(Password);

        (await service.VerifyAsync(stored, Password)).Should().Be(PasswordVerificationResult.Success);
        (await service.VerifyAsync(stored, "Another-Password-1!")).Should().Be(PasswordVerificationResult.Failed);
    }

    [Test]
    public async Task VerifyAsync_WhenVersionThreeHashHasFewerIterationsThanConfigured_ShouldAskForARehash()
    {
        var stored = await CreateService(LowIterationCount).HashAsync(Password);

        var result = await CreateService(LowIterationCount * 2).VerifyAsync(stored, Password);

        result.Should().Be(PasswordVerificationResult.SuccessRehashNeeded);
    }

    [Test]
    public async Task VerifyAsync_WhenVersionThreeHashHasFewerIterationsAndNewFormatsAreNotWritten_ShouldSucceedWithoutRehash()
    {
        var stored = await CreateService(LowIterationCount).HashAsync(Password);
        policy.WritesNewFormats.Returns(false);

        var result = await CreateService(LowIterationCount * 2).VerifyAsync(stored, Password);

        result.Should().Be(PasswordVerificationResult.Success);
    }

    [Test]
    public async Task VerifyAgainstDummyAsync_WhenCalledSeveralTimes_ShouldComplete()
    {
        var service = CreateService();

        await service.VerifyAgainstDummyAsync(Password);
        await service.VerifyAgainstDummyAsync(null);
    }

    [Test]
    public async Task HashAsync_WhenTheGateIsSaturatedAndTheTokenIsCancelled_ShouldThrowOperationCanceledException()
    {
        var service = CreateService();
        var permits = gate.Concurrency;
        for (var index = 0; index < permits; index++)
            await gate.WaitAsync();
        try
        {
            using var source = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));

            var act = () => service.HashAsync(Password, source.Token);

            await act.Should().ThrowAsync<OperationCanceledException>();
        }
        finally
        {
            gate.Release(permits);
        }
    }

    [Test]
    public async Task HashAsync_WhenTheGateIsReleased_ShouldKeepAllItsPermits()
    {
        await CreateService().HashAsync(Password);

        gate.AvailableSlots.Should().Be(gate.Concurrency);
    }

    [Test]
    public async Task HashAsync_WhenTheGateStaysSaturatedPastTheWaitLimit_ShouldThrowPasswordHashingBusyException()
    {
        using var shortGate = new PasswordHashingGate(1, TimeSpan.FromMilliseconds(50));
        var service = new PasswordHashService(policy, configuration, shortGate, LowIterationCount);
        await shortGate.WaitAsync();
        try
        {
            var act = () => service.HashAsync(Password);

            await act.Should().ThrowAsync<PasswordHashingBusyException>();
        }
        finally
        {
            shortGate.Release();
        }
    }

    [Test]
    public async Task VerifyAsync_WhenTheGateIsFreeAgainWithinTheWaitLimit_ShouldVerify()
    {
        using var shortGate = new PasswordHashingGate(1, TimeSpan.FromSeconds(30));
        var service = new PasswordHashService(policy, configuration, shortGate, LowIterationCount);
        var stored = await service.HashAsync(Password);
        await shortGate.WaitAsync();
        _ = Task.Delay(TimeSpan.FromMilliseconds(50)).ContinueWith(_ => shortGate.Release(), TaskScheduler.Default);

        var result = await service.VerifyAsync(stored, Password);

        result.Should().Be(PasswordVerificationResult.Success);
    }

    [Test]
    public void PasswordHashingGate_WhenTheDefaultsAreUsed_ShouldAllowHalfTheProcessorsAndWaitThirtySeconds()
    {
        PasswordHashingGate.DefaultConcurrency.Should().Be(Math.Max(1, Environment.ProcessorCount / 2));
        PasswordHashingGate.DefaultWaitLimit.Should().Be(TimeSpan.FromSeconds(30));
    }

    [Test]
    public async Task VerifyAsync_WhenTheLegacyHashIsPaddedWithTrailingSpaces_ShouldSucceed()
    {
        policy.WritesNewFormats.Returns(false);

        var result = await CreateService().VerifyAsync(LegacyHash(Password) + "    ", Password);

        result.Should().Be(PasswordVerificationResult.Success);
    }

    [Test]
    public async Task VerifyAsync_WhenTheVersionThreeHashIsPaddedWithTrailingSpaces_ShouldSucceed()
    {
        var service = CreateService();
        var stored = await service.HashAsync(Password);

        var result = await service.VerifyAsync(stored + "  ", Password);

        result.Should().Be(PasswordVerificationResult.Success);
    }

    [Test]
    public async Task VerifyAsync_WhenTheLegacyHashMatchesAndNewFormatsAreNotWritten_ShouldSucceedWithoutRehash()
    {
        policy.WritesNewFormats.Returns(false);

        var result = await CreateService().VerifyAsync(LegacyHash(Password), Password);

        result.Should().Be(PasswordVerificationResult.Success);
    }
}
