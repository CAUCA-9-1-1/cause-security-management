using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading.Tasks;
using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Authentication.Throttling;
using Cause.SecurityManagement.Tests.TestHosting;
using Microsoft.AspNetCore.Http;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Authentication.Throttling;

[TestFixture]
public class AuthenticationRequestThrottleTests
{
    private const string SomeUserName = "someone@example.test";
    private static readonly Guid UserIdWithoutFoldedLetterPairs = Guid.Parse("3f6c1d2b-8e47-4b90-9c15-27d4f8a1b6e3");
    private static readonly IPAddress SomeClientAddress = IPAddress.Parse("192.0.2.10");
    private ManualTimeProvider timeProvider;
    private CapturingLogger<AuthenticationRequestThrottle> logger;
    private AuthenticationRequestThrottle throttle;

    [SetUp]
    public void SetUpTest()
    {
        _ = new SecurityManagementOptions();
        AuthenticationRequestThrottle.ResetUnprocessedForwardedHeadersReport();
        timeProvider = new ManualTimeProvider();
        logger = new CapturingLogger<AuthenticationRequestThrottle>();
        throttle = new AuthenticationRequestThrottle(timeProvider, logger);
    }

    [TearDown]
    public void TearDownTest()
    {
        throttle.Dispose();
        AuthenticationRequestThrottle.ResetUnprocessedForwardedHeadersReport();
        _ = new SecurityManagementOptions();
    }

    [Test]
    public void FiveFailures_WhenTheNextAttemptComesWithinThirtySeconds_ShouldBeRefusedUntilTheSlotOpens()
    {
        FailLogons(SomeClientAddress, 5);
        timeProvider.Advance(TimeSpan.FromSeconds(12.5));

        var decision = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);

        decision.IsAllowed.Should().BeFalse();
        decision.RetryAfter.Should().Be(TimeSpan.FromSeconds(17.5));
    }

    [Test]
    public void FourFailures_WhenTryingAgainImmediately_ShouldBeAllowed()
    {
        FailLogons(SomeClientAddress, 4);

        var decision = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);

        decision.IsAllowed.Should().BeTrue();
    }

    [Test]
    public void SlowedDownUserName_WhenThirtySecondsHavePassed_ShouldAllowOneAttemptThenRefuseForTwiceAsLong()
    {
        FailLogons(SomeClientAddress, 5);
        timeProvider.Advance(TimeSpan.FromSeconds(30));

        var allowed = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);
        var refused = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);

        allowed.IsAllowed.Should().BeTrue();
        refused.IsAllowed.Should().BeFalse();
        refused.RetryAfter.Should().Be(TimeSpan.FromSeconds(60));
    }

    [Test]
    public void FailuresDuringTheSlowdown_WhenEachOpeningIsUsed_ShouldDoubleTheIntervalUpToFiveMinutes()
    {
        FailLogons(SomeClientAddress, 5);
        var observedIntervals = new List<double>();

        for (var opening = 0; opening < 6; opening++)
        {
            var refusal = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);
            observedIntervals.Add(refusal.RetryAfter.TotalSeconds);
            timeProvider.Advance(refusal.RetryAfter);
            FailLogons(SomeClientAddress, 1);
        }

        observedIntervals.Should().Equal(30, 60, 120, 240, 300, 300);
    }

    [Test]
    public void EscalatedSlowdown_WhenItEndsAndAnHourPassesWithoutFailure_ShouldAllowFiveImmediateAttemptsAgain()
    {
        FailLogons(SomeClientAddress, 5);
        timeProvider.Advance(TimeSpan.FromSeconds(30));
        FailLogons(SomeClientAddress, 1);
        timeProvider.Advance(TimeSpan.FromSeconds(60));
        FailLogons(SomeClientAddress, 1);
        timeProvider.Advance(TimeSpan.FromMinutes(15) + TimeSpan.FromHours(1));
        FailLogons(SomeClientAddress, 4);

        var fifth = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);
        var sixth = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);

        fifth.IsAllowed.Should().BeTrue();
        sixth.RetryAfter.Should().Be(TimeSpan.FromSeconds(30));
    }

    [Test]
    public void SlowedDownUserName_WhenALogonSucceeds_ShouldNotBeSlowedDownAnymore()
    {
        FailLogons(SomeClientAddress, 5);
        timeProvider.Advance(TimeSpan.FromSeconds(30));
        throttle.TryBeginLogon(SomeUserName, SomeClientAddress);
        throttle.RecordSuccessfulLogon(SomeUserName, SomeClientAddress);

        var decision = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);

        decision.IsAllowed.Should().BeTrue();
    }

    [Test]
    public void FourFailures_WhenTheWindowHasPassed_ShouldAllowFiveConsecutiveAttempts()
    {
        FailLogons(SomeClientAddress, 4);
        timeProvider.Advance(TimeSpan.FromMinutes(15));
        FailLogons(SomeClientAddress, 4);

        var decision = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);

        decision.IsAllowed.Should().BeTrue();
    }

    [Test]
    public void FiveFailures_WhenTheSlowdownHasEnded_ShouldAllowOnlyOneAttemptBeforeSlowingDownAgain()
    {
        FailLogons(SomeClientAddress, 5);
        timeProvider.Advance(TimeSpan.FromMinutes(15));
        FailLogons(SomeClientAddress, 1);

        var decision = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);

        decision.RetryAfter.Should().Be(TimeSpan.FromSeconds(30));
    }

    [Test]
    public void SlowedDownUserName_WhenAnotherUserNameLogsOn_ShouldBeAllowed()
    {
        FailLogons(SomeClientAddress, 5);

        var decision = throttle.TryBeginLogon("another@example.test", SomeClientAddress);

        decision.IsAllowed.Should().BeTrue();
    }

    [Test]
    public void ConcurrentAttempts_WhenNoFailureWasRecorded_ShouldAllowOnlyFiveBeforeTheSlowdown()
    {
        var decisions = Enumerable.Range(0, 20)
            .AsParallel()
            .Select(_ => throttle.TryBeginLogon(SomeUserName, SomeClientAddress))
            .ToList();

        decisions.Count(decision => decision.IsAllowed).Should().Be(5);
    }

    [Test]
    public async Task ConcurrentAttempts_WhenASlowedDownSlotOpens_ShouldAllowOnlyOne()
    {
        FailLogons(SomeClientAddress, 5);
        timeProvider.Advance(TimeSpan.FromSeconds(30));

        var decisions = await Task.WhenAll(Enumerable.Range(0, 20)
            .Select(_ => Task.Run(() => throttle.TryBeginLogon(SomeUserName, SomeClientAddress))));

        decisions.Count(decision => decision.IsAllowed).Should().Be(1);
    }

    [Test]
    public async Task ConcurrentAttempts_WhenAnEscalatedOpeningArrives_ShouldAllowOnlyOne()
    {
        FailLogons(SomeClientAddress, 5);
        timeProvider.Advance(TimeSpan.FromSeconds(30));
        FailLogons(SomeClientAddress, 1);
        timeProvider.Advance(TimeSpan.FromSeconds(60));

        var decisions = await Task.WhenAll(Enumerable.Range(0, 20)
            .Select(_ => Task.Run(() => throttle.TryBeginLogon(SomeUserName, SomeClientAddress))));

        decisions.Count(decision => decision.IsAllowed).Should().Be(1);
    }

    [Test]
    public void AttemptsThatThrow_WhenReleased_ShouldNotCountTowardsTheSlowdown()
    {
        for (var attempt = 0; attempt < 5; attempt++)
        {
            var reservation = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);
            throttle.ReleaseLogonAttempt(SomeUserName, SomeClientAddress, reservation);
        }
        FailLogons(SomeClientAddress, 4);

        var decision = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);

        decision.IsAllowed.Should().BeTrue();
    }

    [Test]
    public void SlowedDownSlot_WhenTheAttemptThrowsAndIsReleased_ShouldBeAvailableAgain()
    {
        FailLogons(SomeClientAddress, 5);
        timeProvider.Advance(TimeSpan.FromSeconds(30));
        var reservation = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);
        throttle.ReleaseLogonAttempt(SomeUserName, SomeClientAddress, reservation);

        var decision = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);

        decision.IsAllowed.Should().BeTrue();
    }

    [Test]
    public void SlowedDownSlot_WhenTheAttemptIsReleased_ShouldNotGrowTheInterval()
    {
        FailLogons(SomeClientAddress, 5);
        timeProvider.Advance(TimeSpan.FromSeconds(30));
        var reservation = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);
        throttle.ReleaseLogonAttempt(SomeUserName, SomeClientAddress, reservation);
        FailLogons(SomeClientAddress, 1);

        var decision = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);

        decision.RetryAfter.Should().Be(TimeSpan.FromSeconds(60));
    }

    [Test]
    public void RefusedAttempts_WhenRepeatedDuringTheSlowdown_ShouldNotGrowTheInterval()
    {
        FailLogons(SomeClientAddress, 5);
        for (var attempt = 0; attempt < 10; attempt++)
            throttle.TryBeginLogon(SomeUserName, SomeClientAddress);
        timeProvider.Advance(TimeSpan.FromSeconds(30));
        FailLogons(SomeClientAddress, 1);

        var decision = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);

        decision.RetryAfter.Should().Be(TimeSpan.FromSeconds(60));
    }

    [TestCase("jdúpont")]
    [TestCase("JDUPONT")]
    [TestCase("  jdupont ")]
    [TestCase("ｊｄｕｐｏｎｔ")]
    public void FiveFailuresForAUserName_WhenAVariantOfItLogsOn_ShouldShareTheSlowdown(string variant)
    {
        for (var failure = 0; failure < 5; failure++)
        {
            throttle.TryBeginLogon("jdupont", SomeClientAddress);
            throttle.RecordFailedLogon("jdupont", SomeClientAddress);
        }

        var decision = throttle.TryBeginLogon(variant, SomeClientAddress);

        decision.IsAllowed.Should().BeFalse();
    }

    [TestCase("jdupont", "j\u200Bdupont")]
    [TestCase("jdupont", "jd\u200Cu\u200Dpont")]
    [TestCase("jdupont", "\uFEFFjdupont")]
    [TestCase("jdupont", "jdu\u00ADpont")]
    [TestCase("jdupont", "j.dupont")]
    [TestCase("jdupont", "j-du_pont")]
    [TestCase("strasse", "straße")]
    [TestCase("bjorn", "bjørn")]
    [TestCase("agir", "ægir")]
    [TestCase("durr", "dürr")]
    [TestCase("durr", "dyrr")]
    [TestCase("lodz", "łódź")]
    [TestCase("sam", "ßam")]
    [TestCase("michael", "michæl")]
    [TestCase("michal", "michæl")]
    [TestCase("michal", "michael")]
    [TestCase("oeuvre", "œuvre")]
    [TestCase("ouvre", "œuvre")]
    [TestCase("ouvre", "oeuvre")]
    [TestCase("thor", "þor")]
    [TestCase("tor", "thor")]
    [TestCase("!!!", "???")]
    [TestCase("", "   ")]
    public void FiveFailuresForAUserName_WhenANearIdenticalNameLogsOn_ShouldShareTheSlowdown(string failingName, string nearIdenticalName)
    {
        for (var failure = 0; failure < 5; failure++)
        {
            throttle.TryBeginLogon(failingName, SomeClientAddress);
            throttle.RecordFailedLogon(failingName, SomeClientAddress);
        }

        var decision = throttle.TryBeginLogon(nearIdenticalName, SomeClientAddress);

        decision.IsAllowed.Should().BeFalse();
    }

    [Test]
    public void FiveFailuresForASymbolOnlyName_WhenARealUserNameLogsOn_ShouldBeAllowed()
    {
        for (var failure = 0; failure < 5; failure++)
        {
            throttle.TryBeginLogon("!!!", SomeClientAddress);
            throttle.RecordFailedLogon("!!!", SomeClientAddress);
        }

        var decision = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);

        decision.IsAllowed.Should().BeTrue();
    }

    [Test]
    public void EndedSlowdown_WhenTheUserNameFailsAgainWithinTheHour_ShouldAllowOneAttemptThenTheLastInterval()
    {
        EnterSlowdownAndUseOneOpening();
        timeProvider.Advance(TimeSpan.FromMinutes(15));

        var first = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);
        throttle.RecordFailedLogon(SomeUserName, SomeClientAddress);
        var second = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);

        first.IsAllowed.Should().BeTrue();
        second.IsAllowed.Should().BeFalse();
        second.RetryAfter.Should().Be(TimeSpan.FromSeconds(60));
    }

    [Test]
    public void RestartedSlowdown_WhenItsOpeningIsUsedAndFails_ShouldKeepDoubling()
    {
        EnterSlowdownAndUseOneOpening();
        timeProvider.Advance(TimeSpan.FromMinutes(15));
        FailLogons(SomeClientAddress, 1);
        timeProvider.Advance(TimeSpan.FromSeconds(60));
        FailLogons(SomeClientAddress, 1);

        var decision = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);

        decision.RetryAfter.Should().Be(TimeSpan.FromSeconds(120));
    }

    [Test]
    public void EndedSlowdown_WhenAnHourPassesWithoutFailure_ShouldAllowFiveImmediateAttemptsAgain()
    {
        EnterSlowdownAndUseOneOpening();
        timeProvider.Advance(TimeSpan.FromMinutes(15) + TimeSpan.FromHours(1));
        FailLogons(SomeClientAddress, 4);

        var fifth = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);
        var sixth = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);

        fifth.IsAllowed.Should().BeTrue();
        sixth.RetryAfter.Should().Be(TimeSpan.FromSeconds(30));
    }

    [Test]
    public void EndedSlowdown_WhenALogonSucceeds_ShouldForgetThePreviousSlowdown()
    {
        EnterSlowdownAndUseOneOpening();
        timeProvider.Advance(TimeSpan.FromMinutes(15));
        throttle.TryBeginLogon(SomeUserName, SomeClientAddress);
        throttle.RecordSuccessfulLogon(SomeUserName, SomeClientAddress);
        FailLogons(SomeClientAddress, 4);

        var fifth = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);

        fifth.IsAllowed.Should().BeTrue();
    }

    [Test]
    public void UserNameWithAnInvalidCharacterSequence_WhenLoggingOn_ShouldNotThrow()
    {
        var action = () => throttle.TryBeginLogon("user\uD800name", SomeClientAddress);

        action.Should().NotThrow();
    }

    [Test]
    public void FiveFailures_WhenRecorded_ShouldWarnOnceWithTheUserNameFingerprintOnly()
    {
        FailLogons(SomeClientAddress, 5);
        timeProvider.Advance(TimeSpan.FromSeconds(30));

        FailLogons(SomeClientAddress, 1);

        logger.Warnings.Should().ContainSingle(message => message.Contains("slowed down"))
            .Which.Should().NotContain(SomeUserName).And.NotContain(SomeClientAddress.ToString());
    }

    [Test]
    public void LockByClientAddressOff_WhenSixFailuresComeFromOneAddress_ShouldOnlySlowDown()
    {
        FailLogons(SomeClientAddress, 5);
        timeProvider.Advance(TimeSpan.FromSeconds(30));
        FailLogons(SomeClientAddress, 1);
        timeProvider.Advance(TimeSpan.FromSeconds(60));

        var decision = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);

        decision.IsAllowed.Should().BeTrue();
    }

    [Test]
    public void LockByClientAddressOn_WhenTheSameAddressRetriesAfterThirtySeconds_ShouldBeLockedForTheRestOfFifteenMinutes()
    {
        new SecurityManagementOptions().UseLogonLockByClientAddress();
        FailLogons(SomeClientAddress, 5);
        timeProvider.Advance(TimeSpan.FromSeconds(30));

        var decision = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);

        decision.IsAllowed.Should().BeFalse();
        decision.RetryAfter.Should().Be(TimeSpan.FromMinutes(14.5));
    }

    [Test]
    public void LockedAddress_WhenTheUserNameSlowdownRefuses_ShouldNotExtendTheAddressLock()
    {
        new SecurityManagementOptions().UseLogonLockByClientAddress();
        var otherAddress = IPAddress.Parse("198.51.100.20");
        FailLogons(SomeClientAddress, 5);
        timeProvider.Advance(TimeSpan.FromSeconds(30));
        FailLogons(otherAddress, 1);
        for (var attempt = 0; attempt < 4; attempt++)
            throttle.TryBeginLogon(SomeUserName, otherAddress);
        timeProvider.Advance(TimeSpan.FromSeconds(60));

        var decision = throttle.TryBeginLogon(SomeUserName, otherAddress);

        decision.IsAllowed.Should().BeTrue();
    }

    [Test]
    public void FiveFailuresFromOneIPv6Host_WhenAnotherHostOfTheSamePrefixLogsOn_ShouldBeLocked()
    {
        new SecurityManagementOptions().UseLogonLockByClientAddress();
        FailLogons(IPAddress.Parse("2001:db8:1:2::10"), 5);
        timeProvider.Advance(TimeSpan.FromSeconds(30));

        var decision = throttle.TryBeginLogon(SomeUserName, IPAddress.Parse("2001:db8:1:2:ffff::20"));

        decision.IsAllowed.Should().BeFalse();
        decision.RetryAfter.Should().Be(TimeSpan.FromMinutes(14.5));
    }

    [Test]
    public void FiveFailuresFromOneIPv6Prefix_WhenAnotherPrefixLogsOn_ShouldBeAllowed()
    {
        new SecurityManagementOptions().UseLogonLockByClientAddress();
        FailLogons(IPAddress.Parse("2001:db8:1:2::10"), 5);
        timeProvider.Advance(TimeSpan.FromSeconds(30));

        var decision = throttle.TryBeginLogon(SomeUserName, IPAddress.Parse("2001:db8:1:3::10"));

        decision.IsAllowed.Should().BeTrue();
    }

    [Test]
    public void FiveFailuresFromIPv4Address_WhenTheSameAddressLogsOnAsIPv4MappedIPv6_ShouldBeLocked()
    {
        new SecurityManagementOptions().UseLogonLockByClientAddress();
        FailLogons(IPAddress.Parse("192.0.2.10"), 5);
        timeProvider.Advance(TimeSpan.FromSeconds(30));

        var decision = throttle.TryBeginLogon(SomeUserName, IPAddress.Parse("::ffff:192.0.2.10"));

        decision.IsAllowed.Should().BeFalse();
        decision.RetryAfter.Should().Be(TimeSpan.FromMinutes(14.5));
    }

    [Test]
    public void LogonThrottlingDisabled_WhenExceedingLogonAndRecoveryLimits_ShouldOnlyLimitRecovery()
    {
        new SecurityManagementOptions().DisableLogonThrottling();
        FailLogons(SomeClientAddress, 10);
        throttle.TryStartAccountRecovery(SomeUserName);
        throttle.TryStartAccountRecovery(SomeUserName);

        var logonDecision = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);
        var recoveryDecision = throttle.TryStartAccountRecovery(SomeUserName);

        logonDecision.IsAllowed.Should().BeTrue();
        recoveryDecision.IsAllowed.Should().BeFalse();
    }

    [Test]
    public void LogonThrottlingDisabledWithLockByClientAddress_WhenFailing_ShouldNeverRefuse()
    {
        var options = new SecurityManagementOptions();
        options.UseLogonLockByClientAddress();
        options.DisableLogonThrottling();
        FailLogons(SomeClientAddress, 10);

        var decision = throttle.TryBeginLogon(SomeUserName, SomeClientAddress);

        decision.IsAllowed.Should().BeTrue();
    }

    [TestCase("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64")]
    [TestCase("::ffff:198.51.100.7", "198.51.100.7")]
    [TestCase("198.51.100.7", "198.51.100.7")]
    public void ClientAddress_WhenFormatted_ShouldKeepTheIPv4AddressOrTheIPv6Prefix(string address, string expected)
    {
        var formatted = AuthenticationRequestThrottle.FormatAddress(IPAddress.Parse(address));

        formatted.Should().Be(expected);
    }

    [TestCase("10.1.2.3")]
    [TestCase("172.20.0.4")]
    [TestCase("192.168.1.1")]
    [TestCase("169.254.10.10")]
    [TestCase("100.64.0.7")]
    [TestCase("100.127.255.1")]
    [TestCase("127.0.0.1")]
    [TestCase("::1")]
    [TestCase("fd00::5")]
    [TestCase("fe80::5")]
    [TestCase("::ffff:10.1.2.3")]
    public void InternalAddressWithForwardedForHeader_WhenLoggingOn_ShouldLogOneErrorWithoutTheHeaderValue(string address)
    {
        new SecurityManagementOptions().UseLogonLockByClientAddress();
        var httpContext = CreateHttpContext(address, "203.0.113.99");

        httpContext.GetLogonClientAddress(throttle);
        CreateHttpContext(address, "203.0.113.98").GetLogonClientAddress(throttle);

        logger.Errors.Should().ContainSingle()
            .Which.Should().Contain("X-Forwarded-For").And.NotContain("203.0.113.99");
    }

    [Test]
    public void PublicAddressWithForwardedForHeader_WhenLoggingOn_ShouldNotLogAnError()
    {
        new SecurityManagementOptions().UseLogonLockByClientAddress();

        CreateHttpContext("198.51.100.7", "203.0.113.99").GetLogonClientAddress(throttle);

        logger.Errors.Should().BeEmpty();
    }

    [Test]
    public void InternalAddressWithoutForwardedForHeader_WhenLoggingOn_ShouldNotLogAnError()
    {
        new SecurityManagementOptions().UseLogonLockByClientAddress();

        CreateHttpContext("10.1.2.3", null).GetLogonClientAddress(throttle);

        logger.Errors.Should().BeEmpty();
    }

    [Test]
    public void ThrottlingDisabled_WhenInternalAddressHasForwardedForHeader_ShouldNotLogAnError()
    {
        var options = new SecurityManagementOptions();
        options.UseLogonLockByClientAddress();
        options.DisableAuthenticationThrottling();

        CreateHttpContext("10.1.2.3", "203.0.113.99").GetLogonClientAddress(throttle);

        logger.Errors.Should().BeEmpty();
    }

    [Test]
    public void LockByClientAddressOff_WhenInternalAddressHasForwardedForHeader_ShouldNotLogAnError()
    {
        CreateHttpContext("10.1.2.3", "203.0.113.99").GetLogonClientAddress(throttle);

        logger.Errors.Should().BeEmpty();
    }

    [Test]
    public void ElevenFailuresForOneUserNameFromManyAddresses_WhenRecorded_ShouldWarnOnceWithoutTheUserName()
    {
        for (var failure = 0; failure < 12; failure++)
            throttle.RecordFailedLogon(SomeUserName, IPAddress.Parse($"198.51.100.{failure + 1}"));

        logger.Warnings.Should().ContainSingle(message => message.Contains("one user name"))
            .Which.Should().NotContain(SomeUserName);
    }

    [Test]
    public void ElevenFailuresSpreadOverAccentVariants_WhenRecorded_ShouldWarnOnce()
    {
        for (var failure = 0; failure < 12; failure++)
            throttle.RecordFailedLogon(failure % 2 == 0 ? "jdupont" : "JDúpont", IPAddress.Parse($"198.51.100.{failure + 1}"));

        logger.Warnings.Should().ContainSingle(message => message.Contains("one user name"));
    }

    [Test]
    public void TenFailuresForOneUserName_WhenRecorded_ShouldNotWarn()
    {
        for (var failure = 0; failure < 10; failure++)
            throttle.RecordFailedLogon(SomeUserName, IPAddress.Parse($"198.51.100.{failure + 1}"));

        logger.Warnings.Should().NotContain(message => message.Contains("one user name"));
    }

    [Test]
    public void MoreThanTwoHundredFailedRecoveryValidations_WhenRecordedInTwoSeparateHours_ShouldLogOneErrorPerHour()
    {
        RecordFailedRecoveryValidations(202);
        timeProvider.Advance(TimeSpan.FromHours(1));
        throttle.RecordFailedAccountRecoveryValidation();

        RecordFailedRecoveryValidations(201);

        logger.Errors.Should().HaveCount(2);
    }

    [Test]
    public void TwoHundredFailedRecoveryValidations_WhenRecorded_ShouldNotLogAnError()
    {
        RecordFailedRecoveryValidations(200);

        logger.Errors.Should().BeEmpty();
    }

    [Test]
    public void UnknownUser_WhenResendingManyTimes_ShouldNeverBeThrottled()
    {
        for (var resend = 0; resend < 5; resend++)
            throttle.TryResendValidationCode(Guid.Empty);

        var decision = throttle.TryResendValidationCode(Guid.Empty);

        decision.IsAllowed.Should().BeTrue();
    }

    [Test]
    public void FiveFailedCurrentPasswordChecks_WhenCheckingAgainWithinThirtySeconds_ShouldBeRefusedUntilTheSlotOpens()
    {
        var userId = Guid.NewGuid();
        FailCurrentPasswordChecks(userId, 5);
        timeProvider.Advance(TimeSpan.FromSeconds(12.5));

        var decision = throttle.TryBeginCurrentPasswordCheck(userId);

        decision.IsAllowed.Should().BeFalse();
        decision.RetryAfter.Should().Be(TimeSpan.FromSeconds(17.5));
    }

    [Test]
    public void FourFailedCurrentPasswordChecks_WhenCheckingAgainImmediately_ShouldReserveTheCheck()
    {
        var userId = Guid.NewGuid();
        FailCurrentPasswordChecks(userId, 4);

        var decision = throttle.TryBeginCurrentPasswordCheck(userId);

        decision.IsAllowed.Should().BeTrue();
        decision.ReservedAt.Should().Be(timeProvider.GetUtcNow());
    }

    [Test]
    public void FiveFailedCurrentPasswordChecks_WhenAnotherUserIsChecked_ShouldBeAllowed()
    {
        FailCurrentPasswordChecks(Guid.NewGuid(), 5);

        var decision = throttle.TryBeginCurrentPasswordCheck(Guid.NewGuid());

        decision.IsAllowed.Should().BeTrue();
    }

    [Test]
    public void FourFailedCurrentPasswordChecksThenSuccess_WhenFailingTwiceMore_ShouldBeAllowed()
    {
        var userId = Guid.NewGuid();
        FailCurrentPasswordChecks(userId, 4);
        throttle.TryBeginCurrentPasswordCheck(userId);
        throttle.RecordSuccessfulCurrentPasswordCheck(userId);
        FailCurrentPasswordChecks(userId, 2);

        var decision = throttle.TryBeginCurrentPasswordCheck(userId);

        decision.IsAllowed.Should().BeTrue();
    }

    [Test]
    public void FiveReleasedCurrentPasswordChecks_WhenCheckingAgain_ShouldBeAllowed()
    {
        var userId = Guid.NewGuid();
        for (var attempt = 0; attempt < 5; attempt++)
            throttle.ReleaseCurrentPasswordCheck(userId, throttle.TryBeginCurrentPasswordCheck(userId));

        var decision = throttle.TryBeginCurrentPasswordCheck(userId);

        decision.IsAllowed.Should().BeTrue();
    }

    [Test]
    public void FiveFailedLogons_WhenCheckingTheCurrentPasswordOfTheSameKey_ShouldBeAllowed()
    {
        var userId = UserIdWithoutFoldedLetterPairs;
        for (var failure = 0; failure < 5; failure++)
        {
            throttle.TryBeginLogon(userId.ToString("N"), SomeClientAddress);
            throttle.RecordFailedLogon(userId.ToString("N"), SomeClientAddress);
        }

        var decision = throttle.TryBeginCurrentPasswordCheck(userId);

        decision.IsAllowed.Should().BeTrue();
    }

    [Test]
    public void FourFailedCurrentPasswordChecks_WhenFifteenMinutesPassBeforeFourMore_ShouldStillAllowTheNextCheck()
    {
        var userId = Guid.NewGuid();
        FailCurrentPasswordChecks(userId, 4);
        timeProvider.Advance(TimeSpan.FromMinutes(15));
        FailCurrentPasswordChecks(userId, 4);

        var decision = throttle.TryBeginCurrentPasswordCheck(userId);

        decision.IsAllowed.Should().BeTrue();
    }

    [Test]
    public void ThrottlingDisabled_WhenCheckingCurrentPasswordsManyTimes_ShouldAllowWithoutReservationOrWarning()
    {
        new SecurityManagementOptions().DisableAuthenticationThrottling();
        var userId = Guid.NewGuid();
        FailCurrentPasswordChecks(userId, 10);

        var decision = throttle.TryBeginCurrentPasswordCheck(userId);

        decision.Should().Be(ThrottleDecision.Allowed);
        logger.Warnings.Should().BeEmpty();
    }

    [Test]
    public void ThrottlingDisabled_WhenUsingThePublicRequestLimitsBeyondTheirMaximum_ShouldAllow()
    {
        new SecurityManagementOptions().DisableAuthenticationThrottling();
        var userId = Guid.NewGuid();
        for (var request = 0; request < 11; request++)
        {
            throttle.TryStartAccountRecovery(SomeUserName);
            throttle.TryValidateAccountRecovery(SomeUserName);
            throttle.TryResendValidationCode(userId);
        }

        throttle.TryStartAccountRecovery(SomeUserName).IsAllowed.Should().BeTrue();
        throttle.TryValidateAccountRecovery(SomeUserName).IsAllowed.Should().BeTrue();
        throttle.TryResendValidationCode(userId).IsAllowed.Should().BeTrue();
    }

    [Test]
    public void ThrottlingDisabled_WhenRecordingASuccessfulCurrentPasswordCheck_ShouldKeepTheSlowdown()
    {
        var userId = Guid.NewGuid();
        FailCurrentPasswordChecks(userId, 5);
        new SecurityManagementOptions().DisableAuthenticationThrottling();

        throttle.RecordSuccessfulCurrentPasswordCheck(userId);

        _ = new SecurityManagementOptions();
        throttle.TryBeginCurrentPasswordCheck(userId).IsAllowed.Should().BeFalse();
    }

    [Test]
    public void ThrottlingDisabled_WhenReleasingAReservedCurrentPasswordCheck_ShouldKeepTheReservation()
    {
        var userId = Guid.NewGuid();
        FailCurrentPasswordChecks(userId, 4);
        var reservation = throttle.TryBeginCurrentPasswordCheck(userId);
        new SecurityManagementOptions().DisableAuthenticationThrottling();

        throttle.ReleaseCurrentPasswordCheck(userId, reservation);

        _ = new SecurityManagementOptions();
        throttle.TryBeginCurrentPasswordCheck(userId).IsAllowed.Should().BeFalse();
    }

    private void FailCurrentPasswordChecks(Guid userId, int count)
    {
        for (var failure = 0; failure < count; failure++)
        {
            throttle.TryBeginCurrentPasswordCheck(userId);
            throttle.RecordFailedCurrentPasswordCheck(userId);
        }
    }

    private void FailLogons(IPAddress clientAddress, int count)
    {
        for (var failure = 0; failure < count; failure++)
        {
            throttle.TryBeginLogon(SomeUserName, clientAddress);
            throttle.RecordFailedLogon(SomeUserName, clientAddress);
        }
    }

    private void EnterSlowdownAndUseOneOpening()
    {
        FailLogons(SomeClientAddress, 5);
        timeProvider.Advance(TimeSpan.FromSeconds(30));
        FailLogons(SomeClientAddress, 1);
    }

    private void RecordFailedRecoveryValidations(int count)
    {
        for (var failure = 0; failure < count; failure++)
            throttle.RecordFailedAccountRecoveryValidation();
    }

    private static DefaultHttpContext CreateHttpContext(string remoteAddress, string forwardedFor)
    {
        var httpContext = new DefaultHttpContext();
        httpContext.Connection.RemoteIpAddress = IPAddress.Parse(remoteAddress);
        if (forwardedFor != null)
            httpContext.Request.Headers["X-Forwarded-For"] = forwardedFor;
        return httpContext;
    }
}
