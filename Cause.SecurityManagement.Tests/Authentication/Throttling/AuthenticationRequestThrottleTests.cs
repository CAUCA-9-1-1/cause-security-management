using System;
using System.Net;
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
    public void FiveFailuresFromOneIPv6Host_WhenAnotherHostOfTheSamePrefixLogsOn_ShouldBeRefused()
    {
        FailLogons(IPAddress.Parse("2001:db8:1:2::10"), 5);

        var decision = throttle.TryBeginLogon(SomeUserName, IPAddress.Parse("2001:db8:1:2:ffff::20"));

        decision.IsAllowed.Should().BeFalse();
    }

    [Test]
    public void FiveFailuresFromOneIPv6Prefix_WhenAnotherPrefixLogsOn_ShouldBeAllowed()
    {
        FailLogons(IPAddress.Parse("2001:db8:1:2::10"), 5);

        var decision = throttle.TryBeginLogon(SomeUserName, IPAddress.Parse("2001:db8:1:3::10"));

        decision.IsAllowed.Should().BeTrue();
    }

    [Test]
    public void FiveFailuresFromIPv4Address_WhenTheSameAddressLogsOnAsIPv4MappedIPv6_ShouldBeRefused()
    {
        FailLogons(IPAddress.Parse("192.0.2.10"), 5);

        var decision = throttle.TryBeginLogon(SomeUserName, IPAddress.Parse("::ffff:192.0.2.10"));

        decision.IsAllowed.Should().BeFalse();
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
        var httpContext = CreateHttpContext(address, "203.0.113.99");

        httpContext.GetLogonClientAddress(throttle);
        CreateHttpContext(address, "203.0.113.98").GetLogonClientAddress(throttle);

        logger.Errors.Should().ContainSingle()
            .Which.Should().Contain("X-Forwarded-For").And.NotContain("203.0.113.99");
    }

    [Test]
    public void PublicAddressWithForwardedForHeader_WhenLoggingOn_ShouldNotLogAnError()
    {
        CreateHttpContext("198.51.100.7", "203.0.113.99").GetLogonClientAddress(throttle);

        logger.Errors.Should().BeEmpty();
    }

    [Test]
    public void InternalAddressWithoutForwardedForHeader_WhenLoggingOn_ShouldNotLogAnError()
    {
        CreateHttpContext("10.1.2.3", null).GetLogonClientAddress(throttle);

        logger.Errors.Should().BeEmpty();
    }

    [Test]
    public void ThrottlingDisabled_WhenInternalAddressHasForwardedForHeader_ShouldNotLogAnError()
    {
        new SecurityManagementOptions().DisableAuthenticationThrottling();

        CreateHttpContext("10.1.2.3", "203.0.113.99").GetLogonClientAddress(throttle);

        logger.Errors.Should().BeEmpty();
    }

    [Test]
    public void ThirtyOneFailuresForOneUserNameFromManyAddresses_WhenRecorded_ShouldWarnOnceWithoutTheUserName()
    {
        for (var failure = 0; failure < 32; failure++)
            throttle.RecordFailedLogon(SomeUserName, IPAddress.Parse($"198.51.100.{failure + 1}"));

        logger.Warnings.Should().ContainSingle(message => message.Contains("one user name"))
            .Which.Should().NotContain(SomeUserName);
    }

    [Test]
    public void ThirtyFailuresForOneUserName_WhenRecorded_ShouldNotWarn()
    {
        for (var failure = 0; failure < 30; failure++)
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

    private void FailLogons(IPAddress clientAddress, int count)
    {
        for (var failure = 0; failure < count; failure++)
        {
            throttle.TryBeginLogon(SomeUserName, clientAddress);
            throttle.RecordFailedLogon(SomeUserName, clientAddress);
        }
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
