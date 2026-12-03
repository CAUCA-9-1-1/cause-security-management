using System;
using AwesomeAssertions;
using Cause.SecurityManagement.Core.Authentication.Throttling;
using Microsoft.AspNetCore.Http;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Authentication.Throttling;

[TestFixture]
public class ThrottleDecisionHttpResponseExtensionsTests
{
    [TestCase(30.0, "30")]
    [TestCase(12.2, "13")]
    [TestCase(0.3, "1")]
    [TestCase(0.0, "1")]
    [TestCase(300.0, "300")]
    public void RefusedDecision_WhenSettingRetryAfter_ShouldWriteWholeSecondsRoundedUpAndAtLeastOne(double waitSeconds, string expectedHeader)
    {
        var response = new DefaultHttpContext().Response;

        response.SetRetryAfter(ThrottleDecision.Refused(TimeSpan.FromSeconds(waitSeconds)));

        response.Headers.RetryAfter.ToString().Should().Be(expectedHeader);
    }

    [Test]
    public void NullResponse_WhenSettingRetryAfter_ShouldThrow()
    {
        HttpResponse response = null;

        var act = () => response.SetRetryAfter(ThrottleDecision.Refused(TimeSpan.FromSeconds(1)));

        act.Should().Throw<ArgumentNullException>();
    }
}
