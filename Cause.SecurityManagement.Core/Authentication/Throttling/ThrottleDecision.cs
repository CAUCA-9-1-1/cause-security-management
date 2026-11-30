using System;

namespace Cause.SecurityManagement.Core.Authentication.Throttling;

internal readonly record struct ThrottleDecision(bool IsAllowed, TimeSpan RetryAfter, DateTimeOffset? ReservedAt = null)
{
    public static ThrottleDecision Allowed => new(true, TimeSpan.Zero);

    public static ThrottleDecision Refused(TimeSpan retryAfter) => new(false, retryAfter);

    public static ThrottleDecision Reserved(DateTimeOffset reservedAt) => new(true, TimeSpan.Zero, reservedAt);
}
