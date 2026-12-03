using System;

namespace Cause.SecurityManagement.Core.Authentication.Throttling;

/// <summary>The answer of a request limit of <see cref="AuthenticationRequestThrottle"/>.</summary>
/// <param name="IsAllowed">Whether the request may proceed.</param>
/// <param name="RetryAfter">When refused, the wait until the next request is accepted; otherwise <see cref="TimeSpan.Zero"/>.</param>
/// <param name="ReservedAt">When the request reserved an attempt that must be released if it cannot complete; otherwise <c>null</c>.</param>
public readonly record struct ThrottleDecision(bool IsAllowed, TimeSpan RetryAfter, DateTimeOffset? ReservedAt = null)
{
    /// <summary>A decision that lets the request proceed without a reservation.</summary>
    public static ThrottleDecision Allowed => new(true, TimeSpan.Zero);

    /// <summary>A decision that refuses the request.</summary>
    /// <param name="retryAfter">The wait until the next request is accepted.</param>
    public static ThrottleDecision Refused(TimeSpan retryAfter) => new(false, retryAfter);

    /// <summary>A decision that lets the request proceed with an attempt reserved at <paramref name="reservedAt"/>.</summary>
    /// <param name="reservedAt">The time of the reservation.</param>
    public static ThrottleDecision Reserved(DateTimeOffset reservedAt) => new(true, TimeSpan.Zero, reservedAt);
}
