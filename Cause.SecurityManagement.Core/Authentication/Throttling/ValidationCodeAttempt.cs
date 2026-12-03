namespace Cause.SecurityManagement.Core.Authentication.Throttling;

/// <summary>The answer of <see cref="ValidationCodeAttemptLimiter.BeginAttempt"/>.</summary>
/// <param name="IsAllowed">Whether the code may be checked. When <c>false</c>, the attempt must be answered as an invalid code without checking it.</param>
/// <param name="ExhaustsCode">Whether this attempt is the 5th failure on the current code: the caller deletes the code if it fails.</param>
/// <param name="ReachesHourlyCap">Whether this attempt is the 10th within one hour: further attempts are refused until the hour has passed.</param>
public readonly record struct ValidationCodeAttempt(bool IsAllowed, bool ExhaustsCode, bool ReachesHourlyCap)
{
    /// <summary>An attempt that must not be checked.</summary>
    public static ValidationCodeAttempt Refused => new(false, false, false);
}
