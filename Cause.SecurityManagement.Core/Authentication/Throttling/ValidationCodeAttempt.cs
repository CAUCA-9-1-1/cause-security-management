namespace Cause.SecurityManagement.Core.Authentication.Throttling;

internal readonly record struct ValidationCodeAttempt(bool IsAllowed, bool ExhaustsCode, bool ReachesHourlyCap)
{
    public static ValidationCodeAttempt Refused => new(false, false, false);
}
