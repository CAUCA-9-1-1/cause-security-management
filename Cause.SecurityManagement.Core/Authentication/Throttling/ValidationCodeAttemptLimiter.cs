using System;
using Cause.SecurityManagement.Core.Authentication.MultiFactor;
using Cause.SecurityManagement.Models.ValidationCode;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Cause.SecurityManagement.Core.Authentication.Throttling;

public sealed class ValidationCodeAttemptLimiter : IDisposable
{
    internal const int MaximumFailuresPerCode = 5;
    internal const int MaximumFailuresPerHour = 10;
    internal const int MaximumIssuedCodes = 5;
    private const long MaximumTrackedCodes = 100_000;
    private static readonly TimeSpan FailureWindow = TimeSpan.FromHours(1);
    private static readonly TimeSpan IssuanceWindow = ValidationCodeLifetime.Duration;

    internal static ValidationCodeAttemptLimiter Shared { get; } = new();

    private readonly TimeProvider timeProvider;
    private readonly ILogger logger;
    private readonly BoundedAttemptStore<CodeAttempts> attempts;
    private readonly BoundedAttemptStore<CodeIssuances> issuances;

    public ValidationCodeAttemptLimiter(TimeProvider timeProvider = null, ILogger<ValidationCodeAttemptLimiter> logger = null)
    {
        this.timeProvider = timeProvider ?? TimeProvider.System;
        this.logger = (ILogger)logger ?? NullLogger.Instance;
        attempts = new BoundedAttemptStore<CodeAttempts>("validation code attempt", MaximumTrackedCodes, this.logger);
        issuances = new BoundedAttemptStore<CodeIssuances>("validation code issuance", MaximumTrackedCodes, this.logger);
    }

    internal ValidationCodeAttempt BeginAttempt(Guid userId, ValidationCodeType type, bool codeCanBeDeleted)
    {
        var now = timeProvider.GetUtcNow();
        return attempts.Update(KeyOf(userId, type), () => new CodeAttempts(), state =>
        {
            if (state.HourlyFailures.Count(now) >= MaximumFailuresPerHour || state.ExhaustedUntil > now)
                return AttemptStoreUpdate<ValidationCodeAttempt>.Kept(ValidationCodeAttempt.Refused);

            state.FailuresSinceIssue++;
            state.HourlyFailures.Add(now);
            var exhaustsCode = state.FailuresSinceIssue >= MaximumFailuresPerCode;
            if (exhaustsCode)
            {
                state.FailuresSinceIssue = 0;
                if (!codeCanBeDeleted)
                    state.ExhaustedUntil = now + ValidationCodeLifetime.Duration;
            }

            var hourlyFailures = state.HourlyFailures.Count(now);
            var attempt = new ValidationCodeAttempt(IsAllowed: true, exhaustsCode, ReachesHourlyCap: hourlyFailures == MaximumFailuresPerHour);
            return AttemptStoreUpdate<ValidationCodeAttempt>.Stored(attempt, FailureWindow, hourlyFailures, exhaustsCode || hourlyFailures >= MaximumFailuresPerHour);
        });
    }

    internal void RecordSuccess(Guid userId, ValidationCodeType type)
    {
        attempts.Remove(KeyOf(userId, type));
    }

    internal void RecordNewCode(Guid userId, ValidationCodeType type)
    {
        attempts.Update(KeyOf(userId, type), () => new CodeAttempts(), state =>
        {
            state.FailuresSinceIssue = 0;
            state.ExhaustedUntil = null;
            return AttemptStoreUpdate<bool>.Kept(true);
        });
    }

    internal bool TryRecordIssuance(Guid userId, ValidationCodeType type)
    {
        var now = timeProvider.GetUtcNow();
        var (isAllowed, mustReport) = issuances.Update(KeyOf(userId, type), () => new CodeIssuances(), state =>
        {
            var issuedCodes = state.Codes.Count(now);
            if (issuedCodes >= MaximumIssuedCodes)
            {
                var mustReportRefusal = !state.RefusalReported;
                state.RefusalReported = true;
                return AttemptStoreUpdate<(bool, bool)>.Kept((false, mustReportRefusal));
            }

            state.Codes.Add(now);
            state.RefusalReported = false;
            return AttemptStoreUpdate<(bool, bool)>.Stored((true, false), IssuanceWindow, issuedCodes + 1, issuedCodes + 1 >= MaximumIssuedCodes);
        });

        if (mustReport)
            logger.LogWarning("Validation code issuance is paused after {IssuedCodes} codes within {WindowMinutes} minutes. User id: {UserId}. Code type: {CodeType}.",
                MaximumIssuedCodes, IssuanceWindow.TotalMinutes, userId, type);
        return isAllowed;
    }

    public void Dispose()
    {
        attempts.Dispose();
        issuances.Dispose();
    }

    private static string KeyOf(Guid userId, ValidationCodeType type) => $"{userId:N}:{(int)type}";

    private sealed class CodeAttempts
    {
        public int FailuresSinceIssue { get; set; }
        public DateTimeOffset? ExhaustedUntil { get; set; }
        public SlidingWindowLog HourlyFailures { get; } = new(FailureWindow);
    }

    private sealed class CodeIssuances
    {
        public SlidingWindowLog Codes { get; } = new(IssuanceWindow);
        public bool RefusalReported { get; set; }
    }
}
