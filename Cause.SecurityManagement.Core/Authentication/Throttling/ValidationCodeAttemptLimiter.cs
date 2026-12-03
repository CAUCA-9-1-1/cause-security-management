using System;
using Cause.SecurityManagement.Core.Authentication.MultiFactor;
using Cause.SecurityManagement.Models.ValidationCode;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Cause.SecurityManagement.Core.Authentication.Throttling;

/// <summary>
/// Limits the checks of validation codes per user and code type: a code is spent after 5 failed checks, and after
/// 10 failed checks within one hour every check is refused until the hour has passed. The instance registered by
/// <c>InjectSecurityServices</c> is a singleton shared by the library flows and the host.
/// </summary>
/// <remarks>
/// These limits stay on when <see cref="SecurityManagementOptions.DisableAuthenticationThrottling"/> is called.
/// They are kept per process and are not configurable.
/// </remarks>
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

    /// <summary>Creates a limiter with its own empty counters.</summary>
    /// <param name="timeProvider">The clock of the limits; <see cref="TimeProvider.System"/> when <c>null</c>.</param>
    /// <param name="logger">The logger of the limit warnings; no logging when <c>null</c>.</param>
    public ValidationCodeAttemptLimiter(TimeProvider timeProvider = null, ILogger<ValidationCodeAttemptLimiter> logger = null)
    {
        this.timeProvider = timeProvider ?? TimeProvider.System;
        this.logger = (ILogger)logger ?? NullLogger.Instance;
        attempts = new BoundedAttemptStore<CodeAttempts>("validation code attempt", MaximumTrackedCodes, this.logger);
        issuances = new BoundedAttemptStore<CodeIssuances>("validation code issuance", MaximumTrackedCodes, this.logger);
    }

    /// <summary>
    /// Records a check of a validation code before the code is compared. Each attempt counts as a failure until
    /// <see cref="RecordSuccess"/> is called.
    /// </summary>
    /// <param name="userId">The user who submitted the code.</param>
    /// <param name="type">The type of the code.</param>
    /// <param name="codeCanBeDeleted">
    /// <c>true</c> when the caller deletes the code once <see cref="ValidationCodeAttempt.ExhaustsCode"/> is reached;
    /// <c>false</c> when it cannot (an external validator), in which case checks are refused until
    /// <see cref="RecordNewCode"/> is called or the code lifetime has passed.
    /// </param>
    /// <returns>Whether the code may be checked, and whether this attempt spends the code or reaches the hourly cap.</returns>
    public ValidationCodeAttempt BeginAttempt(Guid userId, ValidationCodeType type, bool codeCanBeDeleted)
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

    /// <summary>
    /// Records that a code was valid, which clears the user's failures for that code type, the hourly cap included.
    /// It acts on the same counters as the library's own code checks.
    /// </summary>
    /// <param name="userId">The user who submitted the code.</param>
    /// <param name="type">The type of the code.</param>
    public void RecordSuccess(Guid userId, ValidationCodeType type)
    {
        attempts.Remove(KeyOf(userId, type));
    }

    /// <summary>
    /// Records that a new code was issued, which restarts the 5 failures allowed per code; the hourly cap is kept.
    /// It acts on the same counters as the library's own code checks.
    /// </summary>
    /// <param name="userId">The user who received the code.</param>
    /// <param name="type">The type of the code.</param>
    public void RecordNewCode(Guid userId, ValidationCodeType type)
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

    /// <summary>Releases the caches that hold the counters.</summary>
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
