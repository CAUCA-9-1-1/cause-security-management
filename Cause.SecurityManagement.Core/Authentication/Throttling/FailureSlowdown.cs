using System;
using Microsoft.Extensions.Logging;

namespace Cause.SecurityManagement.Core.Authentication.Throttling;

internal sealed class FailureSlowdown(string storeName, long maximumEntries, ILogger logger) : IDisposable
{
    internal const int MaximumFailures = 5;
    internal static readonly TimeSpan FailureWindow = TimeSpan.FromMinutes(15);
    internal static readonly TimeSpan FirstInterval = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan MaximumInterval = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan RepeatedSlowdownMemory = TimeSpan.FromHours(1);

    private readonly BoundedAttemptStore<SlowdownState> attempts = new(storeName, maximumEntries, logger);

    private static TimeSpan SlowedEntryRetention => FailureWindow + RepeatedSlowdownMemory;

    public ThrottleDecision TryReserve(string key, DateTimeOffset now)
    {
        return attempts.Update(key, () => new SlowdownState(), state =>
        {
            EndSlowdownWhenWindowHasPassed(state, now);
            if (state.Interval.HasValue)
                return TryReserveSlowedAttempt(state, now);

            state.Failures.Add(now);
            if (state.RememberedUntil > now)
            {
                ApplyInterval(state, now, state.RememberedInterval.Value);
                return AttemptStoreUpdate<ThrottleDecision>.Stored(ThrottleDecision.Reserved(now), SlowedEntryRetention, MaximumFailures, atLimit: true);
            }

            var failures = state.Failures.Count(now);
            if (failures >= MaximumFailures)
                ApplyInterval(state, now, FirstInterval);
            var retention = failures >= MaximumFailures ? SlowedEntryRetention : FailureWindow;
            return AttemptStoreUpdate<ThrottleDecision>.Stored(ThrottleDecision.Reserved(now), retention, failures, failures >= MaximumFailures);
        });
    }

    public void Release(string key, DateTimeOffset reservedAt)
    {
        attempts.Update(key, () => new SlowdownState(), state =>
        {
            state.Failures.RemoveOne(reservedAt);
            if (state.LastSlowdownChange is { } change && change.ReservedAt == reservedAt)
            {
                state.Interval = change.PreviousInterval;
                state.NextAttemptAllowedAt = change.PreviousNextAttemptAllowedAt;
                state.LastSlowedAttemptAt = change.PreviousLastSlowedAttemptAt;
                state.LastSlowdownChange = null;
            }
            return AttemptStoreUpdate<bool>.Kept(true);
        });
    }

    public bool TryMarkSlowdownStartReported(string key)
    {
        return attempts.Update(key, () => new SlowdownState(), state =>
        {
            var mustReport = state.Interval.HasValue && !state.SlowdownReported;
            state.SlowdownReported |= mustReport;
            return AttemptStoreUpdate<bool>.Kept(mustReport);
        });
    }

    public void Remove(string key)
    {
        attempts.Remove(key);
    }

    public void Dispose()
    {
        attempts.Dispose();
    }

    private static AttemptStoreUpdate<ThrottleDecision> TryReserveSlowedAttempt(SlowdownState state, DateTimeOffset now)
    {
        if (state.NextAttemptAllowedAt > now)
            return AttemptStoreUpdate<ThrottleDecision>.Kept(ThrottleDecision.Refused(state.NextAttemptAllowedAt.Value - now));

        var doubledInterval = state.Interval.Value + state.Interval.Value;
        ApplyInterval(state, now, doubledInterval < MaximumInterval ? doubledInterval : MaximumInterval);
        return AttemptStoreUpdate<ThrottleDecision>.Stored(ThrottleDecision.Reserved(now), SlowedEntryRetention, MaximumFailures, atLimit: true);
    }

    private static void ApplyInterval(SlowdownState state, DateTimeOffset now, TimeSpan interval)
    {
        state.LastSlowdownChange = new SlowdownChange(now, state.Interval, state.NextAttemptAllowedAt, state.LastSlowedAttemptAt);
        state.Interval = interval;
        state.NextAttemptAllowedAt = now + interval;
        state.LastSlowedAttemptAt = now;
    }

    private static void EndSlowdownWhenWindowHasPassed(SlowdownState state, DateTimeOffset now)
    {
        if (state.LastSlowedAttemptAt is not { } lastSlowedAttemptAt || lastSlowedAttemptAt + FailureWindow > now)
            return;

        state.RememberedInterval = state.Interval;
        state.RememberedUntil = lastSlowedAttemptAt + FailureWindow + RepeatedSlowdownMemory;
        state.Interval = null;
        state.NextAttemptAllowedAt = null;
        state.LastSlowedAttemptAt = null;
        state.LastSlowdownChange = null;
        state.SlowdownReported = false;
    }

    private sealed class SlowdownState
    {
        public SlidingWindowLog Failures { get; } = new(FailureWindow);
        public TimeSpan? Interval { get; set; }
        public DateTimeOffset? NextAttemptAllowedAt { get; set; }
        public DateTimeOffset? LastSlowedAttemptAt { get; set; }
        public SlowdownChange? LastSlowdownChange { get; set; }
        public bool SlowdownReported { get; set; }
        public TimeSpan? RememberedInterval { get; set; }
        public DateTimeOffset? RememberedUntil { get; set; }
    }

    private readonly record struct SlowdownChange(
        DateTimeOffset ReservedAt,
        TimeSpan? PreviousInterval,
        DateTimeOffset? PreviousNextAttemptAllowedAt,
        DateTimeOffset? PreviousLastSlowedAttemptAt);
}
