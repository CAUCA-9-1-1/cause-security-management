using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using Cause.SecurityManagement.Core.Services;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Cause.SecurityManagement.Core.Authentication.Throttling;

public sealed class AuthenticationRequestThrottle : IDisposable
{
    internal const int MaximumAccountRecoveryRequests = 2;
    internal const int MaximumAccountRecoveryValidations = 10;
    internal const int MaximumValidationCodeResends = 2;
    internal const int MaximumFailedLogons = 5;
    internal const int UserNameFailureAlertThreshold = 30;
    internal const int RecoveryValidationFailureAlertThreshold = 200;
    private const long DefaultMaximumEntriesPerStore = 100_000;
    private const int IPv6PrefixBytes = 8;
    private static readonly TimeSpan RequestWindow = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan FailedLogonWindow = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan LogonLockDuration = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan MonitoringWindow = TimeSpan.FromHours(1);
    private static int unprocessedForwardedHeadersReported;

    private readonly TimeProvider timeProvider;
    private readonly ILogger logger;
    private readonly BoundedAttemptStore<LogonAttempts> logons;
    private readonly BoundedAttemptStore<RequestAttempts> accountRecoveries;
    private readonly BoundedAttemptStore<RequestAttempts> accountRecoveryValidations;
    private readonly BoundedAttemptStore<RequestAttempts> validationCodeResends;
    private readonly BoundedAttemptStore<RequestAttempts> userNameFailures;
    private readonly Lock recoveryValidationFailuresSync = new();
    private readonly SlidingWindowLog recoveryValidationFailures = new(MonitoringWindow);
    private bool recoveryValidationFailuresReported;

    public AuthenticationRequestThrottle(TimeProvider timeProvider = null, ILogger<AuthenticationRequestThrottle> logger = null)
        : this(timeProvider, logger, DefaultMaximumEntriesPerStore)
    {
    }

    internal AuthenticationRequestThrottle(TimeProvider timeProvider, ILogger<AuthenticationRequestThrottle> logger, long maximumEntriesPerStore)
    {
        this.timeProvider = timeProvider ?? TimeProvider.System;
        this.logger = (ILogger)logger ?? NullLogger.Instance;
        logons = new BoundedAttemptStore<LogonAttempts>("logon", maximumEntriesPerStore, this.logger);
        accountRecoveries = new BoundedAttemptStore<RequestAttempts>("account recovery", maximumEntriesPerStore, this.logger);
        accountRecoveryValidations = new BoundedAttemptStore<RequestAttempts>("account recovery validation", maximumEntriesPerStore, this.logger);
        validationCodeResends = new BoundedAttemptStore<RequestAttempts>("validation code resend", maximumEntriesPerStore, this.logger);
        userNameFailures = new BoundedAttemptStore<RequestAttempts>("user name failure", maximumEntriesPerStore, this.logger);
    }

    internal static void ResetUnprocessedForwardedHeadersReport()
    {
        Interlocked.Exchange(ref unprocessedForwardedHeadersReported, 0);
    }

    internal ThrottleDecision TryStartAccountRecovery(string usernameOrEmail)
    {
        var normalizedKey = Normalize(usernameOrEmail);
        return TryRecordRequest(accountRecoveries, normalizedKey, MaximumAccountRecoveryRequests,
            () => logger.LogWarning("Account recovery requests were throttled. Key fingerprint: {KeyFingerprint}.", TokenFingerprint.Of(normalizedKey)));
    }

    internal ThrottleDecision TryValidateAccountRecovery(string usernameOrEmail)
    {
        var normalizedKey = Normalize(usernameOrEmail);
        return TryRecordRequest(accountRecoveryValidations, normalizedKey, MaximumAccountRecoveryValidations,
            () => logger.LogWarning("Account recovery validations were throttled. Key fingerprint: {KeyFingerprint}.", TokenFingerprint.Of(normalizedKey)));
    }

    internal ThrottleDecision TryResendValidationCode(Guid userId)
    {
        if (userId == Guid.Empty)
            return ThrottleDecision.Allowed;

        return TryRecordRequest(validationCodeResends, userId.ToString("N"), MaximumValidationCodeResends,
            () => logger.LogWarning("Validation code resends were throttled. User id: {UserId}.", userId));
    }

    internal void RecordFailedAccountRecoveryValidation()
    {
        var now = timeProvider.GetUtcNow();
        bool mustReport;
        lock (recoveryValidationFailuresSync)
        {
            var failures = recoveryValidationFailures.Count(now);
            if (failures <= RecoveryValidationFailureAlertThreshold)
                recoveryValidationFailures.Add(now);
            var exceedsThreshold = failures + 1 > RecoveryValidationFailureAlertThreshold;
            mustReport = exceedsThreshold && !recoveryValidationFailuresReported;
            recoveryValidationFailuresReported = exceedsThreshold;
        }

        if (mustReport)
            logger.LogError("More than {FailureThreshold} account recovery validations failed within one hour on this process.", RecoveryValidationFailureAlertThreshold);
    }

    internal void ReportWhenForwardedHeadersAreNotProcessed(IPAddress clientAddress, bool requestHasForwardedFor)
    {
        if (!SecurityManagementOptions.AuthenticationThrottlingIsEnabled || !requestHasForwardedFor || !IsInternalAddress(clientAddress))
            return;
        if (Interlocked.Exchange(ref unprocessedForwardedHeadersReported, 1) == 1)
            return;

        logger.LogError("Logon requests come from an internal address with an X-Forwarded-For header: forwarded headers are not processed, so the logon lock applies per user name instead of per user name and client address.");
    }

    internal ThrottleDecision TryBeginLogon(string userName, IPAddress clientAddress)
    {
        if (!SecurityManagementOptions.AuthenticationThrottlingIsEnabled)
            return ThrottleDecision.Allowed;

        var now = timeProvider.GetUtcNow();
        return logons.Update(LogonKeyOf(userName, clientAddress), () => new LogonAttempts(), state =>
        {
            if (state.LockedUntil > now)
                return AttemptStoreUpdate<ThrottleDecision>.Kept(ThrottleDecision.Refused(state.LockedUntil.Value - now));

            state.Failures.Add(now);
            var failures = state.Failures.Count(now);
            if (failures >= MaximumFailedLogons)
            {
                state.LockedUntil = now + LogonLockDuration;
                state.LockReported = false;
            }
            return AttemptStoreUpdate<ThrottleDecision>.Stored(ThrottleDecision.Reserved(now), Max(FailedLogonWindow, LogonLockDuration), failures, failures >= MaximumFailedLogons);
        });
    }

    internal void ReleaseLogonAttempt(string userName, IPAddress clientAddress, ThrottleDecision reservation)
    {
        if (reservation.ReservedAt is not { } reservedAt)
            return;

        logons.Update(LogonKeyOf(userName, clientAddress), () => new LogonAttempts(), state =>
        {
            state.Failures.RemoveOne(reservedAt);
            if (state.LockedUntil == reservedAt + LogonLockDuration)
                state.LockedUntil = null;
            return AttemptStoreUpdate<bool>.Kept(true);
        });
    }

    internal void RecordFailedLogon(string userName, IPAddress clientAddress)
    {
        RecordUserNameFailure(userName);
        if (!SecurityManagementOptions.AuthenticationThrottlingIsEnabled)
            return;

        var now = timeProvider.GetUtcNow();
        var lockStarted = logons.Update(LogonKeyOf(userName, clientAddress), () => new LogonAttempts(), state =>
        {
            var mustReport = state.LockedUntil > now && !state.LockReported;
            state.LockReported |= mustReport;
            return AttemptStoreUpdate<bool>.Kept(mustReport);
        });

        if (lockStarted)
            logger.LogWarning("Logons were locked for {LockMinutes} minutes after {FailedLogons} failures. User name fingerprint: {UserNameFingerprint}. Client address: {ClientAddress}.",
                LogonLockDuration.TotalMinutes, MaximumFailedLogons, TokenFingerprint.Of(Normalize(userName)), FormatAddress(clientAddress));
    }

    internal void RecordSuccessfulLogon(string userName, IPAddress clientAddress)
    {
        logons.Remove(LogonKeyOf(userName, clientAddress));
    }

    internal static string FormatAddress(IPAddress clientAddress)
    {
        if (clientAddress == null)
            return "unknown";
        if (clientAddress.IsIPv4MappedToIPv6)
            return clientAddress.MapToIPv4().ToString();
        if (clientAddress.AddressFamily != AddressFamily.InterNetworkV6)
            return clientAddress.ToString();

        var bytes = clientAddress.GetAddressBytes();
        Array.Clear(bytes, IPv6PrefixBytes, bytes.Length - IPv6PrefixBytes);
        return new IPAddress(bytes) + "/64";
    }

    public void Dispose()
    {
        logons.Dispose();
        accountRecoveries.Dispose();
        accountRecoveryValidations.Dispose();
        validationCodeResends.Dispose();
        userNameFailures.Dispose();
    }

    private void RecordUserNameFailure(string userName)
    {
        var normalizedUserName = Normalize(userName);
        var now = timeProvider.GetUtcNow();
        var mustReport = userNameFailures.Update(normalizedUserName, () => new RequestAttempts(MonitoringWindow), state =>
        {
            var failures = state.Requests.Count(now);
            if (failures <= UserNameFailureAlertThreshold)
                state.Requests.Add(now);
            var exceedsThreshold = failures + 1 > UserNameFailureAlertThreshold;
            var mustReportFailures = exceedsThreshold && !state.LimitReported;
            state.LimitReported = exceedsThreshold;
            return AttemptStoreUpdate<bool>.Stored(mustReportFailures, MonitoringWindow, failures + 1, exceedsThreshold);
        });

        if (mustReport)
            logger.LogWarning("More than {FailureThreshold} failed logons within one hour on this process for one user name, from any address. User name fingerprint: {UserNameFingerprint}.",
                UserNameFailureAlertThreshold, TokenFingerprint.Of(normalizedUserName));
    }

    private ThrottleDecision TryRecordRequest(BoundedAttemptStore<RequestAttempts> store, string key, int maximumRequests, Action reportThrottling)
    {
        if (!SecurityManagementOptions.AuthenticationThrottlingIsEnabled)
            return ThrottleDecision.Allowed;

        var now = timeProvider.GetUtcNow();
        var (decision, mustReport) = store.Update(key, () => new RequestAttempts(RequestWindow), state =>
        {
            var requests = state.Requests.Count(now);
            if (requests >= maximumRequests)
            {
                var mustReportRefusal = !state.LimitReported;
                state.LimitReported = true;
                return AttemptStoreUpdate<(ThrottleDecision, bool)>.Kept((ThrottleDecision.Refused(state.Requests.TimeUntilOldestExpires(now)), mustReportRefusal));
            }

            state.Requests.Add(now);
            state.LimitReported = false;
            return AttemptStoreUpdate<(ThrottleDecision, bool)>.Stored((ThrottleDecision.Allowed, false), RequestWindow, requests + 1, requests + 1 >= maximumRequests);
        });

        if (mustReport)
            reportThrottling();
        return decision;
    }

    private static bool IsInternalAddress(IPAddress clientAddress)
    {
        if (clientAddress == null)
            return false;
        var address = clientAddress.IsIPv4MappedToIPv6 ? clientAddress.MapToIPv4() : clientAddress;
        if (IPAddress.IsLoopback(address))
            return true;
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
            return address.IsIPv6LinkLocal || address.IsIPv6UniqueLocal;

        var bytes = address.GetAddressBytes();
        return bytes[0] == 10
               || (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31)
               || (bytes[0] == 192 && bytes[1] == 168)
               || (bytes[0] == 169 && bytes[1] == 254)
               || (bytes[0] == 100 && bytes[1] >= 64 && bytes[1] <= 127);
    }

    private static string LogonKeyOf(string userName, IPAddress clientAddress) => $"{FormatAddress(clientAddress)}:{Normalize(userName)}";

    private static string Normalize(string value) => (value ?? string.Empty).Trim().ToLowerInvariant();

    private static TimeSpan Max(TimeSpan first, TimeSpan second) => first > second ? first : second;

    private sealed class RequestAttempts(TimeSpan window)
    {
        public SlidingWindowLog Requests { get; } = new(window);
        public bool LimitReported { get; set; }
    }

    private sealed class LogonAttempts
    {
        public SlidingWindowLog Failures { get; } = new(FailedLogonWindow);
        public DateTimeOffset? LockedUntil { get; set; }
        public bool LockReported { get; set; }
    }
}
