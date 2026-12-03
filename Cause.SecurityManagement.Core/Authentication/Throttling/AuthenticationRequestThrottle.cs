using System;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using Cause.SecurityManagement.Core.Services;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Cause.SecurityManagement.Core.Authentication.Throttling;

/// <summary>
/// Holds the in-memory request limits of the authentication flows. The instance registered by
/// <c>InjectSecurityServices</c> is a singleton shared by the library endpoints and the host, so a host
/// that calls these methods from its own flows consumes the same budget as the library endpoints.
/// </summary>
/// <remarks>
/// Every public method answers "allowed", or does nothing, when <see cref="SecurityManagementOptions.AuthenticationThrottlingIsEnabled"/>
/// is <c>false</c>, except <see cref="RecordFailedAccountRecoveryValidation"/>, which only logs and refuses nothing.
/// Limits are kept per process and are not configurable.
/// </remarks>
public sealed class AuthenticationRequestThrottle : IDisposable
{
    internal const int MaximumAccountRecoveryRequests = 2;
    internal const int MaximumAccountRecoveryValidations = 10;
    internal const int MaximumValidationCodeResends = 2;
    internal const int MaximumFailedLogons = FailureSlowdown.MaximumFailures;
    internal const int UserNameFailureAlertThreshold = 10;
    internal const int RecoveryValidationFailureAlertThreshold = 200;
    private const long DefaultMaximumEntriesPerStore = 100_000;
    private const int IPv6PrefixBytes = 8;
    private static readonly TimeSpan RequestWindow = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan FailedLogonWindow = FailureSlowdown.FailureWindow;
    private static readonly TimeSpan LogonLockDuration = TimeSpan.FromMinutes(15);
    private const string EmptyFoldedKey = "-";
    private static readonly TimeSpan MonitoringWindow = TimeSpan.FromHours(1);
    private static int unprocessedForwardedHeadersReported;

    private readonly TimeProvider timeProvider;
    private readonly ILogger logger;
    private readonly BoundedAttemptStore<LogonAttempts> clientAddressLogons;
    private readonly FailureSlowdown userNameLogons;
    private readonly FailureSlowdown currentPasswordChecks;
    private readonly BoundedAttemptStore<RequestAttempts> accountRecoveries;
    private readonly BoundedAttemptStore<RequestAttempts> accountRecoveryValidations;
    private readonly BoundedAttemptStore<RequestAttempts> validationCodeResends;
    private readonly BoundedAttemptStore<RequestAttempts> userNameFailures;
    private readonly Lock recoveryValidationFailuresSync = new();
    private readonly SlidingWindowLog recoveryValidationFailures = new(MonitoringWindow);
    private bool recoveryValidationFailuresReported;

    /// <summary>Creates a throttle with its own empty limits.</summary>
    /// <param name="timeProvider">The clock of the limits; <see cref="TimeProvider.System"/> when <c>null</c>.</param>
    /// <param name="logger">The logger of the limit warnings; no logging when <c>null</c>.</param>
    public AuthenticationRequestThrottle(TimeProvider timeProvider = null, ILogger<AuthenticationRequestThrottle> logger = null)
        : this(timeProvider, logger, DefaultMaximumEntriesPerStore)
    {
    }

    internal AuthenticationRequestThrottle(TimeProvider timeProvider, ILogger<AuthenticationRequestThrottle> logger, long maximumEntriesPerStore)
    {
        this.timeProvider = timeProvider ?? TimeProvider.System;
        this.logger = (ILogger)logger ?? NullLogger.Instance;
        clientAddressLogons = new BoundedAttemptStore<LogonAttempts>("logon by client address", maximumEntriesPerStore, this.logger);
        userNameLogons = new FailureSlowdown("logon by user name", maximumEntriesPerStore, this.logger);
        currentPasswordChecks = new FailureSlowdown("current password check", maximumEntriesPerStore, this.logger);
        accountRecoveries = new BoundedAttemptStore<RequestAttempts>("account recovery", maximumEntriesPerStore, this.logger);
        accountRecoveryValidations = new BoundedAttemptStore<RequestAttempts>("account recovery validation", maximumEntriesPerStore, this.logger);
        validationCodeResends = new BoundedAttemptStore<RequestAttempts>("validation code resend", maximumEntriesPerStore, this.logger);
        userNameFailures = new BoundedAttemptStore<RequestAttempts>("user name failure", maximumEntriesPerStore, this.logger);
    }

    internal static void ResetUnprocessedForwardedHeadersReport()
    {
        Interlocked.Exchange(ref unprocessedForwardedHeadersReported, 0);
    }

    /// <summary>
    /// Records an account recovery request for a user name or email, at most 2 within 10 minutes per key.
    /// Keys are compared on their letters and digits only, without case or accents.
    /// </summary>
    /// <param name="usernameOrEmail">The user name or email submitted by the client.</param>
    /// <returns>An allowed decision, or a refused one whose <see cref="ThrottleDecision.RetryAfter"/> gives the wait.</returns>
    public ThrottleDecision TryStartAccountRecovery(string usernameOrEmail)
    {
        var normalizedKey = Normalize(usernameOrEmail);
        return TryRecordRequest(accountRecoveries, normalizedKey, MaximumAccountRecoveryRequests,
            () => logger.LogWarning("Account recovery requests were throttled. Key fingerprint: {KeyFingerprint}.", TokenFingerprint.Of(normalizedKey)));
    }

    /// <summary>
    /// Records an account recovery code validation for a user name or email, at most 10 within 10 minutes per key.
    /// Keys are compared on their letters and digits only, without case or accents.
    /// </summary>
    /// <param name="usernameOrEmail">The user name or email submitted by the client.</param>
    /// <returns>An allowed decision, or a refused one whose <see cref="ThrottleDecision.RetryAfter"/> gives the wait.</returns>
    public ThrottleDecision TryValidateAccountRecovery(string usernameOrEmail)
    {
        var normalizedKey = Normalize(usernameOrEmail);
        return TryRecordRequest(accountRecoveryValidations, normalizedKey, MaximumAccountRecoveryValidations,
            () => logger.LogWarning("Account recovery validations were throttled. Key fingerprint: {KeyFingerprint}.", TokenFingerprint.Of(normalizedKey)));
    }

    /// <summary>Records a validation code resend for a user, at most 2 within 10 minutes per user.</summary>
    /// <param name="userId">The user; <see cref="Guid.Empty"/> is never limited.</param>
    /// <returns>An allowed decision, or a refused one whose <see cref="ThrottleDecision.RetryAfter"/> gives the wait.</returns>
    public ThrottleDecision TryResendValidationCode(Guid userId)
    {
        if (userId == Guid.Empty)
            return ThrottleDecision.Allowed;

        return TryRecordRequest(validationCodeResends, userId.ToString("N"), MaximumValidationCodeResends,
            () => logger.LogWarning("Validation code resends were throttled. User id: {UserId}.", userId));
    }

    /// <summary>
    /// Records a failed account recovery code validation for the process-wide monitoring signal: an error is logged
    /// once when more than 200 fail within one hour. It refuses nothing, so it stays active when throttling is disabled.
    /// </summary>
    public void RecordFailedAccountRecoveryValidation()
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
        if (!LogonLockByClientAddressIsActive || !requestHasForwardedFor || !IsInternalAddress(clientAddress))
            return;
        if (Interlocked.Exchange(ref unprocessedForwardedHeadersReported, 1) == 1)
            return;

        logger.LogError("Logon requests come from an internal address with an X-Forwarded-For header: forwarded headers are not processed, so the logon lock by client address applies per user name instead of per user name and client address.");
    }

    internal ThrottleDecision TryBeginLogon(string userName, IPAddress clientAddress)
    {
        if (!LogonThrottlingIsActive)
            return ThrottleDecision.Allowed;

        var now = timeProvider.GetUtcNow();
        if (LogonLockByClientAddressIsActive)
        {
            var addressDecision = TryReserveClientAddressLogon(userName, clientAddress, now);
            if (!addressDecision.IsAllowed)
                return addressDecision;
        }

        var userNameDecision = TryReserveUserNameLogon(userName, now);
        if (!userNameDecision.IsAllowed && LogonLockByClientAddressIsActive)
            ReleaseClientAddressLogon(userName, clientAddress, now);
        return userNameDecision;
    }

    internal void ReleaseLogonAttempt(string userName, IPAddress clientAddress, ThrottleDecision reservation)
    {
        if (reservation.ReservedAt is not { } reservedAt)
            return;

        userNameLogons.Release(Normalize(userName), reservedAt);
        if (LogonLockByClientAddressIsActive)
            ReleaseClientAddressLogon(userName, clientAddress, reservedAt);
    }

    internal void RecordFailedLogon(string userName, IPAddress clientAddress)
    {
        RecordUserNameFailure(userName);
        if (!LogonThrottlingIsActive)
            return;

        ReportSlowdownStart(userName);
        if (LogonLockByClientAddressIsActive)
            ReportClientAddressLockStart(userName, clientAddress);
    }

    internal void RecordSuccessfulLogon(string userName, IPAddress clientAddress)
    {
        userNameLogons.Remove(Normalize(userName));
        clientAddressLogons.Remove(LogonKeyOf(userName, clientAddress));
    }

    /// <summary>
    /// Reserves a current-password check for a user, with the same slowdown as the logon: 5 checks are accepted,
    /// then one check after 30 seconds, and each further failure doubles the wait (1, 2, 4 minutes) up to 5 minutes.
    /// A reserved check counts as a failure until <see cref="RecordSuccessfulCurrentPasswordCheck"/> or
    /// <see cref="ReleaseCurrentPasswordCheck"/>; 15 minutes without a failure ends the slowdown. If the user fails
    /// again within one hour after a slowdown ended, only one check is accepted before the slowdown resumes at the
    /// last interval reached. The counter is separate from the logon one.
    /// </summary>
    /// <param name="userId">The user whose current password is checked.</param>
    /// <returns>A reserved decision to pass to <see cref="ReleaseCurrentPasswordCheck"/>, or a refused one whose
    /// <see cref="ThrottleDecision.RetryAfter"/> gives the wait; the password must not be checked when refused.</returns>
    public ThrottleDecision TryBeginCurrentPasswordCheck(Guid userId)
    {
        if (!SecurityManagementOptions.AuthenticationThrottlingIsEnabled)
            return ThrottleDecision.Allowed;

        return currentPasswordChecks.TryReserve(CurrentPasswordCheckKeyOf(userId), timeProvider.GetUtcNow());
    }

    /// <summary>
    /// Gives back a check reserved by <see cref="TryBeginCurrentPasswordCheck"/> that did not run, for example
    /// because the check threw, so that it does not count as a failure. Never call it for a wrong password. It acts
    /// on the same counters as <c>POST api/users/password</c>.
    /// </summary>
    /// <param name="userId">The user of the reservation.</param>
    /// <param name="reservation">The decision returned by <see cref="TryBeginCurrentPasswordCheck"/>.</param>
    public void ReleaseCurrentPasswordCheck(Guid userId, ThrottleDecision reservation)
    {
        if (!SecurityManagementOptions.AuthenticationThrottlingIsEnabled || reservation.ReservedAt is not { } reservedAt)
            return;

        currentPasswordChecks.Release(CurrentPasswordCheckKeyOf(userId), reservedAt);
    }

    /// <summary>
    /// Records that a reserved current-password check failed. A warning with the user id, never the password,
    /// is logged when the slowdown starts.
    /// </summary>
    /// <param name="userId">The user whose current password was wrong.</param>
    public void RecordFailedCurrentPasswordCheck(Guid userId)
    {
        if (!SecurityManagementOptions.AuthenticationThrottlingIsEnabled)
            return;

        if (currentPasswordChecks.TryMarkSlowdownStartReported(CurrentPasswordCheckKeyOf(userId)))
            logger.LogWarning("Current password checks are slowed down after {FailedChecks} failures within {WindowMinutes} minutes, starting at one attempt every {IntervalSeconds} seconds. User id: {UserId}.",
                FailureSlowdown.MaximumFailures, FailureSlowdown.FailureWindow.TotalMinutes, FailureSlowdown.FirstInterval.TotalSeconds, userId);
    }

    /// <summary>
    /// Records that a current-password check succeeded, which clears the user's counter and slowdown. It acts on the
    /// same counters as <c>POST api/users/password</c>.
    /// </summary>
    /// <param name="userId">The user whose current password was right.</param>
    public void RecordSuccessfulCurrentPasswordCheck(Guid userId)
    {
        if (!SecurityManagementOptions.AuthenticationThrottlingIsEnabled)
            return;

        currentPasswordChecks.Remove(CurrentPasswordCheckKeyOf(userId));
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

    /// <summary>Releases the caches that hold the limits.</summary>
    public void Dispose()
    {
        clientAddressLogons.Dispose();
        userNameLogons.Dispose();
        currentPasswordChecks.Dispose();
        accountRecoveries.Dispose();
        accountRecoveryValidations.Dispose();
        validationCodeResends.Dispose();
        userNameFailures.Dispose();
    }

    private static bool LogonThrottlingIsActive =>
        SecurityManagementOptions.AuthenticationThrottlingIsEnabled && SecurityManagementOptions.LogonThrottlingIsEnabled;

    private static bool LogonLockByClientAddressIsActive =>
        LogonThrottlingIsActive && SecurityManagementOptions.LogonLockByClientAddressIsEnabled;

    private ThrottleDecision TryReserveUserNameLogon(string userName, DateTimeOffset now)
    {
        return userNameLogons.TryReserve(Normalize(userName), now);
    }

    private ThrottleDecision TryReserveClientAddressLogon(string userName, IPAddress clientAddress, DateTimeOffset now)
    {
        return clientAddressLogons.Update(LogonKeyOf(userName, clientAddress), () => new LogonAttempts(), state =>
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

    private void ReleaseClientAddressLogon(string userName, IPAddress clientAddress, DateTimeOffset reservedAt)
    {
        clientAddressLogons.Update(LogonKeyOf(userName, clientAddress), () => new LogonAttempts(), state =>
        {
            state.Failures.RemoveOne(reservedAt);
            if (state.LockedUntil == reservedAt + LogonLockDuration)
                state.LockedUntil = null;
            return AttemptStoreUpdate<bool>.Kept(true);
        });
    }

    private void ReportSlowdownStart(string userName)
    {
        var normalizedUserName = Normalize(userName);
        if (userNameLogons.TryMarkSlowdownStartReported(normalizedUserName))
            logger.LogWarning("Logons are slowed down after {FailedLogons} failures within {WindowMinutes} minutes, starting at one attempt every {IntervalSeconds} seconds. User name fingerprint: {UserNameFingerprint}.",
                MaximumFailedLogons, FailedLogonWindow.TotalMinutes, FailureSlowdown.FirstInterval.TotalSeconds, TokenFingerprint.Of(normalizedUserName));
    }

    private void ReportClientAddressLockStart(string userName, IPAddress clientAddress)
    {
        var now = timeProvider.GetUtcNow();
        var lockStarted = clientAddressLogons.Update(LogonKeyOf(userName, clientAddress), () => new LogonAttempts(), state =>
        {
            var mustReport = state.LockedUntil > now && !state.LockReported;
            state.LockReported |= mustReport;
            return AttemptStoreUpdate<bool>.Kept(mustReport);
        });

        if (lockStarted)
            logger.LogWarning("Logons were locked for {LockMinutes} minutes after {FailedLogons} failures. User name fingerprint: {UserNameFingerprint}. Client address: {ClientAddress}.",
                LogonLockDuration.TotalMinutes, MaximumFailedLogons, TokenFingerprint.Of(Normalize(userName)), FormatAddress(clientAddress));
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

    private static string CurrentPasswordCheckKeyOf(Guid userId) => userId.ToString("N");

    private static string Normalize(string value)
    {
        var trimmed = (value ?? string.Empty).Trim();
        string decomposed;
        try
        {
            decomposed = trimmed.Normalize(NormalizationForm.FormKD);
        }
        catch (ArgumentException)
        {
            decomposed = trimmed;
        }

        var folded = new StringBuilder(decomposed.Length);
        foreach (var character in decomposed.ToLowerInvariant())
        {
            if (CharUnicodeInfo.GetUnicodeCategory(character) == UnicodeCategory.NonSpacingMark)
                continue;
            var baseLetter = FoldLetter(character);
            if (baseLetter is >= 'a' and <= 'z' or >= '0' and <= '9')
                folded.Append(baseLetter);
        }
        return folded.Length == 0 ? EmptyFoldedKey : CollapseLetterPairs(folded.ToString());
    }

    private static string CollapseLetterPairs(string key)
    {
        string previous;
        do
        {
            previous = key;
            key = key.Replace("ss", "s").Replace("ae", "a").Replace("oe", "o").Replace("th", "t");
        }
        while (key != previous);
        return key;
    }

    private static char FoldLetter(char character)
    {
        return character switch
        {
            'ß' => 's',
            'ð' or 'đ' => 'd',
            'þ' => 't',
            'æ' => 'a',
            'œ' or 'ø' => 'o',
            'ł' => 'l',
            'ı' => 'i',
            'y' => 'u',
            _ => character,
        };
    }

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
