using System;

namespace Cause.SecurityManagement.Core.Services.Secrets;

/// <summary>
/// Default <see cref="IStoredSecretFormatPolicy"/>: writes the previous formats until the date set with
/// <see cref="SecurityManagementOptions.DelayStoredSecretUpgradeUntil"/>, and the current ones from then on.
/// </summary>
/// <param name="timeProvider">The clock.</param>
/// <param name="upgradeDelayedUntil">The first time at which the current formats are written; <c>null</c> writes them immediately.</param>
public class StoredSecretFormatPolicy(TimeProvider timeProvider, DateTimeOffset? upgradeDelayedUntil = null) : IStoredSecretFormatPolicy
{
    /// <inheritdoc />
    public bool WritesNewFormats => upgradeDelayedUntil == null || timeProvider.GetUtcNow() >= upgradeDelayedUntil;
}
