using System;

namespace Cause.SecurityManagement.Core.Services.Secrets;

/// <summary>
/// Default <see cref="IStoredSecretFormatPolicy"/>: reads the date set with
/// <see cref="SecurityManagementOptions.DelayStoredSecretUpgradeUntil"/>.
/// </summary>
/// <param name="timeProvider">The clock.</param>
public class StoredSecretFormatPolicy(TimeProvider timeProvider) : IStoredSecretFormatPolicy
{
    /// <inheritdoc />
    public bool WritesNewFormats
    {
        get
        {
            var delayedUntil = SecurityManagementOptions.StoredSecretUpgradeDelayedUntil;
            return delayedUntil == null || timeProvider.GetUtcNow() >= delayedUntil;
        }
    }
}
