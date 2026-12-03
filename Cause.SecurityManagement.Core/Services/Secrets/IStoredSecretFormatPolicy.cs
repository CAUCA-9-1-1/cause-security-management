namespace Cause.SecurityManagement.Core.Services.Secrets;

/// <summary>
/// Tells which formats the library writes for stored passwords, session tokens and API keys.
/// </summary>
public interface IStoredSecretFormatPolicy
{
    /// <summary>
    /// <c>true</c> when the current formats are written. <c>false</c> before the date set with
    /// <see cref="SecurityManagementOptions.DelayStoredSecretUpgradeUntil"/>, when the previous formats are still
    /// written; both are always read.
    /// </summary>
    bool WritesNewFormats { get; }
}
