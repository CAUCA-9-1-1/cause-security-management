using Cause.SecurityManagement.Models.Configuration;

namespace Cause.SecurityManagement.Core.Services.Secrets;

/// <summary>
/// Tells which formats the library writes for stored passwords, session tokens and API keys.
/// </summary>
public interface IStoredSecretFormatPolicy
{
    /// <summary>
    /// <c>true</c> when the current formats are written, from
    /// <see cref="SecurityConfiguration.WriteNewStoredSecretFormatsFrom"/> on. <c>false</c> before that time or when
    /// it is not set, when the previous formats are still written; both are always read.
    /// </summary>
    bool WritesNewFormats { get; }
}
