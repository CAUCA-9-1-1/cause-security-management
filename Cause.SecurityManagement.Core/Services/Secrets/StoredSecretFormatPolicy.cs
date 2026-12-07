using System;
using Cause.SecurityManagement.Models.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Cause.SecurityManagement.Core.Services.Secrets;

/// <summary>
/// Default <see cref="IStoredSecretFormatPolicy"/>: writes the previous formats until
/// <see cref="SecurityConfiguration.WriteNewStoredSecretFormatsFrom"/>, and the current ones from then on; without
/// that value it keeps writing the previous formats. The value is read once, when the policy is created, and the
/// policy logs at that time which formats it writes and from when.
/// </summary>
public class StoredSecretFormatPolicy : IStoredSecretFormatPolicy
{
    private readonly TimeProvider timeProvider;
    private readonly DateTimeOffset? writeNewFormatsFrom;

    /// <summary>
    /// Creates the policy.
    /// </summary>
    /// <param name="timeProvider">The clock.</param>
    /// <param name="configuration">Provides <see cref="SecurityConfiguration.WriteNewStoredSecretFormatsFrom"/>.</param>
    /// <param name="logger">Logs the formats written; optional.</param>
    public StoredSecretFormatPolicy(TimeProvider timeProvider, IOptions<SecurityConfiguration> configuration, ILogger<StoredSecretFormatPolicy> logger = null)
    {
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentNullException.ThrowIfNull(configuration);

        this.timeProvider = timeProvider;
        writeNewFormatsFrom = configuration.Value?.WriteNewStoredSecretFormatsFrom;
        LogWrittenFormats(logger ?? NullLogger<StoredSecretFormatPolicy>.Instance);
    }

    /// <inheritdoc />
    public bool WritesNewFormats => writeNewFormatsFrom != null && timeProvider.GetUtcNow() >= writeNewFormatsFrom;

    private void LogWrittenFormats(ILogger logger)
    {
        if (writeNewFormatsFrom == null)
            logger.LogInformation("Stored passwords, session tokens and API keys are written in the previous formats; WriteNewStoredSecretFormatsFrom is not set.");
        else if (WritesNewFormats)
            logger.LogInformation("Stored passwords, session tokens and API keys are written in the current formats since {WriteNewStoredSecretFormatsFrom:O}.", writeNewFormatsFrom);
        else
            logger.LogInformation("Stored passwords, session tokens and API keys are written in the previous formats until {WriteNewStoredSecretFormatsFrom:O}, then in the current formats.", writeNewFormatsFrom);
    }
}
