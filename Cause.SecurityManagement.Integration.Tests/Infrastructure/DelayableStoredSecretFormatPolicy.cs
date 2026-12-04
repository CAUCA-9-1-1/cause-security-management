using Cause.SecurityManagement.Core.Services.Secrets;

namespace Cause.SecurityManagement.Integration.Tests.Infrastructure;

/// <summary>
/// Lets a test delay the stored-secret upgrade after the service provider is built, through the library's own
/// <see cref="StoredSecretFormatPolicy"/>.
/// </summary>
public sealed class DelayableStoredSecretFormatPolicy : IStoredSecretFormatPolicy
{
    private IStoredSecretFormatPolicy current = new StoredSecretFormatPolicy(TimeProvider.System);

    public bool WritesNewFormats => current.WritesNewFormats;

    public void DelayUpgradeUntil(DateTimeOffset until)
    {
        current = new StoredSecretFormatPolicy(TimeProvider.System, until);
    }
}
