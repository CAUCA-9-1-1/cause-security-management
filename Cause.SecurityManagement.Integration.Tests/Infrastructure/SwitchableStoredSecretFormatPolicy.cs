using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Models.Configuration;
using Microsoft.Extensions.Options;

namespace Cause.SecurityManagement.Integration.Tests.Infrastructure;

/// <summary>
/// Lets a test change <see cref="SecurityConfiguration.WriteNewStoredSecretFormatsFrom"/> after the service provider is
/// built, through the library's own <see cref="StoredSecretFormatPolicy"/>.
/// </summary>
public sealed class SwitchableStoredSecretFormatPolicy(DateTimeOffset? writeNewFormatsFrom) : IStoredSecretFormatPolicy
{
    private IStoredSecretFormatPolicy current = Create(writeNewFormatsFrom);

    public bool WritesNewFormats => current.WritesNewFormats;

    public void WriteNewFormatsFrom(DateTimeOffset? from)
    {
        current = Create(from);
    }

    private static StoredSecretFormatPolicy Create(DateTimeOffset? from)
    {
        return new StoredSecretFormatPolicy(TimeProvider.System, Options.Create(new SecurityConfiguration { WriteNewStoredSecretFormatsFrom = from }));
    }
}
