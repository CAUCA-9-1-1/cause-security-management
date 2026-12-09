using Cause.SecurityManagement.Models.DataTransferObjects.Management;

namespace Cause.SecurityManagement.Core.Services.Management
{
    /// <summary>
    /// The result of a request for a new API key.
    /// </summary>
    /// <param name="Outcome">What happened.</param>
    /// <param name="Key">The new key; <c>null</c> unless <paramref name="Outcome"/> is <see cref="ExternalSystemKeyOutcome.Generated"/>.</param>
    public sealed record ExternalSystemKeyResult(ExternalSystemKeyOutcome Outcome, ExternalSystemKeyDto Key = null);
}
