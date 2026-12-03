namespace Cause.SecurityManagement.Core.Services.Management
{
    /// <summary>
    /// The outcome of a request for a new API key.
    /// </summary>
    public enum ExternalSystemKeyOutcome
    {
        /// <summary>The key was generated and the sessions of the system ended.</summary>
        Generated,

        /// <summary>No system has this identifier.</summary>
        NotFound,

        /// <summary>The system authenticates with a certificate and has no API key.</summary>
        CertificateSystem,

        /// <summary>The system is inactive.</summary>
        InactiveSystem,

        /// <summary>A system with the same name already exists, compared case-insensitively on the trimmed name.</summary>
        NameAlreadyUsed,
    }
}
