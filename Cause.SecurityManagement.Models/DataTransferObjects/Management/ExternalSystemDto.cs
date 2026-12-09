using System;

namespace Cause.SecurityManagement.Models.DataTransferObjects.Management
{
    /// <summary>
    /// An external system as listed by the management endpoints. It never carries the API key of the system.
    /// </summary>
    public sealed record ExternalSystemDto
    {
        public Guid Id { get; set; }
        public string Name { get; set; }
        public ExternalSystemAuthenticationType AuthenticationType { get; set; }

        /// <summary>The certificate subject of a certificate system; empty for a token system.</summary>
        public string CertificateSubjectDn { get; set; }
        public bool IsActive { get; set; }
    }
}
