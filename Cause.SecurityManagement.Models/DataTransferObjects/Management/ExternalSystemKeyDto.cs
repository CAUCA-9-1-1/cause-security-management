using System;

namespace Cause.SecurityManagement.Models.DataTransferObjects.Management
{
    /// <summary>
    /// A system and the API key that was just generated for it. The key cannot be read again afterwards.
    /// </summary>
    public sealed record ExternalSystemKeyDto
    {
        public Guid Id { get; set; }
        public string Name { get; set; }

        /// <summary>The API key, in clear. It is stored in the format the library currently writes (hashed once the upgrade date has passed) and is shown only in this response.</summary>
        public string ApiKey { get; set; }
    }
}
