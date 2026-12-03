namespace Cause.SecurityManagement.Models.DataTransferObjects.Management
{
    /// <summary>
    /// The body of a request that creates a token system.
    /// </summary>
    public sealed record ExternalSystemCreationDto
    {
        /// <summary>The name of the new system; required, at most 50 characters.</summary>
        public string Name { get; set; }
    }
}
