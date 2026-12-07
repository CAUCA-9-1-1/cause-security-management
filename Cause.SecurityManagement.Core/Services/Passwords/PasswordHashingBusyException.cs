using System;

namespace Cause.SecurityManagement.Core.Services.Passwords;

/// <summary>
/// Thrown by <see cref="IPasswordHashService"/> when a password hash could not start within the wait limit set with
/// <see cref="SecurityManagementOptions.SetPasswordHashingWaitLimit"/>, because the process already runs as many
/// hashes as allowed. The library's login and password endpoints answer 503 with a Retry-After header; the attempt is
/// not counted as a failed one.
/// </summary>
public sealed class PasswordHashingBusyException : Exception
{
    internal const int RetryAfterSeconds = 5;

    /// <summary>Creates the exception with the default message.</summary>
    public PasswordHashingBusyException()
        : base("No password hash could start within the wait limit.")
    {
    }

    /// <summary>Creates the exception.</summary>
    /// <param name="message">The message.</param>
    public PasswordHashingBusyException(string message)
        : base(message)
    {
    }

    /// <summary>Creates the exception.</summary>
    /// <param name="message">The message.</param>
    /// <param name="innerException">The cause.</param>
    public PasswordHashingBusyException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
