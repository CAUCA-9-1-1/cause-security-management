using System;

namespace Cause.SecurityManagement.Core.Services;

public class InvalidTokenException : Exception
{
    public InvalidTokenException(string token, Exception innerException)
        : base($"Token with fingerprint '{TokenFingerprint.Of(token)}' is invalid.", innerException)
    {
    }
}
