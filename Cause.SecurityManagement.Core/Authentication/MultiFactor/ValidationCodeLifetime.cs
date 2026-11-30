using System;

namespace Cause.SecurityManagement.Core.Authentication.MultiFactor;

internal static class ValidationCodeLifetime
{
    public static readonly TimeSpan Duration = TimeSpan.FromMinutes(5);
}
