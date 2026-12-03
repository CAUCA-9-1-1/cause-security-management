using System;
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Models.Configuration;

namespace Cause.SecurityManagement.Core.Services;

internal static class RequiredLoginPermission
{
    public static async Task<bool> IsHeldByAsync(this IUserPermissionService userPermissions, Guid userId, SecurityConfiguration configuration, CancellationToken cancellationToken)
    {
        return string.IsNullOrWhiteSpace(configuration.RequiredPermissionForLogin)
               || await userPermissions.HasPermissionAsync(userId, configuration.RequiredPermissionForLogin, cancellationToken);
    }
}
