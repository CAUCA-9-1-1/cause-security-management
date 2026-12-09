using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.DataTransferObjects;

namespace Cause.SecurityManagement.Core.Services
{
    public interface IUserManagementService<TUser>
    {
        List<TUser> GetActiveUsers();
        Task<TUser> GetUserAsync(Guid userId, CancellationToken cancellationToken = default);
        Task<bool> UpdateUserAsync(TUser user, CancellationToken cancellationToken = default);
        Task<bool> UserNameAlreadyUsedAsync(TUser user, CancellationToken cancellationToken = default);
        Task<bool> EmailIsAlreadyInUseAsync(string email, Guid idUserToIgnore, CancellationToken cancellationToken = default);
        Task<bool> ChangePasswordAsync(Guid userId, string newPassword, bool userMustResetPasswordAtNextLogin, string currentPassword = null, CancellationToken cancellationToken = default);
        Task<bool> ChangeOwnPasswordAsync(Guid userId, string newPassword, string currentPassword, string currentSessionAccessToken, CancellationToken cancellationToken = default)
        {
            return ChangePasswordAsync(userId, newPassword, false, currentPassword, cancellationToken);
        }
        Task<bool> ChangePasswordFromRecoveryAsync(Guid userId, string newPassword, CancellationToken cancellationToken = default);
        Task<bool> DeactivateUserAsync(Guid userId, CancellationToken cancellationToken = default);
        List<UserGroup> GetGroups(Guid userId);
        bool AddGroup(UserGroup userGroup);
        bool RemoveGroup(Guid userGroupId);
        bool UpdatePermission(UserPermission permission);
        bool RemovePermission(Guid userPermissionId);
        List<UserMergedPermission> GetPermissionsForUser(Guid userId);
        bool HasPermission(Guid userId, string permissionTag);
    }
}
