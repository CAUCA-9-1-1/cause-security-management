using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.DataTransferObjects;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Models.Configuration;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services.Passwords;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Cause.SecurityManagement.Core.Services
{
	public class UserManagementService<TUser>(
        IOptions<SecurityConfiguration> securityOptions,
        IUserGroupRepository userGroupRepository,
        IUserPermissionRepository userPermissionRepository,
        IUserRepository<TUser> userRepository,
        IUserGroupPermissionService userGroupPermissionService,
        IUserPermissionService userPermissionService,
        IPasswordHashService passwordHashService,
        IPasswordRuleValidator passwordRuleValidator,
        IEmailForUserModificationSender emailSender = null,
        ILogger<UserManagementService<TUser>> logger = null)
        : IUserManagementService<TUser>
        where TUser : User, new()
    {
        protected readonly SecurityConfiguration SecurityConfiguration = securityOptions.Value;

        public virtual List<TUser> GetActiveUsers()
        {
            return userRepository.GetActiveUsers().ToList();
		}

        public virtual Task<TUser> GetUserAsync(Guid userId, CancellationToken cancellationToken = default)
        {
            return userRepository.GetAsync(userId, cancellationToken);
        }

        public virtual async Task<bool> UpdateUserAsync(TUser user, CancellationToken cancellationToken = default)
        {
            if (!string.IsNullOrWhiteSpace(user.Password))
                passwordRuleValidator.EnsurePasswordMeetsRules(user.Password);

            if (await UserNameAlreadyUsedAsync(user, cancellationToken).ConfigureAwait(false))
                return false;

            if (await userRepository.AnyAsync(user.Id, cancellationToken).ConfigureAwait(false))
                userRepository.Update(user);
            else
                userRepository.Add(user);

            var passwordWasSupplied = !string.IsNullOrWhiteSpace(user.Password);
            UpdateUserGroup(user);
            UpdateUserPermission(user);
            await UpdatePasswordAsync(user, true, cancellationToken).ConfigureAwait(false);

            await userRepository.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            if (passwordWasSupplied || !user.IsActive)
                await userRepository.RemoveAllTokensAsync(user.Id, cancellationToken).ConfigureAwait(false);

            if (user.IsActive)
            {
                emailSender?.SendEmailForModifiedUser(user.Email);
            }
            return true;
        }

        public virtual Task UpdatePasswordAsync(TUser user, bool userMustResetPasswordWhenPasswordIsChanged, CancellationToken cancellationToken = default)
        {
            if (!string.IsNullOrWhiteSpace(user.Password))
                passwordRuleValidator.EnsurePasswordMeetsRules(user.Password);

            return WritePasswordAsync(user, userMustResetPasswordWhenPasswordIsChanged, cancellationToken);
        }

        private async Task WritePasswordAsync(TUser user, bool userMustResetPasswordWhenPasswordIsChanged, CancellationToken cancellationToken)
        {
            if (!string.IsNullOrWhiteSpace(user.Password))
            {
                if (userMustResetPasswordWhenPasswordIsChanged)
                {
                    user.PasswordMustBeResetAfterLogin = true;
                }

                user.Password = await passwordHashService.HashAsync(user.Password, cancellationToken).ConfigureAwait(false);
            }
            else
                user.Password = await userRepository.GetPasswordAsync(user.Id, cancellationToken).ConfigureAwait(false);
        }

        public virtual Task<bool> UserNameAlreadyUsedAsync(TUser user, CancellationToken cancellationToken = default)
        {
            return userRepository.UserNameAlreadyUsedAsync(user, cancellationToken);
        }

        public virtual Task<bool> EmailIsAlreadyInUseAsync(string email, Guid idUserToIgnore, CancellationToken cancellationToken = default)
        {
            return userRepository.EmailIsAlreadyInUseAsync(email, idUserToIgnore, cancellationToken);
        }

        public virtual void UpdateUserGroup(User user)
        {
            if (user.Groups is null)
            {
                return;
            }

            var userGroups = user.Groups.ToList();
            var dbUserGroups = userGroupRepository.GetForUser(user.Id);

            dbUserGroups.ForEach(userGroup =>
            {
                if (!userGroups.Exists(g => g.Id == userGroup.Id) && userGroupPermissionService.CurrentUserHasRequiredPermissionForGroupsAccess(userGroup.IdGroup))
                {
                    userGroupRepository.Remove(userGroup);
                }
            });

            userGroups.ForEach(userGroup =>
            {
                var isExistRecord = userGroupRepository.Any(userGroup.Id);

                if (!isExistRecord)
                {
                    userGroupRepository.Add(userGroup);
                }
            });
        }

        public virtual void UpdateUserPermission(User user)
        {
            if (user.Permissions is null)
            {
                return;
            }

            var userPermissions = user.Permissions.ToList();
            var dbUserPermissions = userPermissionRepository.GetAssignedToUser(user.Id);

            dbUserPermissions.ForEach(userPermission =>
            {
                if (!userPermissions.Exists(p => p.Id == userPermission.Id))
                {
                    userPermissionRepository.Remove(userPermission);
                }
            });

            userPermissions.ForEach(userPermission =>
            {
                var isExistRecord = userPermissionRepository.Any(userPermission.Id);

                if (!isExistRecord)
                {
                    userPermissionRepository.Add(userPermission);
                }
            });
        }

        public virtual Task<bool> ChangePasswordAsync(Guid userId, string newPassword, bool userMustResetPasswordAtNextLogin, string currentPassword = null, CancellationToken cancellationToken = default)
        {
            return ChangePasswordKeepingSessionAsync(userId, newPassword, userMustResetPasswordAtNextLogin, currentPassword, null, cancellationToken);
        }

        public virtual Task<bool> ChangeOwnPasswordAsync(Guid userId, string newPassword, string currentPassword, string currentSessionAccessToken, CancellationToken cancellationToken = default)
        {
            return ChangePasswordKeepingSessionAsync(userId, newPassword, false, currentPassword, currentSessionAccessToken, cancellationToken);
        }

        private async Task<bool> ChangePasswordKeepingSessionAsync(Guid userId, string newPassword, bool userMustResetPasswordAtNextLogin, string currentPassword, string keptAccessToken, CancellationToken cancellationToken)
        {
            if (string.IsNullOrWhiteSpace(newPassword))
                return false;

            passwordRuleValidator.EnsurePasswordMeetsRules(newPassword);

            var user = await userRepository.GetAsync(userId, cancellationToken).ConfigureAwait(false);
            if (user == null)
                return false;

            if (!await CurrentPasswordIsAcceptedAsync(user, currentPassword, cancellationToken).ConfigureAwait(false))
                return false;

            await SaveNewPasswordAsync(user, newPassword, userMustResetPasswordAtNextLogin, keptAccessToken, cancellationToken).ConfigureAwait(false);
            return true;
        }

        private async Task<bool> CurrentPasswordIsAcceptedAsync(TUser user, string currentPassword, CancellationToken cancellationToken)
        {
            if (string.IsNullOrEmpty(currentPassword))
                return SecurityManagementOptions.MissingCurrentPasswordIsAccepted(TimeProvider.System.GetUtcNow());

            var verification = await passwordHashService.VerifyAsync(user.Password, currentPassword, cancellationToken).ConfigureAwait(false);
            return verification != PasswordVerificationResult.Failed;
        }

        public virtual async Task<bool> ChangePasswordFromRecoveryAsync(Guid userId, string newPassword, CancellationToken cancellationToken = default)
        {
            if (string.IsNullOrWhiteSpace(newPassword))
                return false;

            passwordRuleValidator.EnsurePasswordMeetsRules(newPassword);

            var user = await userRepository.GetAsync(userId, cancellationToken).ConfigureAwait(false);
            if (user == null)
                return false;

            await SaveNewPasswordAsync(user, newPassword, false, null, cancellationToken).ConfigureAwait(false);
            return true;
        }

        private async Task SaveNewPasswordAsync(TUser user, string newPassword, bool userMustResetPasswordAtNextLogin, string keptAccessToken, CancellationToken cancellationToken)
        {
            if (string.IsNullOrEmpty(keptAccessToken))
                await userRepository.RemoveAllTokensAsync(user.Id, cancellationToken).ConfigureAwait(false);
            else
                await userRepository.RemoveAllTokensExceptAsync(user.Id, keptAccessToken, cancellationToken).ConfigureAwait(false);
            user.Password = await passwordHashService.HashAsync(newPassword, cancellationToken).ConfigureAwait(false);
            user.PasswordMustBeResetAfterLogin = userMustResetPasswordAtNextLogin;
            await userRepository.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            PasswordChangeFollowUp.NotifyUser(emailSender, logger, user);
        }

        public virtual async Task<bool> DeactivateUserAsync(Guid userId, CancellationToken cancellationToken = default)
        {
            var user = await userRepository.GetAsync(userId, cancellationToken).ConfigureAwait(false);
            if (user != null)
            {
                user.IsActive = false;
                await userRepository.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
                await userRepository.RemoveAllTokensAsync(user.Id, cancellationToken).ConfigureAwait(false);
                return true;
            }

            return false;
        }

		public virtual List<UserGroup> GetGroups(Guid userId)
        {
            return userGroupRepository.GetForUser(userId);
		}

		public virtual bool AddGroup(UserGroup userGroup)
		{
			userGroupRepository.Add(userGroup);
            userGroupRepository.SaveChanges();
			return true;
		}

		public virtual bool RemoveGroup(Guid userGroupId)
		{
			var userGroup = userGroupRepository.Get(userGroupId);
			if (userGroup != null)
			{
				userGroupRepository.Remove(userGroup);
                userGroupRepository.SaveChanges();
				return true;
			}

			return false;
		}

		public virtual bool UpdatePermission(UserPermission permission)
		{
			if (userPermissionRepository.Any(permission.Id))
                userPermissionRepository.Update(permission);
			else
                userPermissionRepository.Add(permission);
            userPermissionRepository.SaveChanges();
			return true;
		}

		public virtual bool RemovePermission(Guid userPermissionId)
		{
			var permission = userPermissionRepository.Get(userPermissionId);
			if (permission != null)
			{
                userPermissionRepository.Remove(permission);
                userPermissionRepository.SaveChanges();
				return true;
			}

			return false;
		}

		public virtual List<UserMergedPermission> GetPermissionsForUser(Guid userId)
        {
            return userPermissionService.GetPermissionsForUser(userId);
		}

        public bool HasPermission(Guid userId, string permissionTag)
        {
            return userPermissionService.HasPermission(userId, permissionTag);
		}
    }
}