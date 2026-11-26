using System;
using System.Collections.Generic;
using System.Linq;
using System.Linq.Expressions;
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.DataTransferObjects.Management;
using Microsoft.EntityFrameworkCore;

namespace Cause.SecurityManagement.Core.Services.Management
{
    public class GroupManagementApiService<TUser>(
        ISecurityContext<TUser> context,
        IUserAdditionalInformationProvider<TUser> additionalInformationProvider)
        : IGroupManagementApiService
        where TUser : User, new()
    {
        public async Task<GroupDto> GetGroupAsync(Guid groupId, CancellationToken cancellationToken = default)
        {
            var group = await context.Groups.AsNoTracking()
                .FirstOrDefaultAsync(candidate => candidate.Id == groupId, cancellationToken);
            if (group == null)
                return null;

            return new GroupDto
            {
                Id = group.Id,
                Name = group.Name,
                AssignableByAllUsers = group.AssignableByAllUsers,
                Permissions = await GetPermissionsAsync(groupId, cancellationToken),
                Users = await GetMembersAsync(groupId, cancellationToken),
            };
        }

        public async Task<GroupChanges> GetChangesAsync(GroupDto group, CancellationToken cancellationToken = default)
        {
            var existingGroup = await context.Groups.AsNoTracking()
                .FirstOrDefaultAsync(candidate => candidate.Id == group.Id, cancellationToken);
            var existingPermissions = await context.GroupPermissions.AsNoTracking()
                .Where(permission => permission.IdGroup == group.Id)
                .ToListAsync(cancellationToken);
            var memberships = await LoadMembershipsAsync(group.Id, false, cancellationToken);

            var desiredPermissions = DesiredPermissions(group);
            var desiredUserIds = DesiredUserIds(group);
            var permissionChanges = FindPermissionChanges(existingPermissions, desiredPermissions);

            return new GroupChanges
            {
                GroupId = group.Id,
                IsNewGroup = existingGroup == null,
                AssignableByAllUsersChanged = (existingGroup?.AssignableByAllUsers ?? false) != group.AssignableByAllUsers,
                AssignableByAllUsers = group.AssignableByAllUsers,
                GrantedModulePermissionIds = permissionChanges.Granted,
                DeniedModulePermissionIds = permissionChanges.Denied,
                RemovedAllowedModulePermissionIds = permissionChanges.RemovedAllowed,
                RemovedDeniedModulePermissionIds = permissionChanges.RemovedDenied,
                AddedUserIds = FindAddedUserIds(memberships.All, desiredUserIds),
                RemovedUserIds = FindRemovedMemberships(memberships, desiredUserIds)
                    .Select(membership => membership.IdUser)
                    .ToList(),
            };
        }

        public Task<bool> GroupExistsAsync(Guid groupId, CancellationToken cancellationToken = default)
        {
            return context.Groups.AsNoTracking().AnyAsync(candidate => candidate.Id == groupId, cancellationToken);
        }

        public async Task<IReadOnlyCollection<Guid>> GetUnassignableMemberIdsAsync(GroupDto group, CancellationToken cancellationToken = default)
        {
            var memberships = await LoadMembershipsAsync(group.Id, false, cancellationToken);
            var addedUserIds = FindAddedUserIds(memberships.All, DesiredUserIds(group));
            if (addedUserIds.Count == 0)
                return Array.Empty<Guid>();

            var activeAddedUserIds = await context.Users.AsNoTracking()
                .Where(user => addedUserIds.Contains(user.Id) && user.IsActive)
                .Select(user => user.Id)
                .ToListAsync(cancellationToken);

            return addedUserIds.Except(activeAddedUserIds).ToList();
        }

        public async Task<GroupDto> SaveGroupAsync(GroupDto group, CancellationToken cancellationToken = default)
        {
            await SaveGroupDetailsAsync(group, cancellationToken);
            await ReconcilePermissionsAsync(group, cancellationToken);
            await ReconcileMembershipAsync(group, cancellationToken);
            await context.SaveChangesAsync(cancellationToken);
            return await GetGroupAsync(group.Id, cancellationToken);
        }

        public async Task<bool> IsGroupNameAvailableAsync(string name, Guid? excludeGroupId, CancellationToken cancellationToken = default)
        {
            if (string.IsNullOrWhiteSpace(name))
                return false;

            var normalizedName = name.ToUpperInvariant();
            return !await context.Groups
                .AsNoTracking()
                .Where(group => group.Name.ToUpper() == normalizedName
                    && (excludeGroupId == null || group.Id != excludeGroupId.Value))
                .AnyAsync(cancellationToken);
        }

        public async Task<bool> DeleteGroupAsync(Guid groupId, CancellationToken cancellationToken = default)
        {
            var group = await context.Groups.FindAsync([groupId], cancellationToken);
            if (group == null)
                return false;

            var permissions = await context.GroupPermissions
                .Where(permission => permission.IdGroup == groupId)
                .ToListAsync(cancellationToken);
            var memberships = await context.UserGroups
                .Where(membership => membership.IdGroup == groupId)
                .ToListAsync(cancellationToken);

            context.GroupPermissions.RemoveRange(permissions);
            context.UserGroups.RemoveRange(memberships);
            context.Groups.Remove(group);
            await context.SaveChangesAsync(cancellationToken);
            return true;
        }

        private Task<List<GroupPermissionDto>> GetPermissionsAsync(Guid groupId, CancellationToken cancellationToken)
        {
            return context.GroupPermissions.AsNoTracking()
                .Where(permission => permission.IdGroup == groupId)
                .Select(permission => new GroupPermissionDto
                {
                    Id = permission.Id,
                    IdGroup = permission.IdGroup,
                    IdModulePermission = permission.IdModulePermission,
                    IsAllowed = permission.IsAllowed,
                })
                .ToListAsync(cancellationToken);
        }

        private Task<List<GroupUserDto>> GetMembersAsync(Guid groupId, CancellationToken cancellationToken)
        {
            Expression<Func<TUser, GroupUserDto>> baseProjection = user => new GroupUserDto
            {
                Id = user.Id,
                FullName = user.FirstName + " " + user.LastName,
            };

            var projection = baseProjection.WithAdditionalInformation(
                additionalInformationProvider.GetAdditionalInformation());

            return (
                from membership in context.UserGroups.AsNoTracking()
                where membership.IdGroup == groupId
                join user in context.Users.AsNoTracking() on membership.IdUser equals user.Id
                where user.IsActive
                orderby user.LastName, user.FirstName
                select user)
                .Select(projection)
                .ToListAsync(cancellationToken);
        }

        private async Task SaveGroupDetailsAsync(GroupDto group, CancellationToken cancellationToken)
        {
            var existingGroup = await context.Groups.FindAsync([group.Id], cancellationToken);
            if (existingGroup == null)
            {
                context.Groups.Add(new Group
                {
                    Id = group.Id,
                    Name = group.Name,
                    AssignableByAllUsers = group.AssignableByAllUsers,
                });
            }
            else
            {
                existingGroup.Name = group.Name;
                existingGroup.AssignableByAllUsers = group.AssignableByAllUsers;
            }
        }

        private static List<GroupPermissionDto> DesiredPermissions(GroupDto group)
        {
            return group.Permissions ?? new List<GroupPermissionDto>();
        }

        private static List<Guid> DesiredUserIds(GroupDto group)
        {
            return (group.Users ?? new List<GroupUserDto>())
                .Select(user => user.Id)
                .Distinct()
                .ToList();
        }

        private static IEnumerable<GroupPermission> FindRemovedPermissions(
            IReadOnlyCollection<GroupPermission> existingPermissions,
            IReadOnlyCollection<GroupPermissionDto> desiredPermissions)
        {
            return existingPermissions.Where(existing => desiredPermissions.All(desired => desired.Id != existing.Id));
        }

        private static IEnumerable<GroupPermissionDto> FindAddedPermissions(
            IReadOnlyCollection<GroupPermission> existingPermissions,
            IReadOnlyCollection<GroupPermissionDto> desiredPermissions)
        {
            return desiredPermissions.Where(desired => existingPermissions.All(existing => existing.Id != desired.Id));
        }

        private static IEnumerable<(GroupPermission Existing, GroupPermissionDto Desired)> FindModifiedPermissions(
            IReadOnlyCollection<GroupPermission> existingPermissions,
            IReadOnlyCollection<GroupPermissionDto> desiredPermissions)
        {
            return from desired in desiredPermissions
                   join existing in existingPermissions on desired.Id equals existing.Id
                   where existing.IdModulePermission != desired.IdModulePermission || existing.IsAllowed != desired.IsAllowed
                   select (existing, desired);
        }

        private static PermissionChanges FindPermissionChanges(
            IReadOnlyCollection<GroupPermission> existingPermissions,
            IReadOnlyCollection<GroupPermissionDto> desiredPermissions)
        {
            var modified = FindModifiedPermissions(existingPermissions, desiredPermissions).ToList();
            var written = FindAddedPermissions(existingPermissions, desiredPermissions)
                .Concat(modified.Select(pair => pair.Desired))
                .ToList();

            var removedRows = FindRemovedPermissions(existingPermissions, desiredPermissions)
                .Concat(modified
                    .Where(pair => pair.Existing.IdModulePermission != pair.Desired.IdModulePermission)
                    .Select(pair => pair.Existing))
                .ToList();

            return new PermissionChanges(
                written.Where(permission => permission.IsAllowed).Select(permission => permission.IdModulePermission).Distinct().ToList(),
                written.Where(permission => !permission.IsAllowed).Select(permission => permission.IdModulePermission).Distinct().ToList(),
                removedRows.Where(permission => permission.IsAllowed).Select(permission => permission.IdModulePermission).Distinct().ToList(),
                removedRows.Where(permission => !permission.IsAllowed).Select(permission => permission.IdModulePermission).Distinct().ToList());
        }

        private async Task<GroupMemberships> LoadMembershipsAsync(Guid groupId, bool track, CancellationToken cancellationToken)
        {
            var query = context.UserGroups.Where(membership => membership.IdGroup == groupId);
            if (!track)
                query = query.AsNoTracking();

            var memberships = await query.ToListAsync(cancellationToken);
            var memberIds = memberships.Select(membership => membership.IdUser).ToList();
            var activeMemberIds = await context.Users.AsNoTracking()
                .Where(user => memberIds.Contains(user.Id) && user.IsActive)
                .Select(user => user.Id)
                .ToListAsync(cancellationToken);

            return new GroupMemberships(memberships, activeMemberIds.ToHashSet());
        }

        private static IEnumerable<UserGroup> FindRemovedMemberships(
            GroupMemberships memberships,
            IReadOnlyCollection<Guid> desiredUserIds)
        {
            return memberships.All.Where(existing =>
                memberships.ActiveUserIds.Contains(existing.IdUser) && !desiredUserIds.Contains(existing.IdUser));
        }

        private static List<Guid> FindAddedUserIds(
            IReadOnlyCollection<UserGroup> existingMemberships,
            IReadOnlyCollection<Guid> desiredUserIds)
        {
            var existingUserIds = existingMemberships.Select(membership => membership.IdUser).ToHashSet();
            return desiredUserIds.Where(userId => !existingUserIds.Contains(userId)).ToList();
        }

        private async Task ReconcilePermissionsAsync(GroupDto group, CancellationToken cancellationToken)
        {
            var desiredPermissions = DesiredPermissions(group);
            var existingPermissions = await context.GroupPermissions
                .Where(permission => permission.IdGroup == group.Id)
                .ToListAsync(cancellationToken);

            FindRemovedPermissions(existingPermissions, desiredPermissions)
                .ToList()
                .ForEach(permission => context.GroupPermissions.Remove(permission));

            foreach (var desired in FindAddedPermissions(existingPermissions, desiredPermissions))
            {
                context.GroupPermissions.Add(new GroupPermission
                {
                    Id = desired.Id,
                    IdGroup = group.Id,
                    IdModulePermission = desired.IdModulePermission,
                    IsAllowed = desired.IsAllowed,
                });
            }

            foreach (var (existing, desired) in FindModifiedPermissions(existingPermissions, desiredPermissions))
            {
                existing.IdModulePermission = desired.IdModulePermission;
                existing.IsAllowed = desired.IsAllowed;
            }
        }

        private async Task ReconcileMembershipAsync(GroupDto group, CancellationToken cancellationToken)
        {
            var desiredUserIds = DesiredUserIds(group);
            var memberships = await LoadMembershipsAsync(group.Id, true, cancellationToken);

            FindRemovedMemberships(memberships, desiredUserIds)
                .ToList()
                .ForEach(membership => context.UserGroups.Remove(membership));

            foreach (var userId in FindAddedUserIds(memberships.All, desiredUserIds))
            {
                context.UserGroups.Add(new UserGroup
                {
                    Id = Guid.NewGuid(),
                    IdGroup = group.Id,
                    IdUser = userId,
                });
            }
        }

        private sealed record PermissionChanges(
            IReadOnlyCollection<Guid> Granted,
            IReadOnlyCollection<Guid> Denied,
            IReadOnlyCollection<Guid> RemovedAllowed,
            IReadOnlyCollection<Guid> RemovedDenied);

        private sealed record GroupMemberships(List<UserGroup> All, HashSet<Guid> ActiveUserIds);
    }
}
