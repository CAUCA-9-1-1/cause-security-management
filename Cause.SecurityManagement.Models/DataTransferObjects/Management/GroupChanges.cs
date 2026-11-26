using System;
using System.Collections.Generic;

namespace Cause.SecurityManagement.Models.DataTransferObjects.Management
{
    /// <summary>
    /// What saving a <see cref="GroupDto"/> would change compared with the stored group. Computed
    /// without writing anything, so the host can decide whether the caller may make these changes
    /// before the save runs. Memberships of inactive users are left untouched by a save and never
    /// appear here.
    /// </summary>
    public sealed record GroupChanges
    {
        /// <summary>Identifier of the group being saved.</summary>
        public Guid GroupId { get; init; }

        /// <summary><c>true</c> when no stored group carries <see cref="GroupId"/>.</summary>
        public bool IsNewGroup { get; init; }

        /// <summary>
        /// Module permission identifiers (<see cref="GroupPermissionDto.IdModulePermission"/>) the save
        /// allows: rows added with <see cref="GroupPermissionDto.IsAllowed"/> set, or flipped to allowed,
        /// including a row re-pointed to this module permission.
        /// </summary>
        public IReadOnlyCollection<Guid> GrantedModulePermissionIds { get; init; } = Array.Empty<Guid>();

        /// <summary>
        /// Module permission identifiers the save explicitly denies: rows added with
        /// <see cref="GroupPermissionDto.IsAllowed"/> cleared, or flipped to denied, including a row
        /// re-pointed to this module permission.
        /// </summary>
        public IReadOnlyCollection<Guid> DeniedModulePermissionIds { get; init; } = Array.Empty<Guid>();

        /// <summary>
        /// Module permission identifiers whose allow row (<see cref="GroupPermissionDto.IsAllowed"/> set)
        /// the save removes. This restricts the group. A row re-pointed to another module permission
        /// lists its previous module permission here when it was an allow row, and its new one in
        /// <see cref="GrantedModulePermissionIds"/> or <see cref="DeniedModulePermissionIds"/>.
        /// </summary>
        public IReadOnlyCollection<Guid> RemovedAllowedModulePermissionIds { get; init; } = Array.Empty<Guid>();

        /// <summary>
        /// Module permission identifiers whose deny row the save removes. A denial always wins over a
        /// grant, so this lifts a restriction and loosens the group. A row re-pointed to another module
        /// permission lists its previous module permission here when it was a deny row.
        /// </summary>
        public IReadOnlyCollection<Guid> RemovedDeniedModulePermissionIds { get; init; } = Array.Empty<Guid>();

        /// <summary>
        /// <c>true</c> when the save changes <see cref="GroupDto.AssignableByAllUsers"/>, including
        /// creating a group with it set.
        /// </summary>
        public bool AssignableByAllUsersChanged { get; init; }

        /// <summary>The value of <see cref="GroupDto.AssignableByAllUsers"/> after the save.</summary>
        public bool AssignableByAllUsers { get; init; }

        /// <summary>Distinct identifiers of the users the save adds to the group.</summary>
        public IReadOnlyCollection<Guid> AddedUserIds { get; init; } = Array.Empty<Guid>();

        /// <summary>Distinct identifiers of the active users the save removes from the group.</summary>
        public IReadOnlyCollection<Guid> RemovedUserIds { get; init; } = Array.Empty<Guid>();

        /// <summary>
        /// <c>true</c> when the save adds, removes, denies or re-points a permission (removing a deny row loosens the group), or changes
        /// <see cref="GroupDto.AssignableByAllUsers"/>.
        /// </summary>
        public bool ChangesPermissions =>
            GrantedModulePermissionIds.Count > 0
            || DeniedModulePermissionIds.Count > 0
            || RemovedAllowedModulePermissionIds.Count > 0
            || RemovedDeniedModulePermissionIds.Count > 0
            || AssignableByAllUsersChanged;

        /// <summary><c>true</c> when the save adds or removes at least one member.</summary>
        public bool ChangesMembership => AddedUserIds.Count > 0 || RemovedUserIds.Count > 0;
    }
}
