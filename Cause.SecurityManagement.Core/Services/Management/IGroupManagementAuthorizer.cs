using System;
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Models.DataTransferObjects.Management;

namespace Cause.SecurityManagement.Core.Services.Management
{
    /// <summary>
    /// Host-owned decisions about who may manage a group and who may use the group management
    /// screen's supporting endpoints. The Wolverine management endpoints call it
    /// before touching data, the same way the abstract hooks of the MVC
    /// <c>BaseGroupManagementController</c> do. The library registers no implementation: a host
    /// that maps the Wolverine management endpoints must register its own, and the endpoints cannot be
    /// resolved without one. Never implement a method as an unconditional <c>true</c> just to
    /// satisfy the registration: that leaves the endpoints open to every authenticated caller.
    /// </summary>
    public interface IGroupManagementAuthorizer
    {
        /// <summary>
        /// Whether the current caller may create, read, edit or delete <paramref name="groupId"/>.
        /// This single decision covers all four; deleting a group also removes all of its permission
        /// rows (denials included) and its memberships. Also called by the name-availability check. Called before the group's content is read.
        /// <paramref name="isNewGroup"/> is <c>true</c> when a save creates the group or when a name is checked for a group that does not exist yet, in which
        /// case <paramref name="groupId"/> is the identifier the client generated.
        /// </summary>
        Task<bool> CanManageGroupAsync(Guid groupId, bool isNewGroup, CancellationToken cancellationToken);

        /// <summary>
        /// Whether the current caller may make the permission changes in <paramref name="changes"/>.
        /// Called only when <see cref="GroupChanges.ChangesPermissions"/> is <c>true</c>.
        /// </summary>
        Task<bool> CanGrantPermissionsAsync(GroupChanges changes, CancellationToken cancellationToken);

        /// <summary>
        /// Whether the current caller may add and remove the members in <paramref name="changes"/>.
        /// Called only when <see cref="GroupChanges.ChangesMembership"/> is <c>true</c>.
        /// </summary>
        Task<bool> CanChangeMembershipAsync(GroupChanges changes, CancellationToken cancellationToken);

        /// <summary>
        /// Whether the current caller may use the group management screen's supporting endpoints: the
        /// user search used to pick members and the permission catalog. Called before anything is read.
        /// </summary>
        Task<bool> CanAccessGroupManagementAsync(CancellationToken cancellationToken);
    }
}
