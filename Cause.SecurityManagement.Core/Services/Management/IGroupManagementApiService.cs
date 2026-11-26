using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Models.DataTransferObjects.Management;

namespace Cause.SecurityManagement.Core.Services.Management
{
    /// <summary>
    /// Backs the modernized group edition UI: reading, upserting and deleting a group together with
    /// its permission overrides and membership. The OData groups grid is fed by a consumer-provided
    /// queryable, and active-user search lives in <see cref="IUserSearchService"/>. Every operation
    /// honors the supplied <see cref="CancellationToken"/> so a cancelled request short-circuits
    /// before reaching the database.
    /// </summary>
    public interface IGroupManagementApiService
    {
        /// <summary>Returns the full group payload, or <c>null</c> when the group does not exist.</summary>
        Task<GroupDto> GetGroupAsync(Guid groupId, CancellationToken cancellationToken = default);

        /// <summary>
        /// Compares <paramref name="group"/> with the stored group and returns what saving it would
        /// change, without writing anything. A <c>null</c> permission or user list counts as empty,
        /// exactly as <see cref="SaveGroupAsync"/> treats it. Members whose user is inactive are
        /// ignored: <see cref="SaveGroupAsync"/> leaves their membership in place, so a group payload
        /// that omits them (the read side lists active members only) changes nothing.
        /// </summary>
        Task<GroupChanges> GetChangesAsync(GroupDto group, CancellationToken cancellationToken = default);

        /// <summary>Returns <c>true</c> when a group with this identifier is stored.</summary>
        Task<bool> GroupExistsAsync(Guid groupId, CancellationToken cancellationToken = default);

        /// <summary>
        /// Returns the identifiers of the users <paramref name="group"/> would add that cannot become
        /// members because the user does not exist or is inactive. Empty when every added member is valid.
        /// </summary>
        Task<IReadOnlyCollection<Guid>> GetUnassignableMemberIdsAsync(GroupDto group, CancellationToken cancellationToken = default);

        /// <summary>Inserts or updates a group, its permission overrides and its membership.</summary>
        Task<GroupDto> SaveGroupAsync(GroupDto group, CancellationToken cancellationToken = default);

        /// <summary>Deletes a group and its dependents. Returns <c>false</c> when not found.</summary>
        Task<bool> DeleteGroupAsync(Guid groupId, CancellationToken cancellationToken = default);

        /// <summary>
        /// Returns <c>true</c> when no other group already owns <paramref name="name"/>.
        /// Pass <paramref name="excludeGroupId"/> with the identifier of the group being created or edited so that group's
        /// current name is not counted as a conflict. A null or whitespace name is never available.
        /// The comparison is case-insensitive.
        /// </summary>
        Task<bool> IsGroupNameAvailableAsync(string name, Guid? excludeGroupId, CancellationToken cancellationToken = default);
    }
}
