using Cause.SecurityManagement.Core.Services.Management;
using Cause.SecurityManagement.Models.DataTransferObjects.Management;
using FluentValidation;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using Swashbuckle.AspNetCore.Annotations;

namespace Cause.SecurityManagement.Controllers.Management;

/// <summary>
/// Abstract, fully asynchronous REST surface for the modernized group management UI: group edition
/// (upsert/delete/read), membership listing and active-user search. Subclass it in the host
/// application to activate the endpoints. Every action accepts the request's
/// <see cref="CancellationToken"/> and threads it down to the database so a cancelled request never
/// runs its query.
/// </summary>
/// <remarks>
/// The route declared here is unprefixed. A host reaching its management endpoints under a prefix
/// re-declares <c>[Route("api/[Controller]")]</c> on the subclass, which overrides this one.
///
/// <para>
/// Subclassing this controller with no permission attribute exposes it to every authenticated
/// caller: the project's default authorization convention only requires an authenticated principal,
/// it does not gate individual endpoints. Whether the caller may reach the group screen at all is a
/// tag-level question the host answers declaratively with <c>[UserWithPermission]</c> or
/// <c>[AdministratorOrUserWithPermission]</c> on the subclass. Which group the caller may manage,
/// which permissions it may change and which users it may add or remove are row-level questions no
/// attribute can express, which is what <see cref="CanManageGroupAsync"/>,
/// <see cref="CanGrantPermissionsAsync"/> and <see cref="CanChangeMembershipAsync"/> are for. All
/// three are expected together with the attribute. A subclass that overrides a group action without
/// calling the base implementation bypasses the hooks, and a hook implemented as an unconditional
/// <c>true</c> removes the check it stands for.
/// </para>
/// </remarks>
/// <example>
/// <code>
/// [UserWithPermission(Permissions.CanManageGroups)]
/// public class GroupManagementController(
///     IGroupManagementApiService service,
///     IValidator&lt;GroupDto&gt; validator,
///     IGroupScopeReader scope)
///     : BaseGroupManagementController(service, validator)
/// {
///     protected override Task&lt;bool&gt; CanManageGroupAsync(Guid groupId, bool isNewGroup, CancellationToken cancellationToken)
///         => scope.CanManageGroupAsync(groupId, isNewGroup, cancellationToken);
///
///     protected override Task&lt;bool&gt; CanGrantPermissionsAsync(GroupChanges changes, CancellationToken cancellationToken)
///     {
///         var turnsOnAssignableByAllUsers = changes.AssignableByAllUsersChanged &amp;&amp; changes.AssignableByAllUsers;
///         var loosensGroup = changes.GrantedModulePermissionIds.Count > 0
///             || changes.RemovedDeniedModulePermissionIds.Count > 0
///             || turnsOnAssignableByAllUsers;
///
///         // Illustrative rule: removing an allow row and adding a denial are free; granting a
///         // permission, lifting a denial (a denial always wins) or turning AssignableByAllUsers on
///         // needs a caller who holds what is being handed out.
///         return loosensGroup
///             ? scope.CanGrantAsync(
///                 changes.GrantedModulePermissionIds,
///                 changes.RemovedDeniedModulePermissionIds,
///                 turnsOnAssignableByAllUsers,
///                 cancellationToken)
///             : Task.FromResult(true);
///     }
///
///     protected override Task&lt;bool&gt; CanChangeMembershipAsync(GroupChanges changes, CancellationToken cancellationToken)
///         => scope.CanChangeMembersAsync(changes.AddedUserIds, changes.RemovedUserIds, cancellationToken);
/// }
/// </code>
/// </example>
[Route("GroupManagement")]
public abstract class BaseGroupManagementController(
    IGroupManagementApiService groupService,
    IValidator<GroupDto> groupValidator)
    : Controller
{
    private const string UnassignableMembersMessage = "Every added user must exist and be active.";
    private const string DuplicateNameMessage = "Another group already uses this name.";

    protected IGroupManagementApiService GroupService = groupService;

    [HttpGet("name-availability")]
    [ProducesResponseType<GroupNameAvailabilityDto>(StatusCodes.Status200OK)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [SwaggerResponse(StatusCodes.Status200OK, "Whether the group name is available", typeof(GroupNameAvailabilityDto))]
    [SwaggerResponse(StatusCodes.Status400BadRequest, "The groupId query parameter is missing or is not a valid GUID", typeof(ValidationProblemDetails))]
    [SwaggerResponse(StatusCodes.Status401Unauthorized, "The caller is not authenticated")]
    [SwaggerResponse(StatusCodes.Status403Forbidden, "The caller may not manage this group")]
    [SwaggerOperation(
        Summary = "Checks whether a group name is available",
        Description = "groupId is required: it is the identifier of the group being created or edited (the client-generated one for a new group), and that group's own current name never counts as a conflict. Returns isAvailable=false when another group already owns the name (case-insensitive); a null or whitespace name is never available. Requires a caller the host allows to manage this group; the decision is taken before any group name is read (403).")]
    public virtual async Task<ActionResult<GroupNameAvailabilityDto>> GetGroupNameAvailabilityAsync(
        [FromQuery] string? name,
        [FromQuery, BindRequired] Guid groupId,
        CancellationToken cancellationToken)
    {
        if (!ModelState.IsValid)
            return ValidationProblem(ModelState);

        var isNewGroup = !await GroupService.GroupExistsAsync(groupId, cancellationToken);
        if (!await CanManageGroupAsync(groupId, isNewGroup, cancellationToken))
            return StatusCode(StatusCodes.Status403Forbidden);

        var isAvailable = await GroupService.IsGroupNameAvailableAsync(name, groupId, cancellationToken);
        return Ok(new GroupNameAvailabilityDto { IsAvailable = isAvailable });
    }

    [HttpDelete("{groupId:guid}")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [SwaggerResponse(StatusCodes.Status204NoContent, "Group deleted successfully")]
    [SwaggerResponse(StatusCodes.Status401Unauthorized, "The caller is not authenticated")]
    [SwaggerResponse(StatusCodes.Status403Forbidden, "The caller may not manage this group")]
    [SwaggerResponse(StatusCodes.Status404NotFound, "No group exists with the supplied identifier")]
    [SwaggerOperation(
        Summary = "Deletes a group",
        Description = "Removes the group together with all of its permission rows, denials included, and its membership. Requires a caller the host allows to manage this group; the decision is taken before any data is touched.")]
    public virtual async Task<ActionResult> DeleteGroupAsync(Guid groupId, CancellationToken cancellationToken)
    {
        if (!await CanManageGroupAsync(groupId, false, cancellationToken))
            return StatusCode(StatusCodes.Status403Forbidden);

        return await GroupService.DeleteGroupAsync(groupId, cancellationToken) ? NoContent() : NotFound();
    }

    /// <summary>Creates or updates a group.</summary>
    /// <remarks>
    /// The difference with the stored group is computed before the write. A concurrent edit of the
    /// same group by another administrator between that comparison and the write is not detected, so
    /// the hooks decide on the state that was read, not on the state that is written.
    /// </remarks>
    [HttpPost]
    [ProducesResponseType<GroupDto>(StatusCodes.Status200OK)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [SwaggerResponse(StatusCodes.Status200OK, "The saved group", typeof(GroupDto))]
    [SwaggerResponse(StatusCodes.Status400BadRequest, "The group payload is invalid, its name is already used by another group, or it adds a user that does not exist or is inactive", typeof(ValidationProblemDetails))]
    [SwaggerResponse(StatusCodes.Status401Unauthorized, "The caller is not authenticated")]
    [SwaggerResponse(StatusCodes.Status403Forbidden, "The caller may not manage this group, change its permissions or change its membership")]
    [SwaggerOperation(
        Summary = "Creates or updates a group (upsert)",
        Description = "The client generates the group and permission identifiers. The group is inserted when its identifier is unknown and updated otherwise, together with its permission overrides and membership; members whose user is inactive are left in place. The payload is validated first (400). Then the host decides, before the group's content is read, whether the caller may manage this group; the name must not belong to another group, compared case-insensitively (400 on Name); added users must exist and be active (400); finally the payload is compared with the stored group. A caller that changes permissions or the assignable-by-all-users flag must be allowed to make those changes, and a caller that adds or removes members must be allowed to change the membership; a save that changes neither, such as a rename, needs neither. The first refusal answers 403 and nothing is written. Requires an authenticated user.")]
    public virtual async Task<ActionResult<GroupDto>> SaveGroupAsync([FromBody] GroupDto group, CancellationToken cancellationToken)
    {
        var validation = await groupValidator.ValidateAsync(group, cancellationToken);
        if (!validation.IsValid)
        {
            foreach (var error in validation.Errors)
                ModelState.AddModelError(error.PropertyName, error.ErrorMessage);
            return ValidationProblem(ModelState);
        }

        var isNewGroup = !await GroupService.GroupExistsAsync(group.Id, cancellationToken);
        if (!await CanManageGroupAsync(group.Id, isNewGroup, cancellationToken))
            return StatusCode(StatusCodes.Status403Forbidden);

        if (!await GroupService.IsGroupNameAvailableAsync(group.Name, group.Id, cancellationToken))
        {
            ModelState.AddModelError(nameof(GroupDto.Name), DuplicateNameMessage);
            return ValidationProblem(ModelState);
        }

        var unassignableMemberIds = await GroupService.GetUnassignableMemberIdsAsync(group, cancellationToken);
        if (unassignableMemberIds.Count > 0)
        {
            ModelState.AddModelError(nameof(GroupDto.Users), UnassignableMembersMessage);
            return ValidationProblem(ModelState);
        }

        var changes = await GroupService.GetChangesAsync(group, cancellationToken);
        if (changes.ChangesPermissions && !await CanGrantPermissionsAsync(changes, cancellationToken))
            return StatusCode(StatusCodes.Status403Forbidden);

        if (changes.ChangesMembership && !await CanChangeMembershipAsync(changes, cancellationToken))
            return StatusCode(StatusCodes.Status403Forbidden);

        return Ok(await GroupService.SaveGroupAsync(group, cancellationToken));
    }

    [HttpGet("{groupId:guid}")]
    [ProducesResponseType<GroupDto>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [SwaggerResponse(StatusCodes.Status200OK, "The full group payload", typeof(GroupDto))]
    [SwaggerResponse(StatusCodes.Status401Unauthorized, "The caller is not authenticated")]
    [SwaggerResponse(StatusCodes.Status403Forbidden, "The caller may not manage this group")]
    [SwaggerResponse(StatusCodes.Status404NotFound, "No group exists with the supplied identifier")]
    [SwaggerOperation(
        Summary = "Retrieves a group by its identifier",
        Description = "Returns the group with its permission overrides and active members. Requires a caller the host allows to manage this group; the decision is taken before any data is read.")]
    public virtual async Task<ActionResult<GroupDto>> GetGroupAsync(Guid groupId, CancellationToken cancellationToken)
    {
        if (!await CanManageGroupAsync(groupId, false, cancellationToken))
            return StatusCode(StatusCodes.Status403Forbidden);

        var group = await GroupService.GetGroupAsync(groupId, cancellationToken);
        return group == null ? NotFound() : Ok(group);
    }

    /// <summary>Whether the current caller may create, read, edit or delete <paramref name="groupId"/>.</summary>
    /// <remarks>
    /// Called unconditionally by the read, delete, save and name-availability actions, before the group's content is read
    /// or written. This single decision authorizes creation, edition and deletion alike; deleting a
    /// group removes all of its permission rows (denials included) and its memberships, so a host that
    /// wants deletion held to a stricter rule than edition applies it here, using
    /// <paramref name="isNewGroup"/> and its own knowledge of the group.
    ///
    /// <para>
    /// <paramref name="isNewGroup"/> is <c>true</c> when a save creates the group or when a name is checked for a group that does not exist yet; the read and
    /// delete actions pass <c>false</c>. For a new group, <paramref name="groupId"/> is the identifier
    /// the client generated, so a host decides explicitly whether its callers may create groups.
    /// </para>
    /// <para>
    /// Abstract rather than defaulting to <c>true</c>: a permissive default fails silently. A host
    /// with genuinely no group scope rule writes an explicit <c>true</c>, which is the decision being
    /// recorded. See the ADR "Host-Owned Authorization Hooks On Management Endpoints".
    /// </para>
    /// </remarks>
    protected abstract Task<bool> CanManageGroupAsync(Guid groupId, bool isNewGroup, CancellationToken cancellationToken);

    /// <summary>Whether the current caller may make the permission changes in <paramref name="changes"/>.</summary>
    /// <remarks>
    /// Called by the save action only when <see cref="GroupChanges.ChangesPermissions"/> is
    /// <c>true</c>; a save that leaves permissions and <see cref="GroupDto.AssignableByAllUsers"/>
    /// untouched, such as a rename, never reaches it. The changes are the difference with the stored
    /// group, not the full payload, so a client that posts every permission on each save does not make
    /// the host approve permissions that did not change.
    ///
    /// <para>
    /// The changes separate permissions that are granted, denied and removed, and carry the new value
    /// of <see cref="GroupChanges.AssignableByAllUsers"/> next to
    /// <see cref="GroupChanges.AssignableByAllUsersChanged"/>. Removing a deny row
    /// (<see cref="GroupChanges.RemovedDeniedModulePermissionIds"/>) lifts a denial, which always wins
    /// over a grant, so it loosens the group like a grant does; removing an allow row restricts it. An implementation that only reads the
    /// granted list would approve a toggle of that flag without looking at it, so decide about it
    /// explicitly.
    /// </para>
    /// <para>
    /// <see cref="CanManageGroupAsync"/> answers which group the caller may touch, not what it may
    /// hand to that group, so this is a separate decision. Abstract for the same reason as
    /// <see cref="CanManageGroupAsync"/>.
    /// </para>
    /// </remarks>
    protected abstract Task<bool> CanGrantPermissionsAsync(GroupChanges changes, CancellationToken cancellationToken);

    /// <summary>Whether the current caller may add and remove the members in <paramref name="changes"/>.</summary>
    /// <remarks>
    /// Called by the save action only when <see cref="GroupChanges.ChangesMembership"/> is
    /// <c>true</c>. Added users have already been checked to exist and be active. Removing a member from
    /// a group that carries denials also lifts those denials for that member, so weigh removals with that
    /// in mind. Memberships of
    /// inactive users are never removed by a save, so they do not appear in
    /// <see cref="GroupChanges.RemovedUserIds"/>.
    ///
    /// <para>
    /// Abstract for the same reason as <see cref="CanManageGroupAsync"/>.
    /// </para>
    /// </remarks>
    protected abstract Task<bool> CanChangeMembershipAsync(GroupChanges changes, CancellationToken cancellationToken);
}
