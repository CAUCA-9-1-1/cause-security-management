# Management controllers

Backend of the `@cauca-911/cauca-management` Angular library (users, groups, permissions). The
library ships **abstract** controllers in `Cause.SecurityManagement.Controllers.Management`; the host
activates each one by subclassing it. Routes and Swagger metadata are inherited. Every action is async
and passes the request `CancellationToken` down to EF Core.

`InjectSecurityServices<TUser>()` registers the services they need: `IGroupManagementApiService`,
`IUserSearchService`, `IPermissionCatalogService`, `IUserPermissionDetailReader`,
`IUserNameAvailabilityReader`, `IExternalSystemManagementService`, `IValidator<GroupDto>`, `IValidator<ExternalSystemCreationDto>`.

## Two gates, both the host's job

1. **Who may open the screen** — a permission attribute on the subclass
   (`[UserWithPermission]` or `[AdministratorOrUserWithPermission]`, see
   [permission-gate.md](permission-gate.md)). The base controllers carry no authorization metadata:
   without an attribute, every caller the `FallbackPolicy` admits reaches the endpoint.
   `PermissionManagement`, `UserSearch` and the OData feeds have no hooks, so the attribute is their
   only protection (the Wolverine endpoints ask `IGroupManagementAuthorizer.CanAccessGroupManagementAsync`).
2. **Which rows this caller may act on** — the abstract `Can…` hooks. They are abstract on purpose
   (ADR `2026-11-26-host-owned-authorization-hooks-on-management-endpoints`, which supersedes
   `2026-08-24`): forgetting them is a build error, not a data leak. Implement them with a real scope
   check. Returning `true` removes the check; if every caller truly may act on every row, say why in
   the method name or a one-line comment. A subclass that overrides an action without calling `base`
   skips its hooks. On Wolverine, the group hooks come from a host-registered
   `IGroupManagementAuthorizer` (see [wolverine.md](wolverine.md)).

A host can back these checks with a scope reader of its own (for example an `IUserVisibilityReader`
registered in the host) that answers from the host's own data.

`SecurityConfiguration.RequiredPermissionForAllGroupsAccess` is read by `IUserGroupPermissionService`
(used by `UserManagementService.UpdateUserGroup`); an empty value grants all-groups access to nobody.
`GroupManagement` and `UserEdition` do not read it: if the application uses it, apply the same rule in
`CanManageGroupAsync`, `CanChangeMembershipAsync` and `CanGrantGroupsAsync`.

## Routes have no `api/` prefix

The base routes are `GroupManagement`, `UserSearch`, `PermissionManagement`, `UserEdition`,
`UserPermissionDetails`. To serve them under `api/`, redeclare the route on each subclass
(`[Route("api/[controller]")]`) and keep the subclass named as the base expects
(`GroupManagementController`, …); otherwise the Angular client gets 404.

## Controllers

| Base class | Route | Host must provide |
|---|---|---|
| `BaseGroupManagementController(IGroupManagementApiService, IValidator<GroupDto>)` | `GroupManagement`: `GET name-availability?name=&groupId=` (`groupId` required), `GET {groupId}`, `POST` (upsert), `DELETE {groupId}` | `CanManageGroupAsync`, `CanGrantPermissionsAsync`, `CanChangeMembershipAsync` |
| `BaseUserSearchController(IUserSearchService)` | `UserSearch`: `POST`, paged search over active users | A subclass with a permission attribute |
| `BasePermissionManagementController(IPermissionCatalogService)` | `PermissionManagement`: assignable permission catalog | A subclass with a permission attribute |
| `BaseUserEditionController<TUser, TUserForEdition>(IUserNameAvailabilityReader, IValidator<TUserForEdition>)` | `UserEdition`: `GET {userId}`, `POST` (create when `Id` is empty, update otherwise), `GET username-available` | `CanEditUserAsync`, `CanGrantGroupsAsync`, `ReadForEditionAsync`, `WriteForEditionAsync`, and the validator |
| `BaseUserPermissionDetailsController(IUserPermissionDetailReader)` | `UserPermissionDetails`: `GET user/{userId}` | `CanViewPermissionsForUserAsync` |
| `BaseExternalSystemManagementController(IExternalSystemManagementService, IValidator<ExternalSystemCreationDto>)` | `ExternalSystemManagement`: `GET`, `POST` (create a token system), `POST {externalSystemId}/key`, `DELETE {externalSystemId}` | `CanManageExternalSystemsAsync` (abstract, fail-closed) and a permission attribute on the subclass |
| `BaseGroupListController` | OData `odata/GroupList` (subclass named `GroupListController`) | A permission attribute, `Get()` returning `IQueryable<GroupListItem>`, plus every OData concern |
| `BaseUserListController<TUserListItem>` | OData `odata/UserList` (subclass named `UserListController`) | A permission attribute, `Get()` returning the host's row type, **filtered to the users the caller may see**, plus every OData concern |

```csharp
using Cause.SecurityManagement.Controllers.Management;
using Cause.SecurityManagement.Models.DataTransferObjects.Management;

[UserWithPermission(Permissions.CanAccessGroups)]
public class GroupManagementController(
    IGroupManagementApiService service,
    IValidator<GroupDto> validator,
    IGroupScopeReader scope)
    : BaseGroupManagementController(service, validator)
{
    protected override Task<bool> CanManageGroupAsync(Guid groupId, bool isNewGroup, CancellationToken cancellationToken)
        => scope.CanManageGroupAsync(groupId, isNewGroup, cancellationToken);

    protected override Task<bool> CanGrantPermissionsAsync(GroupChanges changes, CancellationToken cancellationToken)
        => scope.CanGrantAsync(changes, cancellationToken);

    protected override Task<bool> CanChangeMembershipAsync(GroupChanges changes, CancellationToken cancellationToken)
        => scope.CanChangeMembersAsync(changes.AddedUserIds, changes.RemovedUserIds, cancellationToken);
}

[UserWithPermission(Permissions.CanAccessGroups)]
public class UserSearchController(IUserSearchService service) : BaseUserSearchController(service);

[UserWithPermission(Permissions.CanAccessGroups)]
public class PermissionManagementController(IPermissionCatalogService service)
    : BasePermissionManagementController(service);

[UserWithPermission(Permissions.CanAccessUsers)]
public class UserEditionController(
    IUserNameAvailabilityReader userNameAvailability,
    IValidator<UserForEdition> userValidator,
    IUserVisibilityReader visibility,
    IUserEditionService service)
    : BaseUserEditionController<User, UserForEdition>(userNameAvailability, userValidator)
{
    protected override Task<bool> CanEditUserAsync(Guid userId, CancellationToken cancellationToken)
        => visibility.CanSeeUserAsync(userId, cancellationToken);

    protected override Task<bool> CanGrantGroupsAsync(IReadOnlyCollection<Guid> groupIds, CancellationToken cancellationToken)
        => visibility.CanGrantGroupsAsync(groupIds, cancellationToken);

    protected override Task<UserForEdition?> ReadForEditionAsync(Guid userId, CancellationToken cancellationToken)
        => service.ReadForEditionAsync(userId, cancellationToken);

    protected override Task<UserSaveResult> WriteForEditionAsync(UserForEdition user, CancellationToken cancellationToken)
        => service.WriteForEditionAsync(user, cancellationToken);
}
```

`IGroupScopeReader`, `IUserVisibilityReader` and `IUserEditionService` are host types; the library has
none of them.

- `CanEditUserAsync` also runs on creation, with `Guid.Empty`. Decide explicitly whether any caller of
  the screen may create users.
- `POST GroupManagement` is an upsert: the client generates the `Guid` of new groups and
  group-permissions and posts the whole object; permission overrides and membership are reconciled
  against the payload. Members whose user is inactive are never removed by a save.

### Group hooks

- `CanManageGroupAsync(groupId, isNewGroup, ct)` is the single decision for creating, reading, editing
  and deleting a group, taken before the group is read or written. `isNewGroup` is `true` when a `POST`
  creates the group, or when a name is checked for a group that does not exist yet (`groupId` is then
  the one the client generated); `GET {groupId}` and `DELETE` pass `false`. `DELETE` calls no other
  hook and removes every permission row and membership of the group.
- `CanGrantPermissionsAsync` runs only when `GroupChanges.ChangesPermissions` is `true`,
  `CanChangeMembershipAsync` only when `ChangesMembership` is `true`; a rename needs neither.
  `GroupChanges` is the difference with the stored group, not the payload: `GrantedModulePermissionIds`,
  `DeniedModulePermissionIds`, `RemovedAllowedModulePermissionIds`, `RemovedDeniedModulePermissionIds`,
  `AssignableByAllUsersChanged` with the new `AssignableByAllUsers`, `AddedUserIds`, `RemovedUserIds`.
- Removing a deny row, or turning `AssignableByAllUsers` on, loosens the group like a grant: a hook that
  reads only `GrantedModulePermissionIds` approves both unseen. Removing a member also lifts the group's
  denials for that member.
- `POST` order, first refusal wins and nothing is written: validation (400), `CanManageGroupAsync`
  (403), name used by another group, case-insensitive (400 on `Name`), added user missing or inactive
  (400 on `Users`), `CanGrantPermissionsAsync` (403), `CanChangeMembershipAsync` (403), save.
- `GET name-availability` requires `groupId` (400 when missing or malformed) and asks
  `CanManageGroupAsync` before reading any name (403). It answers `{ "isAvailable": bool }`; a blank
  name is never available and the group's own current name never conflicts. The former optional
  exclusion parameter no longer exists.
- Names are unique on save but not by a database index. Groups that already share a name must be
  renamed before one of them can be saved again.

### External systems

```csharp
[Route("api/[Controller]")]
[UserWithPermission(Permissions.CanManageExternalSystems)]
public class ExternalSystemManagementController(
    IExternalSystemManagementService service,
    IValidator<ExternalSystemCreationDto> validator,
    IExternalSystemScope scope)
    : BaseExternalSystemManagementController(service, validator)
{
    protected override Task<bool> CanManageExternalSystemsAsync(CancellationToken cancellationToken)
        => scope.CanManageExternalSystemsAsync(cancellationToken);
}
```

`Permissions.CanManageExternalSystems` and `IExternalSystemScope` are host types.

| Request | Success | Errors |
|---|---|---|
| `GET` | 200 list of `ExternalSystemDto`, no key | 401, 403 |
| `POST` body `{ name }` | 201 `ExternalSystemKeyDto` (`Id`, `Name`, `ApiKey`), `Cache-Control: no-store` | 400 name missing or over 50 characters; 409 `externalSystems.name.alreadyUsed`; 401; 403 |
| `POST {externalSystemId}/key` | 200 `ExternalSystemKeyDto`, `no-store` | 404; 409 `externalSystems.key.certificateSystem` or `externalSystems.key.inactiveSystem`; 401; 403 |
| `DELETE {externalSystemId}` | 204, also when already inactive | 404; 401; 403 |

- The class carries `[AuthorizeForUserAndAdministratorRoles]`, combined (AND) with the host attribute:
  external-system, console-certificate and temporary-role callers always get 403. Every action asks
  `CanManageExternalSystemsAsync` first (403 on `false`); a host with no rule beyond its permission
  attribute returns an explicit `true`. Without a permission attribute, every regular user or
  administrator the hook accepts reaches the endpoints. An override that skips `base` skips the hook.
- The key is 32 random bytes in base64url, returned once, never returned again (stored as `sha256:` +
  hex once `WriteNewStoredSecretFormatsFrom` is reached, in clear before). Only token systems get a key; a certificate system can be listed
  and deactivated. A new key or a deactivation deletes the system's sessions after the save; an access
  token already issued lives until it expires.
- Names are unique (trimmed, case-insensitive) by a check, not by an index. Actions are logged with the
  caller and the system id, never the key. The Wolverine package has no equivalent.

## OData feeds

The library references no OData package. The host owns `[EnableQuery]`, the EDM and `AddOData`:

```csharp
var builder = new ODataConventionModelBuilder();
builder.EnableLowerCamelCase();
builder.EntitySet<GroupListItem>("GroupList");

services.AddControllers().AddOData(options => options
    .AddRouteComponents("odata", builder.GetEdmModel())
    .Filter().OrderBy().Count().SetMaxTop(null));

[UserWithPermission(Permissions.CanAccessGroups)]
public class GroupListController(MyDbContext context) : BaseGroupListController
{
    [EnableQuery]
    public override IQueryable<GroupListItem> Get() => context.GroupListView.AsNoTracking();
}
```

The Angular grid filters with `contains(searchableGroup, '<term>')` after lower-casing the term and
stripping its diacritics. Expose every `Searchable*` column **already normalised** (lower case, no
diacritics) from a database view (PostgreSQL `unaccent()`, a MariaDB collation or `CONVERT`) mapped
with `ToView(...)`. Normalising in C# breaks server-side filtering.

## `BaseUserManagementController` — self-service actions only

`BaseUserManagementController<TService, TUser>(TService)` (namespace `Cause.SecurityManagement.Controllers`,
route `api/users`) keeps four async actions (`Task<ActionResult>`): `DELETE {userId}`, `POST password`,
`POST UserNameAlreadyExist` and `POST EmailIsAlreadyInUse`. Its constructor takes only the service.

```csharp
public class UserManagementController(IUserManagementService<User> service, IUserVisibilityReader visibility)
    : BaseUserManagementController<IUserManagementService<User>, User>(service)
{
    protected override bool CanDeactivateUser(Guid userId) => visibility.CanSeeUser(userId);
}
```

- `CanDeactivateUser` is abstract; `DELETE` answers 403 without calling the service when it refuses.
  An override of `DeleteUser` that does not call `base` skips it.
- `POST password` (`[Authorize(Roles = SecurityRoles.UserAndUserRecovery)]`) always targets the user of
  the caller's token; the `Id` in the body is ignored. A `RegularUser` must send `currentPassword`
  (400 otherwise) unless the host accepts a missing one (`DisableCurrentPasswordValidationOnPasswordChange()`
  or `AllowMissingCurrentPasswordOnPasswordChangeUntil(date)`). A `currentPassword` that is sent is always
  checked: 404 when wrong, 400 when the new password does not meet the password rules (key `Password`), and after 5 failures the user is slowed down like `Logon` (429 + `Retry-After`).
  A `UserRecovery` caller needs no current password, but its token is single-use (401 on replay).
- In 10.x, a subclass silently exposed the inherited actions (`POST` to create or update a user,
  `GET` list, `GET {userId}`, groups, permissions). When upgrading, check what your subclass used to publish and whether a client relied on it.
- A permission attribute on this subclass also applies to `POST password` (requirements combine with
  AND) and would lock out users without the tag and every `UserRecovery` caller.
- Removed actions and their replacements: `GET` list → `BaseUserListController`; `GET {userId}`,
  `POST`, groups → `BaseUserEditionController`; `GET {userId}/permissions` →
  `BaseUserPermissionDetailsController`; direct user permissions → grant through groups
  (`GroupManagement`). A subclass that still declares one of them with `new` publishes it again:
  delete the method.
- The legacy `api/groups` and `api/permissions` controllers, `IGroupManagementService` and
  `IPermissionManagementService` were removed; their routes and payloads differ from `GroupManagement`
  and `PermissionManagement`, so clients must be updated.
