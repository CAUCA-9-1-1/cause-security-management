# Host-Owned Authorization Hooks On Management Endpoints

* Status: accepted
* Date: 2026-11-26
* Deciders: Frédéric Catellier-Poulin
* Technical Story: none

## Summary

Every management endpoint that acts on a specific user or group asks the host through abstract members (MVC) or a host-registered `IGroupManagementAuthorizer` (Wolverine) instead of using a permissive default, so a forgotten rule fails closed. Group hooks receive only what a save changes. Screen-level access stays with permission attributes.

## Context and Problem Statement

This record replaces [2026-08-24-host-owned-row-scope-checks-on-management-endpoints.md](2026-08-24-host-owned-row-scope-checks-on-management-endpoints.md) and its two amendments.

Hosts restrict which users and groups a caller may act on with rules the security schema does not model. A permission attribute only states that a caller may reach a screen; it cannot say that this caller may edit that user, grant that permission or join that group. Group management had no such check, so any caller reaching that screen could change a group's permissions and membership.

## Decision Drivers

* Fail closed: a missing rule must not ship as an open endpoint.
* A saved group lists every permission and member; asking about unchanged ones would block legitimate edits.

## Considered Options

* **Abstract host members**: the endpoint does not compile until the host writes the rule.
* **Virtual members returning `true`**: hosts override when they need a rule.
* **Hosts override the actions**: no hook in the library.
* **A library scope abstraction** such as `IUserScopeReader`.
* **Permission attribute only**: no row-level check.

## Decision Outcome

Chosen option: **abstract host members**, because forgetting the rule becomes a build failure rather than an open endpoint.

The members are: `CanViewPermissionsForUserAsync`, `CanEditUserAsync` (creation included) and `CanGrantGroupsAsync` on user edition, `CanDeactivateUser` on the legacy user management controller (synchronous because hosts already override its virtual `DeleteUser`), and `CanManageGroupAsync` (creation, edition, deletion), `CanGrantPermissionsAsync` and `CanChangeMembershipAsync` on group management. The group grant and membership hooks receive a `GroupChanges` diff and run only when the save changes permissions, `AssignableByAllUsers` or members. Static Wolverine endpoints cannot be subclassed, so they ask a host-registered `IGroupManagementAuthorizer` with the same three questions and no default implementation. Refusals answer `403`, before any read or write.

### Consequences

* Good: An unimplemented rule cannot ship silently.
* Good: `403` rather than `404`, so status codes do not reveal which identifiers exist.
* Bad: Every subclass writes each hook, including a host with no rule, which returns `true` explicitly.

## Maintenance Invariants

* A new user- or group-addressed management endpoint gets an abstract host check, not a permissive default.
* Group hooks keep receiving the diff, never the posted lists.

## Amendments

### Amendment: Screen-level question on Wolverine management endpoints (2026-12-01)

The Wolverine `POST /UserSearch` and `GET /PermissionManagement` endpoints, which support the group management screen, had no authorization metadata, and no Wolverine management endpoint had a screen-level check: a static Wolverine endpoint cannot receive a permission attribute from a host subclass the way the MVC controllers do. `IGroupManagementAuthorizer` gains a fourth question, `CanAccessGroupManagementAsync`, with no default implementation. Every Wolverine management endpoint asks it first and answers `403` before reading anything; the existing members keep answering row-level questions, as the MVC hooks do behind the permission attribute. The endpoints also carry the `RegularUser` or `Administrator` role requirement, so a caller without a session is refused before host code runs. Letting hosts add policies themselves through Wolverine endpoint configuration was rejected: forgetting it would leave the endpoints open, which this record's fail-closed driver excludes.
