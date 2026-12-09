---
name: cause-security-management
description: >
  Cause.SecurityManagement, the Cauca authentication and authorization library for ASP.NET Core
  (net10.0 and net11.0): JWT login for internal users, Keycloak, console and external-system
  certificates, fallback authorization policies, the permission gate
  ([AdministratorOrUserWithPermission], [UserWithPermission]), and the user, group and permission
  and external-system management controllers, password hashing and rules, sessions and logout. Use it whenever code references a Cause.SecurityManagement package, calls
  InjectSecurityServices, AddTokenAuthentication, AddAuthorizationFor*, AddPermissionBasedAuthorization
  or AddSecurityManagementHandlers, subclasses BaseSecurityContext, BaseAuthenticator or a library
  Base*Controller, or when someone asks to secure, protect or restrict an endpoint by permission in a Cauca API — even if
  the library is not named. Triggers: "sécuriser un endpoint", "ajouter une permission",
  "UserWithPermission", "Keycloak", "certificat console", "système externe", "403 inattendu",
  "gestion des usagers", "clé d'API", "logout", "hash mot de passe", "règles de mot de passe",
  "Cause.SecurityManagement".
---

# Cause.SecurityManagement

Packages 11.2, `net10.0` and `net11.0`. Source: the `cause-security-management` repository
(GitHub `CAUCA-9-1-1`). Every fact below was checked against the 11.2 source on 2026-12-07.

| Package | Content | Published |
|---|---|---|
| `Cause.SecurityManagement.Models` | Entities (`User`…), `SecurityConfiguration`, `KeycloakConfiguration`, DTOs | yes |
| `Cause.SecurityManagement.Core` | `InjectSecurityServices`, `AddAuthorizationFor*`, permission gate, roles, policies, EF context and mappings | yes |
| `Cause.SecurityManagement` | MVC controllers, `AddTokenAuthentication*`, external-system authentication, MVC conventions | yes |
| `Cause.SecurityManagement.Wolverine.ExternalSystem` | Wolverine endpoints for external-system logon/refresh, plus `GET /api/Me` | yes |
| `Cause.SecurityManagement.Wolverine` | Full Wolverine endpoints and sagas | **no** — `IsPackable=false`, `10.2.0-experimental5` |

The repository README can lag the source. Where it disagrees with this skill, the source wins: for
example `InjectSecurityServices` takes one type argument (some README examples show two) and
`AllowRefreshWithExpiredToken` no longer exists. The default access token lasts 15 minutes (60 before
11.2) and the refresh token 540.

When a host is moving from 11.1, read the README section "Upgrading to 11.2": it lists every
compile break, how to turn on the new stored formats, the column widths and the ship-together rule.

A typical host combines `AddTokenAuthentication`, a `FallbackPolicy` built by hand with
`AddAuthorizationCore` and `AddPermissionBasedAuthorization`, all registered from one security
extension method called at startup.

## Where to read next

| Task | Read |
|---|---|
| Wire the library into a new API, `appsettings`, DbContext, options of `InjectSecurityServices`; password flows and custom authenticators | [references/setup.md](references/setup.md) |
| Choose an authentication scheme or an `AddAuthorizationFor*` baseline; Keycloak, certificates, external systems; roles and policy names | [references/authentication-and-authorization.md](references/authentication-and-authorization.md) |
| Restrict an endpoint by permission tag; diagnose an unexpected 403 | [references/permission-gate.md](references/permission-gate.md) |
| Expose user, group or permission management screens (`@cauca-911/cauca-management`), `BaseUserManagementController` | [references/management-controllers.md](references/management-controllers.md) |
| Host on Wolverine HTTP instead of MVC | [references/wolverine.md](references/wolverine.md) |

## Facts that bite

These cause silent security holes or production 401/403s. Check each one against the code you write
or review.

**Setup**
- `BaseSecurityContext.OnModelCreating` does not apply the library's EF mappings. Call
  `AddSecurityManagementMappings(modelBuilder)` in your override.
- `EnsureAdminIsCreatedAsync()` seeds user `admin` with a password hardcoded in the library, flagged
  `PasswordMustBeResetAfterLogin` so it must be changed at first login. An `admin` that already exists
  is left untouched, flag included: check older seeded accounts yourself.
- Rely on an `AddAuthorizationFor*` `FallbackPolicy` for "authenticated by default". Do not add the
  MVC filter `AskForAuthorizationByDefault` to new code: under endpoint routing it is ANDed with every
  endpoint's own requirement and refuses Keycloak Administrators and MFA or recovery tokens.

**Authorization baseline**
- Every `AddAuthorizationFor*` sets `AuthorizationOptions.FallbackPolicy`, which applies only to
  endpoints with **no** authorization metadata. An endpoint with `[Authorize(Roles = ...)]` or a
  named policy replaces the baseline instead of adding to it.
- `InjectSecurityServices` sets `DefaultPolicy` to the `FallbackPolicy` whenever one exists, so a bare
  `[Authorize]` (no `Roles`, no `Policy`) enforces the baseline, not "any authenticated token". It
  is redundant: remove it, and name a role or policy where another kind of caller is intended. A
  `DefaultPolicy` the host sets itself is overwritten too; move its requirements to the
  `FallbackPolicy` or a named policy.
- `AddAuthorizationForKeycloakAndRegularUserSchemes` requires the `Administrator` role, not
  `RegularUser` — despite its XML doc. Internal users are denied by default under it.
- `Administrator` is granted to every Keycloak-authenticated principal, by `MultiJwtClaimsTransformer`,
  and never by the library's own login. That transformer reads `IOptions<KeycloakConfiguration>`, so
  `services.Configure<KeycloakConfiguration>(...)` is needed in addition to passing the object to
  `AddTokenAuthentication`. Without it Keycloak users get no role and are denied.
- `SecurityPolicy.Metrics` is `RequireAssertion(_ => true)`: it lets **anyone** in, authenticated or
  not. Use it only on a Prometheus endpoint.
- `AddAuthorizationForRegularUserKeycloakAndApiCertificate` does not register `UserCreationPolicy`.
  An endpoint naming that policy throws at request time.

**Permission gate**
- The gate inherits the `FallbackPolicy` and only adds to it. Under a `RegularUser` baseline an
  Administrator is denied even by `[AdministratorOrUserWithPermission]`.
- `[UserWithPermission]` denies every Keycloak principal. With Keycloak, use
  `[AdministratorOrUserWithPermission]`.
- `[AllowAnonymous]`, including one inherited from a base controller, switches the gate off.
- Tags are compared ordinally and case-sensitively. A typo denies everyone without an error, so
  declare tags as `const string`.
- `Console` (certificate) and `ExternalSystem` principals are always denied on gated endpoints.
  Adding an attribute to an endpoint an integration calls breaks that integration.

**Management controllers**
- The legacy `api/groups` and `api/permissions` controllers are gone. Use the ones in
  `Cause.SecurityManagement.Controllers.Management`. `BaseUserManagementController` (`api/users`) keeps
  only `DeleteUser`, `POST password`, `UserNameAlreadyExist` and `EmailIsAlreadyInUse`.
- Without an attribute, a management endpoint is protected only by the `FallbackPolicy`. Put a
  permission attribute on every management subclass (`GroupManagement`, `PermissionManagement`,
  `UserSearch`, `GroupList`, `UserEdition`, `UserPermissionDetails`, `UserList`): On MVC, `PermissionManagement`
  and `UserSearch` have no other protection.
- Implement the abstract hooks with a real check, never an unconditional `true`: `CanManageGroupAsync`,
  `CanGrantPermissionsAsync`, `CanChangeMembershipAsync`, `CanEditUserAsync`, `CanGrantGroupsAsync`,
  `CanViewPermissionsForUserAsync`, `CanDeactivateUser`. A Wolverine host registers its own
  `IGroupManagementAuthorizer`, whose `CanAccessGroupManagementAsync` is the screen-level gate of every
  Wolverine management endpoint, `/UserSearch` and `/PermissionManagement` included.
- An empty `RequiredPermissionForAllGroupsAccess` grants all-groups access to nobody. Configure it
  wherever all-groups access is expected.
- `BaseExternalSystemManagementController` (route `ExternalSystemManagement`: list, create a token
  system, new key, deactivate) is abstract with a fail-closed hook `CanManageExternalSystemsAsync` that
  the host must implement. Put the host's own permission attribute on the subclass too. Only
  `RegularUser` and `Administrator` reach it; external-system and console callers always get 403. A
  key is returned once, never readable again.

**Passwords**
- `PasswordSetup` accepts only `UserPasswordSetup` and `UserRecovery` tokens, once each. A logged-in user
  changes the password through `POST api/users/password`, which requires `currentPassword` by default.
  A `currentPassword` that is sent is always checked; the host switches only accept a **missing** one
  (`DisableCurrentPasswordValidationOnPasswordChange()`, or `AllowMissingCurrentPasswordOnPasswordChangeUntil(date)`
  for a transition). After 5 wrong current passwords the endpoint slows the user down like `Logon` (429 +
  `Retry-After`).
- A host flow that issues or checks its own codes (phone code, invitation, recovery) gets none of the
  library limits unless it calls them: inject `AuthenticationRequestThrottle` and
  `ValidationCodeAttemptLimiter` (DI singletons, shared with the library endpoints) and answer 429 with
  `Response.SetRetryAfter(decision)`. See [references/setup.md](references/setup.md).
- Every password change revokes the user's refresh tokens (a user changing their own password keeps the
  current session) and calls `IEmailForUserModificationSender` when one is registered.
- A host `BaseAuthenticator` subclass must implement `OnPasswordChangingAsync` and
  `OnPasswordChangedAsync`. Login compares hashed passwords only: hash any clear-text `Password` rows
  before upgrading.
- Once the new formats are written, passwords are stored with PBKDF2-SHA512 (210,000 iterations) and an
  11.1 hash (64 hex characters) is replaced at its next login; both always log in. A host that hashes or
  compares passwords itself uses `IPasswordHashService` (`HashAsync`, `VerifyAsync`, `SuccessRehashNeeded`),
  not the obsolete `PasswordGenerator`. A host check such as `user.Password == EncodePassword(...)` (a
  "validate password" endpoint) refuses converted users: replace it with `VerifyAsync`.
- A new password must meet the password rules (13 characters, digit, lower, upper, special character);
  failure is a 400 with the keys `password.minimumLength`, `password.digit`, `password.lowercase`,
  `password.uppercase`, `password.specialCharacter`, and services throw `PasswordRulesNotMetException`.
  Existing passwords are never re-checked. `ConfigurePasswordRules` and `DisablePasswordRules` change them.
- 11.2 reads both formats but **writes the 11.1 formats by default** (HMAC passwords with no rehash at
  login, clear token rows, clear API keys). `APIConfig:WriteNewStoredSecretFormatsFrom` (a `DateTimeOffset`)
  turns the new formats on: absent = 11.1 formats, past date = now, future date = from then with no
  restart. One Information line at startup says which formats are written. Set it only once every API
  sharing the same user, token or external-system tables runs 11.2 stably. Rollback: remove the value and
  restart 11.2 (always safe); never go below 11.2 once new formats were written (converted users are
  logged out or locked out on 11.1).
- Before setting it, check the real column widths (scripts may differ from the mappings): password at least
  84, refresh and access token at least 71, API key at least 71.
- PBKDF2 hashing runs at most `max(1, ProcessorCount / 2)` at once and waits at most 30 s
  (`SetPasswordHashingConcurrency`, `SetPasswordHashingWaitLimit`, taken from the first
  `InjectSecurityServices` call). Past that: 503 + `Retry-After` on `Logon`, `PasswordSetup`,
  `POST api/users/password`, the `UserEdition` save (MVC) and Wolverine `Logon`/`PasswordSetup`; not a
  failed attempt, but a `PasswordSetup` or recovery token is already consumed (the user restarts the flow).
  Host code calling the services handles `PasswordHashingBusyException`, and `PasswordRulesNotMetException`
  (otherwise a 500).

**Sessions**
- Once the new formats are written, refresh and access tokens and external-system API keys are stored as
  `sha256:` + 64 hex, and a clear row is converted when used. A presented value that starts with `sha256:`
  is refused. A host's own token table uses `StoredSecret.Hash` / `StoredSecret.Matches`.
- A host repository (custom `IEntityTokenRepository<T>` / `IAuthenticableEntityRepository<T>`) that finds a
  session with `t.RefreshToken == refreshToken` breaks once the new formats are written (every refresh
  401). Use `WhereStoredSecretMatches` + `StoredSecret.Matches`. The login reads the stored session back
  once and logs an Error naming the repository type when it cannot find it.
- Values stored in clear that the database matched are accepted as in 11.1 (MariaDB case or trailing
  spaces), with a Warning; hashed values match exactly; trailing spaces of stored values are ignored.
  Hosts on MariaDB still test their own flows.
- `RemoveExpiredTokensAsync(id, issuer, now, ct)` deletes only the API's own issuer's expired rows, never
  rows with no issuer. External-system session rows now record the issuer.
- `POST api/Authentication/Logout` (MVC only) deletes the caller's session and answers 204; send
  `{ "refreshToken" }` too. The access token stays valid until it expires (15 minutes by default).
- A refresh answers 401 `Token-Invalid` when the user is inactive, must reset the password, lacks
  `RequiredPermissionForLogin`, or the session is temporary. A `CanRefreshToken` override only adds to
  these checks. The refresh token never changes. Deactivating a user deletes the user's sessions.
- `AuthorizeOrAntiforgeryAttribute` decides before the action runs; it is not access control.
- Certificate issuers are matched with `StringComparison.Ordinal`; every ingress must set or blank the
  `ssl-client-*` headers, and pods must not be reachable around it.

**Runtime state**
- `SecurityManagementOptions` keeps the MFA flag, the current-password flag and date, the throttling
  flags and the authentication scheme in **static** properties, and each `new SecurityManagementOptions()`
  turns MFA off, requires the current password again and turns throttling back on. Calling `InjectSecurityServices` twice in one process (test hosts,
  two registrations) keeps the last call's settings for everyone, except the password hashing gate, which
  the first call of a service collection creates.

## Before production

Authentication and authorization changes protect 9-1-1 data. Before they reach production:
- write an integration test per role (anonymous, `RegularUser` with and without the permission,
  Keycloak `Administrator`, `Console`, `ExternalSystem`) that asserts 200/401/403 on each changed
  endpoint;
- list the console and external-system integrations that call a changed endpoint, and confirm each
  still authenticates;
- route the change through `security-reviewer`.
