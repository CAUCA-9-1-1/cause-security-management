# Authentication and authorization

Pick one authentication extension (who the caller is), then one authorization baseline (what an
undecorated endpoint requires). Add the permission gate on top when endpoints need permission tags:
see [permission-gate.md](permission-gate.md).

## Roles (`SecurityRoles`, namespace `Cause.SecurityManagement.Core`)

| Constant | Value | Granted to |
|---|---|---|
| `User` | `RegularUser` | Internal user after a complete login |
| `Administrator` | `Administrator` | **Every** Keycloak-authenticated principal (claims transformer). Never by the library's login |
| `ApiCertificate` | `Console` | A console integration. The library never issues this role: it routes a Bearer JWT carrying it to the host's console handler (`AddTokenAuthenticationWithCertificates<THandler>`) |
| `ExternalSystem` | `ExternalSystem` | External system, by certificate or by token. Always refused by `BaseExternalSystemManagementController` |
| `UserLoginWithMultiFactor`, `UserRecovery`, `UserCreation`, `UserPasswordSetup` | same | Temporary roles on a short token (`TemporaryAccessTokenLifeTimeInMinutes`) during MFA, recovery, creation or password setup. A `UserPasswordSetup` or `UserRecovery` token changes the password once, then gets 401 |

`SecurityRoles.UserAndUserCreation` and `UserAndUserRecovery` are comma-joined strings meant for
`[Authorize(Roles = ...)]`, which splits on commas.

## Authentication extensions

| Extension | Package | Schemes | Use for |
|---|---|---|---|
| `AddTokenAuthentication(securityConfiguration, keycloakConfiguration?)` | `Cause.SecurityManagement` | Internal JWT, plus Keycloak JWT when the second argument is not null. A policy scheme picks one per request from the token's issuer and roles | Most APIs |
| `AddTokenAuthenticationWithCertificates<THandler>(securityConfiguration, keycloakConfiguration?)` | `Cause.SecurityManagement` | Same, plus a console scheme (`ConsoleCertificateAuthentication`) handled by your `THandler : AuthenticationHandler<CertificateAuthenticationOptions>` | APIs also called by console integrations |
| `AddSimpleTokenAuthentication(securityConfiguration)` | `Cause.SecurityManagement` | Internal JWT only, no claims transformer | Internal-only APIs without Keycloak |
| `AddExternalSystemTokenAuthentication(securityConfiguration)` | `Cause.SecurityManagement` | External-system JWT only | APIs called only by external systems, without certificates |
| `AddDualExternalSystemAuthentication(securityConfiguration)` | `Cause.SecurityManagement` | External-system JWT when a `Bearer` header is present, otherwise client certificate | External systems that may use either |
| `AddExternalCertificateAuthentication(scheme = "CertificateAuthentication")` | `Core` | Client certificate, set as the default scheme | Certificate-only APIs |

Scheme names are constants of `CustomAuthSchemes` (namespace `Cause.SecurityManagement.Core.Authentication`).
Use the constants, never string literals.

Under `AddTokenAuthentication*`, the policy scheme sends a request to Keycloak when the token's `iss`
is the Keycloak `ValidIssuer`, to the internal scheme when it carries `RegularUser`, to the console
scheme when it carries `Console`, and to the internal scheme in every other case: no `Bearer` header,
an unreadable token, or unknown roles.

### Keycloak

Keycloak needs two registrations, because two components read it differently:

```csharp
var keycloakSection = configuration.GetSection(KeycloakConfiguration.Name);
services.Configure<KeycloakConfiguration>(keycloakSection);
services.AddTokenAuthentication(securityConfiguration, keycloakSection.Get<KeycloakConfiguration>());
```

- The argument configures the Keycloak JWT bearer and the scheme selection
  (`iss == ValidIssuer` → Keycloak).
- `IOptions<KeycloakConfiguration>` is read by `MultiJwtClaimsTransformer`, which adds the
  `Administrator` role, and by `GET api/KeycloakConfiguration`, which serves the web client its
  configuration anonymously.

A Keycloak principal carries `Administrator` and no `RegularUser`. Under a `RegularUser` baseline it is
denied everywhere unless an endpoint admits `Administrator` explicitly.

### Certificates — trust boundary

Certificate authentication does not see the TLS handshake. It reads headers set by the reverse proxy
that terminates TLS: `ssl-client-verify` (must be `SUCCESS`), `ssl-client-subject-dn` (looked up as
the external system's certificate subject) and `ssl-client-issuer-dn` (checked against
`CertificateIssuers`).

- The API must be reachable **only** through that proxy, and the proxy must overwrite these headers
  on every request. A caller that reaches the API directly can forge them.
- Every ingress that reaches a certificate-enabled API must set the `ssl-client-*` headers itself
  (`auth-tls`) or blank them, and pods must not be reachable around the ingress (network policy).
- `CertificateIssuers` entries are compared with the end of the issuer header with
  `StringComparison.Ordinal` (case-sensitive) since 11.2.
- An empty or missing `CertificateIssuers` skips the issuer check.
- A subject DN matching no external system gives a 401. A DN matching **more than one** throws
  `DuplicateCertificateSubjectException`, logged at Error: the caller gets a 500, which signals a data
  problem to fix, not a bad certificate (ADR `2026-08-13-certificate-authentication-failure-semantics`).

## Sessions and stored secrets (11.2)

- **Stored formats.** 11.2 reads both formats and writes the 11.1 formats (clear rows and keys) until
  `APIConfig:WriteNewStoredSecretFormatsFrom` is set and reached (see [setup.md](setup.md)). From then,
  refresh tokens, access tokens and external-system API keys are stored as `sha256:` + 64 lower-case hex
  characters, and a clear row is found by its clear value and converted when it is used. A presented value
  that starts with `sha256:`, or is blank, is refused (`StoredSecret.IsAcceptablePresentedValue`).
  `TokenReader` compares in constant time and stays strict. A host's own token table uses
  `StoredSecret.Hash`, `StoredSecret.Matches` and `WhereStoredSecretMatches`.
- **Host repositories.** A custom `IEntityTokenRepository<T>` or `IAuthenticableEntityRepository<T>` that
  compares refresh tokens with `==` (for example an occupant token repository) stops finding its rows once
  the new formats are written, and every refresh answers 401: move it to `WhereStoredSecretMatches` +
  `StoredSecret.Matches` before setting the value. The login reads the stored session back once and logs an
  Error with the entity id and repository type when it is not found.
- **Database matches.** The library's repositories accept a clear value that the database matched, as 11.1
  did (MariaDB collations ignore case and trailing spaces), with a Warning when the exact comparison
  disagrees; a hashed value must match exactly. `StoredSecret.Matches` ignores trailing spaces of the stored
  value. The library suite runs on PostgreSQL and MariaDB (latin1); hosts on MariaDB still test their own
  flows. To seed a key in SQL: PostgreSQL
  `'sha256:' || encode(sha256(convert_to(key, 'UTF8')), 'hex')`, MariaDB `CONCAT('sha256:', SHA2(key, 256))`.
- **Lifetimes.** Access token 15 minutes by default (60 before 11.2), refresh token 9 hours,
  `RefreshTokenCanExpire = false` still supported. The refresh token does not change during a session.
  Expired rows of an entity are deleted at its login when `RefreshTokenCanExpire` is `true`, only for the
  API's own `Issuer` (`RemoveExpiredTokensAsync(id, issuer, now, ct)`); rows of another API on the same
  database and rows with no issuer are kept. External-system session rows record the issuer since 11.2.
  Clients must refresh on a 401: with the 15-minute default they refresh four times more often.
- **Refresh refusals.** `POST api/Authentication/Refresh` answers 401 `Token-Invalid` when the user is
  inactive, must reset the password, lacks `RequiredPermissionForLogin`, or the stored session has a
  temporary role. A `CanRefreshToken` override runs after these checks and only adds refusals.
  `POST api/Authentication/State` answers `false` for a blank value.
- **Logout.** `POST api/Authentication/Logout` (MVC, roles `RegularUser`, `UserLoginWithMultiFactor`,
  `UserPasswordSetup`, `UserRecovery`) deletes the session of the bearer token, plus the one of the optional
  body `{ "refreshToken" }` (send it: another tab's refresh replaces the bearer). 204 also when nothing
  matched. The access token stays valid until it expires.
- **Deactivation.** `DeactivateUserAsync`, and `UpdateUserAsync` with `IsActive = false`, delete the user's
  sessions. The permission gate treats an inactive user as having no permission, in the same query; a custom
  permission repository must add the `IsActive` filter. External systems: a new key or a deactivation
  (`BaseExternalSystemManagementController`) deletes their sessions.
- **External-system keys.** A clear key logs in and, once the new formats are written, is replaced by its
  hash at that login; if that replacement fails, a Warning is logged and the login continues. A presented key
  starting with `sha256:` is refused. A seeder that finds its key with `ApiKey == "the-key"` inserts a
  duplicate once the key is hashed, and two active systems with one key answer 500: look it up by name. Generate keys through the management controller (32 random bytes).
- **Antiforgery.** `AuthorizeOrAntiforgeryAttribute` is an asynchronous action filter that decides before the
  action runs (development, mobile header, authenticated session, then antiforgery token); a refusal is a 401
  logged at Information. It is not access control.

## Authorization baselines (`AddAuthorizationFor*`, package `Core`)

Each one sets `AuthorizationOptions.FallbackPolicy`, adds named policies, and by default registers
`AddAuthorizationRejectionLogging()` (pass `logAuthorizationRejections: false` to opt out).

| Extension | Fallback requires | Fallback schemes | Named policies added |
|---|---|---|---|
| `AddAuthorizationForRegularUser` | `RegularUser` | default scheme | UserRecovery, UserCreation, UserPasswordSetup, Metrics |
| `AddAuthorizationForRegularUserAndExternalSystem` | `RegularUser` | default scheme | same + ExternalSystem |
| `AddAuthorizationForRegularUserKeycloakAndApiCertificate` | `RegularUser` or `Console` or `Administrator` | Keycloak, internal, console | ApiCertificate, UserRecovery, UserPasswordSetup, Metrics (**no** UserCreation) |
| `AddAuthorizationForKeycloakAndRegularUserSchemes` | **`Administrator` only** | Keycloak, internal | Metrics |
| `AddAuthorizationForExternalSystem` | `ExternalSystem` | default scheme | ExternalSystem |

Policy names are constants of `SecurityPolicy`: `UserRecoveryPolicy`, `UserCreationPolicy`,
`UserPasswordSetupPolicy`, `ApiCertificatePolicy`, `MetricsPolicy`, `ExternalSystemPolicy`.
`SecurityPolicy` also declares `Keycloak`, `RegularUser` and `KeycloakAndRegularUser`, which no
extension registers: naming one in `[Authorize(Policy = ...)]` throws at request time.

- `MetricsPolicy` is `RequireAssertion(_ => true)`: it admits anonymous callers. Use it only for a
  metrics scrape endpoint.
- `UserRecoveryPolicy` and `UserCreationPolicy` pass the comma-joined constants
  (`SecurityRoles.UserAndUserRecovery`, `UserAndUserCreation`) to `RequireRole`, which does not split
  on commas, so in 11.0.0 they admit no one. On your own endpoints use
  `[Authorize(Roles = SecurityRoles.UserAndUserRecovery)]`, as the library's controllers do.
- The fallback applies only to endpoints with no authorization metadata. `[Authorize(Roles = ...)]`
  or `[Authorize(Policy = ...)]` on an endpoint replaces it.
- A bare `[Authorize]` uses `DefaultPolicy`, which `InjectSecurityServices` sets to the
  `FallbackPolicy` whenever one exists (`DefaultPolicyFollowsFallbackPolicy`, a post-configuration that
  also overwrites a `DefaultPolicy` the host set). A bare `[Authorize]` is therefore redundant: remove
  it. `[Authorize(AuthenticationSchemes = ...)]` without `Roles` or `Policy` is bare too; its schemes are
  added to the fallback's. Without a `FallbackPolicy`, ASP.NET's default (any authenticated user) stays.
- A host may build its `FallbackPolicy` by hand with `AddAuthorizationCore`. That is valid; keep the
  authentication schemes on the `FallbackPolicy` (not only on `DefaultPolicy`), because the permission
  gate inherits only the fallback.

### Endpoint attributes (`Core`)

`[AuthorizeForUserRolesAttributes]` (RegularUser), `[AuthorizeForAdministratorRole]`,
`[AuthorizeForCertificateRole]` (Console), `[AuthorizeForUserAndAdministratorRoles]`,
`[AuthorizeForUserAdministratorAndCertificateRoles]` (RegularUser, Administrator, Console,
ExternalSystem). Each replaces the fallback on the endpoint it decorates.

## MVC conventions (package `Cause.SecurityManagement`)

For new APIs, rely on the `FallbackPolicy` of an `AddAuthorizationFor*` baseline. The two older MVC
mechanisms below add `AuthorizeFilter`s. Under endpoint routing (the default), MVC does not turn
`[Authorize]` attributes into filters, and `AuthorizeFilter` combines (AND) its own policy with the
endpoint's authorization metadata. A global or controller-level filter therefore tightens every
endpoint instead of yielding to the endpoint's attribute. This is read from the ASP.NET Core 10
source, not tested: confirm with an integration test before changing an application that uses them.

- `MvcOptionsExtensions.AskForAuthorizationByDefault`: a global `RegularUser` filter. Combined with
  `[Authorize(Roles = ...)]` endpoints, it refuses Keycloak Administrators and tokens holding only a
  temporary role (MFA, recovery, password setup).
- `AddAuthorizeFiltersControllerConvention` with `AddBasicPoliciesForCertificateLogon()`: per
  controller, `[OpenToExternalSystem]` → `apipolicy` (ExternalSystem), `[OpenToExternalSystemWithCertificate]`
  → `apicertificatepolicy` plus `MultipleSchemeRequireUserAttribute`, otherwise → `defaultpolicy`
  (RegularUser) unless the controller has `[Authorize]`.
  - `apicertificatepolicy` names two schemes: `CertificateAuthenticationOptions.Name`
    (`"CertificateScheme"`), which no library extension registers (`AddExternalCertificateAuthentication`
    defaults to `"CertificateAuthentication"`), and `SecurityManagementOptions.AuthenticationScheme`
    (`"Bearer"` by default), which only `AddSimpleTokenAuthentication` registers. Register handlers under
    both names, or define your own policies in the host.
  - `MultipleSchemeRequireUserAttribute` is an action filter that returns 401 without a `sid` claim and
    ignores `[AllowAnonymous]`.

`[AllowAnonymous]` skips `AuthorizeFilter` authorization, but not `MultipleSchemeRequireUserAttribute`.

## Rejection logging

`AddAuthorizationRejectionLogging()` logs one Information line per 401, naming the schemes consulted
and why each failed (category `Cause.SecurityManagement.Core.Authentication.AuthorizationRejectionLogger`).
It replaces any `IAuthorizationMiddlewareResultHandler` the application registered (a startup warning
names the displaced type). Never set `IdentityModelEventSource.ShowPII = true` outside a debugging
session: the logged reasons would then contain token material.

The library writes no token value or validation code to its logs or exception messages. Refresh
failure logs and the messages of `InvalidTokenException` and `InvalidTokenUserException` carry a short
SHA-256 fingerprint instead (`InvalidTokenUserException.UserId` exposes the user id). Code that matched
on those message texts must not expect the token any more; keep host logging to the same rule.
