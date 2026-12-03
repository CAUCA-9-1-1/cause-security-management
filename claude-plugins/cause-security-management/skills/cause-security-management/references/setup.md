# Setup

How to wire Cause.SecurityManagement into an ASP.NET Core API that uses MVC controllers. For
Wolverine HTTP, read this file for the configuration and the DbContext, then [wolverine.md](wolverine.md).

## Configuration

`SecurityConfiguration` is bound from the `APIConfig` section. Every Cauca API uses that name.

```json
"APIConfig": {
  "Issuer": "https://my-api.example.com/",
  "PackageName": "My-Application-Name",
  "SecretKey": "<from the secret store, never committed>",
  "CertificateIssuers": [],
  "MinimalVersion": "1.0.0"
},
"KeycloakConfiguration": {
  "Url": "https://keycloak.example.com",
  "Realm": "my-realm",
  "ClientId": "my-client",
  "Resource": "my-client",
  "MetadataAddress": "https://keycloak.example.com/realms/my-realm/.well-known/openid-configuration",
  "ValidIssuer": "https://keycloak.example.com/realms/my-realm"
}
```

`SecurityConfiguration` (namespace `Cause.SecurityManagement.Models.Configuration`):

| Property | Default | Role |
|---|---|---|
| `Issuer`, `PackageName`, `SecretKey` | — | Issuer, audience and signing key of the library's own JWT |
| `PreviousSecretKey`, `AllowTokenRefreshWithPreviousSecretKey` | `null`, `false` | Key rotation: accept a refresh signed with the old key |
| `AccessTokenLifeTimeInMinutes` | 60 | Access token lifetime |
| `RefreshTokenLifeTimeInMinutes` | 540 | Refresh token lifetime |
| `TemporaryAccessTokenLifeTimeInMinutes` | 5 | Token with a temporary role (MFA, recovery, password setup). Password setup and recovery tokens are also single-use |
| `RefreshTokenCanExpire` | `true` | `false` makes refresh tokens permanent |
| `RequiredPermissionForLogin` | `null` | Permission tag a user needs to log in |
| `RequiredPermissionForAllGroupsAccess` | `null` | Read by `IUserGroupPermissionService` (used by `UserManagementService.UpdateUserGroup`): a user without this tag reaches only groups marked `AssignableByAllUsers`. **Empty or missing grants all-groups access to nobody.** The management controllers ignore it; enforce the rule in their hooks |
| `CertificateIssuers` | — | Accepted suffixes of the `ssl-client-issuer-dn` header for certificate authentication. **Empty or missing accepts any issuer** |
| `MinimalVersion`, `LatestVersion` | — | Mobile client version checks (`VersionValidator` endpoints), semantic versions |

`KeycloakConfiguration`: `Url`, `Realm`, `ClientId`, `Resource` (also the audience),
`MetadataAddress`, `ValidIssuer`, `AuthorizationUrl`, `SslRequired` (default `true`),
`ValidateSigningKey` (default `true`), `ShowDebugInfo` (default `false`; when `true`, a failed Keycloak
token returns diagnostic JSON and logs every claim: never enable it in production).

`SecretKey` is a signing secret. Keep it in the deployment secret store, not in a committed
`appsettings.json`.

## Model and DbContext

- The user entity inherits `Cause.SecurityManagement.Models.User` and adds what the application needs.
- The context inherits `BaseSecurityContext<TUser>` (namespace `Cause.SecurityManagement.Core`).
  Override `OnModelCreating` and call the protected `AddSecurityManagementMappings(modelBuilder)`.
  The base `OnModelCreating` calls `UseAutoDetectedMappings` (Cause.Core.DataLayerExtensions), which
  scans only the **application's** assembly: the library's mappings, which live in
  `Cause.SecurityManagement.Core`, are not applied by it.

```csharp
protected override void OnModelCreating(ModelBuilder modelBuilder)
{
    AddSecurityManagementMappings(modelBuilder);
    this.UseAutoDetectedMappings(modelBuilder);
}
```
- To customise the user mapping, inherit `UserMapping<TUser>` (namespace
  `Cause.SecurityManagement.Core.Mapping`) and override `MapProperties`.
- The library resolves its data through `ISecurityContext<TUser>`. Register it, pointing at the
  application's context:

```csharp
services.AddScoped<ISecurityContext<User>>(provider => provider.GetRequiredService<MyDbContext>());
```

The security tables come through EF Core migrations of the application's own context. Review a
generated migration that touches them like any other data-loss risk.

## Registration (MVC)

```csharp
var securityConfiguration = configuration.GetSection("APIConfig").Get<SecurityConfiguration>();

services.Configure<SecurityConfiguration>(configuration.GetSection("APIConfig"));
services.InjectSecurityServices<User>(options =>
{
    options.UseMultiFactorAuthentication<ValidationCodeSender, ValidationCodeValidator>();
    options.SendEmailWhenUserAreBeingModified<EmailForUserModificationSender>();
});
services.AddTokenAuthentication(securityConfiguration);
services.AddAuthorizationForRegularUser();
services.AddPermissionBasedAuthorization();

services.AddControllers()
    .InjectSecurityControllers();

// pipeline
app.UseAuthentication();
app.UseAuthorization();
```

- `services.Configure<SecurityConfiguration>` is required: services and the claims transformer read
  `IOptions<SecurityConfiguration>`. The object passed to `AddTokenAuthentication` only configures the
  JWT bearer.
- With Keycloak, also call `services.Configure<KeycloakConfiguration>(configuration.GetSection(KeycloakConfiguration.Name))`
  and pass the bound object as the second argument of `AddTokenAuthentication`. See
  [authentication-and-authorization.md](authentication-and-authorization.md).
- The `AddAuthorizationFor*` call sets the `FallbackPolicy`, which is what requires authentication on
  every endpoint without authorization metadata. That is the secure default to rely on.
- `InjectSecurityServices` also registers `DefaultPolicyFollowsFallbackPolicy`, a post-configuration
  that copies the `FallbackPolicy` into `DefaultPolicy`. A bare `[Authorize]` therefore enforces the
  baseline (a temporary-role or `ExternalSystem` token gets 403 under `AddAuthorizationForRegularUser`).
  Remove bare `[Authorize]` attributes; `[Authorize(AuthenticationSchemes = ...)]` without `Roles` or
  `Policy` counts as bare too, so give it an explicit role or policy. Do not add a global
  "authenticated user" `AuthorizeFilter` either: it admits temporary tokens.
- `InjectSecurityControllers()` adds the library assembly as an MVC application part. It activates the
  concrete controllers `AuthenticationController`, `ExternalSystemAuthenticationController`,
  `KeycloakConfigurationController` and `MeController`. `ExternalSystemAuthenticationController` adds
  **anonymous** external-system logon and refresh endpoints (and the legacy aliases
  `/api/Authentication/LogonForExternalSystem` and `/RefreshForExternalSystem`) to every MVC host,
  whether or not it has external systems. A blank API key and the refresh of a removed or inactive system
  answer 401; an API key shared by several active systems answers 500 and logs an error with their ids. The abstract `Base*Controller` classes are only activated by
  a subclass in the application.
- Login, MFA and account recovery are limited in memory, per process (limits multiply by the number of
  replicas): after 5 failed logons in 15 minutes for a user name (compared on letters and digits only,
  accents and case folded), `Logon` slows that user name down: next attempt after 30 s, then 1, 2, 4 and
  at most 5 minutes between attempts; a success clears it and it ends 15 minutes after the last attempt.
  A user name that fails again within the following hour gets a single free attempt and resumes at the
  last interval. There is no hard lock, but a caller who keeps trying can keep that user from logging in,
  so alert on the slowdown warning and on the 10-failures-per-hour signal.
  `RecoverAccount` allows 2 requests per 10 minutes per user name or email (answered before the account
  lookup, so unknown accounts behave the same), `RecoverAccountValidation` 10 per 10 minutes, the MFA
  resend 2 per 10 minutes; beyond that they answer 429 with `Retry-After`. A code is deleted after 5 failed
  attempts, a user gets at most 10 failures per hour per code type, and at most 5 codes are issued per
  5 minutes. Recovery codes have 8 digits, MFA codes 6. Clients should handle 429; a browser client can
  read `Retry-After` only if the host's CORS policy exposes it (`WithExposedHeaders(HeaderNames.RetryAfter)`).
- `POST api/users/password` slows a user down after 5 wrong current passwords, with the same intervals as
  `Logon` (counter per user id, separate from logon); a success clears it.
- Protect a host's own code or recovery flow with the same limits: inject `AuthenticationRequestThrottle`
  (`TryStartAccountRecovery`, `TryValidateAccountRecovery`, `RecordFailedAccountRecoveryValidation`,
  `TryResendValidationCode`, the current-password methods) and `ValidationCodeAttemptLimiter`
  (`BeginAttempt`, `RecordSuccess`, `RecordNewCode`). They are the singletons the library endpoints use,
  so the budget is shared. When a `ThrottleDecision` is refused, call `Response.SetRetryAfter(decision)` and
  answer 429. The README section "Protecting your own flows" has an example.
- `UseLogonLockByClientAddress()` adds a 15-minute lock per user name and client address. Turn it on
  only when the API sees real client addresses: call `app.UseForwardedHeaders(...)` early, with
  `KnownIPNetworks` (`KnownNetworks` before .NET 10) or `KnownProxies` limited to the proxy and the right
  `ForwardLimit`, never let an internet-facing proxy trust a client-supplied `X-Forwarded-For`, and check
  in the ingress logs that clients do not all share one address. Behind an ingress that rewrites the
  source address, the lock would apply per user name and let anyone lock a user out; the library logs an
  error once when the lock is on and it sees an internal address with an `X-Forwarded-For` header.
- Do not add `MvcOptionsExtensions.AskForAuthorizationByDefault` to a new API. Under endpoint routing,
  MVC does not turn `[Authorize]` attributes into filters, so this global `RegularUser` filter always
  runs and is combined (AND) with each endpoint's own requirement: a Keycloak Administrator, or a
  token carrying only a temporary role (the MFA `validationCode` and `PasswordSetup` endpoints), is
  refused. This comes from reading the ASP.NET Core 10 source, not from a test. Hosts that use it, or that
  copied their own authenticated-only global filter, should replace it with a `FallbackPolicy` and
  check their endpoints with an integration test before and after the change.

## `InjectSecurityServices<TUser>` options

`TUser : User, new()`. Every option is optional.

| Option | Effect |
|---|---|
| `UseMultiFactorAuthentication()` | Turns on MFA; you register the sender and validator yourself |
| `UseMultiFactorAuthentication<TSender>()` | MFA with a code sender (`IAuthenticationValidationCodeSender<TUser>`); the library checks the stored code itself |
| `UseMultiFactorAuthentication<TSender, TValidator>()` | MFA with a sender and a validator (`IAuthenticationValidationCodeValidator<TUser>`) |
| `UseCurrentPasswordValidationOnPasswordChange()` | A password change through `POST api/users/password` requires the current password. It is the default, and it clears a transition date |
| `DisableCurrentPasswordValidationOnPasswordChange()` | Accepts a **missing** current password, with no end date (it clears a transition date); one that is sent is still checked. Setting the static property before `InjectSecurityServices` has no effect |
| `AllowMissingCurrentPasswordOnPasswordChangeUntil(date)` | Accepts a missing current password until `date`, then answers 400. For clients that cannot be upgraded at once. Between this and `DisableCurrentPasswordValidationOnPasswordChange()`, the last call wins |
| `DisableAuthenticationThrottling()` | Turns off the request limits (429 + `Retry-After`) on `Logon`, `RecoverAccount`, `RecoverAccountValidation`, the MFA code resend and the current-password check of `POST api/users/password`, including calls a host makes to the public throttle methods. The per-code limits, the issuance cap and the recovery-validation monitoring stay on |
| `DisableLogonThrottling()` | Turns off only the `Logon` slowdown and the optional client-address lock; the other request limits stay on |
| `UseLogonLockByClientAddress()` | Adds the 15-minute lock per user name and client address on `Logon`. Only for an API that sees real client addresses |
| `UseCustomAuthenticationScheme(scheme)` | Changes the `AuthorizationType` returned in `LoginResult` (default `Bearer`) and the second scheme of `apicertificatepolicy`. It changes no `AddAuthorizationFor*` policy |
| `SendEmailWhenUserAreBeingModified<T>()` | `IEmailForUserModificationSender` |
| `ManageDeviceWhenCreatingRegularUser<T>()` | `IDeviceManager` |
| `SetUserAdditionalInformationProvider<TUser, T>()` | Adds application claims to the token (`IUserAdditionalInformationProvider<TUser>`) |
| `SetCustomUserManagementService<TUser, TService, TImpl>()` | Replaces `IUserManagementService<TUser>`. `POST api/users/password` calls `ChangeOwnPasswordAsync` and `ChangePasswordFromRecoveryAsync`: override those, not the synchronous `ChangePassword` |
| `SetUserAuthenticationService<TService, TImpl>()` | Replaces `IUserAuthenticator` |
| `SetUserTokenRefresher<TService, TImpl>()` | Replaces `IUserTokenRefresher` |
| `SetCurrentUserService<TService, TImpl>()` | Replaces `ICurrentUserService` |

The MFA, current-password, throttling and scheme settings are **static** on `SecurityManagementOptions`. Each
`new SecurityManagementOptions()` (so each `InjectSecurityServices` call) turns MFA off, requires the
current password again (no transition date) and turns throttling back on. Call `InjectSecurityServices` once per process.

## Password flows

| Caller | Endpoint | Rule |
|---|---|---|
| Forced change after login (`UserPasswordSetup`) or account recovery (`UserRecovery`) | `POST api/Authentication/PasswordSetup` (MVC and Wolverine) | Only these two roles; a `RegularUser` gets 403. The token is single-use, consumed before the change (401 on replay or for an unknown or inactive user) |
| Logged-in user (`RegularUser`) | `POST api/users/password` of a `BaseUserManagementController` subclass | `currentPassword` required by default and always checked when sent (404 when wrong, 429 after 5 failures, slowed down like `Logon`); the target is the token's user |
| Recovery (`UserRecovery`) | `POST api/users/password` | No current password; single-use token |

- A blank new password answers 400 on both endpoints.
- Every change (both endpoints, recovery, an administrator reset through `UpdateUser`) removes the
  user's refresh tokens for every issuer before saving, so other sessions end when their access token
  expires. Only a `RegularUser` changing their own password keeps the current session.
- After a successful change, `IEmailForUserModificationSender.SendEmailForModifiedPassword` is called
  when a sender is registered and the user is active; a sender failure is logged and the change kept.
- Login always hashes the submitted password. Users flagged `PasswordMustBeResetAfterLogin` whose
  `Password` column still holds clear text can no longer log in: hash those rows before upgrading
  (README, "Breaking changes: login").
- Prefer the async service members (`ChangePasswordAsync`, `ChangeOwnPasswordAsync`,
  `ChangePasswordFromRecoveryAsync`); the synchronous ones block on the token revocation.
- `UserAuthenticator<TUser>` and `UserManagementService<TUser>` take an optional `ILogger<...>` of their own
  type. A subclass should take `ILogger<MySubclass>` and pass it to the base constructor: `ILogger<T>` is
  covariant, so it compiles, and Sonar S6672 stays quiet.

## Administrator user

`IAdministratorUserGenerator.EnsureAdminIsCreated()` creates the internal user `admin` when it is
missing, with a **password hardcoded in the library** and therefore known to anyone who reads its
source. The account is created with `PasswordMustBeResetAfterLogin = true`: its first login only gets
a `UserPasswordSetup` token, and the password must be changed through `PasswordSetup`. An `admin` that
already exists is left untouched, so an account seeded before this flag, or by the host's own
migrations, may still use the original password: check it. Prefer a local or test database, and
deactivate the account when it is not needed, before the API is reachable from a network. Resolve it
from a scope after the application is built, never through `services.BuildServiceProvider()` inside
`ConfigureServices` (that builds a second container).

```csharp
using (var scope = app.Services.CreateScope())
    scope.ServiceProvider.GetRequiredService<IAdministratorUserGenerator>().EnsureAdminIsCreated();
```

## Custom authentication source

To authenticate another kind of entity, subclass `BaseAuthenticationController` with your own
`IEntityAuthenticator` and `IEntityTokenRefresher`:

```csharp
[Route("api/[controller]"), ApiController]
public class DeviceAuthenticationController(
    IDeviceAuthenticator authenticator,
    IDeviceTokenRefresher tokenRefresher,
    ILogger<AuthenticationController> logger)
    : BaseAuthenticationController(authenticator, tokenRefresher, logger);
```

It inherits `Logon`, `Refresh`, `State`, `RecoverAccount`, `RecoverAccountValidation`,
`PasswordSetup` and the MFA `validationCode` routes.

An authenticator deriving from `BaseAuthenticator<TEntity, TEntityToken>` must implement two abstract
hooks around `ChangePasswordAsync`: `OnPasswordChangingAsync` runs before the new password is saved
(revoke the entity's sessions there, so a failure leaves the password unchanged) and
`OnPasswordChangedAsync` after it (notify the entity there). `UserAuthenticator<TUser>` already does
both for users. A class implementing `IEntityAuthenticator` directly must add
`Task<bool> ChangePasswordAsync(string newPassword, CancellationToken cancellationToken = default)`.

```csharp
public class DeviceAuthenticator(
    ICurrentUserService currentUserService,
    IAuthenticableEntityRepository<Device> repository,
    IAuthenticationMultiFactorHandler<Device> multiFactorHandler,
    IEntityTokenGenerator<DeviceToken> tokenGenerator,
    IOptions<SecurityConfiguration> configuration,
    IDeviceTokenStore tokens)
    : BaseAuthenticator<Device, DeviceToken>(currentUserService, repository, multiFactorHandler, tokenGenerator, configuration),
      IDeviceAuthenticator
{
    protected override Task OnPasswordChangingAsync(Device entity, CancellationToken cancellationToken)
        => tokens.RemoveAllAsync(entity.Id, cancellationToken);

    protected override Task OnPasswordChangedAsync(Device entity, CancellationToken cancellationToken)
        => Task.CompletedTask; // devices have no email address to notify
}
```

`Device`, `DeviceToken`, `IDeviceTokenStore` and `IDeviceAuthenticator` are host types. Every
`PasswordSetup` route consumes the caller's temporary token through the one registered
`IPasswordSetupTokenValidator`. The default, `PasswordSetupTokenValidator<TUser>`, looks the token up
among the users' tokens only, so another entity's token gets 401: a host serving another entity
registers a validator that handles both its tokens and the users'. With no validator registered at all,
the single-use check is skipped and a warning is logged once.
