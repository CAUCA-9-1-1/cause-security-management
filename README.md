# Cause.SecurityManagement

Add basic JWT authentication to an Asp.Net core project.

| Package | NuGet |
|---------|-------|
| `Cause.SecurityManagement.Core` | [![NuGet version](https://badge.fury.io/nu/Cause.SecurityManagement.Core.svg)](https://badge.fury.io/nu/Cause.SecurityManagement.Core) |
| `Cause.SecurityManagement` | [![NuGet version](https://badge.fury.io/nu/Cause.SecurityManagement.svg)](https://badge.fury.io/nu/Cause.SecurityManagement) |
| `Cause.SecurityManagement.Wolverine` | [![NuGet version](https://badge.fury.io/nu/Cause.SecurityManagement.Wolverine.svg)](https://badge.fury.io/nu/Cause.SecurityManagement.Wolverine) |

## Upgrading to 11.2

11.2 changes how credentials and sessions are stored and how they end. It reads the 11.1 formats and the new ones at all times, and it keeps writing the 11.1 formats until the host turns the new ones on. Nobody has to log out or change a password because of the upgrade, and a rollback stays possible. The compile breaks are listed under [Breaking changes in 11.2](#breaking-changes-in-112). The reasons for the stored formats and the rollout are in [docs/adr/records/2026-12-03-stored-secret-formats-and-upgrade-date.md](docs/adr/records/2026-12-03-stored-secret-formats-and-upgrade-date.md).

### What changes

- Once the new formats are written (see [Turn on the new stored formats](#turn-on-the-new-stored-formats)), new and changed passwords are stored with a salted slow hash (PBKDF2-SHA512, 210,000 iterations), and a password stored in the 11.1 format is replaced at its next login. A password in either format logs in.
- Once the new formats are written, refresh tokens, access tokens and external-system API keys are stored as `sha256:` followed by 64 lower-case hexadecimal characters. A value stored in clear keeps working and is converted when it is next used. A presented value that starts with `sha256:` is never accepted.
- `POST api/Authentication/Logout` ends the caller's session.
- A refresh is refused (401 `Token-Invalid`) when the user is inactive, must reset the password, lacks `RequiredPermissionForLogin`, or when the session is a temporary one.
- Deactivating a user ends all of the user's sessions, and the permission gate treats an inactive user as having no permission.
- The default access token lifetime is 15 minutes (it was 60).
- A new password must meet the password rules (13 characters, a digit, a lower-case letter, an upper-case letter, a special character). Existing passwords are never re-checked.
- Password hashing runs at most half the processor count at once. Past a 30-second wait, the login and password endpoints answer 503 (see [Busy password hashing](#busy-password-hashing)).
- At login, expired sessions are deleted only for the API's own `Issuer`, so APIs that share a database keep each other's sessions.
- `BaseExternalSystemManagementController` manages external systems and their keys.
- `AuthorizeOrAntiforgeryAttribute` decides before the action runs.
- The certificate issuer is compared with `StringComparison.Ordinal`.
- The data access, authentication and management APIs that do I/O are asynchronous and take a `CancellationToken`.

### Turn on the new stored formats

By default 11.2 writes the 11.1 formats, and it reads both formats at all times. A host writes the new formats from the date set in `WriteNewStoredSecretFormatsFrom`, in the `APIConfig` section, with `PackageName` and the token lifetimes:

```json
"APIConfig": {
  "Issuer": "https://my-api.example.com/",
  "PackageName": "My-Application-Name",
  "AccessTokenLifeTimeInMinutes": 15,
  "WriteNewStoredSecretFormatsFrom": "2027-02-15T05:00:00Z"
}
```

| `WriteNewStoredSecretFormatsFrom` | What 11.2 writes |
|---|---|
| Absent (the default) | The 11.1 formats |
| A past date | The new formats, from startup |
| A future date | The 11.1 formats until that date, then the new formats, with no restart |

| Value | 11.1 formats (the default) | New formats |
|---|---|---|
| Password | New and changed passwords use the 11.1 format (HMAC-SHA256 in hexadecimal). A login does not rewrite the stored value | New and changed passwords use PBKDF2. A login replaces an 11.1 hash, or a PBKDF2 hash with fewer iterations than configured |
| Session tokens | Stored in clear | Stored as hashes. A clear row is converted when it is used by a refresh |
| External-system API keys | A generated key is stored in clear. A login does not rewrite the stored key | A generated key is stored as a hash. A login replaces a clear key by its hash |

The value is read once, at startup. The date is compared with the server's UTC clock (`TimeProvider.System`). At startup, one Information line of the category `Cause.SecurityManagement.Core.Services.Secrets.StoredSecretFormatPolicy` says which formats are written, and from when.

Set the value only once every API that reads the same user, token or external-system tables runs 11.2 in production and is stable, and once you no longer plan to go back below 11.2. Before that, work through the [upgrade checklist](#upgrade-checklist), in particular the column widths and the host code that compares tokens or passwords itself. An API without the value keeps working next to one that has it, because 11.2 reads both formats.

Rollback:

- **Before the value is set or its date is reached:** a rolling update and a rollback to 11.1 are transparent, because 11.2 has written nothing that 11.1 cannot read.
- **After the new formats were written:** to stop writing them, remove the value and restart the API. 11.2 then writes the 11.1 formats again and still reads the values already converted. 11.2 without the value is always a safe rollback target, so no 11.1 patch is needed. Never go back below 11.2: 11.1 cannot read the new formats, so the users whose session rows were converted are logged out, the users whose password was converted cannot log in until their password is reset, and an external system whose key was converted cannot log in until a key in clear is stored for it.

### Ship the APIs that share tables together

11.1 cannot read the new formats. Every API that reads the same user table, token tables or external-system table must run 11.2 before any of them writes the new formats. Until then, a rolling update with 11.1 and 11.2 pods side by side is transparent, because 11.2 writes the 11.1 formats. An API left on 11.1 after the value is set would refuse the users and systems whose rows were converted.

### Check the column widths

The library's EF mappings declare 100 characters for `Password`, 100 for `RefreshToken`, 500 for `AccessToken` and 100 for `ApiKey`. A database created by scripts can have narrower columns. Before setting `WriteNewStoredSecretFormatsFrom`, check the real widths in each database:

| Column | Minimum for the new formats | Stored value |
|---|---|---|
| User `Password` | 84 | PBKDF2 hash in base64 |
| `RefreshToken` and `AccessToken` (user and external-system token tables) | 71 | `sha256:` and 64 hexadecimal characters |
| External-system `ApiKey` | 71 | `sha256:` and 64 hexadecimal characters |

The `AccessToken` columns must still hold the JWTs written in clear while the 11.1 formats are written. Trailing spaces of a stored value, such as the padding of a fixed-length column, are ignored.

### Hosts on MariaDB

The library's integration tests also run on MariaDB with a latin1 collation, which ignores case and trailing spaces. They cover the library's own repositories and endpoints only: a host on MariaDB still tests its own login, refresh, logout and external-system flows, and its own repositories, before production.

### Busy password hashing

Password hashes go through a gate: by default at most `max(1, Environment.ProcessorCount / 2)` run at once, and the others wait up to 30 seconds. Change both in the `InjectSecurityServices` options callback:

```cs
services.InjectSecurityServices<User>(options =>
{
    options.SetPasswordHashingConcurrency(2);
    options.SetPasswordHashingWaitLimit(TimeSpan.FromSeconds(20));
});
```

The gate is created by the first `InjectSecurityServices` call of a service collection: a later call does not change it. Past the wait limit, `IPasswordHashService` throws `PasswordHashingBusyException`, and these endpoints answer 503 with `Retry-After: 5`:

- MVC: `Logon`, `PasswordSetup`, `POST api/users/password` and the `UserEdition` save;
- Wolverine: `Logon` and `PasswordSetup`.

The attempt is not counted as a failed one. For `PasswordSetup`, and for a recovery through `POST api/users/password`, the single-use token is already consumed: the user restarts the flow. This only happens when the process stays saturated for the whole wait limit. A host that calls `IPasswordHashService` or the password services from its own endpoints handles `PasswordHashingBusyException` the same way.

### Hosts that hash or compare passwords themselves

`PasswordGenerator.EncodePassword` is obsolete: it still produces the 11.1 format and a value it produces still verifies, but new code must use `IPasswordHashService` (namespace `Cause.SecurityManagement.Core.Services.Passwords`, registered by `InjectSecurityServices`):

```cs
public class MyPasswordService(IPasswordHashService passwordHash)
{
    public Task<string> HashAsync(string password, CancellationToken cancellationToken)
        => passwordHash.HashAsync(password, cancellationToken);

    public async Task<bool> VerifyAsync(string storedHash, string provided, string userId, CancellationToken cancellationToken)
    {
        var result = await passwordHash.VerifyAsync(storedHash, provided, cancellationToken);
        if (result == PasswordVerificationResult.Failed)
            return false;

        if (result == PasswordVerificationResult.SuccessRehashNeeded)
            await ReplaceStoredHashAsync(userId, await passwordHash.HashAsync(provided, cancellationToken), cancellationToken);

        return true;
    }
}
```

`PasswordVerificationResult` is the one of `Microsoft.AspNetCore.Identity`. `VerifyAsync` reads the 11.1 format, the new format, ignores trailing spaces of the stored value, and never verifies an empty stored value. `SuccessRehashNeeded` means the stored value is valid but should be replaced: it is returned for an 11.1 hash once the new formats are written, and for a hash with fewer iterations than configured. `HashAsync` writes the format in effect at that time (see [Turn on the new stored formats](#turn-on-the-new-stored-formats)). Both go through the hashing gate and can throw `PasswordHashingBusyException` (see [Busy password hashing](#busy-password-hashing)). For an unknown user, call `VerifyAgainstDummyAsync` so that the work is the same as for a wrong password.

A host that checks a password by comparing the stored value with a hash it computes itself, for example a "validate password" endpoint that does `user.Password == new PasswordGenerator().EncodePassword(password, packageName)`, keeps working while the 11.1 formats are written, and refuses every user whose password was converted once the new formats are written. Replace the comparison with `IPasswordHashService.VerifyAsync` before setting `WriteNewStoredSecretFormatsFrom`: a result other than `Failed` means the password is right.

A host with its own repository of authenticable entities (a custom `IAuthenticableEntityRepository<T>`) must look the entity up by user name, with `GetActiveEntitiesByUserNameAsync`, and let the library verify the password.

### Hosts with their own token tables or repositories

The helpers behind the stored formats are public (namespace `Cause.SecurityManagement.Core.Services.Secrets`):

- `StoredSecret.Hash(value)` returns `sha256:` and the hash of the value. It throws on a blank value, or on one that already starts with `sha256:`.
- `StoredSecret.Matches(stored, presented)` compares in constant time. A hashed stored value matches the hash of the presented value; a clear stored value matches only the same clear value, case included. Trailing spaces of the stored value are ignored. An empty stored value, a blank presented value and a presented value that starts with `sha256:` never match.
- `query.WhereStoredSecretMatches(column, presented)` builds one query that finds a row stored in either format. Confirm each returned row in memory: `StoredSecret.Matches` is the strict rule. The library's own repositories accept a value stored in clear that the database matched, as 11.1 did, even when a MariaDB collation ignored a difference of case or trailing spaces, and log a Warning when the exact comparison disagrees. A hashed value must match exactly.
- `TokenReader.ThrowExceptionWhenTokenIsNotValid` now refuses a blank presented value, an empty stored value and a presented value that starts with `sha256:`, and compares in constant time. A host that stores its own tokens in clear (a device token table, for example) keeps working; hashing those tables is the host's choice, with `StoredSecret`.
- `IUserTokenGenerator` and `IEntityTokenGenerator<T>` still return the clear values to hand to the client. Once the new formats are written, `AuthenticableEntityTokenGenerator<T>` stores the hashed copy and returns a copy with the clear values.

A host repository that finds a session by comparing the refresh token with `==` breaks once the new formats are written. This applies to a custom `IEntityTokenRepository<T>` or `IAuthenticableEntityRepository<T>`, for example the occupant token repository of a citizen portal that runs `FirstOrDefault(t => t.IdOccupant == id && t.RefreshToken == refreshToken)`. The library stores the hash, the client presents the clear value, the row is never found again, and every refresh answers 401. Move these lookups to `WhereStoredSecretMatches` and `StoredSecret.Matches` before setting `WriteNewStoredSecretFormatsFrom`. To detect such a repository, the login reads the session back once through `GetTokenAsync` after storing it; when the row cannot be found, an Error is logged with the entity id and the repository type, and the login continues.

### Seeding or scripting an external-system key

Hash a key with `StoredSecret.Hash(key)`, or compute the stored form in SQL. The result is `sha256:` followed by 64 lower-case hexadecimal characters:

```sql
-- PostgreSQL (sha256() is built in from PostgreSQL 11)
SELECT 'sha256:' || encode(sha256(convert_to('the-key', 'UTF8')), 'hex');

-- MariaDB (SHA2 returns lower-case hexadecimal)
SELECT CONCAT('sha256:', SHA2('the-key', 256));
```

With MariaDB, the connection and the column must use a UTF-8 character set when the key has non-ASCII characters, otherwise the hash is not the one the library computes. A clear key inserted by hand keeps working, and is replaced by its hash at its next login once the new formats are written. A seeder that looks its own key up with `ApiKey == "the-key"` no longer finds it after that login and inserts it again; two active systems with the same key then make that login answer 500. Look a seeded system up by name, or with `WhereStoredSecretMatches`. If replacing a clear key by its hash fails, a Warning is logged and the login continues with the key as is. A key shorter than 32 random bytes is easy to guess: generate keys with a cryptographic random generator, or with the management endpoints below.

### Password rules

A new password set through the library (password setup, change, recovery, user edition by an administrator) must meet these rules, which are those of the Cauca password selection field:

- at least 13 characters (UTF-16 length);
- an ASCII digit;
- an ASCII lower-case letter and an ASCII upper-case letter;
- a special character from ``!@#$%^&*()_+-=[]{};':"\|,.<>/?``.

Change them in the `InjectSecurityServices` options callback:

```cs
services.InjectSecurityServices<User>(options =>
{
    options.ConfigurePasswordRules(rules =>
    {
        rules.MinimumLength = 16;
        rules.RequireSpecialCharacter = false;
    });
    // or: options.DisablePasswordRules();
});
```

`PasswordRuleOptions` also has `RequireDigit`, `RequireLowercase`, `RequireUppercase` and `SpecialCharacters`. Existing passwords are never re-checked. When a rule is not met the endpoint answers 400 with a `ValidationProblemDetails` whose values are translation keys, one per unmet rule: `password.minimumLength`, `password.digit`, `password.lowercase`, `password.uppercase`, `password.specialCharacter`.

| Endpoint | Error key |
|---|---|
| `POST api/Authentication/PasswordSetup` | `NewPassword` |
| `POST api/users/password` | `Password` |
| `POST UserEdition` | `Login.Password`, merged with the FluentValidation errors |

The check runs before a token is consumed or a current-password attempt is counted. The services throw `PasswordRulesNotMetException` (`ChangePasswordAsync`, `ChangeOwnPasswordAsync`, `ChangePasswordFromRecoveryAsync`, `UpdatePasswordAsync`, `UpdateUserAsync`, `BaseAuthenticator.ChangePasswordAsync`) before writing anything, so a host that calls them directly must handle it, or call `IPasswordRuleValidator.GetUnmetRules(password)` first; otherwise its endpoint answers 500. The `UserEdition` save checks the rules before it calls the host's `WriteForEditionAsync`. The controllers resolve the validator from `RequestServices`: a host that builds its own service collection without `InjectSecurityServices` gets an `InvalidOperationException` on these endpoints. A front end with weaker checks gets the 400 until it is updated.

### Logout

`POST api/Authentication/Logout` (MVC; no Wolverine endpoint) is open to the `RegularUser`, `UserLoginWithMultiFactor`, `UserPasswordSetup` and `UserRecovery` roles. It deletes the session whose access token is the bearer token of the request, and answers 204, also when no session matched. The body is optional: `{ "refreshToken": "…" }`. Send it: after another tab refreshed the access token, the bearer alone no longer matches the stored session. The access token stays valid until it expires (15 minutes by default); the refresh token of the ended session can no longer be used. Logout and deactivation take effect at the next refresh, not at the next request.

### Refresh

`POST api/Authentication/Refresh` keeps its request and response, and the refresh token does not change during a session. It now answers 401 with the `Token-Invalid` header when the user is inactive, must reset the password, lacks `RequiredPermissionForLogin`, or when the stored session is a temporary one. A host's `CanRefreshToken` override now runs after these checks and can only add refusals. A refresh whose session row is deleted while it runs answers 401, not 500. `POST api/Authentication/State` answers `false` for a blank refresh token or one that starts with `sha256:`.

### Access token lifetime

The default access token lifetime is 15 minutes (it was 60). The refresh token lifetime stays 9 hours, and `RefreshTokenCanExpire = false` is still supported. A client that relies on the default refreshes four times more often. To keep another value, set `AccessTokenLifeTimeInMinutes` in the `APIConfig` section. Check that every client refreshes its access token when it gets a 401. Expired token rows of an entity are deleted at its login, only when `RefreshTokenCanExpire` is `true`, and only the rows of the API's own `Issuer`: rows of another API that shares the database, and rows with no issuer, are kept. External-system session rows record their issuer from 11.2 on; older ones have none and are not deleted by the library.

### Rate limiting at the ingress

A login now costs one PBKDF2 computation, about 80 ms of one core on the reference machine (see below). The library's per-user slowdown limits the attempts for one user name; it does not limit requests with many different user names, and each of them costs a computation. An internet-facing host should also limit `POST api/Authentication/Logon` per client address at the ingress. With nginx, for example (illustrative values, tune them to your traffic):

```nginx
limit_req_zone $binary_remote_addr zone=logon:10m rate=5r/s;

location = /api/Authentication/Logon {
    limit_req zone=logon burst=10 nodelay;
    limit_req_status 429;
    proxy_pass http://api;
}
```

This only works when the ingress sees the real client addresses.

### Certificates

`CertificateIssuers` is matched against the end of the `ssl-client-issuer-dn` header with `StringComparison.Ordinal`: a configured issuer that differs by case from the one the ingress sends no longer matches. The headers are set by the reverse proxy, and the API trusts them. Every ingress that reaches an API with certificate authentication must either set the `ssl-client-*` headers itself (with `auth-tls`, for example) or blank them, so that a client cannot send its own. The pods must not be reachable around the ingress: restrict them with a network policy.

### Antiforgery

`AuthorizeOrAntiforgeryAttribute` is now a real asynchronous action filter: the action never runs before the decision, an exception is no longer lost, and a refusal (401) is logged through `ILogger` at Information level. The order is: the development environment, then a request from the mobile client (header), then an authenticated session, then the antiforgery token. A request that passed only because the previous filter was not awaited is now refused. A subclass that overrode `OnActionExecuting` must move to `OnActionExecutionAsync`. The filter is not access control: it does not check roles or permissions. Protect an anonymous endpoint with the [request limits](#breaking-changes-request-limits-and-validation-codes).

### Performance

Measured over HTTP (TestServer and PostgreSQL in a container), 20 warm-up calls and 200 measured calls, net10.0 Release, on a development machine. Allocations are process-wide (client and server) and only good for comparison. The harness is `Integration.Tests/Performance/SessionLatencyMeasurements.cs`.

| Operation | 11.1.1: median / p95 / max (ms), allocations per call | 11.2: median / p95 / max (ms), allocations per call |
|---|---|---|
| `Logon` | 3.96 / 4.76 / 16.09, 142.0 KiB | 81.82 / 88.19 / 94.08, 147.7 KiB |
| `Refresh` | 3.58 / 4.11 / 7.70, 139.4 KiB | 1.91 / 2.83 / 3.45, 142.7 KiB |
| Permission-gated `GET` | 3.81 / 6.61 / 13.44, 128.5 KiB | 2.09 / 2.64 / 5.13, 129.0 KiB |

The login cost is the PBKDF2 computation. Hashing a token costs about 1 µs. The test host sets no `RequiredPermissionForLogin`; when a host sets one, a refresh adds one permission query. The only new in-memory store is the cache of the dummy hash used for unknown users, one entry per iteration count.

### Breaking changes in 11.2

Unless said otherwise, a new `CancellationToken` is the last parameter and defaults to `default`; in protected members and in Wolverine handlers it has no default.

#### Repositories
- `IUnitOfWorkRepository` is new, with `Task SaveChangesAsync(CancellationToken)`. It is the base of `IAuthenticableEntityRepository<T>` and `IEntityTokenRepository<T>`.
- `IAuthenticableEntityRepository<T>` is no longer covariant (`out` removed). `GetEntityById` → `GetEntityByIdAsync`, `GetEntityByUsername` → `GetEntityByUsernameAsync`, `HasToken` → `HasTokenAsync`, `SaveChanges` removed (use `SaveChangesAsync`). `GetEntity(userName, password)` is replaced by `GetActiveEntitiesByUserNameAsync(userName, ct)`, which returns an `IReadOnlyList<T>`, and the password is verified by the library. New: `UpdatePasswordHashAsync(entityId, currentStoredHash, newHash, ct)`, a conditional update that returns a `bool`. A custom repository must implement the new members and the renamed ones.
- `IEntityTokenRepository<T>`: `GetToken` → `GetTokenAsync`, `AddToken` → `AddTokenAsync`; `RemoveExistingTokenAsync` and `SaveChangesAsync` take a `CancellationToken`. New: `RemoveExpiredTokensAsync(entityId, issuer, now, ct)`, which deletes only the rows of that issuer (none for a blank issuer, never rows with no issuer), and `RemoveSessionAsync(entityId, presentedAccessToken, presentedRefreshToken, ct)`. Stored values may be hashes: look rows up with `WhereStoredSecretMatches` and confirm them with `StoredSecret.Matches` (see [Hosts with their own token tables or repositories](#hosts-with-their-own-token-tables-or-repositories)).
- `IUserRepository<TUser>` and `UserRepository<TUser>`: `GetPassword` → `GetPasswordAsync`, `UserNameAlreadyUsed` → `UserNameAlreadyUsedAsync`, `EmailIsAlreadyInUse` → `EmailIsAlreadyInUseAsync`, `Get` → `GetAsync`, `Any` → `AnyAsync`; the synchronous `SaveChanges` is removed. Both constructors take an optional `ILogger<UserRepository<TUser>>` last.
- `IExternalSystemRepository` and `ExternalSystemRepository<TUser>`: `GetById` → `GetByIdAsync`, `GetByApiKey` → `GetByApiKeyAsync`, `GetByCertificateSubject` → `GetByCertificateSubjectAsync`, `GetCurrentToken` → `GetCurrentTokenAsync`, `AddToken` → `AddTokenAsync`; `SaveChanges` is removed. New: `RemoveExpiredTokensAsync(systemId, issuer, now, ct)`, with the same issuer rule, `RemoveAllTokensAsync(systemId, ct)`, `UpdateApiKeyAsync(id, currentStoredKey, newStoredKey, ct)`, `ApiKeyStillMatchesAsync(id, presentedKey, ct)` and `RemoveTokenAsync(tokenId, ct)`. `GetByApiKeyAsync` and `GetCurrentTokenAsync` read both formats. A host that implements the interface must add the new members. `ExternalSystemRepository<TUser>` takes an optional `ILogger<ExternalSystemRepository<TUser>>` last.
- `UserPermissionRepository.GetForUserAsync`, `GroupPermissionRepository.GetForUserAsync` and the synchronous `GetForUser` return nothing for an inactive user, in the same statement. A host with its own permission repository must add the `IsActive` filter, otherwise the gate keeps admitting an inactive user until their access token expires.
- `IUserPermissionRepository.GetAssignedToUser(userId)` is new and not breaking: it has a default implementation that returns `GetForUser`. `UserPermissionRepository` implements it without the `IsActive` filter, and `UserManagementService.UpdateUserPermission` uses it to reconcile the permissions of a user who is saved while inactive or being reactivated. A host with its own permission repository that filters inactive users in `GetForUser` should override it to return every permission given directly to the user.

#### Services
- `IUserManagementService<TUser>` and `UserManagementService<TUser>`: `GetUser` → `GetUserAsync`, `UpdateUser` → `UpdateUserAsync`, `UserNameAlreadyUsed` → `UserNameAlreadyUsedAsync`, `EmailIsAlreadyInUse` → `EmailIsAlreadyInUseAsync`, `DeactivateUser` → `DeactivateUserAsync`. The synchronous `ChangePassword` and `ChangePasswordFromRecovery` are removed: use `ChangePasswordAsync`, `ChangeOwnPasswordAsync` and `ChangePasswordFromRecoveryAsync`. On the class, the public virtual `UpdatePassword` → `UpdatePasswordAsync`. Overrides of the old names must be renamed and made asynchronous.
- `IAdministratorUserGenerator.EnsureAdminIsCreated` → `EnsureAdminIsCreatedAsync`.
- `IExternalSystemAuthenticationService`: `Login` → `LoginAsync`, and `RefreshAccessTokenAsync` takes a `CancellationToken`. `LoginAsync` returns a copy of the stored session, not the stored row.
- `IExternalSystemManagementService`, `ExternalSystemManagementService<TUser>`, `ExternalSystemKeyOutcome`, `ExternalSystemKeyResult`, `ExternalSystemCreationDtoValidator`, `ExternalSystemDto`, `ExternalSystemCreationDto` and `ExternalSystemKeyDto` are new (see [External-system management controller](#external-system-management-controller)).
- New: `StoredSecret`, `StoredSecretQueryableExtensions.WhereStoredSecretMatches`, `IStoredSecretFormatPolicy`, `IPasswordHashService`, `IPasswordRuleValidator`, `PasswordRuleOptions`, `PasswordRule`, `PasswordRulesNotMetException`, `PasswordRuleTranslationKeys`, `PasswordRuleValidatorExtensions.EnsurePasswordMeetsRules` and `PasswordHashingBusyException`. `InjectSecurityServices` registers them, together with `TimeProvider.System`, when they are not registered yet.
- `PasswordGenerator` is `[Obsolete]`: it still works and produces the 11.1 format. Move to `IPasswordHashService`.

#### Authenticators, refreshers and token generators
- `IEntityAuthenticator`, `IUserAuthenticator` and `BaseAuthenticator`: `LoginAsync`, `GenerateRecoveryTokenAsync`, `ValidateMultiFactorCodeAsync`, `SendNewCodeAsync`, `RecoverAccountAsync` and `ValidateAccountRecoveryAsync` take a `CancellationToken`; `IsLoggedIn` → `IsLoggedInAsync`; the synchronous `ChangePassword(string)` is removed (use `ChangePasswordAsync`).
- `BaseAuthenticator` protected members: `GenerateTokenIfEntityCanLogInAsync` takes a `CancellationToken`; `GetEntity(Guid)` → `GetEntityAsync(Guid, ct)`; `GetEntity(string, string)` → `GetEntityAsync(string, string, ct)`; `CanLogIn` → `CanLogInAsync`; `HasRequiredPermissionToLogIn` → `HasRequiredPermissionToLogInAsync`. A subclass that overrides one must follow.
- `IEntityTokenRefresher`, `IUserTokenRefresher` and `BaseEntityTokenRefresher`: `GetNewAccessTokenAsync` takes a `CancellationToken`. New: `EndSessionAsync(entityId, presentedAccessToken, presentedRefreshToken, ct)` on `IEntityTokenRefresher`, and `protected virtual HasRequiredPermissionForLoginAsync` on `BaseEntityTokenRefresher` (returns `true`). A custom `IEntityTokenRefresher` must implement `EndSessionAsync`.
- `CanRefreshToken` keeps its signature and now runs after the library's own checks (inactive user, password to reset, temporary session, login permission). An override can only add refusals.
- `IEntityTokenGenerator<T>`, `IUserTokenGenerator`, `AuthenticableEntityTokenGenerator<T>` and `UserTokenGenerator<TUser>`: `GenerateEntityTokenAsync` and `GenerateUserTokenAsync` take a `CancellationToken`. The stored values are hashes once the new formats are written; the returned copy carries the clear values. After storing a session, `AuthenticableEntityTokenGenerator<T>` reads it back once and logs an Error when the repository cannot find it.
- `TokenGenerator.DefaultAccessTokenLifetimeInMinutes` is 15 (it was 60).
- `TokenReader.ThrowExceptionWhenTokenIsNotValid` refuses blank, empty-stored and `sha256:` values, and compares in constant time.
- `CertificateValidator` compares the issuer suffix with `StringComparison.Ordinal`.
- `AuthorizeOrAntiforgeryAttribute` overrides `OnActionExecutionAsync` and no longer `OnActionExecuting`.

#### Constructors
A subclass that calls one of these must pass the new parameters, in this order.
- `BaseAuthenticator<TEntity, TEntityToken>(ICurrentUserService, IAuthenticableEntityRepository<TEntity>, IAuthenticationMultiFactorHandler<TEntity>, IEntityTokenGenerator<TEntityToken>, IPasswordHashService, IPasswordRuleValidator, ILogger logger = null)`. It no longer takes `IOptions<SecurityConfiguration>`.
- `UserAuthenticator<TUser>` takes `IPasswordHashService` and `IPasswordRuleValidator` after `IOptions<SecurityConfiguration>`, before the optional parameters.
- `UserManagementService<TUser>` takes `IPasswordHashService` and `IPasswordRuleValidator` after `IUserPermissionService`.
- `AdministratorUserGenerator<TUser>(ISecurityContext<TUser>, IPasswordHashService)`.
- `BaseEntityTokenRefresher<TEntity, TEntityToken>` takes `IStoredSecretFormatPolicy` after `IOptions<SecurityConfiguration>`, before the optional `IDeviceManager`.
- `UserTokenRefresher<TUser>`: `(IUserRepository<TUser>, ITokenGenerator, ITokenReader, IOptions<SecurityConfiguration>, IUserPermissionService, IStoredSecretFormatPolicy, IDeviceManager = null)`. Its `HasRequiredPermissionForLoginAsync` is sealed. A subclass, such as a mobile host's, must pass the two new services.
- `AuthenticableEntityTokenGenerator<T>` and `UserTokenGenerator<TUser>` take `IStoredSecretFormatPolicy` before the optional `IDeviceManager`, and an optional logger after it (`ILogger` and `ILogger<UserTokenGenerator<TUser>>`).
- `ExternalSystemAuthenticationService(IExternalSystemRepository, ITokenReader, ITokenGenerator, IStoredSecretFormatPolicy, IOptions<SecurityConfiguration>, ILogger logger = null)`.
- `StoredSecretFormatPolicy(TimeProvider, IOptions<SecurityConfiguration>, ILogger<StoredSecretFormatPolicy> logger = null)`.
- `UserRepository<TUser>` and `ExternalSystemRepository<TUser>` take an optional logger last (see [Repositories](#repositories)).
- `InvalidTokenUserException(token, refreshToken, userId, Exception innerException)` is a new overload.

#### Controllers and endpoints
- New `POST api/Authentication/Logout` on `BaseAuthenticationController`, with the `LogoutRequest` body (see [Logout](#logout)).
- `BaseAuthenticationController.GetAuthenticationState` returns `Task<bool>`. `ExternalSystemAuthenticationController.Logon` returns `Task<ActionResult<LoginResult>>`. Routes, attributes and status codes are unchanged.
- `BaseUserManagementController`: `DeleteUser`, `ChangePassword`, `UserNameAlreadyExist` and `EmailIsAlreadyInUse` return `Task<ActionResult>`. An override of one of them must change its signature and `await` its work.
- New 400 on `PasswordSetup`, `POST api/users/password` and `POST UserEdition` when a new password breaks the rules (see [Password rules](#password-rules)).
- New 401 `Token-Invalid` cases on `Refresh` (see [Refresh](#refresh)).
- New 503 with `Retry-After` on `Logon`, `PasswordSetup`, `POST api/users/password` and the `UserEdition` save when password hashing stays busy (see [Busy password hashing](#busy-password-hashing)).
- New abstract `BaseExternalSystemManagementController` (route `ExternalSystemManagement`).

#### Wolverine
Routes are unchanged. Each handler takes a `CancellationToken` without a default.
- `GetAuthenticationStateEndpoint.Handle` → `HandleAsync`.
- `ExternalSystemLogonEndpoint.Handle` → `HandleAsync`, and `HandleLegacy` → `HandleLegacyAsync`.
- `SetPasswordEndpoint.HandleAsync` takes an `IPasswordRuleValidator` parameter, injected by Wolverine, and answers the 400 described above.
- Every other handler (logon, recovery, validation code, refresh, sagas) takes a `CancellationToken`.
- `Logon` and `PasswordSetup` answer 503 with `Retry-After` when password hashing stays busy.
- There is no logout and no external-system management endpoint in the Wolverine package.

#### Options
- New in `SecurityManagementOptions`: `ConfigurePasswordRules(Action<PasswordRuleOptions>)`, `DisablePasswordRules()`, `SetPasswordHashingConcurrency(int)` and `SetPasswordHashingWaitLimit(TimeSpan)`.
- New in `SecurityConfiguration`: `WriteNewStoredSecretFormatsFrom` (`DateTimeOffset?`, see [Turn on the new stored formats](#turn-on-the-new-stored-formats)).

#### Behaviour
- A login looks the user up by exact user name among the active users and verifies the password in memory against each candidate. An unknown user costs the same hash work as a wrong password. A stored empty password never verifies.
- The login permission check goes through `IUserPermissionService.HasPermissionAsync`, the same path as the permission gate. A host-supplied service that does not override it falls back to its synchronous `HasPermission`.
- `DeactivateUserAsync`, and `UpdateUserAsync` with `IsActive = false`, delete all of the user's token rows after the save.
- At login, the expired token rows of the entity are deleted (users and external systems), only when `RefreshTokenCanExpire` is `true`, and only for the API's own `Issuer`. External-system session rows now record the issuer.
- 11.2 writes the 11.1 formats until `WriteNewStoredSecretFormatsFrom` is set and reached, and reads both formats at all times.
- A value stored in clear that the database matched is accepted, as in 11.1, with a Warning when the exact comparison disagrees (MariaDB case or trailing spaces). A hashed value must match exactly. `TokenReader` stays strict.
- When replacing an external-system key by its hash fails, a Warning is logged and the login continues.
- Password hashing waits at most 30 seconds by default for a free slot, then throws `PasswordHashingBusyException`.
- A login that races a key change or a deactivation of an external system fails and leaves no session.
- Two logins of the same user in the same second, with no device manager, produce identical access tokens (as in 11.1, there is no `jti` claim), so a logout by bearer token removes both sessions.

### Upgrade checklist

Upgrade, with `WriteNewStoredSecretFormatsFrom` left out:

1. Fix the compile breaks listed above, starting with custom repositories, authenticators, token refreshers and overrides of `UpdateUser`, `EnsureAdminIsCreated` and the user management actions.
2. Replace host code that uses `PasswordGenerator` with `IPasswordHashService`, including code that compares a stored password with a hash it computes (`VerifyAsync`).
3. Move every host repository that compares refresh tokens with `==` to `WhereStoredSecretMatches` and `StoredSecret.Matches`.
4. Handle `PasswordRulesNotMetException` and `PasswordHashingBusyException` where the host calls the password services itself.
5. Check that clients and front ends meet the password rules, and handle the new 400 and the 503.
6. Check clients that depend on a 60-minute access token: each must refresh on a 401.
7. Add the ingress rate limit, and check the `ssl-client-*` headers at every ingress.
8. On MariaDB, test the host's own login, refresh, logout and external-system flows.
9. Add `BaseExternalSystemManagementController` where external systems are managed by people, and call `POST api/Authentication/Logout` from clients that have a sign-out action.
10. Deploy every API that shares the user, token or external-system tables. A rollback to 11.1 is still transparent.

Then, once every one of these APIs runs 11.2 stably:

11. Check the real column widths: at least 84 for the password, 71 for the refresh and access tokens, 71 for the API key (see [Check the column widths](#check-the-column-widths)).
12. Set `WriteNewStoredSecretFormatsFrom` and check the startup line. From then on, roll back by removing the value and restarting, never below 11.2.
13. Watch the logs for the Error of a token repository that cannot find the session it just stored.

# Usage
### appsettings.json
Some configuration needs to be added:
```json
 "APIConfig": {
      "Issuer": "http://www.somewebsite.com/",
      "PackageName": "My-Application-Name",
      "SecretKey": "MySuperSecretEncodingKey",
      "CertificateIssuers": [],
      "MinimalVersion": "1.0.0",
  },
  "KeycloakConfig": {
      "Url": "https://keycloak.example.com",
      "Realm": "my-realm",
      "ClientId": "my-client",
      "ClientSecret": "my-secret"
  }
```
You can change any of of these values to anything you want.  

Three more settings can also be added in the APIConfig section when needed and have these default values: 
- "AccessTokenLifeTimeInMinutes": 15 (60 before 11.2)
- "RefreshTokenLifeTimeInMinutes": 540 (9 hours)
- "RefreshTokenCanExpire": true

You can also specify a permission to allow a user to login:
- "RequiredPermissionForLogin": "permissionName".
- "RequiredPermissionForAllGroupsAccess": "permissionName". Holders of this permission count as having access to every group (`IUserGroupPermissionService`, used by `UserManagementService.UpdateUserGroup`); without it, only groups flagged `AssignableByAllUsers` are accessible. An empty value grants all-groups access to nobody, so configure it in every environment that relies on it. `GroupManagement` does not read this setting; it relies on the hooks of `BaseGroupManagementController`.

- "WriteNewStoredSecretFormatsFrom": "2027-02-15T05:00:00Z". Absent by default: the 11.1 formats of stored passwords, session tokens and API keys are written. See [Turn on the new stored formats](#turn-on-the-new-stored-formats) before setting it.


### Models
You need to have a `User` model that inherits from `SecurityManagement.Models.User`.  You can add whatever you need to your model.

Your 'User' mapping needs to inherit from `UserMapping<T>`.  You can override `Map(EntityTypeBuilder<T> model)` to do your mapping. 

### DbContext
Your DbContext needs to inherits from `BaseSecurityContext<T>`

In OnModelCreating, you need to add the Security Management's mapping like this: 
```cs
protected override void OnModelCreating(ModelBuilder modelBuilder)
{
    AddSecurityManagementMappings(modelBuilder);
    (...)
}
```

### Data Service
Your UserService should inherit from `UserManagementService<T>`

### Users management controller
You may want to add users management feature to you application, so you will need to create a controller that inherits from the BaseUserManagementController.  This is one example :
```cs
[Route("api/[Controller]"), ApiController]
public class UserManagementController(IUserManagementService<User> managementService)
    : BaseUserManagementController<IUserManagementService<User>, User>(managementService)
{
    protected override bool CanDeactivateUser(Guid userId)
    {
        return /* the caller may act on this user, for example through your own scope rule */;
    }
}
```

`CanDeactivateUser` is abstract: `DeleteUser` answers 403 without calling the service when it returns `false`. A host with no scope rule returns `true` explicitly.

You can add whatever features you need to this file to the basic one that comes with it.

#### Breaking changes
These actions were removed from `BaseUserManagementController` in favour of the DTO-based management controllers. By default the routes were under `api/users`; if your subclass declares its own `[Route]`, as the example above does, they are the equivalent ones under it.

| Removed action | Route | Replacement |
|----------------|-------|-------------|
| `GetUsers` | `GET` on the controller route | `BaseUserListController` (OData `UserList` feed) |
| `GetUser` | `GET {userId}` | `BaseUserEditionController` (`GET UserEdition/{userId}`); your `ReadForEditionAsync` must leave `Login.Password` empty |
| `SaveUser` | `POST` on the controller route | `BaseUserEditionController` (`POST UserEdition`), which also sets a password for another user |
| `GetGroups` | `GET {userId}/groups` | `BaseUserEditionController` (`GET UserEdition/{userId}`, `GroupIds`) |
| `AddGroup`, `RemoveGroup` | `POST group`, `DELETE groups/{userGroupId}` | `BaseUserEditionController` (`POST UserEdition`, `GroupIds`) |
| `SavePermission`, `RemovePermission` | `POST permission`, `DELETE permissions/{userPermissionId}` | No direct replacement; grant permissions through groups (`Management.BaseGroupManagementController`, `POST GroupManagement`) |
| `GetPermissionsForUser` | `GET {userId}/permissions` | `BaseUserPermissionDetailsController` (`GET UserPermissionDetails/user/{userId}`) |

The replacement controllers are only as protected as the host makes them: gate `BaseUserEditionController` and `Management.BaseGroupManagementController` with a permission attribute (`[UserWithPermission(...)]` or `[AdministratorOrUserWithPermission(...)]`), not just the authenticated role. To search users or read the current user, use `BaseUserSearchController` (`POST UserSearch`) and `MeController` (`GET api/Me`).

Other changes:
- `DeleteUser` now requires your subclass to implement `CanDeactivateUser(Guid userId)`, see the example above.
- `POST password` always changes the password of the user identified by the caller's token. The `id` sent in the body is ignored.
- The current password is now required by default: clients must send `currentPassword`, otherwise the action answers 400. Callers authenticated with the `UserRecovery` role (account recovery flows) are exempt. A `currentPassword` that is sent is always compared with the stored one, in constant time, whatever the options below; a wrong value answers 404 and counts toward the limit on wrong current passwords (see [request limits](#breaking-changes-request-limits-and-validation-codes)). A host with its own `IUserManagementService<TUser>` implementation must also compare a `currentPassword` that is sent, whatever `ValidateCurrentPasswordOnPasswordChange` says: that flag only decides whether a missing value is accepted. For a wrong current password, return `false` and never throw: an exception gives back the reserved attempt, so the failure is not counted toward the limit.
- A host whose clients do not send the current password yet can accept a missing value in the `InjectSecurityServices` options callback:
  - `options.AllowMissingCurrentPasswordOnPasswordChangeUntil(new DateTimeOffset(2027, 3, 1, 0, 0, 0, TimeSpan.Zero))` accepts it until that time, then answers 400. The time is read from `TimeProvider.System` (the server's UTC clock), not from a `TimeProvider` registered in the container. Use it for a transition while clients are updated.
  - `options.DisableCurrentPasswordValidationOnPasswordChange()` accepts it with no end date. Since 11.1.1 it no longer skips the check of a current password that is sent.
  - `options.UseCurrentPasswordValidationOnPasswordChange()` restores the default and cancels both.

  These three calls replace each other: the last one wins. `AllowMissingCurrentPasswordOnPasswordChangeUntil` after `DisableCurrentPasswordValidationOnPasswordChange` refuses a missing value after the date, and `DisableCurrentPasswordValidationOnPasswordChange` after the date accepts it with no end date.

  `ValidateCurrentPasswordOnPasswordChange` and `MissingCurrentPasswordAcceptedUntil` of `SecurityManagementOptions` reflect these choices; `MissingCurrentPasswordAcceptedUntil` is read-only. Setting `ValidateCurrentPasswordOnPasswordChange` directly before `InjectSecurityServices` has no effect, because the options constructor resets it to `true` and the date to `null`; use the calls above in the options callback.
- `IUserManagementService<TUser>` has a `ChangePasswordFromRecoveryAsync(Guid userId, string newPassword, CancellationToken)` member (the synchronous `ChangePasswordFromRecovery` of 11.1 was removed in 11.2), implemented by `UserManagementService<TUser>`. `ChangePasswordAsync` returns `false` rather than throwing when `currentPassword` is wrong, or empty and not accepted.

Migration notes:
- In 10.x, a subclass of `BaseUserManagementController` published every public action it inherited as an endpoint, even when the subclass did not declare it. Before upgrading, list the routes your subclass exposed in 10.x (for example from its Swagger document), check which ones your clients call, and move those clients to the replacements in the table above.
- If your controller subclass declares one of the removed actions, whether `override` or `new`, remove the whole method. An `override` no longer compiles (`CS0115`), but a `new` method only raises warning `CS0109` and would still publish a public action. A host that still needs a create endpoint declares its own `[HttpPost]` action, with its own authorization check.
- An override of `DeleteUser` that does not call `base` skips `CanDeactivateUser`. Move your existing scope check into `CanDeactivateUser` and remove the override, or call `base`. Never implement the hook as an unconditional `true` just to compile.
- An override of the `ChangePassword` action must not read `userPassword.Id`; the target user comes from the token. Host unit tests that call the action directly need a `ControllerContext` whose `HttpContext.RequestServices` provides `ICurrentUserService`, and should register their own `AuthenticationRequestThrottle` there, otherwise the tests share the process-wide instance and its counters. Outside tests, never register `AuthenticationRequestThrottle` or `ValidationCodeAttemptLimiter` yourself: `InjectSecurityServices<TUser>` registers them as singletons only when they are not registered yet, so a scoped or transient registration made first would give each request new, empty counters and remove every limit.
- `UserManagementService<TUser>.GetActiveUsers()` (through `UserRepository<TUser>.GetActiveUsers()`) no longer loads `Groups` and `Permissions`. The repository method is not virtual and the service's repository is a primary-constructor parameter a subclass cannot reach, so to get the navigations back, override `GetActiveUsers()` in your service and query through your own context:
  ```cs
  public class MyUserManagementService(/* base dependencies, */ MyDbContext context)
      : UserManagementService<MyUser>(/* base dependencies */)
  {
      public override List<MyUser> GetActiveUsers()
      {
          return context.Users
              .Where(user => user.IsActive)
              .Include(user => user.Groups)
              .Include(user => user.Permissions)
              .ToList();
      }
  }
  ```
  This is for server-side use only: never return these entities from a controller action.
- `UserManagementService<TUser>.UpdateUserAsync` removes permissions missing from the posted list, and groups missing from it when the current user is allowed to manage that group. Never call it with a user read without its collections.

#### Breaking changes: login
Login no longer accepts a temporary password stored in clear text. `IAuthenticableEntityRepository<T>.GetEntityWithTemporaryPassword` was removed, together with the protected `BaseAuthenticator.GetEntityWithTemporaryPassword` hook; `LoginAsync` now hashes the submitted password and compares it with the stored value (since 11.2, through `IPasswordHashService`: see [Upgrading to 11.2](#upgrading-to-112)). A user flagged `PasswordMustBeResetAfterLogin` still logs in with the `UserPasswordSetup` role, but only with a password stored in its hashed form.

A host that still has rows with a clear-text `Password` must hash them before upgrading, otherwise those users can no longer log in. The stored value is the HMAC-SHA256 of the password, keyed with `SecurityConfiguration.PackageName`, written as uppercase hexadecimal. This is the 11.1 format, which `PasswordGenerator.EncodePassword` produced: 11.2 still verifies it and, once the new formats are written, replaces it at the next login, and `PasswordGenerator` is obsolete (see [Upgrading to 11.2](#upgrading-to-112)). With PostgreSQL and the `pgcrypto` extension:
```sql
UPDATE "Users"
SET "Password" = upper(encode(hmac("Password", '<PackageName>', 'sha256'), 'hex'))
WHERE "Password" <> '' AND "Password" !~ '^[0-9A-Fa-f]{64}$';
```
The filter only selects non-empty values that are not already a 64-character hexadecimal hash, inactive users included, so values hashed by the library are never hashed twice and the statement is safe to run again. Adapt the table and column names to your mapping and count the rows the same filter selects first. `hmac` converts text with the database encoding, so the result matches the library only on a UTF8 database.

`EnsureAdminIsCreatedAsync` (`EnsureAdminIsCreated` before 11.2) now creates the `admin` account with `PasswordMustBeResetAfterLogin` set to `true`, so it must change its password at its first login. An existing `admin` account is left untouched; a host should check that the `admin` accounts it seeded through its own migrations no longer use their original password.

#### Notes: token values in logs and messages
Access tokens, refresh tokens and validation codes are no longer written to logs or exception messages. `InvalidTokenException` and `InvalidTokenUserException` messages now carry a short fingerprint instead of the token values (`InvalidTokenUserException` keeps the user id and exposes it as `UserId`), the refresh failure logs carry the refresh token fingerprint, and the `InvalidValidationCodeException` message no longer echoes the code. Hosts that match on those message texts must adapt.

#### Breaking changes: external system login
- A blank (null, empty or whitespace) API key is rejected before any lookup, and `POST api/ExternalSystemAuthentication/Logon` (MVC and Wolverine) answers 401, like for an unknown key.
- When several active token-bound external systems share the same API key, the login fails with 500 instead of authenticating one of them, like a certificate subject shared by several systems. `IExternalSystemRepository.GetByApiKeyAsync` (`GetByApiKey` before 11.2) throws `DuplicateApiKeyException`; `ExternalSystemAuthenticationService.LoginAsync` (`Login` before 11.2) logs it at error level with the external system ids (never the key) and rethrows it, and the `ExternalSystemAuthenticationService` constructor accepts an optional `ILogger`. Hosts alerting on 5xx will see this configuration fault; give each system its own key or deactivate the duplicates.
- Refreshing the token of an external system that no longer exists or is inactive answers 401 with the `Token-Invalid` header instead of a server error. `RefreshAccessTokenAsync` throws `InvalidTokenUserException` for it.

#### Breaking changes: password change
- `POST api/Authentication/PasswordSetup` (MVC and Wolverine) now accepts only the `UserPasswordSetup` and `UserRecovery` roles: a forced change after login and account recovery. A caller holding the `RegularUser` role gets 403. A logged-in user changes the password with `POST password` of `BaseUserManagementController` (`api/users/password` by default), which requires the current password unless the host accepts a missing one.
- Temporary tokens are single-use and consumed atomically. `PasswordSetup`, and the `UserRecovery` path of `POST password`, delete the `UserTokens` row of the caller (user id, `AccessToken` equal to the presented `Authorization: Bearer` token, role `UserPasswordSetup` or `UserRecovery`) with a single `DELETE`, and answer 401 unless exactly one row was deleted. Two concurrent calls with the same token therefore cannot both succeed, and a replay fails. The token is consumed before the password change runs: if the change then fails (for example the user is inactive), the caller must obtain a new token. The check is done by `IPasswordSetupTokenValidator`, registered by `InjectSecurityServices<TUser>`.
- A controller or endpoint that finds no `IPasswordSetupTokenValidator` in the container skips the check and logs one warning per process (no token or user data). A host whose `PasswordSetup` serves a non-`User` entity, for example a `BaseAuthenticationController` subclass with its own `BaseAuthenticator<MyEntity, MyEntityToken>`, must register its own `IPasswordSetupTokenValidator`; the library cannot check tokens it does not store.
- A null, empty or whitespace new password is rejected with 400 on `PasswordSetup` and on `POST password`, before any service is called, and so is a missing body on `POST password`. `UserManagementService<TUser>.ChangePasswordAsync` and `ChangePasswordFromRecoveryAsync` return `false` for a blank password, and `BaseAuthenticator.ChangePasswordAsync` returns `false`, without writing anything. `PasswordSetup` answers 401 instead of 500 when the user of the token is unknown or inactive.
- After a password change (`PasswordSetup`, `POST password`, the recovery path) all of the user's refresh tokens, for every `Issuer`, are removed before the new password is saved, so a failing revocation leaves the password unchanged. A logged-in user who changes their own password through the `RegularUser` path of `POST password` keeps the current session: the `UserTokens` row whose `AccessToken` equals the presented `Authorization: Bearer` token is kept, and when no bearer token can be read every row is removed. The user's other sessions end when their access token expires, because refreshing no longer works. Account recovery, a forced change through `PasswordSetup` and an administrator reset end every session, the caller's included. An administrator who supplies a new non-blank password through `UserManagementService<TUser>.UpdateUserAsync` also revokes the user's tokens. Login keeps its own issuer-scoped cleanup.
- When a password change succeeds, `IEmailForUserModificationSender.SendEmailForModifiedPassword` is called once if a sender is registered and the user is active. A sender that throws is logged at error level, with the user id in the message and the sender's exception as logged, and the password change is kept.
- In 11.1, the synchronous `UserManagementService<TUser>.ChangePassword`, `ChangePasswordFromRecovery` and `UpdateUser`, the legacy `IEntityAuthenticator.ChangePassword(string)` and the `POST password` action blocked on the asynchronous token revocation. In 11.2 the synchronous members are removed and the action is asynchronous.

Interface and signature changes:
- `IEntityAuthenticator` has a new `Task<bool> ChangePasswordAsync(string newPassword, CancellationToken cancellationToken = default)`, implemented by `BaseAuthenticator<TEntity, TEntityToken>`. The `void ChangePassword(string)` of 11.1 was removed in 11.2. A class that implements `IEntityAuthenticator` without deriving from `BaseAuthenticator` must add the member.
- `IUserRepository<TUser>` has a new `RemoveAllTokensExceptAsync(Guid, string, CancellationToken)`, and `IUserManagementService<TUser>` a new `ChangeOwnPasswordAsync(Guid, string, string, string, CancellationToken)` that keeps the session of the given access token. Both are default interface members that fall back to revoking every session, so a custom implementation still compiles. `POST password` calls `ChangeOwnPasswordAsync` on the `RegularUser` path, so a custom service that overrides `ChangePasswordAsync` must also override `ChangeOwnPasswordAsync`.
- `IUserManagementService<TUser>` has two new members, `ChangePasswordAsync(Guid, string, bool, string, CancellationToken)` and `ChangePasswordFromRecoveryAsync(Guid, string, CancellationToken)`. The `POST password` action of `BaseUserManagementController` now calls these, so an override of the synchronous `ChangePassword` or `ChangePasswordFromRecovery` on a custom service is no longer called by the controller (and these members no longer exist in 11.2): override the async variants. In 11.2 the action is asynchronous too (`public virtual async Task<ActionResult> ChangePassword(UserPassword)`); an override must follow.
- `IUserRepository<TUser>` has two new members, `RemoveAllTokensAsync(Guid, CancellationToken)` and `ConsumeTemporaryTokenAsync(Guid, string, CancellationToken)`, implemented by `UserRepository<TUser>`. A custom implementation of the interface must add them.
- `BaseAuthenticationController.UpdatePassword` now returns `Task<ActionResult>` and takes an optional `CancellationToken`. The Wolverine `SetPasswordEndpoint.Handle` became `HandleAsync`.
- The new members take a `CancellationToken` that reaches the token deletion and the token lookup. In 11.2 `SaveChangesAsync` replaces the synchronous `SaveChanges`, so the password write is cancellable too.

`BaseAuthenticator` has two new abstract hooks, which a host authenticator deriving from it must now implement, like `CanDeactivateUser` for `BaseUserManagementController`. Never implement them as no-ops without deciding what the entity needs:
- `protected abstract Task OnPasswordChangingAsync(TEntity entity, CancellationToken cancellationToken)` runs before the new password is saved: revoke the sessions of the entity there, so a failure leaves the password unchanged.
- `protected abstract Task OnPasswordChangedAsync(TEntity entity, CancellationToken cancellationToken)` runs after the password is saved: notify the entity there.

```cs
public class MyEntityAuthenticator(/* base dependencies, */ IMyEntityTokenStore tokens)
    : BaseAuthenticator<MyEntity, MyEntityToken>(/* base dependencies */)
{
    protected override Task OnPasswordChangingAsync(MyEntity entity, CancellationToken cancellationToken)
        => tokens.RemoveAllAsync(entity.Id, cancellationToken);

    protected override Task OnPasswordChangedAsync(MyEntity entity, CancellationToken cancellationToken)
        => Task.CompletedTask; // decided: this entity has no email to notify
}
```

Migration notes:
- `UserAuthenticator<TUser>` implements both hooks (all tokens removed, then the email). It and `UserManagementService<TUser>` have new optional trailing constructor parameters: `IEmailForUserModificationSender emailSender = null` and `ILogger<...> logger = null` on the authenticator, `ILogger<UserManagementService<TUser>> logger = null` on the service. Dependency injection fills them. A subclass that does not forward them still compiles but sends no email and logs nothing: add them to your constructor and pass them to `base`. Token revocation does not depend on them.
- In a subclass, take an `ILogger<MySubclass>` and pass it to `base`: `ILogger<T>` is covariant, so it is accepted where `ILogger<UserManagementService<MyUser>>` is expected, and the log category is your class. Taking an `ILogger<UserManagementService<MyUser>>` in your own constructor also compiles, but SonarQube reports it (S6672, the logger category does not match the class).
  ```cs
  public class MyUserManagementService(/* base dependencies, */ IEmailForUserModificationSender emailSender = null, ILogger<MyUserManagementService> logger = null)
      : UserManagementService<MyUser>(/* base dependencies, */ emailSender, logger)
  ```
- An override of `UserAuthenticator<TUser>.OnPasswordChangingAsync` or `OnPasswordChangedAsync` that does not call `base` skips the revocation or the email.

#### Breaking changes: request limits and validation codes
Validation codes:
- Codes come from a cryptographic random number generator. Multi-factor login codes keep 6 digits; account recovery codes now have 8 digits (zero-padded). Clients that limit the recovery code field to 6 characters must accept 8.
- The sender is checked before a code is saved. When no `IAuthenticationValidationCodeSender<TUser>` is registered, `RecoverAccount` saves nothing and still answers 204, like for an unknown account, and one warning is logged per process (no user data). A login or a resend that needs a multi-factor code still throws `AuthenticationValidationCodeSenderNotFoundException`, but no longer saves a code first.
- Issuing a code saves the new code first, then deletes the user's other codes of the same type that expire before it, or at the same time with a lower `Id`. Account recovery no longer deletes a pending multi-factor login code, a login no longer deletes a pending recovery code, and two concurrent issuances cannot delete each other's code: the code that expires last, or the one with the greater `Id` at equal expiry, always survives.
- At most 5 codes are issued per user and code type within the code lifetime (5 minutes) on each process, whatever the path (login, resend, account recovery, the Wolverine sagas). Beyond that, no code is issued or sent, the last issued code stays valid until the cap lifts, a warning is logged (user id and code type), and the call returns normally: the endpoint answers as usual.
- `GET api/Authentication/validationCode` (resend) always issues a multi-factor login code. It no longer requires an existing code and no longer reuses the type of the last code.
- A valid code is consumed atomically: a single `DELETE` matching the user, the code, its type and its expiry must remove exactly one row. Two concurrent submissions of the same code cannot both succeed.
- Each code allows 5 failed attempts. The 5th failure deletes the user's codes of that type, so every later attempt fails, on every process, until a new code is issued. With an external `IAuthenticationValidationCodeValidator<TUser>`, whose codes the library cannot delete, attempts are refused on that process for the code lifetime (5 minutes) after the 5th failure, or until a new code is issued. Above 10 failures in a rolling hour for a user and a code type, validation fails without reading the database or calling the external validator, and issuing a new code does not lift this. A success clears the counters. The responses do not change: an invalid or refused code still answers 400.

Request limits, answered with 429 and a `Retry-After` header (whole seconds until the next allowed attempt), on MVC and Wolverine:

| Endpoint | Key | Limit |
|----------|-----|-------|
| `POST api/Authentication/RecoverAccount` | user name or email, folded (see below), counted whether or not the account exists | 2 requests per 10 minutes |
| `POST api/Authentication/RecoverAccountValidation` | user name or email, folded (see below) | 10 requests per 10 minutes, on top of the per-code limits |
| `POST api/Authentication/Logon` | user name, folded (see below) | after 5 failed logins within 15 minutes, the next attempt is accepted after 30 seconds, and each further failure doubles the wait (1, 2, 4 minutes) up to 5 minutes; other attempts are refused without checking the password; a success, or 15 minutes without a failure, ends the slowdown; a user name that fails again within one hour after a slowdown ended gets one attempt, then the slowdown resumes at the last interval reached |
| `GET api/Authentication/validationCode` | user id of the token (no limit when the token carries no user id) | 2 requests per 10 minutes |
| `POST api/users/password` (`BaseUserManagementController.ChangePassword`, MVC only), `RegularUser` path, when `currentPassword` is sent | user id of the token, in a counter separate from the logon one | the same slowdown as the logon: after 5 wrong current passwords within 15 minutes, the next attempt is accepted after 30 seconds, and each further failure doubles the wait (1, 2, 4 minutes) up to 5 minutes; other attempts are refused without checking the password; a successful change, or 15 minutes without a failure, ends the slowdown; a user who fails again within one hour after a slowdown ended gets one attempt, then the slowdown resumes at the last interval reached. A wrong current password still answers 404. A missing current password (400, or accepted by the options) and the `UserRecovery` path are not counted |

- The limits are kept in memory, in each process, and are best-effort. With several replicas, a client can get up to the limit times the number of replicas; a per-IP limit at the reverse proxy helps only when the proxy sees the real client addresses; behind address translation it becomes one limit shared by every client. Each kind of limit has its own bounded store; when a store is full, new keys are not limited until entries expire, and one warning is logged per store. When a store reaches its capacity, keys with a single attempt are evicted before keys at their limit.
- An anonymous caller who knows a user name or email can use up its recovery requests and validations, and so keep self-service account recovery from completing for that account while the windows last. Password login and a reset by an administrator still work.
- Keys are folded so that near-identical names share one limit: surrounding spaces are removed, compatibility characters and accents are decomposed and dropped, letters are lower-cased, a few Latin letters are mapped to a base letter (ß to s, ð and đ to d, þ to t, æ to a, œ and ø to o, ł to l, ı to i, y to u), every character other than a to z and 0 to 9 is dropped, and the pairs ss, ae, oe and th are reduced to s, a, o and t. A key that folds to nothing uses one fixed key. Different accounts whose names fold to the same key share one limit.
- The logon slowdown does not use the client address, so it works behind a reverse proxy that hides client addresses. It limits password guessing; it does not prevent a determined block. A caller who keeps sending a few requests per minute for a user name can keep that user from logging in for as long as it continues, because it takes the accepted attempts. A token for known devices is the planned remedy. Hosts should alert on the slowdown warning and on the 10-failures-per-hour signal below. A successful logon clears the slowdown and its memory for that user name. Someone who keeps the name slowed down can therefore see when its owner logs on, which confirms the account exists, and gets 5 immediate attempts again after each successful logon. This is a known limit until a known-device token is added.
- `UseLogonLockByClientAddress()` in the options callback adds, on top of the slowdown, a 15-minute lock per user name and client address (IPv4 address, or the /64 prefix of an IPv6 address): after 5 failed logins within 15 minutes, that pair is refused for 15 minutes. It is off by default because it is only correct when the API sees the real client addresses; otherwise every client shares the proxy address and anyone can lock out a user for 15 minutes.
- With `UseLogonLockByClientAddress()`, the lock uses `HttpContext.Connection.RemoteIpAddress`. Behind a reverse proxy, the host must process forwarded headers with `app.UseForwardedHeaders(...)` (`ForwardedHeaders.XForwardedFor`), early in the middleware pipeline, with `KnownIPNetworks` (`KnownNetworks` before .NET 10) / `KnownProxies` limited to the network or addresses of its proxy and `ForwardLimit` set to 1. Never clear these lists to trust every sender. At an internet-facing entry point, do not trust an `X-Forwarded-For` header sent by clients; trust it only from a known load balancer. Otherwise clients can choose their own address and bypass the limits. Check the setup by sending a request with a forged `X-Forwarded-For` header and verifying the address the application sees. When the lock is on and a logon comes from a loopback, private, shared or link-local address with an `X-Forwarded-For` header, an error is logged once per process (never the header value).
- A logon whose authentication throws (for example when the code sender or the database fails) is not counted as a failure.
- A blank user name or email answers 204 on `RecoverAccount` and 400 on `RecoverAccountValidation`, without looking up any account; `BaseAuthenticator.RecoverAccountAsync` and `ValidateAccountRecoveryAsync` ignore a blank value instead of throwing.
- Clients must handle 429 and show the delay from `Retry-After`. A browser client on another origin can read `Retry-After` only if the host's CORS policy exposes it: `policy.WithExposedHeaders(HeaderNames.RetryAfter)` (`Microsoft.Net.Http.Headers`).
- A host that enforces its own limits can turn the request limits off in the options callback: `services.InjectSecurityServices<User>(options => options.DisableAuthenticationThrottling());`, logon and `POST password` included. `DisableLogonThrottling()` turns off only the logon slowdown and the lock by client address, and keeps the other request limits. The per-code limits, the issuance cap and the monitoring logs stay on in both cases. `AuthenticationThrottlingIsEnabled`, `LogonThrottlingIsEnabled` and `LogonLockByClientAddressIsEnabled` of `SecurityManagementOptions` are read-only, and the options constructor resets them to `true`, `true` and `false`.
- The request limits and the per-code counters are held by `AuthenticationRequestThrottle` and `ValidationCodeAttemptLimiter`, two singletons registered by `InjectSecurityServices<TUser>`. They keep private bounded caches; the host's `IMemoryCache` is not used. They take an optional `TimeProvider` and logger. A host that does not register them still gets the limits through one process-wide instance.
- Warnings are logged when the logon slowdown starts for a user name (fingerprint only), when the slowdown on wrong current passwords starts for a user (user id only, never the password), when a logon pair is locked by client address (user name fingerprint and client address), when a recovery key is throttled (key fingerprint, never the submitted value), when a code is invalidated, when a user reaches the hourly cap or the issuance cap (user id and code type), and when one user name goes over 10 failed logons in an hour from any address on a process (fingerprint only). An error is logged when a process goes over 200 failed account recovery validations in an hour. Each of these two signals is logged once when the rate crosses its threshold and again only after the rate has dropped below it, so a sustained burst logs a single line. These monitoring signals refuse nothing.

Lookup and interface changes:
- `GetEntityByUsernameAsync` (`GetEntityByUsername` before 11.2) of `UserRepository<TUser>` returns `null` when more than one active user matches the user name or email, for example a user name equal to another user's email. Recovery for such an input answers 204 and sends nothing; make user names and emails unique among active users.
- `IUserValidationCodeRepository` has three new default interface members, `ReplaceValidationCodesOfType(UserValidationCode)`, `DeleteValidationCodesOfType(Guid, ValidationCodeType)` and `ConsumeValidCodeAsync(Guid, string, ValidationCodeType, CancellationToken)`, implemented by `UserValidationCodeRepository<TUser>` with set-based deletes (a relational provider is required; EF Core InMemory does not support them). The defaults of a custom implementation fall back to deleting all of the user's codes before saving the new one, to deleting all of the user's codes, and to a read followed by a delete, which are neither type-scoped nor atomic: override all three.
- `AuthenticationMultiFactorHandler<TUser>` has two new optional trailing constructor parameters, `ValidationCodeAttemptLimiter attemptLimiter = null` and `ILogger<AuthenticationMultiFactorHandler<TUser>> logger = null`. Dependency injection fills them.
- The Wolverine `LogonEndpoint`, `RecoverAccountEndpoint`, `ValidateRecoverAccountEndpoint` and `SendValidationCodeEndpoint` handlers take an extra `HttpContext` parameter.
- The Wolverine sagas call the authenticator directly: they get the per-code limits and the issuance cap but not the request limits.

#### Protecting your own flows
A host can apply the library's limits to its own endpoints, for example a code sent by phone. Inject `AuthenticationRequestThrottle` and `ValidationCodeAttemptLimiter`: they are the singletons registered by `InjectSecurityServices<TUser>` and used by the library endpoints, so a user's budget is shared between your flows and the library's. The limits are the constants described above and cannot be configured.

- `AuthenticationRequestThrottle`: `TryStartAccountRecovery` and `TryValidateAccountRecovery` (key: user name or email, folded; the same budget as the library's `RecoverAccount` and `RecoverAccountValidation`), `TryResendValidationCode` (key: user id), and `TryBeginCurrentPasswordCheck`, `RecordFailedCurrentPasswordCheck`, `RecordSuccessfulCurrentPasswordCheck`, `ReleaseCurrentPasswordCheck` for a flow that checks the current password (key: user id). Each returns a `ThrottleDecision`; when `IsAllowed` is `false`, answer 429 without doing the work. `RecordFailedAccountRecoveryValidation` feeds the process-wide monitoring error and refuses nothing.
- These methods answer "allowed", or do nothing, after `DisableAuthenticationThrottling()`, like the library endpoints. `RecordFailedAccountRecoveryValidation` stays on, like the other monitoring signals.
- `ValidationCodeAttemptLimiter`: `BeginAttempt(userId, type, codeCanBeDeleted)` before comparing a code, `RecordSuccess` when it is valid, `RecordNewCode` when you issue a new one. The counters are kept per user id and `ValidationCodeType`, so a flow that uses `MultiFactorLogin` or `AccountRecovery` shares the counters of the library's codes of that type. These limits stay on after `DisableAuthenticationThrottling()`.
- `Response.SetRetryAfter(decision)` (or `httpContext.Response.SetRetryAfter(decision)` in a minimal API or Wolverine endpoint) writes `Retry-After` in whole seconds, rounded up, at least 1. Set the 429 status code yourself.

Rules for these calls, since they act on the same counters as the library endpoints:
- Pass only the id of the user whose code or password was actually issued or checked: the user of the token, or the user your own lookup found. Never pass an id taken from the request body, the query or a header.
- `RecordSuccess` clears every failure of that user and code type, the hourly cap included. Call it only after the code was verified.
- Call `ReleaseCurrentPasswordCheck` only when the check did not run, for example because it threw. Never call it for a wrong password: record the failure with `RecordFailedCurrentPasswordCheck`.
- For a code of your own, prefer a `ValidationCodeType` that the library does not issue in your host. The library issues `MultiFactorLogin` and `AccountRecovery` codes; `AccountCreation` and `PasswordReset` are not issued by it.

```cs
[Route("api/phone"), ApiController]
public class PhoneVerificationController(
    AuthenticationRequestThrottle throttle,
    ValidationCodeAttemptLimiter attemptLimiter,
    IPhoneCodeService phoneCodes,
    ICurrentUserService currentUserService) : ControllerBase
{
    [HttpPost("code"), AllowAnonymous]
    public async Task<ActionResult> SendCodeAsync([FromBody] PhoneCodeRequest request)
    {
        var decision = throttle.TryStartAccountRecovery(request.UserName);
        if (!decision.IsAllowed)
            return TooManyRequests(decision);

        var userId = await phoneCodes.SendAsync(request.UserName);
        if (userId is { } issuedFor)
            attemptLimiter.RecordNewCode(issuedFor, ValidationCodeType.AccountCreation);
        return NoContent();
    }

    [HttpPost("verification")]
    public async Task<ActionResult> VerifyAsync([FromBody] PhoneCodeVerification verification)
    {
        var userId = currentUserService.GetUserId();
        var attempt = attemptLimiter.BeginAttempt(userId, ValidationCodeType.AccountCreation, codeCanBeDeleted: true);
        if (!attempt.IsAllowed)
            return BadRequest();

        if (!await phoneCodes.ConsumeAsync(userId, verification.Code))
        {
            if (attempt.ExhaustsCode)
                await phoneCodes.DeleteAsync(userId);
            return BadRequest();
        }

        attemptLimiter.RecordSuccess(userId, ValidationCodeType.AccountCreation);
        return NoContent();
    }

    private StatusCodeResult TooManyRequests(ThrottleDecision decision)
    {
        Response.SetRetryAfter(decision);
        return StatusCode(StatusCodes.Status429TooManyRequests);
    }
}
```

In this example `phoneCodes.SendAsync` returns the id of the user who received a code, or `null` for an unknown account. The example uses `ValidationCodeType.AccountCreation`, which the library does not issue, so the phone codes have their own counters: an anonymous request cannot reset the counters of the library's multi-factor login codes for that user. `TryStartAccountRecovery` shares its budget with the library's `RecoverAccount`: two phone-code requests for a user name also refuse `RecoverAccount` for that key for 10 minutes, and the reverse. This is intended: each account has one budget for the flows that send it a code, whichever endpoint starts them.

The types are in `Cause.SecurityManagement.Core.Authentication.Throttling`. Host unit tests should create their own `AuthenticationRequestThrottle` and `ValidationCodeAttemptLimiter` (both accept an optional `TimeProvider` and logger) rather than share the registered instances between tests.

#### Breaking changes: bare `[Authorize]`
`InjectSecurityServices` now registers a post-configuration that sets `AuthorizationOptions.DefaultPolicy` to the host's `FallbackPolicy` whenever one exists, whether it comes from an `AddAuthorizationFor*` variant or from your own `AddAuthorization` call. A bare `[Authorize]` (no `Roles`, no `Policy`) used to accept any authenticated token; it now enforces the `FallbackPolicy`. For example, with `AddAuthorizationForRegularUser`, a token that carries only a temporary role (`UserLoginWithMultiFactor`, `UserPasswordSetup`, `UserRecovery`, `UserCreation`) or the `ExternalSystem` role gets 403 on a bare `[Authorize]` endpoint. A host that sets no `FallbackPolicy` keeps ASP.NET's default. A `DefaultPolicy` the host sets explicitly is replaced: put its requirements on the `FallbackPolicy` or on a named policy. `[Authorize(AuthenticationSchemes = ...)]` without `Roles` or `Policy` also counts as bare: it takes the `FallbackPolicy` requirements and its schemes are added to the fallback's, so give such an endpoint an explicit role or policy. Endpoints that name a role or a policy, and `[AllowAnonymous]`, are not affected.

A bare `[Authorize]` is unnecessary with a `FallbackPolicy`: remove it and let the `FallbackPolicy` protect the endpoint. If an endpoint is meant for another kind of caller, name its role or policy explicitly, for example `[Authorize(Roles = SecurityRoles.ExternalSystem)]`.

#### Breaking changes: group management
`Management.BaseGroupManagementController` (`GroupManagement`) now lets the host decide who may manage a group, change its permissions and change its membership.

- Three abstract hooks must be implemented before a subclass compiles:

  | Hook | Called by | Receives |
  |------|-----------|----------|
  | `CanManageGroupAsync(Guid groupId, bool isNewGroup, CancellationToken)` | `GET {groupId}`, `DELETE {groupId}`, `POST` and `GET name-availability`, always, before the group's content is read or written | The group identifier, and `isNewGroup`, `true` when a `POST` creates the group or when a name is checked for a group that does not exist yet (the identifier is then the one the client generated); `GET {groupId}` and `DELETE` pass `false` |
  | `CanGrantPermissionsAsync(GroupChanges, CancellationToken)` | `POST`, only when `GroupChanges.ChangesPermissions` is `true` | The difference with the stored group, not the full payload |
  | `CanChangeMembershipAsync(GroupChanges, CancellationToken)` | `POST`, only when `GroupChanges.ChangesMembership` is `true` | The difference with the stored group |

  `GroupChanges` carries `GroupId`, `IsNewGroup`, `GrantedModulePermissionIds` (permissions added as allowed or flipped to allowed), `DeniedModulePermissionIds` (added as denied or flipped to denied), `RemovedAllowedModulePermissionIds` (allow rows removed, which restricts the group) and `RemovedDeniedModulePermissionIds` (deny rows removed, which lifts a denial and loosens the group, because a denial always wins). A row re-pointed to another module permission lists its old module permission in the removed list matching its old `IsAllowed`, and its new one under granted or denied, `AssignableByAllUsersChanged` with the new value in `AssignableByAllUsers`, `AddedUserIds` and `RemovedUserIds` (distinct). `ChangesPermissions` is `true` when any permission list is not empty or `AssignableByAllUsersChanged` is `true`; `ChangesMembership` is `true` when users are added or removed. These two predicates decide which hooks run, in the MVC controller and in the Wolverine endpoint alike.

  `POST` runs in this order and the first refusal stops the request with nothing written: payload validation (400); the existence check of the group; `CanManageGroupAsync`; a check that no other group already uses the name (400, error on `Name`); a check that every added user exists and is active (400, error on `Users`); the comparison with the stored group; `CanGrantPermissionsAsync`; `CanChangeMembershipAsync`; the save. A rename alone calls only `CanManageGroupAsync`. The manage hook runs before the group's content is read.

  `CanManageGroupAsync` is the single decision for creating, reading, editing and deleting a group. `DELETE` calls no other hook, and deleting a group removes all of its permission rows (denials included) and its memberships, so a host that wants deletion held to a stricter rule applies it inside `CanManageGroupAsync`.

  Members whose user is inactive are never removed by a save and never appear in `RemovedUserIds`: the group payload read through `GET` lists active members only, so a rename of a group with inactive members changes nothing, and a reactivated user keeps their groups.


  ```csharp
  [UserWithPermission(Permissions.CanManageGroups)]
  public class GroupManagementController(
      IGroupManagementApiService service,
      IValidator<GroupDto> validator,
      IGroupScopeReader scope)
      : BaseGroupManagementController(service, validator)
  {
      protected override Task<bool> CanManageGroupAsync(Guid groupId, bool isNewGroup, CancellationToken cancellationToken)
          => scope.CanManageGroupAsync(groupId, isNewGroup, cancellationToken);

      protected override Task<bool> CanGrantPermissionsAsync(GroupChanges changes, CancellationToken cancellationToken)
      {
          var turnsOnAssignableByAllUsers = changes.AssignableByAllUsersChanged && changes.AssignableByAllUsers;
          var loosensGroup = changes.GrantedModulePermissionIds.Count > 0
              || changes.RemovedDeniedModulePermissionIds.Count > 0
              || turnsOnAssignableByAllUsers;

          // Illustrative rule: removing an allow row and adding a denial are free; granting a
          // permission, lifting a denial (a denial always wins) or turning AssignableByAllUsers on
          // needs a caller who holds what is being handed out.
          return loosensGroup
              ? scope.CanGrantAsync(
                  changes.GrantedModulePermissionIds,
                  changes.RemovedDeniedModulePermissionIds,
                  turnsOnAssignableByAllUsers,
                  cancellationToken)
              : Task.FromResult(true);
      }

      protected override Task<bool> CanChangeMembershipAsync(GroupChanges changes, CancellationToken cancellationToken)
          => scope.CanChangeMembersAsync(changes.AddedUserIds, changes.RemovedUserIds, cancellationToken);
  }
  ```

  `IGroupScopeReader` is your own service. A hook that only reads `GrantedModulePermissionIds` would approve a toggle of `AssignableByAllUsers`, and the lifting of a denial through `RemovedDeniedModulePermissionIds`, without looking at them, so decide about both explicitly. Removing a member from a group that carries denials also lifts those denials for that member, so `CanChangeMembershipAsync` should treat removals with that in mind. `IGroupManagementApiService` gains `GetChangesAsync(GroupDto, CancellationToken)`, `GroupExistsAsync(Guid, CancellationToken)` and `GetUnassignableMemberIdsAsync(GroupDto, CancellationToken)`, which the controller uses.
- Never implement a hook, or the Wolverine authorizer, as an unconditional `true` just to compile: it removes the check it stands for. A host with genuinely no rule for one of them says so with an explicit `true` and accepts that decision. A subclass that overrides a group action without calling `base` bypasses the hooks.
- The difference is computed before the write. A concurrent edit of the same group by another administrator between the comparison and the write is not detected, so the hooks decide on the state that was read.
- `name-availability` is now `GET GroupManagement/name-availability?name=...&groupId=...` and the optional exclusion parameter it used to take is replaced by the required `groupId`. Group names are now unique on save.

    - `groupId` is required, a missing or malformed value answers 400. It is the identifier of the group being created or edited, the client-generated one for a new group, and that group's own current name never counts as a conflict.
    - The caller must pass the same `CanManageGroupAsync(groupId, isNewGroup, ...)` decision as the other group actions, taken before any group name is read; a refusal answers 403. `isNewGroup` is `true` when no group exists with that identifier.
    - The response is unchanged: `{ "isAvailable": true | false }`. The comparison ignores case and a blank name is never available. The MVC action and the Wolverine endpoint behave the same way.
    - `POST` answers 400 with an error on `Name` ("Another group already uses this name.") when another group already uses the name, before any hook other than `CanManageGroupAsync` runs and with nothing written.
    - Groups that already share a name keep working for reads, but one of them must be renamed before such a group can be saved again, because the save rule applies to every save, not only to creations.
    - There is no unique index on the group name column: two concurrent creations with the same name can both succeed, so the check is a guard against honest mistakes rather than a database guarantee.
- Wolverine hosts: `GetGroupEndpoint`, `DeleteGroupEndpoint`, `SaveGroupEndpoint` and `GetGroupNameAvailabilityEndpoint` apply the same rules through `IGroupManagementAuthorizer` (`Cause.SecurityManagement.Core.Services.Management`), which has the same three methods with the same arguments, plus `CanAccessGroupManagementAsync` (below). The library registers no implementation, so register your own:
  ```csharp
  builder.Services.AddScoped<IGroupManagementAuthorizer, MyGroupManagementAuthorizer>();
  ```
- `IGroupManagementAuthorizer` has a fourth member, `CanAccessGroupManagementAsync(CancellationToken)`: the screen-level question that an MVC host answers with a permission attribute. Every Wolverine management endpoint (`/GroupManagement` routes, `POST /UserSearch`, `GET /PermissionManagement`) asks it first and answers `403` when it returns `false`; `CanManageGroupAsync` and the other members keep answering row-level questions. Existing implementations must add it; the library provides no default. These endpoints also require the `RegularUser` or `Administrator` role, so a caller without a session gets `401` before host code runs.
- `RequiredPermissionForAllGroupsAccess` is now required for all-groups access; an empty value grants it to nobody. In the library it controls `UserManagementService.UpdateUserGroup`, which silently skips removing a user from a group the caller cannot access (all-groups permission or `AssignableByAllUsers`), and `IUserGroupPermissionService`, which host code may call. `GroupManagement` relies on the hooks above, not on this setting. Configure it in every environment that used the empty value (see `appsettings.json` above).
- The legacy `Controllers.BaseGroupManagementController` (`api/groups`) and `Controllers.BasePermissionManagementController` (`api/permissions`) were removed, together with `IGroupManagementService`, `BaseGroupManagementService`, `IPermissionManagementService` and `BasePermissionManagementService<TUser>` and their registrations. Replace them with `Management.BaseGroupManagementController` (`GroupManagement`, `IGroupManagementApiService`) and `Management.BasePermissionManagementController` (`PermissionManagement`, `IPermissionCatalogService`); the routes and payloads differ, so update your clients.
- Gate `GroupManagement`, `PermissionManagement`, `UserSearch` and `GroupList` with a permission attribute (`[UserWithPermission(...)]` or `[AdministratorOrUserWithPermission(...)]`) on your subclasses. The hooks answer row-level questions; they do not replace the screen-level gate. On MVC, `PermissionManagement` and `UserSearch` have no hooks, so the attribute is their only protection.

### Startup.cs
You first need to inject security services  in `ConfigureServices`.  In this example, the authentication will be done using the same database as the main context:

```cs
services.Configure<SecurityConfiguration>(Configuration.GetSection("APIConfig"));
services.InjectSecurityServices<UserManagementService<User>, User>();
```

Still in `ConfigureServices`, you need to configure your API to use Token Authentication:
```cs
var securityConfiguration = Configuration.GetSection(nameof(SecurityConfiguration)).Get<SecurityConfiguration>();
services.AddTokenAuthentication(securityConfiguration);
```

Then, you need to inject the security controller to you services in `ConfigureServices`:
```cs
services.AddMvc(...).InjectSecurityControllers();
```
> This will inject the AuthenticationController 

Last, you need set the app to use the authentication from the `Configure` function:
```cs
app.UseAuthentication();
```
##### Admin user
You can also make the host create the `admin` user when it does not exist. `InjectSecurityServices` registers `IAdministratorUserGenerator` as a scoped service: resolve it from a scope once the migrations are applied (for example after `app.Build()`):
```cs
await using (var scope = app.Services.CreateAsyncScope())
{
	await scope.ServiceProvider
		.GetRequiredService<IAdministratorUserGenerator>()
		.EnsureAdminIsCreatedAsync();
}
```
The account is created with `PasswordMustBeResetAfterLogin = true`: it must change its password at its first login.

##### Make all controllers ask for authorization by default
Do not use a global `AuthorizeFilter(RequireAuthenticatedUser)`: it admits any valid token, including the temporary ones issued during login, password setup and recovery. Register one of the `AddAuthorizationFor*` variants instead (see [Authorization](#authorization)). Each one sets the `FallbackPolicy`, which ASP.NET applies to every endpoint that carries no authorization metadata, so no filter and no attribute is needed:
```cs
services.AddAuthorizationForRegularUser();
```
> Note: use `[AllowAnonymous]` on any controller or action that must stay open to anonymous callers.

Pick the variant that matches who calls the API. An API called by external systems must use a variant that accepts `ExternalSystem` (`AddAuthorizationForRegularUserAndExternalSystem` or `AddAuthorizationForExternalSystem`); with `AddAuthorizationForRegularUser`, every undecorated endpoint rejects them with 403.

`MvcOptionsExtensions.AskForAuthorizationByDefault` is kept for compatibility only. It adds a global filter requiring the `RegularUser` role to controllers without another authorization filter; prefer the `FallbackPolicy` registered by an `AddAuthorizationFor*` variant, which also covers minimal APIs and Wolverine endpoints.

# Service Collection Extensions

The library provides several extension methods to simplify the configuration of security services, authentication, and authorization.

## Core Services

### `InjectSecurityServices<TUser>`
Injects the core security services required by the library, including user management, authentication services, repositories, and validators. 

```csharp
services.InjectSecurityServices<User>(options => {
    options.UseMultiFactorAuthentication();
    options.SetValidationCodeSender<MySmsSender>();
});
```

You can customize specific services via the `SecurityManagementOptions` delegate:
*   `UseMultiFactorAuthentication()`: Activates MFA.
*   `SetValidationCodeSender<T>()`: Sets the service to send validation codes.
*   `SetValidationCodeValidator<T>()`: Sets the service to validate codes.
*   `SetEmailForUserModificationSender<T>()`: Sets the service to send emails when users are modified.
*   `SetCustomUserManagementService<T>()`: Overrides the default user management service.
*   `SetCustomAuthenticationService<T>()`: Overrides the default user authentication service.

## Authentication

### `AddTokenAuthentication`
Adds dual token authentication support: Keycloak and internal user. It configures JWT bearer authentication for both schemes.

### `AddTokenAuthenticationWithCertificates`
Adds triple token authentication support: Keycloak, internal user, and console certificates. It configures JWT bearer authentication and allows specifying a custom authentication handler for certificates.

### `AddSimpleTokenAuthentication`
Adds simple token authentication using JWT bearer based on the provided security configuration.

### `AddExternalCertificateAuthentication`
Adds certificate authentication for external systems using the default handler.

## Authorization

### `AddAuthorizationForRegularUser`
Adds authorization policies specifically for regular users, including policies for user recovery, creation, password setup, and metrics.

### `AddAuthorizationForRegularUserAndExternalSystem`
Adds authorization policies for regular users and external systems. Includes policies for user recovery, creation, password setup, and metrics.

### `AddAuthorizationForKeycloakAndRegularUserSchemes`
Adds authorization policies for Keycloak and regular users, including a policy for metrics. It does not include user management policies.

### `AddAuthorizationForRegularUserKeycloakAndApiCertificate`
Adds authorization policies for regular users, Keycloak users, and API certificates. It includes default policies for user recovery, user creation, password setup, and metrics.

# Custom Authentication Controller

You can implement authentication for a custom source (e.g., external system, different user table) by inheriting from `BaseAuthenticationController`.

1.  **Create a Controller**: Create a new controller that inherits from `BaseAuthenticationController`.
2.  **Implement Authenticator**: Implement `IEntityAuthenticator` (or `IUserAuthenticator`) to handle your specific login logic.
3.  **Implement Token Refresher**: Implement `IEntityTokenRefresher` to handle token refreshing logic.
4.  **Inject Services**: Inject your custom implementations into the controller's constructor.

```csharp
[Route("api/[Controller]")]
[ApiController]
public class MyCustomAuthController : BaseAuthenticationController
{
    public MyCustomAuthController(
        IMyCustomAuthenticator authenticator, 
        IMyCustomTokenRefresher tokenRefresher,
        ILogger<AuthenticationController> logger)
        : base(authenticator, tokenRefresher, logger)
    {
    }
}
```

---

# Group & Permission Management API

The library provides the backend consumed by the `@cauca-911/cauca-management` Angular library
(the modernized group & permission management UI). It ships **abstract, fully asynchronous**
controllers that the host application subclasses to activate, plus the data contract and services.
Every action takes the request's `CancellationToken` and threads it all the way down to the EF Core
queries, so a cancelled HTTP request never runs (or keeps running) its database work.

The services are registered automatically by `InjectSecurityServices<TUser>()`:
`IGroupManagementApiService`, `IUserSearchService`, `IPermissionCatalogService` and the
`IValidator<GroupDto>`.

## REST controllers

Each controller has a single responsibility, so there is one abstract base per concern. The user
search and permission catalog controllers need only an empty subclass — the routes and Swagger
metadata are inherited from the base. Gate each of them with a permission attribute, because the
default convention only requires an authenticated caller:

```csharp
using Cause.SecurityManagement.Controllers.Management;

[UserWithPermission(Permissions.CanManageGroups)]
public class UserSearchController(IUserSearchService service)
    : BaseUserSearchController(service);

[UserWithPermission(Permissions.CanManageGroups)]
public class PermissionManagementController(IPermissionCatalogService service)
    : BasePermissionManagementController(service);
```

`BaseGroupManagementController`, `BaseUserEditionController<TUser, TUserForEdition>` and
`BaseExternalSystemManagementController` are the exceptions: they carry abstract members a host must implement before the subclass compiles, because
they answer questions only the host's data model can answer — see below.

They are activated like the other library controllers, via `InjectSecurityControllers()`. Every one
of them requires an authenticated caller (no `[AllowAnonymous]`), because that is the project's
default authorization convention when no other attribute is present. That convention gates
*authentication only*, not *authorization*: it does not by itself restrict which authenticated
caller may reach an endpoint, or which row that caller may act on. `BaseUserEditionController` and
`BaseUserPermissionDetailsController` need more than the default — see their sections below for the
permission attribute and the row-scope checks each expects a host to add.

| Method | Route | Description |
|--------|-------|-------------|
| `DELETE` | `GroupManagement/{groupId}` | Delete a group and its dependents (`204` / `403` / `404`) |
| `POST`   | `GroupManagement` | **Upsert** a group (client generates the ids), its permission overrides and its membership (`200` / `400` / `403`) |
| `GET`    | `GroupManagement/{groupId}` | Full group payload (`200` / `403` / `404`) |
| `GET`    | `GroupManagement/name-availability` | Whether a group name is free, `groupId` required (`200` / `400` / `403`) |
| `POST`   | `UserSearch` | Server-side paged search over active users (group member selection) |
| `GET`    | `PermissionManagement` | The assignable module-permission catalog |
| `GET` / `POST` / `POST {id}/key` / `DELETE {id}` | `ExternalSystemManagement` | List, create, new key, deactivate (see [External-system management controller](#external-system-management-controller)) |

> `POST GroupManagement` is an upsert: the client generates the `Guid` for new groups and new
> group-permissions, then posts the whole object. The group is inserted when its id is unknown and
> updated otherwise; permission overrides and membership are reconciled against the payload. The
> payload is validated first, then compared with the stored group so the hooks see only what changes.

## Group management controller

`BaseGroupManagementController` has three abstract hooks: `CanManageGroupAsync`,
`CanGrantPermissionsAsync` and `CanChangeMembershipAsync`. The first runs on every action before
the group's content is read or written; it is the single decision for creating, reading, editing and
deleting a group. The other two run on `POST` only when the save changes permissions (or the
`AssignableByAllUsers` flag) or membership, and receive a `GroupChanges` describing just the
difference with the stored group. The table of hooks, the order of the checks and the example below
are explained under [Breaking changes: group management](#breaking-changes-group-management).

```csharp
using Cause.SecurityManagement.Controllers.Management;

[UserWithPermission(Permissions.CanManageGroups)]
public class GroupManagementController(
    IGroupManagementApiService service,
    IValidator<GroupDto> validator,
    IGroupScopeReader scope)
    : BaseGroupManagementController(service, validator)
{
    protected override Task<bool> CanManageGroupAsync(Guid groupId, bool isNewGroup, CancellationToken cancellationToken)
        => scope.CanManageGroupAsync(groupId, isNewGroup, cancellationToken);

    protected override Task<bool> CanGrantPermissionsAsync(GroupChanges changes, CancellationToken cancellationToken)
    {
        var turnsOnAssignableByAllUsers = changes.AssignableByAllUsersChanged && changes.AssignableByAllUsers;
        var loosensGroup = changes.GrantedModulePermissionIds.Count > 0
            || changes.RemovedDeniedModulePermissionIds.Count > 0
            || turnsOnAssignableByAllUsers;

        // Illustrative rule: removing an allow row and adding a denial are free; granting a
        // permission, lifting a denial (a denial always wins) or turning AssignableByAllUsers on
        // needs a caller who holds what is being handed out.
        return loosensGroup
            ? scope.CanGrantAsync(
                changes.GrantedModulePermissionIds,
                changes.RemovedDeniedModulePermissionIds,
                turnsOnAssignableByAllUsers,
                cancellationToken)
            : Task.FromResult(true);
    }

    protected override Task<bool> CanChangeMembershipAsync(GroupChanges changes, CancellationToken cancellationToken)
        => scope.CanChangeMembersAsync(changes.AddedUserIds, changes.RemovedUserIds, cancellationToken);
}
```

`GET name-availability?name=...&groupId=...` requires `groupId` (400 when missing), runs
`CanManageGroupAsync(groupId, isNewGroup, ...)` before reading any name (403 when refused) and
answers `{ "isAvailable": ... }`. `POST` refuses a name already used by another group (400 on `Name`).
Both rules and the migration of existing duplicate names are described under
[Breaking changes: group management](#breaking-changes-group-management). There is no unique index,
so two concurrent creations can still produce a duplicate. The difference with the stored group is
computed before the write, so a concurrent edit of the same group by another administrator between
the two is not detected.

## External-system management controller

`BaseExternalSystemManagementController` (namespace `Cause.SecurityManagement.Controllers.Management`, route `ExternalSystemManagement`) lets people list external systems, create a system that logs in with an API key, generate a new key for it and deactivate it. It is abstract: the host subclasses it, chooses the permission that protects it, and implements `CanManageExternalSystemsAsync`. The service (`IExternalSystemManagementService`) and the validator (`IValidator<ExternalSystemCreationDto>`) are registered by `InjectSecurityServices<TUser>()`.

```csharp
using Cause.SecurityManagement.Controllers.Management;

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

`Permissions.CanManageExternalSystems` is the host's own permission tag and `IExternalSystemScope` is your own service. Without `[Route]` on the subclass the base route `ExternalSystemManagement` has no `api/` prefix.

| Method | Route | Success | Errors |
|--------|-------|---------|--------|
| `GET` | `ExternalSystemManagement` | `200` list of `ExternalSystemDto` (`Id`, `Name`, `AuthenticationType`, `CertificateSubjectDn`, `IsActive`), ordered by name, with no key | `401`, `403` |
| `POST` | `ExternalSystemManagement` | `201` `ExternalSystemKeyDto` (`Id`, `Name`, `ApiKey`) with `Cache-Control: no-store`; body `ExternalSystemCreationDto` (`Name`) | `400` when the name is missing or over 50 characters; `409` (`externalSystems.name.alreadyUsed`); `401`; `403` |
| `POST` | `ExternalSystemManagement/{externalSystemId}/key` | `200` `ExternalSystemKeyDto` with the new key, `Cache-Control: no-store` | `404` unknown id; `409` `externalSystems.key.certificateSystem` or `externalSystems.key.inactiveSystem`; `401`; `403` |
| `DELETE` | `ExternalSystemManagement/{externalSystemId}` | `204`, also when the system was already inactive | `404` unknown id; `401`; `403` |

- The key is 32 random bytes, encoded in base64url. It is returned once, by the response that creates it, and no endpoint returns it again. The library stores it hashed once the new formats are written, and in clear before that (see [Turn on the new stored formats](#turn-on-the-new-stored-formats)). Show it to the person once and do not log it.
- Only token systems get a key. A certificate system can be listed and deactivated, and a new key for it answers 409, like for an inactive system. The 409 detail is a translation key.
- A new key and a deactivation delete the sessions of the system. An access token already issued stays valid until it expires (15 minutes by default). The sessions are deleted after the save, not in the same transaction: repeat the call if it fails after the save.
- Names are unique, compared case-insensitively on the trimmed name. This is checked on creation, not enforced by an index: two simultaneous creations can both succeed. There is no `Location` header on the `201`, because there is no GET-by-id route.
- Only the `RegularUser` and `Administrator` roles reach the actions: the controller carries `[AuthorizeForUserAndAdministratorRoles]`, which combines with your attribute. A caller that is an external system, a console certificate or a temporary role always gets 403.
- Every action asks `CanManageExternalSystemsAsync` first and answers 403 when it returns `false`. It is abstract so that nobody forgets the decision; a host with no rule beyond its permission attribute returns an explicit `true`. Always put a permission attribute on the subclass: without one, every regular user or administrator that the hook accepts reaches the endpoints. A subclass that overrides an action without calling `base` skips the hook.
- Every action is logged with the caller and the system id, never the key.

## User edition controller

`BaseUserEditionController<TUser, TUserForEdition>` backs the create/read/update form for one user.
Unlike the controllers above, subclassing it with nothing else does not compile — it declares three
abstract members the host must implement, plus an `IValidator<TUserForEdition>` the host must
provide through its constructor, because the library cannot answer any of them from its own data:

```csharp
using Cause.SecurityManagement.Controllers.Management;

[UserWithPermission(Permissions.CanAccessUsers)]
public class UserEditionController(
    IUserNameAvailabilityReader userNameAvailability,
    IValidator<UserForEdition> userValidator,
    IUserVisibilityReader visibility,
    IUserManagementApiService service)
    : BaseUserEditionController<User, UserForEdition>(userNameAvailability, userValidator)
{
    protected override Task<bool> CanEditUserAsync(Guid userId, CancellationToken cancellationToken)
        => visibility.CanSeeUserAsync(userId, cancellationToken);

    protected override Task<bool> CanGrantGroupsAsync(IReadOnlyCollection<Guid> groupIds, CancellationToken cancellationToken)
        => visibility.CanGrantGroupsAsync(groupIds, cancellationToken);

    protected override Task<UserForEdition> ReadForEditionAsync(Guid userId, CancellationToken cancellationToken)
        => service.ReadForEditionAsync(userId, cancellationToken);

    protected override Task<UserSaveResult> WriteForEditionAsync(UserForEdition user, CancellationToken cancellationToken)
        => service.WriteForEditionAsync(user, cancellationToken);
}
```

| Method | Route | Description |
|--------|-------|-------------|
| `GET`  | `UserEdition/{userId}` | The user in its edition shape; deactivated users are not returned (`200` / `403` / `404`) |
| `POST` | `UserEdition` | Create (empty `Id`) or update (populated `Id`) a user (`200` with the new id on create / `204` on update / `400` / `403` / `404`) |
| `GET`  | `UserEdition/username-available` | Whether a user name may be claimed, informational only |

The `[UserWithPermission(...)]` (or `[AdministratorOrUserWithPermission(...)]`) attribute on the
subclass is what restricts *which authenticated callers* may reach this screen at all — the default
authorization convention mentioned above only requires *an* authenticated caller, so a subclass with
no such attribute serves every one of them. `CanEditUserAsync` and `CanGrantGroupsAsync` are the
second, independent gate: which user, and which groups, *this* caller specifically may act on.
`CanEditUserAsync` runs on every save, including creation (its `userId` argument is `Guid.Empty` in
that case); a host that wants creation open to any authenticated caller, as this endpoint behaved
before, must say so explicitly in its override rather than relying on a library default.

## Groups OData feed (owned by the consumer)

The groups data grid is powered by an OData v4 feed at `GET odata/GroupList`. To keep the library
database-agnostic and free of any OData dependency, it provides only the contract shape
`Cause.SecurityManagement.Models.GroupListItem` (`Id`, `Name`, `AssignableByAllUsers`,
`SearchableGroup`, `SearchableUsers`) and the **abstract** `BaseGroupListController`:

```csharp
public abstract class BaseGroupListController : ControllerBase
{
    public abstract IQueryable<GroupListItem> Get();
}
```

The **consuming application owns every OData concern** — `[EnableQuery]`, the EDM model and the
`AddOData` routing. Subclass `BaseGroupListController`, name the subclass `GroupListController` so it
matches the `GroupList` entity set, and implement `Get()`.

The Angular grid filters with
`contains(searchableGroup, '<term>') or contains(searchableUsers, '<term>')`, and the client
lower-cases **and** strips diacritics from the term before sending it. OData `contains` is an exact
substring match, so your feed must expose `SearchableGroup` / `SearchableUsers` **already normalized**
(lower-cased and diacritic-free). Because diacritic stripping is not portable across database engines,
produce these columns in a database view (e.g. PostgreSQL `unaccent()`, MariaDB collation/`CONVERT`)
and map `GroupListItem` to it with `ToView(...)`.

```csharp
// EDM
private static IEdmModel GetEdmModel()
{
    var builder = new ODataConventionModelBuilder();
    builder.EnableLowerCamelCase();
    builder.EntitySet<GroupListItem>("GroupList");
    // … your own entity sets …
    return builder.GetEdmModel();
}

// Registration
services.AddControllers()
    .AddOData(options => options
        .AddRouteComponents("odata", GetEdmModel())
        .Filter().OrderBy().Count().SetMaxTop(null));

// Controller — subclass BaseGroupListController; your normalized view/projection backs the queryable
public class GroupListController(MyDbContext context) : BaseGroupListController
{
    [EnableQuery]
    public override IQueryable<GroupListItem> Get() => context.GroupListView.AsNoTracking();
}
```

> The legacy `BaseGroupManagementController` (`api/groups`) and `BasePermissionManagementController`
> (`api/permissions`) were removed; see
> [Breaking changes: group management](#breaking-changes-group-management).

---

# Permission-Based Endpoint Authorization

Register alongside your existing authorization setup. Call order does not matter:

```csharp
services.AddAuthorizationForRegularUser();
services.AddPermissionBasedAuthorization();
```

Then gate endpoints by permission tag:

```csharp
[AdministratorOrUserWithPermission(Permission.CanEditBuilding)]
public async Task<IActionResult> EditBuilding(...) { }
```

For minimal APIs, use the policy name directly:

```csharp
app.MapPut("/buildings/{id}", EditBuilding)
   .RequireAuthorization(PermissionPolicy.NameFor(Permission.CanEditBuilding, allowAdministrator: true));
```

| Attribute | Administrator | RegularUser | Everyone else |
|---|---|---|---|
| `[AdministratorOrUserWithPermission(tag)]` | passes without a permission lookup | passes only with the permission | 403 |
| `[UserWithPermission(tag)]` | 403 | passes only with the permission | 403 |

## The gate can only make an endpoint stricter

The generated policy **inherits your application's `FallbackPolicy`** and adds the
permission requirement on top. A decorated endpoint is therefore always at least as
strict as an undecorated one.

The consequence surprises people: under `AddAuthorizationForRegularUser`, whose baseline
is `RequireRole(RegularUser)`, an **Administrator is denied even by
`[AdministratorOrUserWithPermission]`**. Administrators pass only where your baseline
already admits them, such as `AddAuthorizationForRegularUserKeycloakAndApiCertificate`.

Your authentication scheme list must live on `FallbackPolicy`. Schemes configured only
on `DefaultPolicy` are not inherited.

## Unsupported registrations

| Registration | Why |
|---|---|
| `AddAuthorizationForKeycloakAndRegularUserSchemes` | Its baseline admits only `Administrator`, whom the gate passes unconditionally, so `[AdministratorOrUserWithPermission]` is a **no-op** and `[UserWithPermission]` denies everyone. |
| `AddAuthorizationForExternalSystem` | Its baseline admits only `ExternalSystem`, which the gate always denies, so both attributes deny everyone. |

Neither is unsafe — both simply leave the gate with nothing useful to do.

## Choosing between the two attributes

`Administrator` is granted to **every Keycloak-authenticated principal** and never by
this library's own login path, so the two roles are mutually exclusive.

- **Using Keycloak?** Use `[AdministratorOrUserWithPermission]`.
- **Not using Keycloak?** You have no `Administrator` principals, so
  `[UserWithPermission]` is equivalent and reads more honestly.

> **`[UserWithPermission]` denies every Keycloak-authenticated principal.** Do not reach
> for the shorter name assuming it is the more general one.

## Other behaviors worth knowing

- **Stacking ANDs.** Two attributes on one action require **both** permissions, and a
  controller-level attribute combines with an action-level one. Mixing the two attribute
  types denies Administrators.
- **`[AllowAnonymous]` disables the gate entirely**, including when inherited from a base
  controller.
- **Tags are compared exactly**, case-sensitively. `"caneditbuilding"` does not match a
  stored `CanEditBuilding`; it silently denies everyone.
- **`Console`/`ApiCertificate` principals are always denied** on gated endpoints, even
  where your baseline admits them. Retrofitting an attribute onto an endpoint a console
  integration uses will break it.

## Referencing tags safely

Declare your tags as constants so a typo is a compile error:

```csharp
public static class Permission
{
    public const string CanEditBuilding = "CanEditBuilding";
}
```

Optionally warn at startup about tags missing from the permission catalog:

```csharp
services.AddPermissionBasedAuthorization(validateTagsAtStartup: true);
```

This logs one warning per unknown tag and never fails startup.

## Performance

One database read per request per user; the merged permission set is memoized for the
request. Administrators are never looked up. There is no cross-request cache, so
revoking a permission takes effect on the next request.

---

# Cause.SecurityManagement.Wolverine

A separate NuGet package (`Cause.SecurityManagement.Wolverine`) that provides Wolverine HTTP endpoints and sagas as an alternative to the MVC-based `Cause.SecurityManagement` package. Use this when your API is built on [Wolverine](https://wolverine.netlify.app/) instead of (or alongside) traditional ASP.NET Core controllers.

## Installation

```
dotnet add package Cause.SecurityManagement.Wolverine
```

This package depends on `Cause.SecurityManagement.Core` and `WolverineFx.Http`. You do **not** need `Cause.SecurityManagement` (the HTTP/MVC package).

## Setup

### 1. Register core security services

Same as the Http package — call `InjectSecurityServices` before Wolverine:

```csharp
builder.Services.Configure<SecurityConfiguration>(builder.Configuration.GetSection("APIConfig"));
builder.Services.InjectSecurityServices<UserAuthenticator<User>, User>(options =>
{
    options.UseMultiFactorAuthentication();
    options.SetValidationCodeSender<MySmsSender>();
});
```

### 2. Add Wolverine with security handlers

Call `AddSecurityManagementHandlers()` inside your `UseWolverine` configuration. This registers all endpoint classes and sagas from the package via Wolverine's assembly scanning:

```csharp
builder.Host.UseWolverine(opts =>
{
    opts.AddSecurityManagementHandlers();
});
```

### 2b. Register the group management authorizer

The group endpoints (`GET`/`POST`/`DELETE /GroupManagement`) ask the host who may manage a group
through `IGroupManagementAuthorizer` (`Cause.SecurityManagement.Core.Services.Management`), the
counterpart of the abstract hooks of the MVC `BaseGroupManagementController`. The library registers
no implementation. Register your own, scoped like the services it reads from:

```csharp
builder.Services.AddScoped<IGroupManagementAuthorizer, MyGroupManagementAuthorizer>();
```

The endpoints take the authorizer as a parameter, so a missing registration fails before the
endpoint body runs: at code generation (at startup in Static mode, on first use in Dynamic mode), or as
a per-request error under a service-location policy that allows it. It is never a skipped check. The
first three methods, and when each one is called, are described under
[Breaking changes: group management](#breaking-changes-group-management). Never implement them as an
unconditional `true`.

Every Wolverine management endpoint, `POST /UserSearch` and `GET /PermissionManagement` included, first asks
`IGroupManagementAuthorizer.CanAccessGroupManagementAsync` and answers `403` when it returns `false`,
before any service is called. They also require the `RegularUser` or `Administrator` role. `GET /api/Me` is registered once, from the
`Cause.SecurityManagement.Wolverine.ExternalSystem` assembly that `AddSecurityManagementHandlers()` already includes.

### 3. Map Wolverine HTTP endpoints

In your `WebApplication` pipeline, map the Wolverine HTTP endpoints as you would normally:

```csharp
var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();

app.MapWolverineEndpoints();

app.Run();
```

### Minimal example `Program.cs`

```csharp
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Wolverine;

var builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<SecurityConfiguration>(builder.Configuration.GetSection("APIConfig"));
builder.Services.InjectSecurityServices<UserAuthenticator<User>, User>();

// Add JWT authentication
var secConfig = builder.Configuration.GetSection("APIConfig").Get<SecurityConfiguration>();
builder.Services.AddTokenAuthentication(secConfig);
builder.Services.AddAuthorizationForRegularUser();

builder.Host.UseWolverine(opts =>
{
    opts.AddSecurityManagementHandlers();
    // your other Wolverine configuration …
});

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();
app.MapWolverineEndpoints();
app.Run();
```

## Provided HTTP endpoints

All routes mirror the ones provided by `Cause.SecurityManagement` so existing clients are fully compatible.

| Method | Route | Auth | Description |
|--------|-------|------|-------------|
| `POST` | `/api/Authentication/Logon` | Anonymous | Login with body or base64 `auth` header (`429` with `Retry-After`: after 5 failed logins of a user name within 15 minutes, one attempt after 30 seconds, doubling with each further failure up to 5 minutes; with the opt-in lock by client address, also 15 minutes per user name and client address) |
| `POST` | `/api/Authentication/Refresh` | Anonymous | Refresh user access token (`401` `Token-Invalid` when the user is inactive, must reset the password, lacks the login permission, or the session is temporary) |
| `GET`  | `/api/Authentication/validationCode` | `UserLoginWithMultiFactor` | Send new MFA code (`429` with `Retry-After` beyond 2 per 10 minutes per user) |
| `POST` | `/api/Authentication/ValidationCode` | `UserLoginWithMultiFactor` | Verify MFA code (`400` when invalid; the code is deleted after 5 failures) |
| `POST` | `/api/Authentication/State` | — | Check if refresh token is still valid (`false` for a blank value) |
| `POST` | `/api/Authentication/RecoverAccount` | Anonymous | Initiate account recovery (`204` whether or not the account exists; `429` with `Retry-After` beyond 2 per 10 minutes per user name or email) |
| `POST` | `/api/Authentication/RecoverAccountValidation` | Anonymous | Validate recovery code (`400` when invalid; `429` with `Retry-After` beyond 10 per 10 minutes per user name or email) |
| `POST` | `/api/Authentication/PasswordSetup` | `UserPasswordSetup / UserRecovery` | Set password (forced change or account recovery; single-use token; `400` when blank or when a password rule is not met, `401` when the token was already used, `403` for `RegularUser`) |
| `GET`  | `/api/Authentication/Permissions` | `RegularUser / Administrator` | Get current user permissions |
| `GET`  | `/api/Authentication/VersionValidator/{v}/Latest` | Anonymous | Check if version is latest |
| `GET`  | `/api/Authentication/VersionValidator/{v}` | Anonymous | Check if version is valid |
| `POST` | `/api/ExternalSystemAuthentication/Logon` | Anonymous | External system login |
| `POST` | `/api/Authentication/LogonForExternalSystem` | Anonymous | Legacy alias |
| `POST` | `/api/ExternalSystemAuthentication/Refresh` | Anonymous | External system token refresh |
| `POST` | `/api/Authentication/RefreshForExternalSystem` | Anonymous | Legacy alias |
| `GET`  | `/api/KeycloakConfiguration` | Anonymous | Returns Keycloak config for web clients |
| `GET`  | `/api/Me` | `RegularUser / Administrator / Console / ExternalSystem` | Returns current user claims (registered once, from the ExternalSystem assembly) |
| `DELETE` | `/GroupManagement/{groupId:guid}` | `RegularUser / Administrator` + `IGroupManagementAuthorizer` | Delete a group and its dependents (`403` when refused) |
| `POST` | `/GroupManagement` | `RegularUser / Administrator` + `IGroupManagementAuthorizer` | Upsert a group, its permissions and membership (`403` when refused) |
| `GET`  | `/GroupManagement/{groupId:guid}` | `RegularUser / Administrator` + `IGroupManagementAuthorizer` | Full group payload (`403` when refused) |
| `GET`  | `/GroupManagement/name-availability` | `RegularUser / Administrator` + `IGroupManagementAuthorizer` | Whether a group name is free, `groupId` required (`400` when missing, `403` when refused) |
| `POST` | `/UserSearch` | `RegularUser / Administrator` + `IGroupManagementAuthorizer.CanAccessGroupManagementAsync` | Paged active-user search for group member selection (`403` when refused) |
| `GET`  | `/PermissionManagement` | `RegularUser / Administrator` + `IGroupManagementAuthorizer.CanAccessGroupManagementAsync` | Assignable module-permission catalog (`403` when refused) |

The group & permission management endpoints mirror the routes of the MVC package (see
[Group & Permission Management API](#group--permission-management-api)) and reuse the same
asynchronous, cancellation-aware services. The groups OData feed remains the consumer's
responsibility in both hosting models.

## Sagas

The package includes two Wolverine sagas for multi-step authentication flows. These are useful when you want to drive the login or recovery flow via the message bus rather than directly from HTTP endpoints (e.g. for background processing, retries, or custom orchestration).

### `UserLoginSaga`

Manages the multi-factor authentication login flow. Correlates on the authenticated user's `Guid` ID.

```
StartUserLogin(UserId)
    → saga created, MFA code already sent by LoginAsync
ResendLoginCode(UserId, CommunicationType)
    → new code sent
VerifyLoginCode(UserId, Code)
    → returns LoginResult, saga completed
```

**Usage** — publish from your own code after a login that returns `MustVerifyCode = true`:

```csharp
// After calling LoginAsync and seeing MustVerifyCode is true:
await bus.PublishAsync(new StartUserLogin(loginResult.IdUser));

// When user submits the code:
var fullResult = await bus.InvokeAsync<LoginResult>(new VerifyLoginCode(userId, submittedCode));
```

### `AccountRecoverySaga`

Manages the account recovery flow. Correlates on the trimmed username / email string.

```
StartAccountRecovery(UsernameOrEmail)
    → saga created, recovery code sent via email
ValidateAccountRecovery(UsernameOrEmail, ValidationCode)
    → returns LoginResult (MustChangePassword = true), saga completed
```

**Usage**:

```csharp
await bus.PublishAsync(new StartAccountRecovery(email));

// When user submits the recovery code:
var recoveryToken = await bus.InvokeAsync<LoginResult>(new ValidateAccountRecovery(email, code));
// recoveryToken.MustChangePassword == true — direct user to password setup
```

## Architecture

The Wolverine package uses a **vertical slices** layout. Each feature is fully self-contained in a single file under `Features/`:

```
Features/
  Authentication/
    Logon.cs
    Refresh.cs
    SendValidationCode.cs
    VerifyValidationCode.cs
    GetAuthenticationState.cs
    RecoverAccount.cs
    ValidateRecoverAccount.cs
    SetPassword.cs
    GetPermissions.cs
    MobileVersionEndpoints.cs
  ExternalSystem/
    Logon.cs
    Refresh.cs
  Keycloak/
    GetConfiguration.cs
  Sagas/
    Login/
      LoginMessages.cs       ← StartUserLogin, ResendLoginCode, VerifyLoginCode
      UserLoginSaga.cs
    Recovery/
      RecoveryMessages.cs    ← StartAccountRecovery, ValidateAccountRecovery
      AccountRecoverySaga.cs
```

