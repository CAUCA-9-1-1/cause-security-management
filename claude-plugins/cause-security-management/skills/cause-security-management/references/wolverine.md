# Wolverine hosting

## What is published

| Package | Status | Content |
|---|---|---|
| `Cause.SecurityManagement.Wolverine.ExternalSystem` | Published (11.0.0) | `POST /api/ExternalSystemAuthentication/Logon` and `/Refresh`, their legacy aliases `/api/Authentication/LogonForExternalSystem` and `/RefreshForExternalSystem`, and `GET /api/Me` |
| `Cause.SecurityManagement.Wolverine` | **Not published** (`IsPackable=false`, `10.2.0-experimental5`; ADR `2026-06-04-exclude-wolverine-from-published-release-set`) | User authentication endpoints, group and permission management endpoints, login and recovery sagas |

The repository README still shows `dotnet add package Cause.SecurityManagement.Wolverine`. That
package cannot be restored from the feed. A Wolverine API that needs internal-user login today keeps
the MVC `AuthenticationController` (`Cause.SecurityManagement` + `InjectSecurityControllers()`)
alongside its Wolverine endpoints, or waits for the package to be published. Ask before planning
around the unpublished package.

## External-system endpoints

```csharp
builder.Services.Configure<SecurityConfiguration>(builder.Configuration.GetSection("APIConfig"));
builder.Services.InjectSecurityServices<User>();
builder.Services.AddExternalSystemTokenAuthentication(securityConfiguration); // or AddDualExternalSystemAuthentication
builder.Services.AddAuthorizationForExternalSystem();

builder.Host.UseWolverine(opts =>
{
    opts.AddExternalSystemEndpoints();
});

app.UseAuthentication();
app.UseAuthorization();
app.MapWolverineEndpoints();
```

`AddExternalSystemEndpoints()` (namespace `Cause.SecurityManagement.Wolverine.ExternalSystem`) adds
the endpoint assemblies to Wolverine discovery. It needs `InjectSecurityServices` for
`IExternalSystemAuthenticationService` and the repositories.

The package depends only on `Core` and `WolverineFx.Http`. `AddExternalSystemTokenAuthentication`
and `AddDualExternalSystemAuthentication` live in the `Cause.SecurityManagement` (MVC) package, so a
Wolverine-only API references it for token authentication; certificate-only APIs can use
`AddExternalCertificateAuthentication` from `Core`. For Wolverine conventions
(handlers, codegen, `TypeLoadMode`), use the `wolverine-dotnet` skill.

## Full package (unpublished) — for reference

When `Cause.SecurityManagement.Wolverine` is published, `opts.AddSecurityManagementHandlers()` adds its
whole assembly to discovery and calls `AddExternalSystemEndpoints()`. Its routes mirror the MVC
controllers (`/api/Authentication/*`, `/api/KeycloakConfiguration`, `/GroupManagement`, `/UserSearch`,
`/PermissionManagement`), so existing clients keep working. It has no equivalent of
`BaseUserEditionController`, `BaseUserPermissionDetailsController` or the OData list controllers. The
OData group feed stays the host's responsibility, as with MVC.

- The group endpoints (`GET` and `DELETE /GroupManagement/{groupId:guid}`, `POST /GroupManagement`,
  `GET /GroupManagement/name-availability`) take an `IGroupManagementAuthorizer`
  (`Cause.SecurityManagement.Core.Services.Management`) with the same three methods and call order as
  the MVC hooks (see [management-controllers.md](management-controllers.md)). A fourth method,
  `CanAccessGroupManagementAsync`, is the screen-level check an MVC host puts in a permission attribute:
  every management endpoint, `/UserSearch` and `/PermissionManagement` included, asks it first (403 when
  refused). These endpoints also require the `RegularUser` or `Administrator` role (401 without a session). The library registers no
  implementation: register your own, or the endpoints fail to resolve.

  ```csharp
  builder.Services.AddScoped<IGroupManagementAuthorizer, MyGroupManagementAuthorizer>();
  ```
- `GET /api/Me` comes from the ExternalSystem assembly only, so it is registered once.
- Since 11.2 every handler takes a `CancellationToken` (no default). `GetAuthenticationStateEndpoint.Handle`
  became `HandleAsync`; in the ExternalSystem package `ExternalSystemLogonEndpoint.Handle` became
  `HandleAsync` and `HandleLegacy` became `HandleLegacyAsync`. Routes are unchanged.
- `SetPasswordEndpoint.HandleAsync` takes an `IPasswordRuleValidator` (injected by Wolverine) and answers 400
  with a `ValidationProblemDetails` on `NewPassword` when a password rule is not met (keys
  `password.minimumLength`, `password.digit`, `password.lowercase`, `password.uppercase`,
  `password.specialCharacter`), before the token is consumed.
- The refresh endpoints follow the 11.2 refusals (inactive user, password to reset, login permission,
  temporary session: 401 `Token-Invalid`). There is no logout endpoint and no external-system management
  endpoint in the Wolverine package: a Wolverine host that needs them keeps the MVC controllers beside it.
- `/api/Authentication/PasswordSetup` accepts only `UserPasswordSetup` and `UserRecovery`, with the
  same single-use token rule as MVC.
- `Logon` and `PasswordSetup` answer 503 + `Retry-After` when password hashing stays busy past the wait
  limit, as on MVC (see [setup.md](setup.md)).

Sagas:
- `UserLoginSaga`, correlated on the user id: `StartUserLogin(userId)` after a login returning
  `MustVerifyCode = true`, then `ResendLoginCode(userId, communicationType)` or
  `VerifyLoginCode(userId, code)` → `LoginResult`.
- `AccountRecoverySaga`, correlated on the trimmed user name or email:
  `StartAccountRecovery(usernameOrEmail)`, then `ValidateAccountRecovery(usernameOrEmail, code)` →
  `LoginResult` with `MustChangePassword = true`.
