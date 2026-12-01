using Cause.SecurityManagement.Wolverine.ExternalSystem;
using Wolverine;

namespace Cause.SecurityManagement.Wolverine;

/// <summary>
/// Extension methods for registering Cause.SecurityManagement Wolverine message handlers and sagas.
/// </summary>
public static class WolverineServiceCollectionExtensions
{
    /// <summary>
    /// Registers Cause.SecurityManagement Wolverine handlers and sagas with the Wolverine bus,
    /// including the ExternalSystem authentication endpoints (logon/refresh).
    /// Call this inside your <c>UseWolverine</c> configuration action.
    /// </summary>
    /// <remarks>
    /// The group endpoints (<c>GET</c>, <c>POST</c> and <c>DELETE</c> on <c>/GroupManagement</c>) ask the
    /// host who may manage a group through <c>IGroupManagementAuthorizer</c>, which also gates
    /// <c>/UserSearch</c> and <c>/PermissionManagement</c> through <c>CanAccessGroupManagementAsync</c>. The library registers no
    /// implementation: register your own, for example
    /// <c>builder.Services.AddScoped&lt;IGroupManagementAuthorizer, MyGroupManagementAuthorizer&gt;()</c>.
    /// The endpoints take the authorizer as a parameter, so a host without a registration gets a
    /// Wolverine resolution error rather than endpoints that skip the check.
    /// </remarks>
    /// <example>
    /// builder.Host.UseWolverine(opts =>
    /// {
    ///     opts.AddSecurityManagementHandlers();
    /// });
    /// builder.Services.AddScoped&lt;IGroupManagementAuthorizer, MyGroupManagementAuthorizer&gt;();
    /// </example>
    public static WolverineOptions AddSecurityManagementHandlers(this WolverineOptions opts)
    {
        opts.Discovery.IncludeAssembly(typeof(WolverineServiceCollectionExtensions).Assembly);
        opts.AddExternalSystemEndpoints();
        return opts;
    }
}
