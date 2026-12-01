using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Services.Management;
using Cause.SecurityManagement.Models.DataTransferObjects.Management;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Wolverine.Http;

namespace Cause.SecurityManagement.Wolverine.Features.Management;

public class GetPermissionCatalogEndpoint
{
    [WolverineGet("/PermissionManagement")]
    [AuthorizeForUserAndAdministratorRoles]
    [ProducesResponseType<List<PermissionDto>>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [EndpointSummary("Gets the catalog of permissions that can be granted to a group")]
    [EndpointDescription("Requires a user or administrator whom the host allows to use group management; 401 without a session, 403 otherwise.")]
    public static async Task<IResult> Handle(
        IPermissionCatalogService permissionService,
        IGroupManagementAuthorizer authorizer,
        CancellationToken cancellationToken)
    {
        if (!await authorizer.CanAccessGroupManagementAsync(cancellationToken))
            return Results.StatusCode(StatusCodes.Status403Forbidden);

        return Results.Ok(await permissionService.GetPermissionsAsync(cancellationToken));
    }
}
