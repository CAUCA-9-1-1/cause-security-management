using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Services.Management;
using Microsoft.AspNetCore.Http;
using Wolverine.Http;

namespace Cause.SecurityManagement.Wolverine.Features.Management;

public class GetGroupEndpoint
{
    [WolverineGet("/GroupManagement/{groupId:guid}")]
    [AuthorizeForUserAndAdministratorRoles]
    public static async Task<IResult> Handle(
        Guid groupId,
        IGroupManagementApiService groupService,
        IGroupManagementAuthorizer authorizer,
        CancellationToken cancellationToken)
    {
        if (!await authorizer.CanAccessGroupManagementAsync(cancellationToken))
            return Results.StatusCode(StatusCodes.Status403Forbidden);

        if (!await authorizer.CanManageGroupAsync(groupId, false, cancellationToken))
            return Results.StatusCode(StatusCodes.Status403Forbidden);

        var group = await groupService.GetGroupAsync(groupId, cancellationToken);
        return group is null ? Results.NotFound() : Results.Ok(group);
    }
}
