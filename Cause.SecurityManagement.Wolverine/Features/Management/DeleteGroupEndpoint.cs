using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Services.Management;
using Microsoft.AspNetCore.Http;
using Wolverine.Http;

namespace Cause.SecurityManagement.Wolverine.Features.Management;

public class DeleteGroupEndpoint
{
    [WolverineDelete("/GroupManagement/{groupId:guid}")]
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

        return await groupService.DeleteGroupAsync(groupId, cancellationToken)
            ? Results.NoContent()
            : Results.NotFound();
    }
}
