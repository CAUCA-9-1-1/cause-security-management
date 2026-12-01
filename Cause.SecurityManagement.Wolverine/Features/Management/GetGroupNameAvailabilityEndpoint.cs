using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Services.Management;
using Cause.SecurityManagement.Models.DataTransferObjects.Management;
using Microsoft.AspNetCore.Http;
using Wolverine.Http;

namespace Cause.SecurityManagement.Wolverine.Features.Management;

public class GetGroupNameAvailabilityEndpoint
{
    [WolverineGet("/GroupManagement/name-availability")]
    [AuthorizeForUserAndAdministratorRoles]
    public static async Task<IResult> Handle(
        string? name,
        Guid? groupId,
        IGroupManagementApiService groupService,
        IGroupManagementAuthorizer authorizer,
        CancellationToken cancellationToken)
    {
        if (!await authorizer.CanAccessGroupManagementAsync(cancellationToken))
            return Results.StatusCode(StatusCodes.Status403Forbidden);

        if (groupId is null)
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["groupId"] = ["The groupId query parameter is required and must be a GUID."],
            });
        }

        var isNewGroup = !await groupService.GroupExistsAsync(groupId.Value, cancellationToken);
        if (!await authorizer.CanManageGroupAsync(groupId.Value, isNewGroup, cancellationToken))
            return Results.StatusCode(StatusCodes.Status403Forbidden);

        var isAvailable = await groupService.IsGroupNameAvailableAsync(name!, groupId, cancellationToken);
        return Results.Ok(new GroupNameAvailabilityDto { IsAvailable = isAvailable });
    }
}
