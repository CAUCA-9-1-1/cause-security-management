using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Services.Management;
using Cause.SecurityManagement.Models.DataTransferObjects.Management;
using FluentValidation;
using Microsoft.AspNetCore.Http;
using Wolverine.Http;

namespace Cause.SecurityManagement.Wolverine.Features.Management;

public class SaveGroupEndpoint
{
    private const string UnassignableMembersMessage = "Every added user must exist and be active.";
    private const string DuplicateNameMessage = "Another group already uses this name.";

    [WolverinePost("/GroupManagement")]
    [AuthorizeForUserAndAdministratorRoles]
    public static async Task<IResult> Handle(
        GroupDto group,
        IGroupManagementApiService groupService,
        IGroupManagementAuthorizer authorizer,
        IValidator<GroupDto> validator,
        CancellationToken cancellationToken)
    {
        if (!await authorizer.CanAccessGroupManagementAsync(cancellationToken))
            return Results.StatusCode(StatusCodes.Status403Forbidden);

        var validation = await validator.ValidateAsync(group, cancellationToken);
        if (!validation.IsValid)
            return Results.ValidationProblem(validation.ToDictionary());

        var isNewGroup = !await groupService.GroupExistsAsync(group.Id, cancellationToken);
        if (!await authorizer.CanManageGroupAsync(group.Id, isNewGroup, cancellationToken))
            return Results.StatusCode(StatusCodes.Status403Forbidden);

        if (!await groupService.IsGroupNameAvailableAsync(group.Name, group.Id, cancellationToken))
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                [nameof(GroupDto.Name)] = [DuplicateNameMessage],
            });
        }

        var unassignableMemberIds = await groupService.GetUnassignableMemberIdsAsync(group, cancellationToken);
        if (unassignableMemberIds.Count > 0)
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                [nameof(GroupDto.Users)] = [UnassignableMembersMessage],
            });
        }

        var changes = await groupService.GetChangesAsync(group, cancellationToken);
        if (changes.ChangesPermissions && !await authorizer.CanGrantPermissionsAsync(changes, cancellationToken))
            return Results.StatusCode(StatusCodes.Status403Forbidden);

        if (changes.ChangesMembership && !await authorizer.CanChangeMembershipAsync(changes, cancellationToken))
            return Results.StatusCode(StatusCodes.Status403Forbidden);

        return Results.Ok(await groupService.SaveGroupAsync(group, cancellationToken));
    }
}
