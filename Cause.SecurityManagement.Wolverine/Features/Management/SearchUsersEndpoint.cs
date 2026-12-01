using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Services.Management;
using Cause.SecurityManagement.Models.DataTransferObjects.Management;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Wolverine.Http;

namespace Cause.SecurityManagement.Wolverine.Features.Management;

public class SearchUsersEndpoint
{
    [WolverinePost("/UserSearch")]
    [AuthorizeForUserAndAdministratorRoles]
    [ProducesResponseType<UserSearchResultDto>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [EndpointSummary("Searches the users that can be picked as members of a group")]
    [EndpointDescription("Requires a user or administrator whom the host allows to use group management; 401 without a session, 403 otherwise.")]
    public static async Task<IResult> Handle(
        UserSearchRequestDto request,
        IUserSearchService userSearchService,
        IGroupManagementAuthorizer authorizer,
        CancellationToken cancellationToken)
    {
        if (!await authorizer.CanAccessGroupManagementAsync(cancellationToken))
            return Results.StatusCode(StatusCodes.Status403Forbidden);

        return Results.Ok(await userSearchService.SearchUsersAsync(request, cancellationToken));
    }
}
