using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Core.Services;
using Microsoft.AspNetCore.Http;
using Wolverine.Http;

namespace Cause.SecurityManagement.Wolverine.Features.Authentication;

public class GetAuthenticationStateEndpoint
{
    [WolverinePost("/api/Authentication/State")]
    public static async Task<IResult> HandleAsync(
        AuthenticationStateRequest body,
        IEntityAuthenticator authenticator,
        CancellationToken cancellationToken)
    {
        return Results.Ok(await authenticator.IsLoggedInAsync(body.RefreshToken, cancellationToken));
    }
}
