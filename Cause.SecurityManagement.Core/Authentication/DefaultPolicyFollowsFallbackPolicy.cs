using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;

namespace Cause.SecurityManagement.Core.Authentication;

/// <summary>
/// Makes a bare <c>[Authorize]</c> mean exactly the host's FallbackPolicy. ASP.NET's DefaultPolicy only
/// requires an authenticated user, so without this a token that the FallbackPolicy rejects (for
/// example one carrying only a temporary role) would pass on a bare <c>[Authorize]</c> endpoint.
/// Runs after every Configure delegate, so it sees the FallbackPolicy they set.
/// A host without a FallbackPolicy keeps the framework's DefaultPolicy.
/// </summary>
public class DefaultPolicyFollowsFallbackPolicy : IPostConfigureOptions<AuthorizationOptions>
{
    public void PostConfigure(string name, AuthorizationOptions options)
    {
        if (options.FallbackPolicy is not null)
            options.DefaultPolicy = options.FallbackPolicy;
    }
}
