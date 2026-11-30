using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Reflection;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc.ApplicationParts;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Cause.SecurityManagement.Tests.TestHosting;

public sealed class HeaderAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory loggerFactory,
    UrlEncoder encoder)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, loggerFactory, encoder)
{
    public const string SchemeName = "TestScheme";
    public const string RoleHeader = "X-Test-Role";
    public const string SidHeader = "X-Test-Sid";

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue(RoleHeader, out var role))
            return Task.FromResult(AuthenticateResult.NoResult());

        var claims = new List<Claim>();
        foreach (var singleRole in role.ToString().Split(','))
            claims.Add(new Claim(ClaimTypes.Role, singleRole));
        if (Request.Headers.TryGetValue(SidHeader, out var sid))
            claims.Add(new Claim(JwtRegisteredClaimNames.Sid, sid.ToString()));

        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, SchemeName));
        return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(principal, SchemeName)));
    }
}

public sealed class SingleControllerPart(Type controllerType) : ApplicationPart, IApplicationPartTypeProvider
{
    public override string Name => nameof(SingleControllerPart);

    public IEnumerable<TypeInfo> Types => [controllerType.GetTypeInfo()];
}
