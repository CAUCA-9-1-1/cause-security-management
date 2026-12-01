using System.Reflection;
using System.Security.Claims;
using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Wolverine;
using Microsoft.AspNetCore.Http;
using NUnit.Framework;
using Wolverine.Http;
using CurrentUserEndpoint = Cause.SecurityManagement.Wolverine.ExternalSystem.Features.Me.GetCurrentUserEndpoint;

namespace Cause.SecurityManagement.Wolverine.Tests.Features.ExternalSystem;

[TestFixture]
public class CurrentUserEndpointTests
{
    private const string CurrentUserRoute = "/api/Me";

    [Test]
    public void AuthenticatedCaller_WhenGettingCurrentUser_ShouldReturnOk()
    {
        var httpContext = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sid", "some-id")], "Test")),
        };

        var result = CurrentUserEndpoint.Handle(httpContext);

        result.Should().BeAssignableTo<IStatusCodeHttpResult>().Which.StatusCode.Should().Be(StatusCodes.Status200OK);
    }

    [Test]
    public void BothWolverineAssemblies_WhenScanned_ShouldDeclareTheCurrentUserRouteOnce()
    {
        Assembly[] assemblies = [typeof(WolverineServiceCollectionExtensions).Assembly, typeof(CurrentUserEndpoint).Assembly];

        var declarations = assemblies
            .SelectMany(assembly => assembly.GetTypes())
            .SelectMany(type => type.GetMethods(BindingFlags.Public | BindingFlags.Static))
            .SelectMany(method => method.GetCustomAttributes<WolverineGetAttribute>())
            .Count(attribute => attribute.Template == CurrentUserRoute);

        declarations.Should().Be(1);
    }

    [Test]
    public void CurrentUserEndpoint_WhenInspected_ShouldRequireAnAuthenticatedRole()
    {
        var handler = typeof(CurrentUserEndpoint).GetMethod(nameof(CurrentUserEndpoint.Handle));

        handler!.GetCustomAttributes<AuthorizeForUserAdministratorAndCertificateRolesAttribute>().Should().ContainSingle();
    }
}
