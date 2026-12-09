using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Integration.Tests.Infrastructure;
using Cause.SecurityManagement.Integration.Tests.TestData;
using Cause.SecurityManagement.Models;
using Microsoft.EntityFrameworkCore;
using NUnit.Framework;

namespace Cause.SecurityManagement.Integration.Tests.Authentication;

/// <summary>
/// Plays a logout or a deactivation that deletes the session row between the read and the save of a refresh. The
/// rows are stored as is, so that the refresh always writes them (a JWT issued in the same second as the login would
/// otherwise be identical and leave nothing to save).
/// </summary>
[TestFixture]
public class RefreshRaceTests : IntegrationTestBase
{
    private const string RefreshToken = "refresh-stored-as-is";

    private void DeleteRowsBeforeTheNextSave(Action<TestSecurityContext> delete)
    {
        var deleted = false;
        Context.SavingChanges += (_, _) =>
        {
            if (deleted)
                return;
            deleted = true;
            using var otherContext = DatabaseFixture.CreateContext();
            delete(otherContext);
        };
    }

    [Test]
    public async Task UserSessionDeletedBeforeTheSave_WhenRefreshing_IsRefusedAsAnInvalidSession()
    {
        var user = new UserBuilder(Context, TestConfiguration.PackageName).Build();
        var accessToken = Resolve<ITokenGenerator>().GenerateAccessToken(user.Id.ToString(), user.UserName, SecurityRoles.User);
        Context.UserTokens.Add(new UserToken { IdUser = user.Id, AccessToken = accessToken, RefreshToken = RefreshToken, ForIssuer = TestConfiguration.Issuer, Role = SecurityRoles.User, ExpiresOn = DateTime.Now.AddHours(1) });
        Context.SaveChanges();
        DeleteRowsBeforeTheNextSave(otherContext => otherContext.UserTokens.Where(token => token.IdUser == user.Id).ExecuteDelete());

        var act = () => Resolve<IUserTokenRefresher>().GetNewAccessTokenAsync(accessToken, RefreshToken);

        (await act.Should().ThrowAsync<InvalidTokenUserException>())
            .WithInnerException<DbUpdateConcurrencyException>();
    }

    [Test]
    public async Task ExternalSystemSessionDeletedBeforeTheSave_WhenRefreshing_IsRefusedAsAnInvalidSession()
    {
        var system = new ExternalSystemBuilder(Context).Build();
        var accessToken = Resolve<ITokenGenerator>().GenerateAccessToken(system.Id.ToString(), system.Name, SecurityRoles.ExternalSystem);
        Context.ExternalSystemTokens.Add(new ExternalSystemToken { IdExternalSystem = system.Id, AccessToken = accessToken, RefreshToken = RefreshToken, ForIssuer = TestConfiguration.Issuer, Role = SecurityRoles.ExternalSystem, ExpiresOn = DateTime.Now.AddHours(1) });
        Context.SaveChanges();
        DeleteRowsBeforeTheNextSave(otherContext => otherContext.ExternalSystemTokens.Where(row => row.IdExternalSystem == system.Id).ExecuteDelete());

        var act = () => Resolve<IExternalSystemAuthenticationService>().RefreshAccessTokenAsync(accessToken, RefreshToken);

        (await act.Should().ThrowAsync<InvalidTokenUserException>())
            .WithInnerException<DbUpdateConcurrencyException>();
    }
}
