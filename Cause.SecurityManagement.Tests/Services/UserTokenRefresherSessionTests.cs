using System;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.Configuration;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Services;

[TestFixture]
public class UserTokenRefresherSessionTests
{
    private const string SomeAccessToken = "some-expired-access-token";
    private const string SomeRefreshToken = "some-refresh-token";
    private const string NewAccessToken = "new-access-token";
    private const string LoginPermission = "CanLogIn";

    private SecurityConfiguration configuration;
    private IUserRepository<User> repository;
    private ITokenGenerator tokenGenerator;
    private ITokenReader tokenReader;
    private IUserPermissionService userPermissions;
    private IStoredSecretFormatPolicy formatPolicy;
    private User someUser;
    private UserToken someUserToken;

    [SetUp]
    public void SetUpTest()
    {
        configuration = new SecurityConfiguration { Issuer = "FCP", RequiredPermissionForLogin = LoginPermission };
        repository = Substitute.For<IUserRepository<User>>();
        tokenGenerator = Substitute.For<ITokenGenerator>();
        tokenReader = Substitute.For<ITokenReader>();
        userPermissions = Substitute.For<IUserPermissionService>();
        formatPolicy = Substitute.For<IStoredSecretFormatPolicy>();
        formatPolicy.WritesNewFormats.Returns(true);

        someUser = new User { Id = Guid.NewGuid(), UserName = "Papouche128", IsActive = true };
        someUserToken = new UserToken { IdUser = someUser.Id, AccessToken = SomeAccessToken, RefreshToken = SomeRefreshToken, Role = SecurityRoles.User, ForIssuer = "FCP" };
        repository.GetEntityByIdAsync(someUser.Id, Arg.Any<CancellationToken>()).Returns(someUser);
        repository.GetTokenAsync(someUser.Id, SomeRefreshToken, Arg.Any<CancellationToken>()).Returns(someUserToken);
        tokenReader.GetSidFromExpiredToken(SomeAccessToken).Returns(someUser.Id.ToString());
        tokenGenerator.GenerateAccessToken(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CustomClaims[]>()).Returns(NewAccessToken);
        userPermissions.HasPermissionAsync(someUser.Id, LoginPermission, Arg.Any<CancellationToken>()).Returns(true);
    }

    private UserTokenRefresher<User> CreateRefresher()
    {
        return new UserTokenRefresher<User>(repository, tokenGenerator, tokenReader, Options.Create(configuration), userPermissions, formatPolicy);
    }

    [Test]
    public async Task ActiveUserHoldingTheLoginPermission_WhenRefreshing_ReturnsANewAccessToken()
    {
        var result = await CreateRefresher().GetNewAccessTokenAsync(SomeAccessToken, SomeRefreshToken);

        result.Should().Be(NewAccessToken);
        await repository.Received(1).SaveChangesAsync(Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task InactiveUser_WhenRefreshing_IsRefused()
    {
        someUser.IsActive = false;

        var act = () => CreateRefresher().GetNewAccessTokenAsync(SomeAccessToken, SomeRefreshToken);

        await act.Should().ThrowAsync<InvalidTokenUserException>();
        await repository.DidNotReceive().SaveChangesAsync(Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task UserWhoMustResetThePassword_WhenRefreshing_IsRefused()
    {
        someUser.PasswordMustBeResetAfterLogin = true;

        var act = () => CreateRefresher().GetNewAccessTokenAsync(SomeAccessToken, SomeRefreshToken);

        await act.Should().ThrowAsync<InvalidTokenUserException>();
    }

    [TestCase(SecurityRoles.UserPasswordSetup)]
    [TestCase(SecurityRoles.UserRecovery)]
    [TestCase(SecurityRoles.UserCreation)]
    [TestCase(SecurityRoles.UserLoginWithMultiFactor)]
    public async Task SessionWithATemporaryRole_WhenRefreshing_IsRefused(string role)
    {
        someUserToken.Role = role;

        var act = () => CreateRefresher().GetNewAccessTokenAsync(SomeAccessToken, SomeRefreshToken);

        await act.Should().ThrowAsync<InvalidTokenUserException>();
    }

    [Test]
    public async Task UserWithoutTheLoginPermission_WhenRefreshing_IsRefused()
    {
        userPermissions.HasPermissionAsync(someUser.Id, LoginPermission, Arg.Any<CancellationToken>()).Returns(false);

        var act = () => CreateRefresher().GetNewAccessTokenAsync(SomeAccessToken, SomeRefreshToken);

        await act.Should().ThrowAsync<InvalidTokenUserException>();
    }

    [Test]
    public async Task NoLoginPermissionConfigured_WhenRefreshing_DoesNotCheckPermissions()
    {
        configuration.RequiredPermissionForLogin = null;

        var result = await CreateRefresher().GetNewAccessTokenAsync(SomeAccessToken, SomeRefreshToken);

        result.Should().Be(NewAccessToken);
        await userPermissions.DidNotReceive().HasPermissionAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task HostOverrideAllowingEveryRefresh_WhenUserIsInactive_DoesNotBypassTheChecks()
    {
        someUser.IsActive = false;
        var refresher = new HostRefresher(this, canRefresh: true);

        var act = () => refresher.GetNewAccessTokenAsync(SomeAccessToken, SomeRefreshToken);

        await act.Should().ThrowAsync<InvalidTokenUserException>();
    }

    [Test]
    public async Task HostOverrideAllowingEveryRefresh_WhenUserLacksTheLoginPermission_DoesNotBypassTheChecks()
    {
        userPermissions.HasPermissionAsync(someUser.Id, LoginPermission, Arg.Any<CancellationToken>()).Returns(false);
        var refresher = new HostRefresher(this, canRefresh: true);

        var act = () => refresher.GetNewAccessTokenAsync(SomeAccessToken, SomeRefreshToken);

        await act.Should().ThrowAsync<InvalidTokenUserException>();
    }

    [Test]
    public async Task HostOverrideRefusing_WhenUserPassesTheLibraryChecks_IsRefused()
    {
        var refresher = new HostRefresher(this, canRefresh: false);

        var act = () => refresher.GetNewAccessTokenAsync(SomeAccessToken, SomeRefreshToken);

        await act.Should().ThrowAsync<InvalidTokenUserException>();
    }

    [Test]
    public async Task RowStoredAsIs_WhenRefreshingWithNewFormats_StoresBothTokensHashed()
    {
        await CreateRefresher().GetNewAccessTokenAsync(SomeAccessToken, SomeRefreshToken);

        someUserToken.AccessToken.Should().Be(StoredSecret.Hash(NewAccessToken));
        someUserToken.RefreshToken.Should().Be(StoredSecret.Hash(SomeRefreshToken));
    }

    [Test]
    public async Task HashedRow_WhenRefreshing_KeepsTheStoredRefreshToken()
    {
        var hashedRefreshToken = StoredSecret.Hash(SomeRefreshToken);
        someUserToken.RefreshToken = hashedRefreshToken;

        await CreateRefresher().GetNewAccessTokenAsync(SomeAccessToken, SomeRefreshToken);

        someUserToken.RefreshToken.Should().Be(hashedRefreshToken);
        someUserToken.AccessToken.Should().Be(StoredSecret.Hash(NewAccessToken));
    }

    [Test]
    public async Task UpgradeDateNotReached_WhenRefreshing_StoresTheTokensAsIs()
    {
        formatPolicy.WritesNewFormats.Returns(false);

        await CreateRefresher().GetNewAccessTokenAsync(SomeAccessToken, SomeRefreshToken);

        someUserToken.AccessToken.Should().Be(NewAccessToken);
        someUserToken.RefreshToken.Should().Be(SomeRefreshToken);
    }

    [Test]
    public async Task SessionDeletedBeforeTheSave_WhenRefreshing_IsRefusedAsAnInvalidSession()
    {
        repository.SaveChangesAsync(Arg.Any<CancellationToken>()).ThrowsAsync(new DbUpdateConcurrencyException("The row was deleted."));

        var act = () => CreateRefresher().GetNewAccessTokenAsync(SomeAccessToken, SomeRefreshToken);

        (await act.Should().ThrowAsync<InvalidTokenUserException>())
            .WithInnerException<DbUpdateConcurrencyException>();
    }

    [Test]
    public async Task Session_WhenEnding_RemovesTheMatchingRows()
    {
        await CreateRefresher().EndSessionAsync(someUser.Id, SomeAccessToken, SomeRefreshToken);

        await repository.Received(1).RemoveSessionAsync(someUser.Id, SomeAccessToken, SomeRefreshToken, Arg.Any<CancellationToken>());
    }

    private sealed class HostRefresher(UserTokenRefresherSessionTests tests, bool canRefresh)
        : UserTokenRefresher<User>(tests.repository, tests.tokenGenerator, tests.tokenReader, Options.Create(tests.configuration), tests.userPermissions, tests.formatPolicy)
    {
        protected override bool CanRefreshToken(User entity) => canRefresh;
    }
}
