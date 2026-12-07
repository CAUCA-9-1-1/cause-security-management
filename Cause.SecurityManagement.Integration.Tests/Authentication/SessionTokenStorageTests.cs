using System.Text.RegularExpressions;
using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Integration.Tests.Infrastructure;
using Cause.SecurityManagement.Integration.Tests.TestData;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.Configuration;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using NUnit.Framework;

namespace Cause.SecurityManagement.Integration.Tests.Authentication;

[TestFixture(DatabaseProvider.PostgreSql)]
[TestFixture(DatabaseProvider.MariaDb)]
public partial class SessionTokenStorageTests(DatabaseProvider provider) : IntegrationTestBase(provider)
{
    private IUserAuthenticator _authenticator = null!;
    private IUserTokenRefresher _tokenRefresher = null!;
    private IUserManagementService<TestUser> _userManagementService = null!;
    private UserBuilder NewUser() => new(Context, TestConfiguration.PackageName);

    [GeneratedRegex("^sha256:[0-9a-f]{64}$")]
    private static partial Regex StoredHashFormat();

    [SetUp]
    public override void SetUp()
    {
        base.SetUp();
        _authenticator = Resolve<IUserAuthenticator>();
        _tokenRefresher = Resolve<IUserTokenRefresher>();
        _userManagementService = Resolve<IUserManagementService<TestUser>>();
    }

    [TearDown]
    public override async Task TearDownAsync()
    {
        _ = new SecurityManagementOptions();
        await base.TearDownAsync();
    }

    private void WriteNewFormatsOnlyNextWeek()
    {
        StoredSecretFormatPolicy.WriteNewFormatsFrom(DateTimeOffset.UtcNow.AddDays(7));
    }

    private List<UserToken> ReadStoredTokens(Guid userId)
    {
        using var verificationContext = CreateVerificationContext();
        return verificationContext.UserTokens.AsNoTracking().Where(token => token.IdUser == userId).ToList();
    }

    private string GenerateAccessToken(TestUser user)
    {
        return Resolve<ITokenGenerator>().GenerateAccessToken(user.Id.ToString(), user.UserName, SecurityRoles.User);
    }

    private void AddTokenStoredAsIs(Guid userId, string accessToken, string refreshToken, DateTime expiresOn)
    {
        Context.UserTokens.Add(new UserToken
        {
            IdUser = userId,
            AccessToken = accessToken,
            RefreshToken = refreshToken,
            ForIssuer = TestConfiguration.Issuer,
            Role = SecurityRoles.User,
            ExpiresOn = expiresOn,
        });
        Context.SaveChanges();
    }

    private async Task<(TestUser User, LoginResult Login)> LogInNewUserAsync()
    {
        var builder = NewUser().WithPassword("Session-Pass-1!");
        var user = builder.Build();
        var login = await _authenticator.LoginAsync(user.UserName, builder.PlainPassword);
        login.Should().NotBeNull();
        return (user, login!);
    }

    [Test]
    public async Task Login_WhenStoringTheSession_StoresBothTokensHashed()
    {
        var (user, login) = await LogInNewUserAsync();

        var stored = ReadStoredTokens(user.Id).Single();

        stored.AccessToken.Should().MatchRegex(StoredHashFormat().ToString()).And.HaveLength(71);
        stored.RefreshToken.Should().MatchRegex(StoredHashFormat().ToString()).And.HaveLength(71);
        stored.AccessToken.Should().Be(StoredSecret.Hash(login.AccessToken));
        stored.RefreshToken.Should().Be(StoredSecret.Hash(login.RefreshToken));
    }

    [Test]
    public async Task HashedSession_WhenRefreshedWithTheTokensGivenAtLogin_ReturnsANewAccessTokenAndKeepsTheRefreshToken()
    {
        var (user, login) = await LogInNewUserAsync();

        var newAccessToken = await _tokenRefresher.GetNewAccessTokenAsync(login.AccessToken, login.RefreshToken);

        newAccessToken.Should().NotBeNullOrEmpty();
        var stored = ReadStoredTokens(user.Id).Single();
        stored.RefreshToken.Should().Be(StoredSecret.Hash(login.RefreshToken));
        stored.AccessToken.Should().Be(StoredSecret.Hash(newAccessToken));
    }

    [Test]
    public async Task SessionStoredAsIs_WhenRefreshed_SucceedsAndIsStoredHashed()
    {
        var user = NewUser().Build();
        var accessToken = GenerateAccessToken(user);
        AddTokenStoredAsIs(user.Id, accessToken, "refresh-stored-as-is", DateTime.Now.AddHours(1));

        var newAccessToken = await _tokenRefresher.GetNewAccessTokenAsync(accessToken, "refresh-stored-as-is");

        var stored = ReadStoredTokens(user.Id).Single();
        stored.RefreshToken.Should().Be(StoredSecret.Hash("refresh-stored-as-is"));
        stored.AccessToken.Should().Be(StoredSecret.Hash(newAccessToken));
        var secondAccessToken = await _tokenRefresher.GetNewAccessTokenAsync(newAccessToken, "refresh-stored-as-is");
        secondAccessToken.Should().NotBeNullOrEmpty();
    }

    [Test]
    public async Task SessionStoredAsIs_WhenRefreshedBeforeTheUpgradeDate_StaysAsIs()
    {
        WriteNewFormatsOnlyNextWeek();
        var user = NewUser().Build();
        var accessToken = GenerateAccessToken(user);
        AddTokenStoredAsIs(user.Id, accessToken, "refresh-stored-as-is", DateTime.Now.AddHours(1));

        var newAccessToken = await _tokenRefresher.GetNewAccessTokenAsync(accessToken, "refresh-stored-as-is");

        var stored = ReadStoredTokens(user.Id).Single();
        stored.RefreshToken.Should().Be("refresh-stored-as-is");
        stored.AccessToken.Should().Be(newAccessToken);
    }

    [Test]
    public async Task Login_BeforeTheUpgradeDate_StoresTheTokensAsIs()
    {
        WriteNewFormatsOnlyNextWeek();

        var (user, login) = await LogInNewUserAsync();

        var stored = ReadStoredTokens(user.Id).Single();
        stored.AccessToken.Should().Be(login.AccessToken);
        stored.RefreshToken.Should().Be(login.RefreshToken);
        (await _tokenRefresher.GetNewAccessTokenAsync(login.AccessToken, login.RefreshToken)).Should().NotBeNullOrEmpty();
    }

    [Test]
    public async Task StoredHash_WhenPresentedAsTheRefreshToken_IsRefused()
    {
        var (user, login) = await LogInNewUserAsync();
        var storedHash = ReadStoredTokens(user.Id).Single().RefreshToken;
        CurrentUserService.UserId = user.Id;

        var act = () => _tokenRefresher.GetNewAccessTokenAsync(login.AccessToken, storedHash);

        await act.Should().ThrowAsync<SecurityTokenException>();
        (await _authenticator.IsLoggedInAsync(storedHash)).Should().BeFalse();
        (await _authenticator.IsLoggedInAsync(login.RefreshToken)).Should().BeTrue();
    }

    [TestCase(null)]
    [TestCase("")]
    [TestCase("   ")]
    public async Task BlankRefreshToken_WhenCheckingTheState_IsNotLoggedIn(string? refreshToken)
    {
        var (user, _) = await LogInNewUserAsync();
        CurrentUserService.UserId = user.Id;

        (await _authenticator.IsLoggedInAsync(refreshToken!)).Should().BeFalse();
    }

    [Test]
    public async Task InactiveUser_WhenRefreshing_IsRefused()
    {
        var (user, login) = await LogInNewUserAsync();
        user.IsActive = false;
        Context.SaveChanges();

        var act = () => _tokenRefresher.GetNewAccessTokenAsync(login.AccessToken, login.RefreshToken);

        await act.Should().ThrowAsync<InvalidTokenUserException>();
    }

    [Test]
    public async Task TwoSessions_WhenLoggingOutWithTheBearerToken_DeletesOnlyThatSession()
    {
        var (user, login) = await LogInNewUserAsync();
        AddTokenStoredAsIs(user.Id, StoredSecret.Hash("other-access"), StoredSecret.Hash("other-refresh"), DateTime.Now.AddHours(1));

        await _tokenRefresher.EndSessionAsync(user.Id, login.AccessToken, null!);

        var remaining = ReadStoredTokens(user.Id).Single();
        remaining.RefreshToken.Should().Be(StoredSecret.Hash("other-refresh"));
    }

    [Test]
    public async Task SessionWhoseAccessTokenWasReplaced_WhenLoggingOutWithTheRefreshToken_DeletesThatSession()
    {
        var (user, login) = await LogInNewUserAsync();
        await _tokenRefresher.GetNewAccessTokenAsync(login.AccessToken, login.RefreshToken);

        await _tokenRefresher.EndSessionAsync(user.Id, login.AccessToken, login.RefreshToken);

        ReadStoredTokens(user.Id).Should().BeEmpty();
    }

    [Test]
    public async Task SessionStoredAsIs_WhenLoggingOut_DeletesThatSession()
    {
        var user = NewUser().Build();
        AddTokenStoredAsIs(user.Id, "access-stored-as-is", "refresh-stored-as-is", DateTime.Now.AddHours(1));
        AddTokenStoredAsIs(user.Id, "other-access", "other-refresh", DateTime.Now.AddHours(1));

        await _tokenRefresher.EndSessionAsync(user.Id, "access-stored-as-is", null!);

        ReadStoredTokens(user.Id).Single().RefreshToken.Should().Be("other-refresh");
    }

    [Test]
    public async Task UnknownTokens_WhenLoggingOut_DeleteNothing()
    {
        var (user, login) = await LogInNewUserAsync();

        await _tokenRefresher.EndSessionAsync(user.Id, "unknown-access-token", "unknown-refresh-token");
        await _tokenRefresher.EndSessionAsync(user.Id, StoredSecret.Hash(login.AccessToken), StoredSecret.Hash(login.RefreshToken));
        await _tokenRefresher.EndSessionAsync(user.Id, "", "");

        ReadStoredTokens(user.Id).Should().ContainSingle();
    }

    [Test]
    public async Task TokensOfAnotherUser_WhenLoggingOut_AreKept()
    {
        var (user, login) = await LogInNewUserAsync();

        await _tokenRefresher.EndSessionAsync(Guid.NewGuid(), login.AccessToken, login.RefreshToken);

        ReadStoredTokens(user.Id).Should().ContainSingle();
    }

    [Test]
    public async Task ExpiredSessions_WhenLoggingIn_AreDeletedForThatUserOnly()
    {
        var builder = NewUser().WithPassword("Session-Pass-1!");
        var user = builder.Build();
        var otherUser = NewUser().Build();
        AddTokenStoredAsIs(user.Id, "expired-access", "expired-refresh", DateTime.Now.AddHours(-1));
        AddTokenStoredAsIs(user.Id, "valid-access", "valid-refresh", DateTime.Now.AddHours(1));
        AddTokenStoredAsIs(otherUser.Id, "other-expired-access", "other-expired-refresh", DateTime.Now.AddHours(-1));

        var login = await _authenticator.LoginAsync(user.UserName, builder.PlainPassword);

        ReadStoredTokens(user.Id).Select(token => token.RefreshToken).Should()
            .BeEquivalentTo("valid-refresh", StoredSecret.Hash(login!.RefreshToken));
        ReadStoredTokens(otherUser.Id).Should().ContainSingle();
    }

    [Test]
    public async Task ExpiredSessionsOfAnotherIssuerOrWithoutIssuer_WhenLoggingIn_AreKept()
    {
        var builder = NewUser().WithPassword("Session-Pass-1!");
        var user = builder.Build();
        AddTokenStoredAsIs(user.Id, "expired-access", "expired-refresh", DateTime.Now.AddHours(-1));
        AddExpiredTokenOfIssuer(user.Id, "other-issuer-refresh", "another-api");
        AddExpiredTokenOfIssuer(user.Id, "no-issuer-refresh", null);

        await _authenticator.LoginAsync(user.UserName, builder.PlainPassword);

        ReadStoredTokens(user.Id).Select(token => token.RefreshToken).Should()
            .Contain(["other-issuer-refresh", "no-issuer-refresh"])
            .And.NotContain("expired-refresh");
    }

    private void AddExpiredTokenOfIssuer(Guid userId, string refreshToken, string? issuer)
    {
        Context.UserTokens.Add(new UserToken
        {
            IdUser = userId,
            AccessToken = $"access-{refreshToken}",
            RefreshToken = refreshToken,
            ForIssuer = issuer!,
            Role = SecurityRoles.User,
            ExpiresOn = DateTime.Now.AddHours(-1),
        });
        Context.SaveChanges();
    }

    [Test]
    public async Task HashedSessions_WhenChangingOwnPasswordWithTheCurrentAccessToken_KeepOnlyTheCurrentSession()
    {
        var builder = NewUser().WithPassword("Session-Pass-1!");
        var user = builder.Build();
        var currentLogin = (await _authenticator.LoginAsync(user.UserName, builder.PlainPassword))!;
        AddTokenStoredAsIs(user.Id, StoredSecret.Hash("other-access"), StoredSecret.Hash("other-refresh"), DateTime.Now.AddHours(1));
        CurrentUserService.UserId = user.Id;
        (await _authenticator.IsLoggedInAsync("other-refresh")).Should().BeTrue();

        var changed = await _userManagementService.ChangeOwnPasswordAsync(user.Id, "Valid-Passw0rd-1", builder.PlainPassword, currentLogin.AccessToken);

        changed.Should().BeTrue();
        (await _authenticator.IsLoggedInAsync(currentLogin.RefreshToken)).Should().BeTrue();
        (await _authenticator.IsLoggedInAsync("other-refresh")).Should().BeFalse();
    }

    [Test]
    public async Task HashedRecoveryToken_WhenConsumed_IsConsumedOnce()
    {
        var user = NewUser().Build();
        var recoveryToken = await _authenticator.GenerateRecoveryTokenAsync(user.Id);
        var stored = ReadStoredTokens(user.Id).Single();
        var repository = Resolve<IUserRepository<TestUser>>();

        var firstUse = await repository.ConsumeTemporaryTokenAsync(user.Id, recoveryToken.AccessToken);
        var secondUse = await repository.ConsumeTemporaryTokenAsync(user.Id, recoveryToken.AccessToken);

        stored.AccessToken.Should().Be(StoredSecret.Hash(recoveryToken.AccessToken));
        stored.RefreshToken.Should().BeEmpty();
        firstUse.Should().BeTrue();
        secondUse.Should().BeFalse();
    }
}

[TestFixture]
public class SessionTokenPurgeWithoutExpirationTests : IntegrationTestBase
{
    protected override void ConfigureServices(IServiceCollection services)
    {
        base.ConfigureServices(services);
        services.Configure<SecurityConfiguration>(configuration => configuration.RefreshTokenCanExpire = false);
    }

    [Test]
    public async Task RefreshTokensThatCannotExpire_WhenLoggingIn_KeepEveryRow()
    {
        var builder = new UserBuilder(Context, TestConfiguration.PackageName).WithPassword("Session-Pass-1!");
        var user = builder.Build();
        Context.UserTokens.Add(new UserToken
        {
            IdUser = user.Id,
            AccessToken = "old-access",
            RefreshToken = "old-refresh",
            ForIssuer = TestConfiguration.Issuer,
            Role = SecurityRoles.User,
            ExpiresOn = DateTime.Now.AddHours(-1),
        });
        Context.SaveChanges();

        await Resolve<IUserAuthenticator>().LoginAsync(user.UserName, builder.PlainPassword);

        await using var verificationContext = DatabaseFixture.CreateContext();
        verificationContext.UserTokens.Count(token => token.IdUser == user.Id).Should().Be(2);
    }
}
