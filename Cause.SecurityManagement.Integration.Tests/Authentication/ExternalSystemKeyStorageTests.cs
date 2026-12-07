using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Authentication.Exceptions;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Management;
using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Integration.Tests.Infrastructure;
using Cause.SecurityManagement.Integration.Tests.TestData;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.Configuration;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using NUnit.Framework;

namespace Cause.SecurityManagement.Integration.Tests.Authentication;

[TestFixture]
public class ExternalSystemKeyStorageTests : IntegrationTestBase
{
    private IExternalSystemAuthenticationService _authService = null!;
    private ExternalSystemBuilder NewSystem() => new(Context);

    [SetUp]
    public override void SetUp()
    {
        base.SetUp();
        _authService = Resolve<IExternalSystemAuthenticationService>();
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

    private static ExternalSystem ReadStoredSystem(Guid systemId)
    {
        using var verificationContext = DatabaseFixture.CreateContext();
        return verificationContext.ExternalSystems.AsNoTracking().Single(system => system.Id == systemId);
    }

    private static List<ExternalSystemToken> ReadStoredTokens(Guid systemId)
    {
        using var verificationContext = DatabaseFixture.CreateContext();
        return verificationContext.ExternalSystemTokens.AsNoTracking().Where(token => token.IdExternalSystem == systemId).ToList();
    }

    private void AddTokenStoredAsIs(Guid systemId, string accessToken, string refreshToken, DateTime expiresOn)
    {
        Context.ExternalSystemTokens.Add(new ExternalSystemToken
        {
            IdExternalSystem = systemId,
            AccessToken = accessToken,
            RefreshToken = refreshToken,
            ForIssuer = TestConfiguration.Issuer,
            Role = SecurityRoles.ExternalSystem,
            ExpiresOn = expiresOn,
        });
        Context.SaveChanges();
    }

    [Test]
    public async Task KeyStoredAsIs_WhenLoggingIn_IsStoredHashedAndStillLogsInAgain()
    {
        var builder = NewSystem();
        var system = builder.Build();

        var (firstToken, _) = await _authService.LoginAsync(builder.ApiKey);
        Context.ChangeTracker.Clear();
        var (secondToken, _) = await _authService.LoginAsync(builder.ApiKey);

        firstToken.Should().NotBeNull();
        secondToken.Should().NotBeNull();
        ReadStoredSystem(system.Id).ApiKey.Should().Be(StoredSecret.Hash(builder.ApiKey));
    }

    [Test]
    public async Task KeyReplacedAfterItWasRead_WhenTheLoginRewritesIt_TheNewKeyIsNotOverwritten()
    {
        var builder = NewSystem();
        var system = builder.Build();
        var repository = Resolve<IExternalSystemRepository>();
        var keyReadByTheLogin = system.ApiKey;
        var newKey = Resolve<IExternalSystemManagementService>();
        var regenerated = await newKey.GenerateNewKeyAsync(system.Id);
        Context.ChangeTracker.Clear();

        var updated = await repository.UpdateApiKeyAsync(system.Id, keyReadByTheLogin, StoredSecret.Hash(builder.ApiKey));

        updated.Should().BeFalse();
        ReadStoredSystem(system.Id).ApiKey.Should().Be(StoredSecret.Hash(regenerated.Key!.ApiKey));
    }

    [Test]
    public async Task KeyUnchangedSinceItWasRead_WhenTheLoginRewritesIt_TheHashIsWritten()
    {
        var builder = NewSystem();
        var system = builder.Build();

        var updated = await Resolve<IExternalSystemRepository>().UpdateApiKeyAsync(system.Id, builder.ApiKey, StoredSecret.Hash(builder.ApiKey));

        updated.Should().BeTrue();
        ReadStoredSystem(system.Id).ApiKey.Should().Be(StoredSecret.Hash(builder.ApiKey));
    }

    [Test]
    public async Task KeyStoredAsIs_WhenLoggingInBeforeTheUpgradeDate_StaysAsIs()
    {
        WriteNewFormatsOnlyNextWeek();
        var builder = NewSystem();
        var system = builder.Build();

        var (token, _) = await _authService.LoginAsync(builder.ApiKey);

        token.Should().NotBeNull();
        ReadStoredSystem(system.Id).ApiKey.Should().Be(builder.ApiKey);
        var stored = ReadStoredTokens(system.Id).Single();
        stored.AccessToken.Should().Be(token!.AccessToken);
        stored.RefreshToken.Should().Be(token.RefreshToken);
    }

    [Test]
    public async Task KeyStoredHashed_WhenPresentingTheStoredValue_IsRefused()
    {
        var builder = NewSystem().WithApiKey(StoredSecret.Hash("the-real-key"));
        var system = builder.Build();

        var (token, foundSystem) = await _authService.LoginAsync(builder.ApiKey);

        token.Should().BeNull();
        foundSystem.Should().BeNull();
        ReadStoredTokens(system.Id).Should().BeEmpty();
    }

    [Test]
    public async Task KeyStoredHashed_WhenPresentingTheClearKey_LogsIn()
    {
        var system = NewSystem().WithApiKey(StoredSecret.Hash("the-real-key")).Build();

        var (token, foundSystem) = await _authService.LoginAsync("the-real-key");

        token.Should().NotBeNull();
        foundSystem!.Id.Should().Be(system.Id);
    }

    [Test]
    public async Task TwoSystemsWhoseKeysMatchOneHashedAndOneAsIs_WhenLoggingIn_ThrowsDuplicateAndStoresNoToken()
    {
        var first = NewSystem().WithApiKey(StoredSecret.Hash("shared-key")).Build();
        var second = NewSystem().WithApiKey("shared-key").Build();

        var act = () => _authService.LoginAsync("shared-key");

        (await act.Should().ThrowAsync<DuplicateApiKeyException>())
            .Which.ExternalSystemIds.Should().BeEquivalentTo([first.Id, second.Id]);
        ReadStoredTokens(first.Id).Should().BeEmpty();
        ReadStoredTokens(second.Id).Should().BeEmpty();
    }

    [Test]
    public async Task SystemWithoutAKey_WhenLoggingInWithAnyKey_ReturnsNullTuple()
    {
        NewSystem().WithApiKey(null!).Build();

        var (token, system) = await _authService.LoginAsync("some-key");

        token.Should().BeNull();
        system.Should().BeNull();
    }

    [Test]
    public async Task Login_WhenStoringTheSession_StoresBothTokensHashedAndReturnsTheClearOnes()
    {
        var builder = NewSystem();
        var system = builder.Build();

        var (token, _) = await _authService.LoginAsync(builder.ApiKey);

        var stored = ReadStoredTokens(system.Id).Single();
        stored.AccessToken.Should().Be(StoredSecret.Hash(token!.AccessToken));
        stored.RefreshToken.Should().Be(StoredSecret.Hash(token.RefreshToken));
        token.AccessToken.Should().NotStartWith(StoredSecret.Prefix);
        token.RefreshToken.Should().NotStartWith(StoredSecret.Prefix);
    }

    [Test]
    public async Task HashedSession_WhenRefreshedWithTheTokensGivenAtLogin_StoresTheNewAccessTokenHashed()
    {
        var builder = NewSystem();
        var system = builder.Build();
        var (token, _) = await _authService.LoginAsync(builder.ApiKey);

        var newAccessToken = await _authService.RefreshAccessTokenAsync(token!.AccessToken, token.RefreshToken);

        var stored = ReadStoredTokens(system.Id).Single();
        stored.AccessToken.Should().Be(StoredSecret.Hash(newAccessToken));
        stored.RefreshToken.Should().Be(StoredSecret.Hash(token.RefreshToken));
    }

    [Test]
    public async Task HashedSession_WhenRefreshedWithTheStoredRefreshValue_IsRefused()
    {
        var builder = NewSystem();
        var system = builder.Build();
        var (token, _) = await _authService.LoginAsync(builder.ApiKey);
        var storedRefreshToken = ReadStoredTokens(system.Id).Single().RefreshToken;

        var act = () => _authService.RefreshAccessTokenAsync(token!.AccessToken, storedRefreshToken);

        await act.Should().ThrowAsync<Exception>();
    }

    [Test]
    public async Task SessionStoredAsIs_WhenRefreshed_SucceedsAndIsConvertedToHashes()
    {
        var system = NewSystem().Build();
        var accessToken = Resolve<ITokenGenerator>().GenerateAccessToken(system.Id.ToString(), system.Name, SecurityRoles.ExternalSystem);
        AddTokenStoredAsIs(system.Id, accessToken, "refresh-stored-as-is", DateTime.Now.AddHours(1));

        var newAccessToken = await _authService.RefreshAccessTokenAsync(accessToken, "refresh-stored-as-is");

        var stored = ReadStoredTokens(system.Id).Single();
        stored.RefreshToken.Should().Be(StoredSecret.Hash("refresh-stored-as-is"));
        stored.AccessToken.Should().Be(StoredSecret.Hash(newAccessToken));
        var secondAccessToken = await _authService.RefreshAccessTokenAsync(newAccessToken, "refresh-stored-as-is");
        secondAccessToken.Should().NotBeNullOrEmpty();
    }

    [Test]
    public async Task SessionStoredAsIs_WhenRefreshedBeforeTheUpgradeDate_StaysAsIs()
    {
        WriteNewFormatsOnlyNextWeek();
        var system = NewSystem().Build();
        var accessToken = Resolve<ITokenGenerator>().GenerateAccessToken(system.Id.ToString(), system.Name, SecurityRoles.ExternalSystem);
        AddTokenStoredAsIs(system.Id, accessToken, "refresh-stored-as-is", DateTime.Now.AddHours(1));

        var newAccessToken = await _authService.RefreshAccessTokenAsync(accessToken, "refresh-stored-as-is");

        var stored = ReadStoredTokens(system.Id).Single();
        stored.RefreshToken.Should().Be("refresh-stored-as-is");
        stored.AccessToken.Should().Be(newAccessToken);
    }

    [Test]
    public async Task ExpiredRows_WhenLoggingInAndRefreshTokensCanExpire_AreDeletedAndOnlyTheirSystemIsAffected()
    {
        var builder = NewSystem();
        var system = builder.Build();
        var otherSystem = NewSystem().Build();
        AddTokenStoredAsIs(system.Id, "old-access", "old-refresh", DateTime.Now.AddDays(-1));
        AddTokenStoredAsIs(system.Id, "live-access", "live-refresh", DateTime.Now.AddDays(1));
        AddTokenStoredAsIs(otherSystem.Id, "other-access", "other-refresh", DateTime.Now.AddDays(-1));

        await _authService.LoginAsync(builder.ApiKey);

        var storedAccessTokens = ReadStoredTokens(system.Id).Select(token => token.AccessToken).ToList();
        storedAccessTokens.Should().NotContain("old-access").And.Contain("live-access").And.HaveCount(2);
        ReadStoredTokens(otherSystem.Id).Should().ContainSingle();
    }

    [Test]
    public async Task ExpiredRowsOfAnotherIssuerOrWithoutIssuer_WhenLoggingIn_AreKeptAndTheNewRowCarriesTheIssuer()
    {
        var builder = NewSystem();
        var system = builder.Build();
        AddExpiredTokenOfIssuer(system.Id, "other-issuer-access", "another-api");
        AddExpiredTokenOfIssuer(system.Id, "no-issuer-access", null);

        var (token, _) = await _authService.LoginAsync(builder.ApiKey);

        var storedTokens = ReadStoredTokens(system.Id);
        storedTokens.Select(stored => stored.AccessToken).Should().Contain(["other-issuer-access", "no-issuer-access"]).And.HaveCount(3);
        storedTokens.Single(stored => stored.Id == token!.Id).ForIssuer.Should().Be(TestConfiguration.Issuer);
    }

    private void AddExpiredTokenOfIssuer(Guid systemId, string accessToken, string? issuer)
    {
        Context.ExternalSystemTokens.Add(new ExternalSystemToken
        {
            IdExternalSystem = systemId,
            AccessToken = accessToken,
            RefreshToken = $"refresh-{accessToken}",
            ForIssuer = issuer!,
            Role = SecurityRoles.ExternalSystem,
            ExpiresOn = DateTime.Now.AddDays(-1),
        });
        Context.SaveChanges();
    }
}

[TestFixture]
public class ExternalSystemKeyStorageWithRefreshTokensThatNeverExpireTests : IntegrationTestBase
{
    protected override void ConfigureServices(IServiceCollection services)
    {
        base.ConfigureServices(services);
        services.Configure<SecurityConfiguration>(configuration => configuration.RefreshTokenCanExpire = false);
    }

    [Test]
    public async Task ExpiredRows_WhenLoggingInAndRefreshTokensCannotExpire_AreKept()
    {
        var builder = new ExternalSystemBuilder(Context);
        var system = builder.Build();
        Context.ExternalSystemTokens.Add(new ExternalSystemToken
        {
            IdExternalSystem = system.Id,
            AccessToken = "old-access",
            RefreshToken = "old-refresh",
            ForIssuer = TestConfiguration.Issuer,
            Role = SecurityRoles.ExternalSystem,
            ExpiresOn = DateTime.Now.AddDays(-1),
        });
        Context.SaveChanges();

        await Resolve<IExternalSystemAuthenticationService>().LoginAsync(builder.ApiKey);

        using var verificationContext = DatabaseFixture.CreateContext();
        verificationContext.ExternalSystemTokens.AsNoTracking().Where(token => token.IdExternalSystem == system.Id).Should().HaveCount(2);
    }
}
