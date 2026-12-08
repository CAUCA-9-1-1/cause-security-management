using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Management;
using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Integration.Tests.Infrastructure;
using Cause.SecurityManagement.Integration.Tests.TestData;
using Cause.SecurityManagement.Models;
using Microsoft.EntityFrameworkCore;
using NUnit.Framework;

namespace Cause.SecurityManagement.Integration.Tests.Repositories;

/// <summary>
/// Values stored as is on a MariaDB column with the latin1_swedish_ci collation, which ignores case and trailing
/// spaces: the row the database matched is accepted, as in version 11.1, with a warning naming its owner. Hashed
/// values keep the exact comparison.
/// </summary>
[TestFixture]
public class MariaDbCollationTests() : IntegrationTestBase(DatabaseProvider.MariaDb)
{
    private const string ClearRefreshToken = "Clear-Refresh-Value";
    private const string ClearAccessToken = "Clear-Access-Value";

    private CapturingLogger<UserRepository<TestUser>> userRepositoryLogger = null!;
    private CapturingLogger<ExternalSystemRepository<TestUser>> externalSystemRepositoryLogger = null!;
    private UserRepository<TestUser> userRepository = null!;
    private ExternalSystemRepository<TestUser> externalSystemRepository = null!;

    [SetUp]
    public override void SetUp()
    {
        base.SetUp();
        userRepositoryLogger = new CapturingLogger<UserRepository<TestUser>>();
        externalSystemRepositoryLogger = new CapturingLogger<ExternalSystemRepository<TestUser>>();
        userRepository = new UserRepository<TestUser>(Context, userRepositoryLogger);
        externalSystemRepository = new ExternalSystemRepository<TestUser>(Resolve<IScopedDbContextProvider<TestUser>>(), externalSystemRepositoryLogger);
    }

    [Test]
    public async Task SystemStoredWithPaddedName_WhenCreatingAnotherWithTheTrimmedName_IsRefusedOnMariaDb()
    {
        var name = $"Billing {Guid.NewGuid():N}";
        new ExternalSystemBuilder(Context).WithName($" {name} ").Build();

        var result = await Resolve<IExternalSystemManagementService>().CreateTokenSystemAsync(name);

        result.Outcome.Should().Be(ExternalSystemKeyOutcome.NameAlreadyUsed);
    }

    [Test]
    public async Task TokenColumns_WhenCreated_ShouldUseTheProductionCollation()
    {
        var tableName = Context.Model.FindEntityType(typeof(UserToken))!.GetTableName();

        var collations = await Context.Database
            .SqlQuery<string>($"SELECT COLLATION_NAME AS Value FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = {tableName} AND COLUMN_NAME = 'RefreshToken'")
            .ToListAsync();

        collations.Should().ContainSingle().Which.Should().Be(MariaDbDatabase.Collation);
    }

    [TestCase("clear-refresh-value")]
    [TestCase("CLEAR-REFRESH-VALUE")]
    [TestCase(ClearRefreshToken + "  ")]
    public async Task ClearRefreshTokenMatchedOnlyByTheCollation_WhenLookedUp_ShouldBeFoundWithAWarningNamingTheUser(string presented)
    {
        var user = NewUser();
        AddSession(user.Id, ClearAccessToken, ClearRefreshToken, SecurityRoles.User);

        var token = await userRepository.GetTokenAsync(user.Id, presented);
        var hasToken = await userRepository.HasTokenAsync(user.Id, presented);

        token.Should().NotBeNull();
        hasToken.Should().BeTrue();
        userRepositoryLogger.Warnings.Should().HaveCount(2).And.AllSatisfy(warning =>
            warning.Should().Contain(user.Id.ToString()).And.NotContainEquivalentOf(ClearRefreshToken));
    }

    [Test]
    public async Task ClearRefreshTokenMatchingExactly_WhenLookedUp_ShouldBeFoundWithoutWarning()
    {
        var user = NewUser();
        AddSession(user.Id, ClearAccessToken, ClearRefreshToken, SecurityRoles.User);

        var token = await userRepository.GetTokenAsync(user.Id, ClearRefreshToken);

        token.Should().NotBeNull();
        userRepositoryLogger.Warnings.Should().BeEmpty();
    }

    [Test]
    public async Task HashedRefreshToken_WhenPresentedInAnotherCase_ShouldNotBeFound()
    {
        var user = NewUser();
        AddSession(user.Id, StoredSecret.Hash(ClearAccessToken), StoredSecret.Hash(ClearRefreshToken), SecurityRoles.User);

        var token = await userRepository.GetTokenAsync(user.Id, ClearRefreshToken.ToLowerInvariant());

        token.Should().BeNull();
        userRepositoryLogger.Warnings.Should().BeEmpty();
    }

    [Test]
    public async Task ClearSessionMatchedOnlyByTheCollation_WhenLoggingOut_ShouldBeDeleted()
    {
        var user = NewUser();
        AddSession(user.Id, ClearAccessToken, ClearRefreshToken, SecurityRoles.User);
        AddSession(user.Id, StoredSecret.Hash("other-access"), StoredSecret.Hash("other-refresh"), SecurityRoles.User);

        await userRepository.RemoveSessionAsync(user.Id, ClearAccessToken.ToUpperInvariant(), ClearRefreshToken.ToLowerInvariant());

        ReadStoredRefreshTokens(user.Id).Should().ContainSingle().Which.Should().Be(StoredSecret.Hash("other-refresh"));
    }

    [Test]
    public async Task ClearTemporaryTokenMatchedOnlyByTheCollation_WhenConsumed_ShouldBeConsumedOnce()
    {
        var user = NewUser();
        AddSession(user.Id, ClearAccessToken, "", SecurityRoles.UserRecovery);

        var firstAttempt = await userRepository.ConsumeTemporaryTokenAsync(user.Id, ClearAccessToken.ToLowerInvariant());
        var secondAttempt = await userRepository.ConsumeTemporaryTokenAsync(user.Id, ClearAccessToken);

        firstAttempt.Should().BeTrue();
        secondAttempt.Should().BeFalse();
    }

    [Test]
    public async Task SessionsOfAUser_WhenKeepingOnlyTheCurrentOne_ShouldDeleteTheOthers()
    {
        var user = NewUser();
        AddSession(user.Id, ClearAccessToken, ClearRefreshToken, SecurityRoles.User);
        AddSession(user.Id, StoredSecret.Hash("other-access"), StoredSecret.Hash("other-refresh"), SecurityRoles.User);
        AddSession(user.Id, "third-access", "third-refresh", SecurityRoles.User);

        await userRepository.RemoveAllTokensExceptAsync(user.Id, ClearAccessToken.ToLowerInvariant());

        ReadStoredRefreshTokens(user.Id).Should().ContainSingle().Which.Should().Be(ClearRefreshToken);
    }

    [Test]
    public async Task ClearApiKeyMatchedOnlyByTheCollation_WhenLookedUp_ShouldBeFoundWithAWarningNamingTheSystem()
    {
        var builder = new ExternalSystemBuilder(Context).WithApiKey("Clear-Api-Key");
        var system = builder.Build();

        var found = await externalSystemRepository.GetByApiKeyAsync("clear-api-key ");
        var stillMatches = await externalSystemRepository.ApiKeyStillMatchesAsync(system.Id, "CLEAR-API-KEY");

        found!.Id.Should().Be(system.Id);
        stillMatches.Should().BeTrue();
        externalSystemRepositoryLogger.Warnings.Should().HaveCount(2).And.AllSatisfy(warning =>
            warning.Should().Contain(system.Id.ToString()).And.NotContainEquivalentOf("Clear-Api-Key"));
    }

    [Test]
    public async Task HashedApiKey_WhenPresentedInAnotherCase_ShouldNotBeFound()
    {
        new ExternalSystemBuilder(Context).WithApiKey(StoredSecret.Hash("Hashed-Api-Key")).Build();

        var found = await externalSystemRepository.GetByApiKeyAsync("hashed-api-key");

        found.Should().BeNull();
    }

    [Test]
    public async Task ClearApiKeyInAnotherCase_WhenLoggingIn_ShouldLogInAsIn11Point1()
    {
        var system = new ExternalSystemBuilder(Context).WithApiKey("Login-Api-Key").Build();

        var (token, loggedInSystem) = await Resolve<IExternalSystemAuthenticationService>().LoginAsync("login-api-key");

        token.Should().NotBeNull();
        loggedInSystem!.Id.Should().Be(system.Id);
    }

    private TestUser NewUser() => new UserBuilder(Context, TestConfiguration.PackageName).Build();

    private void AddSession(Guid userId, string accessToken, string refreshToken, string role)
    {
        Context.UserTokens.Add(new UserToken
        {
            IdUser = userId,
            AccessToken = accessToken,
            RefreshToken = refreshToken,
            ForIssuer = TestConfiguration.Issuer,
            Role = role,
            ExpiresOn = DateTime.Now.AddDays(1),
        });
        Context.SaveChanges();
    }

    private List<string> ReadStoredRefreshTokens(Guid userId)
    {
        using var verificationContext = CreateVerificationContext();
        return verificationContext.UserTokens.AsNoTracking().Where(token => token.IdUser == userId).Select(token => token.RefreshToken).ToList();
    }
}
