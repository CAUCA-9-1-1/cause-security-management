using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Integration.Tests.Infrastructure;
using Cause.SecurityManagement.Integration.Tests.TestData;
using Cause.SecurityManagement.Models;
using Microsoft.EntityFrameworkCore;
using NUnit.Framework;

namespace Cause.SecurityManagement.Integration.Tests.Authentication;

[TestFixture]
public class PasswordUpgradeTests : IntegrationTestBase
{
    private const string NewFormatPrefix = "AQAAAA";
    private const int NewFormatLength = 84;

    private IUserAuthenticator _authenticator = null!;
    private IUserManagementService<TestUser> _userManagementService = null!;
    private UserBuilder NewUser() => new(Context, TestConfiguration.PackageName);

    [SetUp]
    public override void SetUp()
    {
        base.SetUp();
        _authenticator = Resolve<IUserAuthenticator>();
        _userManagementService = Resolve<IUserManagementService<TestUser>>();
    }

    [TearDown]
    public override async Task TearDownAsync()
    {
        _ = new SecurityManagementOptions();
        await base.TearDownAsync();
    }

    private static string ReadStoredPassword(Guid userId)
    {
        using var verificationContext = DatabaseFixture.CreateContext();
        return verificationContext.Users.AsNoTracking().Single(user => user.Id == userId).Password;
    }

    private static int CountTokens(Guid userId)
    {
        using var verificationContext = DatabaseFixture.CreateContext();
        return verificationContext.UserTokens.Count(token => token.IdUser == userId);
    }

    private void AddTokens(Guid userId, params string[] issuers)
    {
        foreach (var issuer in issuers)
        {
            Context.UserTokens.Add(new UserToken
            {
                IdUser = userId,
                AccessToken = $"access-{Guid.NewGuid():N}",
                RefreshToken = $"refresh-{Guid.NewGuid():N}",
                ForIssuer = issuer,
                Role = SecurityRoles.User,
                ExpiresOn = DateTime.UtcNow.AddDays(1),
            });
        }

        Context.SaveChanges();
    }

    [Test]
    public async Task LegacyPassword_WhenLoggingIn_IsReplacedByTheCurrentFormat()
    {
        var builder = NewUser().WithPassword("Legacy-Pass-1!");
        var user = builder.Build();
        var legacyValue = user.Password;
        legacyValue.Should().HaveLength(64);

        var result = await _authenticator.LoginAsync(user.UserName, builder.PlainPassword);

        result.Should().NotBeNull();
        var stored = ReadStoredPassword(user.Id);
        stored.Should().HaveLength(NewFormatLength).And.StartWith(NewFormatPrefix);
        stored.Should().NotBe(legacyValue);
        (await PasswordVerifiesAsync(stored, builder.PlainPassword)).Should().BeTrue();
    }

    [Test]
    public async Task UpgradedPassword_WhenLoggingInAgain_StillLogsInAndIsNotRewritten()
    {
        var builder = NewUser().WithPassword("Legacy-Pass-1!");
        var user = builder.Build();
        await _authenticator.LoginAsync(user.UserName, builder.PlainPassword);
        var storedAfterFirstLogin = ReadStoredPassword(user.Id);
        Context.ChangeTracker.Clear();

        var secondResult = await _authenticator.LoginAsync(user.UserName, builder.PlainPassword);

        secondResult.Should().NotBeNull();
        ReadStoredPassword(user.Id).Should().Be(storedAfterFirstLogin);
    }

    [Test]
    public async Task LegacyPassword_WhenTheUpgradeDateIsInTheFuture_IsStillAcceptedAndNotRewritten()
    {
        new SecurityManagementOptions().DelayStoredSecretUpgradeUntil(DateTimeOffset.UtcNow.AddDays(7));
        var builder = NewUser().WithPassword("Legacy-Pass-1!");
        var user = builder.Build();
        var legacyValue = user.Password;

        var result = await _authenticator.LoginAsync(user.UserName, builder.PlainPassword);

        result.Should().NotBeNull();
        ReadStoredPassword(user.Id).Should().Be(legacyValue);
    }

    [Test]
    public async Task WrongPassword_WhenLoggingIn_LeavesTheLegacyPasswordUntouched()
    {
        var builder = NewUser().WithPassword("Legacy-Pass-1!");
        var user = builder.Build();
        var legacyValue = user.Password;

        var result = await _authenticator.LoginAsync(user.UserName, "Wrong-Pass-1!");

        result.Should().BeNull();
        ReadStoredPassword(user.Id).Should().Be(legacyValue);
    }

    [Test]
    public async Task TwoActiveUsersWithTheSameUserName_WhenLoggingIn_EachLogsInWithItsOwnPassword()
    {
        var sharedUserName = $"shared_{Guid.NewGuid():N}";
        var firstBuilder = NewUser().WithUserName(sharedUserName).WithPassword("First-Pass-1!");
        var secondBuilder = NewUser().WithUserName(sharedUserName).WithPassword("Second-Pass-2!");
        var firstUser = firstBuilder.Build();
        var secondUser = secondBuilder.Build();

        var firstResult = await _authenticator.LoginAsync(sharedUserName, firstBuilder.PlainPassword);
        var secondResult = await _authenticator.LoginAsync(sharedUserName, secondBuilder.PlainPassword);
        var wrongResult = await _authenticator.LoginAsync(sharedUserName, "Third-Pass-3!");

        firstResult!.IdUser.Should().Be(firstUser.Id);
        secondResult!.IdUser.Should().Be(secondUser.Id);
        wrongResult.Should().BeNull();
    }

    [Test]
    public async Task UserWithAnEmptyStoredPassword_WhenLoggingIn_NeverLogsIn()
    {
        var user = NewUser().Build();
        user.Password = string.Empty;
        Context.SaveChanges();

        (await _authenticator.LoginAsync(user.UserName, "anything-at-all")).Should().BeNull();
        (await _authenticator.LoginAsync(user.UserName, " ")).Should().BeNull();
    }

    [Test]
    public async Task StoredPasswordChangedInBetween_WhenUpdatingThePasswordHash_IsNotOverwritten()
    {
        var user = NewUser().Build();
        var legacyValue = user.Password;
        using (var otherContext = DatabaseFixture.CreateContext())
        {
            await otherContext.Users.Where(someUser => someUser.Id == user.Id)
                .ExecuteUpdateAsync(setters => setters.SetProperty(someUser => someUser.Password, "changed-by-someone-else"));
        }

        var replaced = await Resolve<IUserRepository<TestUser>>().UpdatePasswordHashAsync(user.Id, legacyValue, "replacement-hash");

        replaced.Should().BeFalse();
        ReadStoredPassword(user.Id).Should().Be("changed-by-someone-else");
    }

    [Test]
    public async Task StoredPasswordUnchanged_WhenUpdatingThePasswordHash_ReplacesOnlyThatUser()
    {
        var user = NewUser().Build();
        var otherUser = NewUser().Build();
        var otherPassword = otherUser.Password;

        var replaced = await Resolve<IUserRepository<TestUser>>().UpdatePasswordHashAsync(user.Id, user.Password, "replacement-hash");

        replaced.Should().BeTrue();
        ReadStoredPassword(user.Id).Should().Be("replacement-hash");
        ReadStoredPassword(otherUser.Id).Should().Be(otherPassword);
    }

    [Test]
    public async Task ActiveUserWithTokens_WhenDeactivating_DeletesAllHisTokensOnly()
    {
        var user = NewUser().Build();
        var otherUser = NewUser().Build();
        AddTokens(user.Id, "issuer-a", "issuer-b");
        AddTokens(otherUser.Id, "issuer-a");

        var result = await _userManagementService.DeactivateUserAsync(user.Id);

        result.Should().BeTrue();
        CountTokens(user.Id).Should().Be(0);
        CountTokens(otherUser.Id).Should().Be(1);
        using var verificationContext = DatabaseFixture.CreateContext();
        verificationContext.Users.AsNoTracking().Single(someUser => someUser.Id == user.Id).IsActive.Should().BeFalse();
    }

    [Test]
    public async Task UserSavedAsInactive_WhenUpdatingTheUser_DeletesAllHisTokens()
    {
        var user = NewUser().Build();
        AddTokens(user.Id, "issuer-a", "issuer-b");
        user.Password = null!;
        user.IsActive = false;

        var result = await _userManagementService.UpdateUserAsync(user);

        result.Should().BeTrue();
        CountTokens(user.Id).Should().Be(0);
    }

    [Test]
    public async Task UserSavedAsActive_WhenUpdatingTheUserWithoutPassword_KeepsHisTokens()
    {
        var user = NewUser().Build();
        AddTokens(user.Id, "issuer-a", "issuer-b");
        user.Password = null!;
        user.FirstName = "Renamed";

        var result = await _userManagementService.UpdateUserAsync(user);

        result.Should().BeTrue();
        CountTokens(user.Id).Should().Be(2);
    }

    [Test]
    public async Task AdministratorSupplyingPassword_WhenUpdatingTheUser_StoresTheCurrentFormat()
    {
        var user = NewUser().Build();
        user.Password = "Temporary-Pass-1!";

        await _userManagementService.UpdateUserAsync(user);

        var stored = ReadStoredPassword(user.Id);
        stored.Should().HaveLength(NewFormatLength).And.StartWith(NewFormatPrefix);
        (await PasswordVerifiesAsync(stored, "Temporary-Pass-1!")).Should().BeTrue();
    }

    [Test]
    public async Task UserWithRecoveryOrChange_WhenChangingThePassword_StoresTheCurrentFormat()
    {
        var builder = NewUser().WithPassword("Old-Pass-1!");
        var user = builder.Build();

        await _userManagementService.ChangePasswordAsync(user.Id, "New-Passw0rd-2!", false, builder.PlainPassword);
        var afterChange = ReadStoredPassword(user.Id);
        Context.ChangeTracker.Clear();
        await _userManagementService.ChangePasswordFromRecoveryAsync(user.Id, "Recovered-Pass-3!");
        var afterRecovery = ReadStoredPassword(user.Id);

        afterChange.Should().HaveLength(NewFormatLength).And.StartWith(NewFormatPrefix);
        (await PasswordVerifiesAsync(afterChange, "New-Passw0rd-2!")).Should().BeTrue();
        afterRecovery.Should().HaveLength(NewFormatLength).And.StartWith(NewFormatPrefix);
        (await PasswordVerifiesAsync(afterRecovery, "Recovered-Pass-3!")).Should().BeTrue();
    }
}
