using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Passwords;
using Cause.SecurityManagement.Models;
using Microsoft.AspNetCore.Http;
using Cause.SecurityManagement.Integration.Tests.Infrastructure;
using Cause.SecurityManagement.Integration.Tests.TestData;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using NUnit.Framework;

namespace Cause.SecurityManagement.Integration.Tests.Authentication;

[TestFixture(DatabaseProvider.PostgreSql)]
[TestFixture(DatabaseProvider.MariaDb)]
public class PasswordChangeFlowTests(DatabaseProvider provider) : IntegrationTestBase(provider)
{
    private IUserAuthenticator _authenticator = null!;
    private IUserManagementService<TestUser> _userManagementService = null!;
    private IEmailForUserModificationSender _emailSender = null!;
    private UserBuilder NewUser() => new(Context, TestConfiguration.PackageName);

    private void AddToken(Guid userId, string refreshToken, string issuer, string role)
    {
        Context.UserTokens.Add(new UserToken
        {
            IdUser = userId,
            AccessToken = $"access-{refreshToken}",
            RefreshToken = refreshToken,
            ForIssuer = issuer,
            Role = role,
            ExpiresOn = DateTime.UtcNow.AddDays(1),
        });
        Context.SaveChanges();
    }

    private string ReadStoredPassword(Guid userId)
    {
        using var verificationContext = CreateVerificationContext();
        return verificationContext.Users.AsNoTracking().Single(user => user.Id == userId).Password;
    }

    private static DefaultHttpContext CreateRequestWithBearerToken(string accessToken)
    {
        var httpContext = new DefaultHttpContext();
        httpContext.Request.Headers.Authorization = $"Bearer {accessToken}";
        return httpContext;
    }

    [SetUp]
    public override void SetUp()
    {
        _emailSender = Substitute.For<IEmailForUserModificationSender>();
        base.SetUp();
        _authenticator = Resolve<IUserAuthenticator>();
        _userManagementService = Resolve<IUserManagementService<TestUser>>();
    }

    protected override void ConfigureServices(IServiceCollection services)
    {
        base.ConfigureServices(services);
        services.AddSingleton(_emailSender);
    }

    [Test]
    public async Task LoggedInUser_WhenChangingPasswordWithAuthenticator_RevokesRefreshTokenAndSendsEmailOnce()
    {
        var builder = NewUser().WithPassword("OldPass1!");
        var user = builder.Build();
        var login = await _authenticator.LoginAsync(user.UserName, builder.PlainPassword);
        CurrentUserService.UserId = user.Id;
        (await _authenticator.IsLoggedInAsync(login!.RefreshToken)).Should().BeTrue();

        var changed = await _authenticator.ChangePasswordAsync("Valid-Passw0rd-1");

        changed.Should().BeTrue();
        (await _authenticator.IsLoggedInAsync(login.RefreshToken)).Should().BeFalse();
        _emailSender.Received(1).SendEmailForModifiedPassword(user.Email);
    }

    [Test]
    public async Task TokensOfTwoIssuers_WhenChangingPassword_RevokesRefreshTokensOfBothIssuers()
    {
        var user = NewUser().Build();
        AddToken(user.Id, "refresh-of-the-configured-issuer", TestConfiguration.Issuer, SecurityRoles.User);
        AddToken(user.Id, "refresh-of-another-issuer", "another-issuer", SecurityRoles.User);
        CurrentUserService.UserId = user.Id;

        var changed = await _authenticator.ChangePasswordAsync("Valid-Passw0rd-1");

        changed.Should().BeTrue();
        (await _authenticator.IsLoggedInAsync("refresh-of-the-configured-issuer")).Should().BeFalse();
        (await _authenticator.IsLoggedInAsync("refresh-of-another-issuer")).Should().BeFalse();
    }

    [Test]
    public async Task UserWithTwoSessions_WhenChangingOwnPasswordWithCurrentAccessToken_KeepsOnlyTheCurrentSession()
    {
        var builder = NewUser().WithPassword("OldPass1!");
        var user = builder.Build();
        AddToken(user.Id, "current-session", TestConfiguration.Issuer, SecurityRoles.User);
        AddToken(user.Id, "other-session", TestConfiguration.Issuer, SecurityRoles.User);
        CurrentUserService.UserId = user.Id;

        var changed = await _userManagementService.ChangeOwnPasswordAsync(user.Id, "Valid-Passw0rd-1", builder.PlainPassword, "access-current-session");

        changed.Should().BeTrue();
        (await _authenticator.IsLoggedInAsync("current-session")).Should().BeTrue();
        (await _authenticator.IsLoggedInAsync("other-session")).Should().BeFalse();
    }

    [Test]
    public async Task UserWithTwoSessions_WhenChangingOwnPasswordWithoutAccessToken_RevokesEverySession()
    {
        var builder = NewUser().WithPassword("OldPass1!");
        var user = builder.Build();
        AddToken(user.Id, "current-session", TestConfiguration.Issuer, SecurityRoles.User);
        AddToken(user.Id, "other-session", TestConfiguration.Issuer, SecurityRoles.User);
        CurrentUserService.UserId = user.Id;

        var changed = await _userManagementService.ChangeOwnPasswordAsync(user.Id, "Valid-Passw0rd-1", builder.PlainPassword, null);

        changed.Should().BeTrue();
        (await _authenticator.IsLoggedInAsync("current-session")).Should().BeFalse();
        (await _authenticator.IsLoggedInAsync("other-session")).Should().BeFalse();
    }

    [Test]
    public async Task UserWithTwoSessions_WhenChangingPasswordFromRecovery_RevokesEverySession()
    {
        var user = NewUser().Build();
        AddToken(user.Id, "current-session", TestConfiguration.Issuer, SecurityRoles.User);
        AddToken(user.Id, "other-session", TestConfiguration.Issuer, SecurityRoles.User);
        CurrentUserService.UserId = user.Id;

        var changed = await _userManagementService.ChangePasswordFromRecoveryAsync(user.Id, "Valid-Passw0rd-1");

        changed.Should().BeTrue();
        (await _authenticator.IsLoggedInAsync("current-session")).Should().BeFalse();
        (await _authenticator.IsLoggedInAsync("other-session")).Should().BeFalse();
    }

    [Test]
    public async Task TokensOfAnotherUser_WhenChangingOwnPasswordKeepingASession_AreKept()
    {
        var builder = NewUser().WithPassword("OldPass1!");
        var user = builder.Build();
        var otherUser = NewUser().Build();
        AddToken(user.Id, "current-session", TestConfiguration.Issuer, SecurityRoles.User);
        AddToken(otherUser.Id, "refresh-of-the-other-user", TestConfiguration.Issuer, SecurityRoles.User);

        await _userManagementService.ChangeOwnPasswordAsync(user.Id, "Valid-Passw0rd-1", builder.PlainPassword, "access-current-session");

        CurrentUserService.UserId = otherUser.Id;
        (await _authenticator.IsLoggedInAsync("refresh-of-the-other-user")).Should().BeTrue();
    }

    [Test]
    public async Task TokensOfAnotherUser_WhenChangingPassword_AreKept()
    {
        var user = NewUser().Build();
        var otherUser = NewUser().Build();
        AddToken(otherUser.Id, "refresh-of-the-other-user", TestConfiguration.Issuer, SecurityRoles.User);
        CurrentUserService.UserId = user.Id;

        await _authenticator.ChangePasswordAsync("Valid-Passw0rd-1");

        CurrentUserService.UserId = otherUser.Id;
        (await _authenticator.IsLoggedInAsync("refresh-of-the-other-user")).Should().BeTrue();
    }

    [Test]
    public async Task PasswordSetupToken_WhenUsedTwice_FailsTheSecondTime()
    {
        var builder = NewUser().WithPassword("OldPass1!").WithPasswordMustReset();
        var user = builder.Build();
        var login = await _authenticator.LoginAsync(user.UserName, builder.PlainPassword);
        CurrentUserService.UserId = user.Id;
        var validator = Resolve<IPasswordSetupTokenValidator>();
        var request = CreateRequestWithBearerToken(login!.AccessToken);

        var firstUse = await validator.TryConsumePresentedTokenAsync(request);
        var changed = await _authenticator.ChangePasswordAsync("Valid-Passw0rd-1");
        var secondUse = await validator.TryConsumePresentedTokenAsync(request);

        firstUse.Should().BeTrue();
        changed.Should().BeTrue();
        secondUse.Should().BeFalse();
    }

    [Test]
    public async Task RecoveryToken_WhenIssuedByTheLibrary_IsStoredAndConsumedByThePasswordChange()
    {
        var user = NewUser().Build();
        var recoveryToken = await _authenticator.GenerateRecoveryTokenAsync(user.Id);
        CurrentUserService.UserId = user.Id;
        var validator = Resolve<IPasswordSetupTokenValidator>();
        var request = CreateRequestWithBearerToken(recoveryToken.AccessToken);

        var firstUse = await validator.TryConsumePresentedTokenAsync(request);
        await _userManagementService.ChangePasswordFromRecoveryAsync(user.Id, "Valid-Passw0rd-1");
        var secondUse = await validator.TryConsumePresentedTokenAsync(request);

        firstUse.Should().BeTrue();
        secondUse.Should().BeFalse();
    }

    [Test]
    public async Task RegularUserToken_WhenConsumedAsTemporaryToken_IsRefusedAndKept()
    {
        var builder = NewUser().WithPassword("OldPass1!");
        var user = builder.Build();
        var login = await _authenticator.LoginAsync(user.UserName, builder.PlainPassword);
        CurrentUserService.UserId = user.Id;
        var validator = Resolve<IPasswordSetupTokenValidator>();

        var consumed = await validator.TryConsumePresentedTokenAsync(CreateRequestWithBearerToken(login!.AccessToken));

        consumed.Should().BeFalse();
        (await _authenticator.IsLoggedInAsync(login.RefreshToken)).Should().BeTrue();
    }

    [TestCase(SecurityRoles.UserCreation)]
    [TestCase(SecurityRoles.UserLoginWithMultiFactor)]
    public async Task TemporaryTokenOfAnotherRole_WhenConsumed_IsRefusedAndKept(string role)
    {
        var user = NewUser().Build();
        AddToken(user.Id, "", TestConfiguration.Issuer, role);
        CurrentUserService.UserId = user.Id;
        var validator = Resolve<IPasswordSetupTokenValidator>();

        var consumed = await validator.TryConsumePresentedTokenAsync(CreateRequestWithBearerToken("access-"));

        consumed.Should().BeFalse();
        await using var checkContext = CreateVerificationContext();
        checkContext.UserTokens.Count(token => token.IdUser == user.Id).Should().Be(1);
    }

    [Test]
    public async Task ConcurrentCallsWithTheSameTemporaryToken_WhenConsuming_OnlyOneSucceeds()
    {
        var user = NewUser().Build();
        AddToken(user.Id, "temporary", TestConfiguration.Issuer, SecurityRoles.UserPasswordSetup);
        const int contenders = 8;
        var contexts = Enumerable.Range(0, contenders).Select(_ => CreateVerificationContext()).ToList();
        try
        {
            var attempts = contexts
                .Select(context => Task.Run(() => new UserRepository<TestUser>(context).ConsumeTemporaryTokenAsync(user.Id, "access-temporary")))
                .ToList();

            var results = await Task.WhenAll(attempts);

            results.Count(consumed => consumed).Should().Be(1);
        }
        finally
        {
            foreach (var context in contexts)
                await context.DisposeAsync();
        }
    }

    [Test]
    public async Task AdministratorSupplyingPassword_WhenUpdatingUser_RevokesRefreshTokens()
    {
        var builder = NewUser().WithPassword("OldPass1!");
        var user = builder.Build();
        var login = await _authenticator.LoginAsync(user.UserName, builder.PlainPassword);
        CurrentUserService.UserId = user.Id;
        (await _authenticator.IsLoggedInAsync(login!.RefreshToken)).Should().BeTrue();
        user.Password = "TemporaryPass1!";

        await _userManagementService.UpdateUserAsync(user);

        (await _authenticator.IsLoggedInAsync(login.RefreshToken)).Should().BeFalse();
    }

    [Test]
    public async Task WeakNewPassword_WhenChangingPasswordWithAuthenticator_ThrowsAndKeepsPasswordAndSessions()
    {
        var builder = NewUser().WithPassword("OldPass1!");
        var user = builder.Build();
        var login = await _authenticator.LoginAsync(user.UserName, builder.PlainPassword);
        CurrentUserService.UserId = user.Id;
        var storedBefore = ReadStoredPassword(user.Id);

        var act = () => _authenticator.ChangePasswordAsync("abc");

        await act.Should().ThrowAsync<PasswordRulesNotMetException>();
        ReadStoredPassword(user.Id).Should().Be(storedBefore);
        (await _authenticator.IsLoggedInAsync(login!.RefreshToken)).Should().BeTrue();
        _emailSender.DidNotReceive().SendEmailForModifiedPassword(Arg.Any<string>());
    }

    [Test]
    public async Task WeakNewPassword_WhenChangingPasswordFromRecovery_ThrowsAndKeepsPasswordAndSessions()
    {
        var user = NewUser().Build();
        AddToken(user.Id, "some-session", TestConfiguration.Issuer, SecurityRoles.User);
        CurrentUserService.UserId = user.Id;
        var storedBefore = ReadStoredPassword(user.Id);

        var act = () => _userManagementService.ChangePasswordFromRecoveryAsync(user.Id, "abc");

        await act.Should().ThrowAsync<PasswordRulesNotMetException>();
        ReadStoredPassword(user.Id).Should().Be(storedBefore);
        (await _authenticator.IsLoggedInAsync("some-session")).Should().BeTrue();
    }

    [Test]
    public async Task AdministratorSupplyingWeakPassword_WhenUpdatingUser_ThrowsAndKeepsPasswordAndSessions()
    {
        var user = NewUser().WithPassword("OldPass1!").Build();
        AddToken(user.Id, "some-session", TestConfiguration.Issuer, SecurityRoles.User);
        CurrentUserService.UserId = user.Id;
        var storedBefore = ReadStoredPassword(user.Id);
        user.Password = "abc";

        var act = () => _userManagementService.UpdateUserAsync(user);

        await act.Should().ThrowAsync<PasswordRulesNotMetException>();
        Context.ChangeTracker.Clear();
        ReadStoredPassword(user.Id).Should().Be(storedBefore);
        (await _authenticator.IsLoggedInAsync("some-session")).Should().BeTrue();
    }

    [Test]
    public async Task EmailSenderThrowing_WhenChangingPasswordWithAuthenticator_KeepsTheNewPassword()
    {
        _emailSender.When(sender => sender.SendEmailForModifiedPassword(Arg.Any<string>()))
            .Do(_ => throw new NotImplementedException());
        var builder = NewUser().WithPassword("OldPass1!");
        var user = builder.Build();
        CurrentUserService.UserId = user.Id;

        var changed = await _authenticator.ChangePasswordAsync("Valid-Passw0rd-1");

        changed.Should().BeTrue();
        var login = await _authenticator.LoginAsync(user.UserName, "Valid-Passw0rd-1");
        login.Should().NotBeNull();
    }

    [TestCase(null)]
    [TestCase("")]
    [TestCase("   ")]
    public async Task BlankPassword_WhenChangingPasswordWithAuthenticator_LeavesPasswordAndTokensUntouched(string? blankPassword)
    {
        var builder = NewUser().WithPassword("OldPass1!");
        var user = builder.Build();
        var login = await _authenticator.LoginAsync(user.UserName, builder.PlainPassword);
        CurrentUserService.UserId = user.Id;

        var changed = await _authenticator.ChangePasswordAsync(blankPassword!);

        changed.Should().BeFalse();
        (await _authenticator.IsLoggedInAsync(login!.RefreshToken)).Should().BeTrue();
        await using var refreshedContext = CreateVerificationContext();
        (await PasswordVerifiesAsync(refreshedContext.Users.Find(user.Id)!.Password, builder.PlainPassword)).Should().BeTrue();
        _emailSender.DidNotReceive().SendEmailForModifiedPassword(Arg.Any<string>());
    }

    [Test]
    public async Task InactiveUser_WhenChangingPasswordWithAuthenticator_ReturnsFalseWithoutSaving()
    {
        var builder = NewUser().WithPassword("OldPass1!").IsInactive();
        var user = builder.Build();
        CurrentUserService.UserId = user.Id;

        var changed = await _authenticator.ChangePasswordAsync("Valid-Passw0rd-1");

        changed.Should().BeFalse();
        await using var refreshedContext = CreateVerificationContext();
        (await PasswordVerifiesAsync(refreshedContext.Users.Find(user.Id)!.Password, builder.PlainPassword)).Should().BeTrue();
    }

    [Test]
    public async Task UnknownUser_WhenChangingPasswordWithAuthenticator_ReturnsFalse()
    {
        CurrentUserService.UserId = Guid.NewGuid();

        var changed = await _authenticator.ChangePasswordAsync("Valid-Passw0rd-1");

        changed.Should().BeFalse();
    }

    [Test]
    public async Task LoggedInUser_WhenChangingPasswordFromRecovery_RevokesRefreshTokenAndSendsEmailOnce()
    {
        var builder = NewUser().WithPassword("OldPass1!");
        var user = builder.Build();
        var login = await _authenticator.LoginAsync(user.UserName, builder.PlainPassword);
        CurrentUserService.UserId = user.Id;

        var changed = await _userManagementService.ChangePasswordFromRecoveryAsync(user.Id, "Valid-Passw0rd-1");

        changed.Should().BeTrue();
        (await _authenticator.IsLoggedInAsync(login!.RefreshToken)).Should().BeFalse();
        _emailSender.Received(1).SendEmailForModifiedPassword(user.Email);
    }

    [Test]
    public async Task BlankPassword_WhenChangingPasswordFromRecovery_LeavesPasswordUntouched()
    {
        var builder = NewUser().WithPassword("OldPass1!");
        var user = builder.Build();

        var changed = await _userManagementService.ChangePasswordFromRecoveryAsync(user.Id, "  ");

        changed.Should().BeFalse();
        using var refreshedContext = CreateVerificationContext();
        (await PasswordVerifiesAsync(refreshedContext.Users.Find(user.Id)!.Password, builder.PlainPassword)).Should().BeTrue();
        _emailSender.DidNotReceive().SendEmailForModifiedPassword(Arg.Any<string>());
    }
}
