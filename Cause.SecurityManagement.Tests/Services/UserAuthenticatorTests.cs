using Cause.SecurityManagement.Core.Authentication.MultiFactor;
using Cause.SecurityManagement.Core;

using Cause.SecurityManagement.Models;

using Cause.SecurityManagement.Models.Configuration;

using Cause.SecurityManagement.Core.Repositories;

using Cause.SecurityManagement.Core.Services;

using Cause.SecurityManagement.Core.Services.Passwords;

using Cause.SecurityManagement.Core.Services.Secrets;

using Microsoft.AspNetCore.Identity;

using AwesomeAssertions;

using Microsoft.Extensions.Options;

using NSubstitute;

using NUnit.Framework;

using System;

using System.Collections.Generic;

using System.Threading.Tasks;

using System.Linq;

using System.Threading;

using Microsoft.Extensions.Logging;

using Cause.SecurityManagement.Models.ValidationCode;
using Cause.SecurityManagement.Tests.TestHosting;

namespace Cause.SecurityManagement.Tests.Services;

[TestFixture]
public class UserAuthenticatorTests
{
    private IUserRepository<User> repository;
    private IUserPermissionService managementService;
    private ITokenGenerator generator;
    private ICurrentUserService currentUserService;
    private IAuthenticationMultiFactorHandler<User> multiAuthHandler;
    private IUserTokenGenerator userTokenGenerator;
    private IStoredSecretFormatPolicy formatPolicy;
    private IPasswordHashService passwordHashService;
    private IPasswordRuleValidator passwordRuleValidator;
    private IEmailForUserModificationSender emailSender;
    private ILogger<UserAuthenticator<User>> logger;
    private UserAuthenticator<User> service;
    private SecurityManagementOptions options;
    private SecurityConfiguration configuration;
    private readonly Guid someUserId = Guid.NewGuid();

    [SetUp]
    public void SetUpTest()
    {
        configuration = new SecurityConfiguration { PackageName = "Fred's Unit Tests", Issuer = "Fred's issuer"};
        multiAuthHandler = Substitute.For<IAuthenticationMultiFactorHandler<User>>();
        currentUserService = Substitute.For<ICurrentUserService>();           
        repository = Substitute.For<IUserRepository<User>>();
        managementService = Substitute.For<IUserPermissionService>();
        generator = Substitute.For<ITokenGenerator>();
        userTokenGenerator = Substitute.For<IUserTokenGenerator>();
        formatPolicy = Substitute.For<IStoredSecretFormatPolicy>();
        formatPolicy.WritesNewFormats.Returns(true);
        passwordHashService = new PasswordHashService(formatPolicy, Options.Create(configuration), 1_000);
        passwordRuleValidator = new PasswordRuleValidator(Options.Create(new PasswordRuleOptions()));
        emailSender = Substitute.For<IEmailForUserModificationSender>();
        logger = Substitute.For<ILogger<UserAuthenticator<User>>>();
        service = new UserAuthenticator<User>(currentUserService, repository, managementService, multiAuthHandler, generator, userTokenGenerator, Options.Create(configuration), passwordHashService, passwordRuleValidator, emailSender, logger);
        options = new SecurityManagementOptions();
    }

    [TestCase(null)]
    [TestCase("")]
    [TestCase("   ")]
    public async Task BlankUserNameOrEmail_WhenRecoveringAccount_ShouldNotLookUpAnyUser(string blankValue)
    {
        await service.RecoverAccountAsync(blankValue);

        await repository.DidNotReceive().GetEntityByUsernameAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
        await multiAuthHandler.DidNotReceive().SendAccountRecoveryCodeAsync(Arg.Any<User>(), Arg.Any<ValidationCodeCommunicationType>());
    }

    [TestCase(null)]
    [TestCase("   ")]
    public async Task BlankUserNameOrEmail_WhenValidatingAccountRecovery_ShouldReturnNoResult(string blankValue)
    {
        var result = await service.ValidateAccountRecoveryAsync(blankValue, "12345678");

        result.Should().BeNull();
        await repository.DidNotReceive().GetEntityByUsernameAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task ActiveUser_WhenChangingPassword_ShouldRevokeAllTokensBeforeSavingAndSendEmailOnce()
    {
        var someUser = new User { Id = someUserId, Email = "someone@example.test", IsActive = true, PasswordMustBeResetAfterLogin = true };
        currentUserService.GetUserId().Returns(someUserId);
        repository.GetEntityByIdAsync(Arg.Is(someUserId), Arg.Any<CancellationToken>()).Returns(someUser);
        var cancellationToken = new CancellationTokenSource().Token;

        var result = await service.ChangePasswordAsync("Valid-Passw0rd-1", cancellationToken);

        result.Should().BeTrue();
        (await passwordHashService.VerifyAsync(someUser.Password, "Valid-Passw0rd-1")).Should().Be(PasswordVerificationResult.Success);
        someUser.PasswordMustBeResetAfterLogin.Should().BeFalse();
        Received.InOrder(() =>
        {
            repository.RemoveAllTokensAsync(Arg.Is(someUserId), Arg.Is(cancellationToken));
            repository.SaveChangesAsync(Arg.Any<CancellationToken>());
            emailSender.SendEmailForModifiedPassword(Arg.Is("someone@example.test"));
        });
    }

    [Test]
    public async Task WeakNewPassword_WhenChangingPassword_ShouldThrowWithEveryUnmetRuleAndWriteNothing()
    {
        var someUser = new User { Id = someUserId, Password = "storedPassword", IsActive = true };
        currentUserService.GetUserId().Returns(someUserId);
        repository.GetEntityByIdAsync(Arg.Is(someUserId), Arg.Any<CancellationToken>()).Returns(someUser);

        var act = () => service.ChangePasswordAsync("abc");

        (await act.Should().ThrowAsync<PasswordRulesNotMetException>()).Which.UnmetRules.Should()
            .BeEquivalentTo([PasswordRule.MinimumLength, PasswordRule.Digit, PasswordRule.Uppercase, PasswordRule.SpecialCharacter]);
        someUser.Password.Should().Be("storedPassword");
        await repository.DidNotReceive().SaveChangesAsync(Arg.Any<CancellationToken>());
        await repository.DidNotReceive().RemoveAllTokensAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>());
        emailSender.DidNotReceive().SendEmailForModifiedPassword(Arg.Any<string>());
    }

    [Test]
    public async Task WeakNewPassword_WhenTheRulesAreDisabled_ShouldChangeIt()
    {
        var serviceWithoutRules = new UserAuthenticator<User>(currentUserService, repository, managementService, multiAuthHandler, generator, userTokenGenerator, Options.Create(configuration), passwordHashService, TestPasswordRules.Create(rules => rules.IsEnabled = false));
        var someUser = new User { Id = someUserId, IsActive = true };
        currentUserService.GetUserId().Returns(someUserId);
        repository.GetEntityByIdAsync(Arg.Is(someUserId), Arg.Any<CancellationToken>()).Returns(someUser);

        var result = await serviceWithoutRules.ChangePasswordAsync("abc");

        result.Should().BeTrue();
        (await passwordHashService.VerifyAsync(someUser.Password, "abc")).Should().Be(PasswordVerificationResult.Success);
    }

    [Test]
    public async Task NoEmailSenderRegistered_WhenChangingPassword_ShouldStillRevokeAllTokens()
    {
        var serviceWithoutSender = new UserAuthenticator<User>(currentUserService, repository, managementService, multiAuthHandler, generator, userTokenGenerator, Options.Create(configuration), passwordHashService, passwordRuleValidator);
        var someUser = new User { Id = someUserId, IsActive = true };
        currentUserService.GetUserId().Returns(someUserId);
        repository.GetEntityByIdAsync(Arg.Is(someUserId), Arg.Any<CancellationToken>()).Returns(someUser);

        var result = await serviceWithoutSender.ChangePasswordAsync("Valid-Passw0rd-1");

        result.Should().BeTrue();
        await repository.Received(1).RemoveAllTokensAsync(Arg.Is(someUserId), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task RevocationFailing_WhenChangingPassword_ShouldLeavePasswordUnchanged()
    {
        var someUser = new User { Id = someUserId, Password = "storedPassword", IsActive = true };
        currentUserService.GetUserId().Returns(someUserId);
        repository.GetEntityByIdAsync(Arg.Is(someUserId), Arg.Any<CancellationToken>()).Returns(someUser);
        repository.RemoveAllTokensAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>()).Returns(Task.FromException(new InvalidOperationException()));

        var act = () => service.ChangePasswordAsync("Valid-Passw0rd-1");

        await act.Should().ThrowAsync<InvalidOperationException>();
        someUser.Password.Should().Be("storedPassword");
        await repository.DidNotReceive().SaveChangesAsync(Arg.Any<CancellationToken>());
        emailSender.DidNotReceive().SendEmailForModifiedPassword(Arg.Any<string>());
    }

    [Test]
    public async Task EmailSenderThrowing_WhenChangingPassword_ShouldLogTheFailureAndKeepTheChange()
    {
        var someUser = new User { Id = someUserId, Email = "someone@example.test", IsActive = true };
        currentUserService.GetUserId().Returns(someUserId);
        repository.GetEntityByIdAsync(Arg.Is(someUserId), Arg.Any<CancellationToken>()).Returns(someUser);
        emailSender.When(sender => sender.SendEmailForModifiedPassword(Arg.Any<string>())).Do(_ => throw new NotImplementedException());

        var result = await service.ChangePasswordAsync("Valid-Passw0rd-1");

        result.Should().BeTrue();
        (await passwordHashService.VerifyAsync(someUser.Password, "Valid-Passw0rd-1")).Should().Be(PasswordVerificationResult.Success);
        await repository.Received(1).SaveChangesAsync(Arg.Any<CancellationToken>());
        logger.ReceivedCalls()
            .Count(call => call.GetMethodInfo().Name == nameof(ILogger.Log) && (LogLevel)call.GetArguments()[0] == LogLevel.Error)
            .Should().Be(1);
    }

    [Test]
    public async Task UnknownOrInactiveUser_WhenChangingPassword_ShouldReturnFalseWithoutSaving()
    {
        currentUserService.GetUserId().Returns(someUserId);
        repository.GetEntityByIdAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>()).Returns((User)null);

        var result = await service.ChangePasswordAsync("Valid-Passw0rd-1");

        result.Should().BeFalse();
        await repository.DidNotReceive().SaveChangesAsync(Arg.Any<CancellationToken>());
        await repository.DidNotReceive().RemoveAllTokensAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>());
        emailSender.DidNotReceive().SendEmailForModifiedPassword(Arg.Any<string>());
    }

    [TestCase(null)]
    [TestCase("")]
    [TestCase("   ")]
    public async Task BlankPassword_WhenChangingPassword_ShouldReturnFalseWithoutSaving(string blankPassword)
    {
        var someUser = new User { Id = someUserId, Password = "storedPassword", IsActive = true };
        currentUserService.GetUserId().Returns(someUserId);
        repository.GetEntityByIdAsync(Arg.Is(someUserId), Arg.Any<CancellationToken>()).Returns(someUser);

        var result = await service.ChangePasswordAsync(blankPassword);

        result.Should().BeFalse();
        someUser.Password.Should().Be("storedPassword");
        await repository.DidNotReceive().SaveChangesAsync(Arg.Any<CancellationToken>());
        await repository.DidNotReceive().RemoveAllTokensAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task SomeUnknownUser_WhenLoggingIn_ShouldNotBeSuccessful()
    {
        var someUserName = "asdlkfj";
        var somePassword = "aclkvjb";
        repository.GetActiveEntitiesByUserNameAsync(Arg.Is(someUserName), Arg.Any<CancellationToken>()).Returns(new List<User>());

        var result = await service.LoginAsync(someUserName, somePassword);

        result.Should().BeNull();
        await repository.DidNotReceive().AddTokenAsync(Arg.Any<UserToken>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task SomeRecognizedUserWithTemporaryPassword_WhenLoggingIn_ShouldReturnCredentialsWithPasswordSetupRole()
    {
        var someUserName = "asdlkfj";
        var somePassword = "aclkvjb";
        var someUser = new User { UserName = "asdf", Password = await passwordHashService.HashAsync(somePassword), PasswordMustBeResetAfterLogin = true };
        var expectedUserToken = new UserToken { AccessToken = "asldkfj", RefreshToken = "alskdjf", IdUser = someUser.Id, ForIssuer = configuration.Issuer};
        userTokenGenerator.GenerateEntityTokenAsync(Arg.Is(someUser), Arg.Is(SecurityRoles.UserPasswordSetup), Arg.Any<CancellationToken>()).Returns(expectedUserToken);
        repository.GetActiveEntitiesByUserNameAsync(Arg.Is(someUserName), Arg.Any<CancellationToken>()).Returns(new List<User> { someUser });

        var result = await service.LoginAsync(someUserName, somePassword);

        await userTokenGenerator.Received(1).GenerateEntityTokenAsync(Arg.Is(someUser), Arg.Is(SecurityRoles.UserPasswordSetup), Arg.Any<CancellationToken>());
        result.MustChangePassword.Should().BeTrue();
        result.AccessToken.Should().Be(expectedUserToken.AccessToken);
        result.RefreshToken.Should().Be(expectedUserToken.RefreshToken);
    }

    [Test]
    public async Task SomeRecognizedUser_WhenLoggingIn_ShouldReturnCredentialsWithRegularRole()
    {
        var someUserName = "asdlkfj";
        var somePassword = "aclkvjb";
        var someUser = new User { UserName = "asdf", Password = await passwordHashService.HashAsync(somePassword), PasswordMustBeResetAfterLogin = false };
        var expectedUserToken = new UserToken { AccessToken = "asldkfj", RefreshToken = "alskdjf", IdUser = someUser.Id, ForIssuer = configuration.Issuer };
        repository.GetActiveEntitiesByUserNameAsync(Arg.Is(someUserName), Arg.Any<CancellationToken>()).Returns(new List<User> { someUser });
        userTokenGenerator.GenerateEntityTokenAsync(Arg.Is(someUser), Arg.Is(SecurityRoles.User), Arg.Any<CancellationToken>()).Returns(expectedUserToken);

        var result = await service.LoginAsync(someUserName, somePassword);

        await userTokenGenerator.Received(1).GenerateEntityTokenAsync(Arg.Is(someUser), Arg.Is(SecurityRoles.User), Arg.Any<CancellationToken>());
        result.MustChangePassword.Should().BeFalse();
        result.AccessToken.Should().Be(expectedUserToken.AccessToken);
        result.RefreshToken.Should().Be(expectedUserToken.RefreshToken);
    }

    [Test]
    public async Task MultiFactorActivated_WhenLoggingIn_ShouldReturnCredentialsWithMultiAuthRole()
    {
        options.UseMultiFactorAuthentication<IAuthenticationValidationCodeSender<User>>();
        var someUserName = "asdlkfj";
        var somePassword = "aclkvjb";
        var someUser = new User { UserName = "asdf", Password = await passwordHashService.HashAsync(somePassword), PasswordMustBeResetAfterLogin = false };
        var expectedUserToken = new UserToken();
        repository.GetActiveEntitiesByUserNameAsync(Arg.Is(someUserName), Arg.Any<CancellationToken>()).Returns(new List<User> { someUser });
        userTokenGenerator.GenerateEntityTokenAsync(Arg.Is(someUser), Arg.Is(SecurityRoles.UserLoginWithMultiFactor), Arg.Any<CancellationToken>()).Returns(expectedUserToken);

        var result = await service.LoginAsync(someUserName, somePassword);

        result.AccessToken.Should().Be(expectedUserToken.AccessToken);
        result.RefreshToken.Should().Be(expectedUserToken.RefreshToken);
        result.MustChangePassword.Should().BeFalse();
        await userTokenGenerator.Received(1).GenerateEntityTokenAsync(Arg.Is(someUser), Arg.Is(SecurityRoles.UserLoginWithMultiFactor), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task SomeUser_WhenRequestingNewActivationCode_ShouldAskHandlerToSendIt()
    {
        var someUser = new User();
        currentUserService.GetUserId().Returns(someUserId);
        repository.GetEntityByIdAsync(Arg.Is(someUserId), Arg.Any<CancellationToken>()).Returns(someUser);

        await service.SendNewCodeAsync();

        await multiAuthHandler.Received(1).SendNewValidationCodeAsync(Arg.Is(someUser));
    }

    [Test]
    public async Task SomeUserWithoutSpecificCommunicationType_WhenRequestingNewActivationCode_ShouldAskHandlerToSendItBySms()
    {
        var someUser = new User();
        currentUserService.GetUserId().Returns(someUserId);
        repository.GetEntityByIdAsync(Arg.Is(someUserId), Arg.Any<CancellationToken>()).Returns(someUser);

        await service.SendNewCodeAsync();

        await multiAuthHandler.Received(1).SendNewValidationCodeAsync(Arg.Is(someUser), Arg.Is(ValidationCodeCommunicationType.Sms));
    }

    [Test]
    public async Task SomeUserWithVoiceCommunicationType_WhenRequestingNewActivationCode_ShouldAskHandlerToSendItByVoice()
    {
        var someUser = new User();
        currentUserService.GetUserId().Returns(someUserId);
        repository.GetEntityByIdAsync(Arg.Is(someUserId), Arg.Any<CancellationToken>()).Returns(someUser);

        await service.SendNewCodeAsync(ValidationCodeCommunicationType.Voice);

        await multiAuthHandler.Received(1).SendNewValidationCodeAsync(Arg.Is(someUser), Arg.Is(ValidationCodeCommunicationType.Voice));
    }

    [TestCase(true)]
    [TestCase(false)]
    public async Task SomeUser_WhenVerifyingAuthenticationState_ShouldCheckInDatabaseIfTokenIsStillValid(bool isLoggedIn)
    {
        var someToken = "hey ho!";
        currentUserService.GetUserId().Returns(someUserId);
        repository.HasTokenAsync(Arg.Is(someUserId), Arg.Is(someToken), Arg.Any<CancellationToken>()).Returns(isLoggedIn);

        var result = await service.IsLoggedInAsync(someToken);

        result.Should().Be(isLoggedIn);
        await repository.Received(1).HasTokenAsync(Arg.Is(someUserId), Arg.Is(someToken), Arg.Any<CancellationToken>());
    }

    [TestCase(null)]
    [TestCase("")]
    [TestCase("   ")]
    [TestCase("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")]
    [TestCase("SHA256:anything")]
    public async Task UnacceptableRefreshToken_WhenVerifyingAuthenticationState_ShouldBeFalseWithoutQuerying(string refreshToken)
    {
        currentUserService.GetUserId().Returns(someUserId);
        repository.HasTokenAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(true);

        var result = await service.IsLoggedInAsync(refreshToken);

        result.Should().BeFalse();
        await repository.DidNotReceive().HasTokenAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }
}