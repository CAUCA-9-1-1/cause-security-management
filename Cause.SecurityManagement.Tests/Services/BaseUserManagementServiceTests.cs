using System.Collections.ObjectModel;
using Cause.SecurityManagement.Core;

using Cause.SecurityManagement.Core.Services;

using TUser = Cause.SecurityManagement.Models.User;

using System;

using NUnit.Framework;

using NSubstitute;

using Cause.SecurityManagement.Models;

using System.Collections.Generic;

using Microsoft.Extensions.Options;

using Cause.SecurityManagement.Models.Configuration;

using Cause.SecurityManagement.Core.Repositories;

using AwesomeAssertions;

using System.Linq;

using System.Threading;

using System.Threading.Tasks;

using Microsoft.Extensions.Logging;

namespace Cause.SecurityManagement.Tests.Services
{
    [TestFixture]
    public class UserManagementServiceTests
    {
        private UserManagementService<TUser> userManagementService;
        private IOptions<SecurityConfiguration> configuration;
        private IUserGroupRepository userGroupRepository;
        private IUserPermissionRepository userPermissionRepository;
        private IUserRepository<TUser> userRepository;
        private IUserGroupPermissionService userGroupPermissionService;
        private IUserPermissionService userPermissionService;
        private IEmailForUserModificationSender emailSender;
        private ILogger<UserManagementService<TUser>> logger;

        private readonly SecurityConfiguration securityConfiguration = new();

        private readonly UserGroup userGroupAAssignableByAllUsers = CreateUserGroup(Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"), true);
        private readonly UserGroup userGroupBAssignableByAllUsers = CreateUserGroup(Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaab"), true);
        private readonly UserGroup userGroupNotAssignableByAllUsers = CreateUserGroup(Guid.Parse("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"), false);
        private static readonly Dictionary<UserGroup, bool> UserGroupsAssignableByAllUsers = new();

        [SetUp]
        public void SetUp()
        {
            securityConfiguration.PackageName = "Cause.SecurityManagement";
            securityConfiguration.Issuer = "someIssuer";
            configuration = Options.Create(securityConfiguration);
            userGroupRepository = Substitute.For<IUserGroupRepository>();
            userPermissionRepository = Substitute.For<IUserPermissionRepository>();
            userRepository = Substitute.For<IUserRepository<TUser>>();
            userGroupPermissionService = Substitute.For<IUserGroupPermissionService>();
            userPermissionService = Substitute.For<IUserPermissionService>();
            emailSender = Substitute.For<IEmailForUserModificationSender>();
            logger = Substitute.For<ILogger<UserManagementService<TUser>>>();
            userManagementService = new UserManagementService<TUser>(configuration, userGroupRepository, userPermissionRepository, userRepository, userGroupPermissionService, userPermissionService, emailSender, logger);
        }

        [TearDown]
        public void TearDown()
        {
            SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange = true;
            _ = new SecurityManagementOptions();
        }

        [Test]
        public void UserWithGroupsToRemove_WhenUpdateUserGroup_ShouldOnlyRemoveGroupAssignableByCurrentUser()
        {
            var userWithGroupToRemove = new User { Groups = new Collection<UserGroup>() };
            SetupRepository(new List<UserGroup> { userGroupAAssignableByAllUsers, userGroupBAssignableByAllUsers, userGroupNotAssignableByAllUsers });

            userManagementService.UpdateUserGroup(userWithGroupToRemove);

            userGroupRepository.Received(1).Remove(Arg.Is(userGroupAAssignableByAllUsers));
            userGroupRepository.Received(1).Remove(Arg.Is(userGroupBAssignableByAllUsers));
            userGroupRepository.DidNotReceive().Remove(Arg.Is(userGroupNotAssignableByAllUsers));
        }

        [Test]
        public void ValidateCurrentPasswordActivated_WhenChangingPassword_ShouldReturnFalseWhenCurrentPasswordIsNotTheSame()
        {
            SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange = true;
            var currentPassword = "currentPassword";
            var encodedPassword = new PasswordGenerator().EncodePassword(currentPassword, securityConfiguration.PackageName);
            var user = new User { Password = encodedPassword };
            userRepository.Get(Arg.Is(user.Id)).Returns(user);
            var newPassword = "newPassword";

            var result= userManagementService.ChangePassword(user.Id, newPassword, false, "wrongPassword");

            result.Should().BeFalse();
            userRepository.DidNotReceive().SaveChanges();
        }
        
        [Test]
        public void ValidateCurrentPasswordActivated_WhenChangingPassword_ShouldSaveNewPasswordWhenCurrentPasswordIsTheSame()
        {
            SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange = true;
            var currentPassword = "currentPassword";
            var encodedPassword = new PasswordGenerator().EncodePassword(currentPassword, securityConfiguration.PackageName);
            var user = new User { Password = encodedPassword };
            userRepository.Get(Arg.Is(user.Id)).Returns(user);
            var newPassword = "newPassword";

            var result= userManagementService.ChangePassword(user.Id, newPassword, false, currentPassword);

            result.Should().BeTrue();
            user.Password.Should().Be(new PasswordGenerator().EncodePassword(newPassword, securityConfiguration.PackageName)); 
            userRepository.Received(1).SaveChanges();
        }
        
        [Test]
        public void ValidateCurrentPasswordNotActivated_WhenChangingPassword_ShouldSaveUserWithNewPassword()
        {
            SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange = false;
            var user = new User { Password = "" };
            var newPassword = "newPassword";
            userRepository.Get(Arg.Is(user.Id)).Returns(user);

            var result= userManagementService.ChangePassword(user.Id, newPassword, false);

            result.Should().BeTrue();
            user.Password.Should().Be(new PasswordGenerator().EncodePassword(newPassword, securityConfiguration.PackageName));
            userRepository.Received(1).SaveChanges();
        }

        [Test]
        public void ValidateCurrentPasswordActivated_WhenChangingPassword_ShouldReturnFalseWhenCurrentPasswordIsEmpty()
        {
            SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange = true;
            var encodedPassword = new PasswordGenerator().EncodePassword("currentPassword", securityConfiguration.PackageName);
            var user = new User { Password = encodedPassword };
            userRepository.Get(Arg.Is(user.Id)).Returns(user);

            var result = userManagementService.ChangePassword(user.Id, "newPassword", false, null);

            result.Should().BeFalse();
            user.Password.Should().Be(encodedPassword);
            userRepository.DidNotReceive().SaveChanges();
        }

        [Test]
        public void WrongCurrentPassword_WhenMissingValuesAreAccepted_ShouldReturnFalseWithoutSaving()
        {
            new SecurityManagementOptions().DisableCurrentPasswordValidationOnPasswordChange();
            var encodedPassword = new PasswordGenerator().EncodePassword("currentPassword", securityConfiguration.PackageName);
            var user = new User { Password = encodedPassword };
            userRepository.Get(Arg.Is(user.Id)).Returns(user);

            var result = userManagementService.ChangePassword(user.Id, "newPassword", false, "wrongPassword");

            result.Should().BeFalse();
            user.Password.Should().Be(encodedPassword);
            userRepository.DidNotReceive().SaveChanges();
        }

        [Test]
        public void RightCurrentPassword_WhenMissingValuesAreAccepted_ShouldSaveNewPassword()
        {
            new SecurityManagementOptions().DisableCurrentPasswordValidationOnPasswordChange();
            var user = new User { Password = new PasswordGenerator().EncodePassword("currentPassword", securityConfiguration.PackageName) };
            userRepository.Get(Arg.Is(user.Id)).Returns(user);

            var result = userManagementService.ChangePassword(user.Id, "newPassword", false, "currentPassword");

            result.Should().BeTrue();
            userRepository.Received(1).SaveChanges();
        }

        [Test]
        public void CurrentPassword_WhenUserHasNoStoredPassword_ShouldReturnFalse()
        {
            var user = new User { Password = null };
            userRepository.Get(Arg.Is(user.Id)).Returns(user);

            var result = userManagementService.ChangePassword(user.Id, "newPassword", false, "anyPassword");

            result.Should().BeFalse();
            userRepository.DidNotReceive().SaveChanges();
        }

        [Test]
        public void MissingCurrentPassword_WhenBeforeTheAcceptanceDate_ShouldSaveNewPassword()
        {
            new SecurityManagementOptions().AllowMissingCurrentPasswordOnPasswordChangeUntil(DateTimeOffset.UtcNow.AddDays(1));
            var user = new User { Password = "storedPassword" };
            userRepository.Get(Arg.Is(user.Id)).Returns(user);

            var result = userManagementService.ChangePassword(user.Id, "newPassword", false, null);

            result.Should().BeTrue();
            userRepository.Received(1).SaveChanges();
        }

        [Test]
        public void MissingCurrentPassword_WhenTheAcceptanceDateHasPassed_ShouldReturnFalseWithoutSaving()
        {
            new SecurityManagementOptions().AllowMissingCurrentPasswordOnPasswordChangeUntil(DateTimeOffset.UtcNow.AddDays(-1));
            var user = new User { Password = "storedPassword" };
            userRepository.Get(Arg.Is(user.Id)).Returns(user);

            var result = userManagementService.ChangePassword(user.Id, "newPassword", false, null);

            result.Should().BeFalse();
            user.Password.Should().Be("storedPassword");
            userRepository.DidNotReceive().SaveChanges();
        }

        [Test]
        public void ValidateCurrentPasswordActivated_WhenChangingPasswordFromRecovery_ShouldSaveNewPasswordWithoutCurrentPassword()
        {
            SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange = true;
            var user = new User { Password = "unknownPassword", PasswordMustBeResetAfterLogin = true };
            userRepository.Get(Arg.Is(user.Id)).Returns(user);

            var result = userManagementService.ChangePasswordFromRecovery(user.Id, "newPassword");

            result.Should().BeTrue();
            user.Password.Should().Be(new PasswordGenerator().EncodePassword("newPassword", securityConfiguration.PackageName));
            user.PasswordMustBeResetAfterLogin.Should().BeFalse();
            userRepository.Received(1).SaveChanges();
        }

        [Test]
        public void UnknownUser_WhenChangingPasswordFromRecovery_ShouldReturnFalse()
        {
            userRepository.Get(Arg.Any<Guid>()).Returns((User)null);

            var result = userManagementService.ChangePasswordFromRecovery(Guid.NewGuid(), "newPassword");

            result.Should().BeFalse();
            userRepository.DidNotReceive().SaveChanges();
        }

        [TestCase(null)]
        [TestCase("")]
        [TestCase("   ")]
        public async Task BlankNewPassword_WhenChangingPassword_ShouldReturnFalseWithoutSaving(string blankPassword)
        {
            SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange = false;
            var user = new User { Password = "storedPassword" };
            userRepository.Get(Arg.Is(user.Id)).Returns(user);

            var result = await userManagementService.ChangePasswordAsync(user.Id, blankPassword, false);

            result.Should().BeFalse();
            user.Password.Should().Be("storedPassword");
            userRepository.DidNotReceive().SaveChanges();
            await userRepository.DidNotReceive().RemoveAllTokensAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>());
            emailSender.DidNotReceive().SendEmailForModifiedPassword(Arg.Any<string>());
        }

        [TestCase(null)]
        [TestCase("")]
        [TestCase("   ")]
        public async Task BlankNewPassword_WhenChangingPasswordFromRecovery_ShouldReturnFalseWithoutSaving(string blankPassword)
        {
            var user = new User { Password = "storedPassword", PasswordMustBeResetAfterLogin = true };
            userRepository.Get(Arg.Is(user.Id)).Returns(user);

            var result = await userManagementService.ChangePasswordFromRecoveryAsync(user.Id, blankPassword);

            result.Should().BeFalse();
            user.Password.Should().Be("storedPassword");
            userRepository.DidNotReceive().SaveChanges();
            await userRepository.DidNotReceive().RemoveAllTokensAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>());
            emailSender.DidNotReceive().SendEmailForModifiedPassword(Arg.Any<string>());
        }

        [Test]
        public void BlankNewPassword_WhenChangingPasswordSynchronously_ShouldReturnFalseWithoutSaving()
        {
            SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange = false;
            var user = new User { Password = "storedPassword" };
            userRepository.Get(Arg.Is(user.Id)).Returns(user);

            var result = userManagementService.ChangePassword(user.Id, "  ", false);

            result.Should().BeFalse();
            userRepository.DidNotReceive().SaveChanges();
        }

        [Test]
        public async Task ActiveUser_WhenChangingPassword_ShouldRevokeAllTokensBeforeSavingAndSendEmailOnce()
        {
            SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange = false;
            var user = new User { Password = "", Email = "someone@example.test", IsActive = true };
            userRepository.Get(Arg.Is(user.Id)).Returns(user);
            var cancellationToken = new CancellationTokenSource().Token;

            var result = await userManagementService.ChangePasswordAsync(user.Id, "newPassword", false, null, cancellationToken);

            result.Should().BeTrue();
            Received.InOrder(() =>
            {
                userRepository.RemoveAllTokensAsync(Arg.Is(user.Id), Arg.Is(cancellationToken));
                userRepository.SaveChanges();
                emailSender.SendEmailForModifiedPassword(Arg.Is("someone@example.test"));
            });
        }

        [Test]
        public async Task ActiveUser_WhenChangingOwnPasswordWithAccessToken_ShouldKeepThatSessionBeforeSaving()
        {
            SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange = false;
            var user = new User { Password = "", Email = "someone@example.test", IsActive = true };
            userRepository.Get(Arg.Is(user.Id)).Returns(user);
            var cancellationToken = new CancellationTokenSource().Token;

            var result = await userManagementService.ChangeOwnPasswordAsync(user.Id, "newPassword", null, "someAccessToken", cancellationToken);

            result.Should().BeTrue();
            Received.InOrder(() =>
            {
                userRepository.RemoveAllTokensExceptAsync(Arg.Is(user.Id), Arg.Is("someAccessToken"), Arg.Is(cancellationToken));
                userRepository.SaveChanges();
                emailSender.SendEmailForModifiedPassword(Arg.Is("someone@example.test"));
            });
            await userRepository.DidNotReceive().RemoveAllTokensAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>());
        }

        [TestCase(null)]
        [TestCase("")]
        public async Task ActiveUser_WhenChangingOwnPasswordWithoutAccessToken_ShouldRevokeAllTokens(string accessToken)
        {
            SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange = false;
            var user = new User { Password = "", Email = "someone@example.test", IsActive = true };
            userRepository.Get(Arg.Is(user.Id)).Returns(user);

            var result = await userManagementService.ChangeOwnPasswordAsync(user.Id, "newPassword", null, accessToken);

            result.Should().BeTrue();
            await userRepository.Received(1).RemoveAllTokensAsync(Arg.Is(user.Id), Arg.Any<CancellationToken>());
            await userRepository.DidNotReceive().RemoveAllTokensExceptAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task User_WhenChangingOwnPasswordWithWrongCurrentPassword_ShouldNotRevokeAnyToken()
        {
            SecurityManagementOptions.ValidateCurrentPasswordOnPasswordChange = true;
            var user = new User { Password = "storedPassword", IsActive = true };
            userRepository.Get(Arg.Is(user.Id)).Returns(user);

            var result = await userManagementService.ChangeOwnPasswordAsync(user.Id, "newPassword", "wrongPassword", "someAccessToken");

            result.Should().BeFalse();
            await userRepository.DidNotReceive().RemoveAllTokensExceptAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
            await userRepository.DidNotReceive().RemoveAllTokensAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task ActiveUser_WhenChangingPasswordFromRecovery_ShouldRevokeAllTokensAndSendEmailOnce()
        {
            var user = new User { Password = "", Email = "someone@example.test", IsActive = true };
            userRepository.Get(Arg.Is(user.Id)).Returns(user);

            var result = await userManagementService.ChangePasswordFromRecoveryAsync(user.Id, "newPassword");

            result.Should().BeTrue();
            await userRepository.Received(1).RemoveAllTokensAsync(Arg.Is(user.Id), Arg.Any<CancellationToken>());
            emailSender.Received(1).SendEmailForModifiedPassword(Arg.Is("someone@example.test"));
        }

        [Test]
        public void ActiveUser_WhenChangingPasswordSynchronouslyFromRecovery_ShouldRevokeAllTokensAndSendEmailOnce()
        {
            var user = new User { Password = "", Email = "someone@example.test", IsActive = true };
            userRepository.Get(Arg.Is(user.Id)).Returns(user);

            var result = userManagementService.ChangePasswordFromRecovery(user.Id, "newPassword");

            result.Should().BeTrue();
            userRepository.Received(1).RemoveAllTokensAsync(Arg.Is(user.Id), Arg.Any<CancellationToken>());
            emailSender.Received(1).SendEmailForModifiedPassword(Arg.Is("someone@example.test"));
        }

        [Test]
        public async Task RevocationFailing_WhenChangingPasswordFromRecovery_ShouldLeavePasswordUnchanged()
        {
            var user = new User { Password = "storedPassword", Email = "someone@example.test", IsActive = true };
            userRepository.Get(Arg.Is(user.Id)).Returns(user);
            userRepository.RemoveAllTokensAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>()).Returns(Task.FromException(new InvalidOperationException()));

            var act = () => userManagementService.ChangePasswordFromRecoveryAsync(user.Id, "newPassword");

            await act.Should().ThrowAsync<InvalidOperationException>();
            user.Password.Should().Be("storedPassword");
            userRepository.DidNotReceive().SaveChanges();
            emailSender.DidNotReceive().SendEmailForModifiedPassword(Arg.Any<string>());
        }

        [Test]
        public async Task InactiveUser_WhenChangingPasswordFromRecovery_ShouldRevokeAllTokensWithoutSendingEmail()
        {
            var user = new User { Password = "", Email = "someone@example.test", IsActive = false };
            userRepository.Get(Arg.Is(user.Id)).Returns(user);

            var result = await userManagementService.ChangePasswordFromRecoveryAsync(user.Id, "newPassword");

            result.Should().BeTrue();
            await userRepository.Received(1).RemoveAllTokensAsync(Arg.Is(user.Id), Arg.Any<CancellationToken>());
            emailSender.DidNotReceive().SendEmailForModifiedPassword(Arg.Any<string>());
        }

        [Test]
        public async Task NoEmailSenderRegistered_WhenChangingPasswordFromRecovery_ShouldStillRevokeAllTokens()
        {
            var service = new UserManagementService<TUser>(configuration, userGroupRepository, userPermissionRepository, userRepository, userGroupPermissionService, userPermissionService);
            var user = new User { Password = "", IsActive = true };
            userRepository.Get(Arg.Is(user.Id)).Returns(user);

            var result = await service.ChangePasswordFromRecoveryAsync(user.Id, "newPassword");

            result.Should().BeTrue();
            await userRepository.Received(1).RemoveAllTokensAsync(Arg.Is(user.Id), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task EmailSenderThrowing_WhenChangingPasswordFromRecovery_ShouldLogTheFailureAndKeepTheChange()
        {
            var user = new User { Password = "", Email = "someone@example.test", IsActive = true };
            userRepository.Get(Arg.Is(user.Id)).Returns(user);
            emailSender.When(sender => sender.SendEmailForModifiedPassword(Arg.Any<string>())).Do(_ => throw new NotImplementedException());

            var result = await userManagementService.ChangePasswordFromRecoveryAsync(user.Id, "newPassword");

            result.Should().BeTrue();
            user.Password.Should().Be(new PasswordGenerator().EncodePassword("newPassword", securityConfiguration.PackageName));
            userRepository.Received(1).SaveChanges();
            logger.ReceivedCalls()
                .Count(call => call.GetMethodInfo().Name == nameof(ILogger.Log) && (LogLevel)call.GetArguments()[0] == LogLevel.Error)
                .Should().Be(1);
        }

        [Test]
        public async Task AdministratorSupplyingPassword_WhenUpdatingUser_ShouldRevokeAllTokensOfTheUser()
        {
            var user = new User { Id = Guid.NewGuid(), UserName = "someone", Password = "temporaryPassword", IsActive = true };
            userRepository.Any(Arg.Is(user.Id)).Returns(true);
            userGroupRepository.GetForUser(Arg.Any<Guid>()).Returns(new List<UserGroup>());
            userPermissionRepository.GetForUser(Arg.Any<Guid>()).Returns(new List<UserPermission>());

            var result = userManagementService.UpdateUser(user);

            result.Should().BeTrue();
            await userRepository.Received(1).RemoveAllTokensAsync(Arg.Is(user.Id), Arg.Any<CancellationToken>());
        }

        [TestCase(null)]
        [TestCase("")]
        [TestCase("   ")]
        public async Task AdministratorLeavingPasswordBlank_WhenUpdatingUser_ShouldKeepTokens(string blankPassword)
        {
            var user = new User { Id = Guid.NewGuid(), UserName = "someone", Password = blankPassword, IsActive = true };
            userRepository.Any(Arg.Is(user.Id)).Returns(true);
            userGroupRepository.GetForUser(Arg.Any<Guid>()).Returns(new List<UserGroup>());
            userPermissionRepository.GetForUser(Arg.Any<Guid>()).Returns(new List<UserPermission>());
            userRepository.GetPassword(Arg.Is(user.Id)).Returns("storedPassword");

            var result = userManagementService.UpdateUser(user);

            result.Should().BeTrue();
            await userRepository.DidNotReceive().RemoveAllTokensAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>());
        }

        private void SetupRepository(List<UserGroup> userGroups)
        {
            userGroups.ForEach(userGroup =>
            {
                userGroupPermissionService
                    .CurrentUserHasRequiredPermissionForGroupsAccess(Arg.Is(userGroup.IdGroup))
                    .Returns(UserGroupsAssignableByAllUsers[userGroup] );
            });
            userGroupRepository.GetForUser(Arg.Any<Guid>()).Returns(userGroups);
        }

        private static UserGroup CreateUserGroup(Guid groupId, bool assignableByAllUsers)
        {
            var userGroup = new UserGroup { IdGroup = groupId  };
            UserGroupsAssignableByAllUsers[userGroup] = assignableByAllUsers;
            return userGroup;
        }

    }
}