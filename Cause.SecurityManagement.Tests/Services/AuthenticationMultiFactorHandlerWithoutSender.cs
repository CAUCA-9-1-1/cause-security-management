using Cause.SecurityManagement.Core.Authentication.MultiFactor;
using Cause.SecurityManagement.Core.Authentication.Throttling;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.ValidationCode;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Tests.TestHosting;
using AwesomeAssertions;
using NSubstitute;
using NUnit.Framework;
using System;
using System.Threading.Tasks;
using Cause.SecurityManagement.Core;

namespace Cause.SecurityManagement.Tests.Services
{

    [TestFixture]
    public class AuthenticationMultiFactorHandlerWithoutSenderTests
    {
        private readonly Guid someUserId = Guid.NewGuid();
        private User someUser;

        private AuthenticationMultiFactorHandler<User> handler;
        private IUserValidationCodeRepository repository;
        private ValidationCodeAttemptLimiter attemptLimiter;
        private CapturingLogger<AuthenticationMultiFactorHandler<User>> logger;

        [SetUp]
        public void SetUpTest()
        {
            someUser = new User { Id = someUserId, TwoFactorAuthenticatorEnabled = true };
            repository = Substitute.For<IUserValidationCodeRepository>();
            attemptLimiter = new ValidationCodeAttemptLimiter(new ManualTimeProvider());
            logger = new CapturingLogger<AuthenticationMultiFactorHandler<User>>();
            handler = new AuthenticationMultiFactorHandler<User>(repository, null, null, attemptLimiter, logger);
            AuthenticationMultiFactorHandler<User>.ResetMissingRecoverySenderWarning();
        }

        [TearDown]
        public void TearDownTest()
        {
            attemptLimiter.Dispose();
            AuthenticationMultiFactorHandler<User>.ResetMissingRecoverySenderWarning();
            _ = new SecurityManagementOptions();
        }

        [Test]
        public async Task NotFoundUser_WhenSendingValidationCode_ShouldNotSendAnything()
        {
            var options = new SecurityManagementOptions();
            options.UseMultiFactorAuthentication<IAuthenticationValidationCodeSender<User>>();

            var action = () => handler.SendNewValidationCodeAsync(null);

            await action.Should().ThrowAsync<UserValidationCodeNotFoundException>();
        }

        [Test]
        public async Task ExistingUser_WhenRequestingNewCode_ShouldThrowWithoutSavingAnyCode()
        {
            var action = () => handler.SendNewValidationCodeAsync(someUser);

            await action.Should().ThrowAsync<AuthenticationValidationCodeSenderNotFoundException>();
            repository.DidNotReceive().SaveNewValidationCode(Arg.Any<UserValidationCode>());
            repository.DidNotReceive().ReplaceValidationCodesOfType(Arg.Any<UserValidationCode>());
            repository.DidNotReceive().DeleteValidationCodesOfType(Arg.Any<Guid>(), Arg.Any<ValidationCodeType>());
        }

        [Test]
        public async Task UserWithMultiFactor_WhenLoggingIn_ShouldThrowWithoutSavingAnyCode()
        {
            var options = new SecurityManagementOptions();
            options.UseMultiFactorAuthentication();

            var action = () => handler.SendValidationCodeWhenNeededAsync(someUser);

            await action.Should().ThrowAsync<AuthenticationValidationCodeSenderNotFoundException>();
            repository.DidNotReceive().SaveNewValidationCode(Arg.Any<UserValidationCode>());
            repository.DidNotReceive().ReplaceValidationCodesOfType(Arg.Any<UserValidationCode>());
        }

        [Test]
        public async Task KnownUser_WhenRecoveringAccount_ShouldSaveNothingAndWarnOnce()
        {
            await handler.SendAccountRecoveryCodeAsync(someUser);
            await handler.SendAccountRecoveryCodeAsync(someUser);

            repository.DidNotReceive().SaveNewValidationCode(Arg.Any<UserValidationCode>());
            repository.DidNotReceive().ReplaceValidationCodesOfType(Arg.Any<UserValidationCode>());
            repository.DidNotReceive().DeleteValidationCodesOfType(Arg.Any<Guid>(), Arg.Any<ValidationCodeType>());
            repository.DidNotReceive().DeleteExistingValidationCode(Arg.Any<Guid>());
            logger.Warnings.Should().ContainSingle()
                .Which.Should().NotContain(someUserId.ToString());
        }
    }
}