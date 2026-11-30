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
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Core;

namespace Cause.SecurityManagement.Tests.Services
{

    [TestFixture]
    public class AuthenticationMultiFactorHandlerWithExternalValidatorTests
    {
        private const string SomeCode = "234990";
        private readonly Guid someUserId = Guid.NewGuid();
        private User someUser;

        private AuthenticationMultiFactorHandler<User> handler;
        private IUserValidationCodeRepository repository;
        private IAuthenticationValidationCodeSender<User> sender;
        private IAuthenticationValidationCodeValidator<User> validator;
        private ManualTimeProvider timeProvider;
        private ValidationCodeAttemptLimiter attemptLimiter;

        [SetUp]
        public void SetUpTest()
        {
            someUser = new User { Id = someUserId };
            repository = Substitute.For<IUserValidationCodeRepository>();
            sender = Substitute.For<IAuthenticationValidationCodeSender<User>>();
            validator = Substitute.For<IAuthenticationValidationCodeValidator<User>>();
            timeProvider = new ManualTimeProvider();
            attemptLimiter = new ValidationCodeAttemptLimiter(timeProvider);
            handler = new AuthenticationMultiFactorHandler<User>(repository, sender, validator, attemptLimiter);
        }

        [TearDown]
        public void TearDownTest()
        {
            attemptLimiter.Dispose();
            _ = new SecurityManagementOptions();
        }

        [Test]
        public async Task NotFoundUser_WhenSendingValidationCode_ShouldNotSendAnything()
        {
            var options = new SecurityManagementOptions();
            options.UseMultiFactorAuthentication<IAuthenticationValidationCodeSender<User>>();

            await handler.SendValidationCodeWhenNeededAsync(null);

            await sender.DidNotReceive().SendCodeAsync(Arg.Any<User>());
        }

        [Test]
        public async Task ExistingUser_WhenSendingValidationCode_ShouldSendCode()
        {
            var options = new SecurityManagementOptions();
            options.UseMultiFactorAuthentication<IAuthenticationValidationCodeSender<User>, IAuthenticationValidationCodeValidator<User>>();
            repository.GetLastCode(Arg.Is(someUser.Id)).Returns(new UserValidationCode());

            await handler.SendNewValidationCodeAsync(someUser);

            repository.DidNotReceive().DeleteExistingValidationCode(Arg.Any<Guid>());
            repository.DidNotReceive().DeleteValidationCodesOfType(Arg.Any<Guid>(), Arg.Any<ValidationCodeType>());
            repository.DidNotReceive().SaveNewValidationCode(Arg.Any<UserValidationCode>());
            await sender.Received(1).SendCodeAsync(Arg.Is(someUser));
        }

        [Test]
        public async Task KnownUserWithExistingCode_WhenRequestingNewCode_ShouldDeactivateAllPreviousCodeAndSendNewOne()
        {
            var someCode = new UserValidationCode { IdUser = someUserId, Type = ValidationCodeType.MultiFactorLogin };
            repository.GetLastCode(Arg.Is(someUserId)).Returns(someCode);

            await handler.SendNewValidationCodeAsync(someUser);

            repository.DidNotReceive().GetLastCode(Arg.Any<Guid>());
            repository.DidNotReceive().DeleteExistingValidationCode(Arg.Any<Guid>());
            repository.DidNotReceive().SaveNewValidationCode(Arg.Any<UserValidationCode>());
            await sender.Received(1).SendCodeAsync(Arg.Is(someUser));
        }

        [Test]
        public async Task KnownUserWithoutExistingCode_WhenRequestingNewCode_ShouldSendCodeThroughExternalSender()
        {
            repository.GetLastCode(Arg.Is(someUserId)).Returns((UserValidationCode)null);

            await handler.SendNewValidationCodeAsync(someUser);

            await sender.Received(1).SendCodeAsync(Arg.Is(someUser));
        }

        [Test]
        public async Task ValidCode_WhenCheckingValidity_ShouldAskExternalValidatorOnly()
        {
            validator.CodeIsValidAsync(someUser, SomeCode).Returns(true);

            var result = await handler.CodeIsValidAsync(someUser, SomeCode, ValidationCodeType.MultiFactorLogin);

            result.Should().BeTrue();
            await repository.DidNotReceive().ConsumeValidCodeAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<ValidationCodeType>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task FiveFailedAttempts_WhenTryingTheRightCode_ShouldBeRefusedWithoutCallingExternalValidator()
        {
            await FailAttemptsAsync(5);
            validator.CodeIsValidAsync(someUser, SomeCode).Returns(true);

            var result = await handler.CodeIsValidAsync(someUser, SomeCode, ValidationCodeType.MultiFactorLogin);

            result.Should().BeFalse();
            await validator.Received(5).CodeIsValidAsync(Arg.Any<User>(), Arg.Any<string>());
            repository.DidNotReceive().DeleteValidationCodesOfType(Arg.Any<Guid>(), Arg.Any<ValidationCodeType>());
        }

        [Test]
        public async Task FiveFailedAttempts_WhenTheCodeLifetimeHasPassed_ShouldCallExternalValidatorAgain()
        {
            await FailAttemptsAsync(5);
            timeProvider.Advance(TimeSpan.FromMinutes(4));
            await handler.CodeIsValidAsync(someUser, SomeCode, ValidationCodeType.MultiFactorLogin);
            timeProvider.Advance(TimeSpan.FromMinutes(1));
            validator.CodeIsValidAsync(someUser, SomeCode).Returns(true);

            var result = await handler.CodeIsValidAsync(someUser, SomeCode, ValidationCodeType.MultiFactorLogin);

            result.Should().BeTrue();
            await validator.Received(6).CodeIsValidAsync(Arg.Any<User>(), Arg.Any<string>());
        }

        [Test]
        public async Task FiveIssuedCodes_WhenIssuingASixth_ShouldNotCallExternalSender()
        {
            for (var issuance = 0; issuance < 6; issuance++)
                await handler.SendNewValidationCodeAsync(someUser);

            await sender.Received(5).SendCodeAsync(someUser);
        }

        [Test]
        public async Task FiveFailedAttempts_WhenExternalSenderIssuesNewCode_ShouldCallExternalValidatorAgain()
        {
            await FailAttemptsAsync(5);
            await handler.SendNewValidationCodeAsync(someUser);
            validator.CodeIsValidAsync(someUser, SomeCode).Returns(true);

            var result = await handler.CodeIsValidAsync(someUser, SomeCode, ValidationCodeType.MultiFactorLogin);

            result.Should().BeTrue();
        }

        [Test]
        public async Task TenFailuresWithinAnHour_WhenTryingAgain_ShouldNotCallExternalValidator()
        {
            await FailAttemptsAsync(5);
            await handler.SendNewValidationCodeAsync(someUser);
            await FailAttemptsAsync(5);
            await handler.SendNewValidationCodeAsync(someUser);
            validator.CodeIsValidAsync(someUser, SomeCode).Returns(true);

            var result = await handler.CodeIsValidAsync(someUser, SomeCode, ValidationCodeType.MultiFactorLogin);

            result.Should().BeFalse();
            await validator.Received(10).CodeIsValidAsync(Arg.Any<User>(), Arg.Any<string>());
        }

        private async Task FailAttemptsAsync(int count)
        {
            for (var attempt = 0; attempt < count; attempt++)
                await handler.CodeIsValidAsync(someUser, "wrong" + attempt, ValidationCodeType.MultiFactorLogin);
        }
    }
}