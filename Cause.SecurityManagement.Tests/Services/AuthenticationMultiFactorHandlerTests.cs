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
    public class AuthenticationMultiFactorHandlerTests
    {
        private const string SomeCode = "234990";
        private readonly Guid someUserId = Guid.NewGuid();
        private User someUser;

        private AuthenticationMultiFactorHandler<User> handler;
        private IUserValidationCodeRepository repository;
        private IAuthenticationValidationCodeSender<User> sender;
        private ManualTimeProvider timeProvider;
        private ValidationCodeAttemptLimiter attemptLimiter;
        private CapturingLogger<AuthenticationMultiFactorHandler<User>> logger;

        [SetUp]
        public void SetUpTest()
        {
            someUser = new User { Id = someUserId, TwoFactorAuthenticatorEnabled = true };
            repository = Substitute.For<IUserValidationCodeRepository>();
            sender = Substitute.For<IAuthenticationValidationCodeSender<User>>();
            timeProvider = new ManualTimeProvider();
            attemptLimiter = new ValidationCodeAttemptLimiter(timeProvider);
            logger = new CapturingLogger<AuthenticationMultiFactorHandler<User>>();
            handler = new AuthenticationMultiFactorHandler<User>(repository, sender, null, attemptLimiter, logger);
        }

        [TearDown]
        public void TearDownTest()
        {
            attemptLimiter.Dispose();
            _ = new SecurityManagementOptions();
        }

        [Test]
        public async Task ValidCode_WhenCheckingValidity_ShouldBeConsumedAtomically()
        {
            var someValidationType = ValidationCodeType.MultiFactorLogin;
            repository.ConsumeValidCodeAsync(someUserId, SomeCode, someValidationType, Arg.Any<CancellationToken>()).Returns(true);

            var result = await handler.CodeIsValidAsync(someUser, SomeCode, someValidationType);

            await repository.Received(1).ConsumeValidCodeAsync(someUserId, SomeCode, someValidationType, Arg.Any<CancellationToken>());
            repository.DidNotReceive().GetExistingValidCode(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<ValidationCodeType>());
            result.Should().BeTrue();
        }

        [Test]
        public async Task InvalidCode_WhenCheckingValidity_ShouldBeConsideredInvalid()
        {
            var someValidationType = ValidationCodeType.MultiFactorLogin;
            repository.ConsumeValidCodeAsync(someUserId, SomeCode, someValidationType, Arg.Any<CancellationToken>()).Returns(false);

            var result = await handler.CodeIsValidAsync(someUser, SomeCode, someValidationType);

            result.Should().BeFalse();
            repository.DidNotReceive().DeleteValidationCodesOfType(Arg.Any<Guid>(), Arg.Any<ValidationCodeType>());
        }

        [Test]
        public async Task NotFoundUser_WhenSendingValidationCode_ShouldNotSendAnything()
        {
            var options = new SecurityManagementOptions();
            options.UseMultiFactorAuthentication<IAuthenticationValidationCodeSender<User>>();
            await handler.SendValidationCodeWhenNeededAsync(null);

            repository.DidNotReceive().DeleteExistingValidationCode(Arg.Any<Guid>());
            repository.DidNotReceive().SaveNewValidationCode(Arg.Any<UserValidationCode>());
            await sender.DidNotReceive().SendCodeAsync(Arg.Any<User>(), Arg.Any<string>(), Arg.Any<DateTime>());
        }

        [Test]
        public async Task UserWithMultiFactor_WhenLoggingIn_ShouldReplaceOnlyMultiFactorCodesWithASixDigitCode()
        {
            var options = new SecurityManagementOptions();
            options.UseMultiFactorAuthentication<IAuthenticationValidationCodeSender<User>>();

            await handler.SendValidationCodeWhenNeededAsync(someUser);

            repository.Received(1).ReplaceValidationCodesOfType(Arg.Is<UserValidationCode>(code =>
                code.IdUser == someUserId && code.Type == ValidationCodeType.MultiFactorLogin && IsNumeric(code.Code, 6)));
            repository.DidNotReceive().DeleteValidationCodesOfType(Arg.Any<Guid>(), Arg.Any<ValidationCodeType>());
            repository.DidNotReceive().DeleteExistingValidationCode(Arg.Any<Guid>());
            await sender.Received(1).SendCodeAsync(someUser, Arg.Is<string>(code => IsNumeric(code, 6)), Arg.Any<DateTime>());
        }

        [Test]
        public async Task KnownUser_WhenRecoveringAccount_ShouldReplaceOnlyRecoveryCodesWithAnEightDigitCode()
        {
            await handler.SendAccountRecoveryCodeAsync(someUser);

            repository.Received(1).ReplaceValidationCodesOfType(Arg.Is<UserValidationCode>(code =>
                code.IdUser == someUserId && code.Type == ValidationCodeType.AccountRecovery && IsNumeric(code.Code, 8)));
            repository.DidNotReceive().DeleteValidationCodesOfType(Arg.Any<Guid>(), Arg.Any<ValidationCodeType>());
            repository.DidNotReceive().DeleteExistingValidationCode(Arg.Any<Guid>());
            await sender.Received(1).SendCodeAsync(someUser, Arg.Is<string>(code => IsNumeric(code, 8)), Arg.Any<DateTime>(), ValidationCodeCommunicationType.Email);
        }

        [Test]
        public async Task KnownUserWithoutExistingCode_WhenRequestingNewCode_ShouldIssueMultiFactorCode()
        {
            await handler.SendNewValidationCodeAsync(someUser);

            repository.DidNotReceive().GetLastCode(Arg.Any<Guid>());
            repository.Received(1).ReplaceValidationCodesOfType(Arg.Is<UserValidationCode>(code =>
                code.IdUser == someUserId && code.Type == ValidationCodeType.MultiFactorLogin && IsNumeric(code.Code, 6)));
            await sender.Received(1).SendCodeAsync(someUser, Arg.Any<string>(), Arg.Any<DateTime>());
        }

        [Test]
        public async Task KnownUserWithPendingRecoveryCode_WhenRequestingNewCode_ShouldIssueMultiFactorCodeAndKeepRecoveryCode()
        {
            repository.GetLastCode(someUserId).Returns(new UserValidationCode { IdUser = someUserId, Type = ValidationCodeType.AccountRecovery });

            await handler.SendNewValidationCodeAsync(someUser, ValidationCodeCommunicationType.Voice);

            repository.DidNotReceive().DeleteValidationCodesOfType(Arg.Any<Guid>(), Arg.Any<ValidationCodeType>());
            repository.Received(1).ReplaceValidationCodesOfType(Arg.Is<UserValidationCode>(code => code.Type == ValidationCodeType.MultiFactorLogin));
            await sender.Received(1).SendCodeAsync(someUser, Arg.Any<string>(), Arg.Any<DateTime>(), ValidationCodeCommunicationType.Voice);
        }

        [Test]
        public async Task NotFoundUser_WhenRequestingNewCode_ShouldThrowException()
        {
            var action = () => handler.SendNewValidationCodeAsync(null);

            await action.Should().ThrowAsync<UserValidationCodeNotFoundException>();
            repository.DidNotReceive().ReplaceValidationCodesOfType(Arg.Any<UserValidationCode>());
        }

        [Test]
        public async Task FiveFailedAttempts_WhenFifthFails_ShouldDeleteCodesOfThatTypeAndWarn()
        {
            await FailAttemptsAsync(5, ValidationCodeType.AccountRecovery);

            repository.Received(1).DeleteValidationCodesOfType(someUserId, ValidationCodeType.AccountRecovery);
            repository.DidNotReceive().DeleteValidationCodesOfType(someUserId, ValidationCodeType.MultiFactorLogin);
            logger.Warnings.Should().ContainSingle()
                .Which.Should().Contain(someUserId.ToString()).And.Contain(nameof(ValidationCodeType.AccountRecovery));
        }

        [Test]
        public async Task DeletedCode_WhenTryingAgain_ShouldRelyOnTheRepository()
        {
            await FailAttemptsAsync(5, ValidationCodeType.MultiFactorLogin);

            var result = await handler.CodeIsValidAsync(someUser, SomeCode, ValidationCodeType.MultiFactorLogin);

            result.Should().BeFalse();
            await repository.Received(6).ConsumeValidCodeAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<ValidationCodeType>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task CodeDeletedByAnotherProcess_WhenNewCodeIsIssuedElsewhere_ShouldAcceptTheNewCode()
        {
            using var otherProcessLimiter = new ValidationCodeAttemptLimiter(timeProvider);
            var otherProcessHandler = new AuthenticationMultiFactorHandler<User>(repository, sender, null, otherProcessLimiter);
            for (var attempt = 0; attempt < 5; attempt++)
                await otherProcessHandler.CodeIsValidAsync(someUser, "wrong" + attempt, ValidationCodeType.AccountRecovery);
            await handler.SendAccountRecoveryCodeAsync(someUser);
            repository.ConsumeValidCodeAsync(someUserId, SomeCode, ValidationCodeType.AccountRecovery, Arg.Any<CancellationToken>()).Returns(true);

            var result = await otherProcessHandler.CodeIsValidAsync(someUser, SomeCode, ValidationCodeType.AccountRecovery);

            result.Should().BeTrue();
        }

        [Test]
        public async Task FiveIssuedCodes_WhenIssuingASixthWithinTheCodeLifetime_ShouldKeepTheCurrentCodeAndWarn()
        {
            for (var issuance = 0; issuance < 5; issuance++)
                await handler.SendNewValidationCodeAsync(someUser);

            await handler.SendNewValidationCodeAsync(someUser);

            repository.Received(5).ReplaceValidationCodesOfType(Arg.Any<UserValidationCode>());
            repository.DidNotReceive().DeleteValidationCodesOfType(Arg.Any<Guid>(), Arg.Any<ValidationCodeType>());
            await sender.Received(5).SendCodeAsync(someUser, Arg.Any<string>(), Arg.Any<DateTime>());
        }

        [Test]
        public async Task FiveIssuedCodes_WhenTheCodeLifetimeHasPassed_ShouldIssueAgain()
        {
            for (var issuance = 0; issuance < 5; issuance++)
                await handler.SendAccountRecoveryCodeAsync(someUser);
            timeProvider.Advance(TimeSpan.FromMinutes(5));

            await handler.SendAccountRecoveryCodeAsync(someUser);

            repository.Received(6).ReplaceValidationCodesOfType(Arg.Any<UserValidationCode>());
        }

        [Test]
        public async Task FiveIssuedCodes_WhenLessThanTheCodeLifetimeHasPassed_ShouldStillRefuse()
        {
            for (var issuance = 0; issuance < 5; issuance++)
                await handler.SendAccountRecoveryCodeAsync(someUser);
            timeProvider.Advance(TimeSpan.FromMinutes(4));

            await handler.SendAccountRecoveryCodeAsync(someUser);

            repository.Received(5).ReplaceValidationCodesOfType(Arg.Any<UserValidationCode>());
        }

        [Test]
        public async Task FiveIssuedMultiFactorCodes_WhenRecoveringAccount_ShouldIssueRecoveryCode()
        {
            for (var issuance = 0; issuance < 5; issuance++)
                await handler.SendNewValidationCodeAsync(someUser);

            await handler.SendAccountRecoveryCodeAsync(someUser);

            repository.Received(1).ReplaceValidationCodesOfType(Arg.Is<UserValidationCode>(code => code.Type == ValidationCodeType.AccountRecovery));
        }

        [Test]
        public async Task InvalidatedCode_WhenAnotherTypeIsValidated_ShouldNotBeAffected()
        {
            await FailAttemptsAsync(5, ValidationCodeType.AccountRecovery);
            repository.ConsumeValidCodeAsync(someUserId, SomeCode, ValidationCodeType.MultiFactorLogin, Arg.Any<CancellationToken>()).Returns(true);

            var result = await handler.CodeIsValidAsync(someUser, SomeCode, ValidationCodeType.MultiFactorLogin);

            result.Should().BeTrue();
        }

        [Test]
        public async Task InvalidatedCode_WhenNewCodeIsIssued_ShouldAcceptTheNewCode()
        {
            await FailAttemptsAsync(5, ValidationCodeType.MultiFactorLogin);
            await handler.SendNewValidationCodeAsync(someUser);
            repository.ConsumeValidCodeAsync(someUserId, SomeCode, ValidationCodeType.MultiFactorLogin, Arg.Any<CancellationToken>()).Returns(true);

            var result = await handler.CodeIsValidAsync(someUser, SomeCode, ValidationCodeType.MultiFactorLogin);

            result.Should().BeTrue();
        }

        [Test]
        public async Task TenFailuresWithinAnHour_WhenTryingAgain_ShouldBeRefusedWithoutReadingRepositoryAndWarn()
        {
            await FailAttemptsAsync(5, ValidationCodeType.AccountRecovery);
            await handler.SendAccountRecoveryCodeAsync(someUser);
            await FailAttemptsAsync(5, ValidationCodeType.AccountRecovery);
            await handler.SendAccountRecoveryCodeAsync(someUser);
            repository.ConsumeValidCodeAsync(someUserId, SomeCode, ValidationCodeType.AccountRecovery, Arg.Any<CancellationToken>()).Returns(true);

            var result = await handler.CodeIsValidAsync(someUser, SomeCode, ValidationCodeType.AccountRecovery);

            result.Should().BeFalse();
            await repository.Received(10).ConsumeValidCodeAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<ValidationCodeType>(), Arg.Any<CancellationToken>());
            logger.Warnings.Should().Contain(message => message.Contains("one hour") && message.Contains(someUserId.ToString()));
        }

        [Test]
        public async Task TenFailuresWithinAnHour_WhenTheHourHasPassed_ShouldReadRepositoryAgain()
        {
            await FailAttemptsAsync(5, ValidationCodeType.MultiFactorLogin);
            await handler.SendNewValidationCodeAsync(someUser);
            await FailAttemptsAsync(5, ValidationCodeType.MultiFactorLogin);
            await handler.SendNewValidationCodeAsync(someUser);
            timeProvider.Advance(TimeSpan.FromHours(1));
            repository.ConsumeValidCodeAsync(someUserId, SomeCode, ValidationCodeType.MultiFactorLogin, Arg.Any<CancellationToken>()).Returns(true);

            var result = await handler.CodeIsValidAsync(someUser, SomeCode, ValidationCodeType.MultiFactorLogin);

            result.Should().BeTrue();
        }

        [Test]
        public async Task FourFailuresThenSuccess_WhenFailingFourTimesAgain_ShouldKeepTheCode()
        {
            await FailAttemptsAsync(4, ValidationCodeType.MultiFactorLogin);
            repository.ConsumeValidCodeAsync(someUserId, SomeCode, ValidationCodeType.MultiFactorLogin, Arg.Any<CancellationToken>()).Returns(true);
            await handler.CodeIsValidAsync(someUser, SomeCode, ValidationCodeType.MultiFactorLogin);

            await FailAttemptsAsync(4, ValidationCodeType.MultiFactorLogin);

            repository.DidNotReceive().DeleteValidationCodesOfType(Arg.Any<Guid>(), Arg.Any<ValidationCodeType>());
            logger.Warnings.Should().BeEmpty();
        }

        private async Task FailAttemptsAsync(int count, ValidationCodeType type)
        {
            for (var attempt = 0; attempt < count; attempt++)
                await handler.CodeIsValidAsync(someUser, "wrong" + attempt, type);
        }

        private static bool IsNumeric(string code, int length)
        {
            return code != null && code.Length == length && ulong.TryParse(code, out _);
        }
    }
}