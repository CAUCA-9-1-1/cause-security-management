using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.ValidationCode;
using Cause.SecurityManagement.Core.Authentication.Throttling;
using Cause.SecurityManagement.Core.Repositories;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace Cause.SecurityManagement.Core.Authentication.MultiFactor
{
    public class AuthenticationMultiFactorHandler<TUser>(
        IUserValidationCodeRepository repository,
        IAuthenticationValidationCodeSender<TUser> sender = null,
        IAuthenticationValidationCodeValidator<TUser> validator = null,
        ValidationCodeAttemptLimiter attemptLimiter = null,
        ILogger<AuthenticationMultiFactorHandler<TUser>> logger = null) : IAuthenticationMultiFactorHandler<TUser>
        where TUser : User, new()
    {
        private const int MultiFactorLoginCodeUpperBound = 1_000_000;
        private const string MultiFactorLoginCodeFormat = "D6";
        private const int AccountRecoveryCodeUpperBound = 100_000_000;
        private const string AccountRecoveryCodeFormat = "D8";
        private static int missingRecoverySenderWarningLogged;

        private readonly ValidationCodeAttemptLimiter attemptLimiter = attemptLimiter ?? ValidationCodeAttemptLimiter.Shared;
        private readonly ILogger logger = (ILogger)logger ?? NullLogger.Instance;

        internal static void ResetMissingRecoverySenderWarning()
        {
            Interlocked.Exchange(ref missingRecoverySenderWarningLogged, 0);
        }

        public async Task SendValidationCodeWhenNeededAsync(TUser user)
        {
            if (MustSendValidationCode(user)
                && !await SendWithExternalSenderWhenExternalValidatorIsActive(user, ValidationCodeType.MultiFactorLogin))
            {
                await SendValidationCodeAsync(user, ValidationCodeType.MultiFactorLogin);
            }
        }

        private static bool MustSendValidationCode(TUser userFound)
        {
            return userFound != null
                && !userFound.PasswordMustBeResetAfterLogin
                && userFound.TwoFactorAuthenticatorEnabled
                && SecurityManagementOptions.MultiFactorAuthenticationIsActivated;
        }

        private async Task SendValidationCodeAsync(TUser user, ValidationCodeType type, ValidationCodeCommunicationType communicationType = ValidationCodeCommunicationType.Sms)
        {
            if (sender == null) throw new AuthenticationValidationCodeSenderNotFoundException();
            if (!attemptLimiter.TryRecordIssuance(user.Id, type))
                return;

            var code = new UserValidationCode
            {
                Code = GenerateValidationCode(type),
                ExpiresOn = DateTime.Now.Add(ValidationCodeLifetime.Duration),
                IdUser = user.Id,
                Type = type
            };
            repository.ReplaceValidationCodesOfType(code);
            attemptLimiter.RecordNewCode(user.Id, type);

            await sender.SendCodeAsync(user, code.Code, code.ExpiresOn, communicationType);
        }

        private static string GenerateValidationCode(ValidationCodeType type)
        {
            return type == ValidationCodeType.AccountRecovery
                ? RandomNumberGenerator.GetInt32(AccountRecoveryCodeUpperBound).ToString(AccountRecoveryCodeFormat, CultureInfo.InvariantCulture)
                : RandomNumberGenerator.GetInt32(MultiFactorLoginCodeUpperBound).ToString(MultiFactorLoginCodeFormat, CultureInfo.InvariantCulture);
        }

        public virtual async Task<bool> CodeIsValidAsync(TUser user, string validationCode, ValidationCodeType type)
        {
            var attempt = attemptLimiter.BeginAttempt(user.Id, type, codeCanBeDeleted: validator == null);
            if (!attempt.IsAllowed)
                return false;

            if (await CodeMatchesAsync(user, validationCode, type))
            {
                attemptLimiter.RecordSuccess(user.Id, type);
                return true;
            }

            OnFailedAttempt(user, type, attempt);
            return false;
        }

        private async Task<bool> CodeMatchesAsync(TUser user, string validationCode, ValidationCodeType type)
        {
            if (validator != null)
                return await validator.CodeIsValidAsync(user, validationCode);

            return await repository.ConsumeValidCodeAsync(user.Id, validationCode, type);
        }

        private void OnFailedAttempt(TUser user, ValidationCodeType type, ValidationCodeAttempt attempt)
        {
            if (attempt.ExhaustsCode)
            {
                if (validator == null)
                    repository.DeleteValidationCodesOfType(user.Id, type);
                logger.LogWarning("A validation code was invalidated after {FailedAttempts} failed attempts. User id: {UserId}. Code type: {CodeType}.",
                    ValidationCodeAttemptLimiter.MaximumFailuresPerCode, user.Id, type);
            }

            if (attempt.ReachesHourlyCap)
            {
                logger.LogWarning("Validation code attempts are refused for up to one hour after {FailedAttempts} failures. User id: {UserId}. Code type: {CodeType}.",
                    ValidationCodeAttemptLimiter.MaximumFailuresPerHour, user.Id, type);
            }
        }

        public async Task SendNewValidationCodeAsync(TUser user, ValidationCodeCommunicationType communicationType = ValidationCodeCommunicationType.Sms)
        {
            if (user == null)
                throw new UserValidationCodeNotFoundException();

            if (!await SendWithExternalSenderWhenExternalValidatorIsActive(user, ValidationCodeType.MultiFactorLogin))
            {
                await SendValidationCodeAsync(user, ValidationCodeType.MultiFactorLogin, communicationType);
            }
        }

        public async Task SendAccountRecoveryCodeAsync(TUser user, ValidationCodeCommunicationType communicationType = ValidationCodeCommunicationType.Email)
        {
            if (await SendWithExternalSenderWhenExternalValidatorIsActive(user, ValidationCodeType.AccountRecovery))
                return;

            if (sender == null)
            {
                WarnOnceThatAccountRecoveryCannotSendCodes();
                return;
            }

            await SendValidationCodeAsync(user, ValidationCodeType.AccountRecovery, communicationType);
        }

        private async Task<bool> SendWithExternalSenderWhenExternalValidatorIsActive(TUser user, ValidationCodeType type)
        {
            if (sender != null && validator != null)
            {
                if (attemptLimiter.TryRecordIssuance(user.Id, type))
                {
                    await sender.SendCodeAsync(user);
                    attemptLimiter.RecordNewCode(user.Id, type);
                }
                return true;
            }

            return false;
        }

        private void WarnOnceThatAccountRecoveryCannotSendCodes()
        {
            if (Interlocked.Exchange(ref missingRecoverySenderWarningLogged, 1) == 1)
                return;

            logger.LogWarning("No IAuthenticationValidationCodeSender is registered: account recovery requests are accepted but no recovery code is issued.");
        }
    }
}