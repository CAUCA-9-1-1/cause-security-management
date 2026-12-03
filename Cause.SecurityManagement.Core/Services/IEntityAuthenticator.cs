using System;
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Models.ValidationCode;

namespace Cause.SecurityManagement.Core.Services;

public interface IEntityAuthenticator
{
    Task<LoginResult> LoginAsync(string userName, string password, CancellationToken cancellationToken = default);
    Task<BaseToken> GenerateRecoveryTokenAsync(Guid entityId, CancellationToken cancellationToken = default);
    Task<LoginResult> ValidateMultiFactorCodeAsync(ValidationInformation validationInformation, CancellationToken cancellationToken = default);
    Task SendNewCodeAsync(ValidationCodeCommunicationType communicationType = ValidationCodeCommunicationType.Sms, CancellationToken cancellationToken = default);
    Task<bool> IsLoggedInAsync(string refreshToken, CancellationToken cancellationToken = default);
    Task RecoverAccountAsync(string usernameOrEmail, CancellationToken cancellationToken = default);
    Task<LoginResult> ValidateAccountRecoveryAsync(string usernameOrEmail, string validationCode, CancellationToken cancellationToken = default);
    Task<bool> ChangePasswordAsync(string newPassword, CancellationToken cancellationToken = default);
}