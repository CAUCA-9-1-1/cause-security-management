using System;
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Models.ValidationCode;

namespace Cause.SecurityManagement.Core.Services;

public interface IEntityAuthenticator
{
    Task<LoginResult> LoginAsync(string userName, string password);
    Task<BaseToken> GenerateRecoveryTokenAsync(Guid entityId);
    Task<LoginResult> ValidateMultiFactorCodeAsync(ValidationInformation validationInformation);
    Task SendNewCodeAsync(ValidationCodeCommunicationType communicationType = ValidationCodeCommunicationType.Sms);
    bool IsLoggedIn(string refreshToken);
    Task RecoverAccountAsync(string usernameOrEmail);
    Task<LoginResult> ValidateAccountRecoveryAsync(string usernameOrEmail, string validationCode);
    void ChangePassword(string newPassword);
    Task<bool> ChangePasswordAsync(string newPassword, CancellationToken cancellationToken = default);
}