using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.ValidationCode;
using System;
using System.Threading;
using System.Threading.Tasks;

namespace Cause.SecurityManagement.Core.Repositories
{
    public interface IUserValidationCodeRepository
    {
        void DeleteExistingValidationCode(Guid idUser);
        void SaveNewValidationCode(UserValidationCode code);
        UserValidationCode GetExistingValidCode(Guid idUser, string code, ValidationCodeType type);
        UserValidationCode GetLastCode(Guid idUser);
        void DeleteCode(UserValidationCode code);

        void ReplaceValidationCodesOfType(UserValidationCode code)
        {
            DeleteExistingValidationCode(code.IdUser);
            SaveNewValidationCode(code);
        }

        void DeleteValidationCodesOfType(Guid idUser, ValidationCodeType type)
        {
            DeleteExistingValidationCode(idUser);
        }

        Task<bool> ConsumeValidCodeAsync(Guid idUser, string code, ValidationCodeType type, CancellationToken cancellationToken = default)
        {
            var existingCode = GetExistingValidCode(idUser, code, type);
            if (existingCode == null)
                return Task.FromResult(false);
            DeleteCode(existingCode);
            return Task.FromResult(true);
        }
    }
}