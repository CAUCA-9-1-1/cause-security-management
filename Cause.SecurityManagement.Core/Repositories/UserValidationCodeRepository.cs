using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.ValidationCode;
using Microsoft.EntityFrameworkCore;
using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Core.Services;

namespace Cause.SecurityManagement.Core.Repositories
{
    public class UserValidationCodeRepository<TUser>
        : IUserValidationCodeRepository
        where TUser : User, new()
    {
        private readonly ISecurityContext<TUser> context;

        public UserValidationCodeRepository(IScopedDbContextProvider<TUser> contextProvider)
        {
            context = contextProvider.GetContext();
        }

        public UserValidationCode GetLastCode(Guid idUser)
        {
            var query =
                from code in context.UserValidationCodes.AsNoTracking()
                where code.IdUser == idUser
                orderby code.ExpiresOn descending
                select code;

            return query.FirstOrDefault();
        }

        public void DeleteExistingValidationCode(Guid idUser)
        {
            var existingCode = context.UserValidationCodes
                .Where(code => code.IdUser == idUser).ToList();
            context.UserValidationCodes.RemoveRange(existingCode);
            context.SaveChanges();
        }

        public void ReplaceValidationCodesOfType(UserValidationCode code)
        {
            context.UserValidationCodes.Add(code);
            context.SaveChanges();
            context.UserValidationCodes
                .Where(existingCode => existingCode.IdUser == code.IdUser
                                       && existingCode.Type == code.Type
                                       && (existingCode.ExpiresOn < code.ExpiresOn
                                           || (existingCode.ExpiresOn == code.ExpiresOn && existingCode.Id < code.Id)))
                .ExecuteDelete();
        }

        public void DeleteValidationCodesOfType(Guid idUser, ValidationCodeType type)
        {
            context.UserValidationCodes
                .Where(code => code.IdUser == idUser && code.Type == type)
                .ExecuteDelete();
        }

        public async Task<bool> ConsumeValidCodeAsync(Guid idUser, string validationCode, ValidationCodeType type, CancellationToken cancellationToken = default)
        {
            var now = DateTime.Now;
            var deletedRows = await context.UserValidationCodes
                .Where(code => code.IdUser == idUser && code.Code == validationCode && code.Type == type && code.ExpiresOn >= now)
                .ExecuteDeleteAsync(cancellationToken)
                .ConfigureAwait(false);
            return deletedRows == 1;
        }

        public UserValidationCode GetExistingValidCode(Guid idUser, string validationCode, ValidationCodeType type)
        {
            return context.UserValidationCodes
                .Where(code => code.IdUser == idUser && code.ExpiresOn >= DateTime.Now && code.Code == validationCode && code.Type == type)
                .FirstOrDefault();
        }

        public void SaveNewValidationCode(UserValidationCode code)
        {
            context.UserValidationCodes.Add(code);
            context.SaveChanges();
        }

        public void DeleteCode(UserValidationCode code)
        {
            context.UserValidationCodes.Remove(code);
            context.SaveChanges();
        }
    }
}