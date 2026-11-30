using Cause.SecurityManagement.Models;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore.ChangeTracking;

namespace Cause.SecurityManagement.Core.Repositories
{
    public interface IUserRepository<TUser> : IAuthenticableEntityRepository<TUser>, IEntityTokenRepository<UserToken>
        where TUser : User, new()
    {
        IQueryable<TUser> GetActiveUsers();
        string GetPassword(Guid userId);
        bool UserNameAlreadyUsed(TUser user);
        bool EmailIsAlreadyInUse(string email, Guid idUserToIgnore);
        TUser Get(Guid userId);
        bool Any(Guid userId);
        void Add(TUser user);
        void Remove(TUser user);
        void Update(TUser user);
        List<EntityEntry> GetModifieEntities();
        Task RemoveAllTokensAsync(Guid userId, CancellationToken cancellationToken = default);
        Task RemoveAllTokensExceptAsync(Guid userId, string keptAccessToken, CancellationToken cancellationToken = default)
        {
            return RemoveAllTokensAsync(userId, cancellationToken);
        }
        Task<bool> ConsumeTemporaryTokenAsync(Guid userId, string accessToken, CancellationToken cancellationToken = default);
    }
}