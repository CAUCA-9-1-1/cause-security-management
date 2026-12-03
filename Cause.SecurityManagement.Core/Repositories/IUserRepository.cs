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
        Task<string> GetPasswordAsync(Guid userId, CancellationToken cancellationToken = default);
        Task<bool> UserNameAlreadyUsedAsync(TUser user, CancellationToken cancellationToken = default);
        Task<bool> EmailIsAlreadyInUseAsync(string email, Guid idUserToIgnore, CancellationToken cancellationToken = default);
        Task<TUser> GetAsync(Guid userId, CancellationToken cancellationToken = default);
        Task<bool> AnyAsync(Guid userId, CancellationToken cancellationToken = default);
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