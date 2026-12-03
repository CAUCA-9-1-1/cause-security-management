using Cause.SecurityManagement.Models;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Core.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;

namespace Cause.SecurityManagement.Core.Repositories
{
    public class UserRepository<TUser> : IUserRepository<TUser>
        where TUser : User, new()
    {
        private readonly ISecurityContext<TUser> context;

        public UserRepository(IScopedDbContextProvider<TUser> contextProvider)
        {
            context = contextProvider.GetContext();
        }

        public UserRepository(ISecurityContext<TUser> context)
        {
            this.context = context;
        }

        public IQueryable<TUser> GetActiveUsers()
        {
            return context.Users.Where(u => u.IsActive);
        }

        public Task<TUser> GetEntityByIdAsync(Guid entityId, CancellationToken cancellationToken = default)
        {
            return context.Users
                    .SingleOrDefaultAsync(user => user.Id == entityId && user.IsActive, cancellationToken);
        }

        public async Task<IReadOnlyList<TUser>> GetActiveEntitiesByUserNameAsync(string userName, CancellationToken cancellationToken = default)
        {
            return await context.Users
                .Where(user => user.UserName == userName && user.IsActive)
                .ToListAsync(cancellationToken)
                .ConfigureAwait(false);
        }

        public async Task<bool> UpdatePasswordHashAsync(Guid entityId, string currentStoredHash, string newHash, CancellationToken cancellationToken = default)
        {
            var updatedRows = await context.Users
                .Where(user => user.Id == entityId && user.Password == currentStoredHash)
                .ExecuteUpdateAsync(setters => setters.SetProperty(user => user.Password, newHash), cancellationToken)
                .ConfigureAwait(false);
            return updatedRows == 1;
        }

        public async Task AddTokenAsync(UserToken token, CancellationToken cancellationToken = default)
        {
            context.Add(token);
            await context.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }

        public Task<UserToken> GetTokenAsync(Guid idUser, string refreshToken, CancellationToken cancellationToken = default)
        {
            return context.UserTokens
                .FirstOrDefaultAsync(t => t.IdUser == idUser && t.RefreshToken == refreshToken, cancellationToken);
        }

        public Task<bool> HasTokenAsync(Guid entityId, string refreshToken, CancellationToken cancellationToken = default)
        {
            return context.UserTokens
                .AnyAsync(t => t.IdUser == entityId && t.RefreshToken == refreshToken, cancellationToken);
        }

        public async Task<TUser> GetEntityByUsernameAsync(string userName, CancellationToken cancellationToken = default)
        {
            var matchingUsers = await context.Users
                .Where(user => (user.UserName == userName || user.Email == userName) && user.IsActive)
                .Take(2)
                .ToListAsync(cancellationToken)
                .ConfigureAwait(false);
            return matchingUsers.Count == 1 ? matchingUsers[0] : null;
        }

        public Task<string> GetPasswordAsync(Guid userId, CancellationToken cancellationToken = default)
        {
            return context.Users.AsNoTracking()
                .Where(u => u.Id == userId)
                .Select(u => u.Password).FirstAsync(cancellationToken);
        }

        public Task<bool> UserNameAlreadyUsedAsync(TUser user, CancellationToken cancellationToken = default)
        {
            return context.Users.AnyAsync(c => c.UserName == user.UserName && c.Id != user.Id && c.IsActive, cancellationToken);
        }

        public Task<bool> EmailIsAlreadyInUseAsync(string email, Guid idUserToIgnore, CancellationToken cancellationToken = default)
        {
            return context.Users
                .AnyAsync(c => c.Email.ToLower() == email.ToLower() && c.Id != idUserToIgnore && c.IsActive, cancellationToken);
        }

        public async Task<TUser> GetAsync(Guid userId, CancellationToken cancellationToken = default)
        {
            return await context.Users.FindAsync([userId], cancellationToken).ConfigureAwait(false);
        }

        public Task<bool> AnyAsync(Guid userId, CancellationToken cancellationToken = default)
        {
            return context.Users.AsNoTracking().AnyAsync(u => u.Id == userId, cancellationToken);
        }
        public void Add(TUser user)
        {
            context.Users.Add(user);
        }

        public void Remove(TUser user)
        {
            context.Users.Remove(user);
        }

        public void Update(TUser user)
        {
            context.Users.Update(user);
        }

        public Task SaveChangesAsync(CancellationToken cancellationToken = default)
        {
            return context.SaveChangesAsync(cancellationToken);
        }

        public List<EntityEntry> GetModifieEntities()
        {
            return context.GetModifieObjects();
        }

        public async Task RemoveAllTokensAsync(Guid userId, CancellationToken cancellationToken = default)
        {
            await context.UserTokens
                .Where(userToken => userToken.IdUser == userId)
                .ExecuteDeleteAsync(cancellationToken)
                .ConfigureAwait(false);
        }

        public async Task RemoveAllTokensExceptAsync(Guid userId, string keptAccessToken, CancellationToken cancellationToken = default)
        {
            await context.UserTokens
                .Where(userToken => userToken.IdUser == userId && userToken.AccessToken != keptAccessToken)
                .ExecuteDeleteAsync(cancellationToken)
                .ConfigureAwait(false);
        }

        public async Task<bool> ConsumeTemporaryTokenAsync(Guid userId, string accessToken, CancellationToken cancellationToken = default)
        {
            string[] consumableRoles = [SecurityRoles.UserPasswordSetup, SecurityRoles.UserRecovery];
            var deletedRows = await context.UserTokens
                .Where(userToken => userToken.IdUser == userId
                                    && userToken.AccessToken == accessToken
                                    && consumableRoles.Contains(userToken.Role))
                .ExecuteDeleteAsync(cancellationToken)
                .ConfigureAwait(false);
            return deletedRows == 1;
        }

        public async Task RemoveExistingTokenAsync(Guid entityId, string issuer, CancellationToken cancellationToken = default)
        {
            await context.UserTokens
                .Where(userToken => userToken.IdUser == entityId && (userToken.ForIssuer == issuer || string.IsNullOrEmpty(userToken.ForIssuer)))
                .ExecuteDeleteAsync(cancellationToken)
                .ConfigureAwait(false);
        }
    }
}