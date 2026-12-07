using Cause.SecurityManagement.Models;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Secrets;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Cause.SecurityManagement.Core.Repositories
{
    public class UserRepository<TUser> : IUserRepository<TUser>
        where TUser : User, new()
    {
        private readonly ISecurityContext<TUser> context;
        private readonly ILogger logger;

        public UserRepository(IScopedDbContextProvider<TUser> contextProvider, ILogger<UserRepository<TUser>> logger = null)
            : this(contextProvider.GetContext(), logger)
        {
        }

        public UserRepository(ISecurityContext<TUser> context, ILogger<UserRepository<TUser>> logger = null)
        {
            this.context = context;
            this.logger = logger ?? NullLogger<UserRepository<TUser>>.Instance;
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

        public async Task<UserToken> GetTokenAsync(Guid idUser, string refreshToken, CancellationToken cancellationToken = default)
        {
            var candidates = await context.UserTokens
                .Where(userToken => userToken.IdUser == idUser)
                .WhereStoredSecretMatches(userToken => userToken.RefreshToken, refreshToken)
                .ToListAsync(cancellationToken)
                .ConfigureAwait(false);
            return candidates.FirstOrDefault(userToken => DatabaseMatchedStoredSecret.IsConfirmed(logger, idUser, (userToken.RefreshToken, refreshToken)));
        }

        public async Task<bool> HasTokenAsync(Guid entityId, string refreshToken, CancellationToken cancellationToken = default)
        {
            var storedRefreshTokens = await context.UserTokens.AsNoTracking()
                .Where(userToken => userToken.IdUser == entityId)
                .WhereStoredSecretMatches(userToken => userToken.RefreshToken, refreshToken)
                .Select(userToken => userToken.RefreshToken)
                .ToListAsync(cancellationToken)
                .ConfigureAwait(false);
            return storedRefreshTokens.Exists(storedRefreshToken => DatabaseMatchedStoredSecret.IsConfirmed(logger, entityId, (storedRefreshToken, refreshToken)));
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
            var keptTokenIds = await GetIdsOfTokensMatchingAccessTokenAsync(userId, context.UserTokens.Where(userToken => userToken.IdUser == userId), keptAccessToken, cancellationToken).ConfigureAwait(false);
            await context.UserTokens
                .Where(userToken => userToken.IdUser == userId && !keptTokenIds.Contains(userToken.Id))
                .ExecuteDeleteAsync(cancellationToken)
                .ConfigureAwait(false);
        }

        public async Task<bool> ConsumeTemporaryTokenAsync(Guid userId, string accessToken, CancellationToken cancellationToken = default)
        {
            string[] consumableRoles = [SecurityRoles.UserPasswordSetup, SecurityRoles.UserRecovery];
            var consumableTokens = context.UserTokens.Where(userToken => userToken.IdUser == userId && consumableRoles.Contains(userToken.Role));
            var matchingTokenIds = await GetIdsOfTokensMatchingAccessTokenAsync(userId, consumableTokens, accessToken, cancellationToken).ConfigureAwait(false);
            if (matchingTokenIds.Count == 0)
                return false;

            var deletedRows = await context.UserTokens
                .Where(userToken => matchingTokenIds.Contains(userToken.Id))
                .ExecuteDeleteAsync(cancellationToken)
                .ConfigureAwait(false);
            return deletedRows == 1;
        }

        public async Task RemoveExpiredTokensAsync(Guid entityId, string issuer, DateTime now, CancellationToken cancellationToken = default)
        {
            if (string.IsNullOrEmpty(issuer))
                return;

            await context.UserTokens
                .Where(userToken => userToken.IdUser == entityId && userToken.ForIssuer == issuer && userToken.ExpiresOn < now)
                .ExecuteDeleteAsync(cancellationToken)
                .ConfigureAwait(false);
        }

        public async Task RemoveSessionAsync(Guid entityId, string presentedAccessToken, string presentedRefreshToken, CancellationToken cancellationToken = default)
        {
            var entityTokens = context.UserTokens.AsNoTracking().Where(userToken => userToken.IdUser == entityId);
            var candidates = await entityTokens.WhereStoredSecretMatches(userToken => userToken.AccessToken, presentedAccessToken)
                .Union(entityTokens.WhereStoredSecretMatches(userToken => userToken.RefreshToken, presentedRefreshToken))
                .Select(userToken => new { userToken.Id, userToken.AccessToken, userToken.RefreshToken })
                .ToListAsync(cancellationToken)
                .ConfigureAwait(false);
            var sessionTokenIds = candidates
                .Where(candidate => DatabaseMatchedStoredSecret.IsConfirmed(logger, entityId, (candidate.AccessToken, presentedAccessToken), (candidate.RefreshToken, presentedRefreshToken)))
                .Select(candidate => candidate.Id)
                .ToList();
            if (sessionTokenIds.Count == 0)
                return;

            await context.UserTokens
                .Where(userToken => sessionTokenIds.Contains(userToken.Id))
                .ExecuteDeleteAsync(cancellationToken)
                .ConfigureAwait(false);
        }

        private async Task<List<Guid>> GetIdsOfTokensMatchingAccessTokenAsync(Guid userId, IQueryable<UserToken> tokens, string presentedAccessToken, CancellationToken cancellationToken)
        {
            var candidates = await tokens.AsNoTracking()
                .WhereStoredSecretMatches(userToken => userToken.AccessToken, presentedAccessToken)
                .Select(userToken => new { userToken.Id, userToken.AccessToken })
                .ToListAsync(cancellationToken)
                .ConfigureAwait(false);
            return candidates
                .Where(candidate => DatabaseMatchedStoredSecret.IsConfirmed(logger, userId, (candidate.AccessToken, presentedAccessToken)))
                .Select(candidate => candidate.Id)
                .ToList();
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