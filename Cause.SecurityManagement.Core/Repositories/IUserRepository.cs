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
        /// <summary>
        /// Deletes the user's token rows except the one whose access token matches <paramref name="keptAccessToken"/>,
        /// whether the row holds it hashed or as is.
        /// </summary>
        /// <param name="userId">The user whose rows are deleted.</param>
        /// <param name="keptAccessToken">The access token of the session to keep; <c>null</c> keeps none.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        Task RemoveAllTokensExceptAsync(Guid userId, string keptAccessToken, CancellationToken cancellationToken = default)
        {
            return RemoveAllTokensAsync(userId, cancellationToken);
        }

        /// <summary>
        /// Deletes the user's password setup or recovery token row whose access token matches
        /// <paramref name="accessToken"/>, whether the row holds it hashed or as is.
        /// </summary>
        /// <param name="userId">The user who owns the row.</param>
        /// <param name="accessToken">The access token received from the client.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns><c>true</c> when exactly one row was deleted by this call.</returns>
        Task<bool> ConsumeTemporaryTokenAsync(Guid userId, string accessToken, CancellationToken cancellationToken = default);
    }
}