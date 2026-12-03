using Cause.SecurityManagement.Models;
using System.Threading;
using System.Threading.Tasks;
using System;

namespace Cause.SecurityManagement.Core.Repositories;

public interface IEntityTokenRepository<T> : IUnitOfWorkRepository where T : BaseToken
{
    Task<T> GetTokenAsync(Guid idUser, string refreshToken, CancellationToken cancellationToken = default);
    Task AddTokenAsync(T token, CancellationToken cancellationToken = default);
    Task RemoveExistingTokenAsync(Guid entityId, string issuer, CancellationToken cancellationToken = default);
}