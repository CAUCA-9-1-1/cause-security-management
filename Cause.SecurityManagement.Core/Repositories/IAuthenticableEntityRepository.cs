using System;
using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Models;

namespace Cause.SecurityManagement.Core.Repositories;

public interface IAuthenticableEntityRepository<T> : IUnitOfWorkRepository where T : IAuthenticableEntity
{
    Task<T> GetEntityByIdAsync(Guid entityId, CancellationToken cancellationToken = default);
    Task<T> GetEntityAsync(string userName, string password, CancellationToken cancellationToken = default);
    Task<bool> HasTokenAsync(Guid entityId, string refreshToken, CancellationToken cancellationToken = default);
    Task<T> GetEntityByUsernameAsync(string userName, CancellationToken cancellationToken = default);
}