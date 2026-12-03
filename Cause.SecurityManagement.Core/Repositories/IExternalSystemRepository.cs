using Cause.SecurityManagement.Models;
using System;
using System.Threading;
using System.Threading.Tasks;

namespace Cause.SecurityManagement.Core.Repositories
{
    public interface IExternalSystemRepository
    {
        Task<ExternalSystem> GetByIdAsync(Guid idExternalSystem, CancellationToken cancellationToken = default);
        Task<ExternalSystem> GetByApiKeyAsync(string apiKey, CancellationToken cancellationToken = default);
        Task<ExternalSystem> GetByCertificateSubjectAsync(string certificateSubject, CancellationToken cancellationToken = default);
        Task<ExternalSystemToken> GetCurrentTokenAsync(Guid idExternalSystem, string refreshToken, CancellationToken cancellationToken = default);
        Task AddTokenAsync(ExternalSystemToken token, CancellationToken cancellationToken = default);
        Task SaveChangesAsync(CancellationToken cancellationToken = default);
    }
}