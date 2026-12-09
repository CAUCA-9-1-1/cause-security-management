using System.Threading;
using System.Threading.Tasks;

namespace Cause.SecurityManagement.Core.Services
{
    public interface IAdministratorUserGenerator
    {
        Task EnsureAdminIsCreatedAsync(CancellationToken cancellationToken = default);
    }
}