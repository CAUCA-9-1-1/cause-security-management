using System.Threading;
using System.Threading.Tasks;

namespace Cause.SecurityManagement.Core.Repositories;

public interface IUnitOfWorkRepository
{
    Task SaveChangesAsync(CancellationToken cancellationToken = default);
}