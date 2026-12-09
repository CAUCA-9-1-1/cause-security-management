using System.Threading;
using System.Threading.Tasks;
using Cause.SecurityManagement.Models;

namespace Cause.SecurityManagement.Core.Services
{
    public interface IExternalSystemAuthenticationService
    {
        Task<(ExternalSystemToken token, ExternalSystem system)> LoginAsync(string secretApiKey, CancellationToken cancellationToken = default);
        Task<string> RefreshAccessTokenAsync(string token, string refreshToken, CancellationToken cancellationToken = default);
    }
}