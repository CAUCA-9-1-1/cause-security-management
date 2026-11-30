using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;

namespace Cause.SecurityManagement.Core.Services;

public interface IPasswordSetupTokenValidator
{
    Task<bool> TryConsumePresentedTokenAsync(HttpContext httpContext, CancellationToken cancellationToken = default);
}
