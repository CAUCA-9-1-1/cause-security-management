using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Core.Services.Passwords;
using Microsoft.EntityFrameworkCore;
using System.Threading;
using System.Threading.Tasks;

namespace Cause.SecurityManagement.Core.Services;

public class AdministratorUserGenerator<TUser>(
    ISecurityContext<TUser> context,
    IPasswordHashService passwordHashService)
    : IAdministratorUserGenerator
    where TUser : User, new()
{
    public async Task EnsureAdminIsCreatedAsync(CancellationToken cancellationToken = default)
    {
        if (!await context.Users.AnyAsync(user => user.UserName == "admin", cancellationToken).ConfigureAwait(false))
        {
            context.Add(await GenerateAdminUserAsync(cancellationToken).ConfigureAwait(false));
            await context.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task<TUser> GenerateAdminUserAsync(CancellationToken cancellationToken)
    {
        return new TUser
        {
            Email = "dev@cauca.ca",
            FirstName = "Admin",
            LastName = "Cauca",
            UserName = "admin",
            IsActive = true,
            PasswordMustBeResetAfterLogin = true,
            Password = await passwordHashService.HashAsync("admincauca", cancellationToken).ConfigureAwait(false)
        };
    }
}