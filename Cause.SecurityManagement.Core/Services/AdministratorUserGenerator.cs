using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.Configuration;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using System.Threading;
using System.Threading.Tasks;

namespace Cause.SecurityManagement.Core.Services;

public class AdministratorUserGenerator<TUser>(
    ISecurityContext<TUser> context,
    IOptions<SecurityConfiguration> options)
    : IAdministratorUserGenerator
    where TUser : User, new()
{
    private readonly SecurityConfiguration configuration = options.Value;

    public async Task EnsureAdminIsCreatedAsync(CancellationToken cancellationToken = default)
    {
        if (!await context.Users.AnyAsync(user => user.UserName == "admin", cancellationToken).ConfigureAwait(false))
        {
            context.Add(GenerateAdminUser());
            await context.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private TUser GenerateAdminUser()
    {
        return new TUser
        {
            Email = "dev@cauca.ca",
            FirstName = "Admin",
            LastName = "Cauca",
            UserName = "admin",
            IsActive = true,
            PasswordMustBeResetAfterLogin = true,
            Password = new PasswordGenerator().EncodePassword("admincauca", configuration.PackageName)
        };
    }
}