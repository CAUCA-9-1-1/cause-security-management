using AwesomeAssertions;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Integration.Tests.Infrastructure;
using Cause.SecurityManagement.Models;
using Microsoft.EntityFrameworkCore;
using NUnit.Framework;

namespace Cause.SecurityManagement.Integration.Tests.Repositories;

[TestFixture]
public class UserPermissionReconciliationTests : IntegrationTestBase
{
    private (TestUser User, Guid KeptId, Guid RemovedId) SeedInactiveUserWithTwoDirectPermissions()
    {
        var user = new TestUser
        {
            UserName = $"user_{Guid.NewGuid():N}",
            Password = "x",
            Email = $"{Guid.NewGuid():N}@test.com",
            FirstName = "Test",
            LastName = "User",
            IsActive = false,
        };
        var module = new Module { Id = Guid.NewGuid(), Name = $"module_{Guid.NewGuid():N}", Tag = $"mod_{Guid.NewGuid():N}" };
        var keptPermission = new ModulePermission { Id = Guid.NewGuid(), IdModule = module.Id, Tag = "Kept", Name = $"name_{Guid.NewGuid():N}" };
        var removedPermission = new ModulePermission { Id = Guid.NewGuid(), IdModule = module.Id, Tag = "Removed", Name = $"name_{Guid.NewGuid():N}" };
        var kept = new UserPermission { Id = Guid.NewGuid(), IdUser = user.Id, IdModulePermission = keptPermission.Id, IsAllowed = true };
        var removed = new UserPermission { Id = Guid.NewGuid(), IdUser = user.Id, IdModulePermission = removedPermission.Id, IsAllowed = true };
        Context.Users.Add(user);
        Context.Modules.Add(module);
        Context.ModulePermissions.AddRange(keptPermission, removedPermission);
        Context.UserPermissions.AddRange(kept, removed);
        Context.SaveChanges();
        Context.ChangeTracker.Clear();
        return (user, kept.Id, removed.Id);
    }

    [Test]
    public void InactiveUser_WhenReadingTheAssignedPermissions_ReturnsEveryDirectAssignment()
    {
        var (user, keptId, removedId) = SeedInactiveUserWithTwoDirectPermissions();

        var assigned = Resolve<IUserPermissionRepository>().GetAssignedToUser(user.Id);

        assigned.Select(permission => permission.Id).Should().BeEquivalentTo(new[] { keptId, removedId });
        Resolve<IUserPermissionRepository>().GetForUser(user.Id).Should().BeEmpty();
    }

    [Test]
    public async Task InactiveUserWithTwoDirectPermissions_WhenSavedAsActiveWithOnlyOne_DeletesTheOtherAssignment()
    {
        var (seededUser, keptId, removedId) = SeedInactiveUserWithTwoDirectPermissions();
        TestUser user;
        UserPermission kept;
        using (var readContext = CreateVerificationContext())
        {
            user = readContext.Users.AsNoTracking().Single(candidate => candidate.Id == seededUser.Id);
            kept = readContext.UserPermissions.AsNoTracking().Single(permission => permission.Id == keptId);
        }
        user.IsActive = true;
        user.Password = null!;
        user.Permissions = [kept];

        var result = await Resolve<IUserManagementService<TestUser>>().UpdateUserAsync(user);

        result.Should().BeTrue();
        using var verificationContext = CreateVerificationContext();
        verificationContext.UserPermissions.AsNoTracking().Where(permission => permission.IdUser == user.Id)
            .Select(permission => permission.Id).ToList()
            .Should().BeEquivalentTo(new[] { keptId }).And.NotContain(removedId);
    }
}
