using AwesomeAssertions;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Integration.Tests.Infrastructure;
using Cause.SecurityManagement.Models;
using NUnit.Framework;

namespace Cause.SecurityManagement.Integration.Tests.Repositories;

[TestFixture]
public class InactiveUserSyncPermissionTests : IntegrationTestBase
{
    private const string Tag = "CanDoSomething";

    private (TestUser User, Guid DirectPermissionId, Guid GroupPermissionId) SeedUserWithDirectAndGroupPermission(bool isActive)
    {
        var user = new TestUser
        {
            UserName = $"user_{Guid.NewGuid():N}",
            Password = "x",
            Email = $"{Guid.NewGuid():N}@test.com",
            FirstName = "Test",
            LastName = "User",
            IsActive = isActive,
        };
        var module = new Module { Id = Guid.NewGuid(), Name = $"module_{Guid.NewGuid():N}", Tag = $"mod_{Guid.NewGuid():N}" };
        var permission = new ModulePermission { Id = Guid.NewGuid(), IdModule = module.Id, Tag = Tag, Name = $"name_{Guid.NewGuid():N}" };
        var group = new Group { Id = Guid.NewGuid(), Name = $"group_{Guid.NewGuid():N}" };
        var userPermission = new UserPermission { Id = Guid.NewGuid(), IdUser = user.Id, IdModulePermission = permission.Id, IsAllowed = true };
        var groupPermission = new GroupPermission { Id = Guid.NewGuid(), IdGroup = group.Id, IdModulePermission = permission.Id, IsAllowed = true };
        Context.Users.Add(user);
        Context.Modules.Add(module);
        Context.ModulePermissions.Add(permission);
        Context.Groups.Add(group);
        Context.UserPermissions.Add(userPermission);
        Context.GroupPermissions.Add(groupPermission);
        Context.UserGroups.Add(new UserGroup { Id = Guid.NewGuid(), IdUser = user.Id, IdGroup = group.Id });
        Context.SaveChanges();
        return (user, userPermission.Id, groupPermission.Id);
    }

    [Test]
    public void InactiveUser_WhenReadingThePermissionsSynchronously_HasNone()
    {
        var (user, _, _) = SeedUserWithDirectAndGroupPermission(isActive: false);

        Resolve<IUserPermissionRepository>().GetForUser(user.Id).Should().BeEmpty();
        Resolve<IGroupPermissionRepository>().GetForUser(user.Id).ToList().Should().BeEmpty();
        Resolve<IUserPermissionService>().HasPermission(user.Id, Tag).Should().BeFalse();
        Resolve<IUserPermissionService>().GetPermissionsForUser(user.Id).Should().BeEmpty();
    }

    [Test]
    public void ActiveUser_WhenReadingThePermissionsSynchronously_HasThem()
    {
        var (user, directPermissionId, groupPermissionId) = SeedUserWithDirectAndGroupPermission(isActive: true);

        Resolve<IUserPermissionRepository>().GetForUser(user.Id).Should().ContainSingle(permission => permission.Id == directPermissionId);
        Resolve<IGroupPermissionRepository>().GetForUser(user.Id).ToList().Should().ContainSingle(permission => permission.Id == groupPermissionId);
        Resolve<IUserPermissionService>().HasPermission(user.Id, Tag).Should().BeTrue();
    }
}
