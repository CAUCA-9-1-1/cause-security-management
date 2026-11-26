using System;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Services.Management;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.DataTransferObjects.Management;
using Microsoft.EntityFrameworkCore;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Services.Management
{
    [TestFixture]
    public class GroupManagementApiServiceTests
    {
        private TestGroupContext context;
        private GroupManagementApiService<TestGroupUser> service;

        [SetUp]
        public void SetUp()
        {
            var options = new DbContextOptionsBuilder<TestGroupContext>()
                .UseInMemoryDatabase(Guid.NewGuid().ToString())
                .Options;
            context = new TestGroupContext(options);
            service = new GroupManagementApiService<TestGroupUser>(context, new DefaultUserAdditionalInformationProvider<TestGroupUser>());
        }

        [TearDown]
        public async Task TearDownAsync()
        {
            await context.DisposeAsync();
        }

        [Test]
        public async Task NoGroupWithThatName_IsGroupNameAvailable_ShouldReturnTrue()
        {
            var isAvailable = await service.IsGroupNameAvailableAsync("Dispatchers", null, CancellationToken.None);

            isAvailable.Should().BeTrue();
        }

        [Test]
        public async Task AnotherGroupHasThatName_IsGroupNameAvailable_ShouldReturnFalse()
        {
            context.Groups.Add(new Group { Id = Guid.NewGuid(), Name = "Dispatchers" });
            await context.SaveChangesAsync();

            var isAvailable = await service.IsGroupNameAvailableAsync("dispatchers", null, CancellationToken.None);

            isAvailable.Should().BeFalse();
        }

        [Test]
        public async Task AnotherGroupHasThatNameButExcludeIdIsItsOwnId_IsGroupNameAvailable_ShouldReturnTrue()
        {
            var groupId = Guid.NewGuid();
            context.Groups.Add(new Group { Id = groupId, Name = "Dispatchers" });
            await context.SaveChangesAsync();

            var isAvailable = await service.IsGroupNameAvailableAsync("Dispatchers", groupId, CancellationToken.None);

            isAvailable.Should().BeTrue();
        }

        [Test]
        public async Task NullName_IsGroupNameAvailable_ShouldReturnFalse()
        {
            var isAvailable = await service.IsGroupNameAvailableAsync(null, null, CancellationToken.None);

            isAvailable.Should().BeFalse();
        }

        [Test]
        public async Task WhitespaceName_IsGroupNameAvailable_ShouldReturnFalse()
        {
            var isAvailable = await service.IsGroupNameAvailableAsync("   ", null, CancellationToken.None);

            isAvailable.Should().BeFalse();
        }

        [Test]
        public async Task GroupHasActiveAndInactiveMember_GetGroup_ShouldReturnOnlyActiveMember()
        {
            var groupId = Guid.NewGuid();
            var activeUserId = Guid.NewGuid();
            var inactiveUserId = Guid.NewGuid();
            context.Groups.Add(new Group { Id = groupId, Name = "Test Group" });
            context.Users.AddRange(
                new TestGroupUser { Id = activeUserId, FirstName = "Active", LastName = "User", UserName = "active", Email = "active@test.com", Password = "x", IsActive = true },
                new TestGroupUser { Id = inactiveUserId, FirstName = "Inactive", LastName = "User", UserName = "inactive", Email = "inactive@test.com", Password = "x", IsActive = false }
            );
            context.UserGroups.AddRange(
                new UserGroup { Id = Guid.NewGuid(), IdGroup = groupId, IdUser = activeUserId },
                new UserGroup { Id = Guid.NewGuid(), IdGroup = groupId, IdUser = inactiveUserId }
            );
            await context.SaveChangesAsync();

            var group = await service.GetGroupAsync(groupId, CancellationToken.None);

            group.Users.Should().HaveCount(1);
            group.Users[0].Id.Should().Be(activeUserId);
        }

        [Test]
        public async Task GroupDoesNotExist_GetChanges_ShouldFlagNewGroupAndListEverythingAsAdded()
        {
            var grantedId = Guid.NewGuid();
            var deniedId = Guid.NewGuid();
            var userId = Guid.NewGuid();
            var group = new GroupDto
            {
                Id = Guid.NewGuid(),
                Name = "Dispatchers",
                AssignableByAllUsers = true,
                Permissions =
                [
                    new GroupPermissionDto { Id = Guid.NewGuid(), IdModulePermission = grantedId, IsAllowed = true },
                    new GroupPermissionDto { Id = Guid.NewGuid(), IdModulePermission = deniedId, IsAllowed = false },
                ],
                Users = [new GroupUserDto { Id = userId }],
            };

            var changes = await service.GetChangesAsync(group, CancellationToken.None);

            changes.GroupId.Should().Be(group.Id);
            changes.IsNewGroup.Should().BeTrue();
            changes.AssignableByAllUsersChanged.Should().BeTrue();
            changes.AssignableByAllUsers.Should().BeTrue();
            changes.GrantedModulePermissionIds.Should().BeEquivalentTo([grantedId]);
            changes.DeniedModulePermissionIds.Should().BeEquivalentTo([deniedId]);
            changes.RemovedAllowedModulePermissionIds.Should().BeEmpty();
            changes.RemovedDeniedModulePermissionIds.Should().BeEmpty();
            changes.AddedUserIds.Should().BeEquivalentTo([userId]);
            changes.RemovedUserIds.Should().BeEmpty();
        }

        [Test]
        public async Task NewGroupWithoutPermissionsOrMembers_GetChanges_ShouldReportNothingToApprove()
        {
            var group = new GroupDto { Id = Guid.NewGuid(), Name = "Empty", Permissions = null, Users = null };

            var changes = await service.GetChangesAsync(group, CancellationToken.None);

            changes.IsNewGroup.Should().BeTrue();
            changes.ChangesPermissions.Should().BeFalse();
            changes.ChangesMembership.Should().BeFalse();
        }

        [Test]
        public async Task OnlyTheNameChanges_GetChanges_ShouldReportNoChange()
        {
            var group = await SeedGroupAsync();
            var request = await service.GetGroupAsync(group.Id, CancellationToken.None);
            request.Name = "Renamed";

            var changes = await service.GetChangesAsync(request, CancellationToken.None);

            changes.IsNewGroup.Should().BeFalse();
            changes.ChangesPermissions.Should().BeFalse();
            changes.ChangesMembership.Should().BeFalse();
            changes.AssignableByAllUsers.Should().BeFalse();
        }

        [Test]
        public async Task AllowedPermissionIsAdded_GetChanges_ShouldListItAsGranted()
        {
            var group = await SeedGroupAsync();
            var request = await service.GetGroupAsync(group.Id, CancellationToken.None);
            var addedModulePermissionId = Guid.NewGuid();
            request.Permissions.Add(new GroupPermissionDto { Id = Guid.NewGuid(), IdGroup = group.Id, IdModulePermission = addedModulePermissionId, IsAllowed = true });

            var changes = await service.GetChangesAsync(request, CancellationToken.None);

            changes.GrantedModulePermissionIds.Should().BeEquivalentTo([addedModulePermissionId]);
            changes.DeniedModulePermissionIds.Should().BeEmpty();
            changes.RemovedAllowedModulePermissionIds.Should().BeEmpty();
            changes.RemovedDeniedModulePermissionIds.Should().BeEmpty();
        }

        [Test]
        public async Task DeniedPermissionIsAdded_GetChanges_ShouldListItAsDenied()
        {
            var group = await SeedGroupAsync();
            var request = await service.GetGroupAsync(group.Id, CancellationToken.None);
            var addedModulePermissionId = Guid.NewGuid();
            request.Permissions.Add(new GroupPermissionDto { Id = Guid.NewGuid(), IdGroup = group.Id, IdModulePermission = addedModulePermissionId, IsAllowed = false });

            var changes = await service.GetChangesAsync(request, CancellationToken.None);

            changes.DeniedModulePermissionIds.Should().BeEquivalentTo([addedModulePermissionId]);
            changes.GrantedModulePermissionIds.Should().BeEmpty();
            changes.RemovedAllowedModulePermissionIds.Should().BeEmpty();
            changes.RemovedDeniedModulePermissionIds.Should().BeEmpty();
        }

        [Test]
        public async Task PermissionIsRemoved_GetChanges_ShouldListItAsRemoved()
        {
            var group = await SeedGroupAsync();
            var request = await service.GetGroupAsync(group.Id, CancellationToken.None);
            var removed = request.Permissions[0];
            request.Permissions.Remove(removed);

            var changes = await service.GetChangesAsync(request, CancellationToken.None);

            changes.RemovedAllowedModulePermissionIds.Should().BeEquivalentTo([removed.IdModulePermission]);
            changes.RemovedDeniedModulePermissionIds.Should().BeEmpty();
            changes.GrantedModulePermissionIds.Should().BeEmpty();
            changes.DeniedModulePermissionIds.Should().BeEmpty();
        }

        [Test]
        public async Task DeniedPermissionIsRemoved_GetChanges_ShouldListItAsRemovedDenied()
        {
            var group = await SeedGroupAsync(permissionIsAllowed: false);
            var request = await service.GetGroupAsync(group.Id, CancellationToken.None);
            var removed = request.Permissions[0];
            request.Permissions.Remove(removed);

            var changes = await service.GetChangesAsync(request, CancellationToken.None);

            changes.RemovedDeniedModulePermissionIds.Should().BeEquivalentTo([removed.IdModulePermission]);
            changes.RemovedAllowedModulePermissionIds.Should().BeEmpty();
            changes.ChangesPermissions.Should().BeTrue();
        }

        [Test]
        public async Task PermissionIsRepointedFromADenyRow_GetChanges_ShouldListThePreviousIdAsRemovedDenied()
        {
            var group = await SeedGroupAsync(permissionIsAllowed: false);
            var request = await service.GetGroupAsync(group.Id, CancellationToken.None);
            var previousModulePermissionId = request.Permissions[0].IdModulePermission;
            var newModulePermissionId = Guid.NewGuid();
            request.Permissions[0].IdModulePermission = newModulePermissionId;

            var changes = await service.GetChangesAsync(request, CancellationToken.None);

            changes.RemovedDeniedModulePermissionIds.Should().BeEquivalentTo([previousModulePermissionId]);
            changes.RemovedAllowedModulePermissionIds.Should().BeEmpty();
            changes.DeniedModulePermissionIds.Should().BeEquivalentTo([newModulePermissionId]);
        }

        [Test]
        public async Task AllowedPermissionIsFlippedToDenied_GetChanges_ShouldListItAsDenied()
        {
            var group = await SeedGroupAsync();
            var request = await service.GetGroupAsync(group.Id, CancellationToken.None);
            request.Permissions[0].IsAllowed = false;

            var changes = await service.GetChangesAsync(request, CancellationToken.None);

            changes.DeniedModulePermissionIds.Should().BeEquivalentTo([request.Permissions[0].IdModulePermission]);
            changes.GrantedModulePermissionIds.Should().BeEmpty();
            changes.RemovedAllowedModulePermissionIds.Should().BeEmpty();
            changes.RemovedDeniedModulePermissionIds.Should().BeEmpty();
        }

        [Test]
        public async Task DeniedPermissionIsFlippedToAllowed_GetChanges_ShouldListItAsGranted()
        {
            var group = await SeedGroupAsync(permissionIsAllowed: false);
            var request = await service.GetGroupAsync(group.Id, CancellationToken.None);
            request.Permissions[0].IsAllowed = true;

            var changes = await service.GetChangesAsync(request, CancellationToken.None);

            changes.GrantedModulePermissionIds.Should().BeEquivalentTo([request.Permissions[0].IdModulePermission]);
            changes.DeniedModulePermissionIds.Should().BeEmpty();
            changes.RemovedAllowedModulePermissionIds.Should().BeEmpty();
            changes.RemovedDeniedModulePermissionIds.Should().BeEmpty();
        }

        [Test]
        public async Task PermissionIsRepointedToAnotherModulePermission_GetChanges_ShouldListOldAsRemovedAndNewAsGranted()
        {
            var group = await SeedGroupAsync();
            var request = await service.GetGroupAsync(group.Id, CancellationToken.None);
            var previousModulePermissionId = request.Permissions[0].IdModulePermission;
            var newModulePermissionId = Guid.NewGuid();
            request.Permissions[0].IdModulePermission = newModulePermissionId;

            var changes = await service.GetChangesAsync(request, CancellationToken.None);

            changes.RemovedAllowedModulePermissionIds.Should().BeEquivalentTo([previousModulePermissionId]);
            changes.RemovedDeniedModulePermissionIds.Should().BeEmpty();
            changes.GrantedModulePermissionIds.Should().BeEquivalentTo([newModulePermissionId]);
            changes.DeniedModulePermissionIds.Should().BeEmpty();
        }

        [Test]
        public async Task AssignableByAllUsersIsTurnedOn_GetChanges_ShouldFlagItWithTheNewValue()
        {
            var group = await SeedGroupAsync();
            var request = await service.GetGroupAsync(group.Id, CancellationToken.None);
            request.AssignableByAllUsers = true;

            var changes = await service.GetChangesAsync(request, CancellationToken.None);

            changes.AssignableByAllUsersChanged.Should().BeTrue();
            changes.AssignableByAllUsers.Should().BeTrue();
            changes.ChangesPermissions.Should().BeTrue();
            changes.GrantedModulePermissionIds.Should().BeEmpty();
        }

        [Test]
        public async Task AssignableByAllUsersIsTurnedOff_GetChanges_ShouldFlagItWithTheNewValue()
        {
            var group = await SeedGroupAsync(assignableByAllUsers: true);
            var request = await service.GetGroupAsync(group.Id, CancellationToken.None);
            request.AssignableByAllUsers = false;

            var changes = await service.GetChangesAsync(request, CancellationToken.None);

            changes.AssignableByAllUsersChanged.Should().BeTrue();
            changes.AssignableByAllUsers.Should().BeFalse();
        }

        [Test]
        public async Task MembersAreAddedAndRemoved_GetChanges_ShouldListThem()
        {
            var group = await SeedGroupAsync();
            var request = await service.GetGroupAsync(group.Id, CancellationToken.None);
            var removedUserId = request.Users[0].Id;
            var addedUserId = Guid.NewGuid();
            request.Users.Clear();
            request.Users.Add(new GroupUserDto { Id = addedUserId });

            var changes = await service.GetChangesAsync(request, CancellationToken.None);

            changes.AddedUserIds.Should().BeEquivalentTo([addedUserId]);
            changes.RemovedUserIds.Should().BeEquivalentTo([removedUserId]);
            changes.ChangesMembership.Should().BeTrue();
        }

        [Test]
        public async Task SameUserListedTwice_GetChanges_ShouldListTheAddedUserOnce()
        {
            var group = await SeedGroupAsync();
            var request = await service.GetGroupAsync(group.Id, CancellationToken.None);
            var addedUserId = Guid.NewGuid();
            request.Users.Add(new GroupUserDto { Id = addedUserId });
            request.Users.Add(new GroupUserDto { Id = addedUserId });

            var changes = await service.GetChangesAsync(request, CancellationToken.None);

            changes.AddedUserIds.Should().ContainSingle().Which.Should().Be(addedUserId);
        }

        [Test]
        public async Task GroupHasAnInactiveMember_GetChangesWithRenameOnly_ShouldReportNoChange()
        {
            var group = await SeedGroupAsync();
            await SeedInactiveMemberAsync(group.Id);
            var request = await service.GetGroupAsync(group.Id, CancellationToken.None);
            request.Name = "Renamed";

            var changes = await service.GetChangesAsync(request, CancellationToken.None);

            changes.RemovedUserIds.Should().BeEmpty();
            changes.ChangesMembership.Should().BeFalse();
        }

        [Test]
        public async Task GroupHasAnInactiveMember_SaveGroupWithRenameOnly_ShouldKeepTheInactiveMembership()
        {
            var group = await SeedGroupAsync();
            var inactiveUserId = await SeedInactiveMemberAsync(group.Id);
            var request = await service.GetGroupAsync(group.Id, CancellationToken.None);
            request.Name = "Renamed";

            await service.SaveGroupAsync(request, CancellationToken.None);

            context.UserGroups.Should().Contain(membership => membership.IdGroup == group.Id && membership.IdUser == inactiveUserId);
        }

        [Test]
        public async Task PermissionAndUserListsAreNull_GetChanges_ShouldTreatThemAsEmptyAndKeepInactiveMembersOut()
        {
            var group = await SeedGroupAsync();
            await SeedInactiveMemberAsync(group.Id);
            var request = await service.GetGroupAsync(group.Id, CancellationToken.None);
            var storedModulePermissionId = request.Permissions[0].IdModulePermission;
            var storedUserId = request.Users[0].Id;
            request.Permissions = null;
            request.Users = null;

            var changes = await service.GetChangesAsync(request, CancellationToken.None);

            changes.RemovedAllowedModulePermissionIds.Should().BeEquivalentTo([storedModulePermissionId]);
            changes.RemovedUserIds.Should().BeEquivalentTo([storedUserId]);
        }

        [Test]
        public async Task AnyRequest_GetChanges_ShouldNotWriteAnything()
        {
            var group = await SeedGroupAsync();
            var request = await service.GetGroupAsync(group.Id, CancellationToken.None);
            request.Name = "Renamed";
            request.AssignableByAllUsers = !request.AssignableByAllUsers;
            request.Permissions.Clear();
            request.Users.Clear();

            await service.GetChangesAsync(request, CancellationToken.None);

            context.ChangeTracker.HasChanges().Should().BeFalse();
            var stored = await service.GetGroupAsync(group.Id, CancellationToken.None);
            stored.Name.Should().Be("Dispatchers");
            stored.Permissions.Should().HaveCount(1);
            stored.Users.Should().HaveCount(1);
        }

        [Test]
        public async Task GroupIsStored_GroupExists_ShouldReturnTrue()
        {
            var group = await SeedGroupAsync();

            var exists = await service.GroupExistsAsync(group.Id, CancellationToken.None);

            exists.Should().BeTrue();
        }

        [Test]
        public async Task GroupIsNotStored_GroupExists_ShouldReturnFalse()
        {
            var exists = await service.GroupExistsAsync(Guid.NewGuid(), CancellationToken.None);

            exists.Should().BeFalse();
        }

        [Test]
        public async Task AddedMembersAreActive_GetUnassignableMemberIds_ShouldReturnNone()
        {
            var group = await SeedGroupAsync();
            var activeUserId = await SeedUserAsync(isActive: true);
            var request = await service.GetGroupAsync(group.Id, CancellationToken.None);
            request.Users.Add(new GroupUserDto { Id = activeUserId });

            var unassignable = await service.GetUnassignableMemberIdsAsync(request, CancellationToken.None);

            unassignable.Should().BeEmpty();
        }

        [Test]
        public async Task AddedMemberIsInactive_GetUnassignableMemberIds_ShouldListIt()
        {
            var group = await SeedGroupAsync();
            var inactiveUserId = await SeedUserAsync(isActive: false);
            var request = await service.GetGroupAsync(group.Id, CancellationToken.None);
            request.Users.Add(new GroupUserDto { Id = inactiveUserId });

            var unassignable = await service.GetUnassignableMemberIdsAsync(request, CancellationToken.None);

            unassignable.Should().BeEquivalentTo([inactiveUserId]);
        }

        [Test]
        public async Task AddedMemberDoesNotExist_GetUnassignableMemberIds_ShouldListIt()
        {
            var group = await SeedGroupAsync();
            var unknownUserId = Guid.NewGuid();
            var request = await service.GetGroupAsync(group.Id, CancellationToken.None);
            request.Users.Add(new GroupUserDto { Id = unknownUserId });

            var unassignable = await service.GetUnassignableMemberIdsAsync(request, CancellationToken.None);

            unassignable.Should().BeEquivalentTo([unknownUserId]);
        }

        [Test]
        public async Task InactiveMemberIsAlreadyInTheGroup_GetUnassignableMemberIds_ShouldNotListIt()
        {
            var group = await SeedGroupAsync();
            var inactiveUserId = await SeedInactiveMemberAsync(group.Id);
            var request = await service.GetGroupAsync(group.Id, CancellationToken.None);
            request.Users.Add(new GroupUserDto { Id = inactiveUserId });

            var unassignable = await service.GetUnassignableMemberIdsAsync(request, CancellationToken.None);

            unassignable.Should().BeEmpty();
        }

        private async Task<Group> SeedGroupAsync(bool permissionIsAllowed = true, bool assignableByAllUsers = false)
        {
            var group = new Group { Id = Guid.NewGuid(), Name = "Dispatchers", AssignableByAllUsers = assignableByAllUsers };
            var user = new TestGroupUser { Id = Guid.NewGuid(), FirstName = "Ada", LastName = "Lovelace", UserName = "ada", Email = "ada@test.com", Password = "x", IsActive = true };
            context.Groups.Add(group);
            context.Users.Add(user);
            context.UserGroups.Add(new UserGroup { Id = Guid.NewGuid(), IdGroup = group.Id, IdUser = user.Id });
            context.GroupPermissions.Add(new GroupPermission { Id = Guid.NewGuid(), IdGroup = group.Id, IdModulePermission = Guid.NewGuid(), IsAllowed = permissionIsAllowed });
            await context.SaveChangesAsync();
            context.ChangeTracker.Clear();
            return group;
        }

        private async Task<Guid> SeedUserAsync(bool isActive)
        {
            var name = Guid.NewGuid().ToString("N");
            var user = new TestGroupUser { Id = Guid.NewGuid(), FirstName = "Test", LastName = name, UserName = name, Email = name + "@test.com", Password = "x", IsActive = isActive };
            context.Users.Add(user);
            await context.SaveChangesAsync();
            context.ChangeTracker.Clear();
            return user.Id;
        }

        private async Task<Guid> SeedInactiveMemberAsync(Guid groupId)
        {
            var userId = await SeedUserAsync(isActive: false);
            context.UserGroups.Add(new UserGroup { Id = Guid.NewGuid(), IdGroup = groupId, IdUser = userId });
            await context.SaveChangesAsync();
            context.ChangeTracker.Clear();
            return userId;
        }

        private sealed class TestGroupUser : User { }

        private sealed class TestGroupContext(DbContextOptions<TestGroupContext> options)
            : BaseSecurityContext<TestGroupUser>(options)
        {
            protected override void OnModelCreating(ModelBuilder modelBuilder)
            {
                AddSecurityManagementMappings(modelBuilder);
            }
        }
    }
}
