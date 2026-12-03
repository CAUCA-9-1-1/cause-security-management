using System;
using System.Linq;
using System.Threading.Tasks;
using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Models;
using Microsoft.EntityFrameworkCore;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Repositories
{
    [TestFixture]
    public class UserRepositoryTests
    {
        private DbContextOptions<TestUserContext> options;

        [SetUp]
        public void SetUp()
        {
            options = new DbContextOptionsBuilder<TestUserContext>()
                .UseInMemoryDatabase(Guid.NewGuid().ToString())
                .Options;
        }

        [Test]
        public async Task ActiveAndInactiveUsers_GetActiveUsers_ShouldReturnOnlyActiveUsers()
        {
            var activeUser = CreateActiveUser("active");
            var inactiveUser = CreateInactiveUser("inactive");
            await SeedAsync(activeUser, inactiveUser);
            await using var readContext = new TestUserContext(options);
            var repository = new UserRepository<TestUser>(readContext);

            var users = repository.GetActiveUsers().ToList();

            users.Should().ContainSingle().Which.Id.Should().Be(activeUser.Id);
        }

        [Test]
        public async Task ActiveUserWithGroupAndPermission_GetActiveUsers_ShouldNotLoadGroupsNorPermissions()
        {
            var user = CreateActiveUser("active");
            var group = new Group { Name = "Some group" };
            var module = new Module { Name = "Some module", Tag = "SomeModule" };
            var modulePermission = new ModulePermission { Name = "Some permission", Tag = "SomePermission", IdModule = module.Id };
            var userGroup = new UserGroup { IdUser = user.Id, IdGroup = group.Id };
            var userPermission = new UserPermission { IdUser = user.Id, IdModulePermission = modulePermission.Id, IsAllowed = true };
            await SeedAsync(user, group, module, modulePermission, userGroup, userPermission);
            await using var readContext = new TestUserContext(options);
            var repository = new UserRepository<TestUser>(readContext);

            var loadedUser = repository.GetActiveUsers().Single();

            loadedUser.Groups.Should().BeEmpty();
            loadedUser.Permissions.Should().BeEmpty();
        }

        [Test]
        public async Task SingleMatchingActiveUser_WhenSearchingByEmail_ShouldReturnIt()
        {
            var user = CreateActiveUser("unique");
            await SeedAsync(user, CreateInactiveUser("unique-inactive"));
            await using var readContext = new TestUserContext(options);
            var repository = new UserRepository<TestUser>(readContext);

            var found = await repository.GetEntityByUsernameAsync(user.Email);

            found.Id.Should().Be(user.Id);
        }

        [Test]
        public async Task UserNameOfOneUserIsEmailOfAnother_WhenSearching_ShouldReturnNoUser()
        {
            var firstUser = CreateActiveUser("first");
            var secondUser = CreateActiveUser("second");
            secondUser.UserName = firstUser.Email;
            await SeedAsync(firstUser, secondUser);
            await using var readContext = new TestUserContext(options);
            var repository = new UserRepository<TestUser>(readContext);

            var found = await repository.GetEntityByUsernameAsync(firstUser.Email);

            found.Should().BeNull();
        }

        [Test]
        public async Task TwoActiveUsersSharingAnEmail_WhenSearchingByEmail_ShouldReturnNoUser()
        {
            var firstUser = CreateActiveUser("first");
            var secondUser = CreateActiveUser("second");
            secondUser.Email = firstUser.Email;
            await SeedAsync(firstUser, secondUser);
            await using var readContext = new TestUserContext(options);
            var repository = new UserRepository<TestUser>(readContext);

            var found = await repository.GetEntityByUsernameAsync(firstUser.Email);

            found.Should().BeNull();
        }

        private async Task SeedAsync(params object[] entities)
        {
            await using var seedContext = new TestUserContext(options);
            seedContext.AddRange(entities);
            await seedContext.SaveChangesAsync();
        }

        private static TestUser CreateActiveUser(string userName) => CreateUser(userName, isActive: true);

        private static TestUser CreateInactiveUser(string userName) => CreateUser(userName, isActive: false);

        private static TestUser CreateUser(string userName, bool isActive)
        {
            return new TestUser
            {
                UserName = userName,
                FirstName = "First",
                LastName = "Last",
                Email = userName + "@example.test",
                Password = "hashed-password",
                IsActive = isActive,
            };
        }

        private sealed class TestUser : User { }

        private sealed class TestUserContext(DbContextOptions<TestUserContext> options)
            : BaseSecurityContext<TestUser>(options)
        {
            protected override void OnModelCreating(ModelBuilder modelBuilder)
            {
                AddSecurityManagementMappings(modelBuilder);
            }
        }
    }
}
