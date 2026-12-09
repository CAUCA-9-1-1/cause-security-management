using AwesomeAssertions;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Integration.Tests.Infrastructure;
using Cause.SecurityManagement.Integration.Tests.TestData;
using Microsoft.EntityFrameworkCore;
using NUnit.Framework;

namespace Cause.SecurityManagement.Integration.Tests.Authentication;

[TestFixture]
public class AdministratorUserGeneratorTests : IntegrationTestBase
{
    private const string AdminUserName = "admin";
    private IAdministratorUserGenerator _generator = null!;

    [SetUp]
    public override void SetUp()
    {
        base.SetUp();
        RemoveAdminUsers();
        _generator = Resolve<IAdministratorUserGenerator>();
    }

    [TearDown]
    public override async Task TearDownAsync()
    {
        RemoveAdminUsers();
        await base.TearDownAsync();
    }

    [Test]
    public async Task NoAdminUser_WhenEnsuringAdminIsCreated_CreatesAdminThatMustResetItsPassword()
    {
        await _generator.EnsureAdminIsCreatedAsync();

        using var verificationContext = DatabaseFixture.CreateContext();
        var admin = verificationContext.Users.Single(user => user.UserName == AdminUserName);
        admin.PasswordMustBeResetAfterLogin.Should().BeTrue();
        admin.IsActive.Should().BeTrue();
    }

    [Test]
    public async Task NoAdminUser_WhenEnsuringAdminIsCreated_StoresAPasswordInTheCurrentFormatThatVerifies()
    {
        await _generator.EnsureAdminIsCreatedAsync();

        using var verificationContext = DatabaseFixture.CreateContext();
        var admin = verificationContext.Users.Single(user => user.UserName == AdminUserName);
        admin.Password.Should().HaveLength(84).And.StartWith("AQAAAA");
        (await PasswordVerifiesAsync(admin.Password, "admincauca")).Should().BeTrue();
    }

    [Test]
    public async Task ExistingAdminUser_WhenEnsuringAdminIsCreated_LeavesItUntouched()
    {
        var existingAdmin = new UserBuilder(Context, TestConfiguration.PackageName)
            .WithUserName(AdminUserName)
            .Build();

        await _generator.EnsureAdminIsCreatedAsync();

        using var verificationContext = DatabaseFixture.CreateContext();
        var admins = verificationContext.Users.Where(user => user.UserName == AdminUserName).ToList();
        admins.Should().ContainSingle();
        admins[0].Id.Should().Be(existingAdmin.Id);
        admins[0].Password.Should().Be(existingAdmin.Password);
        admins[0].Email.Should().Be(existingAdmin.Email);
        admins[0].PasswordMustBeResetAfterLogin.Should().BeFalse();
    }

    private static void RemoveAdminUsers()
    {
        using var cleanupContext = DatabaseFixture.CreateContext();
        cleanupContext.Users.Where(user => user.UserName == AdminUserName).ExecuteDelete();
    }
}
