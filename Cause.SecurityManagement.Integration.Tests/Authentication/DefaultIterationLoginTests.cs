using AwesomeAssertions;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Passwords;
using Cause.SecurityManagement.Integration.Tests.Infrastructure;
using Cause.SecurityManagement.Integration.Tests.TestData;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NUnit.Framework;
using System.Buffers.Binary;

namespace Cause.SecurityManagement.Integration.Tests.Authentication;

/// <summary>
/// The only fixture that runs with the registered <see cref="PasswordHashService"/>, at its production iteration count.
/// </summary>
[TestFixture]
public class DefaultIterationLoginTests : IntegrationTestBase
{
    private const int ProductionIterationCount = 210_000;

    protected override void ConfigureServices(IServiceCollection services)
    {
        base.ConfigureServices(services);
        services.Replace(ServiceDescriptor.Singleton<IPasswordHashService, PasswordHashService>());
    }

    [Test]
    public async Task LegacyPassword_WhenLoggingInWithTheDefaultRegistration_IsReplacedByAHashAtTheProductionIterationCount()
    {
        var builder = new UserBuilder(Context, TestConfiguration.PackageName).WithPassword("Legacy-Pass-1!");
        var user = builder.Build();

        var firstResult = await Resolve<IUserAuthenticator>().LoginAsync(user.UserName, builder.PlainPassword);
        Context.ChangeTracker.Clear();
        var secondResult = await Resolve<IUserAuthenticator>().LoginAsync(user.UserName, builder.PlainPassword);

        firstResult.Should().NotBeNull();
        secondResult.Should().NotBeNull();
        using var verificationContext = DatabaseFixture.CreateContext();
        var stored = verificationContext.Users.AsNoTracking().Single(someUser => someUser.Id == user.Id).Password;
        stored.Should().HaveLength(84).And.StartWith("AQAAAA");
        var decoded = Convert.FromBase64String(stored);
        BinaryPrimitives.ReadUInt32BigEndian(decoded.AsSpan(5, 4)).Should().Be(ProductionIterationCount);
    }
}
