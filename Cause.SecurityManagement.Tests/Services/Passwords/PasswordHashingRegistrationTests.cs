using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Services.Passwords;
using Cause.SecurityManagement.Models;
using Microsoft.Extensions.DependencyInjection;
using NUnit.Framework;
using System;

namespace Cause.SecurityManagement.Tests.Services.Passwords;

[TestFixture]
public class PasswordHashingRegistrationTests
{
    [TearDown]
    public void TearDown()
    {
        _ = new SecurityManagementOptions();
    }

    [Test]
    public void NoHashingOption_WhenResolved_ShouldUseTheDefaultConcurrency()
    {
        var services = new ServiceCollection();
        services.InjectSecurityServices<User>();
        using var provider = services.BuildServiceProvider();

        provider.GetRequiredService<PasswordHashingGate>().Concurrency.Should().Be(PasswordHashingGate.DefaultConcurrency);
    }

    [Test]
    public void ConcurrencySetOnTheFirstRegistration_WhenASecondRegistrationFollows_ShouldKeepTheFirstValue()
    {
        var services = new ServiceCollection();
        services.InjectSecurityServices<User>(options => options.SetPasswordHashingConcurrency(3));
        services.InjectSecurityServices<User>(options => options.SetPasswordHashingConcurrency(7));
        using var provider = services.BuildServiceProvider();

        provider.GetRequiredService<PasswordHashingGate>().Concurrency.Should().Be(3);
        provider.GetServices<PasswordHashingGate>().Should().ContainSingle();
    }

    [Test]
    public void TwoProviders_WhenResolvingTheGate_ShouldEachHaveTheirOwn()
    {
        using var firstProvider = new ServiceCollection().InjectSecurityServices<User>().BuildServiceProvider();
        using var secondProvider = new ServiceCollection().InjectSecurityServices<User>().BuildServiceProvider();

        firstProvider.GetRequiredService<PasswordHashingGate>().Should().NotBeSameAs(secondProvider.GetRequiredService<PasswordHashingGate>());
    }

    [TestCase(0)]
    [TestCase(-1)]
    public void ConcurrencyBelowOne_WhenSet_ShouldThrow(int concurrency)
    {
        var act = () => new SecurityManagementOptions().SetPasswordHashingConcurrency(concurrency);

        act.Should().Throw<ArgumentOutOfRangeException>();
    }

    [TestCase(0)]
    [TestCase(-1)]
    public void WaitLimitNotPositive_WhenSet_ShouldThrow(int seconds)
    {
        var act = () => new SecurityManagementOptions().SetPasswordHashingWaitLimit(TimeSpan.FromSeconds(seconds));

        act.Should().Throw<ArgumentOutOfRangeException>();
    }
}
