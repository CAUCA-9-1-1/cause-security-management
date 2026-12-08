using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Management;
using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Integration.Tests.Infrastructure;
using Cause.SecurityManagement.Integration.Tests.TestData;
using Cause.SecurityManagement.Models;
using Microsoft.EntityFrameworkCore;
using NUnit.Framework;

namespace Cause.SecurityManagement.Integration.Tests.Management;

[TestFixture]
public class ExternalSystemManagementTests : IntegrationTestBase
{
    private IExternalSystemManagementService _management = null!;
    private IExternalSystemAuthenticationService _authService = null!;

    [SetUp]
    public override void SetUp()
    {
        base.SetUp();
        _management = Resolve<IExternalSystemManagementService>();
        _authService = Resolve<IExternalSystemAuthenticationService>();
    }

    [TearDown]
    public override async Task TearDownAsync()
    {
        _ = new SecurityManagementOptions();
        await base.TearDownAsync();
    }

    private static List<ExternalSystemToken> ReadStoredTokens(Guid systemId)
    {
        using var verificationContext = DatabaseFixture.CreateContext();
        return verificationContext.ExternalSystemTokens.AsNoTracking().Where(token => token.IdExternalSystem == systemId).ToList();
    }

    private static ExternalSystem ReadStoredSystem(Guid systemId)
    {
        using var verificationContext = DatabaseFixture.CreateContext();
        return verificationContext.ExternalSystems.AsNoTracking().Single(system => system.Id == systemId);
    }

    [Test]
    public async Task CreatedTokenSystem_WhenLoggingInWithTheReturnedKey_LogsInAndTheKeyIsStoredHashed()
    {
        var created = (await _management.CreateTokenSystemAsync("Created by the service")).Key!;

        var (token, system) = await _authService.LoginAsync(created.ApiKey);

        token.Should().NotBeNull();
        system!.Id.Should().Be(created.Id);
        ReadStoredSystem(created.Id).ApiKey.Should().Be(StoredSecret.Hash(created.ApiKey));
    }

    [Test]
    public async Task CreatedTokenSystem_BeforeTheUpgradeDate_StoresTheKeyAsIsAndLogsIn()
    {
        StoredSecretFormatPolicy.WriteNewFormatsFrom(DateTimeOffset.UtcNow.AddDays(7));
        var created = (await _management.CreateTokenSystemAsync("Created before the date")).Key!;

        var (token, _) = await _authService.LoginAsync(created.ApiKey);

        token.Should().NotBeNull();
        ReadStoredSystem(created.Id).ApiKey.Should().Be(created.ApiKey);
    }

    [Test]
    public async Task SystemNamedWithADifferentCase_WhenCreatingAnotherWithThePaddedName_IsRefusedOnPostgreSql()
    {
        var name = $"Case {Guid.NewGuid():N}";
        await _management.CreateTokenSystemAsync(name);

        var result = await _management.CreateTokenSystemAsync($"  {name.ToUpperInvariant()} ");

        result.Outcome.Should().Be(ExternalSystemKeyOutcome.NameAlreadyUsed);
    }

    [Test]
    public async Task SystemStoredWithPaddedName_WhenCreatingAnotherWithTheTrimmedName_IsRefused()
    {
        var name = $"Billing {Guid.NewGuid():N}";
        new ExternalSystemBuilder(Context).WithName($" {name} ").Build();

        var result = await _management.CreateTokenSystemAsync(name);

        result.Outcome.Should().Be(ExternalSystemKeyOutcome.NameAlreadyUsed);
    }

    [Test]
    public async Task Systems_WhenListed_NeverCarryAKey()
    {
        var created = (await _management.CreateTokenSystemAsync("Listed system")).Key!;
        new ExternalSystemBuilder(Context).WithCertificateSubject("CN=listed").Build();

        var systems = await _management.ListAsync();

        systems.Should().Contain(system => system.Id == created.Id && system.Name == "Listed system" && system.IsActive);
        systems.Should().OnlyContain(system => !system.ToString()!.Contains(created.ApiKey));
    }

    [Test]
    public async Task NewKey_WhenGenerated_RefusesTheOldKeyEndsTheOldSessionsAndAcceptsTheNewKey()
    {
        var created = (await _management.CreateTokenSystemAsync("Rotated system")).Key!;
        var (oldSession, _) = await _authService.LoginAsync(created.ApiKey);
        ReadStoredTokens(created.Id).Should().ContainSingle();
        Context.ChangeTracker.Clear();

        var result = await _management.GenerateNewKeyAsync(created.Id);

        result.Outcome.Should().Be(ExternalSystemKeyOutcome.Generated);
        result.Key!.ApiKey.Should().NotBe(created.ApiKey);
        ReadStoredSystem(created.Id).ApiKey.Should().Be(StoredSecret.Hash(result.Key.ApiKey));
        ReadStoredTokens(created.Id).Should().BeEmpty();
        Context.ChangeTracker.Clear();
        var refreshWithOldSession = () => _authService.RefreshAccessTokenAsync(oldSession!.AccessToken, oldSession.RefreshToken);
        await refreshWithOldSession.Should().ThrowAsync<Exception>();
        var (oldKeyToken, oldKeySystem) = await _authService.LoginAsync(created.ApiKey);
        oldKeyToken.Should().BeNull();
        oldKeySystem.Should().BeNull();
        var (newKeyToken, _) = await _authService.LoginAsync(result.Key.ApiKey);
        newKeyToken.Should().NotBeNull();
    }

    [Test]
    public async Task NewKey_WhenGeneratedForOneSystem_LeavesTheSessionsOfOtherSystemsAlone()
    {
        var rotated = (await _management.CreateTokenSystemAsync("Rotated")).Key!;
        var other = (await _management.CreateTokenSystemAsync("Other")).Key!;
        await _authService.LoginAsync(other.ApiKey);
        Context.ChangeTracker.Clear();

        await _management.GenerateNewKeyAsync(rotated.Id);

        ReadStoredTokens(other.Id).Should().ContainSingle();
    }

    [Test]
    public async Task CertificateSystem_WhenAskedForANewKey_IsRefusedAndStaysUntouched()
    {
        var system = new ExternalSystemBuilder(Context).WithCertificateSubject("CN=cert-system").Build();
        system.AuthenticationType = ExternalSystemAuthenticationType.Certificate;
        Context.SaveChanges();

        var result = await _management.GenerateNewKeyAsync(system.Id);

        result.Outcome.Should().Be(ExternalSystemKeyOutcome.CertificateSystem);
        result.Key.Should().BeNull();
    }

    [Test]
    public async Task InactiveSystem_WhenAskedForANewKey_IsRefusedAndKeepsItsKey()
    {
        var created = (await _management.CreateTokenSystemAsync("Soon inactive")).Key!;
        await _management.DeactivateAsync(created.Id);

        var result = await _management.GenerateNewKeyAsync(created.Id);

        result.Outcome.Should().Be(ExternalSystemKeyOutcome.InactiveSystem);
        ReadStoredSystem(created.Id).ApiKey.Should().Be(StoredSecret.Hash(created.ApiKey));
    }

    [Test]
    public async Task UnknownSystem_WhenAskedForANewKey_ReturnsNotFound()
    {
        var result = await _management.GenerateNewKeyAsync(Guid.NewGuid());

        result.Outcome.Should().Be(ExternalSystemKeyOutcome.NotFound);
    }

    [Test]
    public async Task DeactivatedSystem_WhenLoggingInOrRefreshing_IsRefusedAndItsSessionsAreGone()
    {
        var created = (await _management.CreateTokenSystemAsync("Deactivated system")).Key!;
        var (session, _) = await _authService.LoginAsync(created.ApiKey);
        Context.ChangeTracker.Clear();

        var found = await _management.DeactivateAsync(created.Id);

        found.Should().BeTrue();
        ReadStoredSystem(created.Id).IsActive.Should().BeFalse();
        ReadStoredTokens(created.Id).Should().BeEmpty();
        Context.ChangeTracker.Clear();
        var (token, system) = await _authService.LoginAsync(created.ApiKey);
        token.Should().BeNull();
        system.Should().BeNull();
        var refresh = () => _authService.RefreshAccessTokenAsync(session!.AccessToken, session.RefreshToken);
        await refresh.Should().ThrowAsync<Exception>();
    }

    [Test]
    public async Task DeactivatedSystem_WhenDeactivatedAgain_StillSucceeds()
    {
        var created = (await _management.CreateTokenSystemAsync("Deactivated twice")).Key!;
        await _management.DeactivateAsync(created.Id);

        var found = await _management.DeactivateAsync(created.Id);

        found.Should().BeTrue();
    }

    [Test]
    public async Task UnknownSystem_WhenDeactivated_ReturnsFalse()
    {
        var found = await _management.DeactivateAsync(Guid.NewGuid());

        found.Should().BeFalse();
    }
}
