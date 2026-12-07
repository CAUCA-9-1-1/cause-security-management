using AwesomeAssertions;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Integration.Tests.Infrastructure;
using Cause.SecurityManagement.Integration.Tests.TestData;
using Cause.SecurityManagement.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using NUnit.Framework;

namespace Cause.SecurityManagement.Integration.Tests.Authentication;

/// <summary>
/// Plays a management call that lands between the lookup of a login and the save of its session row.
/// </summary>
[TestFixture]
public class ExternalSystemLoginRaceTests : IntegrationTestBase
{
    protected override void ConfigureServices(IServiceCollection services)
    {
        base.ConfigureServices(services);
        services.AddScoped<RacingExternalSystemRepository>(provider => new RacingExternalSystemRepository(
            ActivatorUtilities.CreateInstance<ExternalSystemRepository<TestUser>>(provider)));
        services.AddScoped<IExternalSystemRepository>(provider => provider.GetRequiredService<RacingExternalSystemRepository>());
    }

    private static List<ExternalSystemToken> ReadStoredTokens(Guid systemId)
    {
        using var verificationContext = DatabaseFixture.CreateContext();
        return verificationContext.ExternalSystemTokens.AsNoTracking().Where(token => token.IdExternalSystem == systemId).ToList();
    }

    [Test]
    public async Task KeyReplacedAfterTheSessionRowWasSaved_WhenLoggingIn_FailsLikeAnUnknownKeyAndLeavesNoSession()
    {
        var builder = new ExternalSystemBuilder(Context);
        var system = builder.Build();
        var racing = Resolve<RacingExternalSystemRepository>();
        racing.AfterTokenAdded = () =>
        {
            using var otherContext = DatabaseFixture.CreateContext();
            otherContext.ExternalSystems.Where(candidate => candidate.Id == system.Id)
                .ExecuteUpdate(setters => setters.SetProperty(candidate => candidate.ApiKey, StoredSecret.Hash("the-new-key")));
        };

        var (token, foundSystem) = await Resolve<IExternalSystemAuthenticationService>().LoginAsync(builder.ApiKey);

        token.Should().BeNull();
        foundSystem.Should().BeNull();
        ReadStoredTokens(system.Id).Should().BeEmpty();
    }

    [Test]
    public async Task SystemDeactivatedAfterTheSessionRowWasSaved_WhenLoggingIn_FailsAndLeavesNoSession()
    {
        var builder = new ExternalSystemBuilder(Context);
        var system = builder.Build();
        var racing = Resolve<RacingExternalSystemRepository>();
        racing.AfterTokenAdded = () =>
        {
            using var otherContext = DatabaseFixture.CreateContext();
            otherContext.ExternalSystems.Where(candidate => candidate.Id == system.Id)
                .ExecuteUpdate(setters => setters.SetProperty(candidate => candidate.IsActive, false));
        };

        var (token, _) = await Resolve<IExternalSystemAuthenticationService>().LoginAsync(builder.ApiKey);

        token.Should().BeNull();
        ReadStoredTokens(system.Id).Should().BeEmpty();
    }

    [Test]
    public async Task NothingChangedAfterTheSessionRowWasSaved_WhenLoggingIn_KeepsTheSession()
    {
        var builder = new ExternalSystemBuilder(Context);
        var system = builder.Build();

        var (token, _) = await Resolve<IExternalSystemAuthenticationService>().LoginAsync(builder.ApiKey);

        token.Should().NotBeNull();
        ReadStoredTokens(system.Id).Should().ContainSingle();
    }

    public sealed class RacingExternalSystemRepository(IExternalSystemRepository inner) : IExternalSystemRepository
    {
        public Action? AfterTokenAdded { get; set; }

        public async Task AddTokenAsync(ExternalSystemToken token, CancellationToken cancellationToken = default)
        {
            await inner.AddTokenAsync(token, cancellationToken);
            AfterTokenAdded?.Invoke();
        }

        public Task<ExternalSystem> GetByIdAsync(Guid idExternalSystem, CancellationToken cancellationToken = default) => inner.GetByIdAsync(idExternalSystem, cancellationToken);

        public Task<ExternalSystem> GetByApiKeyAsync(string apiKey, CancellationToken cancellationToken = default) => inner.GetByApiKeyAsync(apiKey, cancellationToken);

        public Task<ExternalSystem> GetByCertificateSubjectAsync(string certificateSubject, CancellationToken cancellationToken = default) => inner.GetByCertificateSubjectAsync(certificateSubject, cancellationToken);

        public Task<ExternalSystemToken> GetCurrentTokenAsync(Guid idExternalSystem, string refreshToken, CancellationToken cancellationToken = default) => inner.GetCurrentTokenAsync(idExternalSystem, refreshToken, cancellationToken);

        public Task RemoveExpiredTokensAsync(Guid idExternalSystem, string issuer, DateTime now, CancellationToken cancellationToken = default) => inner.RemoveExpiredTokensAsync(idExternalSystem, issuer, now, cancellationToken);

        public Task RemoveAllTokensAsync(Guid idExternalSystem, CancellationToken cancellationToken = default) => inner.RemoveAllTokensAsync(idExternalSystem, cancellationToken);

        public Task<bool> ApiKeyStillMatchesAsync(Guid idExternalSystem, string presentedApiKey, CancellationToken cancellationToken = default) => inner.ApiKeyStillMatchesAsync(idExternalSystem, presentedApiKey, cancellationToken);

        public Task RemoveTokenAsync(Guid idExternalSystemToken, CancellationToken cancellationToken = default) => inner.RemoveTokenAsync(idExternalSystemToken, cancellationToken);

        public Task<bool> UpdateApiKeyAsync(Guid idExternalSystem, string currentStoredKey, string newStoredKey, CancellationToken cancellationToken = default) => inner.UpdateApiKeyAsync(idExternalSystem, currentStoredKey, newStoredKey, cancellationToken);

        public Task SaveChangesAsync(CancellationToken cancellationToken = default) => inner.SaveChangesAsync(cancellationToken);
    }
}
