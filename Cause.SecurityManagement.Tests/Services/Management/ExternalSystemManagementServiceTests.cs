using System;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Management;
using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Tests.TestHosting;
using Microsoft.EntityFrameworkCore;
using NSubstitute;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Services.Management
{
    [TestFixture]
    public partial class ExternalSystemManagementServiceTests
    {
        private TestExternalSystemContext context;
        private IExternalSystemRepository repository;
        private IStoredSecretFormatPolicy formatPolicy;
        private ICurrentUserService currentUserService;
        private CapturingLogger<ExternalSystemManagementService<TestExternalSystemUser>> logger;
        private Guid callerId;
        private ExternalSystemManagementService<TestExternalSystemUser> service;

        [GeneratedRegex("^[A-Za-z0-9_-]{43}$")]
        private static partial Regex Base64UrlKeyOf32Bytes();

        [SetUp]
        public void SetUp()
        {
            var options = new DbContextOptionsBuilder<TestExternalSystemContext>()
                .UseInMemoryDatabase(Guid.NewGuid().ToString())
                .Options;
            context = new TestExternalSystemContext(options);
            repository = Substitute.For<IExternalSystemRepository>();
            formatPolicy = Substitute.For<IStoredSecretFormatPolicy>();
            formatPolicy.WritesNewFormats.Returns(true);
            callerId = Guid.NewGuid();
            currentUserService = Substitute.For<ICurrentUserService>();
            currentUserService.GetUserId().Returns(callerId);
            currentUserService.GetAuthentifiedUserIdentifier().Returns("keycloak.admin");
            logger = new CapturingLogger<ExternalSystemManagementService<TestExternalSystemUser>>();
            service = new ExternalSystemManagementService<TestExternalSystemUser>(context, repository, formatPolicy, currentUserService, logger);
        }

        [TearDown]
        public async Task TearDownAsync()
        {
            await context.DisposeAsync();
        }

        [Test]
        public async Task Systems_ListAsync_ShouldReturnEverySystemOrderedByNameWithoutTheKey()
        {
            context.ExternalSystems.AddRange(
                new ExternalSystem { Name = "Zeta", ApiKey = "secret-zeta", IsActive = false },
                new ExternalSystem { Name = "Alpha", CertificateSubjectDn = "CN=alpha", AuthenticationType = ExternalSystemAuthenticationType.Certificate });
            await context.SaveChangesAsync();

            var systems = await service.ListAsync();

            systems.Select(system => system.Name).Should().Equal("Alpha", "Zeta");
            systems[0].AuthenticationType.Should().Be(ExternalSystemAuthenticationType.Certificate);
            systems[0].CertificateSubjectDn.Should().Be("CN=alpha");
            systems[0].IsActive.Should().BeTrue();
            systems[1].IsActive.Should().BeFalse();
            systems.Should().NotContain(system => system.ToString().Contains("secret-zeta"));
        }

        [Test]
        public async Task PolicyWritingNewFormats_CreateTokenSystemAsync_ShouldStoreTheHashAndReturnTheClearKey()
        {
            var created = (await service.CreateTokenSystemAsync("  Billing  ")).Key!;

            created.ApiKey.Should().MatchRegex(Base64UrlKeyOf32Bytes().ToString());
            created.Name.Should().Be("Billing");
            var stored = await context.ExternalSystems.AsNoTracking().SingleAsync(system => system.Id == created.Id);
            stored.ApiKey.Should().Be(StoredSecret.Hash(created.ApiKey));
            stored.Name.Should().Be("Billing");
            stored.IsActive.Should().BeTrue();
            stored.AuthenticationType.Should().Be(ExternalSystemAuthenticationType.Token);
        }

        [Test]
        public async Task PolicyNotWritingNewFormats_CreateTokenSystemAsync_ShouldStoreTheKeyAsIs()
        {
            formatPolicy.WritesNewFormats.Returns(false);

            var created = (await service.CreateTokenSystemAsync("Billing")).Key!;

            var stored = await context.ExternalSystems.AsNoTracking().SingleAsync(system => system.Id == created.Id);
            stored.ApiKey.Should().Be(created.ApiKey);
        }

        [Test]
        public async Task Twice_CreateTokenSystemAsync_ShouldGenerateDifferentKeys()
        {
            var first = (await service.CreateTokenSystemAsync("One")).Key!;
            var second = (await service.CreateTokenSystemAsync("Two")).Key!;

            first.ApiKey.Should().NotBe(second.ApiKey);
        }

        [TestCase("Billing")]
        [TestCase("  billing ")]
        [TestCase("BILLING")]
        public async Task NameAlreadyUsed_CreateTokenSystemAsync_ShouldReturnNameAlreadyUsedAndStoreNothing(string name)
        {
            await AddSystemAsync(name: "Billing");

            var result = await service.CreateTokenSystemAsync(name);

            result.Outcome.Should().Be(ExternalSystemKeyOutcome.NameAlreadyUsed);
            result.Key.Should().BeNull();
            (await context.ExternalSystems.CountAsync()).Should().Be(1);
            logger.Informations.Should().BeEmpty();
        }

        [Test]
        public async Task NameUsedByAnInactiveSystem_CreateTokenSystemAsync_ShouldStillBeRefused()
        {
            await AddSystemAsync(name: "Billing", isActive: false);

            var result = await service.CreateTokenSystemAsync("Billing");

            result.Outcome.Should().Be(ExternalSystemKeyOutcome.NameAlreadyUsed);
        }

        [Test]
        public async Task NewKeyAndDeactivation_WhenTheRequestIsCancelled_ShouldStillEndTheSessionsWithoutTheRequestToken()
        {
            var system = await AddSystemAsync(apiKey: "key");
            using var requestAborted = new CancellationTokenSource();

            await service.GenerateNewKeyAsync(system.Id, requestAborted.Token);
            await service.DeactivateAsync(system.Id, requestAborted.Token);

            await repository.Received(2).RemoveAllTokensAsync(system.Id, CancellationToken.None);
        }

        [TestCase(null)]
        [TestCase("   ")]
        public async Task BlankName_CreateTokenSystemAsync_ShouldThrowAndStoreNothing(string name)
        {
            var act = () => service.CreateTokenSystemAsync(name);

            await act.Should().ThrowAsync<ArgumentException>();
            (await context.ExternalSystems.CountAsync()).Should().Be(0);
        }

        [Test]
        public async Task TokenSystem_GenerateNewKeyAsync_ShouldReplaceTheKeyAndEndTheSessions()
        {
            var system = await AddSystemAsync(apiKey: StoredSecret.Hash("old-key"));

            var result = await service.GenerateNewKeyAsync(system.Id);

            result.Outcome.Should().Be(ExternalSystemKeyOutcome.Generated);
            result.Key.Id.Should().Be(system.Id);
            result.Key.ApiKey.Should().MatchRegex(Base64UrlKeyOf32Bytes().ToString());
            var stored = await context.ExternalSystems.AsNoTracking().SingleAsync(candidate => candidate.Id == system.Id);
            stored.ApiKey.Should().Be(StoredSecret.Hash(result.Key.ApiKey));
            await repository.Received(1).RemoveAllTokensAsync(system.Id, Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task PolicyNotWritingNewFormats_GenerateNewKeyAsync_ShouldStoreTheNewKeyAsIs()
        {
            formatPolicy.WritesNewFormats.Returns(false);
            var system = await AddSystemAsync(apiKey: "old-key");

            var result = await service.GenerateNewKeyAsync(system.Id);

            var stored = await context.ExternalSystems.AsNoTracking().SingleAsync(candidate => candidate.Id == system.Id);
            stored.ApiKey.Should().Be(result.Key.ApiKey);
        }

        [Test]
        public async Task UnknownSystem_GenerateNewKeyAsync_ShouldReturnNotFoundAndEndNoSession()
        {
            var result = await service.GenerateNewKeyAsync(Guid.NewGuid());

            result.Outcome.Should().Be(ExternalSystemKeyOutcome.NotFound);
            result.Key.Should().BeNull();
            await repository.DidNotReceive().RemoveAllTokensAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task CertificateSystem_GenerateNewKeyAsync_ShouldReturnCertificateSystemAndChangeNothing()
        {
            var system = await AddSystemAsync(authenticationType: ExternalSystemAuthenticationType.Certificate, apiKey: null);

            var result = await service.GenerateNewKeyAsync(system.Id);

            result.Outcome.Should().Be(ExternalSystemKeyOutcome.CertificateSystem);
            result.Key.Should().BeNull();
            (await context.ExternalSystems.AsNoTracking().SingleAsync()).ApiKey.Should().BeNull();
            await repository.DidNotReceive().RemoveAllTokensAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task InactiveSystem_GenerateNewKeyAsync_ShouldReturnInactiveSystemAndChangeNothing()
        {
            var system = await AddSystemAsync(apiKey: "old-key", isActive: false);

            var result = await service.GenerateNewKeyAsync(system.Id);

            result.Outcome.Should().Be(ExternalSystemKeyOutcome.InactiveSystem);
            result.Key.Should().BeNull();
            (await context.ExternalSystems.AsNoTracking().SingleAsync()).ApiKey.Should().Be("old-key");
            await repository.DidNotReceive().RemoveAllTokensAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task ActiveSystem_DeactivateAsync_ShouldDeactivateItAndEndTheSessions()
        {
            var system = await AddSystemAsync(apiKey: "key");

            var found = await service.DeactivateAsync(system.Id);

            found.Should().BeTrue();
            (await context.ExternalSystems.AsNoTracking().SingleAsync()).IsActive.Should().BeFalse();
            await repository.Received(1).RemoveAllTokensAsync(system.Id, Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task InactiveSystem_DeactivateAsync_ShouldSucceedAgainAndEndTheSessions()
        {
            var system = await AddSystemAsync(apiKey: "key", isActive: false);

            var found = await service.DeactivateAsync(system.Id);

            found.Should().BeTrue();
            (await context.ExternalSystems.AsNoTracking().SingleAsync()).IsActive.Should().BeFalse();
            await repository.Received(1).RemoveAllTokensAsync(system.Id, Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task CertificateSystem_DeactivateAsync_ShouldDeactivateIt()
        {
            var system = await AddSystemAsync(authenticationType: ExternalSystemAuthenticationType.Certificate, apiKey: null);

            var found = await service.DeactivateAsync(system.Id);

            found.Should().BeTrue();
            (await context.ExternalSystems.AsNoTracking().SingleAsync()).IsActive.Should().BeFalse();
        }

        [Test]
        public async Task UnknownSystem_DeactivateAsync_ShouldReturnFalseAndEndNoSession()
        {
            var found = await service.DeactivateAsync(Guid.NewGuid());

            found.Should().BeFalse();
            await repository.DidNotReceive().RemoveAllTokensAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task EveryAction_ShouldLogTheCallerAndTheSystemAndNeverAKey()
        {
            var created = (await service.CreateTokenSystemAsync("Billing")).Key!;
            var regenerated = await service.GenerateNewKeyAsync(created.Id);
            await service.DeactivateAsync(created.Id);
            await service.ListAsync();

            logger.Informations.Should().HaveCount(4);
            logger.Informations.Should().OnlyContain(message => message.Contains(callerId.ToString()) && message.Contains("keycloak.admin"));
            logger.Informations.Take(3).Should().OnlyContain(message => message.Contains(created.Id.ToString()));
            logger.Informations.Should().NotContain(message => message.Contains(created.ApiKey) || message.Contains(regenerated.Key.ApiKey)
                ||message.Contains(StoredSecret.Hash(created.ApiKey)) || message.Contains(StoredSecret.Hash(regenerated.Key.ApiKey)));
        }

        private async Task<ExternalSystem> AddSystemAsync(
            ExternalSystemAuthenticationType authenticationType = ExternalSystemAuthenticationType.Token,
            string apiKey = "key",
            bool isActive = true,
            string name = "System")
        {
            var system = new ExternalSystem { Name = name, ApiKey = apiKey, AuthenticationType = authenticationType, IsActive = isActive };
            context.ExternalSystems.Add(system);
            await context.SaveChangesAsync();
            context.ChangeTracker.Clear();
            return system;
        }

        private sealed class TestExternalSystemUser : User { }

        private sealed class TestExternalSystemContext(DbContextOptions<TestExternalSystemContext> options)
            : BaseSecurityContext<TestExternalSystemUser>(options)
        {
            protected override void OnModelCreating(ModelBuilder modelBuilder)
            {
                AddSecurityManagementMappings(modelBuilder);
            }
        }
    }
}
