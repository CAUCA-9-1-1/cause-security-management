using System;
using System.Threading.Tasks;
using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Authentication.Exceptions;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Models;
using Microsoft.EntityFrameworkCore;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Repositories
{
    [TestFixture]
    public class ExternalSystemRepositoryTests
    {
        private TestExternalSystemContext context;
        private ExternalSystemRepository<TestExternalSystemUser> repository;

        [SetUp]
        public void SetUp()
        {
            var options = new DbContextOptionsBuilder<TestExternalSystemContext>()
                .UseInMemoryDatabase(Guid.NewGuid().ToString())
                .Options;
            context = new TestExternalSystemContext(options);
            repository = new ExternalSystemRepository<TestExternalSystemUser>(new TestScopedDbContextProvider(context));
        }

        [TearDown]
        public async Task TearDownAsync()
        {
            await context.DisposeAsync();
        }

        [Test]
        public async Task TokenBoundSystem_GetByApiKey_ShouldReturnSystem()
        {
            var apiKey = "some-api-key";
            context.ExternalSystems.Add(new ExternalSystem
            {
                ApiKey = apiKey,
                IsActive = true,
                AuthenticationType = ExternalSystemAuthenticationType.Token
            });
            context.SaveChanges();

            var externalSystem = await repository.GetByApiKeyAsync(apiKey);

            externalSystem.Should().NotBeNull();
        }

        [Test]
        public async Task CertificateBoundSystem_GetByApiKeyWithMatchingApiKey_ShouldReturnNull()
        {
            var apiKey = "some-api-key";
            context.ExternalSystems.Add(new ExternalSystem
            {
                ApiKey = apiKey,
                IsActive = true,
                AuthenticationType = ExternalSystemAuthenticationType.Certificate
            });
            context.SaveChanges();

            var externalSystem = await repository.GetByApiKeyAsync(apiKey);

            externalSystem.Should().BeNull();
        }

        [Test]
        public async Task CertificateBoundSystem_GetByCertificateSubject_ShouldReturnSystem()
        {
            var subject = "CN=some-system";
            context.ExternalSystems.Add(new ExternalSystem
            {
                CertificateSubjectDn = subject,
                IsActive = true,
                AuthenticationType = ExternalSystemAuthenticationType.Certificate
            });
            context.SaveChanges();

            var externalSystem = await repository.GetByCertificateSubjectAsync(subject);

            externalSystem.Should().NotBeNull();
        }

        [Test]
        public async Task TokenBoundSystem_GetByCertificateSubjectWithMatchingSubject_ShouldReturnNull()
        {
            var subject = "CN=some-system";
            context.ExternalSystems.Add(new ExternalSystem
            {
                CertificateSubjectDn = subject,
                IsActive = true,
                AuthenticationType = ExternalSystemAuthenticationType.Token
            });
            context.SaveChanges();

            var externalSystem = await repository.GetByCertificateSubjectAsync(subject);

            externalSystem.Should().BeNull();
        }

        [Test]
        public async Task TwoActiveCertificateBoundSystemsWithSameSubject_GetByCertificateSubject_ShouldThrowDuplicateCertificateSubjectException()
        {
            var subject = "CN=some-system";
            context.ExternalSystems.AddRange(
                new ExternalSystem
                {
                    CertificateSubjectDn = subject,
                    IsActive = true,
                    AuthenticationType = ExternalSystemAuthenticationType.Certificate
                },
                new ExternalSystem
                {
                    CertificateSubjectDn = subject,
                    IsActive = true,
                    AuthenticationType = ExternalSystemAuthenticationType.Certificate
                });
            context.SaveChanges();

            var act = () => repository.GetByCertificateSubjectAsync(subject);

            (await act.Should().ThrowAsync<DuplicateCertificateSubjectException>())
                .Which.CertificateSubjectDn.Should().Be(subject);
        }

        [Test]
        public async Task OneActiveAndOneInactiveCertificateBoundSystemWithSameSubject_GetByCertificateSubject_ShouldReturnActiveSystem()
        {
            var subject = "CN=some-system";
            var activeExternalSystem = new ExternalSystem
            {
                CertificateSubjectDn = subject,
                IsActive = true,
                AuthenticationType = ExternalSystemAuthenticationType.Certificate
            };
            context.ExternalSystems.AddRange(
                activeExternalSystem,
                new ExternalSystem
                {
                    CertificateSubjectDn = subject,
                    IsActive = false,
                    AuthenticationType = ExternalSystemAuthenticationType.Certificate
                });
            context.SaveChanges();

            var externalSystem = await repository.GetByCertificateSubjectAsync(subject);

            externalSystem.Should().Be(activeExternalSystem);
        }

        [Test]
        public async Task CertificateAndTokenBoundSystemsWithSameSubject_GetByCertificateSubject_ShouldReturnCertificateBoundSystem()
        {
            var subject = "CN=some-system";
            var certificateBoundExternalSystem = new ExternalSystem
            {
                CertificateSubjectDn = subject,
                IsActive = true,
                AuthenticationType = ExternalSystemAuthenticationType.Certificate
            };
            context.ExternalSystems.AddRange(
                certificateBoundExternalSystem,
                new ExternalSystem
                {
                    CertificateSubjectDn = subject,
                    IsActive = true,
                    AuthenticationType = ExternalSystemAuthenticationType.Token
                });
            context.SaveChanges();

            var externalSystem = await repository.GetByCertificateSubjectAsync(subject);

            externalSystem.Should().Be(certificateBoundExternalSystem);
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

        private sealed class TestScopedDbContextProvider(TestExternalSystemContext context)
            : IScopedDbContextProvider<TestExternalSystemUser>
        {
            public ISecurityContext<TestExternalSystemUser> GetContext() => context;
        }

        [TestCase(null)]
        [TestCase("")]
        [TestCase("   ")]
        public async Task BlankApiKey_WhenGettingByApiKey_ShouldReturnNullEvenWhenASystemHasAnEmptyApiKey(string blankApiKey)
        {
            context.ExternalSystems.Add(new ExternalSystem
            {
                ApiKey = "",
                IsActive = true,
                AuthenticationType = ExternalSystemAuthenticationType.Token
            });
            context.SaveChanges();

            var externalSystem = await repository.GetByApiKeyAsync(blankApiKey);

            externalSystem.Should().BeNull();
        }

        [Test]
        public async Task TwoActiveTokenBoundSystemsWithSameApiKey_GetByApiKey_ShouldThrowDuplicateApiKeyExceptionNamingTheSystemIds()
        {
            var apiKey = "some-api-key";
            var firstExternalSystem = new ExternalSystem { ApiKey = apiKey, IsActive = true, AuthenticationType = ExternalSystemAuthenticationType.Token };
            var secondExternalSystem = new ExternalSystem { ApiKey = apiKey, IsActive = true, AuthenticationType = ExternalSystemAuthenticationType.Token };
            context.ExternalSystems.AddRange(firstExternalSystem, secondExternalSystem);
            context.SaveChanges();

            var act = () => repository.GetByApiKeyAsync(apiKey);

            var exception = (await act.Should().ThrowAsync<DuplicateApiKeyException>()).Which;
            exception.ExternalSystemIds.Should().BeEquivalentTo([firstExternalSystem.Id, secondExternalSystem.Id]);
            exception.Message.Should().NotContain(apiKey);
        }

        [Test]
        public async Task KeyStoredHashed_GetByApiKeyWithTheClearKey_ShouldReturnSystem()
        {
            var system = new ExternalSystem { ApiKey = StoredSecret.Hash("some-api-key"), IsActive = true };
            context.ExternalSystems.Add(system);
            context.SaveChanges();

            var externalSystem = await repository.GetByApiKeyAsync("some-api-key");

            externalSystem.Should().BeSameAs(system);
        }

        [Test]
        public async Task KeyStoredHashed_GetByApiKeyWithTheStoredValue_ShouldReturnNull()
        {
            var storedKey = StoredSecret.Hash("some-api-key");
            context.ExternalSystems.Add(new ExternalSystem { ApiKey = storedKey, IsActive = true });
            context.SaveChanges();

            var externalSystem = await repository.GetByApiKeyAsync(storedKey);

            externalSystem.Should().BeNull();
        }

        [Test]
        public async Task KeyStoredAsIsWithThePrefix_GetByApiKeyWithTheSameValue_ShouldReturnNull()
        {
            var prefixedKey = StoredSecret.Prefix + "not-really-a-hash";
            context.ExternalSystems.Add(new ExternalSystem { ApiKey = prefixedKey, IsActive = true });
            context.SaveChanges();

            var externalSystem = await repository.GetByApiKeyAsync(prefixedKey);

            externalSystem.Should().BeNull();
        }

        [Test]
        public async Task SystemWithoutAKey_GetByApiKey_ShouldNeverMatchIt()
        {
            context.ExternalSystems.Add(new ExternalSystem { ApiKey = null, IsActive = true });
            context.SaveChanges();

            var externalSystem = await repository.GetByApiKeyAsync("some-api-key");

            externalSystem.Should().BeNull();
        }

        [Test]
        public async Task OneKeyStoredHashedAndOneAsIs_GetByApiKeyWithTheSameKey_ShouldThrowDuplicateApiKeyException()
        {
            context.ExternalSystems.AddRange(
                new ExternalSystem { ApiKey = StoredSecret.Hash("some-api-key"), IsActive = true },
                new ExternalSystem { ApiKey = "some-api-key", IsActive = true });
            context.SaveChanges();

            var act = () => repository.GetByApiKeyAsync("some-api-key");

            await act.Should().ThrowAsync<DuplicateApiKeyException>();
        }

        [Test]
        public async Task KeyDifferingOnlyByCaseOnACaseSensitiveDatabase_GetByApiKey_ShouldReturnNull()
        {
            context.ExternalSystems.Add(new ExternalSystem { ApiKey = "Some-Api-Key", IsActive = true });
            context.SaveChanges();

            var externalSystem = await repository.GetByApiKeyAsync("some-api-key");

            externalSystem.Should().BeNull();
        }

        [Test]
        public async Task SessionRowsStoredHashedAndAsIs_GetCurrentToken_ShouldFindEachByItsClearRefreshToken()
        {
            var systemId = Guid.NewGuid();
            var hashedRow = new ExternalSystemToken { IdExternalSystem = systemId, AccessToken = "a1", RefreshToken = StoredSecret.Hash("refresh-one") };
            var clearRow = new ExternalSystemToken { IdExternalSystem = systemId, AccessToken = "a2", RefreshToken = "refresh-two" };
            context.ExternalSystemTokens.AddRange(hashedRow, clearRow);
            context.SaveChanges();

            (await repository.GetCurrentTokenAsync(systemId, "refresh-one")).Should().BeSameAs(hashedRow);
            (await repository.GetCurrentTokenAsync(systemId, "refresh-two")).Should().BeSameAs(clearRow);
        }

        [Test]
        public async Task SessionRows_GetCurrentTokenWithTheStoredHashOrAnotherSystem_ShouldReturnNull()
        {
            var systemId = Guid.NewGuid();
            var storedRefreshToken = StoredSecret.Hash("refresh-one");
            context.ExternalSystemTokens.Add(new ExternalSystemToken { IdExternalSystem = systemId, AccessToken = "a1", RefreshToken = storedRefreshToken });
            context.SaveChanges();

            (await repository.GetCurrentTokenAsync(systemId, storedRefreshToken)).Should().BeNull();
            (await repository.GetCurrentTokenAsync(Guid.NewGuid(), "refresh-one")).Should().BeNull();
        }

        [Test]
        public async Task OneActiveAndOneInactiveTokenBoundSystemWithSameApiKey_GetByApiKey_ShouldReturnActiveSystem()
        {
            var apiKey = "some-api-key";
            var activeExternalSystem = new ExternalSystem { ApiKey = apiKey, IsActive = true, AuthenticationType = ExternalSystemAuthenticationType.Token };
            context.ExternalSystems.AddRange(
                activeExternalSystem,
                new ExternalSystem { ApiKey = apiKey, IsActive = false, AuthenticationType = ExternalSystemAuthenticationType.Token });
            context.SaveChanges();

            var externalSystem = await repository.GetByApiKeyAsync(apiKey);

            externalSystem.Should().BeSameAs(activeExternalSystem);
        }
    }
}
