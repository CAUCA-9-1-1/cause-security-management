using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using System.Threading;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Core;

using Cause.SecurityManagement.Core.Repositories;

using Cause.SecurityManagement.Core.Services;

using AwesomeAssertions;

using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Cause.SecurityManagement.Core.Authentication.Exceptions;
using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Models.Configuration;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Services
{
    [TestFixture]
    public class ExternalSystemAuthenticationServiceTests
    {
        private IExternalSystemRepository repository;
        private ITokenReader reader;
        private ITokenGenerator generator;
        private IStoredSecretFormatPolicy formatPolicy;
        private SecurityConfiguration configuration;
        private ExternalSystemAuthenticationService service;

        [SetUp]
        public void SetUpTest()
        {
            repository = Substitute.For<IExternalSystemRepository>();
            reader = Substitute.For<ITokenReader>();
            generator = Substitute.For<ITokenGenerator>();
            formatPolicy = Substitute.For<IStoredSecretFormatPolicy>();
            formatPolicy.WritesNewFormats.Returns(false);
            repository.ApiKeyStillMatchesAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(true);
            configuration = new SecurityConfiguration { RefreshTokenCanExpire = true, Issuer = "test-issuer" };
            service = new ExternalSystemAuthenticationService(repository, reader, generator, formatPolicy, Options.Create(configuration));
        }

        [Test]
        public async Task SomeUnknownApi_WhenLoggingIn_ShouldNotBeSuccessful()
        {
            var someUnknownApikey = "asdlkfj";
            repository.GetByApiKeyAsync(Arg.Is(someUnknownApikey), Arg.Any<CancellationToken>()).Returns((ExternalSystem)null);

            var (token, system) = await service.LoginAsync(someUnknownApikey);

            token.Should().BeNull();
            system.Should().BeNull();
            await repository.DidNotReceive().AddTokenAsync(Arg.Any<ExternalSystemToken>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task SomeRecognizedApi_WhenLoggingIn_ShouldReturnCredentials()
        {
            var someRefreshToken = "asdfa";
            var someAccessToken = "lkjlkj";
            var someKnownApikey = "asdlkfj";
            var someExternalSystem = new ExternalSystem { Name = "asdf", AuthenticationType = ExternalSystemAuthenticationType.Token };
            repository.GetByApiKeyAsync(Arg.Is(someKnownApikey), Arg.Any<CancellationToken>()).Returns(someExternalSystem);
            generator.GenerateAccessToken(Arg.Is(someExternalSystem.Id.ToString()), Arg.Is(someExternalSystem.Name), Arg.Is(SecurityRoles.ExternalSystem)).Returns(someAccessToken);
            generator.GenerateRefreshToken().Returns(someRefreshToken);

            var (token, system) = await service.LoginAsync(someKnownApikey);

            token.Should().NotBeNull();
            token.AccessToken.Should().Be(someAccessToken);
            token.RefreshToken.Should().Be(someRefreshToken);
            token.IdExternalSystem.Should().Be(someExternalSystem.Id);
            system.Should().Be(someExternalSystem);
            await repository.Received(1).AddTokenAsync(Arg.Is<ExternalSystemToken>(systemToken => systemToken.IdExternalSystem == someExternalSystem.Id && systemToken.AccessToken == someAccessToken && systemToken.RefreshToken == someRefreshToken), Arg.Any<CancellationToken>());
        }

        [TestCase(null)]
        [TestCase("")]
        [TestCase("   ")]
        public async Task BlankApiKey_WhenLoggingIn_ShouldNotBeSuccessfulWithoutQueryingTheRepository(string blankApiKey)
        {
            var (token, system) = await service.LoginAsync(blankApiKey);

            token.Should().BeNull();
            system.Should().BeNull();
            await repository.DidNotReceive().GetByApiKeyAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
            await repository.DidNotReceive().AddTokenAsync(Arg.Any<ExternalSystemToken>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task SeveralSystemsSharingTheApiKey_WhenLoggingIn_ShouldRethrowAndLogAnErrorNamingTheSystemIdsWithoutTheKey()
        {
            var sharedApiKey = "shared-api-key-that-must-stay-private";
            var firstSystemId = Guid.NewGuid();
            var secondSystemId = Guid.NewGuid();
            var duplicate = new DuplicateApiKeyException([firstSystemId, secondSystemId]);
            var logger = new CapturingLogger<ExternalSystemAuthenticationService>();
            var serviceWithLogger = new ExternalSystemAuthenticationService(repository, reader, generator, formatPolicy, Options.Create(configuration), logger);
            repository.GetByApiKeyAsync(sharedApiKey, Arg.Any<CancellationToken>()).ThrowsAsync(duplicate);

            var act = () => serviceWithLogger.LoginAsync(sharedApiKey);

            (await act.Should().ThrowAsync<DuplicateApiKeyException>()).Which.Should().BeSameAs(duplicate);
            await repository.DidNotReceive().AddTokenAsync(Arg.Any<ExternalSystemToken>(), Arg.Any<CancellationToken>());
            logger.Errors.Should().ContainSingle().Which.Exception.Should().BeSameAs(duplicate);
            logger.Errors[0].Message.Should().Contain(firstSystemId.ToString()).And.Contain(secondSystemId.ToString());
            logger.Errors[0].Message.Should().NotContain(sharedApiKey);
            logger.Errors[0].Fields.Should().ContainKey("ExternalSystemIds")
                .WhoseValue.ToString().Should().Contain(firstSystemId.ToString()).And.Contain(secondSystemId.ToString());
        }

        [Test]
        public async Task UnknownOrInactiveSystem_WhenRefreshingAccessToken_ShouldThrowInvalidTokenUserException()
        {
            var systemId = Guid.NewGuid();
            reader.GetSidFromExpiredToken("access").Returns(systemId.ToString());
            repository.GetCurrentTokenAsync(systemId, "refresh", Arg.Any<CancellationToken>()).Returns(new ExternalSystemToken { RefreshToken = "refresh", IdExternalSystem = systemId });
            repository.GetByIdAsync(systemId, Arg.Any<CancellationToken>()).Returns((ExternalSystem)null);

            var act = () => service.RefreshAccessTokenAsync("access", "refresh");

            (await act.Should().ThrowAsync<InvalidTokenUserException>()).Which.UserId.Should().Be(systemId.ToString());
            await repository.DidNotReceive().SaveChangesAsync(Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task PolicyWritingNewFormats_WhenLoggingIn_ShouldStoreHashedTokensAndReturnTheClearOnes()
        {
            formatPolicy.WritesNewFormats.Returns(true);
            var someExternalSystem = new ExternalSystem { Name = "asdf", ApiKey = StoredSecret.Hash("known-key") };
            repository.GetByApiKeyAsync("known-key", Arg.Any<CancellationToken>()).Returns(someExternalSystem);
            generator.GenerateAccessToken(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string>()).Returns("clear-access");
            generator.GenerateRefreshToken().Returns("clear-refresh");

            var (token, _) = await service.LoginAsync("known-key");

            token.AccessToken.Should().Be("clear-access");
            token.RefreshToken.Should().Be("clear-refresh");
            await repository.Received(1).AddTokenAsync(
                Arg.Is<ExternalSystemToken>(stored => stored != token
                    && stored.AccessToken == StoredSecret.Hash("clear-access")
                    && stored.RefreshToken == StoredSecret.Hash("clear-refresh")),
                Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task PolicyNotWritingNewFormats_WhenLoggingIn_ShouldStoreTheTokensAsIsAndLeaveTheKeyAlone()
        {
            var someExternalSystem = new ExternalSystem { Name = "asdf", ApiKey = "known-key" };
            repository.GetByApiKeyAsync("known-key", Arg.Any<CancellationToken>()).Returns(someExternalSystem);
            generator.GenerateAccessToken(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string>()).Returns("clear-access");
            generator.GenerateRefreshToken().Returns("clear-refresh");

            await service.LoginAsync("known-key");

            someExternalSystem.ApiKey.Should().Be("known-key");
            await repository.Received(1).AddTokenAsync(
                Arg.Is<ExternalSystemToken>(stored => stored.AccessToken == "clear-access" && stored.RefreshToken == "clear-refresh"),
                Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task KeyStoredAsIs_WhenLoggingInWithAPolicyWritingNewFormats_ShouldReplaceItByItsHashConditionallyBeforeSavingTheSession()
        {
            formatPolicy.WritesNewFormats.Returns(true);
            var someExternalSystem = new ExternalSystem { Name = "asdf", ApiKey = "known-key" };
            repository.GetByApiKeyAsync("known-key", Arg.Any<CancellationToken>()).Returns(someExternalSystem);

            await service.LoginAsync("known-key");

            Received.InOrder(() =>
            {
                repository.UpdateApiKeyAsync(someExternalSystem.Id, "known-key", StoredSecret.Hash("known-key"), Arg.Any<CancellationToken>());
                repository.AddTokenAsync(Arg.Any<ExternalSystemToken>(), Arg.Any<CancellationToken>());
            });
            someExternalSystem.ApiKey.Should().Be("known-key");
        }

        [Test]
        public async Task KeyChangedBetweenTheLookupAndTheSave_WhenLoggingIn_ShouldFailAndDeleteTheNewSessionRow()
        {
            var someExternalSystem = new ExternalSystem { Name = "asdf", ApiKey = "known-key" };
            repository.GetByApiKeyAsync("known-key", Arg.Any<CancellationToken>()).Returns(someExternalSystem);
            repository.ApiKeyStillMatchesAsync(someExternalSystem.Id, "known-key", Arg.Any<CancellationToken>()).Returns(false);
            ExternalSystemToken addedRow = null;
            repository.AddTokenAsync(Arg.Do<ExternalSystemToken>(row => addedRow = row), Arg.Any<CancellationToken>()).Returns(Task.CompletedTask);

            var (token, system) = await service.LoginAsync("known-key", new CancellationTokenSource().Token);

            token.Should().BeNull();
            system.Should().BeNull();
            addedRow.Should().NotBeNull();
            await repository.Received(1).RemoveTokenAsync(addedRow.Id, CancellationToken.None);
        }

        [Test]
        public async Task KeyStillMatching_WhenLoggingIn_ShouldKeepTheSessionRow()
        {
            var someExternalSystem = new ExternalSystem { Name = "asdf", ApiKey = "known-key" };
            repository.GetByApiKeyAsync("known-key", Arg.Any<CancellationToken>()).Returns(someExternalSystem);

            await service.LoginAsync("known-key");

            await repository.DidNotReceive().RemoveTokenAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task KeyReplacedInTheMeantime_WhenLoggingIn_ShouldStillLogIn()
        {
            formatPolicy.WritesNewFormats.Returns(true);
            var someExternalSystem = new ExternalSystem { Name = "asdf", ApiKey = "known-key" };
            repository.GetByApiKeyAsync("known-key", Arg.Any<CancellationToken>()).Returns(someExternalSystem);
            repository.UpdateApiKeyAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(false);

            var (token, system) = await service.LoginAsync("known-key");

            token.Should().NotBeNull();
            system.Should().BeSameAs(someExternalSystem);
        }

        [Test]
        public async Task KeyAlreadyHashed_WhenLoggingIn_ShouldNotChangeIt()
        {
            formatPolicy.WritesNewFormats.Returns(true);
            var storedKey = StoredSecret.Hash("known-key");
            var someExternalSystem = new ExternalSystem { Name = "asdf", ApiKey = storedKey };
            repository.GetByApiKeyAsync("known-key", Arg.Any<CancellationToken>()).Returns(someExternalSystem);

            await service.LoginAsync("known-key");

            someExternalSystem.ApiKey.Should().Be(storedKey);
            await repository.DidNotReceive().UpdateApiKeyAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
        }

        [TestCase(true, 1)]
        [TestCase(false, 0)]
        public async Task SuccessfulLogin_WhenRefreshTokensCanOrCannotExpire_ShouldPurgeExpiredRowsOnlyWhenTheyCanExpire(bool refreshTokenCanExpire, int expectedPurges)
        {
            configuration.RefreshTokenCanExpire = refreshTokenCanExpire;
            var someExternalSystem = new ExternalSystem { Name = "asdf" };
            repository.GetByApiKeyAsync("known-key", Arg.Any<CancellationToken>()).Returns(someExternalSystem);
            var before = DateTime.Now;

            await service.LoginAsync("known-key");

            await repository.Received(expectedPurges).RemoveExpiredTokensAsync(
                someExternalSystem.Id,
                "test-issuer",
                Arg.Is<DateTime>(now => now >= before && now <= DateTime.Now),
                Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task UnknownKey_WhenLoggingIn_ShouldNotPurgeAnything()
        {
            repository.GetByApiKeyAsync("unknown", Arg.Any<CancellationToken>()).Returns((ExternalSystem)null);

            await service.LoginAsync("unknown");

            await repository.DidNotReceive().RemoveExpiredTokensAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<DateTime>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task SessionStoredAsIs_WhenRefreshingWithAPolicyWritingNewFormats_ShouldConvertTheRowInTheSameSave()
        {
            formatPolicy.WritesNewFormats.Returns(true);
            var systemId = Guid.NewGuid();
            var row = new ExternalSystemToken { IdExternalSystem = systemId, AccessToken = "old-access", RefreshToken = "clear-refresh" };
            reader.GetSidFromExpiredToken("old-access").Returns(systemId.ToString());
            repository.GetCurrentTokenAsync(systemId, "clear-refresh", Arg.Any<CancellationToken>()).Returns(row);
            repository.GetByIdAsync(systemId, Arg.Any<CancellationToken>()).Returns(new ExternalSystem { Id = systemId, Name = "asdf" });
            generator.GenerateAccessToken(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string>()).Returns("new-access");

            var newAccessToken = await service.RefreshAccessTokenAsync("old-access", "clear-refresh");

            newAccessToken.Should().Be("new-access");
            row.AccessToken.Should().Be(StoredSecret.Hash("new-access"));
            row.RefreshToken.Should().Be(StoredSecret.Hash("clear-refresh"));
            await repository.Received(1).SaveChangesAsync(Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task SessionStoredAsIs_WhenRefreshingBeforeTheUpgradeDate_ShouldKeepTheRowAsIs()
        {
            var systemId = Guid.NewGuid();
            var row = new ExternalSystemToken { IdExternalSystem = systemId, AccessToken = "old-access", RefreshToken = "clear-refresh" };
            reader.GetSidFromExpiredToken("old-access").Returns(systemId.ToString());
            repository.GetCurrentTokenAsync(systemId, "clear-refresh", Arg.Any<CancellationToken>()).Returns(row);
            repository.GetByIdAsync(systemId, Arg.Any<CancellationToken>()).Returns(new ExternalSystem { Id = systemId, Name = "asdf" });
            generator.GenerateAccessToken(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string>()).Returns("new-access");

            await service.RefreshAccessTokenAsync("old-access", "clear-refresh");

            row.AccessToken.Should().Be("new-access");
            row.RefreshToken.Should().Be("clear-refresh");
        }

        [Test]
        public async Task SessionDeletedBeforeTheSave_WhenRefreshing_ShouldBeRefusedAsAnInvalidSession()
        {
            var systemId = Guid.NewGuid();
            var row = new ExternalSystemToken { IdExternalSystem = systemId, AccessToken = "old-access", RefreshToken = "clear-refresh" };
            reader.GetSidFromExpiredToken("old-access").Returns(systemId.ToString());
            repository.GetCurrentTokenAsync(systemId, "clear-refresh", Arg.Any<CancellationToken>()).Returns(row);
            repository.GetByIdAsync(systemId, Arg.Any<CancellationToken>()).Returns(new ExternalSystem { Id = systemId, Name = "asdf" });
            repository.SaveChangesAsync(Arg.Any<CancellationToken>()).ThrowsAsync(new DbUpdateConcurrencyException("The row was deleted."));

            var act = () => service.RefreshAccessTokenAsync("old-access", "clear-refresh");

            (await act.Should().ThrowAsync<InvalidTokenUserException>())
                .WithInnerException<DbUpdateConcurrencyException>();
        }

        [Test]
        public async Task KeyReplacementFailing_WhenLoggingIn_ShouldLogAWarningWithTheSystemIdAndStillLogIn()
        {
            formatPolicy.WritesNewFormats.Returns(true);
            var logger = new TestHosting.CapturingLogger<ExternalSystemAuthenticationService>();
            var serviceWithLogger = new ExternalSystemAuthenticationService(repository, reader, generator, formatPolicy, Options.Create(configuration), logger);
            var someExternalSystem = new ExternalSystem { Name = "asdf", ApiKey = "known-key" };
            repository.GetByApiKeyAsync("known-key", Arg.Any<CancellationToken>()).Returns(someExternalSystem);
            repository.UpdateApiKeyAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
                .ThrowsAsync(new InvalidOperationException("The database refused the update."));

            var (token, system) = await serviceWithLogger.LoginAsync("known-key");

            token.Should().NotBeNull();
            system.Should().BeSameAs(someExternalSystem);
            logger.Warnings.Should().ContainSingle()
                .Which.Should().Contain(someExternalSystem.Id.ToString()).And.NotContain("known-key");
        }

        [Test]
        public async Task KeyReplacementCancelled_WhenLoggingIn_ShouldRethrowTheCancellation()
        {
            formatPolicy.WritesNewFormats.Returns(true);
            var someExternalSystem = new ExternalSystem { Name = "asdf", ApiKey = "known-key" };
            repository.GetByApiKeyAsync("known-key", Arg.Any<CancellationToken>()).Returns(someExternalSystem);
            repository.UpdateApiKeyAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
                .ThrowsAsync(new OperationCanceledException());

            var act = () => service.LoginAsync("known-key");

            await act.Should().ThrowAsync<OperationCanceledException>();
            await repository.DidNotReceive().AddTokenAsync(Arg.Any<ExternalSystemToken>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task SuccessfulLogin_WhenStoringTheSession_ShouldWriteTheConfiguredIssuerOnTheRow()
        {
            var someExternalSystem = new ExternalSystem { Name = "asdf", ApiKey = "known-key" };
            repository.GetByApiKeyAsync("known-key", Arg.Any<CancellationToken>()).Returns(someExternalSystem);

            var (token, _) = await service.LoginAsync("known-key");

            token.ForIssuer.Should().Be("test-issuer");
            await repository.Received(1).AddTokenAsync(Arg.Is<ExternalSystemToken>(stored => stored.ForIssuer == "test-issuer"), Arg.Any<CancellationToken>());
        }

        private sealed class CapturingLogger<T> : ILogger<T>
        {
            public List<CapturedLogEntry> Errors { get; } = [];

            public IDisposable BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception exception, Func<TState, Exception, string> formatter)
            {
                if (logLevel != LogLevel.Error)
                    return;

                var fields = new Dictionary<string, object>();
                if (state is IEnumerable<KeyValuePair<string, object>> structuredState)
                {
                    foreach (var (key, value) in structuredState)
                        fields[key] = value;
                }

                Errors.Add(new CapturedLogEntry(formatter(state, exception), exception, fields));
            }
        }

        private sealed record CapturedLogEntry(string Message, Exception Exception, IReadOnlyDictionary<string, object> Fields);
    }
}