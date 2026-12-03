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
using Microsoft.Extensions.Logging;

using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Services
{
    [TestFixture]
    public class ExternalSystemAuthenticationServiceTests
    {
        private IExternalSystemRepository repository;
        private ITokenReader reader;
        private ITokenGenerator generator;
        private ExternalSystemAuthenticationService service;

        [SetUp]
        public void SetUpTest()
        {
            repository = Substitute.For<IExternalSystemRepository>();
            reader = Substitute.For<ITokenReader>();
            generator = Substitute.For<ITokenGenerator>();
            service = new ExternalSystemAuthenticationService(repository, reader, generator);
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
            var serviceWithLogger = new ExternalSystemAuthenticationService(repository, reader, generator, logger);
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