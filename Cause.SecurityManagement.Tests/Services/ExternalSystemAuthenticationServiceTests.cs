using System;
using System.Collections.Generic;
using System.Threading.Tasks;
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
        public void SomeUnknownApi_WhenLoggingIn_ShouldNotBeSuccessful()
        {
            var someUnknownApikey = "asdlkfj";
            repository.GetByApiKey(Arg.Is(someUnknownApikey)).Returns((ExternalSystem)null);

            var (token, system) = service.Login(someUnknownApikey);

            token.Should().BeNull();
            system.Should().BeNull();
            repository.DidNotReceive().AddToken(Arg.Any<ExternalSystemToken>());
        }

        [Test]
        public void SomeRecognizedApi_WhenLoggingIn_ShouldReturnCredentials()
        {
            var someRefreshToken = "asdfa";
            var someAccessToken = "lkjlkj";
            var someKnownApikey = "asdlkfj";
            var someExternalSystem = new ExternalSystem { Name = "asdf", AuthenticationType = ExternalSystemAuthenticationType.Token };
            repository.GetByApiKey(Arg.Is(someKnownApikey)).Returns(someExternalSystem);
            generator.GenerateAccessToken(Arg.Is(someExternalSystem.Id.ToString()), Arg.Is(someExternalSystem.Name), Arg.Is(SecurityRoles.ExternalSystem)).Returns(someAccessToken);
            generator.GenerateRefreshToken().Returns(someRefreshToken);

            var (token, system) = service.Login(someKnownApikey);

            token.Should().NotBeNull();
            token.AccessToken.Should().Be(someAccessToken);
            token.RefreshToken.Should().Be(someRefreshToken);
            token.IdExternalSystem.Should().Be(someExternalSystem.Id);
            system.Should().Be(someExternalSystem);
            repository.Received(1).AddToken(Arg.Is<ExternalSystemToken>(systemToken => systemToken.IdExternalSystem == someExternalSystem.Id && systemToken.AccessToken == someAccessToken && systemToken.RefreshToken == someRefreshToken));
        }

        [TestCase(null)]
        [TestCase("")]
        [TestCase("   ")]
        public void BlankApiKey_WhenLoggingIn_ShouldNotBeSuccessfulWithoutQueryingTheRepository(string blankApiKey)
        {
            var (token, system) = service.Login(blankApiKey);

            token.Should().BeNull();
            system.Should().BeNull();
            repository.DidNotReceive().GetByApiKey(Arg.Any<string>());
            repository.DidNotReceive().AddToken(Arg.Any<ExternalSystemToken>());
        }

        [Test]
        public void SeveralSystemsSharingTheApiKey_WhenLoggingIn_ShouldRethrowAndLogAnErrorNamingTheSystemIdsWithoutTheKey()
        {
            var sharedApiKey = "shared-api-key-that-must-stay-private";
            var firstSystemId = Guid.NewGuid();
            var secondSystemId = Guid.NewGuid();
            var duplicate = new DuplicateApiKeyException([firstSystemId, secondSystemId]);
            var logger = new CapturingLogger<ExternalSystemAuthenticationService>();
            var serviceWithLogger = new ExternalSystemAuthenticationService(repository, reader, generator, logger);
            repository.GetByApiKey(sharedApiKey).Throws(duplicate);

            var act = () => serviceWithLogger.Login(sharedApiKey);

            act.Should().Throw<DuplicateApiKeyException>().Which.Should().BeSameAs(duplicate);
            repository.DidNotReceive().AddToken(Arg.Any<ExternalSystemToken>());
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
            repository.GetCurrentToken(systemId, "refresh").Returns(new ExternalSystemToken { RefreshToken = "refresh", IdExternalSystem = systemId });
            repository.GetById(systemId).Returns((ExternalSystem)null);

            var act = () => service.RefreshAccessTokenAsync("access", "refresh");

            (await act.Should().ThrowAsync<InvalidTokenUserException>()).Which.UserId.Should().Be(systemId.ToString());
            await repository.DidNotReceive().SaveChangesAsync();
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