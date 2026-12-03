using AwesomeAssertions;
using Cause.SecurityManagement.Core.Authentication.MultiFactor;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Passwords;
using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.Configuration;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NSubstitute;
using NUnit.Framework;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace Cause.SecurityManagement.Tests.Services;

[TestFixture]
public class UserAuthenticatorPasswordUpgradeTests
{
    private const string PackageName = "Upgrade Unit Tests";
    private const string SomeUserName = "someone";
    private const string SomePassword = "Correct-Horse-Battery-9";
    private const string OtherPassword = "Another-Horse-Battery-7";

    private IUserRepository<User> repository;
    private IUserTokenGenerator userTokenGenerator;
    private IStoredSecretFormatPolicy formatPolicy;
    private IOptions<SecurityConfiguration> configuration;
    private ILogger<UserAuthenticator<User>> logger;
    private PasswordHashService passwordHashService;
    private IPasswordRuleValidator passwordRuleValidator;

    [SetUp]
    public void SetUp()
    {
        repository = Substitute.For<IUserRepository<User>>();
        userTokenGenerator = Substitute.For<IUserTokenGenerator>();
        userTokenGenerator
            .GenerateEntityTokenAsync(Arg.Any<User>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(new UserToken { AccessToken = "someAccessToken", RefreshToken = "someRefreshToken" });
        formatPolicy = Substitute.For<IStoredSecretFormatPolicy>();
        formatPolicy.WritesNewFormats.Returns(true);
        configuration = Options.Create(new SecurityConfiguration { PackageName = PackageName, Issuer = "someIssuer" });
        logger = Substitute.For<ILogger<UserAuthenticator<User>>>();
        passwordHashService = new PasswordHashService(formatPolicy, configuration, 1_000);
        passwordRuleValidator = new PasswordRuleValidator(Options.Create(new PasswordRuleOptions()));
    }

    private UserAuthenticator<User> CreateService(IPasswordHashService hashService = null)
    {
        return new UserAuthenticator<User>(
            Substitute.For<ICurrentUserService>(),
            repository,
            Substitute.For<IUserPermissionService>(),
            Substitute.For<IAuthenticationMultiFactorHandler<User>>(),
            Substitute.For<ITokenGenerator>(),
            userTokenGenerator,
            configuration,
            hashService ?? passwordHashService,
            passwordRuleValidator,
            logger: logger);
    }

    private void GivenActiveUsers(params User[] users)
    {
        repository.GetActiveEntitiesByUserNameAsync(Arg.Is(SomeUserName), Arg.Any<CancellationToken>()).Returns(users.ToList());
    }

    private static User CreateUser(string storedPassword)
    {
        return new User { Id = Guid.NewGuid(), UserName = SomeUserName, Password = storedPassword };
    }

    private static string LegacyHash(string password)
    {
        return LegacyPasswordHash.Encode(password, PackageName);
    }

    [Test]
    public async Task LegacyPassword_WhenLoggingIn_ShouldReplaceItConditionallyWithTheCurrentFormat()
    {
        var legacyHash = LegacyHash(SomePassword);
        var user = CreateUser(legacyHash);
        GivenActiveUsers(user);
        var cancellationToken = new CancellationTokenSource().Token;

        var result = await CreateService().LoginAsync(SomeUserName, SomePassword, cancellationToken);

        result.Should().NotBeNull();
        await repository.Received(1).UpdatePasswordHashAsync(
            Arg.Is(user.Id),
            Arg.Is(legacyHash),
            Arg.Is<string>(newHash => newHash.Length == 84 && newHash.StartsWith("AQAAAA")),
            Arg.Is(cancellationToken));
        user.Password.Should().Be(legacyHash);
    }

    [Test]
    public async Task LegacyPassword_WhenTheUpgradeDateIsNotReached_ShouldLogInWithoutRewritingIt()
    {
        formatPolicy.WritesNewFormats.Returns(false);
        GivenActiveUsers(CreateUser(LegacyHash(SomePassword)));

        var result = await CreateService().LoginAsync(SomeUserName, SomePassword);

        result.Should().NotBeNull();
        await repository.DidNotReceive().UpdatePasswordHashAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task CurrentFormatPassword_WhenLoggingIn_ShouldNotRewriteIt()
    {
        GivenActiveUsers(CreateUser(await passwordHashService.HashAsync(SomePassword)));

        var result = await CreateService().LoginAsync(SomeUserName, SomePassword);

        result.Should().NotBeNull();
        await repository.DidNotReceive().UpdatePasswordHashAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WrongPassword_WhenLoggingIn_ShouldFailWithoutRewritingAnything()
    {
        GivenActiveUsers(CreateUser(LegacyHash(SomePassword)));

        var result = await CreateService().LoginAsync(SomeUserName, OtherPassword);

        result.Should().BeNull();
        await repository.DidNotReceive().UpdatePasswordHashAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
        await userTokenGenerator.DidNotReceive().GenerateEntityTokenAsync(Arg.Any<User>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task UnknownUser_WhenLoggingIn_ShouldDoTheVerificationWorkAgainstTheDummyAndFail()
    {
        var hashService = Substitute.For<IPasswordHashService>();
        GivenActiveUsers();
        var cancellationToken = new CancellationTokenSource().Token;

        var result = await CreateService(hashService).LoginAsync(SomeUserName, SomePassword, cancellationToken);

        result.Should().BeNull();
        await hashService.Received(1).VerifyAgainstDummyAsync(Arg.Is(SomePassword), Arg.Is(cancellationToken));
        await hashService.DidNotReceive().VerifyAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task KnownUser_WhenLoggingIn_ShouldNotVerifyAgainstTheDummy()
    {
        var hashService = Substitute.For<IPasswordHashService>();
        hashService.VerifyAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(PasswordVerificationResult.Failed);
        GivenActiveUsers(CreateUser("someStoredValue"));

        await CreateService(hashService).LoginAsync(SomeUserName, SomePassword);

        await hashService.DidNotReceive().VerifyAgainstDummyAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task TwoActiveUsersWithTheSameUserName_WhenLoggingIn_ShouldLogEachOneInWithItsOwnPassword()
    {
        var firstUser = CreateUser(await passwordHashService.HashAsync(SomePassword));
        var secondUser = CreateUser(LegacyHash(OtherPassword));
        GivenActiveUsers(firstUser, secondUser);
        var service = CreateService();

        var firstResult = await service.LoginAsync(SomeUserName, SomePassword);
        var secondResult = await service.LoginAsync(SomeUserName, OtherPassword);

        firstResult.Should().NotBeNull();
        secondResult.Should().NotBeNull();
        await userTokenGenerator.Received(1).GenerateEntityTokenAsync(Arg.Is(firstUser), Arg.Any<string>(), Arg.Any<CancellationToken>());
        await userTokenGenerator.Received(1).GenerateEntityTokenAsync(Arg.Is(secondUser), Arg.Any<string>(), Arg.Any<CancellationToken>());
        await repository.Received(1).UpdatePasswordHashAsync(Arg.Is(secondUser.Id), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
        await repository.DidNotReceive().UpdatePasswordHashAsync(Arg.Is(firstUser.Id), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [TestCase(null)]
    [TestCase("")]
    public async Task UserWithoutStoredPassword_WhenLoggingIn_ShouldNeverLogIn(string storedPassword)
    {
        GivenActiveUsers(CreateUser(storedPassword));

        var result = await CreateService().LoginAsync(SomeUserName, SomePassword);

        result.Should().BeNull();
        await userTokenGenerator.DidNotReceive().GenerateEntityTokenAsync(Arg.Any<User>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task UpgradeFailing_WhenLoggingIn_ShouldLogAWarningWithoutTheSecretsAndStillLogIn()
    {
        var legacyHash = LegacyHash(SomePassword);
        GivenActiveUsers(CreateUser(legacyHash));
        repository.UpdatePasswordHashAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromException<bool>(new InvalidOperationException("database unavailable")));

        var result = await CreateService().LoginAsync(SomeUserName, SomePassword);

        result.Should().NotBeNull();
        var warnings = logger.ReceivedCalls()
            .Where(call => call.GetMethodInfo().Name == nameof(ILogger.Log) && (LogLevel)call.GetArguments()[0] == LogLevel.Warning)
            .ToList();
        warnings.Should().HaveCount(1);
        var loggedState = warnings[0].GetArguments()[2]!.ToString();
        loggedState.Should().NotContain(SomePassword).And.NotContain(legacyHash);
    }

    [Test]
    public async Task UpgradeLosingTheRace_WhenLoggingIn_ShouldStillLogIn()
    {
        GivenActiveUsers(CreateUser(LegacyHash(SomePassword)));
        repository.UpdatePasswordHashAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(false);

        var result = await CreateService().LoginAsync(SomeUserName, SomePassword);

        result.Should().NotBeNull();
    }

    [Test]
    public async Task UpgradeCancelled_WhenLoggingIn_ShouldPropagateTheCancellation()
    {
        GivenActiveUsers(CreateUser(LegacyHash(SomePassword)));
        repository.UpdatePasswordHashAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromException<bool>(new OperationCanceledException()));

        var act = () => CreateService().LoginAsync(SomeUserName, SomePassword);

        await act.Should().ThrowAsync<OperationCanceledException>();
    }
}
