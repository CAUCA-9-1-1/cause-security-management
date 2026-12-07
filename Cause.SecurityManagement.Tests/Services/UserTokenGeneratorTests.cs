using System;
using Cause.SecurityManagement.Core;

using System.Threading.Tasks;
using System.Threading;

using Cause.SecurityManagement.Models;

using Cause.SecurityManagement.Models.Configuration;

using Cause.SecurityManagement.Core.Repositories;

using Cause.SecurityManagement.Core.Services;

using Cause.SecurityManagement.Core.Services.Secrets;

using AwesomeAssertions;

using Microsoft.Extensions.Options;

using NSubstitute;

using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Services;

[TestFixture]
public class UserTokenGeneratorTestsWithoutDeviceManagement : BaseUserTokenGeneratorTest
{
    [SetUp]
    public void SetUpTest()
    {
        GenerateSubstitutes();
        Generator = new UserTokenGenerator<User>(Options.Create(Configuration), TokenGenerator, Repository, FormatPolicy);
    }

    [TestCase(SecurityRoles.UserPasswordSetup)]
    [TestCase(SecurityRoles.UserCreation)]
    [TestCase(SecurityRoles.UserLoginWithMultiFactor)]
    [TestCase(SecurityRoles.UserRecovery)]
    public async Task SomeUser_WhenGeneratingTemporaryToken_ShouldNotGenerateDevice(string role)
    {
        TokenGenerator.GenerateAccessToken(Arg.Is(SomeUser.Id.ToString()), Arg.Is(SomeUser.UserName), Arg.Is(role)).Returns(ExpectedAccessToken);
        
        var result = await Generator.GenerateUserTokenAsync(SomeUser, role);

        result.IdUser.Should().Be(SomeUser.Id);
        result.SpecificDeviceId.Should().Be(null);
        result.ForIssuer.Should().Be(Configuration.Issuer);
        result.AccessToken.Should().Be(ExpectedAccessToken);
        result.RefreshToken.Should().BeEmpty();
        result.Role.Should().Be(role);
        await Repository.Received(1).AddTokenAsync(Arg.Is<UserToken>(stored => IsStoredFormOf(stored, result)), Arg.Any<CancellationToken>());
        TokenGenerator.Received(1).GenerateRefreshTokenExpirationDate();
        TokenGenerator.Received(1).GenerateAccessToken(Arg.Is(SomeUser.Id.ToString()), Arg.Is(SomeUser.UserName), Arg.Is(role));
        await Repository.DidNotReceive().RemoveExistingTokenAsync(Arg.Is(SomeUser.Id), Arg.Is(Configuration.Issuer), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task SomeUser_WhenGeneratingTokenWithRegularRole_ShouldNotGenerateDevice()
    {
        TokenGenerator.GenerateAccessToken(Arg.Is(SomeUser.Id.ToString()), Arg.Is(SomeUser.UserName), Arg.Is(SecurityRoles.User)).Returns(ExpectedAccessToken);
        
        var result = await Generator.GenerateUserTokenAsync(SomeUser, SecurityRoles.User);

        result.IdUser.Should().Be(SomeUser.Id);
        result.SpecificDeviceId.Should().Be(null);
        result.ForIssuer.Should().Be(Configuration.Issuer);
        result.AccessToken.Should().Be(ExpectedAccessToken);
        result.RefreshToken.Should().Be(ExpectedRefreshToken);
        result.Role.Should().Be(SecurityRoles.User);
        await Repository.Received(1).AddTokenAsync(Arg.Is<UserToken>(stored => IsStoredFormOf(stored, result)), Arg.Any<CancellationToken>());
        TokenGenerator.Received(1).GenerateRefreshTokenExpirationDate();
        TokenGenerator.Received(1).GenerateAccessToken(Arg.Is(SomeUser.Id.ToString()), Arg.Is(SomeUser.UserName), Arg.Is(SecurityRoles.User));
        await Repository.DidNotReceive().RemoveExistingTokenAsync(Arg.Is(SomeUser.Id), Arg.Is(Configuration.Issuer), Arg.Any<CancellationToken>());
    }
}

[TestFixture]
public class UserTokenGeneratorTestsWithDeviceManagement : BaseUserTokenGeneratorTest
{
    private IDeviceManager deviceManager;

    [SetUp]
    public void SetUpTest()
    {
        GenerateSubstitutes();
        deviceManager = Substitute.For<IDeviceManager>();
        Generator = new UserTokenGenerator<User>(Options.Create(Configuration), TokenGenerator, Repository, FormatPolicy, deviceManager);
    }

    [TestCase(SecurityRoles.UserPasswordSetup)]
    [TestCase(SecurityRoles.UserCreation)]
    [TestCase(SecurityRoles.UserLoginWithMultiFactor)]
    [TestCase(SecurityRoles.UserRecovery)]
    public async Task SomeUser_WhenGeneratingTemporaryToken_ShouldNotGenerateDevice(string role)
    {
        TokenGenerator.GenerateAccessToken(Arg.Is(SomeUser.Id.ToString()), Arg.Is(SomeUser.UserName), Arg.Is(role), Arg.Is<CustomClaims[]>(claims => claims.Length == 0)).Returns(ExpectedAccessToken);
        deviceManager.CreateNewDeviceAsync(Arg.Is(SomeUser.Id)).Returns(NewDeviceId);

        var result = await Generator.GenerateUserTokenAsync(SomeUser, role);

        result.IdUser.Should().Be(SomeUser.Id);
        result.SpecificDeviceId.Should().Be(null);
        result.ForIssuer.Should().Be(Configuration.Issuer);
        result.AccessToken.Should().Be(ExpectedAccessToken);
        result.RefreshToken.Should().BeEmpty();
        result.Role.Should().Be(role);
        await Repository.Received(1).AddTokenAsync(Arg.Is<UserToken>(stored => IsStoredFormOf(stored, result)), Arg.Any<CancellationToken>());
        await deviceManager.DidNotReceive().CreateNewDeviceAsync(Arg.Any<Guid>());
        TokenGenerator.Received(1).GenerateRefreshTokenExpirationDate();
        await Repository.DidNotReceive().RemoveExistingTokenAsync(Arg.Is(SomeUser.Id), Arg.Is(Configuration.Issuer), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task SomeUser_WhenGeneratingTokenWithRegularRole_ShouldGenerateDevice()
    {
        var expectedCustomClaims = new CustomClaims(AdditionalClaimsGenerator.DeviceIdType, NewDeviceId.ToString());
        TokenGenerator.GenerateAccessToken(Arg.Is(SomeUser.Id.ToString()), Arg.Is(SomeUser.UserName), Arg.Is(SecurityRoles.User), Arg.Is<CustomClaims>(claim => claim.Type == expectedCustomClaims.Type && claim.Value == expectedCustomClaims.Value)).Returns(ExpectedAccessToken);
        deviceManager.CreateNewDeviceAsync(Arg.Is(SomeUser.Id)).Returns(NewDeviceId);

        var result = await Generator.GenerateUserTokenAsync(SomeUser, SecurityRoles.User);

        result.IdUser.Should().Be(SomeUser.Id);
        result.SpecificDeviceId.Should().Be(NewDeviceId);
        result.ForIssuer.Should().Be(Configuration.Issuer);
        result.AccessToken.Should().Be(ExpectedAccessToken);
        result.RefreshToken.Should().Be(ExpectedRefreshToken);
        result.Role.Should().Be(SecurityRoles.User);
        await Repository.Received(1).AddTokenAsync(Arg.Is<UserToken>(stored => IsStoredFormOf(stored, result)), Arg.Any<CancellationToken>());
        await deviceManager.Received(1).CreateNewDeviceAsync(Arg.Is(SomeUser.Id));
        TokenGenerator.Received(1).GenerateRefreshTokenExpirationDate();
        await Repository.Received(1).RemoveExistingTokenAsync(Arg.Is(SomeUser.Id), Arg.Is(Configuration.Issuer), Arg.Any<CancellationToken>());
    }
}

public abstract class BaseUserTokenGeneratorTest
{
    protected readonly SecurityConfiguration Configuration = new() { Issuer = "Fred's Unit Tests" };
    protected readonly string ExpectedRefreshToken = "ExectedRefreshToken";
    protected readonly string ExpectedAccessToken = "ExpectedAccessToken";
    protected readonly User SomeUser = new() { IsActive = true, Id = Guid.NewGuid(), UserName = "SomeUserName"};
    protected readonly Guid NewDeviceId = Guid.NewGuid();
    protected readonly DateTime ExpectedExpirationDate = new(2099, 1, 1, 0, 0, 0, DateTimeKind.Local);

    protected ITokenGenerator TokenGenerator;
    protected UserTokenGenerator<User> Generator;
    protected IUserRepository<User> Repository;
    protected IStoredSecretFormatPolicy FormatPolicy;

    protected void GenerateSubstitutes()
    {
        Repository = Substitute.For<IUserRepository<User>>();
        TokenGenerator = Substitute.For<ITokenGenerator>();
        TokenGenerator.GenerateRefreshTokenExpirationDate().Returns(ExpectedExpirationDate);
        TokenGenerator.GenerateRefreshToken().Returns(ExpectedRefreshToken);
        FormatPolicy = Substitute.For<IStoredSecretFormatPolicy>();
        FormatPolicy.WritesNewFormats.Returns(true);
    }

    protected static bool IsStoredFormOf(UserToken stored, UserToken returned)
    {
        var expectedRefreshToken = returned.RefreshToken == "" ? "" : StoredSecret.Hash(returned.RefreshToken);
        return stored != returned
               && stored.Id == returned.Id
               && stored.IdUser == returned.IdUser
               && stored.AccessToken == StoredSecret.Hash(returned.AccessToken)
               && stored.RefreshToken == expectedRefreshToken
               && stored.Role == returned.Role
               && stored.ForIssuer == returned.ForIssuer
               && stored.ExpiresOn == returned.ExpiresOn
               && stored.SpecificDeviceId == returned.SpecificDeviceId;
    }
}

[TestFixture]
public class UserTokenGeneratorStorageTests : BaseUserTokenGeneratorTest
{
    [SetUp]
    public void SetUpTest()
    {
        GenerateSubstitutes();
        TokenGenerator.GenerateAccessToken(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CustomClaims[]>()).Returns(ExpectedAccessToken);
        Generator = new UserTokenGenerator<User>(Options.Create(Configuration), TokenGenerator, Repository, FormatPolicy);
    }

    [Test]
    public async Task NewFormatsWritten_WhenGeneratingToken_StoresHashesAndReturnsTheTokens()
    {
        UserToken stored = null;
        await Repository.AddTokenAsync(Arg.Do<UserToken>(token => stored = token), Arg.Any<CancellationToken>());

        var result = await Generator.GenerateUserTokenAsync(SomeUser, SecurityRoles.User);

        result.AccessToken.Should().Be(ExpectedAccessToken);
        result.RefreshToken.Should().Be(ExpectedRefreshToken);
        stored.Should().NotBeSameAs(result);
        stored.AccessToken.Should().Be(StoredSecret.Hash(ExpectedAccessToken));
        stored.RefreshToken.Should().Be(StoredSecret.Hash(ExpectedRefreshToken));
        stored.Id.Should().Be(result.Id);
    }

    [Test]
    public async Task UpgradeDateNotReached_WhenGeneratingToken_StoresTheTokensAsIs()
    {
        FormatPolicy.WritesNewFormats.Returns(false);
        UserToken stored = null;
        await Repository.AddTokenAsync(Arg.Do<UserToken>(token => stored = token), Arg.Any<CancellationToken>());

        var result = await Generator.GenerateUserTokenAsync(SomeUser, SecurityRoles.User);

        stored.AccessToken.Should().Be(ExpectedAccessToken);
        stored.RefreshToken.Should().Be(ExpectedRefreshToken);
        result.AccessToken.Should().Be(ExpectedAccessToken);
        result.RefreshToken.Should().Be(ExpectedRefreshToken);
    }

    [Test]
    public async Task TemporaryRole_WhenGeneratingToken_StoresAnEmptyRefreshToken()
    {
        UserToken stored = null;
        await Repository.AddTokenAsync(Arg.Do<UserToken>(token => stored = token), Arg.Any<CancellationToken>());

        await Generator.GenerateUserTokenAsync(SomeUser, SecurityRoles.UserRecovery);

        stored.RefreshToken.Should().BeEmpty();
        stored.AccessToken.Should().Be(StoredSecret.Hash(ExpectedAccessToken));
    }

    [Test]
    public async Task RefreshTokensCanExpire_WhenGeneratingToken_RemovesTheExpiredTokensOfTheUserForTheConfiguredIssuer()
    {
        Configuration.RefreshTokenCanExpire = true;
        var before = DateTime.Now;

        await Generator.GenerateUserTokenAsync(SomeUser, SecurityRoles.User);

        await Repository.Received(1).RemoveExpiredTokensAsync(SomeUser.Id, Configuration.Issuer, Arg.Is<DateTime>(now => now >= before && now <= DateTime.Now), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task RefreshTokensCannotExpire_WhenGeneratingToken_KeepsEveryToken()
    {
        Configuration.RefreshTokenCanExpire = false;

        await Generator.GenerateUserTokenAsync(SomeUser, SecurityRoles.User);

        await Repository.DidNotReceive().RemoveExpiredTokensAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<DateTime>(), Arg.Any<CancellationToken>());
    }
}