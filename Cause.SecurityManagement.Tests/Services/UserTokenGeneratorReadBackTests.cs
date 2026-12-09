using System;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Tests.TestHosting;
using Microsoft.Extensions.Options;
using NSubstitute;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Services;

[TestFixture]
public class UserTokenGeneratorReadBackTests : BaseUserTokenGeneratorTest
{
    private CapturingLogger<UserTokenGenerator<User>> logger;
    private UserToken storedRow;

    [SetUp]
    public void SetUpTest()
    {
        GenerateSubstitutes();
        TokenGenerator.GenerateAccessToken(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CustomClaims[]>()).Returns(ExpectedAccessToken);
        logger = new CapturingLogger<UserTokenGenerator<User>>();
        storedRow = null;
        Repository.AddTokenAsync(Arg.Do<UserToken>(token => storedRow = token), Arg.Any<CancellationToken>()).Returns(Task.CompletedTask);
        Generator = new UserTokenGenerator<User>(Options.Create(Configuration), TokenGenerator, Repository, FormatPolicy, logger: logger);
    }

    [Test]
    public async Task RepositoryComparingRefreshTokensAsIs_WhenHashesAreWritten_ShouldLogAnErrorAndStillReturnTheTokens()
    {
        Repository.GetTokenAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(call => storedRow != null && storedRow.RefreshToken == call.ArgAt<string>(1) ? storedRow : null);

        var result = await Generator.GenerateUserTokenAsync(SomeUser, SecurityRoles.User);

        result.RefreshToken.Should().Be(ExpectedRefreshToken);
        logger.Errors.Should().ContainSingle()
            .Which.Should().Contain(SomeUser.Id.ToString())
            .And.Contain(Repository.GetType().FullName)
            .And.NotContain(ExpectedRefreshToken)
            .And.NotContain(storedRow.RefreshToken);
    }

    [Test]
    public async Task RepositoryFindingTheStoredRow_WhenGeneratingToken_ShouldLogNoError()
    {
        Repository.GetTokenAsync(SomeUser.Id, ExpectedRefreshToken, Arg.Any<CancellationToken>()).Returns(_ => storedRow);

        await Generator.GenerateUserTokenAsync(SomeUser, SecurityRoles.User);

        logger.Errors.Should().BeEmpty();
        await Repository.Received(1).GetTokenAsync(SomeUser.Id, ExpectedRefreshToken, Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task TemporaryRole_WhenGeneratingToken_ShouldNotReadTheRowBack()
    {
        await Generator.GenerateUserTokenAsync(SomeUser, SecurityRoles.UserRecovery);

        await Repository.DidNotReceive().GetTokenAsync(Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
        logger.Errors.Should().BeEmpty();
    }
}
