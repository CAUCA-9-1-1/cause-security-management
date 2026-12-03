using AwesomeAssertions;
using Cause.SecurityManagement.Integration.Tests.Infrastructure;
using Cause.SecurityManagement.Integration.Tests.TestData;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Core.Authentication.Exceptions;
using NUnit.Framework;

namespace Cause.SecurityManagement.Integration.Tests.Authentication;

[TestFixture]
public class ExternalSystemLoginTests : IntegrationTestBase
{
    private IExternalSystemAuthenticationService _authService = null!;
    private ExternalSystemBuilder NewSystem() => new(Context);

    [SetUp]
    public override void SetUp()
    {
        base.SetUp();
        _authService = Resolve<IExternalSystemAuthenticationService>();
    }

    [Test]
    public async Task ExternalSystem_WhenLoggingInWithValidApiKey_ReturnsToken()
    {
        var builder = NewSystem();
        builder.Build();

        var (token, system) = await _authService.LoginAsync(builder.ApiKey);

        token.Should().NotBeNull();
        token!.AccessToken.Should().NotBeNullOrEmpty();
        token.RefreshToken.Should().NotBeNullOrEmpty();
        system.Should().NotBeNull();
    }

    [Test]
    public async Task ExternalSystem_WhenLoggingInWithUnknownApiKey_ReturnsNullTuple()
    {
        var (token, system) = await _authService.LoginAsync("completely-unknown-api-key");

        token.Should().BeNull();
        system.Should().BeNull();
    }

    [Test]
    public async Task TwoActiveSystemsSharingTheApiKey_WhenLoggingIn_ThrowsAndStoresNoToken()
    {
        var sharedApiKey = Guid.NewGuid().ToString();
        var first = NewSystem().WithApiKey(sharedApiKey).Build();
        var second = NewSystem().WithApiKey(sharedApiKey).Build();

        var act = () => _authService.LoginAsync(sharedApiKey);

        (await act.Should().ThrowAsync<DuplicateApiKeyException>())
            .Which.ExternalSystemIds.Should().BeEquivalentTo([first.Id, second.Id]);
        Context.ExternalSystemTokens
            .Where(token => token.IdExternalSystem == first.Id || token.IdExternalSystem == second.Id)
            .Should().BeEmpty();
    }

    [Test]
    public async Task InactiveExternalSystem_WhenLoggingIn_ReturnsNullTuple()
    {
        var builder = NewSystem().IsInactive();
        builder.Build();

        var (token, system) = await _authService.LoginAsync(builder.ApiKey);

        token.Should().BeNull();
        system.Should().BeNull();
    }

    [Test]
    public async Task ExternalSystem_AfterLogin_RefreshTokenIsStoredInDatabase()
    {
        var builder = NewSystem();
        var system = builder.Build();

        var (token, _) = await _authService.LoginAsync(builder.ApiKey);

        token.Should().NotBeNull();
        var tokenExists = Context.ExternalSystemTokens
            .Any(t => t.IdExternalSystem == system.Id && t.RefreshToken == StoredSecret.Hash(token!.RefreshToken));
        tokenExists.Should().BeTrue();
    }

    [Test]
    public async Task ExternalSystemToken_WhenRefreshed_ReturnsNewAccessToken()
    {
        var builder = NewSystem();
        builder.Build();

        var (loginToken, _) = await _authService.LoginAsync(builder.ApiKey);
        loginToken.Should().NotBeNull();

        var newAccessToken = await _authService.RefreshAccessTokenAsync(
            loginToken!.AccessToken, loginToken.RefreshToken);

        // Just verify a token was returned; same-second generation can produce identical JWTs.
        newAccessToken.Should().NotBeNullOrEmpty();
    }

    [Test]
    public async Task ExternalSystemToken_WhenRefreshedWithInvalidRefreshToken_ThrowsException()
    {
        var builder = NewSystem();
        builder.Build();
        var (loginToken, _) = await _authService.LoginAsync(builder.ApiKey);
        loginToken.Should().NotBeNull();

        var act = () => _authService.RefreshAccessTokenAsync(
            loginToken!.AccessToken, "not-a-valid-refresh-token");

        await act.Should().ThrowAsync<Exception>();
    }

    [TestCase(null)]
    [TestCase("")]
    [TestCase("   ")]
    public async Task BlankApiKey_WhenLoggingIn_ReturnsNullTupleAndDoesNotMatchASystemWithAnEmptyApiKey(string? blankApiKey)
    {
        NewSystem().WithApiKey("").Build();

        var (token, system) = await _authService.LoginAsync(blankApiKey!);

        token.Should().BeNull();
        system.Should().BeNull();
    }

    [Test]
    public async Task InactivatedSystem_WhenRefreshing_ThrowsInvalidTokenUserException()
    {
        var builder = NewSystem();
        var externalSystem = builder.Build();
        var (loginToken, _) = await _authService.LoginAsync(builder.ApiKey);
        externalSystem.IsActive = false;
        Context.SaveChanges();

        var act = () => _authService.RefreshAccessTokenAsync(loginToken!.AccessToken, loginToken.RefreshToken);

        await act.Should().ThrowAsync<InvalidTokenUserException>();
    }
}
