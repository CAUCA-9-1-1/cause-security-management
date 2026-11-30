using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Authentication.MultiFactor;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Integration.Tests.Infrastructure;
using Cause.SecurityManagement.Integration.Tests.TestData;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.DataTransferObjects;
using Cause.SecurityManagement.Models.ValidationCode;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NSubstitute;
using NUnit.Framework;

namespace Cause.SecurityManagement.Integration.Tests.Authentication;

[TestFixture]
public class ValidationCodeLifecycleTests : IntegrationTestBase
{
    private IUserAuthenticator _authenticator = null!;
    private UserBuilder NewUser() => new UserBuilder(Context, TestConfiguration.PackageName).WithTwoFactorEnabled();

    [SetUp]
    public override void SetUp()
    {
        base.SetUp();
        SecurityManagementOptions.MultiFactorAuthenticationIsActivated = true;
        _authenticator = Resolve<IUserAuthenticator>();
    }

    [Test]
    public async Task KnownUser_WhenRecoveringAccount_ReceivesAnEightDigitCode()
    {
        var user = NewUser().WithEmail("eight-digits@example.test").Build();

        await _authenticator.RecoverAccountAsync(user.Email);

        ValidationCodeSender.LastSentCode.Should().MatchRegex("^[0-9]{8}$");
    }

    [Test]
    public async Task PendingMultiFactorCode_WhenRecoveringAccount_RemainsValid()
    {
        var builder = NewUser().WithEmail("pending-mfa@example.test").WithPassword("PendingPass1!");
        var user = builder.Build();
        await _authenticator.LoginAsync(user.UserName, builder.PlainPassword);
        var multiFactorCode = ValidationCodeSender.LastSentCode!;
        multiFactorCode.Should().MatchRegex("^[0-9]{6}$");

        await _authenticator.RecoverAccountAsync(user.Email);
        CurrentUserService.UserId = user.Id;
        var result = await _authenticator.ValidateMultiFactorCodeAsync(new ValidationInformation { ValidationCode = multiFactorCode });

        result.Should().NotBeNull();
        CountCodes(user.Id, ValidationCodeType.AccountRecovery).Should().Be(1);
    }

    [Test]
    public async Task PendingRecoveryCode_WhenLoggingIn_RemainsValid()
    {
        var builder = NewUser().WithEmail("pending-recovery@example.test").WithPassword("PendingPass2!");
        var user = builder.Build();
        await _authenticator.RecoverAccountAsync(user.Email);
        var recoveryCode = ValidationCodeSender.LastSentCode!;

        await _authenticator.LoginAsync(user.UserName, builder.PlainPassword);
        var result = await _authenticator.ValidateAccountRecoveryAsync(user.Email, recoveryCode);

        result.Should().NotBeNull();
    }

    [Test]
    public async Task UserWithoutPendingCode_WhenRequestingNewCode_ReceivesAMultiFactorCode()
    {
        var user = NewUser().Build();
        CurrentUserService.UserId = user.Id;

        await _authenticator.SendNewCodeAsync();

        CountCodes(user.Id, ValidationCodeType.MultiFactorLogin).Should().Be(1);
        ValidationCodeSender.LastSentCode.Should().MatchRegex("^[0-9]{6}$");
    }

    [Test]
    public async Task FiveWrongRecoveryCodes_WhenSubmittingTheRightOne_IsRefusedAndTheCodeIsDeleted()
    {
        var user = NewUser().WithEmail("five-wrong@example.test").Build();
        await _authenticator.RecoverAccountAsync(user.Email);
        var recoveryCode = ValidationCodeSender.LastSentCode!;
        for (var attempt = 0; attempt < 5; attempt++)
            await _authenticator.ValidateAccountRecoveryAsync(user.Email, WrongCodeFor(recoveryCode, attempt));

        var result = await _authenticator.ValidateAccountRecoveryAsync(user.Email, recoveryCode);

        result.Should().BeNull();
        CountCodes(user.Id, ValidationCodeType.AccountRecovery).Should().Be(0);
    }

    [Test]
    public async Task ValidRecoveryCode_WhenSubmittedTwice_SucceedsOnlyOnce()
    {
        var user = NewUser().WithEmail("single-use@example.test").Build();
        await _authenticator.RecoverAccountAsync(user.Email);
        var recoveryCode = ValidationCodeSender.LastSentCode!;

        var first = await _authenticator.ValidateAccountRecoveryAsync(user.Email, recoveryCode);
        var second = await _authenticator.ValidateAccountRecoveryAsync(user.Email, recoveryCode);

        first.Should().NotBeNull();
        second.Should().BeNull();
    }

    [Test]
    public async Task ConcurrentConsumptionsOfTheSameCode_WhenConsuming_OnlyOneSucceeds()
    {
        var user = NewUser().Build();
        Context.UserValidationCodes.Add(new UserValidationCode
        {
            IdUser = user.Id,
            Code = "12345678",
            ExpiresOn = DateTime.Now.AddMinutes(5),
            Type = ValidationCodeType.AccountRecovery,
        });
        Context.SaveChanges();
        const int contenders = 8;
        var contexts = Enumerable.Range(0, contenders).Select(_ => DatabaseFixture.CreateContext()).ToList();
        try
        {
            var attempts = contexts
                .Select(context => Task.Run(() => CreateRepository(context).ConsumeValidCodeAsync(user.Id, "12345678", ValidationCodeType.AccountRecovery)))
                .ToList();

            var results = await Task.WhenAll(attempts);

            results.Count(consumed => consumed).Should().Be(1);
            CountCodes(user.Id, ValidationCodeType.AccountRecovery).Should().Be(0);
        }
        finally
        {
            foreach (var context in contexts)
                await context.DisposeAsync();
        }
    }

    [Test]
    public async Task CodeOfAnotherType_WhenConsuming_IsRefusedAndKept()
    {
        var user = NewUser().Build();
        Context.UserValidationCodes.Add(new UserValidationCode
        {
            IdUser = user.Id,
            Code = "123456",
            ExpiresOn = DateTime.Now.AddMinutes(5),
            Type = ValidationCodeType.MultiFactorLogin,
        });
        Context.SaveChanges();

        var consumed = await CreateRepository(Context).ConsumeValidCodeAsync(user.Id, "123456", ValidationCodeType.AccountRecovery);

        consumed.Should().BeFalse();
        CountCodes(user.Id, ValidationCodeType.MultiFactorLogin).Should().Be(1);
    }

    [Test]
    public void OlderAndNewerCodesOfTheSameType_WhenReplacing_KeepsTheNewCodeAndTheNewerOneOnly()
    {
        var user = NewUser().Build();
        var olderCode = NewCode(user.Id, "11111111", ValidationCodeType.AccountRecovery, minutesToExpiry: 1);
        var newerCode = NewCode(user.Id, "33333333", ValidationCodeType.AccountRecovery, minutesToExpiry: 10);
        var otherTypeCode = NewCode(user.Id, "444444", ValidationCodeType.MultiFactorLogin, minutesToExpiry: 1);
        Context.UserValidationCodes.AddRange(olderCode, newerCode, otherTypeCode);
        Context.SaveChanges();
        var replacingCode = NewCode(user.Id, "22222222", ValidationCodeType.AccountRecovery, minutesToExpiry: 5);

        CreateRepository(Context).ReplaceValidationCodesOfType(replacingCode);

        using var checkContext = DatabaseFixture.CreateContext();
        checkContext.UserValidationCodes.Where(code => code.IdUser == user.Id).Select(code => code.Code)
            .Should().BeEquivalentTo(["22222222", "33333333", "444444"]);
    }

    [TestCase(false)]
    [TestCase(true)]
    public void CodesExpiringAtTheSameTime_WhenReplacing_KeepOnlyTheCodeWithTheGreaterId(bool existingHasTheGreaterId)
    {
        var lowerId = IdStartingWith("00000000");
        var greaterId = IdStartingWith("ffffffff");
        var user = NewUser().Build();
        var expiresOn = DateTime.Now.AddMinutes(5);
        var existingCode = NewCode(user.Id, "11111111", ValidationCodeType.AccountRecovery, minutesToExpiry: 5);
        existingCode.Id = existingHasTheGreaterId ? greaterId : lowerId;
        existingCode.ExpiresOn = expiresOn;
        Context.UserValidationCodes.Add(existingCode);
        Context.SaveChanges();
        var newCode = NewCode(user.Id, "22222222", ValidationCodeType.AccountRecovery, minutesToExpiry: 5);
        newCode.Id = existingHasTheGreaterId ? lowerId : greaterId;
        newCode.ExpiresOn = expiresOn;

        CreateRepository(Context).ReplaceValidationCodesOfType(newCode);

        using var checkContext = DatabaseFixture.CreateContext();
        checkContext.UserValidationCodes.Any(code => code.Id == existingCode.Id).Should().Be(existingHasTheGreaterId);
        checkContext.UserValidationCodes.Any(code => code.Id == newCode.Id).Should().BeTrue();
    }

    private static Guid IdStartingWith(string prefix)
    {
        return Guid.Parse(prefix + Guid.NewGuid().ToString()[prefix.Length..]);
    }

    private static UserValidationCode NewCode(Guid userId, string code, ValidationCodeType type, int minutesToExpiry)
    {
        return new UserValidationCode
        {
            IdUser = userId,
            Code = code,
            ExpiresOn = DateTime.Now.AddMinutes(minutesToExpiry),
            Type = type,
        };
    }

    private static UserValidationCodeRepository<TestUser> CreateRepository(TestSecurityContext context)
    {
        var contextProvider = Substitute.For<IScopedDbContextProvider<TestUser>>();
        contextProvider.GetContext().Returns(context);
        return new UserValidationCodeRepository<TestUser>(contextProvider);
    }

    private static int CountCodes(Guid userId, ValidationCodeType type)
    {
        using var checkContext = DatabaseFixture.CreateContext();
        return checkContext.UserValidationCodes.Count(code => code.IdUser == userId && code.Type == type);
    }

    private static string WrongCodeFor(string rightCode, int attempt)
    {
        var wrongCode = (attempt + 1).ToString("D8");
        return wrongCode == rightCode ? "99999999" : wrongCode;
    }
}

[TestFixture]
public class AccountRecoveryWithoutSenderTests : IntegrationTestBase
{
    protected override void ConfigureServices(IServiceCollection services)
    {
        base.ConfigureServices(services);
        services.RemoveAll<IAuthenticationValidationCodeSender<TestUser>>();
    }

    [Test]
    public async Task KnownUser_WhenRecoveringAccount_CompletesWithoutSavingAnyCode()
    {
        var user = new UserBuilder(Context, TestConfiguration.PackageName).WithEmail("no-sender@example.test").Build();
        var authenticator = Resolve<IUserAuthenticator>();

        var act = () => authenticator.RecoverAccountAsync(user.Email);

        await act.Should().NotThrowAsync();
        await using var checkContext = DatabaseFixture.CreateContext();
        checkContext.UserValidationCodes.Count(code => code.IdUser == user.Id).Should().Be(0);
    }
}
