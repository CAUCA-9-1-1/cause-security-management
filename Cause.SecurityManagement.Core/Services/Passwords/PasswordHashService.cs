using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.Configuration;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using System;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Cause.SecurityManagement.Core.Services.Passwords;

/// <summary>
/// Default <see cref="IPasswordHashService"/>: PBKDF2-HMAC-SHA512 with a random salt and 210,000 iterations in the
/// ASP.NET Core Identity version 3 format, or the previous HMAC-SHA256 format while
/// <see cref="IStoredSecretFormatPolicy.WritesNewFormats"/> is <c>false</c>. At most
/// <see cref="Environment.ProcessorCount"/> PBKDF2 computations run at once in the process.
/// </summary>
public class PasswordHashService : IPasswordHashService
{
    internal const int DefaultIterationCount = 210_000;
    internal const uint MaximumAcceptedIterationCount = 1_000_000;
    internal static readonly SemaphoreSlim HashingGate = new(Environment.ProcessorCount, Environment.ProcessorCount);

    private const byte VersionThreeMarker = 0x01;
    private const int VersionThreeHeaderLength = 13;
    private const string DummyPassword = "dummy-password-for-unknown-users";
    private static readonly ConcurrentDictionary<int, Lazy<string>> DummyHashes = new();

    private readonly IStoredSecretFormatPolicy policy;
    private readonly string applicationName;
    private readonly int iterationCount;
    private readonly PasswordHasher<IAuthenticableEntity> hasher;

    /// <summary>
    /// Creates the service.
    /// </summary>
    /// <param name="policy">Tells which format to write.</param>
    /// <param name="configuration">Provides the application name that keys the previous format.</param>
    public PasswordHashService(IStoredSecretFormatPolicy policy, IOptions<SecurityConfiguration> configuration)
        : this(policy, configuration, DefaultIterationCount)
    {
    }

    internal PasswordHashService(IStoredSecretFormatPolicy policy, IOptions<SecurityConfiguration> configuration, int iterationCount)
    {
        this.policy = policy;
        this.iterationCount = iterationCount;
        applicationName = configuration.Value.PackageName;
        hasher = new PasswordHasher<IAuthenticableEntity>(Options.Create(new PasswordHasherOptions
        {
            CompatibilityMode = PasswordHasherCompatibilityMode.IdentityV3,
            IterationCount = iterationCount
        }));
    }

    /// <inheritdoc />
    public async Task<string> HashAsync(string password, CancellationToken cancellationToken = default)
    {
        if (!policy.WritesNewFormats)
            return LegacyPasswordHash.Encode(password, applicationName);

        return await RunGatedAsync(() => hasher.HashPassword(null, password), cancellationToken);
    }

    /// <inheritdoc />
    public async Task<PasswordVerificationResult> VerifyAsync(string storedHash, string providedPassword, CancellationToken cancellationToken = default)
    {
        providedPassword ??= string.Empty;

        if (string.IsNullOrEmpty(storedHash))
            return await FailAfterDummyVerifyAsync(providedPassword, cancellationToken);

        if (LegacyPasswordHash.IsLegacyFormat(storedHash))
            return await VerifyLegacyAsync(storedHash, providedPassword, cancellationToken);

        if (!HasAcceptableVersionThreeHeader(storedHash))
            return await FailAfterDummyVerifyAsync(providedPassword, cancellationToken);

        var result = await RunGatedAsync(() => hasher.VerifyHashedPassword(null, storedHash, providedPassword), cancellationToken);
        return result == PasswordVerificationResult.SuccessRehashNeeded && !policy.WritesNewFormats
            ? PasswordVerificationResult.Success
            : result;
    }

    /// <inheritdoc />
    public async Task VerifyAgainstDummyAsync(string providedPassword, CancellationToken cancellationToken = default)
    {
        await RunGatedAsync(() => hasher.VerifyHashedPassword(null, GetDummyHash(), providedPassword ?? string.Empty), cancellationToken);
    }

    private async Task<PasswordVerificationResult> VerifyLegacyAsync(string storedHash, string providedPassword, CancellationToken cancellationToken)
    {
        var encoded = LegacyPasswordHash.Encode(providedPassword, applicationName);
        var matches = CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(storedHash.ToUpperInvariant()),
            Encoding.UTF8.GetBytes(encoded.ToUpperInvariant()));

        if (!matches)
            return await FailAfterDummyVerifyAsync(providedPassword, cancellationToken);

        return policy.WritesNewFormats ? PasswordVerificationResult.SuccessRehashNeeded : PasswordVerificationResult.Success;
    }

    private async Task<PasswordVerificationResult> FailAfterDummyVerifyAsync(string providedPassword, CancellationToken cancellationToken)
    {
        await VerifyAgainstDummyAsync(providedPassword, cancellationToken);
        return PasswordVerificationResult.Failed;
    }

    private static bool HasAcceptableVersionThreeHeader(string storedHash)
    {
        byte[] decoded;
        try
        {
            decoded = Convert.FromBase64String(storedHash);
        }
        catch (FormatException)
        {
            return false;
        }

        if (decoded.Length < VersionThreeHeaderLength || decoded[0] != VersionThreeMarker)
            return false;

        var storedIterationCount = BinaryPrimitives.ReadUInt32BigEndian(decoded.AsSpan(5, sizeof(uint)));
        return storedIterationCount <= MaximumAcceptedIterationCount;
    }

    private string GetDummyHash()
    {
        return DummyHashes.GetOrAdd(iterationCount, _ => new Lazy<string>(() => hasher.HashPassword(null, DummyPassword))).Value;
    }

    private static async Task<T> RunGatedAsync<T>(Func<T> work, CancellationToken cancellationToken)
    {
        await HashingGate.WaitAsync(cancellationToken);
        try
        {
            return work();
        }
        finally
        {
            HashingGate.Release();
        }
    }
}
