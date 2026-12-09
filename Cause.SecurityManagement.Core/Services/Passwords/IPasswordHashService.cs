using Cause.SecurityManagement.Core.Services.Secrets;
using Microsoft.AspNetCore.Identity;
using System.Threading;
using System.Threading.Tasks;

namespace Cause.SecurityManagement.Core.Services.Passwords;

/// <summary>
/// Hashes and verifies passwords. Verification accepts the current format and the previous one.
/// </summary>
public interface IPasswordHashService
{
    /// <summary>
    /// Computes the stored form of a password in the format that <see cref="IStoredSecretFormatPolicy"/> currently
    /// writes.
    /// </summary>
    /// <param name="password">The clear password.</param>
    /// <param name="cancellationToken">Stops the wait for a free hashing slot.</param>
    /// <returns>The value to store.</returns>
    Task<string> HashAsync(string password, CancellationToken cancellationToken = default);

    /// <summary>
    /// Compares a password with its stored form.
    /// </summary>
    /// <param name="storedHash">The stored value; an empty value never verifies.</param>
    /// <param name="providedPassword">The clear password.</param>
    /// <param name="cancellationToken">Stops the wait for a free hashing slot.</param>
    /// <returns>
    /// <see cref="PasswordVerificationResult.Success"/>, <see cref="PasswordVerificationResult.SuccessRehashNeeded"/>
    /// when the password is right and the stored value should be replaced by a new <see cref="HashAsync"/> result,
    /// or <see cref="PasswordVerificationResult.Failed"/>.
    /// </returns>
    Task<PasswordVerificationResult> VerifyAsync(string storedHash, string providedPassword, CancellationToken cancellationToken = default);

    /// <summary>
    /// Does the work of a verification against a fixed value, so that an unknown user name costs the same as a wrong
    /// password.
    /// </summary>
    /// <param name="providedPassword">The clear password.</param>
    /// <param name="cancellationToken">Stops the wait for a free hashing slot.</param>
    Task VerifyAgainstDummyAsync(string providedPassword, CancellationToken cancellationToken = default);
}
