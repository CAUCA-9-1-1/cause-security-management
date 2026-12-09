using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Management;
using Cause.SecurityManagement.Core.Services.Passwords;
using Cause.SecurityManagement.Models;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using System;
using System.Diagnostics.CodeAnalysis;

namespace Cause.SecurityManagement.Core;

public class SecurityManagementOptions
{
    internal (Type serviceType, Type implementationType)? CustomAuthenticationService { get; set; }
    internal (Type serviceType, Type implementationType)? CustomUserTokenRefresher { get; set; }
    internal (Type serviceType, Type implementationType)? CustomUserManagementService { get; set; }
    internal (Type serviceType, Type implementationType)? CustomCurrentUserService { get; set; }
    internal (Type serviceType, Type implementationType)? CustomUserAdditionalInformationProvider { get; set; }
    internal Type ValidationCodeSender { get; set; }
    internal Type ValidationCodeValidator { get; set; }
    internal Type EmailForUserModificationSender { get; set; }
    internal Type DeviceManager { get; set; }
    internal static bool MultiFactorAuthenticationIsActivated { get; set; }
    /// <summary>
    /// Whether <c>POST api/users/password</c> refuses a missing current password from a RegularUser (400). A current
    /// password that is sent is always compared, whatever this value. Reset to <c>true</c> by the options constructor;
    /// set it through <see cref="UseCurrentPasswordValidationOnPasswordChange"/>,
    /// <see cref="DisableCurrentPasswordValidationOnPasswordChange"/> or
    /// <see cref="AllowMissingCurrentPasswordOnPasswordChangeUntil"/>; the last of these calls wins.
    /// </summary>
    public static bool ValidateCurrentPasswordOnPasswordChange { get; set; } = true;

    /// <summary>
    /// When set, a missing current password is accepted until this time, then refused. Reset to <c>null</c> by the
    /// options constructor; set it through <see cref="AllowMissingCurrentPasswordOnPasswordChangeUntil"/>, and cleared by
    /// <see cref="UseCurrentPasswordValidationOnPasswordChange"/> and <see cref="DisableCurrentPasswordValidationOnPasswordChange"/>.
    /// </summary>
    public static DateTimeOffset? MissingCurrentPasswordAcceptedUntil { get; private set; }

    internal int PasswordHashingConcurrency { get; private set; } = PasswordHashingGate.DefaultConcurrency;

    internal TimeSpan PasswordHashingWaitLimit { get; private set; } = PasswordHashingGate.DefaultWaitLimit;

    internal PasswordRuleOptions PasswordRules { get; } = new();

    public static bool AuthenticationThrottlingIsEnabled { get; private set; } = true;
    public static bool LogonThrottlingIsEnabled { get; private set; } = true;
    public static bool LogonLockByClientAddressIsEnabled { get; private set; }
    public static string AuthenticationScheme { get; private set; } = JwtBearerDefaults.AuthenticationScheme;

    public SecurityManagementOptions()
    {
        MultiFactorAuthenticationIsActivated = false;
        ValidateCurrentPasswordOnPasswordChange = true;
        MissingCurrentPasswordAcceptedUntil = null;
        AuthenticationThrottlingIsEnabled = true;
        LogonThrottlingIsEnabled = true;
        LogonLockByClientAddressIsEnabled = false;
    }

    public void SetCustomUserManagementService<TUser, TService, [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TImplementation>()
        where TService : IUserManagementService<TUser>
        where TImplementation : class, TService
    {
        CustomUserManagementService = (typeof(TService), typeof(TImplementation));
    }

    public void SetUserAdditionalInformationProvider<TUser, [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TImplementation>()
        where TUser : User, new()
        where TImplementation : class, IUserAdditionalInformationProvider<TUser>
    {
        CustomUserAdditionalInformationProvider = (typeof(IUserAdditionalInformationProvider<TUser>), typeof(TImplementation));
    }

    public void SetUserAuthenticationService<TService, [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TImplementation>()
        where TService : IUserAuthenticator
        where TImplementation : class, TService
    {
        CustomAuthenticationService = (typeof(TService), typeof(TImplementation));
    }

    public void SetUserTokenRefresher<TService, [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TImplementation>()
        where TService : IUserTokenRefresher
        where TImplementation : class, TService
    {
        CustomUserTokenRefresher = (typeof(TService), typeof(TImplementation));
    }

    public void SetCurrentUserService<TService, [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TImplementation>()
        where TService : ICurrentUserService
        where TImplementation : class, ICurrentUserService
    {
        CustomCurrentUserService = (typeof(TService), typeof(TImplementation));
    }

    public void UseMultiFactorAuthentication<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TImplementation>()
    {
        MultiFactorAuthenticationIsActivated = true;
        ValidationCodeSender = typeof(TImplementation);
        ValidationCodeValidator = null;
    }

    public void UseMultiFactorAuthentication<
        [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TSenderImplementation,
        [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TCheckerImplementation>()
    {
        MultiFactorAuthenticationIsActivated = true;
        ValidationCodeSender = typeof(TSenderImplementation);
        ValidationCodeValidator = typeof(TCheckerImplementation);
    }

    public void UseMultiFactorAuthentication()
    {
        MultiFactorAuthenticationIsActivated = true;
    }

    /// <summary>
    /// Restores the default: a RegularUser must send the current password to change its password, and a missing
    /// value is refused. Cancels <see cref="DisableCurrentPasswordValidationOnPasswordChange"/> and
    /// <see cref="AllowMissingCurrentPasswordOnPasswordChangeUntil"/>.
    /// </summary>
    public void UseCurrentPasswordValidationOnPasswordChange()
    {
        ValidateCurrentPasswordOnPasswordChange = true;
        MissingCurrentPasswordAcceptedUntil = null;
    }

    /// <summary>
    /// Accepts a missing current password on a password change, with no end date. A current password that is sent
    /// is still compared, and a wrong one is refused. Cancels an earlier
    /// <see cref="AllowMissingCurrentPasswordOnPasswordChangeUntil"/>.
    /// </summary>
    public void DisableCurrentPasswordValidationOnPasswordChange()
    {
        ValidateCurrentPasswordOnPasswordChange = false;
        MissingCurrentPasswordAcceptedUntil = null;
    }

    /// <summary>
    /// Accepts a missing current password on a password change until <paramref name="until"/>, then refuses it,
    /// for a transition while clients are updated. A current password that is sent is still compared. The time is
    /// read from <see cref="TimeProvider.System"/>. Cancels an earlier
    /// <see cref="DisableCurrentPasswordValidationOnPasswordChange"/>.
    /// </summary>
    /// <param name="until">The first time at which a missing current password is refused.</param>
    public void AllowMissingCurrentPasswordOnPasswordChangeUntil(DateTimeOffset until)
    {
        ValidateCurrentPasswordOnPasswordChange = true;
        MissingCurrentPasswordAcceptedUntil = until;
    }

    /// <summary>
    /// Sets how many password hashes (PBKDF2) may run at once in the service provider; the default is half the
    /// processor count, at least one. Extra logins and password changes wait for a free slot, up to the limit set with
    /// <see cref="SetPasswordHashingWaitLimit"/>. The gate is created by the first <c>InjectSecurityServices</c> call
    /// of a service collection: a later call does not change it.
    /// </summary>
    /// <param name="concurrency">The number of hashes that may run at once; at least one.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="concurrency"/> is less than one.</exception>
    public void SetPasswordHashingConcurrency(int concurrency)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(concurrency, 1);
        PasswordHashingConcurrency = concurrency;
    }

    /// <summary>
    /// Sets how long a password hash waits for a free slot before it gives up with
    /// <see cref="PasswordHashingBusyException"/>, which the library's login and password endpoints answer with 503
    /// and a Retry-After header; the default is 30 seconds. The gate is created by the first
    /// <c>InjectSecurityServices</c> call of a service collection: a later call does not change it.
    /// </summary>
    /// <param name="waitLimit">The longest wait; more than zero.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="waitLimit"/> is zero or negative.</exception>
    public void SetPasswordHashingWaitLimit(TimeSpan waitLimit)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(waitLimit, TimeSpan.Zero);
        PasswordHashingWaitLimit = waitLimit;
    }

    /// <summary>
    /// Changes the rules that a new password must meet; the defaults are the rules of the Cauca password selection
    /// field. Existing passwords are never checked.
    /// </summary>
    /// <param name="configure">Changes the rules.</param>
    public void ConfigurePasswordRules(Action<PasswordRuleOptions> configure)
    {
        configure(PasswordRules);
    }

    /// <summary>
    /// Accepts any new password.
    /// </summary>
    public void DisablePasswordRules()
    {
        PasswordRules.IsEnabled = false;
    }

    internal static bool MissingCurrentPasswordIsAccepted(DateTimeOffset now)
    {
        return !ValidateCurrentPasswordOnPasswordChange || now < MissingCurrentPasswordAcceptedUntil;
    }

    public void DisableAuthenticationThrottling()
    {
        AuthenticationThrottlingIsEnabled = false;
    }

    public void DisableLogonThrottling()
    {
        LogonThrottlingIsEnabled = false;
    }

    public void UseLogonLockByClientAddress()
    {
        LogonLockByClientAddressIsEnabled = true;
    }

    public void UseCustomAuthenticationScheme(string scheme)
    {
        AuthenticationScheme = scheme;
    }

    public void SendEmailWhenUserAreBeingModified<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TImplementation>()
        where TImplementation : IEmailForUserModificationSender
    {
        EmailForUserModificationSender = typeof(TImplementation);
    }

    public void ManageDeviceWhenCreatingRegularUser<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)] TImplementation>()
        where TImplementation : IDeviceManager
    {
        DeviceManager = typeof(TImplementation);
    }
}