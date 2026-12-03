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

    /// <summary>
    /// When set, the previous formats of stored passwords, session tokens and API keys are still written until this
    /// time. Reset to <c>null</c> by the options constructor; set it through <see cref="DelayStoredSecretUpgradeUntil"/>.
    /// </summary>
    public static DateTimeOffset? StoredSecretUpgradeDelayedUntil { get; private set; }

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
        StoredSecretUpgradeDelayedUntil = null;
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
    /// Keeps writing the previous formats of stored passwords, session tokens and API keys until
    /// <paramref name="until"/>, then writes the current ones, so that a rolling update or a rollback before that time
    /// leaves no value that the previous version cannot read. Both formats are always read. The time is read from
    /// <see cref="TimeProvider"/>. Without this call the current formats are written immediately.
    /// </summary>
    /// <param name="until">The first time at which the current formats are written.</param>
    public void DelayStoredSecretUpgradeUntil(DateTimeOffset until)
    {
        StoredSecretUpgradeDelayedUntil = until;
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