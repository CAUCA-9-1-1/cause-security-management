using Cause.SecurityManagement.Core.Authentication;
using Cause.SecurityManagement.Core.Authentication.Certificate;
using Cause.SecurityManagement.Core.Authentication.MultiFactor;
using Cause.SecurityManagement.Core.Authentication.Throttling;
using Cause.SecurityManagement.Models;
using Cause.SecurityManagement.Models.Configuration;
using Cause.SecurityManagement.Models.DataTransferObjects.Management;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Services;
using Cause.SecurityManagement.Core.Services.Management;
using Cause.SecurityManagement.Core.Services.Passwords;
using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Core.VersionManagement;
using FluentValidation;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using System;

namespace Cause.SecurityManagement.Core;

public static class ServiceCollectionExtensions
{
    public static IServiceCollection InjectSecurityServices<TUser>(this IServiceCollection services, Action<SecurityManagementOptions> options = null) 
        where TUser : User, new()
    {
        var managementOptions = new SecurityManagementOptions();
        options?.Invoke(managementOptions);

        return services
            .AddBaseConfiguration<TUser>()
            .AddCredentialPrimitives(managementOptions)
            .AddScopedCustomServiceOrDefault<IUserManagementService<TUser>>(managementOptions.CustomUserManagementService, () => services.AddScoped<IUserManagementService<TUser>, UserManagementService<TUser>>())
            .AddScopedCustomServiceOrDefault<IUserAuthenticator>(managementOptions.CustomAuthenticationService, () => services.AddScoped<IUserAuthenticator, UserAuthenticator<TUser>>())
            .AddScopedCustomServiceOrDefault<IUserTokenRefresher>(managementOptions.CustomUserTokenRefresher, () => services.AddScoped<IUserTokenRefresher, UserTokenRefresher<TUser>>())
            .AddScopedCustomServiceOrDefault<ICurrentUserService>(managementOptions.CustomCurrentUserService, () => services.AddScoped<ICurrentUserService, CurrentUserService>())
            .AddScopedCustomServiceOrDefault<IUserAdditionalInformationProvider<TUser>>(managementOptions.CustomUserAdditionalInformationProvider, () => services.AddScoped<IUserAdditionalInformationProvider<TUser>, DefaultUserAdditionalInformationProvider<TUser>>())
            .AddScopedWhenImplementationIsKnown<IAuthenticationValidationCodeSender<TUser>>(managementOptions.ValidationCodeSender)
            .AddScopedWhenImplementationIsKnown<IAuthenticationValidationCodeValidator<TUser>>(managementOptions.ValidationCodeValidator)
            .AddScopedWhenImplementationIsKnown<IEmailForUserModificationSender>(managementOptions.EmailForUserModificationSender)
            .AddScopedWhenImplementationIsKnown<IDeviceManager>(managementOptions.DeviceManager);
    }

    private static IServiceCollection AddCredentialPrimitives(this IServiceCollection services, SecurityManagementOptions managementOptions)
    {
        services.AddOptions();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton(Options.Create(managementOptions.PasswordRules));
        services.TryAddSingleton<IStoredSecretFormatPolicy, StoredSecretFormatPolicy>();
        services.TryAddSingleton(_ => new PasswordHashingGate(managementOptions.PasswordHashingConcurrency, managementOptions.PasswordHashingWaitLimit));
        services.TryAddSingleton<IPasswordHashService>(provider => new PasswordHashService(
            provider.GetRequiredService<IStoredSecretFormatPolicy>(),
            provider.GetRequiredService<IOptions<SecurityConfiguration>>(),
            provider.GetRequiredService<PasswordHashingGate>(),
            PasswordHashService.DefaultIterationCount));
        services.TryAddSingleton<IPasswordRuleValidator, PasswordRuleValidator>();
        return services;
    }

    private static IServiceCollection AddBaseConfiguration<TUser>(this IServiceCollection services) where TUser : User, new()
    {
        services.TryAddSingleton<IHttpContextAccessor, HttpContextAccessor>();
        services.AddScoped<IAuthenticationMultiFactorHandler<TUser>, AuthenticationMultiFactorHandler<TUser>>();
        services.TryAddSingleton<ValidationCodeAttemptLimiter>();
        services.TryAddSingleton<AuthenticationRequestThrottle>();
        services.AddScoped<IMobileVersionValidator, MobileVersionValidator>();
        services.AddScoped<ITokenGenerator, TokenGenerator>();
        services.AddScoped<ITokenReader, TokenReader>();
        services.AddScoped<IExternalSystemAuthenticationService, ExternalSystemAuthenticationService>();
        services.AddScoped<IGroupManagementApiService, GroupManagementApiService<TUser>>();
        services.TryAddScoped<IExternalSystemManagementService, ExternalSystemManagementService<TUser>>();
        services.AddScoped<IUserSearchService, UserSearchService<TUser>>();
        services.AddScoped<IPermissionCatalogService, PermissionCatalogService<TUser>>();
        services.AddScoped<IUserPermissionDetailReader, UserPermissionDetailReader<TUser>>();
        services.AddScoped<IUserNameAvailabilityReader, UserNameAvailabilityReader<TUser>>();
        services.AddScoped<IValidator<GroupDto>, GroupDtoValidator>();
        services.TryAddScoped<IValidator<ExternalSystemCreationDto>, ExternalSystemCreationDtoValidator>();
        services.AddScoped<IAdministratorUserGenerator, AdministratorUserGenerator<TUser>>();
        services.AddScoped<IUserPermissionRepository, UserPermissionRepository<TUser>>();
        services.AddScoped<IUserRepository<TUser>>(provider => new UserRepository<TUser>(
            provider.GetRequiredService<IScopedDbContextProvider<TUser>>(),
            provider.GetService<ILogger<UserRepository<TUser>>>()));
        services.AddScoped<IGroupRepository, GroupRepository<TUser>>();
        services.AddScoped<IUserGroupRepository, UserGroupRepository<TUser>>();
        services.AddScoped<IGroupPermissionRepository, GroupPermissionRepository<TUser>>();
        services.AddScoped<IUserGroupPermissionService, UserGroupPermissionService>();
        services.AddScoped<IUserPermissionService, UserPermissionService>();
        services.AddScoped<IExternalSystemRepository, ExternalSystemRepository<TUser>>();
        services.AddScoped<IUserValidationCodeRepository, UserValidationCodeRepository<TUser>>();
        services.AddScoped<IScopedDbContextProvider<TUser>, ScopedDbContextProvider<TUser>>();
        services.AddScoped<ICertificateValidator, CertificateValidator>();
        services.AddScoped<IUserTokenGenerator, UserTokenGenerator<TUser>>();
        services.AddScoped<IPasswordSetupTokenValidator, PasswordSetupTokenValidator<TUser>>();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPostConfigureOptions<AuthorizationOptions>, DefaultPolicyFollowsFallbackPolicy>());
        return services;
    }

    internal static IServiceCollection AddScopedWhenImplementationIsKnown<T>(this IServiceCollection services, Type serviceType)
    {
        if (serviceType != null)
        {
            services.AddScoped(typeof(T), serviceType);
        }
        return services;
    }

    internal static IServiceCollection AddScopedCustomServiceOrDefault<TDefaultService>(this IServiceCollection services, (Type serviceType, Type implementationType)? customImplementation, Action defaultImplementation = null)
    {
        if (customImplementation.HasValue)
        {
            var (serviceType, implementationType) = customImplementation.Value;
            services.AddScoped(serviceType, implementationType);
            if (serviceType != typeof(TDefaultService))
                services.AddScoped(typeof(TDefaultService), implementationType);
        }
        else
        {
            defaultImplementation?.Invoke();
        }
        return services;
    }
}