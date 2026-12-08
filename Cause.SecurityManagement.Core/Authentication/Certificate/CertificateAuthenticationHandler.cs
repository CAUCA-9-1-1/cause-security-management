using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Logging;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using System.Security.Claims;
using Cause.SecurityManagement.Core.Repositories;
using Cause.SecurityManagement.Core.Authentication.Exceptions;

namespace Cause.SecurityManagement.Core.Authentication.Certificate;

public class CertificateAuthenticationHandler(
    IOptionsMonitor<CertificateAuthenticationOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    ICertificateValidator certificateValidator,
    IExternalSystemRepository repository)
    : AuthenticationHandler<CertificateAuthenticationOptions>(options, logger, encoder)
{
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        try
        {
            certificateValidator.ValidateCertificate(Request.Headers);
            return AuthenticateResult.Success(await GenerateTicketAsync(Context.RequestAborted));
        }
        catch (DuplicateCertificateSubjectException exception)
        {
            Logger.LogError(exception,
                "Multiple active certificate-bound external systems share certificate subject DN {CertificateSubjectDn}. Deactivate the duplicates so exactly one remains.",
                exception.CertificateSubjectDn);
            throw;
        }
        catch (CertificateNotPresentException)
        {
            return AuthenticateResult.NoResult();
        }
        catch (OperationCanceledException) when (Context.RequestAborted.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            return AuthenticateResult.Fail(exception);
        }
    }

    private async Task<AuthenticationTicket> GenerateTicketAsync(CancellationToken cancellationToken)
    {
        var certificateSubjectDn = certificateValidator.GetUserDn();
        var externalSystem = await repository.GetByCertificateSubjectAsync(certificateSubjectDn, cancellationToken);
        if (externalSystem == null)
        {
            throw new ExternalSystemNotFound(certificateSubjectDn);
        }

        var claims = new[]
        {
            new Claim(ClaimTypes.Role, SecurityRoles.ExternalSystem),
            new Claim(ClaimTypes.Sid, externalSystem.Id.ToString()),
            new Claim(ClaimTypes.GivenName, externalSystem.Name),
            new Claim(ExternalSystemClaims.AuthenticationType, externalSystem.AuthenticationType.ToString()),
        };

        var claimsIdentity = new ClaimsIdentity(claims, nameof(CertificateAuthenticationHandler));
        return new AuthenticationTicket(new ClaimsPrincipal(claimsIdentity), nameof(CertificateAuthenticationHandler));
    }
}