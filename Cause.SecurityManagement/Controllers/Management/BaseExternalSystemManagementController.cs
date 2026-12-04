using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Services.Management;
using Cause.SecurityManagement.Models.DataTransferObjects.Management;
using FluentValidation;
using Microsoft.AspNetCore.Mvc;
using Swashbuckle.AspNetCore.Annotations;

namespace Cause.SecurityManagement.Controllers.Management;

/// <summary>
/// Abstract, fully asynchronous REST surface to manage external systems: list them, create a token system, generate
/// a new API key for a token system and deactivate a system. Subclass it in the host application to activate the
/// endpoints. Every action accepts the request's <see cref="CancellationToken"/> and threads it down to the database.
/// </summary>
/// <remarks>
/// The route declared here is unprefixed. A host reaching its management endpoints under a prefix re-declares
/// <c>[Route("api/[Controller]")]</c> on the subclass, which overrides this one.
///
/// <para>
/// Only callers in the regular-user or administrator role reach the actions: this controller carries
/// <c>[AuthorizeForUserAndAdministratorRoles]</c>, which combines with the attributes of the subclass (every
/// authorization attribute must succeed), so external-system, console-certificate and temporary-role principals are
/// always refused with 403. The host then decides who among the people may manage external systems in two steps, and
/// both are expected: declaratively, with <c>[UserWithPermission]</c> or <c>[AdministratorOrUserWithPermission]</c> on
/// the subclass, and by implementing <see cref="CanManageExternalSystemsAsync"/>, which every action asks first and
/// which answers 403 when it returns <c>false</c>. Without the permission attribute, every regular user or
/// administrator that the hook accepts reaches the endpoints.
/// </para>
/// <para>
/// A generated API key is returned once, by the response that creates it, with <c>Cache-Control: no-store</c>. It is
/// stored in the format the library currently writes (hashed once the upgrade date has passed) and cannot be read again. A new key and a deactivation also end the sessions of the system; an access token already issued stays valid until it expires.
/// </para>
/// </remarks>
/// <example>
/// <code>
/// [UserWithPermission(Permissions.CanManageExternalSystems)]
/// public class ExternalSystemManagementController(
///     IExternalSystemManagementService service,
///     IValidator&lt;ExternalSystemCreationDto&gt; validator,
///     IExternalSystemScope scope)
///     : BaseExternalSystemManagementController(service, validator)
/// {
///     protected override Task&lt;bool&gt; CanManageExternalSystemsAsync(CancellationToken cancellationToken)
///         => scope.CanManageExternalSystemsAsync(cancellationToken);
/// }
/// </code>
/// </example>
[AuthorizeForUserAndAdministratorRoles]
[Route("ExternalSystemManagement")]
public abstract class BaseExternalSystemManagementController(
    IExternalSystemManagementService externalSystemService,
    IValidator<ExternalSystemCreationDto> creationValidator)
    : Controller
{
    /// <summary>The translation key answered as the detail of the 409 for a certificate system.</summary>
    public const string CertificateSystemKey = "externalSystems.key.certificateSystem";

    /// <summary>The translation key answered as the detail of the 409 when the name of a new system is already used.</summary>
    public const string NameAlreadyUsedKey = "externalSystems.name.alreadyUsed";

    /// <summary>The translation key answered as the detail of the 409 for an inactive system.</summary>
    public const string InactiveSystemKey = "externalSystems.key.inactiveSystem";

    protected IExternalSystemManagementService ExternalSystemService = externalSystemService;

    [HttpGet]
    [ProducesResponseType<List<ExternalSystemDto>>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [SwaggerResponse(StatusCodes.Status200OK, "The external systems, with no API key", typeof(List<ExternalSystemDto>))]
    [SwaggerResponse(StatusCodes.Status401Unauthorized, "The caller is not authenticated")]
    [SwaggerResponse(StatusCodes.Status403Forbidden, "The caller is not a regular user or administrator, or the host does not allow this caller to manage external systems")]
    [SwaggerOperation(
        Summary = "Lists the external systems",
        Description = "Returns every external system, active or not, ordered by name, with its authentication type and certificate subject. The API key of a system is never returned. Requires a regular user or administrator that the host allows to manage external systems.")]
    public virtual async Task<ActionResult<List<ExternalSystemDto>>> GetExternalSystemsAsync(CancellationToken cancellationToken)
    {
        if (!await CanManageExternalSystemsAsync(cancellationToken))
            return StatusCode(StatusCodes.Status403Forbidden);

        return Ok(await ExternalSystemService.ListAsync(cancellationToken));
    }

    [HttpPost]
    [ProducesResponseType<ExternalSystemKeyDto>(StatusCodes.Status201Created)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status409Conflict)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [SwaggerResponse(StatusCodes.Status201Created, "The new system and its API key, which is shown only in this response", typeof(ExternalSystemKeyDto))]
    [SwaggerResponse(StatusCodes.Status400BadRequest, "The name is missing or longer than 50 characters", typeof(ValidationProblemDetails))]
    [SwaggerResponse(StatusCodes.Status401Unauthorized, "The caller is not authenticated")]
    [SwaggerResponse(StatusCodes.Status409Conflict, "A system with the same name already exists, compared case-insensitively; the detail is a translation key", typeof(ProblemDetails))]
    [SwaggerResponse(StatusCodes.Status403Forbidden, "The caller is not a regular user or administrator, or the host does not allow this caller to manage external systems")]
    [SwaggerOperation(
        Summary = "Creates a token external system",
        Description = "Creates an active system that logs in with an API key, and generates its key: 32 random bytes encoded in base64url. The key is returned in this response only, with Cache-Control: no-store; it is stored in the format the library currently writes (hashed once the upgrade date has passed) and cannot be read again. The name is required, at most 50 characters, and must not be used by another system, compared case-insensitively on the trimmed name (409). Requires a regular user or administrator that the host allows to manage external systems.")]
    public virtual async Task<ActionResult<ExternalSystemKeyDto>> CreateExternalSystemAsync([FromBody] ExternalSystemCreationDto? creation, CancellationToken cancellationToken)
    {
        if (!await CanManageExternalSystemsAsync(cancellationToken))
            return StatusCode(StatusCodes.Status403Forbidden);

        creation ??= new ExternalSystemCreationDto();
        var validation = await creationValidator.ValidateAsync(creation, cancellationToken);
        if (!validation.IsValid)
        {
            foreach (var error in validation.Errors)
                ModelState.AddModelError(error.PropertyName, error.ErrorMessage);
            return ValidationProblem(ModelState);
        }

        var result = await ExternalSystemService.CreateTokenSystemAsync(creation.Name, cancellationToken);
        if (result.Outcome == ExternalSystemKeyOutcome.NameAlreadyUsed)
            return Conflict(CreateConflict(NameAlreadyUsedKey));

        DisableCaching();
        return StatusCode(StatusCodes.Status201Created, result.Key);
    }

    [HttpPost("{externalSystemId:guid}/key")]
    [ProducesResponseType<ExternalSystemKeyDto>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status409Conflict)]
    [SwaggerResponse(StatusCodes.Status200OK, "The new API key, which is shown only in this response", typeof(ExternalSystemKeyDto))]
    [SwaggerResponse(StatusCodes.Status401Unauthorized, "The caller is not authenticated")]
    [SwaggerResponse(StatusCodes.Status403Forbidden, "The caller is not a regular user or administrator, or the host does not allow this caller to manage external systems")]
    [SwaggerResponse(StatusCodes.Status404NotFound, "No external system exists with the supplied identifier")]
    [SwaggerResponse(StatusCodes.Status409Conflict, "The system authenticates with a certificate, or is inactive; the detail is a translation key", typeof(ProblemDetails))]
    [SwaggerOperation(
        Summary = "Generates a new API key for a token external system",
        Description = "Replaces the API key of an active token system with a new random key and ends all of its sessions, so that the old key and the sessions it opened stop working, except that an access token already issued stays valid until it expires (15 minutes by default). The new key is returned in this response only, with Cache-Control: no-store; it is stored in the format the library currently writes (hashed once the upgrade date has passed) and cannot be read again. A certificate system has no key and an inactive system cannot receive one (409). Requires a regular user or administrator that the host allows to manage external systems.")]
    public virtual async Task<ActionResult<ExternalSystemKeyDto>> GenerateExternalSystemKeyAsync(Guid externalSystemId, CancellationToken cancellationToken)
    {
        if (!await CanManageExternalSystemsAsync(cancellationToken))
            return StatusCode(StatusCodes.Status403Forbidden);

        var result = await ExternalSystemService.GenerateNewKeyAsync(externalSystemId, cancellationToken);
        switch (result.Outcome)
        {
            case ExternalSystemKeyOutcome.Generated:
                DisableCaching();
                return Ok(result.Key);
            case ExternalSystemKeyOutcome.CertificateSystem:
                return Conflict(CreateConflict(CertificateSystemKey));
            case ExternalSystemKeyOutcome.InactiveSystem:
                return Conflict(CreateConflict(InactiveSystemKey));
            default:
                return NotFound();
        }
    }

    [HttpDelete("{externalSystemId:guid}")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [SwaggerResponse(StatusCodes.Status204NoContent, "The system is inactive and its sessions have ended; access tokens already issued stay valid until they expire")]
    [SwaggerResponse(StatusCodes.Status401Unauthorized, "The caller is not authenticated")]
    [SwaggerResponse(StatusCodes.Status403Forbidden, "The caller is not a regular user or administrator, or the host does not allow this caller to manage external systems")]
    [SwaggerResponse(StatusCodes.Status404NotFound, "No external system exists with the supplied identifier")]
    [SwaggerOperation(
        Summary = "Deactivates an external system",
        Description = "Marks the system inactive, which refuses its logins and refreshes, and ends all of its sessions; an access token already issued stays valid until it expires (15 minutes by default). The system is kept. Answers 204 as well when the system was already inactive. Requires a regular user or administrator that the host allows to manage external systems.")]
    public virtual async Task<ActionResult> DeactivateExternalSystemAsync(Guid externalSystemId, CancellationToken cancellationToken)
    {
        if (!await CanManageExternalSystemsAsync(cancellationToken))
            return StatusCode(StatusCodes.Status403Forbidden);

        return await ExternalSystemService.DeactivateAsync(externalSystemId, cancellationToken) ? NoContent() : NotFound();
    }

    /// <summary>Whether the current caller may manage external systems.</summary>
    /// <remarks>
    /// Called first by every action, before any data is read or written; <c>false</c> answers 403. Abstract rather
    /// than defaulting to <c>true</c>, so that a host cannot forget the decision: a host with no rule beyond its
    /// permission attribute writes an explicit <c>true</c>. The hook runs in addition to the role requirement of this
    /// controller and to the host permission attribute, never instead of them.
    /// </remarks>
    /// <param name="cancellationToken">Cancels the decision.</param>
    protected abstract Task<bool> CanManageExternalSystemsAsync(CancellationToken cancellationToken);

    private void DisableCaching()
    {
        Response.Headers.CacheControl = "no-store";
    }

    private static ProblemDetails CreateConflict(string detail)
    {
        return new ProblemDetails
        {
            Status = StatusCodes.Status409Conflict,
            Detail = detail,
        };
    }
}
