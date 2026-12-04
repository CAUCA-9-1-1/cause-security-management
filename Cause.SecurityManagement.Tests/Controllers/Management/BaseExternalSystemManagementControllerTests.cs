using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Cause.SecurityManagement.Controllers.Management;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Services.Management;
using Cause.SecurityManagement.Models.DataTransferObjects.Management;
using FluentValidation;
using FluentValidation.Results;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Infrastructure;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using NSubstitute;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Controllers.Management
{
    [TestFixture]
    public class BaseExternalSystemManagementControllerTests
    {
        private IExternalSystemManagementService service;
        private IValidator<ExternalSystemCreationDto> validator;
        private TestableExternalSystemManagementController controller;

        [SetUp]
        public void SetUp()
        {
            service = Substitute.For<IExternalSystemManagementService>();
            validator = Substitute.For<IValidator<ExternalSystemCreationDto>>();
            validator.ValidateAsync(Arg.Any<ExternalSystemCreationDto>(), Arg.Any<CancellationToken>()).Returns(new ValidationResult());
            controller = new TestableExternalSystemManagementController(service, validator)
            {
                ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() },
                ProblemDetailsFactory = new TestProblemDetailsFactory(),
            };
        }

        [Test]
        public async Task HookRefusing_EveryAction_ShouldReturn403WithoutCallingTheService()
        {
            controller.Allowed = false;
            var systemId = Guid.NewGuid();

            var results = new ActionResult[]
            {
                (await controller.GetExternalSystemsAsync(CancellationToken.None)).Result,
                (await controller.CreateExternalSystemAsync(new ExternalSystemCreationDto { Name = "Billing" }, CancellationToken.None)).Result,
                (await controller.GenerateExternalSystemKeyAsync(systemId, CancellationToken.None)).Result,
                await controller.DeactivateExternalSystemAsync(systemId, CancellationToken.None),
            };

            results.Should().OnlyContain(result => result is StatusCodeResult && ((StatusCodeResult)result).StatusCode == StatusCodes.Status403Forbidden);
            controller.HookCalls.Should().Be(4);
            service.ReceivedCalls().Should().BeEmpty();
            await validator.DidNotReceive().ValidateAsync(Arg.Any<ExternalSystemCreationDto>(), Arg.Any<CancellationToken>());
            controller.Response.Headers.CacheControl.ToString().Should().BeEmpty();
        }

        [Test]
        public void Controller_ShouldRequireARegularUserOrAnAdministratorInAdditionToTheHostAttributes()
        {
            var attribute = typeof(BaseExternalSystemManagementController).GetCustomAttributes(typeof(Microsoft.AspNetCore.Authorization.AuthorizeAttribute), true)
                .Should().ContainSingle().Subject.Should().BeAssignableTo<Microsoft.AspNetCore.Authorization.AuthorizeAttribute>().Subject;

            attribute.Roles.Should().Be(SecurityRoles.User + "," + SecurityRoles.Administrator);
        }

        [Test]
        public async Task GetExternalSystems_ShouldReturnOkWithTheList()
        {
            var systems = new List<ExternalSystemDto> { new() { Id = Guid.NewGuid(), Name = "Billing", IsActive = true } };
            service.ListAsync(Arg.Any<CancellationToken>()).Returns(systems);

            var result = await controller.GetExternalSystemsAsync(CancellationToken.None);

            result.Result.Should().BeOfType<OkObjectResult>().Which.Value.Should().BeSameAs(systems);
        }

        [Test]
        public async Task ValidCreation_CreateExternalSystem_ShouldReturnCreatedWithTheKeyAndNoStore()
        {
            var key = new ExternalSystemKeyDto { Id = Guid.NewGuid(), Name = "Billing", ApiKey = "generated-key" };
            service.CreateTokenSystemAsync("Billing", Arg.Any<CancellationToken>()).Returns(new ExternalSystemKeyResult(ExternalSystemKeyOutcome.Generated, key));

            var result = await controller.CreateExternalSystemAsync(new ExternalSystemCreationDto { Name = "Billing" }, CancellationToken.None);

            var objectResult = result.Result.Should().BeOfType<ObjectResult>().Subject;
            objectResult.StatusCode.Should().Be(StatusCodes.Status201Created);
            objectResult.Value.Should().BeSameAs(key);
            controller.Response.Headers.CacheControl.ToString().Should().Be("no-store");
        }

        [Test]
        public async Task NameAlreadyUsed_CreateExternalSystem_ShouldReturnConflictWithATranslationKeyAndNoCaching()
        {
            service.CreateTokenSystemAsync("Billing", Arg.Any<CancellationToken>())
                .Returns(new ExternalSystemKeyResult(ExternalSystemKeyOutcome.NameAlreadyUsed));

            var result = await controller.CreateExternalSystemAsync(new ExternalSystemCreationDto { Name = "Billing" }, CancellationToken.None);

            var conflict = result.Result.Should().BeOfType<ConflictObjectResult>().Subject;
            var problem = conflict.Value.Should().BeOfType<ProblemDetails>().Subject;
            problem.Status.Should().Be(StatusCodes.Status409Conflict);
            problem.Detail.Should().Be(BaseExternalSystemManagementController.NameAlreadyUsedKey);
            controller.Response.Headers.CacheControl.ToString().Should().BeEmpty();
        }

        [Test]
        public async Task InvalidCreation_CreateExternalSystem_ShouldReturnValidationProblemAndCreateNothing()
        {
            validator.ValidateAsync(Arg.Any<ExternalSystemCreationDto>(), Arg.Any<CancellationToken>())
                .Returns(new ValidationResult([new ValidationFailure(nameof(ExternalSystemCreationDto.Name), "'Name' must not be empty.")]));

            var result = await controller.CreateExternalSystemAsync(new ExternalSystemCreationDto(), CancellationToken.None);

            var objectResult = result.Result.Should().BeAssignableTo<ObjectResult>().Subject;
            objectResult.StatusCode.Should().Be(StatusCodes.Status400BadRequest);
            objectResult.Value.Should().BeOfType<ValidationProblemDetails>().Which.Errors.Should().ContainKey("Name");
            await service.DidNotReceive().CreateTokenSystemAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
            controller.Response.Headers.CacheControl.ToString().Should().BeEmpty();
        }

        [Test]
        public async Task MissingBody_CreateExternalSystem_ShouldValidateAnEmptyCreation()
        {
            service.CreateTokenSystemAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(new ExternalSystemKeyResult(ExternalSystemKeyOutcome.Generated, new ExternalSystemKeyDto()));

            await controller.CreateExternalSystemAsync(null, CancellationToken.None);

            await validator.Received(1).ValidateAsync(Arg.Is<ExternalSystemCreationDto>(creation => creation.Name == null), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task GeneratedKey_GenerateExternalSystemKey_ShouldReturnOkWithTheKeyAndNoStore()
        {
            var key = new ExternalSystemKeyDto { Id = Guid.NewGuid(), Name = "Billing", ApiKey = "generated-key" };
            service.GenerateNewKeyAsync(key.Id, Arg.Any<CancellationToken>())
                .Returns(new ExternalSystemKeyResult(ExternalSystemKeyOutcome.Generated, key));

            var result = await controller.GenerateExternalSystemKeyAsync(key.Id, CancellationToken.None);

            result.Result.Should().BeOfType<OkObjectResult>().Which.Value.Should().BeSameAs(key);
            controller.Response.Headers.CacheControl.ToString().Should().Be("no-store");
        }

        [Test]
        public async Task UnknownSystem_GenerateExternalSystemKey_ShouldReturnNotFound()
        {
            service.GenerateNewKeyAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>())
                .Returns(new ExternalSystemKeyResult(ExternalSystemKeyOutcome.NotFound));

            var result = await controller.GenerateExternalSystemKeyAsync(Guid.NewGuid(), CancellationToken.None);

            result.Result.Should().BeOfType<NotFoundResult>();
            controller.Response.Headers.CacheControl.ToString().Should().BeEmpty();
        }
        [TestCase(ExternalSystemKeyOutcome.CertificateSystem, BaseExternalSystemManagementController.CertificateSystemKey)]
        [TestCase(ExternalSystemKeyOutcome.InactiveSystem, BaseExternalSystemManagementController.InactiveSystemKey)]
        public async Task CertificateOrInactiveSystem_GenerateExternalSystemKey_ShouldReturnConflictWithATranslationKey(ExternalSystemKeyOutcome outcome, string expectedKey)
        {
            service.GenerateNewKeyAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>()).Returns(new ExternalSystemKeyResult(outcome));

            var result = await controller.GenerateExternalSystemKeyAsync(Guid.NewGuid(), CancellationToken.None);

            var conflict = result.Result.Should().BeOfType<ConflictObjectResult>().Subject;
            var problem = conflict.Value.Should().BeOfType<ProblemDetails>().Subject;
            problem.Status.Should().Be(StatusCodes.Status409Conflict);
            problem.Detail.Should().Be(expectedKey);
            controller.Response.Headers.CacheControl.ToString().Should().BeEmpty();
        }

        [Test]
        public async Task KnownSystem_DeactivateExternalSystem_ShouldReturnNoContent()
        {
            var systemId = Guid.NewGuid();
            service.DeactivateAsync(systemId, Arg.Any<CancellationToken>()).Returns(true);

            var result = await controller.DeactivateExternalSystemAsync(systemId, CancellationToken.None);

            result.Should().BeOfType<NoContentResult>();
        }

        [Test]
        public async Task UnknownSystem_DeactivateExternalSystem_ShouldReturnNotFound()
        {
            service.DeactivateAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>()).Returns(false);

            var result = await controller.DeactivateExternalSystemAsync(Guid.NewGuid(), CancellationToken.None);

            result.Should().BeOfType<NotFoundResult>();
        }

        private sealed class TestableExternalSystemManagementController(
            IExternalSystemManagementService externalSystemService,
            IValidator<ExternalSystemCreationDto> creationValidator)
            : BaseExternalSystemManagementController(externalSystemService, creationValidator)
        {
            public bool Allowed { get; set; } = true;

            public int HookCalls { get; private set; }

            protected override Task<bool> CanManageExternalSystemsAsync(CancellationToken cancellationToken)
            {
                HookCalls++;
                return Task.FromResult(Allowed);
            }
        }

        private sealed class TestProblemDetailsFactory : ProblemDetailsFactory
        {
            public override ProblemDetails CreateProblemDetails(
                HttpContext httpContext, int? statusCode = null, string title = null,
                string type = null, string detail = null, string instance = null)
                => new() { Status = statusCode };

            public override ValidationProblemDetails CreateValidationProblemDetails(
                HttpContext httpContext, ModelStateDictionary modelStateDictionary, int? statusCode = null,
                string title = null, string type = null, string detail = null, string instance = null)
                => new(modelStateDictionary) { Status = statusCode ?? StatusCodes.Status400BadRequest };
        }
    }
}
