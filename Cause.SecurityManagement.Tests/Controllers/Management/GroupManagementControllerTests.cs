using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Cause.SecurityManagement.Controllers.Management;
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
    public class GroupManagementControllerTests
    {
        private IGroupManagementApiService groupService;
        private IValidator<GroupDto> validator;
        private IGroupManagementAuthorizer authorizer;
        private TestableGroupManagementController controller;

        [SetUp]
        public void SetUp()
        {
            groupService = Substitute.For<IGroupManagementApiService>();
            validator = Substitute.For<IValidator<GroupDto>>();
            authorizer = Substitute.For<IGroupManagementAuthorizer>();
            groupService.GroupExistsAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>()).Returns(true);
            groupService.IsGroupNameAvailableAsync(Arg.Any<string>(), Arg.Any<Guid?>(), Arg.Any<CancellationToken>()).Returns(true);
            groupService.GetUnassignableMemberIdsAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>()).Returns(Array.Empty<Guid>());
            authorizer.CanManageGroupAsync(Arg.Any<Guid>(), Arg.Any<bool>(), Arg.Any<CancellationToken>()).Returns(true);
            authorizer.CanGrantPermissionsAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>()).Returns(true);
            authorizer.CanChangeMembershipAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>()).Returns(true);
            controller = new TestableGroupManagementController(groupService, validator, authorizer)
            {
                ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() },
                ProblemDetailsFactory = new TestProblemDetailsFactory(),
            };
        }

        [Test]
        public async Task WhenGroupExists_DeleteGroup_ShouldReturnNoContent()
        {
            var groupId = Guid.NewGuid();
            groupService.DeleteGroupAsync(groupId, Arg.Any<CancellationToken>()).Returns(true);

            var result = await controller.DeleteGroupAsync(groupId, CancellationToken.None);

            result.Should().BeOfType<NoContentResult>();
            await authorizer.Received(1).CanManageGroupAsync(groupId, false, Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task WhenGroupDoesNotExist_DeleteGroup_ShouldReturnNotFound()
        {
            groupService.DeleteGroupAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>()).Returns(false);

            var result = await controller.DeleteGroupAsync(Guid.NewGuid(), CancellationToken.None);

            result.Should().BeOfType<NotFoundResult>();
        }

        [Test]
        public async Task WhenCallerMayNotManageGroup_DeleteGroup_ShouldReturnForbiddenWithoutDeleting()
        {
            var groupId = Guid.NewGuid();
            authorizer.CanManageGroupAsync(groupId, false, Arg.Any<CancellationToken>()).Returns(false);

            var result = await controller.DeleteGroupAsync(groupId, CancellationToken.None);

            result.Should().BeOfType<StatusCodeResult>().Which.StatusCode.Should().Be(StatusCodes.Status403Forbidden);
            await groupService.DidNotReceive().DeleteGroupAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task WhenGroupIsValid_SaveGroup_ShouldReturnOkWithSavedGroup()
        {
            var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
            var saved = new GroupDto { Id = group.Id, Name = "Dispatchers" };
            ArrangeValidGroup(group, new GroupChanges { GroupId = group.Id });
            groupService.SaveGroupAsync(group, Arg.Any<CancellationToken>()).Returns(saved);

            var result = await controller.SaveGroupAsync(group, CancellationToken.None);

            result.Result.Should().BeOfType<OkObjectResult>().Which.Value.Should().Be(saved);
        }

        [Test]
        public async Task WhenGroupIsInvalid_SaveGroup_ShouldReturnBadRequestBeforeAnyLookupOrHook()
        {
            var group = new GroupDto { Id = Guid.NewGuid() };
            validator.ValidateAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>())
                .Returns(new ValidationResult(new[] { new ValidationFailure("Name", "Name is required") }));

            var result = await controller.SaveGroupAsync(group, CancellationToken.None);

            result.Result.Should().BeAssignableTo<ObjectResult>().Which.StatusCode.Should().Be(StatusCodes.Status400BadRequest);
            await groupService.DidNotReceive().GroupExistsAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>());
            await groupService.DidNotReceive().GetChangesAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
            await groupService.DidNotReceive().SaveGroupAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
            await authorizer.DidNotReceive().CanManageGroupAsync(Arg.Any<Guid>(), Arg.Any<bool>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task WhenGroupAlreadyExists_SaveGroup_ShouldPassIsNewGroupFalseToTheManageHook()
        {
            var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
            ArrangeValidGroup(group, new GroupChanges { GroupId = group.Id }, groupExists: true);
            groupService.SaveGroupAsync(group, Arg.Any<CancellationToken>()).Returns(group);

            await controller.SaveGroupAsync(group, CancellationToken.None);

            await authorizer.Received(1).CanManageGroupAsync(group.Id, false, Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task WhenGroupIsNew_SaveGroup_ShouldPassIsNewGroupTrueToTheManageHook()
        {
            var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
            ArrangeValidGroup(group, new GroupChanges { GroupId = group.Id, IsNewGroup = true }, groupExists: false);
            groupService.SaveGroupAsync(group, Arg.Any<CancellationToken>()).Returns(group);

            await controller.SaveGroupAsync(group, CancellationToken.None);

            await authorizer.Received(1).CanManageGroupAsync(group.Id, true, Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task WhenSaving_SaveGroup_ShouldRunTheManageHookBeforeTheGroupContentIsCompared()
        {
            var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
            ArrangeValidGroup(group, new GroupChanges { GroupId = group.Id });
            groupService.SaveGroupAsync(group, Arg.Any<CancellationToken>()).Returns(group);

            await controller.SaveGroupAsync(group, CancellationToken.None);

            Received.InOrder(() =>
            {
                authorizer.CanManageGroupAsync(group.Id, false, Arg.Any<CancellationToken>());
                groupService.IsGroupNameAvailableAsync(group.Name, group.Id, Arg.Any<CancellationToken>());
                groupService.GetUnassignableMemberIdsAsync(group, Arg.Any<CancellationToken>());
                groupService.GetChangesAsync(group, Arg.Any<CancellationToken>());
                groupService.SaveGroupAsync(group, Arg.Any<CancellationToken>());
            });
        }

        [Test]
        public async Task WhenCallerMayNotManageGroup_SaveGroup_ShouldReturnForbiddenWithoutReadingOrSaving()
        {
            var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
            ArrangeValidGroup(group, new GroupChanges
            {
                GroupId = group.Id,
                GrantedModulePermissionIds = new[] { Guid.NewGuid() },
                AddedUserIds = new[] { Guid.NewGuid() },
            });
            authorizer.CanManageGroupAsync(group.Id, Arg.Any<bool>(), Arg.Any<CancellationToken>()).Returns(false);

            var result = await controller.SaveGroupAsync(group, CancellationToken.None);

            AssertForbidden(result);
            await groupService.DidNotReceive().GetUnassignableMemberIdsAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
            await groupService.DidNotReceive().GetChangesAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
            await groupService.DidNotReceive().SaveGroupAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
            await authorizer.DidNotReceive().CanGrantPermissionsAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>());
            await authorizer.DidNotReceive().CanChangeMembershipAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task WhenAnAddedMemberIsUnknownOrInactive_SaveGroup_ShouldReturnBadRequestOnUsersBeforeTheDiff()
        {
            var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
            ArrangeValidGroup(group, new GroupChanges { GroupId = group.Id });
            groupService.GetUnassignableMemberIdsAsync(group, Arg.Any<CancellationToken>()).Returns(new[] { Guid.NewGuid() });

            var result = await controller.SaveGroupAsync(group, CancellationToken.None);

            var objectResult = result.Result.Should().BeAssignableTo<ObjectResult>().Which;
            objectResult.StatusCode.Should().Be(StatusCodes.Status400BadRequest);
            objectResult.Value.Should().BeOfType<ValidationProblemDetails>().Which.Errors.Should().ContainKey("Users");
            await groupService.DidNotReceive().GetChangesAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
            await groupService.DidNotReceive().SaveGroupAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task WhenGrantedPermissionsAndGrantIsRefused_SaveGroup_ShouldReturnForbiddenWithoutSaving()
        {
            var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
            var changes = new GroupChanges { GroupId = group.Id, GrantedModulePermissionIds = new[] { Guid.NewGuid() } };
            ArrangeValidGroup(group, changes);
            authorizer.CanGrantPermissionsAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>()).Returns(false);

            var result = await controller.SaveGroupAsync(group, CancellationToken.None);

            AssertForbidden(result);
            await authorizer.Received(1).CanGrantPermissionsAsync(changes, Arg.Any<CancellationToken>());
            await groupService.DidNotReceive().SaveGroupAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task WhenOnlyDeniedPermissionsChangeAndGrantIsRefused_SaveGroup_ShouldReturnForbiddenWithoutSaving()
        {
            var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
            ArrangeValidGroup(group, new GroupChanges { GroupId = group.Id, DeniedModulePermissionIds = new[] { Guid.NewGuid() } });
            authorizer.CanGrantPermissionsAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>()).Returns(false);

            var result = await controller.SaveGroupAsync(group, CancellationToken.None);

            AssertForbidden(result);
            await groupService.DidNotReceive().SaveGroupAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task WhenOnlyAllowedPermissionsAreRemovedAndGrantIsRefused_SaveGroup_ShouldReturnForbiddenWithoutSaving()
        {
            var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
            ArrangeValidGroup(group, new GroupChanges { GroupId = group.Id, RemovedAllowedModulePermissionIds = new[] { Guid.NewGuid() } });
            authorizer.CanGrantPermissionsAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>()).Returns(false);

            var result = await controller.SaveGroupAsync(group, CancellationToken.None);

            AssertForbidden(result);
            await groupService.DidNotReceive().SaveGroupAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task WhenOnlyDenialsAreLiftedAndGrantIsRefused_SaveGroup_ShouldReturnForbiddenWithoutSaving()
        {
            var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
            ArrangeValidGroup(group, new GroupChanges { GroupId = group.Id, RemovedDeniedModulePermissionIds = new[] { Guid.NewGuid() } });
            authorizer.CanGrantPermissionsAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>()).Returns(false);

            var result = await controller.SaveGroupAsync(group, CancellationToken.None);

            AssertForbidden(result);
            await groupService.DidNotReceive().SaveGroupAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task WhenOnlyAssignableByAllUsersChangesAndGrantIsRefused_SaveGroup_ShouldReturnForbiddenWithoutSaving()
        {
            var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers", AssignableByAllUsers = true };
            var changes = new GroupChanges { GroupId = group.Id, AssignableByAllUsersChanged = true, AssignableByAllUsers = true };
            ArrangeValidGroup(group, changes);
            authorizer.CanGrantPermissionsAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>()).Returns(false);

            var result = await controller.SaveGroupAsync(group, CancellationToken.None);

            AssertForbidden(result);
            await authorizer.Received(1).CanGrantPermissionsAsync(changes, Arg.Any<CancellationToken>());
            await groupService.DidNotReceive().SaveGroupAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task WhenMembersAreAddedAndMembershipIsRefused_SaveGroup_ShouldReturnForbiddenWithoutSaving()
        {
            var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
            var changes = new GroupChanges
            {
                GroupId = group.Id,
                AddedUserIds = new[] { Guid.NewGuid() },
                RemovedUserIds = new[] { Guid.NewGuid() },
            };
            ArrangeValidGroup(group, changes);
            authorizer.CanChangeMembershipAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>()).Returns(false);

            var result = await controller.SaveGroupAsync(group, CancellationToken.None);

            AssertForbidden(result);
            await authorizer.Received(1).CanChangeMembershipAsync(changes, Arg.Any<CancellationToken>());
            await groupService.DidNotReceive().SaveGroupAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task WhenOnlyMembersAreRemovedAndMembershipIsRefused_SaveGroup_ShouldReturnForbiddenWithoutSaving()
        {
            var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
            var changes = new GroupChanges { GroupId = group.Id, RemovedUserIds = new[] { Guid.NewGuid() } };
            ArrangeValidGroup(group, changes);
            authorizer.CanChangeMembershipAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>()).Returns(false);

            var result = await controller.SaveGroupAsync(group, CancellationToken.None);

            AssertForbidden(result);
            await authorizer.Received(1).CanChangeMembershipAsync(changes, Arg.Any<CancellationToken>());
            await groupService.DidNotReceive().SaveGroupAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task WhenOnlyTheNameChanges_SaveGroup_ShouldNotCallGrantOrMembershipHooks()
        {
            var group = new GroupDto { Id = Guid.NewGuid(), Name = "Renamed" };
            ArrangeValidGroup(group, new GroupChanges { GroupId = group.Id });
            groupService.SaveGroupAsync(group, Arg.Any<CancellationToken>()).Returns(group);

            var result = await controller.SaveGroupAsync(group, CancellationToken.None);

            result.Result.Should().BeOfType<OkObjectResult>();
            await authorizer.Received(1).CanManageGroupAsync(group.Id, false, Arg.Any<CancellationToken>());
            await authorizer.DidNotReceive().CanGrantPermissionsAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>());
            await authorizer.DidNotReceive().CanChangeMembershipAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task WhenOnlyPermissionsChange_SaveGroup_ShouldNotCallMembershipHook()
        {
            var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
            var changes = new GroupChanges { GroupId = group.Id, GrantedModulePermissionIds = new[] { Guid.NewGuid() } };
            ArrangeValidGroup(group, changes);
            groupService.SaveGroupAsync(group, Arg.Any<CancellationToken>()).Returns(group);

            await controller.SaveGroupAsync(group, CancellationToken.None);

            await authorizer.Received(1).CanGrantPermissionsAsync(changes, Arg.Any<CancellationToken>());
            await authorizer.DidNotReceive().CanChangeMembershipAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task WhenOnlyMembersChange_SaveGroup_ShouldNotCallGrantHook()
        {
            var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
            var changes = new GroupChanges { GroupId = group.Id, AddedUserIds = new[] { Guid.NewGuid() } };
            ArrangeValidGroup(group, changes);
            groupService.SaveGroupAsync(group, Arg.Any<CancellationToken>()).Returns(group);

            await controller.SaveGroupAsync(group, CancellationToken.None);

            await authorizer.Received(1).CanChangeMembershipAsync(changes, Arg.Any<CancellationToken>());
            await authorizer.DidNotReceive().CanGrantPermissionsAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task WhenGroupExists_GetGroup_ShouldReturnOkWithGroup()
        {
            var groupId = Guid.NewGuid();
            var group = new GroupDto { Id = groupId, Name = "Dispatchers" };
            groupService.GetGroupAsync(groupId, Arg.Any<CancellationToken>()).Returns(group);

            var result = await controller.GetGroupAsync(groupId, CancellationToken.None);

            result.Result.Should().BeOfType<OkObjectResult>().Which.Value.Should().Be(group);
            Received.InOrder(() =>
            {
                authorizer.CanManageGroupAsync(groupId, false, Arg.Any<CancellationToken>());
                groupService.GetGroupAsync(groupId, Arg.Any<CancellationToken>());
            });
        }

        [Test]
        public async Task WhenGroupDoesNotExist_GetGroup_ShouldReturnNotFound()
        {
            groupService.GetGroupAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>()).Returns((GroupDto)null);

            var result = await controller.GetGroupAsync(Guid.NewGuid(), CancellationToken.None);

            result.Result.Should().BeOfType<NotFoundResult>();
        }

        [Test]
        public async Task WhenCallerMayNotManageGroup_GetGroup_ShouldReturnForbiddenWithoutReading()
        {
            var groupId = Guid.NewGuid();
            authorizer.CanManageGroupAsync(groupId, false, Arg.Any<CancellationToken>()).Returns(false);

            var result = await controller.GetGroupAsync(groupId, CancellationToken.None);

            AssertForbidden(result);
            await groupService.DidNotReceive().GetGroupAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task WhenNameIsAvailable_GetGroupNameAvailability_ShouldReturnOkWithIsAvailableTrue()
        {
            var groupId = Guid.NewGuid();
            groupService.IsGroupNameAvailableAsync("Dispatchers", groupId, Arg.Any<CancellationToken>()).Returns(true);

            var result = await controller.GetGroupNameAvailabilityAsync("Dispatchers", groupId, CancellationToken.None);

            result.Result.Should().BeOfType<OkObjectResult>().Which.Value.Should().BeOfType<GroupNameAvailabilityDto>()
                .Which.IsAvailable.Should().BeTrue();
        }

        [Test]
        public async Task WhenNameIsTaken_GetGroupNameAvailability_ShouldReturnOkWithIsAvailableFalse()
        {
            var groupId = Guid.NewGuid();
            groupService.IsGroupNameAvailableAsync("Dispatchers", groupId, Arg.Any<CancellationToken>()).Returns(false);

            var result = await controller.GetGroupNameAvailabilityAsync("Dispatchers", groupId, CancellationToken.None);

            result.Result.Should().BeOfType<OkObjectResult>().Which.Value.Should().BeOfType<GroupNameAvailabilityDto>()
                .Which.IsAvailable.Should().BeFalse();
        }

        [Test]
        public async Task WhenNameIsBlank_GetGroupNameAvailability_ShouldReturnOkWithIsAvailableFalse()
        {
            var groupId = Guid.NewGuid();
            groupService.IsGroupNameAvailableAsync("  ", groupId, Arg.Any<CancellationToken>()).Returns(false);

            var result = await controller.GetGroupNameAvailabilityAsync("  ", groupId, CancellationToken.None);

            result.Result.Should().BeOfType<OkObjectResult>().Which.Value.Should().BeOfType<GroupNameAvailabilityDto>()
                .Which.IsAvailable.Should().BeFalse();
        }

        [Test]
        public async Task WhenChecking_GetGroupNameAvailability_ShouldExcludeTheGivenGroupFromTheConflictCheck()
        {
            var groupId = Guid.NewGuid();

            await controller.GetGroupNameAvailabilityAsync("Dispatchers", groupId, CancellationToken.None);

            await groupService.Received(1).IsGroupNameAvailableAsync("Dispatchers", groupId, Arg.Any<CancellationToken>());
        }

        [TestCase(true, false)]
        [TestCase(false, true)]
        public async Task WhenChecking_GetGroupNameAvailability_ShouldPassIsNewGroupToTheManageHook(bool groupExists, bool expectedIsNewGroup)
        {
            var groupId = Guid.NewGuid();
            groupService.GroupExistsAsync(groupId, Arg.Any<CancellationToken>()).Returns(groupExists);

            await controller.GetGroupNameAvailabilityAsync("Dispatchers", groupId, CancellationToken.None);

            await authorizer.Received(1).CanManageGroupAsync(groupId, expectedIsNewGroup, Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task WhenCallerMayNotManageGroup_GetGroupNameAvailability_ShouldReturnForbiddenWithoutReadingNames()
        {
            var groupId = Guid.NewGuid();
            authorizer.CanManageGroupAsync(groupId, Arg.Any<bool>(), Arg.Any<CancellationToken>()).Returns(false);

            var result = await controller.GetGroupNameAvailabilityAsync("Dispatchers", groupId, CancellationToken.None);

            result.Result.Should().BeOfType<StatusCodeResult>().Which.StatusCode.Should().Be(StatusCodes.Status403Forbidden);
            await groupService.DidNotReceive().IsGroupNameAvailableAsync(Arg.Any<string>(), Arg.Any<Guid?>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task WhenGroupIdBindingFailed_GetGroupNameAvailability_ShouldReturnBadRequestWithoutAnyLookup()
        {
            controller.ModelState.AddModelError("groupId", "A value for the groupId parameter was not provided.");

            var result = await controller.GetGroupNameAvailabilityAsync("Dispatchers", Guid.Empty, CancellationToken.None);

            var objectResult = result.Result.Should().BeAssignableTo<ObjectResult>().Which;
            objectResult.StatusCode.Should().Be(StatusCodes.Status400BadRequest);
            objectResult.Value.Should().BeOfType<ValidationProblemDetails>().Which.Errors.Should().ContainKey("groupId");
            await groupService.DidNotReceive().GroupExistsAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>());
            await authorizer.DidNotReceive().CanManageGroupAsync(Arg.Any<Guid>(), Arg.Any<bool>(), Arg.Any<CancellationToken>());
            await groupService.DidNotReceive().IsGroupNameAvailableAsync(Arg.Any<string>(), Arg.Any<Guid?>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public void WhenReadingTheActionContract_GetGroupNameAvailability_ShouldRequireGroupIdBinding()
        {
            var parameter = typeof(BaseGroupManagementController)
                .GetMethod(nameof(BaseGroupManagementController.GetGroupNameAvailabilityAsync))!
                .GetParameters()
                .Single(candidate => candidate.Name == "groupId");

            parameter.GetCustomAttributes(typeof(BindRequiredAttribute), false).Should().ContainSingle();
        }

        [Test]
        public void WhenReadingTheActionContract_GetGroupNameAvailability_ShouldAcceptAMissingName()
        {
            var parameter = typeof(BaseGroupManagementController)
                .GetMethod(nameof(BaseGroupManagementController.GetGroupNameAvailabilityAsync))!
                .GetParameters()
                .Single(candidate => candidate.Name == "name");

            new System.Reflection.NullabilityInfoContext().Create(parameter).WriteState
                .Should().Be(System.Reflection.NullabilityState.Nullable);
        }

        [Test]
        public async Task WhenNameBelongsToAnotherGroup_SaveGroup_ShouldReturnBadRequestOnNameWithoutHooksOrWrite()
        {
            var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
            ArrangeValidGroup(group, new GroupChanges
            {
                GroupId = group.Id,
                GrantedModulePermissionIds = new[] { Guid.NewGuid() },
                AddedUserIds = new[] { Guid.NewGuid() },
            });
            groupService.IsGroupNameAvailableAsync(group.Name, group.Id, Arg.Any<CancellationToken>()).Returns(false);

            var result = await controller.SaveGroupAsync(group, CancellationToken.None);

            var objectResult = result.Result.Should().BeAssignableTo<ObjectResult>().Which;
            objectResult.StatusCode.Should().Be(StatusCodes.Status400BadRequest);
            objectResult.Value.Should().BeOfType<ValidationProblemDetails>().Which.Errors["Name"]
                .Should().Contain("Another group already uses this name.");
            await groupService.DidNotReceive().SaveGroupAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
            await groupService.DidNotReceive().GetUnassignableMemberIdsAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
            await groupService.DidNotReceive().GetChangesAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
            await authorizer.DidNotReceive().CanGrantPermissionsAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>());
            await authorizer.DidNotReceive().CanChangeMembershipAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>());
        }

        [Test]
        public async Task WhenCallerMayNotManageGroup_SaveGroup_ShouldNotCheckTheNameAvailability()
        {
            var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
            ArrangeValidGroup(group, new GroupChanges { GroupId = group.Id });
            authorizer.CanManageGroupAsync(group.Id, Arg.Any<bool>(), Arg.Any<CancellationToken>()).Returns(false);

            await controller.SaveGroupAsync(group, CancellationToken.None);

            await groupService.DidNotReceive().IsGroupNameAvailableAsync(Arg.Any<string>(), Arg.Any<Guid?>(), Arg.Any<CancellationToken>());
        }

        private static void AssertForbidden(ActionResult<GroupDto> result)
        {
            result.Result.Should().BeOfType<StatusCodeResult>().Which.StatusCode.Should().Be(StatusCodes.Status403Forbidden);
        }

        private void ArrangeValidGroup(GroupDto group, GroupChanges changes, bool groupExists = true)
        {
            validator.ValidateAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>()).Returns(new ValidationResult());
            groupService.GroupExistsAsync(group.Id, Arg.Any<CancellationToken>()).Returns(groupExists);
            groupService.GetChangesAsync(group, Arg.Any<CancellationToken>()).Returns(changes);
        }

        private sealed class TestableGroupManagementController(
            IGroupManagementApiService groupService,
            IValidator<GroupDto> groupValidator,
            IGroupManagementAuthorizer authorizer)
            : BaseGroupManagementController(groupService, groupValidator)
        {
            protected override Task<bool> CanManageGroupAsync(Guid groupId, bool isNewGroup, CancellationToken cancellationToken)
                => authorizer.CanManageGroupAsync(groupId, isNewGroup, cancellationToken);

            protected override Task<bool> CanGrantPermissionsAsync(GroupChanges changes, CancellationToken cancellationToken)
                => authorizer.CanGrantPermissionsAsync(changes, cancellationToken);

            protected override Task<bool> CanChangeMembershipAsync(GroupChanges changes, CancellationToken cancellationToken)
                => authorizer.CanChangeMembershipAsync(changes, cancellationToken);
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
