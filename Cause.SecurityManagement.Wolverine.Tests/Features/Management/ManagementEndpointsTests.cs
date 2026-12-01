using AwesomeAssertions;
using Cause.SecurityManagement.Core;
using Cause.SecurityManagement.Core.Services.Management;
using Cause.SecurityManagement.Models.DataTransferObjects.Management;
using Cause.SecurityManagement.Wolverine.Features.Management;
using FluentValidation;
using FluentValidation.Results;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using NSubstitute;
using NUnit.Framework;

namespace Cause.SecurityManagement.Wolverine.Tests.Features.Management;

[TestFixture]
public class ManagementEndpointsTests
{
    private IGroupManagementApiService groupService = null!;
    private IUserSearchService userSearchService = null!;
    private IPermissionCatalogService permissionService = null!;
    private IValidator<GroupDto> validator = null!;
    private IGroupManagementAuthorizer authorizer = null!;

    [SetUp]
    public void SetUp()
    {
        authorizer = Substitute.For<IGroupManagementAuthorizer>();
        authorizer.CanGrantPermissionsAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>()).Returns(true);
        authorizer.CanChangeMembershipAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>()).Returns(true);
        authorizer.CanAccessGroupManagementAsync(Arg.Any<CancellationToken>()).Returns(true);
        groupService = Substitute.For<IGroupManagementApiService>();
        groupService.GroupExistsAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>()).Returns(true);
        groupService.IsGroupNameAvailableAsync(Arg.Any<string>(), Arg.Any<Guid?>(), Arg.Any<CancellationToken>()).Returns(true);
        groupService.GetUnassignableMemberIdsAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>()).Returns(Array.Empty<Guid>());
        authorizer.CanManageGroupAsync(Arg.Any<Guid>(), Arg.Any<bool>(), Arg.Any<CancellationToken>()).Returns(true);
        userSearchService = Substitute.For<IUserSearchService>();
        permissionService = Substitute.For<IPermissionCatalogService>();
        validator = Substitute.For<IValidator<GroupDto>>();
    }

    [Test]
    public async Task WhenGroupExists_DeleteGroup_ShouldReturnNoContent()
    {
        var groupId = Guid.NewGuid();
        groupService.DeleteGroupAsync(groupId, Arg.Any<CancellationToken>()).Returns(true);

        var result = await DeleteGroupEndpoint.Handle(groupId, groupService, authorizer, CancellationToken.None);

        StatusCodeOf(result).Should().Be(StatusCodes.Status204NoContent);
    }

    [Test]
    public async Task WhenGroupDoesNotExist_DeleteGroup_ShouldReturnNotFound()
    {
        groupService.DeleteGroupAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>()).Returns(false);

        var result = await DeleteGroupEndpoint.Handle(Guid.NewGuid(), groupService, authorizer, CancellationToken.None);

        StatusCodeOf(result).Should().Be(StatusCodes.Status404NotFound);
    }

    [Test]
    public async Task WhenGroupIsValid_SaveGroup_ShouldReturnOkWithSavedGroup()
    {
        var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
        var saved = new GroupDto { Id = group.Id, Name = "Dispatchers" };
        ArrangeValidGroup(group, new GroupChanges { GroupId = group.Id });
        groupService.SaveGroupAsync(group, Arg.Any<CancellationToken>()).Returns(saved);

        var result = await SaveGroupEndpoint.Handle(group, groupService, authorizer, validator, CancellationToken.None);

        result.Should().BeOfType<Ok<GroupDto>>().Which.Value.Should().Be(saved);
    }

    [Test]
    public async Task WhenGroupIsInvalid_SaveGroup_ShouldReturnBadRequest()
    {
        var group = new GroupDto { Id = Guid.NewGuid() };
        validator.ValidateAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>())
            .Returns(new ValidationResult(new[] { new ValidationFailure("Name", "Name is required") }));

        var result = await SaveGroupEndpoint.Handle(group, groupService, authorizer, validator, CancellationToken.None);

        StatusCodeOf(result).Should().Be(StatusCodes.Status400BadRequest);
        await groupService.DidNotReceive().SaveGroupAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenGroupExists_GetGroup_ShouldReturnOkWithGroup()
    {
        var groupId = Guid.NewGuid();
        var group = new GroupDto { Id = groupId, Name = "Dispatchers" };
        groupService.GetGroupAsync(groupId, Arg.Any<CancellationToken>()).Returns(group);

        var result = await GetGroupEndpoint.Handle(groupId, groupService, authorizer, CancellationToken.None);

        result.Should().BeOfType<Ok<GroupDto>>().Which.Value.Should().Be(group);
    }

    [Test]
    public async Task WhenGroupDoesNotExist_GetGroup_ShouldReturnNotFound()
    {
        groupService.GetGroupAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>()).Returns((GroupDto?)null);

        var result = await GetGroupEndpoint.Handle(Guid.NewGuid(), groupService, authorizer, CancellationToken.None);

        StatusCodeOf(result).Should().Be(StatusCodes.Status404NotFound);
    }

    [Test]
    public async Task WhenCallerMayNotManageGroup_GetGroup_ShouldReturnForbiddenWithoutReading()
    {
        var groupId = Guid.NewGuid();
        authorizer.CanManageGroupAsync(groupId, false, Arg.Any<CancellationToken>()).Returns(false);

        var result = await GetGroupEndpoint.Handle(groupId, groupService, authorizer, CancellationToken.None);

        StatusCodeOf(result).Should().Be(StatusCodes.Status403Forbidden);
        await groupService.DidNotReceive().GetGroupAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenGettingAGroup_GetGroup_ShouldRunTheManageHookBeforeReadingTheGroup()
    {
        var groupId = Guid.NewGuid();
        groupService.GetGroupAsync(groupId, Arg.Any<CancellationToken>()).Returns(new GroupDto { Id = groupId });

        await GetGroupEndpoint.Handle(groupId, groupService, authorizer, CancellationToken.None);

        Received.InOrder(() =>
        {
            authorizer.CanManageGroupAsync(groupId, false, Arg.Any<CancellationToken>());
            groupService.GetGroupAsync(groupId, Arg.Any<CancellationToken>());
        });
    }

    [Test]
    public async Task WhenCallerMayNotManageGroup_DeleteGroup_ShouldReturnForbiddenWithoutDeleting()
    {
        var groupId = Guid.NewGuid();
        authorizer.CanManageGroupAsync(groupId, false, Arg.Any<CancellationToken>()).Returns(false);

        var result = await DeleteGroupEndpoint.Handle(groupId, groupService, authorizer, CancellationToken.None);

        StatusCodeOf(result).Should().Be(StatusCodes.Status403Forbidden);
        await groupService.DidNotReceive().DeleteGroupAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenGroupAlreadyExists_SaveGroup_ShouldPassIsNewGroupFalseToTheManageHook()
    {
        var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
        ArrangeValidGroup(group, new GroupChanges { GroupId = group.Id }, groupExists: true);
        groupService.SaveGroupAsync(group, Arg.Any<CancellationToken>()).Returns(group);

        await SaveGroupEndpoint.Handle(group, groupService, authorizer, validator, CancellationToken.None);

        await authorizer.Received(1).CanManageGroupAsync(group.Id, false, Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenGroupIsNew_SaveGroup_ShouldPassIsNewGroupTrueToTheManageHook()
    {
        var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
        ArrangeValidGroup(group, new GroupChanges { GroupId = group.Id, IsNewGroup = true }, groupExists: false);
        groupService.SaveGroupAsync(group, Arg.Any<CancellationToken>()).Returns(group);

        await SaveGroupEndpoint.Handle(group, groupService, authorizer, validator, CancellationToken.None);

        await authorizer.Received(1).CanManageGroupAsync(group.Id, true, Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenSaving_SaveGroup_ShouldRunTheManageHookBeforeTheGroupContentIsCompared()
    {
        var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
        ArrangeValidGroup(group, new GroupChanges { GroupId = group.Id });
        groupService.SaveGroupAsync(group, Arg.Any<CancellationToken>()).Returns(group);

        await SaveGroupEndpoint.Handle(group, groupService, authorizer, validator, CancellationToken.None);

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
    public async Task WhenCallerMayNotManageGroup_SaveGroup_ShouldReturnForbiddenWithoutReadingSavingOrCallingOtherHooks()
    {
        var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
        ArrangeValidGroup(group, new GroupChanges
        {
            GroupId = group.Id,
            GrantedModulePermissionIds = [Guid.NewGuid()],
            AddedUserIds = [Guid.NewGuid()],
        });
        authorizer.CanManageGroupAsync(group.Id, Arg.Any<bool>(), Arg.Any<CancellationToken>()).Returns(false);

        var result = await SaveGroupEndpoint.Handle(group, groupService, authorizer, validator, CancellationToken.None);

        StatusCodeOf(result).Should().Be(StatusCodes.Status403Forbidden);
        await groupService.DidNotReceive().GetUnassignableMemberIdsAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
        await groupService.DidNotReceive().GetChangesAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
        await groupService.DidNotReceive().SaveGroupAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
        await authorizer.DidNotReceive().CanGrantPermissionsAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>());
        await authorizer.DidNotReceive().CanChangeMembershipAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenAnAddedMemberIsUnknownOrInactive_SaveGroup_ShouldReturnBadRequestBeforeTheDiff()
    {
        var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
        ArrangeValidGroup(group, new GroupChanges { GroupId = group.Id });
        groupService.GetUnassignableMemberIdsAsync(group, Arg.Any<CancellationToken>()).Returns(new[] { Guid.NewGuid() });

        var result = await SaveGroupEndpoint.Handle(group, groupService, authorizer, validator, CancellationToken.None);

        StatusCodeOf(result).Should().Be(StatusCodes.Status400BadRequest);
        result.Should().BeOfType<ProblemHttpResult>().Which.ProblemDetails.Should()
            .BeOfType<HttpValidationProblemDetails>().Which.Errors.Should().ContainKey("Users");
        await groupService.DidNotReceive().GetChangesAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
        await groupService.DidNotReceive().SaveGroupAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenGrantedPermissionsAndGrantIsRefused_SaveGroup_ShouldReturnForbiddenWithoutSaving()
    {
        var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
        var changes = new GroupChanges { GroupId = group.Id, GrantedModulePermissionIds = [Guid.NewGuid()] };
        ArrangeValidGroup(group, changes);
        authorizer.CanGrantPermissionsAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>()).Returns(false);

        var result = await SaveGroupEndpoint.Handle(group, groupService, authorizer, validator, CancellationToken.None);

        StatusCodeOf(result).Should().Be(StatusCodes.Status403Forbidden);
        await authorizer.Received(1).CanGrantPermissionsAsync(changes, Arg.Any<CancellationToken>());
        await groupService.DidNotReceive().SaveGroupAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenOnlyDeniedPermissionsChangeAndGrantIsRefused_SaveGroup_ShouldReturnForbiddenWithoutSaving()
    {
        var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
        ArrangeValidGroup(group, new GroupChanges { GroupId = group.Id, DeniedModulePermissionIds = [Guid.NewGuid()] });
        authorizer.CanGrantPermissionsAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>()).Returns(false);

        var result = await SaveGroupEndpoint.Handle(group, groupService, authorizer, validator, CancellationToken.None);

        StatusCodeOf(result).Should().Be(StatusCodes.Status403Forbidden);
        await groupService.DidNotReceive().SaveGroupAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenOnlyAllowedPermissionsAreRemovedAndGrantIsRefused_SaveGroup_ShouldReturnForbiddenWithoutSaving()
    {
        var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
        ArrangeValidGroup(group, new GroupChanges { GroupId = group.Id, RemovedAllowedModulePermissionIds = [Guid.NewGuid()] });
        authorizer.CanGrantPermissionsAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>()).Returns(false);

        var result = await SaveGroupEndpoint.Handle(group, groupService, authorizer, validator, CancellationToken.None);

        StatusCodeOf(result).Should().Be(StatusCodes.Status403Forbidden);
        await groupService.DidNotReceive().SaveGroupAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenOnlyDenialsAreLiftedAndGrantIsRefused_SaveGroup_ShouldReturnForbiddenWithoutSaving()
    {
        var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
        ArrangeValidGroup(group, new GroupChanges { GroupId = group.Id, RemovedDeniedModulePermissionIds = [Guid.NewGuid()] });
        authorizer.CanGrantPermissionsAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>()).Returns(false);

        var result = await SaveGroupEndpoint.Handle(group, groupService, authorizer, validator, CancellationToken.None);

        StatusCodeOf(result).Should().Be(StatusCodes.Status403Forbidden);
        await groupService.DidNotReceive().SaveGroupAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenOnlyAssignableByAllUsersChangesAndGrantIsRefused_SaveGroup_ShouldReturnForbiddenWithoutSaving()
    {
        var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers", AssignableByAllUsers = true };
        var changes = new GroupChanges { GroupId = group.Id, AssignableByAllUsersChanged = true, AssignableByAllUsers = true };
        ArrangeValidGroup(group, changes);
        authorizer.CanGrantPermissionsAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>()).Returns(false);

        var result = await SaveGroupEndpoint.Handle(group, groupService, authorizer, validator, CancellationToken.None);

        StatusCodeOf(result).Should().Be(StatusCodes.Status403Forbidden);
        await authorizer.Received(1).CanGrantPermissionsAsync(changes, Arg.Any<CancellationToken>());
        await groupService.DidNotReceive().SaveGroupAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenOnlyMembersAreRemovedAndMembershipIsRefused_SaveGroup_ShouldReturnForbiddenWithoutSaving()
    {
        var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
        var changes = new GroupChanges { GroupId = group.Id, RemovedUserIds = [Guid.NewGuid()] };
        ArrangeValidGroup(group, changes);
        authorizer.CanChangeMembershipAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>()).Returns(false);

        var result = await SaveGroupEndpoint.Handle(group, groupService, authorizer, validator, CancellationToken.None);

        StatusCodeOf(result).Should().Be(StatusCodes.Status403Forbidden);
        await authorizer.Received(1).CanChangeMembershipAsync(changes, Arg.Any<CancellationToken>());
        await groupService.DidNotReceive().SaveGroupAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenMembersAreAddedAndMembershipIsRefused_SaveGroup_ShouldReturnForbiddenWithoutSaving()
    {
        var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
        var changes = new GroupChanges { GroupId = group.Id, AddedUserIds = [Guid.NewGuid()] };
        ArrangeValidGroup(group, changes);
        authorizer.CanChangeMembershipAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>()).Returns(false);

        var result = await SaveGroupEndpoint.Handle(group, groupService, authorizer, validator, CancellationToken.None);

        StatusCodeOf(result).Should().Be(StatusCodes.Status403Forbidden);
        await groupService.DidNotReceive().SaveGroupAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenOnlyTheNameChanges_SaveGroup_ShouldNotCallGrantOrMembershipHooks()
    {
        var group = new GroupDto { Id = Guid.NewGuid(), Name = "Renamed" };
        ArrangeValidGroup(group, new GroupChanges { GroupId = group.Id });
        groupService.SaveGroupAsync(group, Arg.Any<CancellationToken>()).Returns(group);

        var result = await SaveGroupEndpoint.Handle(group, groupService, authorizer, validator, CancellationToken.None);

        result.Should().BeOfType<Ok<GroupDto>>();
        await authorizer.Received(1).CanManageGroupAsync(group.Id, false, Arg.Any<CancellationToken>());
        await authorizer.DidNotReceive().CanGrantPermissionsAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>());
        await authorizer.DidNotReceive().CanChangeMembershipAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenOnlyPermissionsChange_SaveGroup_ShouldNotCallMembershipHook()
    {
        var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
        var changes = new GroupChanges { GroupId = group.Id, GrantedModulePermissionIds = [Guid.NewGuid()] };
        ArrangeValidGroup(group, changes);
        groupService.SaveGroupAsync(group, Arg.Any<CancellationToken>()).Returns(group);

        await SaveGroupEndpoint.Handle(group, groupService, authorizer, validator, CancellationToken.None);

        await authorizer.Received(1).CanGrantPermissionsAsync(changes, Arg.Any<CancellationToken>());
        await authorizer.DidNotReceive().CanChangeMembershipAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenOnlyMembersChange_SaveGroup_ShouldNotCallGrantHook()
    {
        var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
        var changes = new GroupChanges { GroupId = group.Id, AddedUserIds = [Guid.NewGuid()] };
        ArrangeValidGroup(group, changes);
        groupService.SaveGroupAsync(group, Arg.Any<CancellationToken>()).Returns(group);

        await SaveGroupEndpoint.Handle(group, groupService, authorizer, validator, CancellationToken.None);

        await authorizer.Received(1).CanChangeMembershipAsync(changes, Arg.Any<CancellationToken>());
        await authorizer.DidNotReceive().CanGrantPermissionsAsync(Arg.Any<GroupChanges>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenNameIsAvailable_GetGroupNameAvailability_ShouldReturnOkWithIsAvailableTrue()
    {
        var groupId = Guid.NewGuid();
        groupService.IsGroupNameAvailableAsync("Dispatchers", groupId, Arg.Any<CancellationToken>()).Returns(true);

        var result = await GetGroupNameAvailabilityEndpoint.Handle("Dispatchers", groupId, groupService, authorizer, CancellationToken.None);

        result.Should().BeOfType<Ok<GroupNameAvailabilityDto>>().Which.Value!.IsAvailable.Should().BeTrue();
    }

    [Test]
    public async Task WhenNameIsTaken_GetGroupNameAvailability_ShouldReturnOkWithIsAvailableFalse()
    {
        var groupId = Guid.NewGuid();
        groupService.IsGroupNameAvailableAsync("Dispatchers", groupId, Arg.Any<CancellationToken>()).Returns(false);

        var result = await GetGroupNameAvailabilityEndpoint.Handle("Dispatchers", groupId, groupService, authorizer, CancellationToken.None);

        result.Should().BeOfType<Ok<GroupNameAvailabilityDto>>().Which.Value!.IsAvailable.Should().BeFalse();
    }

    [Test]
    public async Task WhenNameIsBlank_GetGroupNameAvailability_ShouldReturnOkWithIsAvailableFalse()
    {
        var groupId = Guid.NewGuid();
        groupService.IsGroupNameAvailableAsync("  ", groupId, Arg.Any<CancellationToken>()).Returns(false);

        var result = await GetGroupNameAvailabilityEndpoint.Handle("  ", groupId, groupService, authorizer, CancellationToken.None);

        result.Should().BeOfType<Ok<GroupNameAvailabilityDto>>().Which.Value!.IsAvailable.Should().BeFalse();
    }

    [Test]
    public async Task WhenChecking_GetGroupNameAvailability_ShouldExcludeTheGivenGroupFromTheConflictCheck()
    {
        var groupId = Guid.NewGuid();

        await GetGroupNameAvailabilityEndpoint.Handle("Dispatchers", groupId, groupService, authorizer, CancellationToken.None);

        await groupService.Received(1).IsGroupNameAvailableAsync("Dispatchers", groupId, Arg.Any<CancellationToken>());
    }

    [TestCase(true, false)]
    [TestCase(false, true)]
    public async Task WhenChecking_GetGroupNameAvailability_ShouldPassIsNewGroupToTheManageHook(bool groupExists, bool expectedIsNewGroup)
    {
        var groupId = Guid.NewGuid();
        groupService.GroupExistsAsync(groupId, Arg.Any<CancellationToken>()).Returns(groupExists);

        await GetGroupNameAvailabilityEndpoint.Handle("Dispatchers", groupId, groupService, authorizer, CancellationToken.None);

        await authorizer.Received(1).CanManageGroupAsync(groupId, expectedIsNewGroup, Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenCallerMayNotManageGroup_GetGroupNameAvailability_ShouldReturnForbiddenWithoutReadingNames()
    {
        var groupId = Guid.NewGuid();
        authorizer.CanManageGroupAsync(groupId, Arg.Any<bool>(), Arg.Any<CancellationToken>()).Returns(false);

        var result = await GetGroupNameAvailabilityEndpoint.Handle("Dispatchers", groupId, groupService, authorizer, CancellationToken.None);

        StatusCodeOf(result).Should().Be(StatusCodes.Status403Forbidden);
        await groupService.DidNotReceive().IsGroupNameAvailableAsync(Arg.Any<string>(), Arg.Any<Guid?>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenGroupIdIsMissing_GetGroupNameAvailability_ShouldReturnBadRequestWithoutAnyLookup()
    {
        var result = await GetGroupNameAvailabilityEndpoint.Handle("Dispatchers", null, groupService, authorizer, CancellationToken.None);

        StatusCodeOf(result).Should().Be(StatusCodes.Status400BadRequest);
        result.Should().BeOfType<ProblemHttpResult>().Which.ProblemDetails.Should()
            .BeOfType<HttpValidationProblemDetails>().Which.Errors.Should().ContainKey("groupId");
        await groupService.DidNotReceive().GroupExistsAsync(Arg.Any<Guid>(), Arg.Any<CancellationToken>());
        await authorizer.DidNotReceive().CanManageGroupAsync(Arg.Any<Guid>(), Arg.Any<bool>(), Arg.Any<CancellationToken>());
        await groupService.DidNotReceive().IsGroupNameAvailableAsync(Arg.Any<string>(), Arg.Any<Guid?>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenNameBelongsToAnotherGroup_SaveGroup_ShouldReturnBadRequestOnNameWithoutHooksOrWrite()
    {
        var group = new GroupDto { Id = Guid.NewGuid(), Name = "Dispatchers" };
        ArrangeValidGroup(group, new GroupChanges
        {
            GroupId = group.Id,
            GrantedModulePermissionIds = [Guid.NewGuid()],
            AddedUserIds = [Guid.NewGuid()],
        });
        groupService.IsGroupNameAvailableAsync(group.Name, group.Id, Arg.Any<CancellationToken>()).Returns(false);

        var result = await SaveGroupEndpoint.Handle(group, groupService, authorizer, validator, CancellationToken.None);

        StatusCodeOf(result).Should().Be(StatusCodes.Status400BadRequest);
        result.Should().BeOfType<ProblemHttpResult>().Which.ProblemDetails.Should()
            .BeOfType<HttpValidationProblemDetails>().Which.Errors["Name"]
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

        await SaveGroupEndpoint.Handle(group, groupService, authorizer, validator, CancellationToken.None);

        await groupService.DidNotReceive().IsGroupNameAvailableAsync(Arg.Any<string>(), Arg.Any<Guid?>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenSearching_SearchUsers_ShouldReturnOkWithResult()
    {
        var request = new UserSearchRequestDto { Query = "ada", Skip = 0, Top = 10 };
        var searchResult = new UserSearchResultDto { Items = new List<UserForGroupDto>(), TotalCount = 0 };
        userSearchService.SearchUsersAsync(request, Arg.Any<CancellationToken>()).Returns(searchResult);

        var result = await SearchUsersEndpoint.Handle(request, userSearchService, authorizer, CancellationToken.None);

        result.Should().BeOfType<Ok<UserSearchResultDto>>().Which.Value.Should().Be(searchResult);
    }

    [Test]
    public async Task WhenCallerMayNotAccessGroupManagement_SearchUsers_ShouldReturnForbiddenWithoutSearching()
    {
        authorizer.CanAccessGroupManagementAsync(Arg.Any<CancellationToken>()).Returns(false);

        var result = await SearchUsersEndpoint.Handle(new UserSearchRequestDto { Query = "ada" }, userSearchService, authorizer, CancellationToken.None);

        StatusCodeOf(result).Should().Be(StatusCodes.Status403Forbidden);
        await userSearchService.DidNotReceive().SearchUsersAsync(Arg.Any<UserSearchRequestDto>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenCallerMayNotAccessGroupManagement_GetPermissionCatalog_ShouldReturnForbiddenWithoutReadingTheCatalog()
    {
        authorizer.CanAccessGroupManagementAsync(Arg.Any<CancellationToken>()).Returns(false);

        var result = await GetPermissionCatalogEndpoint.Handle(permissionService, authorizer, CancellationToken.None);

        StatusCodeOf(result).Should().Be(StatusCodes.Status403Forbidden);
        await permissionService.DidNotReceive().GetPermissionsAsync(Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task WhenCatalogRequested_GetPermissionCatalog_ShouldReturnOkWithCatalog()
    {
        var catalog = new List<PermissionDto>
        {
            new() { Id = Guid.NewGuid(), IdModulePermission = Guid.NewGuid(), Tag = "module.access", Name = "Access the module" }
        };
        permissionService.GetPermissionsAsync(Arg.Any<CancellationToken>()).Returns(catalog);

        var result = await GetPermissionCatalogEndpoint.Handle(permissionService, authorizer, CancellationToken.None);

        result.Should().BeOfType<Ok<List<PermissionDto>>>().Which.Value.Should().BeEquivalentTo(catalog);
    }

    [Test]
    public async Task WhenCallerMayNotAccessGroupManagement_GroupEndpoints_ShouldReturnForbiddenWithoutReadingGroups()
    {
        authorizer.CanAccessGroupManagementAsync(Arg.Any<CancellationToken>()).Returns(false);
        var groupId = Guid.NewGuid();
        var group = new GroupDto { Id = groupId, Name = "Dispatchers" };

        IResult[] results =
        [
            await GetGroupEndpoint.Handle(groupId, groupService, authorizer, CancellationToken.None),
            await DeleteGroupEndpoint.Handle(groupId, groupService, authorizer, CancellationToken.None),
            await SaveGroupEndpoint.Handle(group, groupService, authorizer, validator, CancellationToken.None),
            await GetGroupNameAvailabilityEndpoint.Handle("Dispatchers", groupId, groupService, authorizer, CancellationToken.None),
        ];

        results.Select(StatusCodeOf).Should().AllBeEquivalentTo(StatusCodes.Status403Forbidden);
        groupService.ReceivedCalls().Should().BeEmpty();
        await authorizer.DidNotReceive().CanManageGroupAsync(Arg.Any<Guid>(), Arg.Any<bool>(), Arg.Any<CancellationToken>());
    }

    [TestCase(typeof(GetGroupEndpoint))]
    [TestCase(typeof(DeleteGroupEndpoint))]
    [TestCase(typeof(SaveGroupEndpoint))]
    [TestCase(typeof(GetGroupNameAvailabilityEndpoint))]
    [TestCase(typeof(SearchUsersEndpoint))]
    [TestCase(typeof(GetPermissionCatalogEndpoint))]
    public void ManagementEndpoint_WhenInspected_ShouldRequireUserOrAdministratorRole(Type endpointType)
    {
        var handler = endpointType.GetMethod("Handle");

        handler!.GetCustomAttributes(typeof(AuthorizeForUserAndAdministratorRolesAttribute), false).Should().ContainSingle();
    }

    private void ArrangeValidGroup(GroupDto group, GroupChanges changes, bool groupExists = true)
    {
        groupService.GroupExistsAsync(group.Id, Arg.Any<CancellationToken>()).Returns(groupExists);
        validator.ValidateAsync(Arg.Any<GroupDto>(), Arg.Any<CancellationToken>()).Returns(new ValidationResult());
        groupService.GetChangesAsync(group, Arg.Any<CancellationToken>()).Returns(changes);
    }

    private static int? StatusCodeOf(IResult result)
        => (result as IStatusCodeHttpResult)?.StatusCode;
}
