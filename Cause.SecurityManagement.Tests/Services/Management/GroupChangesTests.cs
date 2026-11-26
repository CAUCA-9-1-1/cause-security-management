using System;
using AwesomeAssertions;
using Cause.SecurityManagement.Models.DataTransferObjects.Management;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Services.Management
{
    [TestFixture]
    public class GroupChangesTests
    {
        [Test]
        public void NothingChanged_ChangesPermissionsAndMembership_ShouldBeFalse()
        {
            var changes = new GroupChanges();

            changes.ChangesPermissions.Should().BeFalse();
            changes.ChangesMembership.Should().BeFalse();
        }

        [Test]
        public void AGrantedPermission_ChangesPermissions_ShouldBeTrue()
        {
            var changes = new GroupChanges { GrantedModulePermissionIds = new[] { Guid.NewGuid() } };

            changes.ChangesPermissions.Should().BeTrue();
            changes.ChangesMembership.Should().BeFalse();
        }

        [Test]
        public void ADeniedPermission_ChangesPermissions_ShouldBeTrue()
        {
            var changes = new GroupChanges { DeniedModulePermissionIds = new[] { Guid.NewGuid() } };

            changes.ChangesPermissions.Should().BeTrue();
        }

        [Test]
        public void ARemovedAllowedPermission_ChangesPermissions_ShouldBeTrue()
        {
            var changes = new GroupChanges { RemovedAllowedModulePermissionIds = new[] { Guid.NewGuid() } };

            changes.ChangesPermissions.Should().BeTrue();
        }

        [Test]
        public void ARemovedDeniedPermission_ChangesPermissions_ShouldBeTrue()
        {
            var changes = new GroupChanges { RemovedDeniedModulePermissionIds = new[] { Guid.NewGuid() } };

            changes.ChangesPermissions.Should().BeTrue();
        }

        [Test]
        public void OnlyAssignableByAllUsersChanged_ChangesPermissions_ShouldBeTrue()
        {
            var changes = new GroupChanges { AssignableByAllUsersChanged = true };

            changes.ChangesPermissions.Should().BeTrue();
        }

        [Test]
        public void AnAddedUser_ChangesMembership_ShouldBeTrue()
        {
            var changes = new GroupChanges { AddedUserIds = new[] { Guid.NewGuid() } };

            changes.ChangesMembership.Should().BeTrue();
            changes.ChangesPermissions.Should().BeFalse();
        }

        [Test]
        public void ARemovedUser_ChangesMembership_ShouldBeTrue()
        {
            var changes = new GroupChanges { RemovedUserIds = new[] { Guid.NewGuid() } };

            changes.ChangesMembership.Should().BeTrue();
        }
    }
}
