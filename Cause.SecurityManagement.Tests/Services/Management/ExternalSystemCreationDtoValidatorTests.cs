using AwesomeAssertions;
using Cause.SecurityManagement.Core.Services.Management;
using Cause.SecurityManagement.Models.DataTransferObjects.Management;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Services.Management
{
    [TestFixture]
    public class ExternalSystemCreationDtoValidatorTests
    {
        private ExternalSystemCreationDtoValidator validator;

        [SetUp]
        public void SetUp()
        {
            validator = new ExternalSystemCreationDtoValidator();
        }

        [Test]
        public void WithAName_ShouldBeValid()
        {
            var result = validator.Validate(new ExternalSystemCreationDto { Name = "Billing" });

            result.IsValid.Should().BeTrue();
        }

        [Test]
        public void WithAFiftyCharacterName_ShouldBeValid()
        {
            var result = validator.Validate(new ExternalSystemCreationDto { Name = new string('a', 50) });

            result.IsValid.Should().BeTrue();
        }

        [TestCase(null)]
        [TestCase("")]
        [TestCase("   ")]
        public void WithABlankName_ShouldBeInvalidOnName(string name)
        {
            var result = validator.Validate(new ExternalSystemCreationDto { Name = name });

            result.IsValid.Should().BeFalse();
            result.Errors.Should().ContainSingle().Which.PropertyName.Should().Be(nameof(ExternalSystemCreationDto.Name));
        }

        [Test]
        public void WithPaddedNames_ShouldValidateTheTrimmedLength()
        {
            validator.Validate(new ExternalSystemCreationDto { Name = "  " + new string('a', 50) + "  " }).IsValid.Should().BeTrue();
            validator.Validate(new ExternalSystemCreationDto { Name = " " + new string('a', 51) }).IsValid.Should().BeFalse();
        }

        [Test]
        public void WithAFiftyOneCharacterName_ShouldBeInvalidOnName()
        {
            var result = validator.Validate(new ExternalSystemCreationDto { Name = new string('a', 51) });

            result.IsValid.Should().BeFalse();
            result.Errors.Should().ContainSingle().Which.PropertyName.Should().Be(nameof(ExternalSystemCreationDto.Name));
        }
    }
}
