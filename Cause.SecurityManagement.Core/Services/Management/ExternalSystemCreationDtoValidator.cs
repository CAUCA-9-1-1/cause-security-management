using Cause.SecurityManagement.Models.DataTransferObjects.Management;
using FluentValidation;

namespace Cause.SecurityManagement.Core.Services.Management
{
    public class ExternalSystemCreationDtoValidator : AbstractValidator<ExternalSystemCreationDto>
    {
        public const int NameMaximumLength = 50;

        public ExternalSystemCreationDtoValidator()
        {
            RuleFor(system => system.Name).NotEmpty()
                .Must(name => name == null || name.Trim().Length <= NameMaximumLength)
                .WithMessage("'{PropertyName}' must be " + NameMaximumLength + " characters or fewer.");
        }
    }
}
