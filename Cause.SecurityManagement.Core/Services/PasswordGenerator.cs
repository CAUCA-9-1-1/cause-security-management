using Cause.SecurityManagement.Core.Services.Passwords;

namespace Cause.SecurityManagement.Core.Services
{
    public class PasswordGenerator
	{
		public string EncodePassword(string password, string applicationName)
		{
			return LegacyPasswordHash.Encode(password, applicationName);
		}
	}
}
