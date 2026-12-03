using Cause.SecurityManagement.Core.Services.Passwords;
using System;

namespace Cause.SecurityManagement.Core.Services
{
    [Obsolete("Use IPasswordHashService to hash and verify passwords.")]
    public class PasswordGenerator
	{
		public string EncodePassword(string password, string applicationName)
		{
			return LegacyPasswordHash.Encode(password, applicationName);
		}
	}
}
