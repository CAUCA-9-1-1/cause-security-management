using System;
using System.Collections.Generic;

namespace Cause.SecurityManagement.Models.Configuration
{
	public class SecurityConfiguration
    {
        internal static bool UseTwoFactorsAuthentication { get; set; }
        public List<string> CertificateIssuers { get; set; }
        public string Issuer { get; set; }
        public string PackageName { get; set; }
        public bool AllowTokenRefreshWithPreviousSecretKey { get; set; }
        public string PreviousSecretKey { get; set; }
        public string SecretKey { get; set; }
        public string MinimalVersion { get; set; }
        public string LatestVersion { get; set; }
        public int? AccessTokenLifeTimeInMinutes { get; set; }
        public int? RefreshTokenLifeTimeInMinutes { get; set; }
        public int? TemporaryAccessTokenLifeTimeInMinutes { get; set; }
        public bool RefreshTokenCanExpire { get; set; } = true;
        public string RequiredPermissionForLogin { get; set; }
        public string RequiredPermissionForAllGroupsAccess { get; set; } = null;

        /// <summary>
        /// The first time at which stored passwords, session tokens and API keys are written in the current formats
        /// (salted password hash, hashed tokens and keys). Both the current and the previous formats are always read.
        /// When absent, the previous formats, which version 11.1 reads, are written: passwords keep their previous hash
        /// at login, token rows hold the tokens as is, and API keys are neither rewritten nor hashed when created. Set
        /// it once every API that uses the database runs version 11.2 or later; a past time writes the current formats
        /// from startup. Clearing it again and restarting goes back to the previous formats for new writes; values
        /// already written in the current formats stay readable only by 11.2 or later. Read once, when the format
        /// policy is first resolved.
        /// </summary>
        public DateTimeOffset? WriteNewStoredSecretFormatsFrom { get; set; }
    }
}
