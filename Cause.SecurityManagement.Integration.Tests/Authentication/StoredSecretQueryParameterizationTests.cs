using AwesomeAssertions;
using Cause.SecurityManagement.Core.Services.Secrets;
using Cause.SecurityManagement.Integration.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using NUnit.Framework;

namespace Cause.SecurityManagement.Integration.Tests.Authentication;

[TestFixture]
public class StoredSecretQueryParameterizationTests : IntegrationTestBase
{
    [Test]
    public void Query_WhenBuiltWithAPresentedSecret_SendsTheClearValueAndItsHashAsParametersNotLiterals()
    {
        const string presented = "presented-clear-secret-0123456789";

        var queryText = Context.ExternalSystems
            .WhereStoredSecretMatches(system => system.ApiKey, presented)
            .ToQueryString();

        // ToQueryString lists the parameter values in leading comment lines; only the statement itself matters here.
        var statement = string.Join(
            Environment.NewLine,
            queryText.Split(["\r\n", "\n"], StringSplitOptions.None).Where(line => !line.TrimStart().StartsWith("--", StringComparison.Ordinal)));
        queryText.Should().Contain("-- @");
        statement.Should().Contain("@");
        statement.Should().NotContain(presented);
        statement.Should().NotContain(StoredSecret.Hash(presented));
        statement.Should().NotContain(StoredSecret.Hash(presented)[StoredSecret.Prefix.Length..]);
    }
}
