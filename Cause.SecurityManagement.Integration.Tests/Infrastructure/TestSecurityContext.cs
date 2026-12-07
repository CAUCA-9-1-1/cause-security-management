using Cause.SecurityManagement.Core;

using Microsoft.EntityFrameworkCore;

namespace Cause.SecurityManagement.Integration.Tests.Infrastructure;

public class TestSecurityContext(DbContextOptions<TestSecurityContext> options)
    : BaseSecurityContext<TestUser>(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        // Use explicit mappings instead of auto-detection to keep tests self-contained
        AddSecurityManagementMappings(modelBuilder);

        // The MySQL provider writes utf8mb4 on every table unless the model names another character set.
        if (Database.IsMySql())
            modelBuilder.HasCharSet("latin1").UseCollation(MariaDbDatabase.Collation);
    }
}
