using System;
using System.Collections.Generic;
using System.Linq;

namespace Cause.SecurityManagement.Core.Authentication.Exceptions;

public class DuplicateApiKeyException : Exception
{
    public IReadOnlyList<Guid> ExternalSystemIds { get; }

    public DuplicateApiKeyException(IEnumerable<Guid> externalSystemIds)
        : base("Multiple active token-bound external systems share the same API key. Exactly one is required.")
    {
        ExternalSystemIds = externalSystemIds.ToList();
    }
}
