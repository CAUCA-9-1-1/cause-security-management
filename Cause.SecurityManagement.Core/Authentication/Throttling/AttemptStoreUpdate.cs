using System;
using Microsoft.Extensions.Caching.Memory;

namespace Cause.SecurityManagement.Core.Authentication.Throttling;

internal readonly record struct AttemptStoreUpdate<TResult>(TResult Result, TimeSpan? Retention, CacheItemPriority Priority)
{
    public static AttemptStoreUpdate<TResult> Kept(TResult result) => new(result, null, CacheItemPriority.High);

    public static AttemptStoreUpdate<TResult> Stored(TResult result, TimeSpan retention, int attempts, bool atLimit)
    {
        return new(result, retention, PriorityOf(attempts, atLimit));
    }

    private static CacheItemPriority PriorityOf(int attempts, bool atLimit)
    {
        if (atLimit)
            return CacheItemPriority.High;
        return attempts <= 1 ? CacheItemPriority.Low : CacheItemPriority.Normal;
    }
}
