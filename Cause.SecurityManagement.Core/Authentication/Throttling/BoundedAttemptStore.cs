using System;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;

namespace Cause.SecurityManagement.Core.Authentication.Throttling;

internal sealed class BoundedAttemptStore<TState>(string storeName, long maximumEntries, ILogger logger) : IDisposable
    where TState : class
{
    private static readonly TimeSpan MinimumRetention = TimeSpan.FromSeconds(1);

    private readonly MemoryCache cache = new(new MemoryCacheOptions { SizeLimit = maximumEntries });
    private readonly Lock sync = new();
    private bool fullStoreReported;

    public TResult Update<TResult>(string key, Func<TState> createState, Func<TState, AttemptStoreUpdate<TResult>> update)
    {
        var hashedKey = Hash(key);
        lock (sync)
        {
            var isNewEntry = !cache.TryGetValue(hashedKey, out TState state);
            if (isNewEntry)
                state = createState();

            var outcome = update(state);
            if (isNewEntry || outcome.Retention.HasValue)
                Store(hashedKey, state, outcome);
            return outcome.Result;
        }
    }

    public void Remove(string key)
    {
        var hashedKey = Hash(key);
        lock (sync)
        {
            cache.Remove(hashedKey);
        }
    }

    internal bool Contains(string key)
    {
        lock (sync)
        {
            return cache.TryGetValue(Hash(key), out _);
        }
    }

    internal void Compact(double percentage)
    {
        lock (sync)
        {
            cache.Compact(percentage);
        }
    }

    public void Dispose()
    {
        cache.Dispose();
    }

    private void Store<TResult>(string hashedKey, TState state, AttemptStoreUpdate<TResult> outcome)
    {
        var retention = outcome.Retention ?? MinimumRetention;
        cache.Set(hashedKey, state, new MemoryCacheEntryOptions
        {
            Size = 1,
            Priority = outcome.Priority,
            AbsoluteExpirationRelativeToNow = retention > MinimumRetention ? retention : MinimumRetention,
        });

        if (!cache.TryGetValue(hashedKey, out _))
            ReportFullStore();
    }

    private void ReportFullStore()
    {
        if (fullStoreReported)
            return;

        fullStoreReported = true;
        logger.LogWarning("The {StoreName} attempt store is full ({MaximumEntries} entries): new keys are not limited until entries expire or are evicted.", storeName, maximumEntries);
    }

    private static string Hash(string key)
    {
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key)));
    }
}
