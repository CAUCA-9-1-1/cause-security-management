using System;
using System.Collections.Generic;

namespace Cause.SecurityManagement.Core.Authentication.Throttling;

internal sealed class SlidingWindowLog(TimeSpan window)
{
    private readonly Queue<DateTimeOffset> timestamps = new();

    public int Count(DateTimeOffset now)
    {
        RemoveExpired(now);
        return timestamps.Count;
    }

    public void Add(DateTimeOffset now)
    {
        timestamps.Enqueue(now);
    }

    public void RemoveOne(DateTimeOffset timestamp)
    {
        var remaining = timestamps.ToArray();
        timestamps.Clear();
        var removed = false;
        foreach (var existing in remaining)
        {
            if (!removed && existing == timestamp)
            {
                removed = true;
                continue;
            }
            timestamps.Enqueue(existing);
        }
    }

    public TimeSpan TimeUntilOldestExpires(DateTimeOffset now)
    {
        RemoveExpired(now);
        return timestamps.Count == 0 ? TimeSpan.Zero : timestamps.Peek() + window - now;
    }

    private void RemoveExpired(DateTimeOffset now)
    {
        while (timestamps.Count > 0 && timestamps.Peek() + window <= now)
            timestamps.Dequeue();
    }
}
