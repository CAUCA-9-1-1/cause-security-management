using System;
using System.Threading;
using System.Threading.Tasks;

namespace Cause.SecurityManagement.Core.Services.Passwords;

internal sealed class PasswordHashingGate : IDisposable
{
    internal static readonly int DefaultConcurrency = Math.Max(1, Environment.ProcessorCount / 2);
    internal static readonly TimeSpan DefaultWaitLimit = TimeSpan.FromSeconds(30);
    internal static readonly PasswordHashingGate Shared = new(DefaultConcurrency, DefaultWaitLimit);

    private readonly SemaphoreSlim semaphore;
    private readonly TimeSpan waitLimit;

    internal PasswordHashingGate(int concurrency, TimeSpan waitLimit)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(concurrency, 1);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(waitLimit, TimeSpan.Zero);

        Concurrency = concurrency;
        this.waitLimit = waitLimit;
        semaphore = new SemaphoreSlim(concurrency, concurrency);
    }

    internal int Concurrency { get; }

    internal int AvailableSlots => semaphore.CurrentCount;

    internal async Task<T> RunAsync<T>(Func<T> work, CancellationToken cancellationToken)
    {
        if (!await semaphore.WaitAsync(waitLimit, cancellationToken).ConfigureAwait(false))
            throw new PasswordHashingBusyException();

        try
        {
            return work();
        }
        finally
        {
            semaphore.Release();
        }
    }

    internal Task WaitAsync() => semaphore.WaitAsync();

    internal void Release(int count = 1) => semaphore.Release(count);

    public void Dispose() => semaphore.Dispose();
}
