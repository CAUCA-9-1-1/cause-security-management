using System;
using AwesomeAssertions;
using Cause.SecurityManagement.Core.Authentication.Throttling;
using Cause.SecurityManagement.Tests.TestHosting;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Authentication.Throttling;

[TestFixture]
public class BoundedAttemptStoreTests
{
    private CapturingLogger<BoundedAttemptStoreTests> logger;

    [SetUp]
    public void SetUpTest()
    {
        logger = new CapturingLogger<BoundedAttemptStoreTests>();
    }

    [Test]
    public void EntriesOfEveryPriority_WhenCompacting_ShouldEvictSingleAttemptEntriesFirst()
    {
        using var store = new BoundedAttemptStore<Counter>("test", 10, logger);
        Record(store, "single-attempt-1", attempts: 1, atLimit: false);
        Record(store, "single-attempt-2", attempts: 1, atLimit: false);
        Record(store, "at-limit-1", attempts: 5, atLimit: true);
        Record(store, "at-limit-2", attempts: 5, atLimit: true);

        store.Compact(0.5);

        store.Contains("single-attempt-1").Should().BeFalse();
        store.Contains("single-attempt-2").Should().BeFalse();
        store.Contains("at-limit-1").Should().BeTrue();
        store.Contains("at-limit-2").Should().BeTrue();
    }

    [Test]
    public void FullStore_WhenNewKeysArrive_ShouldNotTrackThemAndWarnOnce()
    {
        using var store = new BoundedAttemptStore<Counter>("test", 2, logger);
        Record(store, "first", attempts: 5, atLimit: true);
        Record(store, "second", attempts: 5, atLimit: true);

        Record(store, "third", attempts: 1, atLimit: false);
        Record(store, "fourth", attempts: 1, atLimit: false);

        store.Contains("third").Should().BeFalse();
        logger.Warnings.Should().ContainSingle()
            .Which.Should().Contain("test").And.Contain("full");
    }

    [Test]
    public void ExistingEntry_WhenUpdateKeepsIt_ShouldReturnTheSameState()
    {
        using var store = new BoundedAttemptStore<Counter>("test", 10, logger);
        Record(store, "key", attempts: 1, atLimit: false);

        var value = store.Update("key", () => new Counter(), counter =>
        {
            counter.Value++;
            return AttemptStoreUpdate<int>.Kept(counter.Value);
        });

        value.Should().Be(2);
    }

    private static void Record(BoundedAttemptStore<Counter> store, string key, int attempts, bool atLimit)
    {
        store.Update(key, () => new Counter(), counter =>
        {
            counter.Value++;
            return AttemptStoreUpdate<bool>.Stored(true, TimeSpan.FromMinutes(10), attempts, atLimit);
        });
    }

    private sealed class Counter
    {
        public int Value { get; set; }
    }
}
