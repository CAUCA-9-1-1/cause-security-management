namespace Cause.SecurityManagement.Wolverine.Tests.Features.Authentication;

internal sealed class ManualTimeProvider : TimeProvider
{
    private DateTimeOffset now = new(2026, 1, 1, 8, 0, 0, TimeSpan.Zero);

    public override DateTimeOffset GetUtcNow() => now;

    public void Advance(TimeSpan delay) => now += delay;
}
