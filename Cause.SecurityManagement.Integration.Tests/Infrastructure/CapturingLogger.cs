using Microsoft.Extensions.Logging;

namespace Cause.SecurityManagement.Integration.Tests.Infrastructure;

public sealed class CapturingLogger<T> : ILogger<T>
{
    private readonly List<(LogLevel Level, string Message)> entries = [];

    public IReadOnlyList<string> Warnings => entries
        .Where(entry => entry.Level == LogLevel.Warning)
        .Select(entry => entry.Message)
        .ToList();

    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
    {
        lock (entries)
            entries.Add((logLevel, formatter(state, exception)));
    }
}
