using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.Extensions.Logging;

namespace Cause.SecurityManagement.Tests.TestHosting;

public sealed class CapturingLogger<T> : ILogger<T>
{
    private readonly List<(LogLevel Level, string Message)> entries = [];

    public IReadOnlyList<string> Informations => MessagesAt(LogLevel.Information);

    public IReadOnlyList<string> Warnings => MessagesAt(LogLevel.Warning);

    public IReadOnlyList<string> Errors => MessagesAt(LogLevel.Error);

    public IDisposable BeginScope<TState>(TState state) where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception exception, Func<TState, Exception, string> formatter)
    {
        entries.Add((logLevel, formatter(state, exception)));
    }

    private List<string> MessagesAt(LogLevel level) => entries
        .Where(entry => entry.Level == level)
        .Select(entry => entry.Message)
        .ToList();
}
