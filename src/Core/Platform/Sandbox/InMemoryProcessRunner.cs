using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;

namespace WinShift.Core.Platform.Sandbox;

/// <summary>
/// Host-safe process runner fake that NEVER invokes <c>System.Diagnostics.Process.Start</c>.
/// </summary>
public sealed class InMemoryProcessRunner : IProcessRunner
{
    private readonly object _sync = new();
    private readonly Dictionary<string, Func<ProcessRequest, ProcessResult>> _handlers =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly List<ProcessRequest> _recordedInvocations = [];
    private Func<ProcessRequest, ProcessResult> _defaultHandler =
        static _ => new ProcessResult(0, string.Empty, string.Empty);

    public IReadOnlyList<ProcessRequest> RecordedInvocations
    {
        get
        {
            lock (_sync)
            {
                return _recordedInvocations.ToArray();
            }
        }
    }

    public void RegisterHandler(string executableName, Func<ProcessRequest, ProcessResult> handler)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executableName);
        ArgumentNullException.ThrowIfNull(handler);

        lock (_sync)
        {
            _handlers[NormalizeExecutableKey(executableName)] = handler;
        }
    }

    public void SetDefaultHandler(Func<ProcessRequest, ProcessResult> handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        lock (_sync)
        {
            _defaultHandler = handler;
        }
    }

    public void ClearRecordedInvocations()
    {
        lock (_sync)
        {
            _recordedInvocations.Clear();
        }
    }

    public Task<ProcessResult> RunAsync(ProcessRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        Func<ProcessRequest, ProcessResult> handler;
        lock (_sync)
        {
            _recordedInvocations.Add(request);
            var key = NormalizeExecutableKey(request.FileName);
            handler = _handlers.TryGetValue(key, out var registered) ? registered : _defaultHandler;
        }

        return Task.FromResult(handler(request));
    }

    private static string NormalizeExecutableKey(string executableName)
    {
        var normalized = executableName.Replace('/', '\\');
        var lastSlash = normalized.LastIndexOf('\\');
        var leaf = lastSlash >= 0 ? normalized[(lastSlash + 1)..] : normalized;
        if (leaf.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            leaf = leaf[..^4];
        }

        return leaf;
    }
}
