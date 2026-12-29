using System.Text.Json;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;

namespace WinShift.Core.Platform.Sandbox;

public sealed class InMemoryAppInventoryProvider : IAppInventoryProvider
{
    private readonly object _sync = new();
    private readonly PersistedAppsDocument _document;
    private readonly Action? _onMutated;

    public InMemoryAppInventoryProvider()
        : this(new PersistedAppsDocument(), null)
    {
    }

    internal InMemoryAppInventoryProvider(PersistedAppsDocument document, Action? onMutated)
    {
        _document = document;
        _onMutated = onMutated;
    }

    public IReadOnlyList<string> InstallHistory
    {
        get
        {
            lock (_sync)
            {
                return _document.InstallHistory.ToArray();
            }
        }
    }

    public IReadOnlyList<string> UninstallHistory
    {
        get
        {
            lock (_sync)
            {
                return _document.UninstallHistory.ToArray();
            }
        }
    }

    public void SeedApp(DetectedApp app)
    {
        ArgumentNullException.ThrowIfNull(app);
        lock (_sync)
        {
            _document.InstalledApps.RemoveAll(a => string.Equals(a.Id, app.Id, StringComparison.OrdinalIgnoreCase));
            _document.InstalledApps.Add(app);
            _onMutated?.Invoke();
        }
    }

    public Task<IReadOnlyList<DetectedApp>> DetectAllAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            return Task.FromResult<IReadOnlyList<DetectedApp>>(_document.InstalledApps.ToArray());
        }
    }

    public Task<string> ExportWingetInventoryJsonAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            var packages = _document.InstalledApps
                .Where(a => !string.IsNullOrWhiteSpace(a.WingetId))
                .Select(a => new
                {
                    PackageIdentifier = a.WingetId,
                    Version = a.Version
                })
                .ToArray();

            var payload = new
            {
                Sources = new[]
                {
                    new
                    {
                        Packages = packages,
                        SourceDetails = new { Name = "winget", Type = "Microsoft.PreIndexed.Package" }
                    }
                }
            };

            return Task.FromResult(JsonSerializer.Serialize(payload, SandboxJsonStore.SerializerOptions));
        }
    }

    public Task<ProcessResult> InstallViaWingetAsync(
        string wingetId,
        string? version = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(wingetId);
        cancellationToken.ThrowIfCancellationRequested();

        lock (_sync)
        {
            var id = wingetId.ToLowerInvariant().Replace('.', '-');
            _document.InstalledApps.RemoveAll(a =>
                string.Equals(a.WingetId, wingetId, StringComparison.OrdinalIgnoreCase)
                || string.Equals(a.Id, id, StringComparison.OrdinalIgnoreCase));

            _document.InstalledApps.Add(new DetectedApp(
                id,
                wingetId,
                version ?? "1.0.0",
                null,
                AppInstallSource.WinGet,
                WingetId: wingetId));

            _document.InstallHistory.Add(version is null ? wingetId : $"{wingetId}@{version}");
            _onMutated?.Invoke();
        }

        return Task.FromResult(new ProcessResult(0, $"Simulated winget install --id {wingetId} succeeded.", string.Empty));
    }

    public Task<ProcessResult> UninstallAppAsync(DetectedApp app, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(app);
        cancellationToken.ThrowIfCancellationRequested();

        lock (_sync)
        {
            var removed = _document.InstalledApps.RemoveAll(a =>
                string.Equals(a.Id, app.Id, StringComparison.OrdinalIgnoreCase)
                && a.Source == app.Source);

            if (removed == 0)
            {
                _document.InstalledApps.RemoveAll(a =>
                    string.Equals(a.Id, app.Id, StringComparison.OrdinalIgnoreCase));
            }

            _document.UninstallHistory.Add(app.Id);
            _onMutated?.Invoke();
        }

        return Task.FromResult(new ProcessResult(0, $"Simulated uninstall of '{app.Name}' succeeded.", string.Empty));
    }

    public Task<IReadOnlyList<string>> RemoveAppxPackagesMatchingAsync(
        string namePattern,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(namePattern);
        cancellationToken.ThrowIfCancellationRequested();

        var removedNames = new List<string>();
        lock (_sync)
        {
            var matching = _document.InstalledApps
                .Where(a => a.Source == AppInstallSource.MicrosoftStore && MatchesPattern(a, namePattern))
                .ToArray();

            foreach (var app in matching)
            {
                _document.InstalledApps.Remove(app);
                var label = app.PackageFamilyName ?? app.Name;
                removedNames.Add(label);
                _document.UninstallHistory.Add($"appx:{label}");
            }

            if (removedNames.Count > 0)
            {
                _onMutated?.Invoke();
            }
        }

        return Task.FromResult<IReadOnlyList<string>>(removedNames);
    }

    private static bool MatchesPattern(DetectedApp app, string pattern)
    {
        return (!string.IsNullOrWhiteSpace(app.PackageFamilyName)
                && WindowsPathNormalizer.MatchesSimpleWildcard(app.PackageFamilyName, pattern))
            || WindowsPathNormalizer.MatchesSimpleWildcard(app.Id, pattern)
            || WindowsPathNormalizer.MatchesSimpleWildcard(app.Name, pattern);
    }
}
