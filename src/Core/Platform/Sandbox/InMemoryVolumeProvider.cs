using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;

namespace WinShift.Core.Platform.Sandbox;

public sealed class InMemoryVolumeProvider : IVolumeProvider
{
    private readonly object _sync;
    private readonly SandboxVolumeMap _volumeMap;
    private readonly PersistedSystemState _state;
    private readonly IClock _clock;
    private readonly Action? _onMutated;

    public InMemoryVolumeProvider(
        SandboxVolumeMap? volumeMap = null,
        IClock? clock = null)
        : this(volumeMap ?? new SandboxVolumeMap(), PersistedSystemState.CreateDefault(), clock ?? new InMemoryClock(), null, null)
    {
    }

    internal InMemoryVolumeProvider(
        SandboxVolumeMap volumeMap,
        PersistedSystemState state,
        IClock clock,
        Action? onMutated,
        object? stateSync = null)
    {
        _sync = stateSync ?? new object();
        _volumeMap = volumeMap;
        _state = state;
        _clock = clock;
        _onMutated = onMutated;
    }

    public IReadOnlyList<(string DriveLetter, DateTimeOffset ExecutedAtUtc)> TrimHistory
    {
        get
        {
            lock (_sync)
            {
                return _state.TrimRuns
                    .Select(r => (r.DriveLetter, r.ExecutedAtUtc))
                    .ToArray();
            }
        }
    }

    public void SetBitLockerStatus(bool isEncrypted, bool hasMicrosoftAccountProtector = false)
    {
        lock (_sync)
        {
            _state.BitLockerEnabled = isEncrypted;
            _state.BitLockerHasMsaProtector = hasMicrosoftAccountProtector;
            _onMutated?.Invoke();
        }
    }

    public VolumeInfo GetVolumeInfo(string path)
    {
        if (!WindowsPathNormalizer.TryParse(path, out var parsed, out _))
        {
            return new VolumeInfo(
                string.Empty,
                path ?? string.Empty,
                VolumeKind.Unknown,
                false,
                null,
                0,
                0,
                false);
        }

        string? machineName;
        lock (_sync)
        {
            machineName = _state.MachineName;
        }

        var def = _volumeMap.ResolveDefinition(parsed, machineName);
        return new VolumeInfo(
            def.CanonicalRoot,
            parsed.CanonicalPath,
            def.Kind,
            def.IsApprovedResaleBackupTarget,
            def.FileSystemFormat,
            def.FreeBytes,
            def.TotalBytes,
            def.IsSsd);
    }

    public IReadOnlyList<VolumeInfo> ListVolumes()
    {
        return _volumeMap.RegisteredVolumes
            .Select(def => new VolumeInfo(
                def.CanonicalRoot,
                def.CanonicalRoot,
                def.Kind,
                def.IsApprovedResaleBackupTarget,
                def.FileSystemFormat,
                def.FreeBytes,
                def.TotalBytes,
                def.IsSsd))
            .ToArray();
    }

    public Task<ProcessResult> RunSsdTrimAsync(string driveLetter, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var normalizedLetter = WindowsPathNormalizer.NormalizeDriveLetter(driveLetter);
        var driveToken = $"{normalizedLetter}:";

        lock (_sync)
        {
            _state.TrimRuns.Add(new PersistedTrimRun
            {
                DriveLetter = driveToken,
                ExecutedAtUtc = _clock.UtcNow
            });
            _onMutated?.Invoke();
        }

        return Task.FromResult(new ProcessResult(
            0,
            $"Simulated Optimize-Volume -DriveLetter {normalizedLetter} -ReTrim completed.",
            string.Empty));
    }

    public Task<BitLockerVolumeStatus> GetBitLockerStatusAsync(string driveLetter, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var normalizedLetter = WindowsPathNormalizer.NormalizeDriveLetter(driveLetter);
        var driveToken = $"{normalizedLetter}:";

        lock (_sync)
        {
            var isSystem = normalizedLetter == 'C';
            var encrypted = isSystem && _state.BitLockerEnabled;
            var hasMsa = isSystem && _state.BitLockerHasMsaProtector;
            return Task.FromResult(new BitLockerVolumeStatus(
                driveToken,
                encrypted,
                hasMsa,
                encrypted ? "ProtectionOn" : "ProtectionOff"));
        }
    }
}
