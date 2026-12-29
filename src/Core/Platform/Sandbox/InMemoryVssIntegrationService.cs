using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;

namespace WinShift.Core.Platform.Sandbox;

public sealed class InMemoryVssIntegrationService : IVssIntegrationService
{
    private readonly object _sync;
    private readonly IFileSystem _fileSystem;
    private readonly IClock _clock;
    private readonly PersistedSystemState _state;
    private readonly Action? _onMutated;

    public InMemoryVssIntegrationService(IFileSystem fileSystem, IClock clock)
        : this(fileSystem, clock, PersistedSystemState.CreateDefault(), null, null)
    {
    }

    internal InMemoryVssIntegrationService(
        IFileSystem fileSystem,
        IClock clock,
        PersistedSystemState state,
        Action? onMutated,
        object? stateSync = null)
    {
        _sync = stateSync ?? new object();
        _fileSystem = fileSystem ?? throw new ArgumentNullException(nameof(fileSystem));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _state = state;
        _onMutated = onMutated;
    }

    public IReadOnlyList<RestorePointInfo> RestorePoints
    {
        get
        {
            lock (_sync)
            {
                return _state.RestorePoints.ToArray();
            }
        }
    }

    public IReadOnlyList<SystemImageHookResult> ImageHooksInvoked
    {
        get
        {
            lock (_sync)
            {
                return _state.ImageHooksInvoked.ToArray();
            }
        }
    }

    public void SetLocalShadowCopyCount(int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        lock (_sync)
        {
            _state.LocalVssShadowCount = count;
            _onMutated?.Invoke();
        }
    }

    public Task<RestorePointInfo> CreateRestorePointAsync(
        string description,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(description);
        cancellationToken.ThrowIfCancellationRequested();

        RestorePointInfo created;
        lock (_sync)
        {
            var nextSeq = _state.RestorePoints.Count == 0
                ? 1
                : _state.RestorePoints.Max(r => r.SequenceNumber) + 1;

            created = new RestorePointInfo(
                Created: true,
                SequenceNumber: nextSeq,
                Description: description,
                CreatedAtUtc: _clock.UtcNow,
                Warning: null);

            _state.RestorePoints.Add(created);
            _state.LocalVssShadowCount++;
            _onMutated?.Invoke();
        }

        return Task.FromResult(created);
    }

    public Task<int> CountLocalShadowCopiesAsync(
        string driveLetter = "C:",
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var normalized = WindowsPathNormalizer.NormalizeDriveLetter(driveLetter);
        lock (_sync)
        {
            return Task.FromResult(normalized == 'C' ? _state.LocalVssShadowCount : 0);
        }
    }

    public Task<ProcessResult> PurgeLocalShadowCopiesAsync(
        string driveLetter = "C:",
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var normalized = WindowsPathNormalizer.NormalizeDriveLetter(driveLetter);
        lock (_sync)
        {
            if (normalized == 'C')
            {
                _state.LocalVssShadowCount = 0;
                _state.RestorePoints.Clear();
                _onMutated?.Invoke();
            }
        }

        return Task.FromResult(new ProcessResult(
            0,
            $"Simulated vssadmin delete shadows /for={normalized}: /all /quiet completed.",
            string.Empty));
    }

    public async Task<SystemImageHookResult> InvokeSystemImageHookAsync(
        SystemImageHookSpec spec,
        bool dryRun = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(spec);
        cancellationToken.ThrowIfCancellationRequested();

        var command = FormatHookCommand(spec);
        string? outputPath = null;

        if (!dryRun)
        {
            outputPath = ResolveHookReceiptPath(spec);
            var receipt = SandboxJsonStore.Serialize(new
            {
                spec.Kind,
                spec.TargetVolumeOrPath,
                Command = command,
                CreatedAtUtc = _clock.UtcNow
            });
            await _fileSystem.WriteAllTextAsync(outputPath, receipt, cancellationToken).ConfigureAwait(false);
        }

        var result = new SystemImageHookResult(
            Succeeded: true,
            Kind: spec.Kind,
            CommandExecuted: command,
            OutputPath: outputPath,
            ErrorMessage: null);

        if (!dryRun)
        {
            lock (_sync)
            {
                _state.ImageHooksInvoked.Add(result);
                _onMutated?.Invoke();
            }
        }

        return result;
    }

    public async Task<string> WriteRecoveryGuideAsync(
        string destinationDirectory,
        CancellationToken cancellationToken = default)
    {
        var normalizedDir = WindowsPathNormalizer.Normalize(destinationDirectory);
        var guidePath = WindowsPathNormalizer.Combine(normalizedDir, "RECOVERY_GUIDE.md");
        var content =
            """
            # WinShift Emergency Recovery Guide

            ## Tier 1 — Selective or Bulk Revert (Live Windows)
            1. Preview dry-run: `winshift revert --from <BackupDir> --passphrase-env WINSHIFT_PASS`
            2. Apply elevated: `winshift revert --from <BackupDir> --apply --confirm-token <TOKEN> --passphrase-env WINSHIFT_PASS`

            ## Tier 2 — Bare-Metal Recovery via WinRE (Post-Resale Full Rollback)
            - **System Restore (Tier 2A)**: `rstrui.exe` or WinRE -> Troubleshoot -> Advanced options -> System Restore.
            - **wbadmin System Image (Tier 2B)**: WinRE -> System Image Recovery or `wbadmin start sysrecovery -version:<ver> -backupTarget:<Drive:>`.
            - **DISM WIM Image (Tier 2C)**: WinRE Command Prompt -> `DISM /Apply-Image /ImageFile:<Drive>:\backup.wim /Index:1 /ApplyDir:C:\` + `bcdboot C:\Windows /s S: /f UEFI`.
            """;

        await _fileSystem.WriteAllTextAsync(guidePath, content, cancellationToken).ConfigureAwait(false);
        return guidePath;
    }

    private static string FormatHookCommand(SystemImageHookSpec spec)
    {
        return spec.Kind switch
        {
            SystemImageHookKind.Wbadmin =>
                $"wbadmin start backup -backupTarget:{spec.TargetVolumeOrPath} -include:C: -allCritical -quiet",
            SystemImageHookKind.DismWim =>
                $"DISM /Capture-Image /ImageFile:{spec.TargetVolumeOrPath} /CaptureDir:C:\\WinShiftVssMount /Name:\"WinShift-PreResale\" /Compress:fast",
            SystemImageHookKind.CustomCommand =>
                string.Join(' ', new[] { spec.CustomCommand ?? "custom-hook" }.Concat(spec.Arguments)),
            _ => throw new ArgumentOutOfRangeException(nameof(spec), spec.Kind, "Unknown image hook kind.")
        };
    }

    private string ResolveHookReceiptPath(SystemImageHookSpec spec)
    {
        var target = spec.TargetVolumeOrPath.Trim();
        if (target.Length == 2 && char.IsAsciiLetter(target[0]) && target[1] == ':')
        {
            target += @"\";
        }

        if (WindowsPathNormalizer.TryNormalize(target, out var normalized, out _))
        {
            if (_fileSystem.DirectoryExists(normalized))
            {
                return WindowsPathNormalizer.Combine(normalized, "winshift-tier2-hook-receipt.json");
            }

            var ext = WindowsPathNormalizer.GetExtension(normalized);
            if (!string.IsNullOrEmpty(ext))
            {
                return normalized;
            }

            return WindowsPathNormalizer.Combine(normalized, "winshift-tier2-hook-receipt.json");
        }

        return @"E:\WinShift\winshift-tier2-hook-receipt.json";
    }
}
