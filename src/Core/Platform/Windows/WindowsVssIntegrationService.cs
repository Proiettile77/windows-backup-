using System.Globalization;
using System.Text.RegularExpressions;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Platform.Windows.Native;

namespace WinShift.Core.Platform.Windows;

/// <summary>
/// Production Windows 10/11 implementation of <see cref="IVssIntegrationService"/> covering
/// Tier 2 System Restore Points (<c>SRSetRestorePointW</c> with <c>SystemRestorePointCreationFrequency</c> override),
/// locale-independent <c>vssadmin</c> shadow copy management, non-system-gated <c>wbadmin</c>/<c>DISM</c> WIM hooks,
/// and WinRE recovery guide emission.
/// </summary>
public sealed partial class WindowsVssIntegrationService : IVssIntegrationService
{
    internal const string SystemRestoreSubKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore";
    internal const string CreationFrequencyValueName = "SystemRestorePointCreationFrequency";

    private readonly IVssNativeBackend? _backend;
    private readonly IRegistryService _registryService;
    private readonly IFileSystem _fileSystem;
    private readonly IVolumeProvider _volumeProvider;
    private readonly IProcessRunner _processRunner;
    private readonly IPrivilegeChecker _privilegeChecker;
    private readonly IEnvironmentProvider _environment;
    private readonly IClock _clock;

    public WindowsVssIntegrationService(
        IRegistryService? registryService = null,
        IFileSystem? fileSystem = null,
        IVolumeProvider? volumeProvider = null,
        IProcessRunner? processRunner = null,
        IPrivilegeChecker? privilegeChecker = null,
        IEnvironmentProvider? environmentProvider = null,
        IClock? clock = null)
        : this(
            OperatingSystem.IsWindows() ? new LiveWindowsVssBackend() : null,
            registryService ?? new WindowsRegistryService(),
            fileSystem ?? new WindowsFileSystem(),
            volumeProvider ?? new WindowsVolumeProvider(),
            processRunner ?? new WindowsProcessRunner(),
            privilegeChecker ?? new WindowsPrivilegeChecker(),
            environmentProvider ?? new WindowsEnvironmentProvider(),
            clock ?? new SystemClock())
    {
    }

    internal WindowsVssIntegrationService(
        IVssNativeBackend? backend,
        IRegistryService registryService,
        IFileSystem fileSystem,
        IVolumeProvider volumeProvider,
        IProcessRunner processRunner,
        IPrivilegeChecker privilegeChecker,
        IEnvironmentProvider environmentProvider,
        IClock clock)
    {
        _backend = backend;
        _registryService = registryService ?? throw new ArgumentNullException(nameof(registryService));
        _fileSystem = fileSystem ?? throw new ArgumentNullException(nameof(fileSystem));
        _volumeProvider = volumeProvider ?? throw new ArgumentNullException(nameof(volumeProvider));
        _processRunner = processRunner ?? throw new ArgumentNullException(nameof(processRunner));
        _privilegeChecker = privilegeChecker ?? throw new ArgumentNullException(nameof(privilegeChecker));
        _environment = environmentProvider ?? throw new ArgumentNullException(nameof(environmentProvider));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
    }

    [GeneratedRegex(@"HarddiskVolumeShadowCopy\d+", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex ShadowCopyDeviceRegex();

    public Task<RestorePointInfo> CreateRestorePointAsync(
        string description,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(description);
        cancellationToken.ThrowIfCancellationRequested();
        _privilegeChecker.EnsureElevated("CreateRestorePoint");

        var backend = RequireBackend();
        var originalFrequency = _registryService.GetValue(RegistryHive.Hklm, SystemRestoreSubKey, CreationFrequencyValueName);

        // Temporarily override Windows' 24-hour System Restore Point frequency throttle (0 = always allow).
        _registryService.SetValue(
            RegistryHive.Hklm,
            SystemRestoreSubKey,
            new RegistryValueData(CreationFrequencyValueName, RegistryValueKind.DWord, NumericValue: 0));

        try
        {
            var (succeeded, status, seq) = backend.SetRestorePoint(
                Win32Constants.BEGIN_SYSTEM_CHANGE,
                Win32Constants.MODIFY_SETTINGS,
                0L,
                description);

            if (!succeeded)
            {
                if (status == Win32Constants.ERROR_SERVICE_DISABLED)
                {
                    return Task.FromResult(new RestorePointInfo(
                        Created: false,
                        SequenceNumber: 0,
                        Description: description,
                        CreatedAtUtc: _clock.UtcNow,
                        Warning: "System Restore protection is disabled on the system volume (ERROR_SERVICE_DISABLED = 1058)."));
                }

                return Task.FromResult(new RestorePointInfo(
                    Created: false,
                    SequenceNumber: 0,
                    Description: description,
                    CreatedAtUtc: _clock.UtcNow,
                    Warning: string.Format(
                        CultureInfo.InvariantCulture,
                        "SRSetRestorePointW failed with status code {0}.",
                        status)));
            }

            // Finalize restore point sequence via END_SYSTEM_CHANGE.
            _ = backend.SetRestorePoint(
                Win32Constants.END_SYSTEM_CHANGE,
                Win32Constants.MODIFY_SETTINGS,
                seq,
                string.Empty);

            return Task.FromResult(new RestorePointInfo(
                Created: true,
                SequenceNumber: unchecked((int)seq),
                Description: description,
                CreatedAtUtc: _clock.UtcNow,
                Warning: null));
        }
        finally
        {
            if (originalFrequency is not null)
            {
                _registryService.SetValue(RegistryHive.Hklm, SystemRestoreSubKey, originalFrequency);
            }
            else
            {
                _ = _registryService.DeleteValue(RegistryHive.Hklm, SystemRestoreSubKey, CreationFrequencyValueName);
            }
        }
    }

    public async Task<int> CountLocalShadowCopiesAsync(
        string driveLetter = "C:",
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var letter = WindowsPathNormalizer.NormalizeDriveLetter(driveLetter);
        var vssadminPath = $@"{_environment.SystemRootPath}\System32\vssadmin.exe";

        var result = await _processRunner.RunAsync(
            new ProcessRequest(vssadminPath, ["list", "shadows", $"/for={letter}:"], timeout: TimeSpan.FromSeconds(30)),
            cancellationToken).ConfigureAwait(false);

        if (result.ExitCode != 0 || string.IsNullOrWhiteSpace(result.StandardOutput))
        {
            return 0;
        }

        return ParseShadowCopyCount(result.StandardOutput);
    }

    public Task<ProcessResult> PurgeLocalShadowCopiesAsync(
        string driveLetter = "C:",
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var letter = WindowsPathNormalizer.NormalizeDriveLetter(driveLetter);
        _privilegeChecker.EnsureElevated("PurgeLocalShadowCopies");

        var vssadminPath = $@"{_environment.SystemRootPath}\System32\vssadmin.exe";
        return _processRunner.RunAsync(
            new ProcessRequest(
                vssadminPath,
                ["delete", "shadows", $"/for={letter}:", "/all", "/quiet"],
                timeout: TimeSpan.FromMinutes(5),
                requireElevation: true),
            cancellationToken);
    }

    public async Task<SystemImageHookResult> InvokeSystemImageHookAsync(
        SystemImageHookSpec spec,
        bool dryRun = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(spec);
        ArgumentException.ThrowIfNullOrWhiteSpace(spec.TargetVolumeOrPath);
        cancellationToken.ThrowIfCancellationRequested();

        // Mandatory non-system backup target gate (blocks C:, loopback, admin shares, optical/RAM/unknown).
        var targetForVolumeCheck = NormalizeTargetForVolumeCheck(spec.TargetVolumeOrPath);
        var volume = _volumeProvider.GetVolumeInfo(targetForVolumeCheck);
        if (!volume.IsApprovedResaleBackupTarget || volume.Kind is VolumeKind.SystemDrive or VolumeKind.Unknown)
        {
            throw new WinShiftException(
                $"System image target '{spec.TargetVolumeOrPath}' is not an approved non-system backup volume (Kind={volume.Kind}).",
                WinShiftExitCode.SafetyGateBlocked,
                "SYSTEM_IMAGE_TARGET_FORBIDDEN");
        }

        var (request, outputPath, displayCommand) = BuildImageHookRequest(spec, volume);
        WindowsInputValidators.ValidateProcessRequest(request);

        if (dryRun)
        {
            return new SystemImageHookResult(
                Succeeded: true,
                Kind: spec.Kind,
                CommandExecuted: displayCommand,
                OutputPath: outputPath,
                ErrorMessage: null);
        }

        _privilegeChecker.EnsureElevated("InvokeSystemImageHook");
        var procResult = await _processRunner.RunAsync(request, cancellationToken).ConfigureAwait(false);
        return new SystemImageHookResult(
            Succeeded: procResult.ExitCode == 0,
            Kind: spec.Kind,
            CommandExecuted: displayCommand,
            OutputPath: procResult.ExitCode == 0 ? outputPath : null,
            ErrorMessage: procResult.ExitCode == 0
                ? null
                : $"System image hook exited with code {procResult.ExitCode}: {procResult.StandardError}");
    }

    public async Task<string> WriteRecoveryGuideAsync(
        string destinationDirectory,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var normalizedDir = WindowsPathNormalizer.Normalize(destinationDirectory);
        var guidePath = WindowsPathNormalizer.Combine(normalizedDir, "RECOVERY_GUIDE.md");

        var content =
            """
            # WinShift Emergency Recovery Guide (Windows 10 / Windows 11)

            ## Tier 1 — Selective or Bulk Revert (Live Windows)
            1. Preview rollback dry-run plan:
               `winshift revert --from <ExternalBackupDir> --passphrase-env WINSHIFT_PASS`
            2. Apply elevated rollback with matching confirmation token:
               `winshift revert --from <ExternalBackupDir> --apply --confirm-token <TOKEN> --passphrase-env WINSHIFT_PASS`

            ## Tier 2 — Bare-Metal Recovery via Windows Recovery Environment (WinRE)
            If a resale handover is cancelled or full system-volume restoration is required:

            - **Tier 2A — System Restore Point**:
              Boot into Windows or WinRE -> *Troubleshoot -> Advanced options -> System Restore* (or run `rstrui.exe`).
            - **Tier 2B — Windows Server Backup (`wbadmin`) System Image**:
              Boot into WinRE -> *Troubleshoot -> Advanced options -> System Image Recovery*, or run:
              `wbadmin start sysrecovery -version:<VersionId> -backupTarget:<ExternalDrive:> -quiet`
            - **Tier 2C — DISM WIM Differential / Full Image**:
              Open WinRE Command Prompt and apply the external `.wim` image:
              1. `DISM /Apply-Image /ImageFile:<ExternalDrive:>\winshift-system.wim /Index:1 /ApplyDir:C:\`
              2. `bcdboot C:\Windows /s S: /f UEFI`
            """;

        await _fileSystem.WriteAllTextAsync(guidePath, content, cancellationToken).ConfigureAwait(false);
        return guidePath;
    }

    internal static int ParseShadowCopyCount(string vssadminOutput)
    {
        var matches = ShadowCopyDeviceRegex().Matches(vssadminOutput);
        var uniqueIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match match in matches)
        {
            uniqueIds.Add(match.Value);
        }

        return uniqueIds.Count;
    }

    private (ProcessRequest Request, string? OutputPath, string DisplayCommand) BuildImageHookRequest(
        SystemImageHookSpec spec,
        VolumeInfo volume)
    {
        var systemDrive = _environment.SystemDrive;
        switch (spec.Kind)
        {
            case SystemImageHookKind.Wbadmin:
            {
                var wbadminPath = $@"{_environment.SystemRootPath}\System32\wbadmin.exe";
                var backupTarget = volume.RootPath.EndsWith(":\\", StringComparison.Ordinal)
                    ? volume.RootPath[..2]
                    : volume.NormalizedPath;
                var args = new[]
                {
                    "start",
                    "backup",
                    $"-backupTarget:{backupTarget}",
                    $"-include:{systemDrive}",
                    "-allCritical",
                    "-quiet"
                };
                var req = new ProcessRequest(wbadminPath, args, timeout: TimeSpan.FromHours(4), requireElevation: true);
                return (req, backupTarget, $"{wbadminPath} {string.Join(' ', args)}");
            }

            case SystemImageHookKind.DismWim:
            {
                var dismPath = $@"{_environment.SystemRootPath}\System32\dism.exe";
                var imagePath = volume.NormalizedPath.EndsWith(".wim", StringComparison.OrdinalIgnoreCase)
                    ? volume.NormalizedPath
                    : WindowsPathNormalizer.Combine(volume.NormalizedPath, "winshift-system.wim");
                var args = new[]
                {
                    "/Capture-Image",
                    $"/ImageFile:{imagePath}",
                    $"/CaptureDir:{systemDrive}\\",
                    "/Name:WinShift-PreResale",
                    "/Compress:fast"
                };
                var req = new ProcessRequest(dismPath, args, timeout: TimeSpan.FromHours(4), requireElevation: true);
                return (req, imagePath, $"{dismPath} {string.Join(' ', args)}");
            }

            case SystemImageHookKind.CustomCommand:
            {
                if (string.IsNullOrWhiteSpace(spec.CustomCommand))
                {
                    throw new ArgumentException("CustomCommand is required when SystemImageHookKind is CustomCommand.", nameof(spec));
                }

                var req = new ProcessRequest(spec.CustomCommand, spec.Arguments, timeout: TimeSpan.FromHours(4), requireElevation: true);
                var display = spec.Arguments.Count > 0
                    ? $"{spec.CustomCommand} {string.Join(' ', spec.Arguments)}"
                    : spec.CustomCommand;
                return (req, volume.NormalizedPath, display);
            }

            default:
                throw new ArgumentOutOfRangeException(nameof(spec), spec.Kind, "Unsupported SystemImageHookKind.");
        }
    }

    private static string NormalizeTargetForVolumeCheck(string target)
    {
        var trimmed = target.Trim();
        if (trimmed.Length == 2 && char.IsAsciiLetter(trimmed[0]) && trimmed[1] == ':')
        {
            return $"{char.ToUpperInvariant(trimmed[0])}:\\";
        }

        return trimmed;
    }

    private IVssNativeBackend RequireBackend() =>
        _backend ?? throw new PlatformNotSupportedException("WindowsVssIntegrationService requires Windows 10 or Windows 11.");
}
