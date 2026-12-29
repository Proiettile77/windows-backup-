using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Platform.Windows.Native;

namespace WinShift.Core.Platform.Windows;

/// <summary>
/// Production Windows 10/11 fail-closed implementation of <see cref="IVolumeProvider"/>.
/// Re-resolves NTFS mount points, rejects system drives, loopback/local-machine shares,
/// admin/IPC$ shares, and optical/RAM/unknown drives.
/// </summary>
public sealed class WindowsVolumeProvider : IVolumeProvider
{
    private static readonly char[] LineSeparators = ['\r', '\n'];

    private readonly IVolumeNativeBackend? _backend;
    private readonly IEnvironmentProvider _environment;
    private readonly IProcessRunner _processRunner;

    public WindowsVolumeProvider(
        IEnvironmentProvider? environmentProvider = null,
        IProcessRunner? processRunner = null)
        : this(
            OperatingSystem.IsWindows() ? new LiveWindowsVolumeBackend() : null,
            environmentProvider ?? new WindowsEnvironmentProvider(),
            processRunner ?? new WindowsProcessRunner())
    {
    }

    internal WindowsVolumeProvider(
        IVolumeNativeBackend? backend,
        IEnvironmentProvider environmentProvider,
        IProcessRunner processRunner)
    {
        _backend = backend;
        _environment = environmentProvider ?? throw new ArgumentNullException(nameof(environmentProvider));
        _processRunner = processRunner ?? throw new ArgumentNullException(nameof(processRunner));
    }

    public VolumeInfo GetVolumeInfo(string path)
    {
        if (!WindowsPathNormalizer.TryParse(path, out var parsed, out _))
        {
            return CreateUnknown(string.Empty, path ?? string.Empty);
        }

        var backend = RequireBackend();
        var systemDriveLetter = ResolveSystemDriveLetter();

        if (parsed.Kind == WindowsPathKind.Unc)
        {
            return ClassifyUncVolume(backend, parsed, systemDriveLetter);
        }

        return ClassifyDriveVolume(backend, parsed, systemDriveLetter);
    }

    public IReadOnlyList<VolumeInfo> ListVolumes()
    {
        var backend = RequireBackend();
        return backend.ListLogicalDriveRoots()
            .Select(GetVolumeInfo)
            .OrderBy(static v => v.RootPath, WindowsPathNormalizer.PathComparer)
            .ToArray();
    }

    public Task<ProcessResult> RunSsdTrimAsync(string driveLetter, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var letter = WindowsPathNormalizer.NormalizeDriveLetter(driveLetter);
        var powershellPath = $@"{_environment.SystemRootPath}\System32\WindowsPowerShell\v1.0\powershell.exe";

        var request = new ProcessRequest(
            powershellPath,
            [
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                "Optimize-Volume -DriveLetter $env:WINSHIFT_DRIVE_LETTER -ReTrim -Verbose"
            ],
            environmentVariables: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["WINSHIFT_DRIVE_LETTER"] = letter.ToString()
            },
            timeout: TimeSpan.FromMinutes(10),
            requireElevation: true);

        return _processRunner.RunAsync(request, cancellationToken);
    }

    public async Task<BitLockerVolumeStatus> GetBitLockerStatusAsync(string driveLetter, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var letter = WindowsPathNormalizer.NormalizeDriveLetter(driveLetter);
        var driveToken = $"{letter}:";
        var manageBdePath = $@"{_environment.SystemRootPath}\System32\manage-bde.exe";

        var result = await _processRunner.RunAsync(
            new ProcessRequest(manageBdePath, ["-status", driveToken], timeout: TimeSpan.FromSeconds(30)),
            cancellationToken).ConfigureAwait(false);

        return ParseBitLockerStatus(driveToken, result);
    }

    private VolumeInfo ClassifyUncVolume(IVolumeNativeBackend backend, NormalizedWindowsPath parsed, char systemDriveLetter)
    {
        var share = parsed.UncShare ?? string.Empty;
        var isSystemAdminShare = SandboxVolumeMap.IsSystemAdminShare(share)
            || string.Equals(share, $"{systemDriveLetter}$", StringComparison.OrdinalIgnoreCase);
        var isIpcShare = string.Equals(share, "IPC$", StringComparison.OrdinalIgnoreCase);
        var isLocalOrLoopback = SandboxVolumeMap.IsLoopbackOrLocalMachineHost(parsed.UncServer, _environment.MachineName);

        if (isLocalOrLoopback)
        {
            var kind = isSystemAdminShare ? VolumeKind.SystemDrive : VolumeKind.Unknown;
            return new VolumeInfo(
                parsed.Root,
                parsed.CanonicalPath,
                kind,
                IsApprovedResaleBackupTarget: false,
                FileSystemFormat: null,
                FreeBytes: 0,
                TotalBytes: 0,
                IsSsd: false);
        }

        if (isIpcShare)
        {
            return CreateUnknown(parsed.Root, parsed.CanonicalPath);
        }

        var metadata = backend.GetVolumeMetadata(parsed.Root);
        return new VolumeInfo(
            parsed.Root,
            parsed.CanonicalPath,
            VolumeKind.NetworkNas,
            IsApprovedResaleBackupTarget: true,
            FileSystemFormat: metadata?.FileSystemFormat ?? "SMB",
            FreeBytes: metadata?.FreeBytes ?? 0,
            TotalBytes: metadata?.TotalBytes ?? 0,
            IsSsd: false);
    }

    private VolumeInfo ClassifyDriveVolume(IVolumeNativeBackend backend, NormalizedWindowsPath parsed, char systemDriveLetter)
    {
        var effectiveRoot = parsed.Root;
        var effectiveDriveLetter = parsed.DriveLetter;
        var systemRootPath = $"{systemDriveLetter}:\\";

        if (backend.TryGetVolumePathName(parsed.CanonicalPath, out var resolvedMountRoot)
            && !string.IsNullOrWhiteSpace(resolvedMountRoot))
        {
            if (WindowsPathNormalizer.TryParse(resolvedMountRoot, out var resolvedParsed, out _)
                && resolvedParsed.Kind == WindowsPathKind.Drive)
            {
                effectiveRoot = resolvedParsed.Root;
                effectiveDriveLetter = resolvedParsed.DriveLetter;
            }
            else
            {
                effectiveRoot = resolvedMountRoot;
                effectiveDriveLetter = null;
            }
        }

        var isSystemVolume = effectiveDriveLetter == systemDriveLetter;
        if (!isSystemVolume
            && backend.TryGetVolumePathName(systemRootPath, out var systemVolumeGuid)
            && string.Equals(effectiveRoot.TrimEnd('\\'), systemVolumeGuid.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
        {
            isSystemVolume = true;
        }

        var driveType = backend.GetDriveType(effectiveRoot);
        var metadata = backend.GetVolumeMetadata(effectiveRoot);

        if (isSystemVolume)
        {
            return new VolumeInfo(
                effectiveRoot,
                parsed.CanonicalPath,
                VolumeKind.SystemDrive,
                IsApprovedResaleBackupTarget: false,
                FileSystemFormat: metadata?.FileSystemFormat,
                FreeBytes: metadata?.FreeBytes ?? 0,
                TotalBytes: metadata?.TotalBytes ?? 0,
                IsSsd: metadata?.IsSsd ?? false);
        }

        var (kind, approved) = driveType switch
        {
            Win32Constants.DRIVE_FIXED => (VolumeKind.SecondaryFixed, true),
            Win32Constants.DRIVE_REMOVABLE => (VolumeKind.ExternalRemovable, true),
            Win32Constants.DRIVE_REMOTE => (VolumeKind.NetworkNas, true),
            _ => (VolumeKind.Unknown, false)
        };

        return new VolumeInfo(
            effectiveRoot,
            parsed.CanonicalPath,
            kind,
            approved,
            metadata?.FileSystemFormat,
            metadata?.FreeBytes ?? 0,
            metadata?.TotalBytes ?? 0,
            metadata?.IsSsd ?? false);
    }

    private char ResolveSystemDriveLetter()
    {
        var raw = _environment.SystemDrive;
        if (!string.IsNullOrWhiteSpace(raw) && char.IsAsciiLetter(raw[0]))
        {
            return char.ToUpperInvariant(raw[0]);
        }

        return 'C';
    }

    internal static BitLockerVolumeStatus ParseBitLockerStatus(string driveToken, ProcessResult result)
    {
        if (result.ExitCode != 0 || string.IsNullOrWhiteSpace(result.StandardOutput))
        {
            return new BitLockerVolumeStatus(driveToken, IsEncrypted: false, HasMicrosoftAccountProtector: false, ProtectionStatus: "Unknown");
        }

        var output = result.StandardOutput;
        string? protectionStatus = null;
        var isEncrypted = false;
        var hasMsaProtector = false;

        foreach (var rawLine in output.Split(LineSeparators, StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (line.StartsWith("Protection Status:", StringComparison.OrdinalIgnoreCase))
            {
                protectionStatus = line["Protection Status:".Length..].Trim();
                if (protectionStatus.Contains("Protection On", StringComparison.OrdinalIgnoreCase))
                {
                    isEncrypted = true;
                }
            }
            else if (line.StartsWith("Conversion Status:", StringComparison.OrdinalIgnoreCase))
            {
                var status = line["Conversion Status:".Length..].Trim();
                if (status.Contains("Encrypted", StringComparison.OrdinalIgnoreCase)
                    && !status.Contains("Fully Decrypted", StringComparison.OrdinalIgnoreCase))
                {
                    isEncrypted = true;
                }
            }
            else if (line.StartsWith("Percentage Encrypted:", StringComparison.OrdinalIgnoreCase))
            {
                var pct = line["Percentage Encrypted:".Length..].Trim().TrimEnd('%');
                if (double.TryParse(pct, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var val)
                    && val > 0.0)
                {
                    isEncrypted = true;
                }
            }

            if (line.Contains("Microsoft Account", StringComparison.OrdinalIgnoreCase)
                || line.Contains("Azure AD", StringComparison.OrdinalIgnoreCase)
                || line.Contains("Entra", StringComparison.OrdinalIgnoreCase))
            {
                hasMsaProtector = true;
            }
        }

        return new BitLockerVolumeStatus(driveToken, isEncrypted, hasMsaProtector, protectionStatus ?? (isEncrypted ? "ProtectionOn" : "ProtectionOff"));
    }

    private static VolumeInfo CreateUnknown(string rootPath, string normalizedPath) =>
        new(rootPath, normalizedPath, VolumeKind.Unknown, IsApprovedResaleBackupTarget: false, null, 0, 0, false);

    private IVolumeNativeBackend RequireBackend() =>
        _backend ?? throw new PlatformNotSupportedException("WindowsVolumeProvider requires Windows 10 or Windows 11.");
}
