using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;
using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Platform.Sandbox;

public sealed record SandboxVolumeDefinition(
    string CanonicalRoot,
    string HostFolderName,
    VolumeKind Kind,
    bool IsApprovedResaleBackupTarget,
    string FileSystemFormat,
    long FreeBytes,
    long TotalBytes,
    bool IsSsd);

/// <summary>
/// Maps canonical Windows drive/UNC roots deterministically to host directories under <c>&lt;sandbox-root&gt;/drives/</c>.
/// </summary>
public sealed class SandboxVolumeMap
{
    private const long DefaultFreeBytes = 250L * 1024 * 1024 * 1024;
    private const long DefaultTotalBytes = 500L * 1024 * 1024 * 1024;

    private readonly Dictionary<string, SandboxVolumeDefinition> _byRoot;
    private readonly Dictionary<string, SandboxVolumeDefinition> _byFolder;

    public SandboxVolumeMap(IReadOnlyList<SandboxVolumeDefinition>? customVolumes = null)
    {
        _byRoot = new Dictionary<string, SandboxVolumeDefinition>(WindowsPathNormalizer.PathComparer);
        _byFolder = new Dictionary<string, SandboxVolumeDefinition>(StringComparer.OrdinalIgnoreCase);

        var defaults = customVolumes ?? CreateDefaultVolumes();
        foreach (var def in defaults)
        {
            var normalizedRoot = WindowsPathNormalizer.GetRoot(def.CanonicalRoot);
            var normalizedDef = def with { CanonicalRoot = normalizedRoot };
            _byRoot[normalizedRoot] = normalizedDef;
            _byFolder[normalizedDef.HostFolderName] = normalizedDef;
        }
    }

    public static IReadOnlyList<SandboxVolumeDefinition> CreateDefaultVolumes() =>
    [
        new SandboxVolumeDefinition(@"C:\", "C", VolumeKind.SystemDrive, false, "NTFS", DefaultFreeBytes, DefaultTotalBytes, true),
        new SandboxVolumeDefinition(@"D:\", "D", VolumeKind.SecondaryFixed, true, "NTFS", DefaultFreeBytes, DefaultTotalBytes, true),
        new SandboxVolumeDefinition(@"E:\", "E_External", VolumeKind.ExternalRemovable, true, "NTFS", DefaultFreeBytes, DefaultTotalBytes, false),
        new SandboxVolumeDefinition(@"\\NAS\backup", "NAS", VolumeKind.NetworkNas, true, "SMB", DefaultFreeBytes * 2, DefaultTotalBytes * 2, false)
    ];

    public IReadOnlyList<SandboxVolumeDefinition> RegisteredVolumes =>
        _byRoot.Values.OrderBy(v => v.CanonicalRoot, WindowsPathNormalizer.PathComparer).ToArray();

    public SandboxVolumeDefinition ResolveDefinition(NormalizedWindowsPath parsed, string? localMachineName = null)
    {
        ArgumentNullException.ThrowIfNull(parsed);

        if (_byRoot.TryGetValue(parsed.Root, out var existing))
        {
            return existing;
        }

        if (parsed.Kind == WindowsPathKind.Drive && parsed.DriveLetter.HasValue)
        {
            var letter = parsed.DriveLetter.Value;
            return new SandboxVolumeDefinition(
                parsed.Root,
                $"{letter}_External",
                VolumeKind.ExternalRemovable,
                true,
                "NTFS",
                DefaultFreeBytes,
                DefaultTotalBytes,
                false);
        }

        var normalizedShare = (parsed.UncShare ?? string.Empty).ToLowerInvariant();
        var uncFolder = $"UNC_{parsed.UncServer}_{normalizedShare}";

        if (IsSystemAdminShare(parsed.UncShare) && IsLoopbackOrLocalMachineHost(parsed.UncServer, localMachineName))
        {
            return new SandboxVolumeDefinition(
                parsed.Root,
                uncFolder,
                VolumeKind.SystemDrive,
                IsApprovedResaleBackupTarget: false,
                FileSystemFormat: "NTFS",
                DefaultFreeBytes,
                DefaultTotalBytes,
                IsSsd: true);
        }

        return new SandboxVolumeDefinition(
            parsed.Root,
            uncFolder,
            VolumeKind.NetworkNas,
            true,
            "SMB",
            DefaultFreeBytes,
            DefaultTotalBytes,
            false);
    }

    public static bool IsSystemAdminShare(string? uncShare)
    {
        if (string.IsNullOrWhiteSpace(uncShare))
        {
            return false;
        }

        return string.Equals(uncShare, "C$", StringComparison.OrdinalIgnoreCase)
            || string.Equals(uncShare, "ADMIN$", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsLoopbackOrLocalMachineHost(string? uncServer, string? localMachineName = null)
    {
        if (string.IsNullOrWhiteSpace(uncServer))
        {
            return false;
        }

        var host = uncServer.Trim().TrimEnd('.');
        if (host.Length == 0)
        {
            return true;
        }

        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(localMachineName)
            && string.Equals(host, localMachineName.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var unbracketed = host.Length >= 2 && host[0] == '[' && host[^1] == ']' ? host[1..^1] : host;
        if (TryParseIpAddress(unbracketed, out var ip) && IsLoopbackOrUnspecifiedAddress(ip))
        {
            return true;
        }

        // Windows IPv6 literal UNC syntax (e.g. --1.ipv6-literal.net, --.ipv6-literal.net, 0-0-0-0-0-0-0-1.ipv6-literal.net, --ffff-127.0.0.1.ipv6-literal.net)
        if (host.EndsWith(".ipv6-literal.net", StringComparison.OrdinalIgnoreCase))
        {
            var literal = host[..^".ipv6-literal.net".Length].Replace('-', ':');
            var zoneIndex = literal.IndexOf('s', StringComparison.OrdinalIgnoreCase);
            if (zoneIndex >= 0)
            {
                literal = literal[..zoneIndex];
            }

            if (IPAddress.TryParse(literal, out var ipv6) && IsLoopbackOrUnspecifiedAddress(ipv6))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryParseIpAddress(string candidate, [NotNullWhen(true)] out IPAddress? address)
    {
        if (IPAddress.TryParse(candidate, out address))
        {
            return true;
        }

        var zoneIndex = candidate.IndexOf('%');
        if (zoneIndex > 0 && candidate.AsSpan(0, zoneIndex).Contains(':'))
        {
            if (IPAddress.TryParse(candidate.AsSpan(0, zoneIndex), out var ipv6)
                && ipv6.AddressFamily == AddressFamily.InterNetworkV6)
            {
                address = ipv6;
                return true;
            }
        }

        address = null;
        return false;
    }

    private static bool IsLoopbackOrUnspecifiedAddress(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0)
        {
            address = new IPAddress(address.GetAddressBytes());
        }

        if (IPAddress.IsLoopback(address)
            || address.Equals(IPAddress.Any)
            || address.Equals(IPAddress.IPv6Any))
        {
            return true;
        }

        if (address.IsIPv4MappedToIPv6)
        {
            var ipv4 = address.MapToIPv4();
            return IPAddress.IsLoopback(ipv4) || ipv4.Equals(IPAddress.Any);
        }

        return false;
    }

    public bool TryMapFolderNameToCanonicalRoot(string folderName, out string canonicalRoot)
    {
        if (_byFolder.TryGetValue(folderName, out var known))
        {
            canonicalRoot = known.CanonicalRoot;
            return true;
        }

        if (folderName.Length == 1 && char.IsAsciiLetter(folderName[0]))
        {
            canonicalRoot = $"{char.ToUpperInvariant(folderName[0])}:\\";
            return true;
        }

        if (folderName.Length == 10
            && char.IsAsciiLetter(folderName[0])
            && folderName.EndsWith("_External", StringComparison.OrdinalIgnoreCase))
        {
            canonicalRoot = $"{char.ToUpperInvariant(folderName[0])}:\\";
            return true;
        }

        if (folderName.StartsWith("UNC_", StringComparison.OrdinalIgnoreCase))
        {
            var rest = folderName[4..];
            var sep = rest.IndexOf('_');
            if (sep > 0 && sep < rest.Length - 1)
            {
                var server = rest[..sep].ToUpperInvariant();
                var share = rest[(sep + 1)..];
                canonicalRoot = $@"\\{server}\{share}";
                return true;
            }
        }

        canonicalRoot = string.Empty;
        return false;
    }

    public string MapHostRelativeToWindowsPath(SandboxVolumeDefinition volume, IReadOnlyList<string> relativeSegments)
    {
        ArgumentNullException.ThrowIfNull(volume);
        ArgumentNullException.ThrowIfNull(relativeSegments);

        if (relativeSegments.Count == 0)
        {
            return volume.CanonicalRoot;
        }

        return volume.CanonicalRoot.EndsWith('\\')
            ? $"{volume.CanonicalRoot}{string.Join('\\', relativeSegments)}"
            : $@"{volume.CanonicalRoot}\{string.Join('\\', relativeSegments)}";
    }
}

/// <summary>
/// Enforces strict host filesystem containment inside <c>&lt;sandbox-root&gt;</c>,
/// performing case-insensitive segment resolution on Linux while blocking live and dangling symlinks/reparse points.
/// </summary>
public sealed class SandboxPathGuard
{
    private static readonly StringComparison HostComparison =
        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    private readonly string _canonicalRoot;
    private readonly string _canonicalRootPrefix;
    private readonly string _drivesRoot;

    public SandboxPathGuard(string sandboxRoot, SandboxVolumeMap volumeMap)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxRoot);
        ArgumentNullException.ThrowIfNull(volumeMap);

        VolumeMap = volumeMap;
        _canonicalRoot = ResolveCanonicalDirectoryPath(sandboxRoot);
        Directory.CreateDirectory(_canonicalRoot);
        _canonicalRootPrefix = _canonicalRoot.EndsWith(Path.DirectorySeparatorChar)
            ? _canonicalRoot
            : _canonicalRoot + Path.DirectorySeparatorChar;
        _drivesRoot = Path.Combine(_canonicalRoot, "drives");
        EnsureHostPathContainedAndNotSymlink(_drivesRoot);
        Directory.CreateDirectory(_drivesRoot);
    }

    public string CanonicalSandboxRoot => _canonicalRoot;

    public string DrivesRoot => _drivesRoot;

    public SandboxVolumeMap VolumeMap { get; }

    public string ResolveInternalHostPath(params string[] relativeSegments)
    {
        ArgumentNullException.ThrowIfNull(relativeSegments);
        var current = _canonicalRoot;

        foreach (var seg in relativeSegments)
        {
            if (string.IsNullOrWhiteSpace(seg) || seg is "." or ".." || seg.Contains('/') || seg.Contains('\\'))
            {
                throw new UnauthorizedAccessException($"Invalid internal sandbox path segment '{seg}'.");
            }

            current = Path.Combine(current, seg);
            EnsureHostPathContainedAndNotSymlink(current);
        }

        return current;
    }

    public (string HostPath, NormalizedWindowsPath Parsed, SandboxVolumeDefinition Volume) ResolveWindowsPath(
        string windowsPath,
        bool ensureVolumeRootExists = false)
    {
        var parsed = WindowsPathNormalizer.Parse(windowsPath);
        var volume = VolumeMap.ResolveDefinition(parsed);

        EnsureHostPathContainedAndNotSymlink(_drivesRoot);
        var volumeHostRoot = ResolveVolumeHostRootPath(volume);
        EnsureHostPathContainedAndNotSymlink(volumeHostRoot);

        if (ensureVolumeRootExists && !Directory.Exists(volumeHostRoot))
        {
            Directory.CreateDirectory(volumeHostRoot);
        }

        EnsureHostPathContainedAndNotSymlink(volumeHostRoot);

        var current = volumeHostRoot;
        foreach (var segment in parsed.Segments)
        {
            string candidate;
            if (Directory.Exists(current))
            {
                var matched = FindExistingEntryNameCaseInsensitive(current, segment);
                candidate = Path.Combine(current, matched ?? segment);
            }
            else
            {
                candidate = Path.Combine(current, segment);
            }

            EnsureHostPathContainedAndNotSymlink(candidate);
            current = candidate;
        }

        return (current, parsed, volume);
    }

    public void EnsureHostPathContainedAndNotSymlink(string hostPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(hostPath);
        var fullPath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(hostPath));

        if (!string.Equals(fullPath, _canonicalRoot, HostComparison)
            && !fullPath.StartsWith(_canonicalRootPrefix, HostComparison))
        {
            throw new UnauthorizedAccessException(
                $"Path '{hostPath}' resolves outside sandbox root '{_canonicalRoot}'.");
        }

        var current = fullPath;
        while (true)
        {
            AssertHostEntryNotSymlink(current);

            if (string.Equals(current, _canonicalRoot, HostComparison))
            {
                break;
            }

            var parent = Path.GetDirectoryName(current);
            if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, HostComparison))
            {
                break;
            }

            current = Path.TrimEndingDirectorySeparator(parent);
        }
    }

    private static void AssertHostEntryNotSymlink(string hostPath)
    {
        // LinkTarget uses lstat/readlink on Linux, detecting BOTH live and dangling symlinks!
        if (new FileInfo(hostPath).LinkTarget is not null || new DirectoryInfo(hostPath).LinkTarget is not null)
        {
            throw new UnauthorizedAccessException(
                "Host symlink or reparse point access is forbidden inside sandbox.");
        }

        if (File.Exists(hostPath) || Directory.Exists(hostPath))
        {
            var attrs = File.GetAttributes(hostPath);
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                throw new UnauthorizedAccessException(
                    "Host symlink or reparse point access is forbidden inside sandbox.");
            }
        }
    }

    public string MapHostPathToCanonicalWindowsPath(string hostPath, SandboxVolumeDefinition volume)
    {
        EnsureHostPathContainedAndNotSymlink(hostPath);
        var volumeHostRoot = ResolveVolumeHostRootPath(volume);
        var fullHostPath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(hostPath));

        if (string.Equals(fullHostPath, volumeHostRoot, HostComparison))
        {
            return volume.CanonicalRoot;
        }

        var relative = Path.GetRelativePath(volumeHostRoot, fullHostPath);
        var segments = relative.Split(
            new[] { Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar },
            StringSplitOptions.RemoveEmptyEntries);
        return VolumeMap.MapHostRelativeToWindowsPath(volume, segments);
    }

    private string ResolveVolumeHostRootPath(SandboxVolumeDefinition volume)
    {
        if (Directory.Exists(_drivesRoot))
        {
            var matched = FindExistingEntryNameCaseInsensitive(_drivesRoot, volume.HostFolderName);
            if (matched is not null)
            {
                return Path.GetFullPath(Path.Combine(_drivesRoot, matched));
            }
        }

        return Path.GetFullPath(Path.Combine(_drivesRoot, volume.HostFolderName));
    }

    private static string? FindExistingEntryNameCaseInsensitive(string hostDirectory, string targetSegment)
    {
        string? caseInsensitiveMatch = null;
        foreach (var entryPath in Directory.EnumerateFileSystemEntries(hostDirectory))
        {
            var name = Path.GetFileName(entryPath);
            if (string.Equals(name, targetSegment, StringComparison.Ordinal))
            {
                return name;
            }

            if (caseInsensitiveMatch is null && string.Equals(name, targetSegment, StringComparison.OrdinalIgnoreCase))
            {
                caseInsensitiveMatch = name;
            }
        }

        return caseInsensitiveMatch;
    }

    private static readonly char[] SymlinkSeparators = ['/', '\\'];

    private static string ResolveCanonicalDirectoryPath(string directoryPath)
    {
        const int maxSymlinkHops = 40;

        string initialPath;
        if (Path.IsPathFullyQualified(directoryPath))
        {
            initialPath = directoryPath;
        }
        else if (OperatingSystem.IsWindows() && directoryPath.Length >= 2 && directoryPath[1] == ':')
        {
            initialPath = Path.GetFullPath(directoryPath);
        }
        else if (Path.IsPathRooted(directoryPath))
        {
            var cwdRoot = Path.GetPathRoot(Directory.GetCurrentDirectory()) ?? Path.DirectorySeparatorChar.ToString();
            initialPath = Path.Combine(cwdRoot, directoryPath.TrimStart(SymlinkSeparators));
        }
        else
        {
            initialPath = Path.Combine(Directory.GetCurrentDirectory(), directoryPath);
        }

        var root = Path.GetPathRoot(initialPath);
        if (string.IsNullOrEmpty(root))
        {
            initialPath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directoryPath));
            root = Path.GetPathRoot(initialPath) ?? Path.DirectorySeparatorChar.ToString();
        }

        var pending = new Stack<string>();
        PushPathSegments(pending, initialPath[root.Length..]);

        var resolved = root;
        var symlinkHops = 0;

        while (pending.Count > 0)
        {
            var segment = pending.Pop();
            if (string.IsNullOrEmpty(segment) || segment == ".")
            {
                continue;
            }

            if (segment == "..")
            {
                resolved = Path.GetDirectoryName(resolved) ?? Path.GetPathRoot(resolved) ?? root;
                continue;
            }

            var candidate = Path.Combine(resolved, segment);
            var linkTarget = GetDirectLinkTarget(candidate);
            if (linkTarget is not null)
            {
                symlinkHops++;
                if (symlinkHops > maxSymlinkHops)
                {
                    throw new IOException(
                        $"Exceeded maximum symlink resolution depth ({maxSymlinkHops}) while resolving sandbox root '{directoryPath}'.");
                }

                if (Path.IsPathFullyQualified(linkTarget))
                {
                    var targetRoot = Path.GetPathRoot(linkTarget)!;
                    resolved = targetRoot;
                    PushPathSegments(pending, linkTarget[targetRoot.Length..]);
                }
                else if (Path.IsPathRooted(linkTarget))
                {
                    var currentRoot = Path.GetPathRoot(resolved) ?? root;
                    resolved = currentRoot;
                    PushPathSegments(pending, linkTarget);
                }
                else
                {
                    // Relative symlink target resolves against the already-canonicalized parent directory (`resolved`).
                    PushPathSegments(pending, linkTarget);
                }
            }
            else
            {
                resolved = candidate;
            }
        }

        return Path.TrimEndingDirectorySeparator(resolved);
    }

    private static void PushPathSegments(Stack<string> pending, string pathPortion)
    {
        if (string.IsNullOrEmpty(pathPortion))
        {
            return;
        }

        var parts = pathPortion.Split(SymlinkSeparators, StringSplitOptions.RemoveEmptyEntries);
        for (var i = parts.Length - 1; i >= 0; i--)
        {
            pending.Push(parts[i]);
        }
    }

    private static string? GetDirectLinkTarget(string candidatePath)
    {
        var trimmed = Path.TrimEndingDirectorySeparator(candidatePath);
        return new DirectoryInfo(trimmed).LinkTarget ?? new FileInfo(trimmed).LinkTarget;
    }
}
