using System.Security.Cryptography;
using System.Text;

namespace WinShift.E2E.Tests.Harness;

/// <summary>
/// Isolated temporary workspace under <c>Path.GetTempPath()/winshift-e2e-&lt;guid&gt;</c>
/// with strict host-safety containment checks and deterministic cleanup even on test failure.
/// </summary>
public sealed class E2ESandboxWorkspace : IDisposable
{
    private static readonly char[] PathSeparators =
    [
        Path.DirectorySeparatorChar,
        Path.AltDirectorySeparatorChar
    ];

    private readonly string _canonicalRoot;
    private bool _disposed;

    public E2ESandboxWorkspace(string? label = null)
    {
        var suffix = string.IsNullOrWhiteSpace(label)
            ? Guid.NewGuid().ToString("N")
            : $"{SanitizeLabel(label)}-{Guid.NewGuid():N}";

        var rawRoot = Path.Combine(Path.GetTempPath(), $"winshift-e2e-{suffix}");
        Directory.CreateDirectory(rawRoot);

        _canonicalRoot = CanonicalizeExistingDirectory(rawRoot);
        RootPath = _canonicalRoot;
        SandboxRoot = Path.Combine(_canonicalRoot, "sandbox");
        HostArtifactsRoot = Path.Combine(_canonicalRoot, "host-artifacts");
        WorkingDirectory = Path.Combine(_canonicalRoot, "work");

        Directory.CreateDirectory(SandboxRoot);
        Directory.CreateDirectory(HostArtifactsRoot);
        Directory.CreateDirectory(WorkingDirectory);
    }

    public string RootPath { get; }

    public string SandboxRoot { get; }

    public string HostArtifactsRoot { get; }

    public string WorkingDirectory { get; }

    /// <summary>
    /// Verifies that <paramref name="hostPath"/> is rooted strictly inside <see cref="RootPath"/>,
    /// contains no <c>..</c> traversal segments, and does not traverse any live, dangling, or chained
    /// symbolic link or reparse point.
    /// </summary>
    public string EnsureContainedInWorkspace(string hostPath)
    {
        return EnsureContainedWithinBase(_canonicalRoot, hostPath, "isolated E2E workspace");
    }

    /// <summary>
    /// Writes a host-side artifact file (such as a passphrase file, custom YAML manifest, or app-policies JSON)
    /// strictly inside <see cref="HostArtifactsRoot"/>.
    /// </summary>
    public string WriteHostFile(string relativePath, string content)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(relativePath);
        ArgumentNullException.ThrowIfNull(content);

        if (Path.IsPathRooted(relativePath) || ContainsParentTraversalSegment(relativePath))
        {
            throw new UnauthorizedAccessException(
                $"Relative host artifact path '{relativePath}' must not be rooted or contain '..' traversal.");
        }

        var combined = Path.Combine(HostArtifactsRoot, relativePath);
        var verified = EnsureContainedWithinBase(HostArtifactsRoot, combined, "host-artifacts root");
        var parentDir = Path.GetDirectoryName(verified);
        if (!string.IsNullOrEmpty(parentDir))
        {
            EnsureContainedWithinBase(HostArtifactsRoot, parentDir, "host-artifacts root");
            Directory.CreateDirectory(parentDir);
        }

        File.WriteAllText(verified, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        return verified;
    }

    /// <summary>
    /// Maps a virtual Windows drive letter and relative path segments to its host-side path inside <see cref="SandboxRoot"/>.
    /// </summary>
    public string GetVirtualDriveHostPath(char driveLetter, params string[] relativeSegments)
    {
        var upper = char.ToUpperInvariant(driveLetter);
        if (upper is < 'A' or > 'Z')
        {
            throw new ArgumentOutOfRangeException(nameof(driveLetter), driveLetter, "Drive letter must be A-Z.");
        }

        var driveFolder = upper switch
        {
            'C' => "C",
            'D' => "D",
            'E' => "E_External",
            _ => $"{upper}_External"
        };

        var driveBase = Path.Combine(SandboxRoot, "drives", driveFolder);
        var parts = new string[relativeSegments.Length + 1];
        parts[0] = driveBase;
        for (var i = 0; i < relativeSegments.Length; i++)
        {
            if (Path.IsPathRooted(relativeSegments[i]) || ContainsParentTraversalSegment(relativeSegments[i]))
            {
                throw new UnauthorizedAccessException(
                    $"Virtual drive segment '{relativeSegments[i]}' escapes sandbox drive '{upper}:'.");
            }

            parts[i + 1] = relativeSegments[i];
        }

        return EnsureContainedWithinBase(driveBase, Path.Combine(parts), $"sandbox drive {upper}:");
    }

    /// <summary>
    /// Maps relative segments under the default sandbox NAS share (<c>\\NAS\backup</c>) to their host-side path.
    /// </summary>
    public string GetNasHostPath(params string[] relativeSegments)
    {
        var nasBase = Path.Combine(SandboxRoot, "drives", "NAS");
        var parts = new string[relativeSegments.Length + 1];
        parts[0] = nasBase;
        for (var i = 0; i < relativeSegments.Length; i++)
        {
            if (Path.IsPathRooted(relativeSegments[i]) || ContainsParentTraversalSegment(relativeSegments[i]))
            {
                throw new UnauthorizedAccessException(
                    $"NAS segment '{relativeSegments[i]}' escapes sandbox NAS share.");
            }

            parts[i + 1] = relativeSegments[i];
        }

        return EnsureContainedWithinBase(nasBase, Path.Combine(parts), "sandbox NAS share");
    }

    /// <summary>
    /// Computes a deterministic SHA-256 hash over every file path and file payload currently inside <see cref="SandboxRoot"/>
    /// to assert zero unintended mutations during read-only and dry-run operations.
    /// </summary>
    public string ComputeSandboxSnapshotHash()
    {
        EnsureContainedInWorkspace(SandboxRoot);
        if (!Directory.Exists(SandboxRoot))
        {
            return string.Empty;
        }

        var files = Directory.EnumerateFiles(SandboxRoot, "*", SearchOption.AllDirectories)
            .Select(f => EnsureContainedInWorkspace(f))
            .OrderBy(f => Path.GetRelativePath(SandboxRoot, f), StringComparer.Ordinal)
            .ToArray();

        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        foreach (var file in files)
        {
            var relPath = Path.GetRelativePath(SandboxRoot, file).Replace('\\', '/');
            hash.AppendData(Encoding.UTF8.GetBytes(relPath));
            hash.AppendData(new byte[] { 0x00 });
            hash.AppendData(File.ReadAllBytes(file));
            hash.AppendData(new byte[] { 0xFF });
        }

        return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        TryDeleteWorkspaceDirectory(_canonicalRoot);
    }

    private string EnsureContainedWithinBase(string baseRoot, string hostPath, string scopeLabel)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(hostPath);

        if (hostPath.Contains('\0', StringComparison.Ordinal))
        {
            throw new UnauthorizedAccessException("Null byte detected in workspace path.");
        }

        if (!Path.IsPathRooted(hostPath))
        {
            throw new UnauthorizedAccessException(
                $"Relative host path '{hostPath}' is rejected by {scopeLabel} containment guard.");
        }

        if (ContainsParentTraversalSegment(hostPath))
        {
            throw new UnauthorizedAccessException(
                $"Parent directory traversal ('..') detected in host path '{hostPath}'.");
        }

        var fullPath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(hostPath));
        var normalizedBase = Path.TrimEndingDirectorySeparator(Path.GetFullPath(baseRoot));

        if (!IsPathWithinRoot(fullPath, _canonicalRoot) || !IsPathWithinRoot(fullPath, normalizedBase))
        {
            throw new UnauthorizedAccessException(
                $"Host path '{hostPath}' escapes {scopeLabel} '{normalizedBase}'.");
        }

        VerifyNoSymlinkEscapeAlongPath(fullPath);
        return fullPath;
    }

    private static bool ContainsParentTraversalSegment(string path)
    {
        var segments = path.Split(PathSeparators, StringSplitOptions.RemoveEmptyEntries);
        foreach (var segment in segments)
        {
            if (string.Equals(segment, "..", StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsPathWithinRoot(string fullPath, string canonicalBase)
    {
        var comparison = OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;

        if (string.Equals(fullPath, canonicalBase, comparison))
        {
            return true;
        }

        var prefix = canonicalBase + Path.DirectorySeparatorChar;
        return fullPath.StartsWith(prefix, comparison);
    }

    private void VerifyNoSymlinkEscapeAlongPath(string fullPath)
    {
        var relative = Path.GetRelativePath(_canonicalRoot, fullPath);
        if (string.Equals(relative, ".", StringComparison.Ordinal))
        {
            return;
        }

        var segments = relative.Split(PathSeparators, StringSplitOptions.RemoveEmptyEntries);
        var current = _canonicalRoot;
        foreach (var segment in segments)
        {
            current = Path.Combine(current, segment);
            var fileInfo = new FileInfo(current);
            var dirInfo = new DirectoryInfo(current);

            if (fileInfo.LinkTarget is not null || dirInfo.LinkTarget is not null)
            {
                throw new UnauthorizedAccessException(
                    $"Symbolic link detected inside E2E workspace path '{current}'.");
            }

            if (fileInfo.Exists && fileInfo.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                throw new UnauthorizedAccessException(
                    $"Reparse point file detected inside E2E workspace path '{current}'.");
            }

            if (dirInfo.Exists && dirInfo.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                throw new UnauthorizedAccessException(
                    $"Reparse point directory detected inside E2E workspace path '{current}'.");
            }
        }
    }

    private static string CanonicalizeExistingDirectory(string directoryPath)
    {
        var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directoryPath));
        var resolved = Directory.ResolveLinkTarget(full, returnFinalTarget: true);
        if (resolved is not null)
        {
            return Path.TrimEndingDirectorySeparator(Path.GetFullPath(resolved.FullName));
        }

        // Also resolve any symlinked ancestor (e.g., /var -> /private/var or symlinked /tmp).
        var root = Path.GetPathRoot(full) ?? Path.DirectorySeparatorChar.ToString();
        var rel = Path.GetRelativePath(root, full);
        if (string.Equals(rel, ".", StringComparison.Ordinal))
        {
            return full;
        }

        var current = root;
        foreach (var segment in rel.Split(PathSeparators, StringSplitOptions.RemoveEmptyEntries))
        {
            var next = Path.Combine(current, segment);
            var linkTarget = Directory.ResolveLinkTarget(next, returnFinalTarget: true);
            current = linkTarget is not null ? linkTarget.FullName : next;
        }

        return Path.TrimEndingDirectorySeparator(Path.GetFullPath(current));
    }

    private static void TryDeleteWorkspaceDirectory(string rootPath)
    {
        if (!Directory.Exists(rootPath))
        {
            return;
        }

        for (var attempt = 0; attempt < 5; attempt++)
        {
            try
            {
                DeleteDirectorySafeWithoutFollowingSymlinks(rootPath);
                return;
            }
            catch (IOException) when (attempt < 4)
            {
                Thread.Sleep(50 * (attempt + 1));
            }
            catch (UnauthorizedAccessException) when (attempt < 4)
            {
                Thread.Sleep(50 * (attempt + 1));
            }
        }
    }

    private static void DeleteDirectorySafeWithoutFollowingSymlinks(string directoryPath)
    {
        var dirInfo = new DirectoryInfo(directoryPath);
        if (!dirInfo.Exists)
        {
            return;
        }

        if (dirInfo.LinkTarget is not null || dirInfo.Attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            // Never recurse into a symlinked directory; unlink only the symlink itself.
            dirInfo.Delete(recursive: false);
            return;
        }

        EnsureDirectoryWritableForCleanup(dirInfo);

        var options = new EnumerationOptions
        {
            RecurseSubdirectories = false,
            IgnoreInaccessible = false,
            AttributesToSkip = FileAttributes.None
        };

        foreach (var entry in Directory.EnumerateFileSystemEntries(directoryPath, "*", options))
        {
            var childFile = new FileInfo(entry);
            var childDir = new DirectoryInfo(entry);

            if (childFile.LinkTarget is not null
                || childDir.LinkTarget is not null
                || (childFile.Exists && childFile.Attributes.HasFlag(FileAttributes.ReparsePoint))
                || (childDir.Exists && childDir.Attributes.HasFlag(FileAttributes.ReparsePoint)))
            {
                // Unlink symlinks (file, directory, or dangling) without touching the target.
                if (OperatingSystem.IsWindows() && childDir.Exists)
                {
                    Directory.Delete(entry, recursive: false);
                }
                else
                {
                    File.Delete(entry);
                }

                continue;
            }

            if (childDir.Exists)
            {
                DeleteDirectorySafeWithoutFollowingSymlinks(entry);
            }
            else if (childFile.Exists)
            {
                EnsureFileWritableForCleanup(childFile);
                File.Delete(entry);
            }
        }

        Directory.Delete(directoryPath, recursive: false);
    }

    private static void EnsureDirectoryWritableForCleanup(DirectoryInfo dirInfo)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(
                dirInfo.FullName,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        if (dirInfo.Attributes.HasFlag(FileAttributes.ReadOnly))
        {
            dirInfo.Attributes &= ~FileAttributes.ReadOnly;
        }
    }

    private static void EnsureFileWritableForCleanup(FileInfo fileInfo)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(fileInfo.FullName, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        if (fileInfo.Attributes.HasFlag(FileAttributes.ReadOnly))
        {
            fileInfo.Attributes &= ~FileAttributes.ReadOnly;
        }
    }

    private static string SanitizeLabel(string label)
    {
        var sb = new StringBuilder(label.Length);
        foreach (var ch in label)
        {
            if (char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_')
            {
                sb.Append(char.ToLowerInvariant(ch));
            }
        }

        return sb.Length > 0 ? sb.ToString() : "ws";
    }
}
