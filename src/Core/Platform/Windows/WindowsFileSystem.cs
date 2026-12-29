using System.Text;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Platform.Windows.Native;

namespace WinShift.Core.Platform.Windows;

/// <summary>
/// Production Windows 10/11 implementation of <see cref="IFileSystem"/> enforcing canonical path validation,
/// reparse-point-safe secure deletion, and non-SACL SDDL ACL capture/restore.
/// </summary>
public sealed class WindowsFileSystem : IFileSystem
{
    private const int WipeChunkSize = 65536;
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly IFileSystemNativeBackend? _backend;

    public WindowsFileSystem()
        : this(OperatingSystem.IsWindows() ? new LiveWindowsFileSystemBackend() : null)
    {
    }

    internal WindowsFileSystem(IFileSystemNativeBackend? backend)
    {
        _backend = backend;
    }

    public string NormalizePath(string path) => WindowsPathNormalizer.Normalize(path);

    public bool FileExists(string path)
    {
        if (!WindowsPathNormalizer.TryNormalize(path, out var canonical, out _))
        {
            return false;
        }

        return RequireBackend().FileExists(canonical);
    }

    public bool DirectoryExists(string path)
    {
        if (!WindowsPathNormalizer.TryNormalize(path, out var canonical, out _))
        {
            return false;
        }

        return RequireBackend().DirectoryExists(canonical);
    }

    public FileEntryInfo? GetEntryInfo(string path)
    {
        var canonical = WindowsPathNormalizer.Normalize(path);
        return RequireBackend().GetEntryInfo(canonical);
    }

    public IReadOnlyList<string> EnumerateFiles(string directoryPath, string searchPattern = "*", bool recursive = false)
    {
        var canonicalDir = WindowsPathNormalizer.Normalize(directoryPath);
        ValidateSearchPattern(searchPattern);

        var backend = RequireBackend();
        if (!backend.DirectoryExists(canonicalDir))
        {
            throw new DirectoryNotFoundException($"Directory not found: '{canonicalDir}'.");
        }

        return backend.EnumerateFiles(canonicalDir, searchPattern, recursive)
            .Select(WindowsPathNormalizer.Normalize)
            .OrderBy(static p => p, WindowsPathNormalizer.PathComparer)
            .ToArray();
    }

    public IReadOnlyList<string> EnumerateDirectories(string directoryPath, string searchPattern = "*", bool recursive = false)
    {
        var canonicalDir = WindowsPathNormalizer.Normalize(directoryPath);
        ValidateSearchPattern(searchPattern);

        var backend = RequireBackend();
        if (!backend.DirectoryExists(canonicalDir))
        {
            throw new DirectoryNotFoundException($"Directory not found: '{canonicalDir}'.");
        }

        return backend.EnumerateDirectories(canonicalDir, searchPattern, recursive)
            .Select(WindowsPathNormalizer.Normalize)
            .OrderBy(static p => p, WindowsPathNormalizer.PathComparer)
            .ToArray();
    }

    public Stream OpenRead(string path)
    {
        var canonical = WindowsPathNormalizer.Normalize(path);
        var backend = RequireBackend();
        if (!backend.FileExists(canonical))
        {
            throw new FileNotFoundException($"File not found: '{canonical}'.", canonical);
        }

        return backend.OpenRead(canonical);
    }

    public Stream OpenWrite(string path, bool overwrite = true)
    {
        var canonical = WindowsPathNormalizer.Normalize(path);
        var backend = RequireBackend();

        if (backend.DirectoryExists(canonical))
        {
            throw new IOException($"Cannot open directory '{canonical}' for writing as a file.");
        }

        if (!overwrite && backend.FileExists(canonical))
        {
            throw new IOException($"File already exists: '{canonical}'.");
        }

        EnsureParentDirectory(backend, canonical);
        return backend.OpenWrite(canonical, overwrite);
    }

    public async Task<byte[]> ReadAllBytesAsync(string path, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var stream = OpenRead(path);
        using var buffer = new MemoryStream();
        await stream.CopyToAsync(buffer, cancellationToken).ConfigureAwait(false);
        return buffer.ToArray();
    }

    public async Task<string> ReadAllTextAsync(string path, CancellationToken cancellationToken = default)
    {
        var bytes = await ReadAllBytesAsync(path, cancellationToken).ConfigureAwait(false);
        return Utf8NoBom.GetString(bytes);
    }

    public async Task WriteAllBytesAsync(string path, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var stream = OpenWrite(path, overwrite: true);
        await stream.WriteAsync(data, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public Task WriteAllTextAsync(string path, string content, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(content);
        var bytes = Utf8NoBom.GetBytes(content);
        return WriteAllBytesAsync(path, bytes, cancellationToken);
    }

    public void CreateDirectory(string path)
    {
        var canonical = WindowsPathNormalizer.Normalize(path);
        var backend = RequireBackend();
        if (backend.FileExists(canonical))
        {
            throw new IOException($"Cannot create directory '{canonical}' because a file already exists at that path.");
        }

        backend.CreateDirectory(canonical);
    }

    public void CopyFile(string sourcePath, string destinationPath, bool overwrite = true)
    {
        var normSrc = WindowsPathNormalizer.Normalize(sourcePath);
        var normDst = WindowsPathNormalizer.Normalize(destinationPath);
        var backend = RequireBackend();

        if (!backend.FileExists(normSrc))
        {
            throw new FileNotFoundException($"Source file not found: '{normSrc}'.", normSrc);
        }

        if (backend.DirectoryExists(normDst))
        {
            throw new IOException($"Destination path is a directory: '{normDst}'.");
        }

        if (!overwrite && backend.FileExists(normDst))
        {
            throw new IOException($"Destination file already exists: '{normDst}'.");
        }

        EnsureParentDirectory(backend, normDst);
        backend.CopyFile(normSrc, normDst, overwrite);
    }

    public void MoveFile(string sourcePath, string destinationPath, bool overwrite = true)
    {
        var normSrc = WindowsPathNormalizer.Normalize(sourcePath);
        var normDst = WindowsPathNormalizer.Normalize(destinationPath);
        var backend = RequireBackend();

        if (!backend.FileExists(normSrc))
        {
            throw new FileNotFoundException($"Source file not found: '{normSrc}'.", normSrc);
        }

        if (backend.DirectoryExists(normDst))
        {
            throw new IOException($"Destination path is a directory: '{normDst}'.");
        }

        if (WindowsPathNormalizer.AreEqual(normSrc, normDst))
        {
            return;
        }

        if (!overwrite && backend.FileExists(normDst))
        {
            throw new IOException($"Destination file already exists: '{normDst}'.");
        }

        EnsureParentDirectory(backend, normDst);
        backend.MoveFile(normSrc, normDst, overwrite);
    }

    public void DeleteFile(string path)
    {
        var canonical = WindowsPathNormalizer.Normalize(path);
        var backend = RequireBackend();
        if (backend.DirectoryExists(canonical))
        {
            throw new UnauthorizedAccessException($"Cannot delete directory '{canonical}' via DeleteFile.");
        }

        if (backend.FileExists(canonical))
        {
            backend.DeleteFile(canonical);
        }
    }

    public void DeleteDirectory(string path, bool recursive = true)
    {
        var canonical = WindowsPathNormalizer.Normalize(path);
        var root = WindowsPathNormalizer.GetRoot(canonical);
        if (WindowsPathNormalizer.AreEqual(canonical, root))
        {
            throw new UnauthorizedAccessException($"Cannot delete volume or UNC share root '{canonical}'.");
        }

        var backend = RequireBackend();
        if (!backend.DirectoryExists(canonical))
        {
            throw new DirectoryNotFoundException($"Directory not found: '{canonical}'.");
        }

        if (!recursive
            && (backend.EnumerateFiles(canonical, "*", false).Count > 0
                || backend.EnumerateDirectories(canonical, "*", false).Count > 0))
        {
            throw new IOException($"Directory '{canonical}' is not empty.");
        }

        backend.DeleteDirectory(canonical, recursive);
    }

    public async Task SecureDeleteFileAsync(string path, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var canonical = WindowsPathNormalizer.Normalize(path);
        var backend = RequireBackend();

        var entry = backend.GetEntryInfo(canonical);
        if (entry is null)
        {
            return;
        }

        if (entry.IsDirectory)
        {
            throw new UnauthorizedAccessException($"Cannot securely delete directory '{canonical}' as a file.");
        }

        if (!entry.IsSymlinkOrReparsePoint && entry.SizeBytes > 0)
        {
            var zeroChunk = new byte[(int)Math.Min(entry.SizeBytes, WipeChunkSize)];
            using (var stream = backend.OpenWrite(canonical, overwrite: true))
            {
                var remaining = entry.SizeBytes;
                while (remaining > 0)
                {
                    var toWrite = (int)Math.Min(remaining, zeroChunk.Length);
                    await stream.WriteAsync(zeroChunk.AsMemory(0, toWrite), cancellationToken).ConfigureAwait(false);
                    remaining -= toWrite;
                }

                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.SetLength(0);
            }
        }

        backend.DeleteFile(canonical);
    }

    public long GetDirectorySizeBytes(string path)
    {
        var canonical = WindowsPathNormalizer.Normalize(path);
        var backend = RequireBackend();
        if (!backend.DirectoryExists(canonical))
        {
            throw new DirectoryNotFoundException($"Directory not found: '{canonical}'.");
        }

        long total = 0;
        foreach (var file in backend.EnumerateFiles(canonical, "*", recursive: true))
        {
            var info = backend.GetEntryInfo(file);
            if (info is not null && !info.IsDirectory && !info.IsSymlinkOrReparsePoint)
            {
                total += info.SizeBytes;
            }
        }

        return total;
    }

    public Task<string?> CaptureAclSddlAsync(string path, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var canonical = WindowsPathNormalizer.Normalize(path);
        var backend = RequireBackend();
        if (!backend.FileExists(canonical) && !backend.DirectoryExists(canonical))
        {
            return Task.FromResult<string?>(null);
        }

        return Task.FromResult(backend.CaptureAclSddl(canonical));
    }

    public Task RestoreAclSddlAsync(string path, string sddl, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sddl);
        cancellationToken.ThrowIfCancellationRequested();
        var canonical = WindowsPathNormalizer.Normalize(path);
        var backend = RequireBackend();
        if (!backend.FileExists(canonical) && !backend.DirectoryExists(canonical))
        {
            throw new FileNotFoundException($"Target path not found for ACL restore: '{canonical}'.", canonical);
        }

        backend.RestoreAclSddl(canonical, sddl);
        return Task.CompletedTask;
    }

    private static void EnsureParentDirectory(IFileSystemNativeBackend backend, string canonicalPath)
    {
        var parent = WindowsPathNormalizer.GetParent(canonicalPath);
        if (parent is not null && !backend.DirectoryExists(parent))
        {
            backend.CreateDirectory(parent);
        }
    }

    private static void ValidateSearchPattern(string searchPattern)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(searchPattern);
        if (searchPattern.Contains('\0', StringComparison.Ordinal))
        {
            throw new ArgumentException("Search pattern cannot contain null characters.", nameof(searchPattern));
        }
    }

    private IFileSystemNativeBackend RequireBackend() =>
        _backend ?? throw new PlatformNotSupportedException("WindowsFileSystem requires Windows 10 or Windows 11.");
}
