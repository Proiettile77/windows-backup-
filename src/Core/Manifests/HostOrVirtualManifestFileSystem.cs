using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Core.Manifests;

/// <summary>
/// Read-only <see cref="IFileSystem"/> adapter used strictly by <see cref="ManifestLoader"/> when loading
/// declarative manifests from either virtual sandbox paths (e.g., <c>C:\ProgramData\WinShift\manifests</c>)
/// or host OS paths (e.g., <c>--manifests-dir /path/to/manifests</c>) without mutating the sandbox.
/// </summary>
public sealed class HostOrVirtualManifestFileSystem : IFileSystem
{
    private readonly IFileSystem _virtualFileSystem;

    public HostOrVirtualManifestFileSystem(IFileSystem virtualFileSystem)
    {
        _virtualFileSystem = virtualFileSystem ?? throw new ArgumentNullException(nameof(virtualFileSystem));
    }

    public string NormalizePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new ArgumentException("Manifest path cannot be null or empty.", nameof(path));
        }

        if (WindowsPathNormalizer.TryNormalize(path, out var virtualNormalized, out _))
        {
            if (_virtualFileSystem.DirectoryExists(virtualNormalized) || _virtualFileSystem.FileExists(virtualNormalized))
            {
                return virtualNormalized;
            }
        }

        if (Directory.Exists(path) || File.Exists(path))
        {
            return Path.GetFullPath(path);
        }

        if (WindowsPathNormalizer.TryNormalize(path, out var fallbackVirtual, out _))
        {
            return fallbackVirtual;
        }

        return Path.GetFullPath(path);
    }

    public bool FileExists(string path)
    {
        if (WindowsPathNormalizer.TryNormalize(path, out var virtualPath, out _) && _virtualFileSystem.FileExists(virtualPath))
        {
            return true;
        }

        return File.Exists(path);
    }

    public bool DirectoryExists(string path)
    {
        if (WindowsPathNormalizer.TryNormalize(path, out var virtualPath, out _) && _virtualFileSystem.DirectoryExists(virtualPath))
        {
            return true;
        }

        return Directory.Exists(path);
    }

    public FileEntryInfo? GetEntryInfo(string path)
    {
        if (WindowsPathNormalizer.TryNormalize(path, out var virtualPath, out _))
        {
            var virtualInfo = _virtualFileSystem.GetEntryInfo(virtualPath);
            if (virtualInfo is not null)
            {
                return virtualInfo;
            }
        }

        if (File.Exists(path))
        {
            var fi = new FileInfo(path);
            return new FileEntryInfo(fi.FullName, false, fi.Length, fi.LastWriteTimeUtc, fi.LinkTarget is not null, fi.LinkTarget);
        }

        if (Directory.Exists(path))
        {
            var di = new DirectoryInfo(path);
            return new FileEntryInfo(di.FullName, true, 0, di.LastWriteTimeUtc, di.LinkTarget is not null, di.LinkTarget);
        }

        return null;
    }

    public IReadOnlyList<string> EnumerateFiles(string directoryPath, string searchPattern = "*", bool recursive = false)
    {
        if (WindowsPathNormalizer.TryNormalize(directoryPath, out var virtualDir, out _) && _virtualFileSystem.DirectoryExists(virtualDir))
        {
            return _virtualFileSystem.EnumerateFiles(virtualDir, searchPattern, recursive);
        }

        if (!Directory.Exists(directoryPath))
        {
            return [];
        }

        var option = recursive ? SearchOption.AllDirectories : SearchOption.TopDirectoryOnly;
        return Directory.EnumerateFiles(directoryPath, searchPattern, option)
            .OrderBy(static p => p, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public IReadOnlyList<string> EnumerateDirectories(string directoryPath, string searchPattern = "*", bool recursive = false)
    {
        if (WindowsPathNormalizer.TryNormalize(directoryPath, out var virtualDir, out _) && _virtualFileSystem.DirectoryExists(virtualDir))
        {
            return _virtualFileSystem.EnumerateDirectories(virtualDir, searchPattern, recursive);
        }

        if (!Directory.Exists(directoryPath))
        {
            return [];
        }

        var option = recursive ? SearchOption.AllDirectories : SearchOption.TopDirectoryOnly;
        return Directory.EnumerateDirectories(directoryPath, searchPattern, option)
            .OrderBy(static p => p, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public Stream OpenRead(string path)
    {
        if (WindowsPathNormalizer.TryNormalize(path, out var virtualPath, out _) && _virtualFileSystem.FileExists(virtualPath))
        {
            return _virtualFileSystem.OpenRead(virtualPath);
        }

        return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
    }

    public Task<byte[]> ReadAllBytesAsync(string path, CancellationToken cancellationToken = default)
    {
        if (WindowsPathNormalizer.TryNormalize(path, out var virtualPath, out _) && _virtualFileSystem.FileExists(virtualPath))
        {
            return _virtualFileSystem.ReadAllBytesAsync(virtualPath, cancellationToken);
        }

        return File.ReadAllBytesAsync(path, cancellationToken);
    }

    public Task<string> ReadAllTextAsync(string path, CancellationToken cancellationToken = default)
    {
        if (WindowsPathNormalizer.TryNormalize(path, out var virtualPath, out _) && _virtualFileSystem.FileExists(virtualPath))
        {
            return _virtualFileSystem.ReadAllTextAsync(virtualPath, cancellationToken);
        }

        return File.ReadAllTextAsync(path, cancellationToken);
    }

    public long GetDirectorySizeBytes(string path) => 0;

    public Stream OpenWrite(string path, bool overwrite = true) => throw new NotSupportedException("Manifest source filesystem is read-only.");
    public Task WriteAllBytesAsync(string path, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) => throw new NotSupportedException("Manifest source filesystem is read-only.");
    public Task WriteAllTextAsync(string path, string content, CancellationToken cancellationToken = default) => throw new NotSupportedException("Manifest source filesystem is read-only.");
    public void CreateDirectory(string path) => throw new NotSupportedException("Manifest source filesystem is read-only.");
    public void CopyFile(string sourcePath, string destinationPath, bool overwrite = true) => throw new NotSupportedException("Manifest source filesystem is read-only.");
    public void MoveFile(string sourcePath, string destinationPath, bool overwrite = true) => throw new NotSupportedException("Manifest source filesystem is read-only.");
    public void DeleteFile(string path) => throw new NotSupportedException("Manifest source filesystem is read-only.");
    public void DeleteDirectory(string path, bool recursive = true) => throw new NotSupportedException("Manifest source filesystem is read-only.");
    public Task SecureDeleteFileAsync(string path, CancellationToken cancellationToken = default) => throw new NotSupportedException("Manifest source filesystem is read-only.");
    public Task<string?> CaptureAclSddlAsync(string path, CancellationToken cancellationToken = default) => Task.FromResult<string?>(null);
    public Task RestoreAclSddlAsync(string path, string sddl, CancellationToken cancellationToken = default) => throw new NotSupportedException("Manifest source filesystem is read-only.");
}
