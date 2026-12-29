using System.Text;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;

namespace WinShift.Core.Platform.Sandbox;

/// <summary>
/// Disk-backed <see cref="IFileSystem"/> strictly confined under <c>&lt;sandbox-root&gt;/drives/</c>
/// with Windows path normalization, Linux case-insensitive segment matching, and live/dangling symlink blocking.
/// </summary>
public sealed class SandboxFileSystem : IFileSystem
{
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly object _aclSync;
    private readonly SandboxPathGuard _guard;
    private readonly PersistedSystemState _state;
    private readonly Action _onStateMutated;
    private readonly Action<string>? _onFileWritten;

    internal SandboxFileSystem(
        SandboxPathGuard guard,
        PersistedSystemState state,
        Action onStateMutated,
        object? stateSync = null,
        Action<string>? onFileWritten = null)
    {
        _guard = guard ?? throw new ArgumentNullException(nameof(guard));
        _state = state ?? throw new ArgumentNullException(nameof(state));
        _onStateMutated = onStateMutated ?? throw new ArgumentNullException(nameof(onStateMutated));
        _aclSync = stateSync ?? new object();
        _onFileWritten = onFileWritten;
    }

    public string NormalizePath(string path) => WindowsPathNormalizer.Normalize(path);

    public bool FileExists(string path)
    {
        if (!WindowsPathNormalizer.TryParse(path, out _, out _))
        {
            return false;
        }

        var (hostPath, _, _) = _guard.ResolveWindowsPath(path);
        return File.Exists(hostPath);
    }

    public bool DirectoryExists(string path)
    {
        if (!WindowsPathNormalizer.TryParse(path, out _, out _))
        {
            return false;
        }

        var (hostPath, _, _) = _guard.ResolveWindowsPath(path);
        return Directory.Exists(hostPath);
    }

    public FileEntryInfo? GetEntryInfo(string path)
    {
        var (hostPath, _, volume) = _guard.ResolveWindowsPath(path);
        if (File.Exists(hostPath))
        {
            var info = new FileInfo(hostPath);
            var canonical = _guard.MapHostPathToCanonicalWindowsPath(hostPath, volume);
            return new FileEntryInfo(canonical, false, info.Length, new DateTimeOffset(info.LastWriteTimeUtc, TimeSpan.Zero));
        }

        if (Directory.Exists(hostPath))
        {
            var info = new DirectoryInfo(hostPath);
            var canonical = _guard.MapHostPathToCanonicalWindowsPath(hostPath, volume);
            return new FileEntryInfo(canonical, true, 0, new DateTimeOffset(info.LastWriteTimeUtc, TimeSpan.Zero));
        }

        return null;
    }

    public IReadOnlyList<string> EnumerateFiles(string directoryPath, string searchPattern = "*", bool recursive = false)
    {
        var (hostDir, parsed, volume) = _guard.ResolveWindowsPath(directoryPath);
        if (!Directory.Exists(hostDir))
        {
            throw new DirectoryNotFoundException($"Directory not found: '{parsed.CanonicalPath}'.");
        }

        var results = new List<string>();
        EnumerateFilesSafe(hostDir, volume, searchPattern, recursive, results);
        results.Sort(WindowsPathNormalizer.PathComparer);
        return results;
    }

    public IReadOnlyList<string> EnumerateDirectories(string directoryPath, string searchPattern = "*", bool recursive = false)
    {
        var (hostDir, parsed, volume) = _guard.ResolveWindowsPath(directoryPath);
        if (!Directory.Exists(hostDir))
        {
            throw new DirectoryNotFoundException($"Directory not found: '{parsed.CanonicalPath}'.");
        }

        var results = new List<string>();
        EnumerateDirectoriesSafe(hostDir, volume, searchPattern, recursive, results);
        results.Sort(WindowsPathNormalizer.PathComparer);
        return results;
    }

    public Stream OpenRead(string path)
    {
        var (hostPath, parsed, _) = _guard.ResolveWindowsPath(path);
        if (!File.Exists(hostPath))
        {
            throw new FileNotFoundException($"File not found: '{parsed.CanonicalPath}'.", parsed.CanonicalPath);
        }

        return new FileStream(hostPath, FileMode.Open, FileAccess.Read, FileShare.Read);
    }

    public Stream OpenWrite(string path, bool overwrite = true)
    {
        var (hostPath, parsed, _) = _guard.ResolveWindowsPath(path, ensureVolumeRootExists: true);
        if (Directory.Exists(hostPath))
        {
            throw new IOException($"Cannot open directory '{parsed.CanonicalPath}' for writing as a file.");
        }

        var parentHostDir = Path.GetDirectoryName(hostPath);
        if (!string.IsNullOrWhiteSpace(parentHostDir))
        {
            _guard.EnsureHostPathContainedAndNotSymlink(parentHostDir);
            Directory.CreateDirectory(parentHostDir);
        }

        var mode = overwrite ? FileMode.Create : FileMode.CreateNew;
        var stream = new FileStream(hostPath, mode, FileAccess.Write, FileShare.None);
        return _onFileWritten is null
            ? stream
            : new NotifyOnCloseStream(stream, () => _onFileWritten(parsed.CanonicalPath));
    }

    public async Task<byte[]> ReadAllBytesAsync(string path, CancellationToken cancellationToken = default)
    {
        var (hostPath, parsed, _) = _guard.ResolveWindowsPath(path);
        if (!File.Exists(hostPath))
        {
            throw new FileNotFoundException($"File not found: '{parsed.CanonicalPath}'.", parsed.CanonicalPath);
        }

        return await File.ReadAllBytesAsync(hostPath, cancellationToken).ConfigureAwait(false);
    }

    public async Task<string> ReadAllTextAsync(string path, CancellationToken cancellationToken = default)
    {
        var bytes = await ReadAllBytesAsync(path, cancellationToken).ConfigureAwait(false);
        return Utf8NoBom.GetString(bytes);
    }

    public async Task WriteAllBytesAsync(string path, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        var (hostPath, parsed, _) = _guard.ResolveWindowsPath(path, ensureVolumeRootExists: true);
        if (Directory.Exists(hostPath))
        {
            throw new IOException($"Cannot write file over existing directory '{parsed.CanonicalPath}'.");
        }

        var parentHostDir = Path.GetDirectoryName(hostPath);
        if (!string.IsNullOrWhiteSpace(parentHostDir))
        {
            _guard.EnsureHostPathContainedAndNotSymlink(parentHostDir);
            Directory.CreateDirectory(parentHostDir);
        }

        await File.WriteAllBytesAsync(hostPath, data.ToArray(), cancellationToken).ConfigureAwait(false);
        _onFileWritten?.Invoke(parsed.CanonicalPath);
    }

    public Task WriteAllTextAsync(string path, string content, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(content);
        return WriteAllBytesAsync(path, Utf8NoBom.GetBytes(content), cancellationToken);
    }

    public void CreateDirectory(string path)
    {
        var (hostPath, parsed, _) = _guard.ResolveWindowsPath(path, ensureVolumeRootExists: true);
        if (File.Exists(hostPath))
        {
            throw new IOException($"Cannot create directory '{parsed.CanonicalPath}' because a file exists at that path.");
        }

        Directory.CreateDirectory(hostPath);
    }

    public void CopyFile(string sourcePath, string destinationPath, bool overwrite = true)
    {
        var (srcHost, srcParsed, _) = _guard.ResolveWindowsPath(sourcePath);
        if (!File.Exists(srcHost))
        {
            throw new FileNotFoundException($"Source file not found: '{srcParsed.CanonicalPath}'.", srcParsed.CanonicalPath);
        }

        var (dstHost, dstParsed, _) = _guard.ResolveWindowsPath(destinationPath, ensureVolumeRootExists: true);
        if (Directory.Exists(dstHost))
        {
            throw new IOException($"Destination path is a directory: '{dstParsed.CanonicalPath}'.");
        }

        var parentHostDir = Path.GetDirectoryName(dstHost);
        if (!string.IsNullOrWhiteSpace(parentHostDir))
        {
            _guard.EnsureHostPathContainedAndNotSymlink(parentHostDir);
            Directory.CreateDirectory(parentHostDir);
        }

        File.Copy(srcHost, dstHost, overwrite);
        _onFileWritten?.Invoke(dstParsed.CanonicalPath);
    }

    public void MoveFile(string sourcePath, string destinationPath, bool overwrite = true)
    {
        var (srcHost, srcParsed, _) = _guard.ResolveWindowsPath(sourcePath);
        if (!File.Exists(srcHost))
        {
            throw new FileNotFoundException($"Source file not found: '{srcParsed.CanonicalPath}'.", srcParsed.CanonicalPath);
        }

        var (dstHost, dstParsed, _) = _guard.ResolveWindowsPath(destinationPath, ensureVolumeRootExists: true);
        if (Directory.Exists(dstHost))
        {
            throw new IOException($"Destination path is a directory: '{dstParsed.CanonicalPath}'.");
        }

        if (string.Equals(srcHost, dstHost, StringComparison.Ordinal))
        {
            return;
        }

        var parentHostDir = Path.GetDirectoryName(dstHost);
        if (!string.IsNullOrWhiteSpace(parentHostDir))
        {
            _guard.EnsureHostPathContainedAndNotSymlink(parentHostDir);
            Directory.CreateDirectory(parentHostDir);
        }

        File.Move(srcHost, dstHost, overwrite);
        _onFileWritten?.Invoke(dstParsed.CanonicalPath);

        lock (_aclSync)
        {
            if (_state.AclSddlMap.Remove(srcParsed.CanonicalPath, out var sddl))
            {
                _state.AclSddlMap[dstParsed.CanonicalPath] = sddl;
                _onStateMutated();
            }
        }
    }

    public void DeleteFile(string path)
    {
        var (hostPath, parsed, _) = _guard.ResolveWindowsPath(path);
        if (Directory.Exists(hostPath))
        {
            throw new UnauthorizedAccessException($"Cannot delete directory '{parsed.CanonicalPath}' via DeleteFile.");
        }

        if (File.Exists(hostPath))
        {
            File.Delete(hostPath);
        }

        RemoveAclEntry(parsed.CanonicalPath);
    }

    public void DeleteDirectory(string path, bool recursive = true)
    {
        var (hostPath, parsed, _) = _guard.ResolveWindowsPath(path);
        if (parsed.Segments.Count == 0)
        {
            throw new UnauthorizedAccessException($"Cannot delete volume or UNC share root '{parsed.CanonicalPath}'.");
        }

        if (!Directory.Exists(hostPath))
        {
            throw new DirectoryNotFoundException($"Directory not found: '{parsed.CanonicalPath}'.");
        }

        if (!recursive)
        {
            var entries = Directory.EnumerateFileSystemEntries(hostPath).ToArray();
            foreach (var entry in entries)
            {
                _guard.EnsureHostPathContainedAndNotSymlink(entry);
            }

            if (entries.Length > 0)
            {
                throw new IOException($"Directory '{parsed.CanonicalPath}' is not empty.");
            }

            Directory.Delete(hostPath, recursive: false);
            RemoveAclEntry(parsed.CanonicalPath);
            return;
        }

        DeleteDirectorySafeRecursive(hostPath);
        RemoveAclEntriesUnder(parsed.CanonicalPath);
    }

    public async Task SecureDeleteFileAsync(string path, CancellationToken cancellationToken = default)
    {
        var (hostPath, parsed, _) = _guard.ResolveWindowsPath(path);
        if (Directory.Exists(hostPath))
        {
            throw new UnauthorizedAccessException($"Cannot securely delete directory '{parsed.CanonicalPath}' as a file.");
        }

        if (!File.Exists(hostPath))
        {
            return;
        }

        await using (var fs = new FileStream(hostPath, FileMode.Open, FileAccess.Write, FileShare.None))
        {
            var remaining = fs.Length;
            var zeros = new byte[(int)Math.Min(65536, Math.Max(remaining, 1))];
            fs.Position = 0;
            while (remaining > 0)
            {
                var toWrite = (int)Math.Min(zeros.Length, remaining);
                await fs.WriteAsync(zeros.AsMemory(0, toWrite), cancellationToken).ConfigureAwait(false);
                remaining -= toWrite;
            }

            fs.Flush(flushToDisk: true);
        }

        File.Delete(hostPath);
        RemoveAclEntry(parsed.CanonicalPath);
    }

    public long GetDirectorySizeBytes(string path)
    {
        var (hostDir, parsed, _) = _guard.ResolveWindowsPath(path);
        if (!Directory.Exists(hostDir))
        {
            throw new DirectoryNotFoundException($"Directory not found: '{parsed.CanonicalPath}'.");
        }

        return SumDirectoryBytesSafe(hostDir);
    }

    public Task<string?> CaptureAclSddlAsync(string path, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var (_, parsed, _) = _guard.ResolveWindowsPath(path);
        lock (_aclSync)
        {
            return Task.FromResult(_state.AclSddlMap.TryGetValue(parsed.CanonicalPath, out var sddl) ? sddl : null);
        }
    }

    public Task RestoreAclSddlAsync(string path, string sddl, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sddl);
        cancellationToken.ThrowIfCancellationRequested();
        var (hostPath, parsed, _) = _guard.ResolveWindowsPath(path);
        if (!File.Exists(hostPath) && !Directory.Exists(hostPath))
        {
            throw new FileNotFoundException($"Target path not found for ACL restore: '{parsed.CanonicalPath}'.", parsed.CanonicalPath);
        }

        lock (_aclSync)
        {
            _state.AclSddlMap[parsed.CanonicalPath] = sddl;
            _onStateMutated();
        }

        return Task.CompletedTask;
    }

    private void EnumerateFilesSafe(
        string hostDir,
        SandboxVolumeDefinition volume,
        string searchPattern,
        bool recursive,
        List<string> results)
    {
        _guard.EnsureHostPathContainedAndNotSymlink(hostDir);
        foreach (var entry in Directory.EnumerateFileSystemEntries(hostDir))
        {
            _guard.EnsureHostPathContainedAndNotSymlink(entry);
            if (Directory.Exists(entry))
            {
                if (recursive)
                {
                    EnumerateFilesSafe(entry, volume, searchPattern, recursive: true, results);
                }
            }
            else if (File.Exists(entry))
            {
                var name = Path.GetFileName(entry);
                if (WindowsPathNormalizer.MatchesSimpleWildcard(name, searchPattern))
                {
                    results.Add(_guard.MapHostPathToCanonicalWindowsPath(entry, volume));
                }
            }
        }
    }

    private void EnumerateDirectoriesSafe(
        string hostDir,
        SandboxVolumeDefinition volume,
        string searchPattern,
        bool recursive,
        List<string> results)
    {
        _guard.EnsureHostPathContainedAndNotSymlink(hostDir);
        foreach (var entry in Directory.EnumerateFileSystemEntries(hostDir))
        {
            _guard.EnsureHostPathContainedAndNotSymlink(entry);
            if (Directory.Exists(entry))
            {
                var name = Path.GetFileName(entry);
                if (WindowsPathNormalizer.MatchesSimpleWildcard(name, searchPattern))
                {
                    results.Add(_guard.MapHostPathToCanonicalWindowsPath(entry, volume));
                }

                if (recursive)
                {
                    EnumerateDirectoriesSafe(entry, volume, searchPattern, recursive: true, results);
                }
            }
        }
    }

    private long SumDirectoryBytesSafe(string hostDir)
    {
        _guard.EnsureHostPathContainedAndNotSymlink(hostDir);
        long total = 0;
        foreach (var entry in Directory.EnumerateFileSystemEntries(hostDir))
        {
            _guard.EnsureHostPathContainedAndNotSymlink(entry);
            if (Directory.Exists(entry))
            {
                total += SumDirectoryBytesSafe(entry);
            }
            else if (File.Exists(entry))
            {
                total += new FileInfo(entry).Length;
            }
        }

        return total;
    }

    private void DeleteDirectorySafeRecursive(string hostDir)
    {
        _guard.EnsureHostPathContainedAndNotSymlink(hostDir);
        foreach (var entry in Directory.EnumerateFileSystemEntries(hostDir))
        {
            _guard.EnsureHostPathContainedAndNotSymlink(entry);
            if (Directory.Exists(entry))
            {
                DeleteDirectorySafeRecursive(entry);
            }
            else
            {
                File.Delete(entry);
            }
        }

        Directory.Delete(hostDir, recursive: false);
    }

    private void RemoveAclEntry(string canonicalPath)
    {
        lock (_aclSync)
        {
            if (_state.AclSddlMap.Remove(canonicalPath))
            {
                _onStateMutated();
            }
        }
    }

    private void RemoveAclEntriesUnder(string canonicalDir)
    {
        lock (_aclSync)
        {
            var keysToRemove = _state.AclSddlMap.Keys
                .Where(k => WindowsPathNormalizer.IsUnderDirectory(k, canonicalDir))
                .ToArray();
            if (keysToRemove.Length > 0)
            {
                foreach (var k in keysToRemove)
                {
                    _state.AclSddlMap.Remove(k);
                }

                _onStateMutated();
            }
        }
    }

    private sealed class NotifyOnCloseStream : Stream
    {
        private readonly FileStream _inner;
        private readonly Action _onClosed;
        private int _notified;

        public NotifyOnCloseStream(FileStream inner, Action onClosed)
        {
            _inner = inner ?? throw new ArgumentNullException(nameof(inner));
            _onClosed = onClosed ?? throw new ArgumentNullException(nameof(onClosed));
        }

        public override bool CanRead => _inner.CanRead;

        public override bool CanSeek => _inner.CanSeek;

        public override bool CanWrite => _inner.CanWrite;

        public override bool CanTimeout => _inner.CanTimeout;

        public override long Length => _inner.Length;

        public override long Position
        {
            get => _inner.Position;
            set => _inner.Position = value;
        }

        public override int ReadTimeout
        {
            get => _inner.ReadTimeout;
            set => _inner.ReadTimeout = value;
        }

        public override int WriteTimeout
        {
            get => _inner.WriteTimeout;
            set => _inner.WriteTimeout = value;
        }

        public override void Flush() => _inner.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);

        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);

        public override int Read(Span<byte> buffer) => _inner.Read(buffer);

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            _inner.ReadAsync(buffer, offset, count, cancellationToken);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            _inner.ReadAsync(buffer, cancellationToken);

        public override int ReadByte() => _inner.ReadByte();

        public override long Seek(long offset, SeekOrigin origin) => _inner.Seek(offset, origin);

        public override void SetLength(long value) => _inner.SetLength(value);

        public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);

        public override void Write(ReadOnlySpan<byte> buffer) => _inner.Write(buffer);

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            _inner.WriteAsync(buffer, offset, count, cancellationToken);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            _inner.WriteAsync(buffer, cancellationToken);

        public override void WriteByte(byte value) => _inner.WriteByte(value);

        public override void CopyTo(Stream destination, int bufferSize) => _inner.CopyTo(destination, bufferSize);

        public override Task CopyToAsync(Stream destination, int bufferSize, CancellationToken cancellationToken) =>
            _inner.CopyToAsync(destination, bufferSize, cancellationToken);

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _inner.Dispose();
                NotifyOnce();
            }

            base.Dispose(disposing);
        }

        public override async ValueTask DisposeAsync()
        {
            await _inner.DisposeAsync().ConfigureAwait(false);
            NotifyOnce();
            GC.SuppressFinalize(this);
        }

        private void NotifyOnce()
        {
            if (Interlocked.Exchange(ref _notified, 1) == 0)
            {
                _onClosed();
            }
        }
    }
}
