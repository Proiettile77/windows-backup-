using System.Security.Cryptography;
using System.Text;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;

namespace WinShift.Core.Platform.Sandbox;

/// <summary>
/// Thread-safe, case-insensitive, case-preserving virtual Windows filesystem.
/// Handles <c>C:\...</c> and <c>\\NAS\share\...</c> paths identically on Linux and Windows.
/// </summary>
public sealed class InMemoryFileSystem : IFileSystem
{
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly object _sync = new();
    private readonly IClock _clock;
    private readonly Dictionary<string, VirtualFileEntry> _files = new(WindowsPathNormalizer.PathComparer);
    private readonly Dictionary<string, VirtualDirectoryEntry> _directories = new(WindowsPathNormalizer.PathComparer);
    private readonly Dictionary<string, string> _aclSddls = new(WindowsPathNormalizer.PathComparer);

    public InMemoryFileSystem(IClock? clock = null)
    {
        _clock = clock ?? new InMemoryClock();
        SeedDefaultRoots();
    }

    public string NormalizePath(string path) => WindowsPathNormalizer.Normalize(path);

    public bool FileExists(string path)
    {
        if (!WindowsPathNormalizer.TryNormalize(path, out var canonical, out _))
        {
            return false;
        }

        lock (_sync)
        {
            return _files.ContainsKey(canonical);
        }
    }

    public bool DirectoryExists(string path)
    {
        if (!WindowsPathNormalizer.TryNormalize(path, out var canonical, out _))
        {
            return false;
        }

        lock (_sync)
        {
            return _directories.ContainsKey(canonical);
        }
    }

    public FileEntryInfo? GetEntryInfo(string path)
    {
        var canonical = WindowsPathNormalizer.Normalize(path);
        lock (_sync)
        {
            if (_files.TryGetValue(canonical, out var file))
            {
                return new FileEntryInfo(file.CanonicalPath, false, file.Content.Length, file.LastWriteTimeUtc);
            }

            if (_directories.TryGetValue(canonical, out var dir))
            {
                return new FileEntryInfo(dir.CanonicalPath, true, 0, dir.LastWriteTimeUtc);
            }

            return null;
        }
    }

    public IReadOnlyList<string> EnumerateFiles(string directoryPath, string searchPattern = "*", bool recursive = false)
    {
        var canonicalDir = WindowsPathNormalizer.Normalize(directoryPath);
        lock (_sync)
        {
            if (!_directories.ContainsKey(canonicalDir))
            {
                throw new DirectoryNotFoundException($"Directory not found: '{canonicalDir}'.");
            }

            var results = new List<string>();
            foreach (var file in _files.Values)
            {
                if (!WindowsPathNormalizer.IsUnderDirectory(file.CanonicalPath, canonicalDir))
                {
                    continue;
                }

                if (!recursive)
                {
                    var parent = WindowsPathNormalizer.GetParent(file.CanonicalPath);
                    if (!string.Equals(parent, canonicalDir, WindowsPathNormalizer.PathComparison))
                    {
                        continue;
                    }
                }

                var fileName = WindowsPathNormalizer.GetFileName(file.CanonicalPath);
                if (WindowsPathNormalizer.MatchesSimpleWildcard(fileName, searchPattern))
                {
                    results.Add(file.CanonicalPath);
                }
            }

            results.Sort(WindowsPathNormalizer.PathComparer);
            return results;
        }
    }

    public IReadOnlyList<string> EnumerateDirectories(string directoryPath, string searchPattern = "*", bool recursive = false)
    {
        var canonicalDir = WindowsPathNormalizer.Normalize(directoryPath);
        lock (_sync)
        {
            if (!_directories.ContainsKey(canonicalDir))
            {
                throw new DirectoryNotFoundException($"Directory not found: '{canonicalDir}'.");
            }

            var results = new List<string>();
            foreach (var dir in _directories.Values)
            {
                if (string.Equals(dir.CanonicalPath, canonicalDir, WindowsPathNormalizer.PathComparison))
                {
                    continue;
                }

                if (!WindowsPathNormalizer.IsUnderDirectory(dir.CanonicalPath, canonicalDir))
                {
                    continue;
                }

                if (!recursive)
                {
                    var parent = WindowsPathNormalizer.GetParent(dir.CanonicalPath);
                    if (!string.Equals(parent, canonicalDir, WindowsPathNormalizer.PathComparison))
                    {
                        continue;
                    }
                }

                var name = WindowsPathNormalizer.GetFileName(dir.CanonicalPath);
                if (WindowsPathNormalizer.MatchesSimpleWildcard(name, searchPattern))
                {
                    results.Add(dir.CanonicalPath);
                }
            }

            results.Sort(WindowsPathNormalizer.PathComparer);
            return results;
        }
    }

    public Stream OpenRead(string path)
    {
        var canonical = WindowsPathNormalizer.Normalize(path);
        lock (_sync)
        {
            if (!_files.TryGetValue(canonical, out var entry))
            {
                throw new FileNotFoundException($"File not found: '{canonical}'.", canonical);
            }

            var copy = new byte[entry.Content.Length];
            Buffer.BlockCopy(entry.Content, 0, copy, 0, entry.Content.Length);
            return new MemoryStream(copy, writable: false);
        }
    }

    public Stream OpenWrite(string path, bool overwrite = true)
    {
        var canonical = WindowsPathNormalizer.Normalize(path);
        lock (_sync)
        {
            if (_directories.ContainsKey(canonical))
            {
                throw new IOException($"Cannot open directory '{canonical}' for writing as a file.");
            }

            if (!overwrite && _files.ContainsKey(canonical))
            {
                throw new IOException($"File already exists: '{canonical}'.");
            }

            EnsureParentDirectoriesLocked(canonical);
        }

        return new CommitOnFlushMemoryStream(bytes => WriteBytesInternal(canonical, bytes));
    }

    public Task<byte[]> ReadAllBytesAsync(string path, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var canonical = WindowsPathNormalizer.Normalize(path);
        lock (_sync)
        {
            if (!_files.TryGetValue(canonical, out var entry))
            {
                throw new FileNotFoundException($"File not found: '{canonical}'.", canonical);
            }

            var copy = new byte[entry.Content.Length];
            Buffer.BlockCopy(entry.Content, 0, copy, 0, entry.Content.Length);
            return Task.FromResult(copy);
        }
    }

    public async Task<string> ReadAllTextAsync(string path, CancellationToken cancellationToken = default)
    {
        var bytes = await ReadAllBytesAsync(path, cancellationToken).ConfigureAwait(false);
        return Utf8NoBom.GetString(bytes);
    }

    public Task WriteAllBytesAsync(string path, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var canonical = WindowsPathNormalizer.Normalize(path);
        WriteBytesInternal(canonical, data.ToArray());
        return Task.CompletedTask;
    }

    public Task WriteAllTextAsync(string path, string content, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(content);
        cancellationToken.ThrowIfCancellationRequested();
        var canonical = WindowsPathNormalizer.Normalize(path);
        WriteBytesInternal(canonical, Utf8NoBom.GetBytes(content));
        return Task.CompletedTask;
    }

    public void CreateDirectory(string path)
    {
        var canonical = WindowsPathNormalizer.Normalize(path);
        lock (_sync)
        {
            CreateDirectoryChainLocked(canonical);
        }
    }

    public void CopyFile(string sourcePath, string destinationPath, bool overwrite = true)
    {
        var normSrc = WindowsPathNormalizer.Normalize(sourcePath);
        var normDst = WindowsPathNormalizer.Normalize(destinationPath);

        lock (_sync)
        {
            if (!_files.TryGetValue(normSrc, out var srcEntry))
            {
                throw new FileNotFoundException($"Source file not found: '{normSrc}'.", normSrc);
            }

            if (_directories.ContainsKey(normDst))
            {
                throw new IOException($"Destination path is a directory: '{normDst}'.");
            }

            if (!overwrite && _files.ContainsKey(normDst))
            {
                throw new IOException($"Destination file already exists: '{normDst}'.");
            }

            EnsureParentDirectoriesLocked(normDst);
            var copy = new byte[srcEntry.Content.Length];
            Buffer.BlockCopy(srcEntry.Content, 0, copy, 0, srcEntry.Content.Length);
            var storedPath = _files.TryGetValue(normDst, out var existing) ? existing.CanonicalPath : normDst;
            _files[normDst] = new VirtualFileEntry(storedPath, copy, _clock.UtcNow);
        }
    }

    public void MoveFile(string sourcePath, string destinationPath, bool overwrite = true)
    {
        var normSrc = WindowsPathNormalizer.Normalize(sourcePath);
        var normDst = WindowsPathNormalizer.Normalize(destinationPath);

        lock (_sync)
        {
            if (!_files.TryGetValue(normSrc, out var srcEntry))
            {
                throw new FileNotFoundException($"Source file not found: '{normSrc}'.", normSrc);
            }

            if (_directories.ContainsKey(normDst))
            {
                throw new IOException($"Destination path is a directory: '{normDst}'.");
            }

            if (string.Equals(normSrc, normDst, WindowsPathNormalizer.PathComparison))
            {
                return;
            }

            if (!overwrite && _files.ContainsKey(normDst))
            {
                throw new IOException($"Destination file already exists: '{normDst}'.");
            }

            EnsureParentDirectoriesLocked(normDst);
            _files.Remove(normSrc);
            _files[normDst] = new VirtualFileEntry(normDst, srcEntry.Content, _clock.UtcNow);
            if (_aclSddls.Remove(normSrc, out var sddl))
            {
                _aclSddls[normDst] = sddl;
            }
        }
    }

    public void DeleteFile(string path)
    {
        var canonical = WindowsPathNormalizer.Normalize(path);
        lock (_sync)
        {
            if (_directories.ContainsKey(canonical))
            {
                throw new UnauthorizedAccessException($"Cannot delete directory '{canonical}' via DeleteFile.");
            }

            _files.Remove(canonical);
            _aclSddls.Remove(canonical);
        }
    }

    public void DeleteDirectory(string path, bool recursive = true)
    {
        var canonical = WindowsPathNormalizer.Normalize(path);
        var root = WindowsPathNormalizer.GetRoot(canonical);

        lock (_sync)
        {
            if (string.Equals(canonical, root, WindowsPathNormalizer.PathComparison))
            {
                throw new UnauthorizedAccessException($"Cannot delete volume or UNC share root '{canonical}'.");
            }

            if (!_directories.ContainsKey(canonical))
            {
                throw new DirectoryNotFoundException($"Directory not found: '{canonical}'.");
            }

            var childFiles = _files.Keys
                .Where(f => WindowsPathNormalizer.IsUnderDirectory(f, canonical))
                .ToArray();
            var childDirs = _directories.Keys
                .Where(d => !string.Equals(d, canonical, WindowsPathNormalizer.PathComparison)
                    && WindowsPathNormalizer.IsUnderDirectory(d, canonical))
                .ToArray();

            if (!recursive && (childFiles.Length > 0 || childDirs.Length > 0))
            {
                throw new IOException($"Directory '{canonical}' is not empty.");
            }

            foreach (var f in childFiles)
            {
                _files.Remove(f);
                _aclSddls.Remove(f);
            }

            foreach (var d in childDirs)
            {
                _directories.Remove(d);
                _aclSddls.Remove(d);
            }

            _directories.Remove(canonical);
            _aclSddls.Remove(canonical);
        }
    }

    public Task SecureDeleteFileAsync(string path, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var canonical = WindowsPathNormalizer.Normalize(path);
        lock (_sync)
        {
            if (_directories.ContainsKey(canonical))
            {
                throw new UnauthorizedAccessException($"Cannot securely delete directory '{canonical}' as a file.");
            }

            if (_files.Remove(canonical, out var entry))
            {
                CryptographicOperations.ZeroMemory(entry.Content);
            }

            _aclSddls.Remove(canonical);
        }

        return Task.CompletedTask;
    }

    public long GetDirectorySizeBytes(string path)
    {
        var canonical = WindowsPathNormalizer.Normalize(path);
        lock (_sync)
        {
            if (!_directories.ContainsKey(canonical))
            {
                throw new DirectoryNotFoundException($"Directory not found: '{canonical}'.");
            }

            long total = 0;
            foreach (var file in _files.Values)
            {
                if (WindowsPathNormalizer.IsUnderDirectory(file.CanonicalPath, canonical))
                {
                    total += file.Content.Length;
                }
            }

            return total;
        }
    }

    public Task<string?> CaptureAclSddlAsync(string path, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var canonical = WindowsPathNormalizer.Normalize(path);
        lock (_sync)
        {
            return Task.FromResult(_aclSddls.TryGetValue(canonical, out var sddl) ? sddl : null);
        }
    }

    public Task RestoreAclSddlAsync(string path, string sddl, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sddl);
        cancellationToken.ThrowIfCancellationRequested();
        var canonical = WindowsPathNormalizer.Normalize(path);
        lock (_sync)
        {
            if (!_files.ContainsKey(canonical) && !_directories.ContainsKey(canonical))
            {
                throw new FileNotFoundException($"Target path not found for ACL restore: '{canonical}'.", canonical);
            }

            _aclSddls[canonical] = sddl;
        }

        return Task.CompletedTask;
    }

    internal byte[]? PeekInternalBufferForTesting(string path)
    {
        var canonical = WindowsPathNormalizer.Normalize(path);
        lock (_sync)
        {
            return _files.TryGetValue(canonical, out var entry) ? entry.Content : null;
        }
    }

    private void WriteBytesInternal(string canonical, byte[] bytes)
    {
        lock (_sync)
        {
            if (_directories.ContainsKey(canonical))
            {
                throw new IOException($"Cannot write file over existing directory '{canonical}'.");
            }

            EnsureParentDirectoriesLocked(canonical);
            var storedPath = _files.TryGetValue(canonical, out var existing) ? existing.CanonicalPath : canonical;
            var defensiveCopy = new byte[bytes.Length];
            Buffer.BlockCopy(bytes, 0, defensiveCopy, 0, bytes.Length);
            _files[canonical] = new VirtualFileEntry(storedPath, defensiveCopy, _clock.UtcNow);
        }
    }

    private void SeedDefaultRoots()
    {
        var now = _clock.UtcNow;
        foreach (var root in new[] { @"C:\", @"D:\", @"E:\", @"\\NAS\backup" })
        {
            _directories[root] = new VirtualDirectoryEntry(root, now);
        }
    }

    private void EnsureParentDirectoriesLocked(string canonicalPath)
    {
        var parent = WindowsPathNormalizer.GetParent(canonicalPath);
        if (parent is not null)
        {
            CreateDirectoryChainLocked(parent);
        }
    }

    private void CreateDirectoryChainLocked(string canonicalDirectory)
    {
        var chain = new Stack<string>();
        var current = canonicalDirectory;
        while (current is not null)
        {
            chain.Push(current);
            current = WindowsPathNormalizer.GetParent(current);
        }

        var now = _clock.UtcNow;
        while (chain.Count > 0)
        {
            var dir = chain.Pop();
            if (_files.ContainsKey(dir))
            {
                throw new IOException($"Cannot create directory '{dir}' because a file already exists at that path.");
            }

            if (!_directories.ContainsKey(dir))
            {
                _directories[dir] = new VirtualDirectoryEntry(dir, now);
            }
        }
    }

    private sealed class VirtualFileEntry(string canonicalPath, byte[] content, DateTimeOffset lastWriteTimeUtc)
    {
        public string CanonicalPath { get; } = canonicalPath;

        public byte[] Content { get; } = content;

        public DateTimeOffset LastWriteTimeUtc { get; } = lastWriteTimeUtc;
    }

    private sealed class VirtualDirectoryEntry(string canonicalPath, DateTimeOffset lastWriteTimeUtc)
    {
        public string CanonicalPath { get; } = canonicalPath;

        public DateTimeOffset LastWriteTimeUtc { get; } = lastWriteTimeUtc;
    }

    private sealed class CommitOnFlushMemoryStream : MemoryStream
    {
        private readonly Action<byte[]> _commit;
        private bool _disposed;

        public CommitOnFlushMemoryStream(Action<byte[]> commit)
        {
            _commit = commit;
        }

        public override void Flush()
        {
            base.Flush();
            if (!_disposed)
            {
                _commit(ToArray());
            }
        }

        public override Task FlushAsync(CancellationToken cancellationToken)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                return Task.FromCanceled(cancellationToken);
            }

            Flush();
            return Task.CompletedTask;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && !_disposed)
            {
                _commit(ToArray());
                _disposed = true;
            }

            base.Dispose(disposing);
        }
    }
}
