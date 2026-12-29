using System.Text;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Security;

namespace WinShift.Core.Tests.Security;

public sealed class Sha256ChecksumServiceTests
{
    private const string EmptySha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    private const string AbcSha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    private readonly InMemoryFileSystem _fs = new();
    private readonly Sha256ChecksumService _sut;

    public Sha256ChecksumServiceTests()
    {
        _sut = new Sha256ChecksumService(_fs);
    }

    [Fact]
    public async Task ComputeSha256_NistVectors_MatchLowercaseHex()
    {
        Assert.Equal(EmptySha256, _sut.ComputeBytesSha256(ReadOnlySpan<byte>.Empty));
        Assert.Equal(AbcSha256, _sut.ComputeBytesSha256("abc"u8));

        using var ms = new MemoryStream("abc"u8.ToArray());
        Assert.Equal(AbcSha256, await _sut.ComputeStreamSha256Async(ms));

        await _fs.WriteAllBytesAsync(@"E:\Backups\sample.bin", "abc"u8.ToArray());
        Assert.Equal(AbcSha256, await _sut.ComputeFileSha256Async(@"E:\Backups\sample.bin"));
    }

    [Fact]
    public async Task ComputeFileSha256_LargeMultiChunkFile_MatchesDirectBytesHash()
    {
        var data = new byte[200_000];
        for (var i = 0; i < data.Length; i++)
        {
            data[i] = (byte)(i % 251);
        }

        await _fs.WriteAllBytesAsync(@"E:\Backups\large.wshift", data);
        var expected = _sut.ComputeBytesSha256(data);
        var actual = await _sut.ComputeFileSha256Async(@"E:\Backups\large.wshift");

        Assert.Equal(expected, actual);
    }

    [Fact]
    public async Task WriteParseVerify_RoundTrip_SucceedsAndToleratesUnrelatedExtraFiles()
    {
        var dir = @"E:\WinShiftBackups\snap1";
        await _fs.WriteAllBytesAsync($@"{dir}\bundle.wshift", "encrypted-bytes"u8.ToArray());
        await _fs.WriteAllTextAsync($@"{dir}\bundle-meta.json", """{"bundleId":"b1"}""");
        await _fs.WriteAllTextAsync($@"{dir}\RECOVERY_GUIDE.md", "# Recovery Guide");

        var hBundle = await _sut.ComputeFileSha256Async($@"{dir}\bundle.wshift");
        var hMeta = await _sut.ComputeFileSha256Async($@"{dir}\bundle-meta.json");

        var manifestPath = $@"{dir}\SHA256SUMS.txt";
        await _sut.WriteChecksumManifestAsync(
            manifestPath,
            [
                new ChecksumEntry("bundle.wshift", hBundle.ToUpperInvariant()),
                new ChecksumEntry("bundle-meta.json", hMeta)
            ]);

        var raw = await _fs.ReadAllTextAsync(manifestPath);
        Assert.Contains($"{hBundle}  bundle.wshift\n", raw, StringComparison.Ordinal);
        Assert.Contains($"{hMeta}  bundle-meta.json\n", raw, StringComparison.Ordinal);

        var parsed = await _sut.ParseChecksumManifestAsync(manifestPath);
        Assert.Equal(2, parsed.Count);
        Assert.Equal("bundle.wshift", parsed[0].FileName);
        Assert.Equal(hBundle, parsed[0].Sha256Hex);
        Assert.Equal("bundle-meta.json", parsed[1].FileName);
        Assert.Equal(hMeta, parsed[1].Sha256Hex);

        var (allValid, errors) = await _sut.VerifyChecksumManifestAsync(dir);
        Assert.True(allValid);
        Assert.Empty(errors);
    }

    [Fact]
    public async Task ParseChecksumManifest_AcceptsUtf8BomUppercaseHexAndCrlf()
    {
        var dir = @"E:\Backups\bom";
        await _fs.WriteAllBytesAsync($@"{dir}\bundle.wshift", "abc"u8.ToArray());
        var content = $"\uFEFF{AbcSha256.ToUpperInvariant()}  bundle.wshift\r\n";
        await _fs.WriteAllBytesAsync($@"{dir}\SHA256SUMS.txt", Encoding.UTF8.GetBytes(content));

        var parsed = await _sut.ParseChecksumManifestAsync($@"{dir}\SHA256SUMS.txt");
        Assert.Single(parsed);
        Assert.Equal(AbcSha256, parsed[0].Sha256Hex);

        var (allValid, errors) = await _sut.VerifyChecksumManifestAsync(dir);
        Assert.True(allValid);
        Assert.Empty(errors);
    }

    [Fact]
    public async Task VerifyChecksumManifest_DetectsTamperedOrMissingFile()
    {
        var dir = @"E:\Backups\tamper";
        await _fs.WriteAllBytesAsync($@"{dir}\bundle.wshift", "original"u8.ToArray());
        await _fs.WriteAllTextAsync($@"{dir}\bundle-meta.json", "{}");
        var hBundle = await _sut.ComputeFileSha256Async($@"{dir}\bundle.wshift");
        var hMeta = await _sut.ComputeFileSha256Async($@"{dir}\bundle-meta.json");

        await _sut.WriteChecksumManifestAsync(
            $@"{dir}\SHA256SUMS.txt",
            [
                new ChecksumEntry("bundle.wshift", hBundle),
                new ChecksumEntry("bundle-meta.json", hMeta)
            ]);

        // Tamper bundle and delete meta
        await _fs.WriteAllBytesAsync($@"{dir}\bundle.wshift", "tampered"u8.ToArray());
        _fs.DeleteFile($@"{dir}\bundle-meta.json");

        var (allValid, errors) = await _sut.VerifyChecksumManifestAsync(dir);
        Assert.False(allValid);
        Assert.Equal(2, errors.Count);
    }

    [Theory]
    [InlineData("../escape.txt")]
    [InlineData(@"..\escape.txt")]
    [InlineData("sub/file.txt")]
    [InlineData(@"sub\file.txt")]
    [InlineData("C:file.txt")]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData("file.txt.")]
    [InlineData("file.txt ")]
    [InlineData("CON")]
    [InlineData("NUL.txt")]
    [InlineData("COM1")]
    [InlineData("LPT9.log")]
    [InlineData("bad|name.txt")]
    [InlineData("SHA256SUMS.txt")]
    [InlineData("sha256sums.txt")]
    public async Task WriteAndParse_RejectsUnsafeFileNamesAndSelfReference(string badName)
    {
        var manifestPath = @"E:\Backups\bad\SHA256SUMS.txt";

        await Assert.ThrowsAsync<ArgumentException>(() =>
            _sut.WriteChecksumManifestAsync(manifestPath, [new ChecksumEntry(badName, AbcSha256)]));

        await _fs.WriteAllTextAsync(manifestPath, $"{AbcSha256}  {badName}\n");
        var ex = await Assert.ThrowsAsync<WinShiftException>(() => _sut.ParseChecksumManifestAsync(manifestPath));
        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, ex.ExitCode);
    }

    [Fact]
    public async Task WriteAndParse_RejectsCaseInsensitiveDuplicateEntries()
    {
        var manifestPath = @"E:\Backups\dup\SHA256SUMS.txt";

        await Assert.ThrowsAsync<ArgumentException>(() =>
            _sut.WriteChecksumManifestAsync(
                manifestPath,
                [
                    new ChecksumEntry("bundle.wshift", AbcSha256),
                    new ChecksumEntry("BUNDLE.WSHIFT", AbcSha256)
                ]));

        await _fs.WriteAllTextAsync(manifestPath, $"{AbcSha256}  bundle.wshift\n{AbcSha256}  BUNDLE.WSHIFT\n");
        var ex = await Assert.ThrowsAsync<WinShiftException>(() => _sut.ParseChecksumManifestAsync(manifestPath));
        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, ex.ExitCode);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   \n")]
    [InlineData("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad bundle.wshift\n")]
    [InlineData("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad *bundle.wshift\n")]
    [InlineData("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz  bundle.wshift\n")]
    [InlineData("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  bundle.wshift\n\nba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  bundle-meta.json\n")]
    public async Task ParseAndVerify_RejectsMalformedManifestSyntax(string content)
    {
        var dir = @"E:\Backups\malformed";
        await _fs.WriteAllTextAsync($@"{dir}\SHA256SUMS.txt", content);

        await Assert.ThrowsAsync<WinShiftException>(() => _sut.ParseChecksumManifestAsync($@"{dir}\SHA256SUMS.txt"));

        var (allValid, errors) = await _sut.VerifyChecksumManifestAsync(dir);
        Assert.False(allValid);
        Assert.NotEmpty(errors);
    }

    [Fact]
    public async Task WriteChecksumManifest_ValidationFailureLeavesExistingFileUntouchedAndNoTempFiles()
    {
        var dir = @"E:\Backups\atomic";
        var manifestPath = $@"{dir}\SHA256SUMS.txt";
        await _sut.WriteChecksumManifestAsync(manifestPath, [new ChecksumEntry("bundle.wshift", AbcSha256)]);
        var before = await _fs.ReadAllTextAsync(manifestPath);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            _sut.WriteChecksumManifestAsync(manifestPath, [new ChecksumEntry("bundle.wshift", "not-hex")]));

        Assert.Equal(before, await _fs.ReadAllTextAsync(manifestPath));
        Assert.Single(_fs.EnumerateFiles(dir));
    }

    [Fact]
    public async Task ChecksumService_ErrorAndEdgePaths_HandledCleanly()
    {
        // Empty entries & root path rejected
        await Assert.ThrowsAsync<ArgumentException>(() =>
            _sut.WriteChecksumManifestAsync(@"E:\Backups\SHA256SUMS.txt", []));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            _sut.WriteChecksumManifestAsync(@"E:\", [new ChecksumEntry("a.txt", AbcSha256)]));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            _sut.WriteChecksumManifestAsync(@"E:\Backups\SHA256SUMS.txt", [null!]));

        // Non-readable stream rejected
        using var nonReadable = new WriteOnlyStream();
        await Assert.ThrowsAsync<ArgumentException>(() => _sut.ComputeStreamSha256Async(nonReadable));

        // Parse missing file, directory, invalid UTF-8
        await Assert.ThrowsAsync<WinShiftException>(() => _sut.ParseChecksumManifestAsync(@"E:\Backups\missing.txt"));
        _fs.CreateDirectory(@"E:\Backups\isdir");
        await Assert.ThrowsAsync<WinShiftException>(() => _sut.ParseChecksumManifestAsync(@"E:\Backups\isdir"));
        await _fs.WriteAllBytesAsync(@"E:\Backups\badutf8.txt", new byte[] { 0xFF, 0xFE, 0xFD });
        await Assert.ThrowsAsync<WinShiftException>(() => _sut.ParseChecksumManifestAsync(@"E:\Backups\badutf8.txt"));

        // Verify with invalid dir, unsafe manifest filename, missing dir, missing manifest, directory target
        var (okBadDir, errBadDir) = await _sut.VerifyChecksumManifestAsync("not-a-windows-path");
        Assert.False(okBadDir);
        Assert.NotEmpty(errBadDir);

        var (okBadName, errBadName) = await _sut.VerifyChecksumManifestAsync(@"E:\Backups", "../escape.txt");
        Assert.False(okBadName);
        Assert.NotEmpty(errBadName);

        var (okMissingDir, errMissingDir) = await _sut.VerifyChecksumManifestAsync(@"E:\DoesNotExist");
        Assert.False(okMissingDir);
        Assert.NotEmpty(errMissingDir);

        _fs.CreateDirectory(@"E:\EmptyCheckDir");
        var (okMissingManifest, errMissingManifest) = await _sut.VerifyChecksumManifestAsync(@"E:\EmptyCheckDir");
        Assert.False(okMissingManifest);
        Assert.NotEmpty(errMissingManifest);

        // Target listed in manifest is a directory instead of a file
        var dirTarget = @"E:\DirTarget";
        _fs.CreateDirectory($@"{dirTarget}\bundle.wshift");
        await _sut.WriteChecksumManifestAsync($@"{dirTarget}\SHA256SUMS.txt", [new ChecksumEntry("bundle.wshift", AbcSha256)]);
        var (okDirTarget, errDirTarget) = await _sut.VerifyChecksumManifestAsync(dirTarget);
        Assert.False(okDirTarget);
        Assert.NotEmpty(errDirTarget);

        // MoveFile failure during atomic write cleans up sibling temp file
        var failingFs = new MoveFailingFileSystem(_fs);
        var failingSut = new Sha256ChecksumService(failingFs);
        _fs.CreateDirectory(@"E:\AtomicFail");
        await Assert.ThrowsAsync<IOException>(() =>
            failingSut.WriteChecksumManifestAsync(@"E:\AtomicFail\SHA256SUMS.txt", [new ChecksumEntry("bundle.wshift", AbcSha256)]));
        Assert.Empty(_fs.EnumerateFiles(@"E:\AtomicFail"));

        // Root path passed to ParseChecksumManifestAsync & oversized manifest (> 1 MiB)
        await Assert.ThrowsAsync<WinShiftException>(() => _sut.ParseChecksumManifestAsync(@"E:\"));
        await _fs.WriteAllBytesAsync(@"E:\Backups\huge.txt", new byte[(1024 * 1024) + 16]);
        var exHuge = await Assert.ThrowsAsync<WinShiftException>(() => _sut.ParseChecksumManifestAsync(@"E:\Backups\huge.txt"));
        Assert.Equal("OVERSIZED_CHECKSUM_MANIFEST", exHuge.ErrorCode);

        // Multi-line CRLF manifest parses cleanly
        var crlfDir = @"E:\Backups\crlfMulti";
        await _fs.WriteAllBytesAsync($@"{crlfDir}\a.bin", "abc"u8.ToArray());
        await _fs.WriteAllBytesAsync($@"{crlfDir}\b.bin", "abc"u8.ToArray());
        await _fs.WriteAllTextAsync($@"{crlfDir}\SHA256SUMS.txt", $"{AbcSha256}  a.bin\r\n{AbcSha256}  b.bin\r\n");
        var (okCrlf, errCrlf) = await _sut.VerifyChecksumManifestAsync(crlfDir);
        Assert.True(okCrlf, string.Join("; ", errCrlf));
        Assert.Empty(errCrlf);

        // IOException and UnauthorizedAccessException during read/inspect/hash in VerifyChecksumManifestAsync fail closed
        foreach (var ex in new Exception[] { new IOException("disk read fail"), new UnauthorizedAccessException("denied") })
        {
            var errReadFs = new FaultInjectingFileSystem(_fs, onReadBytes: _ => throw ex);
            var (okRead, errsRead) = await new Sha256ChecksumService(errReadFs).VerifyChecksumManifestAsync(crlfDir);
            Assert.False(okRead);
            Assert.NotEmpty(errsRead);

            var errInspectFs = new FaultInjectingFileSystem(_fs, onGetEntryInfo: p => p.EndsWith("a.bin", StringComparison.OrdinalIgnoreCase) ? throw ex : _fs.GetEntryInfo(p));
            var (okInsp, errsInsp) = await new Sha256ChecksumService(errInspectFs).VerifyChecksumManifestAsync(crlfDir);
            Assert.False(okInsp);
            Assert.NotEmpty(errsInsp);

            var errOpenFs = new FaultInjectingFileSystem(_fs, onOpenRead: p => p.EndsWith("a.bin", StringComparison.OrdinalIgnoreCase) ? throw ex : _fs.OpenRead(p));
            var (okOpen, errsOpen) = await new Sha256ChecksumService(errOpenFs).VerifyChecksumManifestAsync(crlfDir);
            Assert.False(okOpen);
            Assert.NotEmpty(errsOpen);
        }

        // Symlinked target directory rejected fail-closed
        var symDirFs = new FaultInjectingFileSystem(_fs, onGetEntryInfo: p =>
        {
            var info = _fs.GetEntryInfo(p);
            return info is not null && WindowsPathNormalizer.AreEqual(p, crlfDir) ? info with { IsSymlinkOrReparsePoint = true } : info;
        });
        var (okSym, errsSym) = await new Sha256ChecksumService(symDirFs).VerifyChecksumManifestAsync(crlfDir);
        Assert.False(okSym);
        Assert.NotEmpty(errsSym);
    }

    private sealed class FaultInjectingFileSystem(
        WinShift.Core.Abstractions.Platform.IFileSystem inner,
        Func<string, FileEntryInfo?>? onGetEntryInfo = null,
        Func<string, Stream>? onOpenRead = null,
        Func<string, Task<byte[]>>? onReadBytes = null) : WinShift.Core.Abstractions.Platform.IFileSystem
    {
        public string NormalizePath(string path) => inner.NormalizePath(path);
        public bool FileExists(string path) => inner.FileExists(path);
        public bool DirectoryExists(string path) => inner.DirectoryExists(path);
        public FileEntryInfo? GetEntryInfo(string path) => onGetEntryInfo is not null ? onGetEntryInfo(path) : inner.GetEntryInfo(path);
        public IReadOnlyList<string> EnumerateFiles(string directoryPath, string searchPattern = "*", bool recursive = false) => inner.EnumerateFiles(directoryPath, searchPattern, recursive);
        public IReadOnlyList<string> EnumerateDirectories(string directoryPath, string searchPattern = "*", bool recursive = false) => inner.EnumerateDirectories(directoryPath, searchPattern, recursive);
        public Stream OpenRead(string path) => onOpenRead is not null ? onOpenRead(path) : inner.OpenRead(path);
        public Stream OpenWrite(string path, bool overwrite = true) => inner.OpenWrite(path, overwrite);
        public Task<byte[]> ReadAllBytesAsync(string path, CancellationToken cancellationToken = default) => onReadBytes is not null ? onReadBytes(path) : inner.ReadAllBytesAsync(path, cancellationToken);
        public Task<string> ReadAllTextAsync(string path, CancellationToken cancellationToken = default) => inner.ReadAllTextAsync(path, cancellationToken);
        public Task WriteAllBytesAsync(string path, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) => inner.WriteAllBytesAsync(path, data, cancellationToken);
        public Task WriteAllTextAsync(string path, string content, CancellationToken cancellationToken = default) => inner.WriteAllTextAsync(path, content, cancellationToken);
        public void CreateDirectory(string path) => inner.CreateDirectory(path);
        public void CopyFile(string sourcePath, string destinationPath, bool overwrite = true) => inner.CopyFile(sourcePath, destinationPath, overwrite);
        public void MoveFile(string sourcePath, string destinationPath, bool overwrite = true) => inner.MoveFile(sourcePath, destinationPath, overwrite);
        public void DeleteFile(string path) => inner.DeleteFile(path);
        public void DeleteDirectory(string path, bool recursive = true) => inner.DeleteDirectory(path, recursive);
        public Task SecureDeleteFileAsync(string path, CancellationToken cancellationToken = default) => inner.SecureDeleteFileAsync(path, cancellationToken);
        public long GetDirectorySizeBytes(string path) => inner.GetDirectorySizeBytes(path);
        public Task<string?> CaptureAclSddlAsync(string path, CancellationToken cancellationToken = default) => inner.CaptureAclSddlAsync(path, cancellationToken);
        public Task RestoreAclSddlAsync(string path, string sddl, CancellationToken cancellationToken = default) => inner.RestoreAclSddlAsync(path, sddl, cancellationToken);
    }

    private sealed class WriteOnlyStream : Stream
    {
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => 0;
        public override long Position { get; set; }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) { }
    }

    private sealed class MoveFailingFileSystem(WinShift.Core.Abstractions.Platform.IFileSystem inner) : WinShift.Core.Abstractions.Platform.IFileSystem
    {
        public string NormalizePath(string path) => inner.NormalizePath(path);
        public bool FileExists(string path) => inner.FileExists(path);
        public bool DirectoryExists(string path) => inner.DirectoryExists(path);
        public FileEntryInfo? GetEntryInfo(string path) => inner.GetEntryInfo(path);
        public IReadOnlyList<string> EnumerateFiles(string directoryPath, string searchPattern = "*", bool recursive = false) => inner.EnumerateFiles(directoryPath, searchPattern, recursive);
        public IReadOnlyList<string> EnumerateDirectories(string directoryPath, string searchPattern = "*", bool recursive = false) => inner.EnumerateDirectories(directoryPath, searchPattern, recursive);
        public Stream OpenRead(string path) => inner.OpenRead(path);
        public Stream OpenWrite(string path, bool overwrite = true) => inner.OpenWrite(path, overwrite);
        public Task<byte[]> ReadAllBytesAsync(string path, CancellationToken cancellationToken = default) => inner.ReadAllBytesAsync(path, cancellationToken);
        public Task<string> ReadAllTextAsync(string path, CancellationToken cancellationToken = default) => inner.ReadAllTextAsync(path, cancellationToken);
        public Task WriteAllBytesAsync(string path, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) => inner.WriteAllBytesAsync(path, data, cancellationToken);
        public Task WriteAllTextAsync(string path, string content, CancellationToken cancellationToken = default) => inner.WriteAllTextAsync(path, content, cancellationToken);
        public void CreateDirectory(string path) => inner.CreateDirectory(path);
        public void CopyFile(string sourcePath, string destinationPath, bool overwrite = true) => inner.CopyFile(sourcePath, destinationPath, overwrite);
        public void MoveFile(string sourcePath, string destinationPath, bool overwrite = true) => throw new IOException("Simulated atomic rename failure.");
        public void DeleteFile(string path) => inner.DeleteFile(path);
        public void DeleteDirectory(string path, bool recursive = true) => inner.DeleteDirectory(path, recursive);
        public Task SecureDeleteFileAsync(string path, CancellationToken cancellationToken = default) => inner.SecureDeleteFileAsync(path, cancellationToken);
        public long GetDirectorySizeBytes(string path) => inner.GetDirectorySizeBytes(path);
        public Task<string?> CaptureAclSddlAsync(string path, CancellationToken cancellationToken = default) => inner.CaptureAclSddlAsync(path, cancellationToken);
        public Task RestoreAclSddlAsync(string path, string sddl, CancellationToken cancellationToken = default) => inner.RestoreAclSddlAsync(path, sddl, cancellationToken);
    }
}
