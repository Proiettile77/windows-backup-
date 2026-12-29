using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Backup;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Security;

namespace WinShift.Core.Planning;

/// <summary>
/// Verified decrypted view of a <c>.wshift</c> archive, encapsulating integrity verification,
/// authenticated decryption, inner SHA-256 verification, and deterministic memory zeroization.
/// </summary>
internal sealed class DecryptedBundleSession : IDisposable
{
    private readonly MemoryStream _zipBuffer;
    private readonly ZipArchive _archive;
    private bool _disposed;

    public DecryptedBundleSession(
        string normalizedBundleDirectory,
        BundleMetadata metadata,
        SnapshotIndex index,
        MemoryStream zipBuffer,
        ZipArchive archive)
    {
        NormalizedBundleDirectory = normalizedBundleDirectory;
        Metadata = metadata;
        Index = index;
        _zipBuffer = zipBuffer;
        _archive = archive;
    }

    public string NormalizedBundleDirectory { get; }
    public BundleMetadata Metadata { get; }
    public SnapshotIndex Index { get; }

    public async Task<byte[]> ExtractVerifiedEntryBytesAsync(
        SnapshotIndexEntry entry,
        ISha256ChecksumService checksumService,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(checksumService);

        var zipEntry = _archive.GetEntry(entry.ArchiveRelativePath);
        if (zipEntry is null)
        {
            throw new WinShiftException(
                $"Encrypted archive is missing expected entry '{entry.ArchiveRelativePath}'.",
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "ARCHIVE_ENTRY_MISSING");
        }

        using var ms = new MemoryStream((int)Math.Clamp(entry.SizeBytes, 0L, 64L * 1024 * 1024));
        await using (var entryStream = zipEntry.Open())
        {
            await entryStream.CopyToAsync(ms, cancellationToken).ConfigureAwait(false);
        }

        var bytes = ms.ToArray();
        var actualHash = checksumService.ComputeBytesSha256(bytes);
        if (!string.Equals(actualHash, entry.Sha256Hex, StringComparison.OrdinalIgnoreCase))
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw new WinShiftException(
                $"Inner SHA-256 verification failed for archive entry '{entry.ArchiveRelativePath}'.",
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "ARCHIVE_INNER_HASH_MISMATCH");
        }

        return bytes;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _archive.Dispose();
        if (_zipBuffer.TryGetBuffer(out var seg) && seg.Array is not null)
        {
            CryptographicOperations.ZeroMemory(seg.Array);
        }

        _zipBuffer.Dispose();
    }
}

/// <summary>
/// Shared helper used by Migration and Revert planners/executors to verify and decrypt
/// <c>.wshift</c> bundles with strict exit-code fidelity.
/// </summary>
internal sealed class BundleArchiveReader
{
    private readonly IPlatformServices _platform;
    private readonly ICryptoProvider _cryptoProvider;
    private readonly IVerifyService _verifyService;
    private readonly ILogRedactor _logRedactor;

    public BundleArchiveReader(
        IPlatformServices platform,
        ICryptoProvider cryptoProvider,
        IVerifyService verifyService,
        ILogRedactor logRedactor)
    {
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));
        _cryptoProvider = cryptoProvider ?? throw new ArgumentNullException(nameof(cryptoProvider));
        _verifyService = verifyService ?? throw new ArgumentNullException(nameof(verifyService));
        _logRedactor = logRedactor ?? throw new ArgumentNullException(nameof(logRedactor));
    }

    public async Task<DecryptedBundleSession> OpenVerifiedAsync(
        string bundleDirectory,
        ReadOnlyMemory<byte> passphraseUtf8,
        bool requireRevertCapability = false,
        bool requirePersonalCloneCapability = false,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(bundleDirectory))
        {
            throw new WinShiftException(
                "Bundle directory path cannot be empty.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "BUNDLE_DIR_EMPTY");
        }

        if (passphraseUtf8.IsEmpty)
        {
            throw new WinShiftException(
                "A non-empty passphrase is required to decrypt the bundle.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "PASSPHRASE_REQUIRED");
        }

        RegisterPassphrase(passphraseUtf8);

        string normalizedDir;
        try
        {
            normalizedDir = _platform.FileSystem.NormalizePath(bundleDirectory);
        }
        catch (ArgumentException ex)
        {
            throw new WinShiftException(
                $"Invalid bundle directory '{bundleDirectory}': {ex.Message}",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_BUNDLE_DIR",
                ex);
        }

        var verifyResult = await _verifyService.VerifyAsync(
            new VerifyRequest(normalizedDir, DeepDecryptVerify: false, CheckResaleGateEligibility: false),
            passphraseUtf8: null,
            cancellationToken).ConfigureAwait(false);

        if (!verifyResult.IsValid || verifyResult.Metadata is null)
        {
            var err = verifyResult.Errors.Count > 0
                ? string.Join("; ", verifyResult.Errors)
                : "Bundle integrity or checksum verification failed.";
            throw new WinShiftException(
                _logRedactor.Redact(err),
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "BUNDLE_INTEGRITY_FAILED");
        }

        if (requireRevertCapability && !verifyResult.Metadata.Capabilities.RevertSnapshot)
        {
            throw new WinShiftException(
                "The specified bundle does not contain Revert Snapshot capability.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "MISSING_REVERT_CAPABILITY");
        }

        if (requirePersonalCloneCapability && !verifyResult.Metadata.Capabilities.PersonalClone)
        {
            throw new WinShiftException(
                "The specified bundle does not contain Personal Clone capability.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "MISSING_CLONE_CAPABILITY");
        }

        var bundlePath = WindowsPathNormalizer.CombineContained(normalizedDir, verifyResult.Metadata.ArchiveFileName);
        var zipBuffer = new MemoryStream();
        try
        {
            await using (var ciphertextStream = _platform.FileSystem.OpenRead(bundlePath))
            {
                await _cryptoProvider.DecryptStreamAsync(
                    ciphertextStream,
                    zipBuffer,
                    passphraseUtf8,
                    cancellationToken).ConfigureAwait(false);
            }

            zipBuffer.Position = 0;
            var archive = new ZipArchive(zipBuffer, ZipArchiveMode.Read, leaveOpen: true, Encoding.UTF8);
            try
            {
                var indexEntry = archive.GetEntry(SnapshotIndexSerializer.ArchiveEntryName);
                if (indexEntry is null)
                {
                    throw new WinShiftException(
                        $"Encrypted archive is missing '{SnapshotIndexSerializer.ArchiveEntryName}'.",
                        WinShiftExitCode.CryptoOrIntegrityFailure,
                        "SNAPSHOT_INDEX_MISSING");
                }

                SnapshotIndex index;
                await using (var indexStream = indexEntry.Open())
                {
                    index = await SnapshotIndexSerializer.DeserializeAsync(indexStream, cancellationToken).ConfigureAwait(false);
                }

                return new DecryptedBundleSession(normalizedDir, verifyResult.Metadata, index, zipBuffer, archive);
            }
            catch
            {
                archive.Dispose();
                throw;
            }
        }
        catch (WinShiftException)
        {
            ZeroAndDispose(zipBuffer);
            throw;
        }
        catch (Exception ex) when (ex is CryptographicException or InvalidDataException)
        {
            ZeroAndDispose(zipBuffer);
            throw new WinShiftException(
                _logRedactor.Redact($"Failed to authenticate or unpack encrypted bundle: {ex.Message}"),
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "BUNDLE_DECRYPT_FAILED",
                ex);
        }
        catch
        {
            ZeroAndDispose(zipBuffer);
            throw;
        }
    }

    private void RegisterPassphrase(ReadOnlyMemory<byte> passphraseUtf8)
    {
        try
        {
            var text = Encoding.UTF8.GetString(passphraseUtf8.Span);
            _logRedactor.RegisterSecret(text);
        }
        catch (ArgumentException)
        {
            // Binary passphrase — nothing UTF-8 to register.
        }
    }

    private static void ZeroAndDispose(MemoryStream ms)
    {
        if (ms.TryGetBuffer(out var seg) && seg.Array is not null)
        {
            CryptographicOperations.ZeroMemory(seg.Array);
        }

        ms.Dispose();
    }
}
