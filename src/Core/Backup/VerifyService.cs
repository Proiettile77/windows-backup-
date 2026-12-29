using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Security;

namespace WinShift.Core.Backup;

/// <summary>
/// Five-stage backup verification engine checking SHA-256 manifests, zero-PII metadata consistency,
/// authenticated <c>.wshift</c> headers, optional in-memory deep decryption &amp; inner archive bijection/hashes,
/// and optional Resale Safety Gate eligibility.
/// </summary>
public sealed class VerifyService : IVerifyService
{
    private const long MinValidBundleSizeBytes = WshiftFormatConstants.FixedHeaderSizeBytes + 4 + WshiftFormatConstants.GcmTagLengthBytes;

    private readonly IPlatformServices _platform;
    private readonly ICryptoProvider _cryptoProvider;
    private readonly ISha256ChecksumService _checksumService;
    private readonly ISafetyGate _safetyGate;
    private readonly ILogRedactor _logRedactor;

    public VerifyService(
        IPlatformServices platform,
        ICryptoProvider cryptoProvider,
        ISha256ChecksumService checksumService,
        ISafetyGate safetyGate,
        ILogRedactor logRedactor)
    {
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));
        _cryptoProvider = cryptoProvider ?? throw new ArgumentNullException(nameof(cryptoProvider));
        _checksumService = checksumService ?? throw new ArgumentNullException(nameof(checksumService));
        _safetyGate = safetyGate ?? throw new ArgumentNullException(nameof(safetyGate));
        _logRedactor = logRedactor ?? throw new ArgumentNullException(nameof(logRedactor));
    }

    public async Task<VerifyResult> VerifyAsync(
        VerifyRequest request,
        ReadOnlyMemory<byte>? passphraseUtf8 = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        if (passphraseUtf8 is { IsEmpty: false })
        {
            RegisterPassphraseForRedaction(passphraseUtf8.Value);
        }

        var errors = new List<string>();
        var warnings = new List<string>();

        if (!WindowsPathNormalizer.TryNormalize(request.BundleDirectory, out var normalizedDir, out var pathError))
        {
            errors.Add(_logRedactor.Redact($"Invalid bundle directory path: {pathError}"));
            return new VerifyResult(
                IsValid: false,
                ExitCode: WinShiftExitCode.InvalidArgumentsOrSchema,
                BundleDirectory: request.BundleDirectory ?? string.Empty,
                ChecksumsValid: false,
                HeaderValid: false,
                DeepDecryptValid: request.DeepDecryptVerify ? false : null,
                InnerFileHashesValid: request.DeepDecryptVerify ? false : null,
                VerifiedInnerEntryCount: 0,
                Metadata: null,
                ResaleGateStatus: null,
                Errors: errors,
                Warnings: warnings);
        }

        if (request.DeepDecryptVerify && (passphraseUtf8 is null || passphraseUtf8.Value.IsEmpty))
        {
            errors.Add("Deep decrypt verification requires a non-empty passphrase.");
            return new VerifyResult(
                IsValid: false,
                ExitCode: WinShiftExitCode.InvalidArgumentsOrSchema,
                BundleDirectory: normalizedDir,
                ChecksumsValid: false,
                HeaderValid: false,
                DeepDecryptValid: false,
                InnerFileHashesValid: false,
                VerifiedInnerEntryCount: 0,
                Metadata: null,
                ResaleGateStatus: null,
                Errors: errors,
                Warnings: warnings);
        }

        var dirInfo = TryGetEntryInfo(normalizedDir);
        if (dirInfo is null || !dirInfo.IsDirectory || dirInfo.IsSymlinkOrReparsePoint)
        {
            errors.Add("Bundle directory does not exist or is not an accessible regular directory.");
            return new VerifyResult(
                IsValid: false,
                ExitCode: WinShiftExitCode.CryptoOrIntegrityFailure,
                BundleDirectory: normalizedDir,
                ChecksumsValid: false,
                HeaderValid: false,
                DeepDecryptValid: request.DeepDecryptVerify ? false : null,
                InnerFileHashesValid: request.DeepDecryptVerify ? false : null,
                VerifiedInnerEntryCount: 0,
                Metadata: null,
                ResaleGateStatus: null,
                Errors: errors,
                Warnings: warnings);
        }

        var bundlePath = WindowsPathNormalizer.CombineContained(normalizedDir, WshiftFormatConstants.DefaultBundleFileName);
        var metaPath = WindowsPathNormalizer.CombineContained(normalizedDir, WshiftFormatConstants.DefaultMetadataFileName);
        var checksumsPath = WindowsPathNormalizer.CombineContained(normalizedDir, WshiftFormatConstants.DefaultChecksumsFileName);

        // Stage 1: SHA256SUMS.txt verification + explicit presence of BOTH bundle.wshift and bundle-meta.json
        var (manifestValid, manifestErrors) = await _checksumService
            .VerifyChecksumManifestAsync(normalizedDir, WshiftFormatConstants.DefaultChecksumsFileName, cancellationToken)
            .ConfigureAwait(false);

        var checksumsValid = manifestValid;
        foreach (var err in manifestErrors)
        {
            errors.Add(_logRedactor.Redact(err));
        }

        if (_platform.FileSystem.FileExists(checksumsPath))
        {
            try
            {
                var parsedSums = await _checksumService.ParseChecksumManifestAsync(checksumsPath, cancellationToken).ConfigureAwait(false);
                var hasBundleEntry = parsedSums.Any(static e => string.Equals(e.FileName, WshiftFormatConstants.DefaultBundleFileName, StringComparison.Ordinal));
                var hasMetaEntry = parsedSums.Any(static e => string.Equals(e.FileName, WshiftFormatConstants.DefaultMetadataFileName, StringComparison.Ordinal));

                if (!hasBundleEntry)
                {
                    checksumsValid = false;
                    errors.Add($"SHA256SUMS.txt is missing required entry '{WshiftFormatConstants.DefaultBundleFileName}'.");
                }

                if (!hasMetaEntry)
                {
                    checksumsValid = false;
                    errors.Add($"SHA256SUMS.txt is missing required entry '{WshiftFormatConstants.DefaultMetadataFileName}'.");
                }
            }
            catch (WinShiftException)
            {
                checksumsValid = false;
            }
        }

        // Stage 2: Strict bundle-meta.json parse + zero-PII + live hash/size cross-check
        BundleMetadata? metadata = null;
        var metaInfo = TryGetEntryInfo(metaPath);
        if (metaInfo is null || metaInfo.IsDirectory || metaInfo.IsSymlinkOrReparsePoint)
        {
            errors.Add($"Required metadata file '{WshiftFormatConstants.DefaultMetadataFileName}' is missing or not a regular file.");
        }
        else if (metaInfo.SizeBytes < 2 || metaInfo.SizeBytes > WshiftFormatConstants.MaxPublicMetadataBytes)
        {
            errors.Add($"Metadata file '{WshiftFormatConstants.DefaultMetadataFileName}' size is outside permitted bounds.");
        }
        else
        {
            try
            {
                var metaBytes = await _platform.FileSystem.ReadAllBytesAsync(metaPath, cancellationToken).ConfigureAwait(false);
                if (!SecurityUtilities.TryParseBundleMetadataStrict(
                    metaBytes,
                    _logRedactor,
                    _platform.EnvironmentProvider,
                    out metadata,
                    out var metaErr))
                {
                    errors.Add(_logRedactor.Redact(metaErr ?? "bundle-meta.json failed strict validation."));
                }
            }
            catch (IOException ex)
            {
                errors.Add(_logRedactor.Redact($"Failed reading bundle-meta.json: {ex.Message}"));
            }
            catch (UnauthorizedAccessException ex)
            {
                errors.Add(_logRedactor.Redact($"Access denied reading bundle-meta.json: {ex.Message}"));
            }
        }

        var bundleInfo = TryGetEntryInfo(bundlePath);
        var bundlePresent = bundleInfo is { IsDirectory: false, IsSymlinkOrReparsePoint: false };
        if (!bundlePresent)
        {
            errors.Add($"Required encrypted bundle '{WshiftFormatConstants.DefaultBundleFileName}' is missing or not a regular file.");
        }
        else if (metadata is not null)
        {
            if (bundleInfo!.SizeBytes != metadata.ArchiveSizeBytes)
            {
                checksumsValid = false;
                errors.Add($"Live bundle.wshift size ({bundleInfo.SizeBytes}) does not match bundle-meta.json ({metadata.ArchiveSizeBytes}).");
            }

            try
            {
                var liveBundleHash = await _checksumService.ComputeFileSha256Async(bundlePath, cancellationToken).ConfigureAwait(false);
                if (!SecurityUtilities.FixedTimeSha256HexEquals(metadata.ArchiveSha256, liveBundleHash))
                {
                    checksumsValid = false;
                    errors.Add("Live bundle.wshift SHA-256 does not match bundle-meta.json archiveSha256.");
                }
            }
            catch (IOException ex)
            {
                checksumsValid = false;
                errors.Add(_logRedactor.Redact($"Failed hashing bundle.wshift: {ex.Message}"));
            }
            catch (UnauthorizedAccessException ex)
            {
                checksumsValid = false;
                errors.Add(_logRedactor.Redact($"Access denied hashing bundle.wshift: {ex.Message}"));
            }
        }

        // Stage 3: .wshift header validation + anti-sidecar-swap cross-check
        var headerValid = false;
        PublicBundleMetadata? headerPublicMeta = null;
        if (bundlePresent && bundleInfo!.SizeBytes >= MinValidBundleSizeBytes)
        {
            try
            {
                await using var headerStream = _platform.FileSystem.OpenRead(bundlePath);
                var header = await _cryptoProvider.ReadAndValidateHeaderAsync(headerStream, cancellationToken).ConfigureAwait(false);

                var (framingOk, framingErr) = await SecurityUtilities
                    .ValidateFirstChunkFramingAsync(headerStream, header, bundleInfo.SizeBytes, cancellationToken)
                    .ConfigureAwait(false);
                if (!framingOk)
                {
                    errors.Add(_logRedactor.Redact(framingErr ?? "bundle.wshift has invalid ciphertext chunk framing."));
                }
                else if (!SecurityUtilities.TryParsePublicMetadataStrict(
                    header.PublicMetadataJson,
                    _logRedactor,
                    _platform.EnvironmentProvider,
                    out headerPublicMeta,
                    out var pubErr))
                {
                    errors.Add(_logRedactor.Redact(pubErr ?? "Header publicMetadataJson failed strict validation."));
                }
                else if (metadata is not null
                    && !SecurityUtilities.VerifyHeaderMatchesMetadata(header, headerPublicMeta!, metadata, out var crossErr))
                {
                    errors.Add(_logRedactor.Redact(crossErr ?? "Header failed anti-sidecar-swap check against bundle-meta.json."));
                }
                else
                {
                    headerValid = true;
                }
            }
            catch (WinShiftException ex)
            {
                errors.Add(_logRedactor.Redact($"Header validation failed: {ex.Message}"));
            }
            catch (IOException ex)
            {
                errors.Add(_logRedactor.Redact($"Unable to read bundle.wshift header: {ex.Message}"));
            }
            catch (UnauthorizedAccessException ex)
            {
                errors.Add(_logRedactor.Redact($"Access denied reading bundle.wshift header: {ex.Message}"));
            }
        }
        else if (bundlePresent)
        {
            errors.Add("bundle.wshift is too small to contain a valid header and authenticated payload.");
        }

        // Stage 4: Optional DeepDecryptVerify (in-memory decrypt with ZeroMemory, bijection, zip-slip, zip-bomb & SHA-256)
        bool? deepDecryptValid = null;
        bool? innerFileHashesValid = null;
        var verifiedInnerEntryCount = 0;

        if (request.DeepDecryptVerify)
        {
            if (!bundlePresent || !headerValid)
            {
                deepDecryptValid = false;
                innerFileHashesValid = false;
            }
            else
            {
                var (decryptOk, innerOk, verifiedCount) = await VerifyDeepArchiveAsync(
                    bundlePath,
                    passphraseUtf8!.Value,
                    metadata,
                    headerPublicMeta,
                    errors,
                    cancellationToken).ConfigureAwait(false);
                deepDecryptValid = decryptOk;
                innerFileHashesValid = innerOk;
                verifiedInnerEntryCount = verifiedCount;
            }
        }

        // Stage 5: Optional Resale Safety Gate eligibility (non-fatal warnings on cryptographically valid bundles)
        SafetyGateResult? resaleGateStatus = null;
        if (request.CheckResaleGateEligibility)
        {
            resaleGateStatus = await _safetyGate.EvaluateResaleGateAsync(normalizedDir, cancellationToken).ConfigureAwait(false);
            if (!resaleGateStatus.Passed)
            {
                foreach (var violation in resaleGateStatus.Violations)
                {
                    warnings.Add(_logRedactor.Redact($"Resale Safety Gate ineligible [{violation.Code}]: {violation.Message}"));
                }
            }
        }

        var isValid = errors.Count == 0
            && checksumsValid
            && headerValid
            && (!request.DeepDecryptVerify || (deepDecryptValid == true && innerFileHashesValid == true));

        return new VerifyResult(
            IsValid: isValid,
            ExitCode: isValid ? WinShiftExitCode.Success : WinShiftExitCode.CryptoOrIntegrityFailure,
            BundleDirectory: normalizedDir,
            ChecksumsValid: checksumsValid,
            HeaderValid: headerValid,
            DeepDecryptValid: deepDecryptValid,
            InnerFileHashesValid: innerFileHashesValid,
            VerifiedInnerEntryCount: verifiedInnerEntryCount,
            Metadata: metadata,
            ResaleGateStatus: resaleGateStatus,
            Errors: errors,
            Warnings: warnings);
    }

    private async Task<(bool DeepDecryptOk, bool InnerHashesOk, int VerifiedCount)> VerifyDeepArchiveAsync(
        string bundlePath,
        ReadOnlyMemory<byte> passphraseUtf8,
        BundleMetadata? metadata,
        PublicBundleMetadata? headerPublicMeta,
        List<string> errors,
        CancellationToken cancellationToken)
    {
        using var zipMemory = new MemoryStream();
        var readBuffer = new byte[16384];

        try
        {
            try
            {
                await using var cipherStream = _platform.FileSystem.OpenRead(bundlePath);
                await _cryptoProvider.DecryptStreamAsync(cipherStream, zipMemory, passphraseUtf8, cancellationToken).ConfigureAwait(false);
            }
            catch (WinShiftException ex)
            {
                errors.Add(_logRedactor.Redact(ex.Message));
                return (false, false, 0);
            }
            catch (IOException ex)
            {
                errors.Add(_logRedactor.Redact($"Failed reading bundle during deep decrypt: {ex.Message}"));
                return (false, false, 0);
            }

            zipMemory.Position = 0;

            ZipArchive zip;
            try
            {
                zip = new ZipArchive(zipMemory, ZipArchiveMode.Read, leaveOpen: true, Encoding.UTF8);
            }
            catch (InvalidDataException ex)
            {
                errors.Add(_logRedactor.Redact($"Decrypted payload is not a valid ZIP archive: {ex.Message}"));
                return (true, false, 0);
            }

            using (zip)
            {
                var innerErrorsBefore = errors.Count;
                var seenCaseInsensitive = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var dataEntriesByExactName = new Dictionary<string, ZipArchiveEntry>(StringComparer.Ordinal);
                ZipArchiveEntry? indexZipEntry = null;

                foreach (var entry in zip.Entries)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    var name = entry.FullName;
                    if (string.IsNullOrEmpty(name))
                    {
                        errors.Add("Encrypted archive contains an entry with an empty name.");
                        continue;
                    }

                    if (!seenCaseInsensitive.Add(name))
                    {
                        errors.Add(_logRedactor.Redact($"Encrypted archive contains duplicate entry '{name}' (case-insensitive)."));
                        continue;
                    }

                    if (string.Equals(name, SnapshotIndexSerializer.ArchiveEntryName, StringComparison.Ordinal))
                    {
                        indexZipEntry = entry;
                        continue;
                    }

                    if (!SnapshotIndexSerializer.IsSafeArchiveRelativePath(name))
                    {
                        errors.Add(_logRedactor.Redact($"Encrypted archive contains unsafe or Zip-Slip entry path '{name}'."));
                        continue;
                    }

                    dataEntriesByExactName[name] = entry;
                }

                if (indexZipEntry is null)
                {
                    errors.Add($"Encrypted archive is missing required '{SnapshotIndexSerializer.ArchiveEntryName}'.");
                    return (true, false, 0);
                }

                SnapshotIndex snapshotIndex;
                try
                {
                    await using var indexStream = indexZipEntry.Open();
                    snapshotIndex = await SnapshotIndexSerializer.DeserializeAsync(indexStream, cancellationToken).ConfigureAwait(false);
                }
                catch (WinShiftException ex)
                {
                    errors.Add(_logRedactor.Redact($"Invalid snapshot-index.json inside archive: {ex.Message}"));
                    return (true, false, 0);
                }
                catch (InvalidDataException ex)
                {
                    errors.Add(_logRedactor.Redact($"Corrupt snapshot-index.json ZIP entry: {ex.Message}"));
                    return (true, false, 0);
                }

                // Cross-check snapshot-index.json against bundle-meta.json & header public metadata
                if (metadata is not null)
                {
                    if (!string.Equals(snapshotIndex.BundleId, metadata.BundleId, StringComparison.Ordinal))
                    {
                        errors.Add("snapshot-index.json bundleId does not match bundle-meta.json.");
                    }

                    if (snapshotIndex.Mode != metadata.Mode)
                    {
                        errors.Add("snapshot-index.json mode does not match bundle-meta.json.");
                    }

                    if (snapshotIndex.CreatedAtUtc != metadata.CreatedAtUtc)
                    {
                        errors.Add("snapshot-index.json createdAtUtc does not match bundle-meta.json.");
                    }
                }

                if (headerPublicMeta is not null)
                {
                    if (!string.Equals(snapshotIndex.BundleId, headerPublicMeta.BundleId, StringComparison.Ordinal)
                        || snapshotIndex.Mode != headerPublicMeta.Mode
                        || snapshotIndex.CreatedAtUtc != headerPublicMeta.CreatedAtUtc)
                    {
                        errors.Add("snapshot-index.json identity fields do not match authenticated .wshift header metadata.");
                    }
                }

                // Exact bijection check & streaming SHA-256 + zip-bomb decompressed-size bound
                var matchedArchivePaths = new HashSet<string>(StringComparer.Ordinal);
                var verifiedCount = 0;

                foreach (var indexEntry in snapshotIndex.Entries)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    if (!dataEntriesByExactName.TryGetValue(indexEntry.ArchiveRelativePath, out var zipEntry))
                    {
                        errors.Add(_logRedactor.Redact($"Indexed archive entry '{indexEntry.ArchiveRelativePath}' is missing from ZIP payload."));
                        continue;
                    }

                    matchedArchivePaths.Add(indexEntry.ArchiveRelativePath);

                    try
                    {
                        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                        long totalDecompressed = 0;
                        var exceededBound = false;

                        await using var entryStream = zipEntry.Open();
                        while (true)
                        {
                            var read = await entryStream.ReadAsync(readBuffer, cancellationToken).ConfigureAwait(false);
                            if (read == 0)
                            {
                                break;
                            }

                            totalDecompressed += read;
                            if (totalDecompressed > indexEntry.SizeBytes)
                            {
                                exceededBound = true;
                                errors.Add(_logRedactor.Redact(
                                    $"Archive entry '{indexEntry.ArchiveRelativePath}' exceeded declared decompressed size ({indexEntry.SizeBytes} bytes; possible zip-bomb)."));
                                break;
                            }

                            hasher.AppendData(readBuffer, 0, read);
                        }

                        if (exceededBound)
                        {
                            continue;
                        }

                        if (totalDecompressed != indexEntry.SizeBytes)
                        {
                            errors.Add(_logRedactor.Redact(
                                $"Archive entry '{indexEntry.ArchiveRelativePath}' decompressed size ({totalDecompressed}) does not match declared size ({indexEntry.SizeBytes})."));
                            continue;
                        }

                        var computedHex = SecurityUtilities.FinalizeHashToLowerHex(hasher);

                        if (!SecurityUtilities.FixedTimeSha256HexEquals(indexEntry.Sha256Hex, computedHex))
                        {
                            errors.Add(_logRedactor.Redact($"SHA-256 hash mismatch for archive entry '{indexEntry.ArchiveRelativePath}'."));
                            continue;
                        }

                        verifiedCount++;
                    }
                    catch (InvalidDataException ex)
                    {
                        errors.Add(_logRedactor.Redact($"Corrupt ZIP entry '{indexEntry.ArchiveRelativePath}': {ex.Message}"));
                    }
                }

                // Reject any extra/unindexed entries present in the ZIP archive
                foreach (var extraPath in dataEntriesByExactName.Keys)
                {
                    if (!matchedArchivePaths.Contains(extraPath))
                    {
                        errors.Add(_logRedactor.Redact($"Archive contains extra unindexed entry '{extraPath}'."));
                    }
                }

                var innerOk = errors.Count == innerErrorsBefore;
                return (true, innerOk, verifiedCount);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(readBuffer);
            if (zipMemory.TryGetBuffer(out var seg) && seg.Array is not null)
            {
                CryptographicOperations.ZeroMemory(seg.Array);
            }
        }
    }

    private FileEntryInfo? TryGetEntryInfo(string path)
    {
        try
        {
            return _platform.FileSystem.GetEntryInfo(path);
        }
        catch (IOException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
    }

    private void RegisterPassphraseForRedaction(ReadOnlyMemory<byte> passphraseUtf8)
    {
        try
        {
            var text = SecurityUtilities.StrictUtf8NoBom.GetString(passphraseUtf8.Span);
            _logRedactor.RegisterSecret(text);
        }
        catch (DecoderFallbackException)
        {
            // Non-UTF8 passphrase bytes cannot leak as UTF-8 text.
        }
    }
}
