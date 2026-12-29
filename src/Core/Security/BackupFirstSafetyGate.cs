using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Core.Security;

/// <summary>
/// Non-bypassable fail-closed 6-stage Resale Backup-First Safety Gate.
/// Blocks <c>apply-resale</c> unless a verified combined revert-snapshot + personal-clone bundle
/// with live recomputed SHA-256 digests and consistent authenticated header resides on an approved external/secondary/NAS volume.
/// </summary>
public sealed class BackupFirstSafetyGate : ISafetyGate
{
    private const long MinValidBundleSizeBytes = WshiftFormatConstants.FixedHeaderSizeBytes + 4 + WshiftFormatConstants.GcmTagLengthBytes;
    private const long MaxChecksumsFileSizeBytes = 65536;

    private readonly IFileSystem _fileSystem;
    private readonly IVolumeProvider _volumeProvider;
    private readonly ISha256ChecksumService _checksumService;
    private readonly ICryptoProvider _cryptoProvider;
    private readonly ILogRedactor? _logRedactor;
    private readonly IEnvironmentProvider? _environmentProvider;

    public BackupFirstSafetyGate(
        IFileSystem fileSystem,
        IVolumeProvider volumeProvider,
        ISha256ChecksumService checksumService,
        ICryptoProvider cryptoProvider,
        ILogRedactor? logRedactor = null,
        IEnvironmentProvider? environmentProvider = null)
    {
        _fileSystem = fileSystem ?? throw new ArgumentNullException(nameof(fileSystem));
        _volumeProvider = volumeProvider ?? throw new ArgumentNullException(nameof(volumeProvider));
        _checksumService = checksumService ?? throw new ArgumentNullException(nameof(checksumService));
        _cryptoProvider = cryptoProvider ?? throw new ArgumentNullException(nameof(cryptoProvider));
        _logRedactor = logRedactor;
        _environmentProvider = environmentProvider;
    }

    public async Task<SafetyGateResult> EvaluateResaleGateAsync(
        string backupDirectory,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var violations = new List<SafetyGateViolation>();

        // Stage 0: Path validation & canonicalization
        if (!WindowsPathNormalizer.TryNormalize(backupDirectory, out var normalizedDir, out var pathError))
        {
            violations.Add(new SafetyGateViolation(
                SafetyGateViolationCode.BackupDirectoryMissing,
                "Backup directory path is missing or invalid.",
                pathError));
            return new SafetyGateResult(false, backupDirectory ?? string.Empty, null, null, violations);
        }

        try
        {
            normalizedDir = _fileSystem.NormalizePath(normalizedDir);
        }
        catch (ArgumentException ex)
        {
            violations.Add(new SafetyGateViolation(
                SafetyGateViolationCode.BackupDirectoryMissing,
                "Backup directory path failed filesystem normalization.",
                ex.Message));
            return new SafetyGateResult(false, backupDirectory, null, null, violations);
        }

        var bundlePath = WindowsPathNormalizer.CombineContained(normalizedDir, WshiftFormatConstants.DefaultBundleFileName);
        var metaPath = WindowsPathNormalizer.CombineContained(normalizedDir, WshiftFormatConstants.DefaultMetadataFileName);
        var checksumsPath = WindowsPathNormalizer.CombineContained(normalizedDir, WshiftFormatConstants.DefaultChecksumsFileName);

        // Stage 1: Strict positive volume allowlist (+ defense-in-depth loopback/admin-share UNC check)
        VolumeInfo? volume = null;
        try
        {
            volume = _volumeProvider.GetVolumeInfo(normalizedDir);
        }
        catch (IOException)
        {
            volume = null;
        }
        catch (UnauthorizedAccessException)
        {
            volume = null;
        }

        var isLoopbackOrAdminUnc = SecurityUtilities.IsLoopbackOrAdminUncPath(normalizedDir, _environmentProvider);
        var volumeApproved = !isLoopbackOrAdminUnc
            && volume is { IsApprovedResaleBackupTarget: true }
            && volume.Kind is VolumeKind.SecondaryFixed or VolumeKind.ExternalRemovable or VolumeKind.NetworkNas;

        if (!volumeApproved)
        {
            violations.Add(new SafetyGateViolation(
                SafetyGateViolationCode.SystemDriveTargetForbidden,
                "Verified resale backup must reside on an approved external, secondary, or NAS volume (system drive C: and local loopback shares are forbidden).",
                volume?.Kind.ToString() ?? "Unknown"));
        }

        // Stage 2: Directory (and ancestor) non-symlink & regular artifact presence + size bounds
        var dirInfo = TryGetEntryInfo(normalizedDir, out var dirAccessError);
        if (dirInfo is null || !dirInfo.IsDirectory || dirInfo.IsSymlinkOrReparsePoint || HasSymlinkAncestor(normalizedDir))
        {
            violations.Add(new SafetyGateViolation(
                SafetyGateViolationCode.BackupDirectoryMissing,
                "Backup directory does not exist or is not an accessible regular directory.",
                dirAccessError));
            return new SafetyGateResult(false, normalizedDir, volume, null, violations);
        }

        var bundleInfo = TryGetEntryInfo(bundlePath, out var bundleAccessError);
        var bundlePresent = bundleInfo is { IsDirectory: false, IsSymlinkOrReparsePoint: false };
        if (!bundlePresent)
        {
            violations.Add(new SafetyGateViolation(
                SafetyGateViolationCode.MissingBundleFile,
                $"Required encrypted archive '{WshiftFormatConstants.DefaultBundleFileName}' is missing or not a regular file.",
                bundleAccessError));
        }
        else if (bundleInfo!.SizeBytes < MinValidBundleSizeBytes)
        {
            violations.Add(new SafetyGateViolation(
                SafetyGateViolationCode.HeaderTamperedOrInvalid,
                $"Archive '{WshiftFormatConstants.DefaultBundleFileName}' is too small to contain a valid .wshift header and authenticated chunk."));
        }

        var metaInfo = TryGetEntryInfo(metaPath, out var metaAccessError);
        var metaPresent = metaInfo is { IsDirectory: false, IsSymlinkOrReparsePoint: false };
        var metaSizeOk = false;
        if (!metaPresent)
        {
            violations.Add(new SafetyGateViolation(
                SafetyGateViolationCode.MissingMetadataFile,
                $"Required sidecar '{WshiftFormatConstants.DefaultMetadataFileName}' is missing or not a regular file.",
                metaAccessError));
        }
        else if (metaInfo!.SizeBytes < 2 || metaInfo.SizeBytes > WshiftFormatConstants.MaxPublicMetadataBytes)
        {
            violations.Add(new SafetyGateViolation(
                SafetyGateViolationCode.InvalidMetadataFormat,
                $"Sidecar '{WshiftFormatConstants.DefaultMetadataFileName}' size ({metaInfo.SizeBytes} bytes) is outside permitted bounds."));
        }
        else
        {
            metaSizeOk = true;
        }

        var checksumsInfo = TryGetEntryInfo(checksumsPath, out var checksumsAccessError);
        var checksumsPresent = checksumsInfo is { IsDirectory: false, IsSymlinkOrReparsePoint: false };
        var checksumsSizeOk = false;
        if (!checksumsPresent)
        {
            violations.Add(new SafetyGateViolation(
                SafetyGateViolationCode.MissingChecksumsFile,
                $"Required checksum manifest '{WshiftFormatConstants.DefaultChecksumsFileName}' is missing or not a regular file.",
                checksumsAccessError));
        }
        else if (checksumsInfo!.SizeBytes < 67 || checksumsInfo.SizeBytes > MaxChecksumsFileSizeBytes)
        {
            violations.Add(new SafetyGateViolation(
                SafetyGateViolationCode.BundleChecksumMismatch,
                $"Checksum manifest '{WshiftFormatConstants.DefaultChecksumsFileName}' size ({checksumsInfo.SizeBytes} bytes) is outside permitted bounds."));
        }
        else
        {
            checksumsSizeOk = true;
        }

        // Stage 3: Strict bundle-meta.json parse, zero-PII & independent capability checks
        BundleMetadata? metadata = null;
        if (metaSizeOk)
        {
            try
            {
                var metaBytes = await _fileSystem.ReadAllBytesAsync(metaPath, cancellationToken).ConfigureAwait(false);
                if (!SecurityUtilities.TryParseBundleMetadataStrict(
                    metaBytes,
                    _logRedactor,
                    _environmentProvider,
                    out metadata,
                    out var metaError))
                {
                    violations.Add(new SafetyGateViolation(
                        SafetyGateViolationCode.InvalidMetadataFormat,
                        metaError ?? "bundle-meta.json failed strict validation."));
                }
                else
                {
                    if (!metadata!.Capabilities.RevertSnapshot)
                    {
                        violations.Add(new SafetyGateViolation(
                            SafetyGateViolationCode.MissingRevertSnapshotCapability,
                            "Backup bundle does not attest the required 'revertSnapshot' capability for Resale handover."));
                    }

                    if (!metadata.Capabilities.PersonalClone)
                    {
                        violations.Add(new SafetyGateViolation(
                            SafetyGateViolationCode.MissingPersonalCloneCapability,
                            "Backup bundle does not attest the required 'personalClone' capability for Resale handover."));
                    }
                }
            }
            catch (IOException ex)
            {
                violations.Add(new SafetyGateViolation(
                    SafetyGateViolationCode.InvalidMetadataFormat,
                    "Unable to read bundle-meta.json.",
                    RedactSafe(ex.Message)));
            }
            catch (UnauthorizedAccessException ex)
            {
                violations.Add(new SafetyGateViolation(
                    SafetyGateViolationCode.InvalidMetadataFormat,
                    "Access denied reading bundle-meta.json.",
                    RedactSafe(ex.Message)));
            }
        }

        // Stage 4: Strict SHA256SUMS.txt (EXACTLY bundle.wshift + bundle-meta.json) & live SHA-256 recompute
        string? expectedBundleHexFromSums = null;
        string? expectedMetaHexFromSums = null;

        if (checksumsSizeOk)
        {
            try
            {
                var entries = await _checksumService.ParseChecksumManifestAsync(checksumsPath, cancellationToken).ConfigureAwait(false);
                var unexpectedEntries = new List<string>();

                foreach (var entry in entries)
                {
                    if (string.Equals(entry.FileName, WshiftFormatConstants.DefaultBundleFileName, StringComparison.Ordinal))
                    {
                        expectedBundleHexFromSums = entry.Sha256Hex;
                    }
                    else if (string.Equals(entry.FileName, WshiftFormatConstants.DefaultMetadataFileName, StringComparison.Ordinal))
                    {
                        expectedMetaHexFromSums = entry.Sha256Hex;
                    }
                    else
                    {
                        unexpectedEntries.Add(entry.FileName);
                    }
                }

                if (unexpectedEntries.Count > 0)
                {
                    violations.Add(new SafetyGateViolation(
                        SafetyGateViolationCode.BundleChecksumMismatch,
                        $"SHA256SUMS.txt must contain strictly '{WshiftFormatConstants.DefaultBundleFileName}' and '{WshiftFormatConstants.DefaultMetadataFileName}'.",
                        string.Join(", ", unexpectedEntries)));
                }

                if (expectedBundleHexFromSums is null)
                {
                    violations.Add(new SafetyGateViolation(
                        SafetyGateViolationCode.BundleChecksumMismatch,
                        $"SHA256SUMS.txt is missing the required entry for '{WshiftFormatConstants.DefaultBundleFileName}'."));
                }

                if (expectedMetaHexFromSums is null)
                {
                    violations.Add(new SafetyGateViolation(
                        SafetyGateViolationCode.MetadataChecksumMismatch,
                        $"SHA256SUMS.txt is missing the required entry for '{WshiftFormatConstants.DefaultMetadataFileName}'."));
                }
            }
            catch (WinShiftException ex)
            {
                violations.Add(new SafetyGateViolation(
                    SafetyGateViolationCode.BundleChecksumMismatch,
                    "SHA256SUMS.txt failed strict syntax validation.",
                    RedactSafe(ex.Message)));
            }
            catch (IOException ex)
            {
                violations.Add(new SafetyGateViolation(
                    SafetyGateViolationCode.BundleChecksumMismatch,
                    "Unable to read SHA256SUMS.txt.",
                    RedactSafe(ex.Message)));
            }
            catch (UnauthorizedAccessException ex)
            {
                violations.Add(new SafetyGateViolation(
                    SafetyGateViolationCode.BundleChecksumMismatch,
                    "Access denied reading SHA256SUMS.txt.",
                    RedactSafe(ex.Message)));
            }
        }

        if (bundlePresent && (expectedBundleHexFromSums is not null || metadata is not null))
        {
            try
            {
                var liveBundleHash = await _checksumService.ComputeFileSha256Async(bundlePath, cancellationToken).ConfigureAwait(false);
                var bundleHashFailed = false;

                if (expectedBundleHexFromSums is not null
                    && !SecurityUtilities.FixedTimeSha256HexEquals(expectedBundleHexFromSums, liveBundleHash))
                {
                    bundleHashFailed = true;
                    violations.Add(new SafetyGateViolation(
                        SafetyGateViolationCode.BundleChecksumMismatch,
                        "Recomputed SHA-256 of bundle.wshift does not match SHA256SUMS.txt."));
                }

                if (metadata is not null)
                {
                    if (!bundleHashFailed
                        && !SecurityUtilities.FixedTimeSha256HexEquals(metadata.ArchiveSha256, liveBundleHash))
                    {
                        violations.Add(new SafetyGateViolation(
                            SafetyGateViolationCode.BundleChecksumMismatch,
                            "Recomputed SHA-256 of bundle.wshift does not match bundle-meta.json archiveSha256."));
                    }

                    if (bundleInfo!.SizeBytes != metadata.ArchiveSizeBytes)
                    {
                        violations.Add(new SafetyGateViolation(
                            SafetyGateViolationCode.BundleChecksumMismatch,
                            $"Live bundle.wshift size ({bundleInfo.SizeBytes} bytes) does not match bundle-meta.json archiveSizeBytes ({metadata.ArchiveSizeBytes} bytes)."));
                    }
                }
            }
            catch (IOException ex)
            {
                violations.Add(new SafetyGateViolation(
                    SafetyGateViolationCode.BundleChecksumMismatch,
                    "Unable to hash bundle.wshift.",
                    RedactSafe(ex.Message)));
            }
            catch (UnauthorizedAccessException ex)
            {
                violations.Add(new SafetyGateViolation(
                    SafetyGateViolationCode.BundleChecksumMismatch,
                    "Access denied hashing bundle.wshift.",
                    RedactSafe(ex.Message)));
            }
        }

        if (metaPresent && expectedMetaHexFromSums is not null)
        {
            try
            {
                var liveMetaHash = await _checksumService.ComputeFileSha256Async(metaPath, cancellationToken).ConfigureAwait(false);
                if (!SecurityUtilities.FixedTimeSha256HexEquals(expectedMetaHexFromSums, liveMetaHash))
                {
                    violations.Add(new SafetyGateViolation(
                        SafetyGateViolationCode.MetadataChecksumMismatch,
                        "Recomputed SHA-256 of bundle-meta.json does not match SHA256SUMS.txt."));
                }
            }
            catch (IOException ex)
            {
                violations.Add(new SafetyGateViolation(
                    SafetyGateViolationCode.MetadataChecksumMismatch,
                    "Unable to hash bundle-meta.json.",
                    RedactSafe(ex.Message)));
            }
            catch (UnauthorizedAccessException ex)
            {
                violations.Add(new SafetyGateViolation(
                    SafetyGateViolationCode.MetadataChecksumMismatch,
                    "Access denied hashing bundle-meta.json.",
                    RedactSafe(ex.Message)));
            }
        }

        // Stage 5: .wshift binary header validation + anti-sidecar-swap cross-check
        if (bundlePresent && bundleInfo!.SizeBytes >= MinValidBundleSizeBytes)
        {
            try
            {
                await using var stream = _fileSystem.OpenRead(bundlePath);
                var header = await _cryptoProvider.ReadAndValidateHeaderAsync(stream, cancellationToken).ConfigureAwait(false);

                var (framingOk, framingError) = await SecurityUtilities
                    .ValidateFirstChunkFramingAsync(stream, header, bundleInfo.SizeBytes, cancellationToken)
                    .ConfigureAwait(false);
                if (!framingOk)
                {
                    violations.Add(new SafetyGateViolation(
                        SafetyGateViolationCode.HeaderTamperedOrInvalid,
                        framingError ?? "Encrypted bundle.wshift has invalid ciphertext chunk framing."));
                }
                else if (!SecurityUtilities.TryParsePublicMetadataStrict(
                    header.PublicMetadataJson,
                    _logRedactor,
                    _environmentProvider,
                    out var pubMeta,
                    out var pubError))
                {
                    violations.Add(new SafetyGateViolation(
                        SafetyGateViolationCode.HeaderTamperedOrInvalid,
                        pubError ?? "Encrypted header publicMetadataJson failed strict validation."));
                }
                else if (metadata is not null
                    && !SecurityUtilities.VerifyHeaderMatchesMetadata(header, pubMeta!, metadata, out var crossError))
                {
                    violations.Add(new SafetyGateViolation(
                        SafetyGateViolationCode.HeaderTamperedOrInvalid,
                        crossError ?? "Header does not match bundle-meta.json."));
                }
            }
            catch (WinShiftException ex)
            {
                violations.Add(new SafetyGateViolation(
                    SafetyGateViolationCode.HeaderTamperedOrInvalid,
                    "Encrypted bundle.wshift header failed cryptographic/structural validation.",
                    RedactSafe(ex.Message)));
            }
            catch (IOException ex)
            {
                violations.Add(new SafetyGateViolation(
                    SafetyGateViolationCode.HeaderTamperedOrInvalid,
                    "Unable to read bundle.wshift header.",
                    RedactSafe(ex.Message)));
            }
            catch (UnauthorizedAccessException ex)
            {
                violations.Add(new SafetyGateViolation(
                    SafetyGateViolationCode.HeaderTamperedOrInvalid,
                    "Access denied reading bundle.wshift header.",
                    RedactSafe(ex.Message)));
            }
        }

        // Stage 6: Return fail-closed SafetyGateResult
        return new SafetyGateResult(
            passed: violations.Count == 0,
            backupDirectory: normalizedDir,
            volume: volume,
            metadata: metadata,
            violations: violations);
    }

    private FileEntryInfo? TryGetEntryInfo(string path, out string? error)
    {
        error = null;
        try
        {
            return _fileSystem.GetEntryInfo(path);
        }
        catch (IOException ex)
        {
            error = RedactSafe(ex.Message);
            return null;
        }
        catch (UnauthorizedAccessException ex)
        {
            error = RedactSafe(ex.Message);
            return null;
        }
    }

    private bool HasSymlinkAncestor(string normalizedDir)
    {
        var current = WindowsPathNormalizer.GetParent(normalizedDir);
        while (!string.IsNullOrEmpty(current))
        {
            var info = TryGetEntryInfo(current, out _);
            if (info is { IsSymlinkOrReparsePoint: true })
            {
                return true;
            }

            var next = WindowsPathNormalizer.GetParent(current);
            if (string.Equals(next, current, StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            current = next;
        }

        return false;
    }

    private string RedactSafe(string message) =>
        _logRedactor is null ? message : _logRedactor.Redact(message);
}
