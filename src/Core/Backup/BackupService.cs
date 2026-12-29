using System.Globalization;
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
/// Dry-run-first authenticated encrypted backup engine producing zero-PII sidecars,
/// deterministic confirmation tokens, DPAPI-honest exclusions, and atomic writes.
/// </summary>
public sealed class BackupService : IBackupService
{
    private readonly IPlatformServices _platform;
    private readonly ICryptoProvider _cryptoProvider;
    private readonly ISha256ChecksumService _checksumService;
    private readonly IConfirmationTokenService _confirmationTokenService;
    private readonly ILogRedactor _logRedactor;
    private readonly IScannerService? _scannerService;

    public BackupService(
        IPlatformServices platform,
        ICryptoProvider cryptoProvider,
        ISha256ChecksumService checksumService,
        IConfirmationTokenService confirmationTokenService,
        ILogRedactor logRedactor,
        IScannerService? scannerService = null)
    {
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));
        _cryptoProvider = cryptoProvider ?? throw new ArgumentNullException(nameof(cryptoProvider));
        _checksumService = checksumService ?? throw new ArgumentNullException(nameof(checksumService));
        _confirmationTokenService = confirmationTokenService ?? throw new ArgumentNullException(nameof(confirmationTokenService));
        _logRedactor = logRedactor ?? throw new ArgumentNullException(nameof(logRedactor));
        _scannerService = scannerService;
    }

    public async Task<DryRunPlan> PlanBackupAsync(BackupRequest request, CancellationToken cancellationToken = default)
    {
        var capture = await BuildCapturePlanAsync(request, cancellationToken).ConfigureAwait(false);
        return capture.Plan;
    }

    public async Task<BackupResult> ExecuteBackupAsync(
        BackupRequest request,
        ReadOnlyMemory<byte> passphraseUtf8,
        string? confirmationToken,
        bool dryRun = true,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        // Register passphrase with ILogRedactor IMMEDIATELY so it can never leak into warnings/errors.
        if (!passphraseUtf8.IsEmpty)
        {
            RegisterPassphraseForRedaction(passphraseUtf8);
        }

        var capture = await BuildCapturePlanAsync(request, cancellationToken).ConfigureAwait(false);
        if (dryRun)
        {
            return new BackupResult(
                Succeeded: true,
                ExitCode: WinShiftExitCode.Success,
                WasDryRun: true,
                Plan: capture.Plan,
                Warnings: capture.Plan.Warnings);
        }

        // 1. Validate confirmation token FIRST (zero mutations on failure).
        if (!_confirmationTokenService.ValidateToken(capture.Plan, confirmationToken))
        {
            return new BackupResult(
                Succeeded: false,
                ExitCode: WinShiftExitCode.ConfirmationRequired,
                WasDryRun: false,
                Plan: capture.Plan,
                Warnings: capture.Plan.Warnings,
                ErrorMessage: "Dry-run confirmation token is missing or does not match the current backup plan.");
        }

        // 2. Validate non-empty passphrase (zero mutations on failure).
        if (passphraseUtf8.IsEmpty)
        {
            return new BackupResult(
                Succeeded: false,
                ExitCode: WinShiftExitCode.InvalidArgumentsOrSchema,
                WasDryRun: false,
                Plan: capture.Plan,
                Warnings: capture.Plan.Warnings,
                ErrorMessage: "A non-empty passphrase is required to encrypt the backup archive.");
        }

        // 3. Enforce volume allowlist / non-system-drive target (zero mutations on failure).
        if (capture.Volume.Kind == VolumeKind.Unknown)
        {
            return new BackupResult(
                Succeeded: false,
                ExitCode: WinShiftExitCode.SafetyGateBlocked,
                WasDryRun: false,
                Plan: capture.Plan,
                Warnings: capture.Plan.Warnings,
                ErrorMessage: "Backup output directory resides on an unrecognized volume.");
        }

        var isSystemOrUnapproved = !capture.VolumeApproved;
        if (isSystemOrUnapproved && !request.AllowSystemDriveTarget)
        {
            return new BackupResult(
                Succeeded: false,
                ExitCode: WinShiftExitCode.SafetyGateBlocked,
                WasDryRun: false,
                Plan: capture.Plan,
                Warnings: capture.Plan.Warnings,
                ErrorMessage: "Backup output directory targets the system drive or an unapproved local share. Use an external, secondary, or NAS volume or explicitly set AllowSystemDriveTarget.");
        }

        var warnings = new List<string>(capture.Plan.Warnings);
        var tempFiles = new List<string>();

        try
        {
            _platform.FileSystem.CreateDirectory(capture.NormalizedOutputDirectory);

            var createdAtUtc = _platform.Clock.UtcNow;
            var bundleId = $"ws-{createdAtUtc.ToUniversalTime():yyyyMMddHHmmss}-{Guid.NewGuid():N}";
            var capabilities = SecurityUtilities.GetExpectedCapabilities(request.Mode);

            var bundleFinalPath = WindowsPathNormalizer.CombineContained(capture.NormalizedOutputDirectory, WshiftFormatConstants.DefaultBundleFileName);
            var metaFinalPath = WindowsPathNormalizer.CombineContained(capture.NormalizedOutputDirectory, WshiftFormatConstants.DefaultMetadataFileName);
            var checksumsFinalPath = WindowsPathNormalizer.CombineContained(capture.NormalizedOutputDirectory, WshiftFormatConstants.DefaultChecksumsFileName);

            var bundleTempPath = WindowsPathNormalizer.CombineContained(capture.NormalizedOutputDirectory, $"{WshiftFormatConstants.DefaultBundleFileName}.{Guid.NewGuid():N}.tmp");
            var metaTempPath = WindowsPathNormalizer.CombineContained(capture.NormalizedOutputDirectory, $"{WshiftFormatConstants.DefaultMetadataFileName}.{Guid.NewGuid():N}.tmp");
            tempFiles.Add(bundleTempPath);
            tempFiles.Add(metaTempPath);

            var initialZipCapacity = (int)Math.Clamp(capture.EstimatedPayloadBytes + 65536L, 65536L, 32L * 1024 * 1024);
            var archivedEntries = new List<SnapshotIndexEntry>(capture.Files.Count);
            var registrySnapshots = new List<RegistryKeySnapshot>(capture.RegistryKeys.Count);

            var portableCount = 0;
            long portableBytes = 0;
            var personalCount = 0;
            long personalBytes = 0;

            using var zipMemory = new MemoryStream(initialZipCapacity);
            var copyBuffer = new byte[65536];
            byte[]? indexUtf8Bytes = null;

            try
            {
                using (var archive = new ZipArchive(zipMemory, ZipArchiveMode.Create, leaveOpen: true, Encoding.UTF8))
                {
                    for (var i = 0; i < capture.Files.Count; i++)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        var file = capture.Files[i];

                        // Re-check symlink & existence right before opening.
                        var liveInfo = _platform.FileSystem.GetEntryInfo(file.SourcePath);
                        if (liveInfo is null || liveInfo.IsDirectory || liveInfo.IsSymlinkOrReparsePoint)
                        {
                            warnings.Add(_logRedactor.Redact($"Skipped unavailable or symlinked file during capture: '{file.SourcePath}'."));
                            continue;
                        }

                        var zipEntry = archive.CreateEntry(file.ArchiveRelativePath, CompressionLevel.Optimal);
                        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                        long actualSize = 0;

                        await using (var src = _platform.FileSystem.OpenRead(file.SourcePath))
                        await using (var dst = zipEntry.Open())
                        {
                            while (true)
                            {
                                var read = await src.ReadAsync(copyBuffer, cancellationToken).ConfigureAwait(false);
                                if (read == 0)
                                {
                                    break;
                                }

                                hasher.AppendData(copyBuffer, 0, read);
                                await dst.WriteAsync(copyBuffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                                actualSize += read;
                            }
                        }

                        var sha256Hex = SecurityUtilities.FinalizeHashToLowerHex(hasher);

                        archivedEntries.Add(new SnapshotIndexEntry(
                            EntryId: $"entry-{archivedEntries.Count + 1:D6}",
                            ManifestId: file.ManifestId,
                            AppId: file.AppId,
                            RuleId: file.RuleId,
                            Kind: ScannedItemKind.File,
                            LogicalPath: file.SourcePath,
                            ArchiveRelativePath: file.ArchiveRelativePath,
                            Classification: file.Classification,
                            SizeBytes: actualSize,
                            Sha256Hex: sha256Hex,
                            PersonalPathSanitize: file.PersonalPathSanitize));

                        if (file.Classification == DataClassification.Portable)
                        {
                            portableCount++;
                            portableBytes += actualSize;
                        }
                        else
                        {
                            personalCount++;
                            personalBytes += actualSize;
                        }
                    }

                    foreach (var regKey in capture.RegistryKeys)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        var exported = await _platform.RegistryService.ExportSubtreeAsync(regKey.Hive, regKey.SubKey, cancellationToken).ConfigureAwait(false);
                        if (exported is not null)
                        {
                            registrySnapshots.Add(exported);
                        }
                    }

                    var snapshotIndex = new SnapshotIndex(
                        SchemaVersion: SnapshotIndexSerializer.CurrentSchemaVersion,
                        BundleId: bundleId,
                        CreatedAtUtc: createdAtUtc,
                        Mode: request.Mode,
                        SourceMachineName: _platform.EnvironmentProvider.MachineName,
                        SourceOsVersion: _platform.EnvironmentProvider.OsVersion,
                        SourceUserName: _platform.EnvironmentProvider.CurrentUserName,
                        SourceUserSid: _platform.EnvironmentProvider.CurrentUserSid,
                        SourceUserProfilePath: _platform.EnvironmentProvider.UserProfilePath,
                        Entries: archivedEntries,
                        RegistrySnapshots: registrySnapshots,
                        InstalledApps: capture.InstalledApps,
                        Services: capture.Services,
                        PowerPlans: capture.PowerPlans,
                        ScheduledTasks: capture.ScheduledTasks,
                        StartupEntries: capture.StartupEntries,
                        DismDefaultAssociationsXml: capture.DismDefaultAssociationsXml,
                        DpapiItems: capture.DpapiGuidance);

                    indexUtf8Bytes = SnapshotIndexSerializer.SerializeToUtf8Bytes(snapshotIndex);
                    var indexEntry = archive.CreateEntry(SnapshotIndexSerializer.ArchiveEntryName, CompressionLevel.Optimal);
                    await using var indexEntryStream = indexEntry.Open();
                    await indexEntryStream.WriteAsync(indexUtf8Bytes, cancellationToken).ConfigureAwait(false);
                }

                zipMemory.Position = 0;

                var publicMetadataJson = SecurityUtilities.SerializePublicMetadata(
                    WshiftFormatConstants.FormatVersion,
                    bundleId,
                    createdAtUtc,
                    request.Mode,
                    capabilities);

                await using (var cipherOut = _platform.FileSystem.OpenWrite(bundleTempPath, overwrite: true))
                {
                    await _cryptoProvider.EncryptStreamAsync(
                        zipMemory,
                        cipherOut,
                        passphraseUtf8,
                        publicMetadataJson,
                        request.KdfParameters,
                        request.ChunkSizeBytes,
                        cancellationToken).ConfigureAwait(false);
                    await cipherOut.FlushAsync(cancellationToken).ConfigureAwait(false);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(copyBuffer);
                if (indexUtf8Bytes is not null)
                {
                    CryptographicOperations.ZeroMemory(indexUtf8Bytes);
                }

                if (zipMemory.TryGetBuffer(out var seg) && seg.Array is not null)
                {
                    CryptographicOperations.ZeroMemory(seg.Array);
                }
            }

            var archiveSha256 = await _checksumService.ComputeFileSha256Async(bundleTempPath, cancellationToken).ConfigureAwait(false);
            var archiveSizeBytes = _platform.FileSystem.GetEntryInfo(bundleTempPath)?.SizeBytes
                ?? throw new IOException("Encrypted bundle temp file disappeared before finalization.");

            _platform.FileSystem.MoveFile(bundleTempPath, bundleFinalPath, overwrite: true);

            // Optional Tier 2 VSS / System Image Hook / Recovery Guide (non-fatal warnings on failure)
            RestorePointInfo? restorePoint = null;
            var includesTier2RestorePoint = false;
            if (request.CreateTier2RestorePoint)
            {
                try
                {
                    restorePoint = await _platform.VssIntegrationService
                        .CreateRestorePointAsync($"WinShift {request.Mode} {bundleId}", cancellationToken)
                        .ConfigureAwait(false);
                    includesTier2RestorePoint = restorePoint.Created;
                    if (!string.IsNullOrWhiteSpace(restorePoint.Warning))
                    {
                        warnings.Add(_logRedactor.Redact(restorePoint.Warning));
                    }
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (IOException ex)
                {
                    warnings.Add(_logRedactor.Redact($"Tier 2 VSS restore point creation failed (non-fatal): {ex.Message}"));
                }
                catch (UnauthorizedAccessException ex)
                {
                    warnings.Add(_logRedactor.Redact($"Tier 2 VSS restore point creation requires elevation (non-fatal): {ex.Message}"));
                }
                catch (InvalidOperationException ex)
                {
                    warnings.Add(_logRedactor.Redact($"Tier 2 VSS restore point creation unavailable (non-fatal): {ex.Message}"));
                }
            }

            string? tier2HookLabel = null;
            if (request.Tier2ImageHook is not null)
            {
                try
                {
                    var hookResult = await _platform.VssIntegrationService
                        .InvokeSystemImageHookAsync(request.Tier2ImageHook, dryRun: false, cancellationToken)
                        .ConfigureAwait(false);
                    if (hookResult.Succeeded)
                    {
                        // Zero-PII Tier2HookLabel strictly allowlisted (NEVER raw command or path!).
                        tier2HookLabel = MapSafeTier2HookLabel(request.Tier2ImageHook.Kind);
                    }
                    else
                    {
                        warnings.Add(_logRedactor.Redact($"Tier 2 system image hook did not succeed: {hookResult.ErrorMessage ?? "unknown error"}"));
                    }
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (IOException ex)
                {
                    warnings.Add(_logRedactor.Redact($"Tier 2 system image hook failed (non-fatal): {ex.Message}"));
                }
                catch (UnauthorizedAccessException ex)
                {
                    warnings.Add(_logRedactor.Redact($"Tier 2 system image hook access denied (non-fatal): {ex.Message}"));
                }
                catch (InvalidOperationException ex)
                {
                    warnings.Add(_logRedactor.Redact($"Tier 2 system image hook unavailable (non-fatal): {ex.Message}"));
                }
            }

            string? recoveryGuidePath = null;
            if (request.Mode is BackupKind.FullSnapshot or BackupKind.CombinedSnapshotAndClone
                || request.CreateTier2RestorePoint
                || request.Tier2ImageHook is not null)
            {
                try
                {
                    recoveryGuidePath = await _platform.VssIntegrationService
                        .WriteRecoveryGuideAsync(capture.NormalizedOutputDirectory, cancellationToken)
                        .ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (IOException ex)
                {
                    warnings.Add(_logRedactor.Redact($"Failed writing recovery guide (non-fatal): {ex.Message}"));
                }
                catch (UnauthorizedAccessException ex)
                {
                    warnings.Add(_logRedactor.Redact($"Access denied writing recovery guide (non-fatal): {ex.Message}"));
                }
            }

            var classificationCounts = new ClassificationSummary(
                PortableCount: portableCount,
                PortableBytes: portableBytes,
                DpapiCount: capture.DpapiCount,
                DpapiBytes: capture.DpapiBytes,
                PersonalCount: personalCount,
                PersonalBytes: personalBytes);

            var metadata = new BundleMetadata(
                FormatVersion: WshiftFormatConstants.FormatVersion,
                BundleId: bundleId,
                CreatedAtUtc: createdAtUtc,
                Mode: request.Mode,
                Capabilities: capabilities,
                ArchiveFileName: WshiftFormatConstants.DefaultBundleFileName,
                ArchiveSha256: archiveSha256,
                ArchiveSizeBytes: archiveSizeBytes,
                Cipher: SecurityUtilities.CipherName,
                Kdf: SecurityUtilities.KdfName,
                KdfMemoryKiB: request.KdfParameters.MemoryKiB,
                KdfIterations: request.KdfParameters.Iterations,
                KdfParallelism: request.KdfParameters.Parallelism,
                ClassificationCounts: classificationCounts,
                IncludesTier2RestorePoint: includesTier2RestorePoint,
                Tier2HookLabel: tier2HookLabel);

            var metaJson = SecurityUtilities.SerializeBundleMetadata(metadata);
            await _platform.FileSystem.WriteAllBytesAsync(
                metaTempPath,
                SecurityUtilities.StrictUtf8NoBom.GetBytes(metaJson),
                cancellationToken).ConfigureAwait(false);
            _platform.FileSystem.MoveFile(metaTempPath, metaFinalPath, overwrite: true);

            var metaSha256 = await _checksumService.ComputeFileSha256Async(metaFinalPath, cancellationToken).ConfigureAwait(false);
            await _checksumService.WriteChecksumManifestAsync(
                checksumsFinalPath,
                [
                    new ChecksumEntry(WshiftFormatConstants.DefaultBundleFileName, archiveSha256),
                    new ChecksumEntry(WshiftFormatConstants.DefaultMetadataFileName, metaSha256)
                ],
                cancellationToken).ConfigureAwait(false);

            return new BackupResult(
                Succeeded: true,
                ExitCode: WinShiftExitCode.Success,
                WasDryRun: false,
                Plan: capture.Plan,
                OutputDirectory: capture.NormalizedOutputDirectory,
                BundleFilePath: bundleFinalPath,
                MetadataFilePath: metaFinalPath,
                ChecksumsFilePath: checksumsFinalPath,
                Metadata: metadata,
                RestorePoint: restorePoint,
                RecoveryGuidePath: recoveryGuidePath,
                Warnings: warnings);
        }
        catch (OperationCanceledException)
        {
            CleanupTempFiles(tempFiles);
            throw;
        }
        catch (WinShiftException ex)
        {
            CleanupTempFiles(tempFiles);
            return new BackupResult(
                Succeeded: false,
                ExitCode: ex.ExitCode,
                WasDryRun: false,
                Plan: capture.Plan,
                Warnings: warnings,
                ErrorMessage: _logRedactor.Redact(ex.Message));
        }
        catch (IOException ex)
        {
            CleanupTempFiles(tempFiles);
            return new BackupResult(
                Succeeded: false,
                ExitCode: WinShiftExitCode.UnhandledError,
                WasDryRun: false,
                Plan: capture.Plan,
                Warnings: warnings,
                ErrorMessage: _logRedactor.Redact($"Backup I/O error: {ex.Message}"));
        }
        catch (UnauthorizedAccessException ex)
        {
            CleanupTempFiles(tempFiles);
            return new BackupResult(
                Succeeded: false,
                ExitCode: WinShiftExitCode.ElevationRequired,
                WasDryRun: false,
                Plan: capture.Plan,
                Warnings: warnings,
                ErrorMessage: _logRedactor.Redact($"Backup access denied: {ex.Message}"));
        }
    }

    private async Task<CapturePlan> BuildCapturePlanAsync(BackupRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        if (!WindowsPathNormalizer.TryNormalize(request.OutputDirectory, out var normalizedOutputDir, out var outPathErr))
        {
            throw new WinShiftException(
                $"Invalid backup output directory: {outPathErr}",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_OUTPUT_DIRECTORY");
        }

        if (!Enum.IsDefined(request.Mode))
        {
            throw new WinShiftException(
                $"Undefined backup mode '{request.Mode}'.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_BACKUP_MODE");
        }

        if (!request.KdfParameters.IsWithinSafeBounds())
        {
            throw new WinShiftException(
                "Requested Argon2id parameters violate RFC 9106 / DoS safety bounds.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_KDF_PARAMETERS");
        }

        if (request.ChunkSizeBytes < WshiftFormatConstants.MinChunkSizeBytes
            || request.ChunkSizeBytes > WshiftFormatConstants.MaxChunkSizeBytes)
        {
            throw new WinShiftException(
                $"Requested chunk size {request.ChunkSizeBytes} is outside allowed bounds.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_CHUNK_SIZE");
        }

        var warnings = new List<string>();
        var filesByCanonicalPath = new Dictionary<string, PlannedCaptureFile>(WindowsPathNormalizer.PathComparer);
        var registryKeysByTuple = new Dictionary<(RegistryHive Hive, string SubKey), PlannedRegistryKey>(new RegistryKeyComparer());
        var dpapiGuidanceMap = new Dictionary<string, DpapiGuidanceItem>(StringComparer.OrdinalIgnoreCase);

        var dpapiCount = 0;
        long dpapiBytes = 0;

        var includeManifestFilter = request.IncludeManifestIds is { Count: > 0 }
            ? new HashSet<string>(request.IncludeManifestIds.Where(static s => !string.IsNullOrWhiteSpace(s)), StringComparer.OrdinalIgnoreCase)
            : null;

        var dpapiTargetPaths = new HashSet<string>(WindowsPathNormalizer.PathComparer);

        ScanResult? scanResult = null;
        if (_scannerService is not null)
        {
            var scanRequest = new ScanRequest(
                manifestsDirectory: request.ManifestsDirectory,
                additionalManifestDirectories: request.AdditionalManifestDirectories,
                includeAppInventory: true,
                includeSystemState: true);
            scanResult = await _scannerService.ScanAsync(scanRequest, cancellationToken).ConfigureAwait(false);

            foreach (var scanWarning in scanResult.Warnings)
            {
                warnings.Add(_logRedactor.Redact(scanWarning));
            }

            var manifestsById = scanResult.LoadedManifests.ToDictionary(static m => m.Id, StringComparer.OrdinalIgnoreCase);

            foreach (var notice in scanResult.DpapiNotices)
            {
                if (WindowsPathNormalizer.TryNormalize(notice.TargetPath, out var normalizedNoticePath, out _))
                {
                    dpapiTargetPaths.Add(normalizedNoticePath);
                }

                if (includeManifestFilter is not null && !includeManifestFilter.Contains(notice.ManifestId))
                {
                    continue;
                }

                var key = $"{notice.ManifestId}|{notice.ItemId}|{notice.TargetPath}";
                dpapiGuidanceMap.TryAdd(key, notice);
            }

            // First pass: register every DPAPI file/directory target so overlapping directory rules or AdditionalPersonalPaths can NEVER copy raw DPAPI blobs.
            foreach (var item in scanResult.Items)
            {
                if (item.Classification == DataClassification.Dpapi
                    && item.Kind is ScannedItemKind.File or ScannedItemKind.Directory
                    && WindowsPathNormalizer.TryNormalize(item.TargetPath, out var normalizedDpapiPath, out _))
                {
                    dpapiTargetPaths.Add(normalizedDpapiPath);
                }
            }

            foreach (var item in scanResult.Items)
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (includeManifestFilter is not null && !includeManifestFilter.Contains(item.ManifestId))
                {
                    continue;
                }

                if (manifestsById.TryGetValue(item.ManifestId, out var manifest) && !ShouldIncludeManifestInMode(manifest, request.Mode))
                {
                    continue;
                }

                if (item.EffectiveBackupAction == ManifestBackupAction.Exclude)
                {
                    continue;
                }

                // DPAPI HONESTY RULE: NEVER copy raw DPAPI blobs into archive.
                if (item.Classification == DataClassification.Dpapi)
                {
                    dpapiCount++;
                    dpapiBytes += Math.Max(0, item.EstimatedBytes);
                    var key = $"{item.ManifestId}|{item.RuleId}|{item.TargetPath}";
                    if (!dpapiGuidanceMap.ContainsKey(key))
                    {
                        dpapiGuidanceMap[key] = new DpapiGuidanceItem(
                            ManifestId: item.ManifestId,
                            AppId: item.AppId,
                            ItemId: item.RuleId,
                            TargetPath: item.TargetPath,
                            Reason: "Machine-bound Windows DPAPI secret cannot be copied raw across machines.",
                            RecommendedAction: string.IsNullOrWhiteSpace(item.DpapiGuidance)
                                ? "Use vendor sync/export or sign in cleanly on the target PC."
                                : item.DpapiGuidance);
                    }

                    continue;
                }

                if (!item.Exists)
                {
                    continue;
                }

                if (item.Kind is ScannedItemKind.File or ScannedItemKind.Directory)
                {
                    var excludeGlobs = CollectExcludeGlobs(manifestsById, item.ManifestId, item.RuleId);
                    CollectPathFiles(
                        item.TargetPath,
                        normalizedOutputDir,
                        item.ManifestId,
                        item.AppId,
                        item.RuleId,
                        item.Classification,
                        item.PersonalPathSanitize,
                        excludeGlobs,
                        dpapiTargetPaths,
                        filesByCanonicalPath,
                        warnings);
                }
                else if (item.Kind == ScannedItemKind.RegistryKey)
                {
                    if (TryParseRegistryTargetPath(item.TargetPath, out var hive, out var subKey))
                    {
                        var tuple = (hive, subKey);
                        registryKeysByTuple.TryAdd(tuple, new PlannedRegistryKey(hive, subKey, item.ManifestId, item.AppId, item.Classification));
                    }
                    else
                    {
                        warnings.Add(_logRedactor.Redact($"Unable to parse registry key path '{item.TargetPath}'."));
                    }
                }
            }
        }

        // Additional user-specified personal paths
        var normalizedAdditionalPaths = new List<string>();
        foreach (var rawPath in request.AdditionalPersonalPaths)
        {
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                continue;
            }

            var expanded = _platform.EnvironmentProvider.ExpandEnvironmentVariables(rawPath);
            if (!WindowsPathNormalizer.TryNormalize(expanded, out var canonicalAdditional, out var err))
            {
                warnings.Add(_logRedactor.Redact($"Skipping invalid additional personal path '{rawPath}': {err}"));
                continue;
            }

            normalizedAdditionalPaths.Add(canonicalAdditional);
            CollectPathFiles(
                canonicalAdditional,
                normalizedOutputDir,
                manifestId: "additional-personal",
                appId: null,
                ruleId: "additional-personal-path",
                classification: DataClassification.Personal,
                personalPathSanitize: false,
                excludeGlobs: [],
                dpapiTargetPaths,
                filesByCanonicalPath,
                warnings);
        }

        // System state & installed app inventory (read-only)
        var installedApps = (scanResult is { DetectedApps.Count: > 0 }
                ? scanResult.DetectedApps
                : await _platform.AppInventoryProvider.DetectAllAsync(cancellationToken).ConfigureAwait(false))
            .OrderBy(static a => a.Id, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static a => a.Name, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var services = (await _platform.SystemStateProvider.ListServicesAsync(cancellationToken).ConfigureAwait(false))
            .OrderBy(static s => s.ServiceName, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var powerPlans = (await _platform.SystemStateProvider.ListPowerPlansAsync(cancellationToken).ConfigureAwait(false))
            .OrderBy(static p => p.Guid, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var scheduledTasks = (await _platform.SystemStateProvider.ListScheduledTasksAsync(cancellationToken).ConfigureAwait(false))
            .Where(static t => !t.TaskPath.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase))
            .OrderBy(static t => t.TaskPath, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static t => t.TaskName, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var startupEntries = (await _platform.SystemStateProvider.ListStartupEntriesAsync(cancellationToken).ConfigureAwait(false))
            .OrderBy(static s => s.Id, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        string? dismXmlRaw = null;
        if (!_platform.PrivilegeChecker.IsElevated())
        {
            warnings.Add("DISM default file associations export requires Administrator (UAC) elevation; skipped during standard-user backup.");
        }
        else
        {
            try
            {
                dismXmlRaw = await _platform.SystemStateProvider.ExportDismDefaultAssociationsXmlAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (WinShiftException ex) when (ex.ExitCode == WinShiftExitCode.ElevationRequired)
            {
                warnings.Add("DISM default file associations export requires Administrator (UAC) elevation; skipped during standard-user backup.");
            }
        }

        var dismXml = string.IsNullOrWhiteSpace(dismXmlRaw) ? null : dismXmlRaw;

        var sortedFiles = filesByCanonicalPath.Values
            .OrderBy(static f => f.ArchiveRelativePath, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static f => f.SourcePath, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var sortedRegKeys = registryKeysByTuple.Values
            .OrderBy(static r => r.Hive.ToString(), StringComparer.Ordinal)
            .ThenBy(static r => r.SubKey, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var sortedDpapiGuidance = dpapiGuidanceMap.Values
            .OrderBy(static d => d.ManifestId, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static d => d.ItemId, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static d => d.TargetPath, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var volume = _platform.VolumeProvider.GetVolumeInfo(normalizedOutputDir);
        var isLoopbackOrAdminUnc = SecurityUtilities.IsLoopbackOrAdminUncPath(normalizedOutputDir, _platform.EnvironmentProvider);
        var volumeApproved = !isLoopbackOrAdminUnc
            && volume.IsApprovedResaleBackupTarget
            && volume.Kind is VolumeKind.SecondaryFixed or VolumeKind.ExternalRemovable or VolumeKind.NetworkNas;

        if (!volumeApproved)
        {
            warnings.Add(request.AllowSystemDriveTarget
                ? "Output directory is on the system drive or an unapproved share. This backup will NOT satisfy the Resale Safety Gate."
                : "Output directory is on the system drive or an unapproved share. Execution will be blocked unless moved to an external/secondary/NAS volume or AllowSystemDriveTarget is enabled.");
        }

        var operations = new List<PlannedOperation>();
        long totalEstimatedBytes = 0;

        for (var i = 0; i < sortedFiles.Length; i++)
        {
            var f = sortedFiles[i];
            totalEstimatedBytes += f.SizeBytes;
            operations.Add(new PlannedOperation(
                Id: $"read-file-{i + 1:D5}",
                Kind: OperationKind.ReadFile,
                Risk: OperationRisk.Info,
                Target: f.SourcePath,
                Description: $"Capture file into encrypted archive as '{f.ArchiveRelativePath}'.",
                Classification: f.Classification,
                EstimatedBytes: f.SizeBytes,
                RequiresElevation: false,
                ManifestId: f.ManifestId,
                AppId: f.AppId));
        }

        for (var i = 0; i < sortedDpapiGuidance.Length; i++)
        {
            var d = sortedDpapiGuidance[i];
            operations.Add(new PlannedOperation(
                Id: $"skip-dpapi-{i + 1:D5}",
                Kind: OperationKind.SkipDpapiWithGuidance,
                Risk: OperationRisk.Info,
                Target: d.TargetPath,
                Description: $"Exclude machine-bound DPAPI item ({d.Reason}).",
                Classification: DataClassification.Dpapi,
                EstimatedBytes: 0,
                RequiresElevation: false,
                ManifestId: d.ManifestId,
                AppId: d.AppId));
        }

        for (var i = 0; i < sortedRegKeys.Length; i++)
        {
            var r = sortedRegKeys[i];
            operations.Add(new PlannedOperation(
                Id: $"export-reg-{i + 1:D5}",
                Kind: OperationKind.ExportRegistry,
                Risk: OperationRisk.Info,
                Target: $@"{FormatHivePrefix(r.Hive)}\{r.SubKey}",
                Description: "Export registry subtree into encrypted snapshot index.",
                Classification: r.Classification,
                EstimatedBytes: 0,
                RequiresElevation: false,
                ManifestId: r.ManifestId,
                AppId: r.AppId));
        }

        if (powerPlans.Length > 0)
        {
            operations.Add(new PlannedOperation(
                Id: "export-power-plans",
                Kind: OperationKind.ExportPowerPlan,
                Risk: OperationRisk.Info,
                Target: "PowerPlans",
                Description: $"Capture {powerPlans.Length} Windows power plan definition(s).",
                Classification: DataClassification.Portable));
        }

        operations.Add(new PlannedOperation(
            Id: "write-bundle",
            Kind: OperationKind.WriteFile,
            Risk: OperationRisk.Low,
            Target: WindowsPathNormalizer.CombineContained(normalizedOutputDir, WshiftFormatConstants.DefaultBundleFileName),
            Description: "Write AES-256-GCM encrypted backup container.",
            EstimatedBytes: totalEstimatedBytes));

        operations.Add(new PlannedOperation(
            Id: "write-metadata",
            Kind: OperationKind.WriteFile,
            Risk: OperationRisk.Low,
            Target: WindowsPathNormalizer.CombineContained(normalizedOutputDir, WshiftFormatConstants.DefaultMetadataFileName),
            Description: "Write zero-PII bundle metadata sidecar."));

        operations.Add(new PlannedOperation(
            Id: "write-checksums",
            Kind: OperationKind.WriteFile,
            Risk: OperationRisk.Low,
            Target: WindowsPathNormalizer.CombineContained(normalizedOutputDir, WshiftFormatConstants.DefaultChecksumsFileName),
            Description: "Write SHA256SUMS.txt integrity manifest."));

        var requiresElevation = false;
        if (request.CreateTier2RestorePoint)
        {
            requiresElevation = true;
            operations.Add(new PlannedOperation(
                Id: "tier2-restore-point",
                Kind: OperationKind.CreateRestorePoint,
                Risk: OperationRisk.Medium,
                Target: "SystemRestore",
                Description: "Create Windows Tier 2 VSS System Restore Point.",
                RequiresElevation: true));
        }

        if (request.Tier2ImageHook is not null)
        {
            requiresElevation = true;
            operations.Add(new PlannedOperation(
                Id: "tier2-image-hook",
                Kind: OperationKind.InvokeSystemImageHook,
                Risk: OperationRisk.Medium,
                Target: request.Tier2ImageHook.TargetVolumeOrPath,
                Description: $"Invoke Tier 2 system image hook ({MapSafeTier2HookLabel(request.Tier2ImageHook.Kind)}).",
                RequiresElevation: true));
        }

        // DeterministicParameters MUST exclude PlanId, CreatedAtUtc, BundleId, and passphrase so tokens match across invocations.
        var deterministicParams = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["allowSystemDriveTarget"] = request.AllowSystemDriveTarget ? "true" : "false",
            ["chunkSizeBytes"] = request.ChunkSizeBytes.ToString(CultureInfo.InvariantCulture),
            ["createTier2RestorePoint"] = request.CreateTier2RestorePoint ? "true" : "false",
            ["kdfIterations"] = request.KdfParameters.Iterations.ToString(CultureInfo.InvariantCulture),
            ["kdfMemoryKiB"] = request.KdfParameters.MemoryKiB.ToString(CultureInfo.InvariantCulture),
            ["kdfParallelism"] = request.KdfParameters.Parallelism.ToString(CultureInfo.InvariantCulture),
            ["mode"] = request.Mode.ToString(),
            ["outputDirectory"] = normalizedOutputDir,
            ["tier2ImageHookKind"] = request.Tier2ImageHook?.Kind.ToString() ?? "none"
        };

        if (includeManifestFilter is not null)
        {
            deterministicParams["includeManifestIds"] = string.Join(
                ',',
                includeManifestFilter.OrderBy(static s => s, StringComparer.OrdinalIgnoreCase));
        }

        if (normalizedAdditionalPaths.Count > 0)
        {
            deterministicParams["additionalPersonalPaths"] = string.Join(
                '|',
                normalizedAdditionalPaths.Distinct(WindowsPathNormalizer.PathComparer).OrderBy(static s => s, StringComparer.OrdinalIgnoreCase));
        }

        if (request.Tier2ImageHook is not null)
        {
            deterministicParams["tier2ImageHookTarget"] = request.Tier2ImageHook.TargetVolumeOrPath;
            if (!string.IsNullOrEmpty(request.Tier2ImageHook.CustomCommand))
            {
                deterministicParams["tier2ImageHookCommand"] = request.Tier2ImageHook.CustomCommand;
            }

            if (request.Tier2ImageHook.Arguments.Count > 0)
            {
                deterministicParams["tier2ImageHookArguments"] = string.Join('\u001F', request.Tier2ImageHook.Arguments);
            }
        }

        var draftPlan = new DryRunPlan(
            PlanId: $"plan-{Guid.NewGuid():N}",
            Mode: WinShiftOperationMode.Backup,
            CreatedAtUtc: _platform.Clock.UtcNow,
            RequiresElevation: requiresElevation,
            TotalEstimatedBytes: totalEstimatedBytes,
            Operations: operations,
            Warnings: warnings,
            DpapiGuidance: sortedDpapiGuidance,
            DeterministicParameters: deterministicParams,
            SafetyGate: null,
            ConfirmationToken: string.Empty);

        var token = _confirmationTokenService.ComputeToken(draftPlan);
        var finalPlan = draftPlan with { ConfirmationToken = token.Value };

        return new CapturePlan(
            finalPlan,
            normalizedOutputDir,
            volume,
            volumeApproved,
            totalEstimatedBytes,
            dpapiCount,
            dpapiBytes,
            sortedFiles,
            sortedRegKeys,
            installedApps,
            services,
            powerPlans,
            scheduledTasks,
            startupEntries,
            dismXml,
            sortedDpapiGuidance);
    }

    private void CollectPathFiles(
        string targetPath,
        string normalizedOutputDir,
        string manifestId,
        string? appId,
        string ruleId,
        DataClassification classification,
        bool personalPathSanitize,
        IReadOnlyList<string> excludeGlobs,
        HashSet<string> dpapiTargetPaths,
        Dictionary<string, PlannedCaptureFile> destination,
        List<string> warnings)
    {
        if (!WindowsPathNormalizer.TryNormalize(targetPath, out var canonicalTarget, out _))
        {
            return;
        }

        var info = _platform.FileSystem.GetEntryInfo(canonicalTarget);
        if (info is null)
        {
            return;
        }

        if (info.IsSymlinkOrReparsePoint)
        {
            warnings.Add(_logRedactor.Redact($"Skipped symlink/reparse point '{canonicalTarget}'."));
            return;
        }

        if (!info.IsDirectory)
        {
            TryAddCapturedFile(
                canonicalTarget,
                canonicalTarget,
                info.SizeBytes,
                normalizedOutputDir,
                manifestId,
                appId,
                ruleId,
                classification,
                personalPathSanitize,
                excludeGlobs,
                dpapiTargetPaths,
                destination,
                warnings);
            return;
        }

        IReadOnlyList<string> files;
        try
        {
            files = _platform.FileSystem.EnumerateFiles(canonicalTarget, "*", recursive: true);
        }
        catch (DirectoryNotFoundException)
        {
            return;
        }
        catch (UnauthorizedAccessException ex)
        {
            warnings.Add(_logRedactor.Redact($"Access denied enumerating '{canonicalTarget}': {ex.Message}"));
            return;
        }

        foreach (var filePath in files)
        {
            var fileInfo = _platform.FileSystem.GetEntryInfo(filePath);
            if (fileInfo is null || fileInfo.IsDirectory)
            {
                continue;
            }

            if (fileInfo.IsSymlinkOrReparsePoint)
            {
                warnings.Add(_logRedactor.Redact($"Skipped symlink/reparse point '{filePath}'."));
                continue;
            }

            TryAddCapturedFile(
                filePath,
                canonicalTarget,
                fileInfo.SizeBytes,
                normalizedOutputDir,
                manifestId,
                appId,
                ruleId,
                classification,
                personalPathSanitize,
                excludeGlobs,
                dpapiTargetPaths,
                destination,
                warnings);
        }
    }

    private void TryAddCapturedFile(
        string filePath,
        string rootDir,
        long sizeBytes,
        string normalizedOutputDir,
        string manifestId,
        string? appId,
        string ruleId,
        DataClassification classification,
        bool personalPathSanitize,
        IReadOnlyList<string> excludeGlobs,
        HashSet<string> dpapiTargetPaths,
        Dictionary<string, PlannedCaptureFile> destination,
        List<string> warnings)
    {
        var canonical = WindowsPathNormalizer.Normalize(filePath);

        // Self-inclusion guard: never archive files residing inside the target backup output directory.
        if (WindowsPathNormalizer.IsUnderDirectory(canonical, normalizedOutputDir))
        {
            warnings.Add(_logRedactor.Redact($"Self-inclusion guard skipped file inside output directory: '{canonical}'."));
            return;
        }

        // Overlapping-rule DPAPI guard: never copy any file classified as DPAPI even if encompassed by a parent directory rule.
        if (IsProtectedDpapiPath(canonical, dpapiTargetPaths))
        {
            warnings.Add(_logRedactor.Redact($"DPAPI guard prevented raw copy of machine-bound file: '{canonical}'."));
            return;
        }

        if (excludeGlobs.Count > 0 && IsExcludedByGlob(canonical, rootDir, excludeGlobs))
        {
            return;
        }

        if (destination.ContainsKey(canonical))
        {
            return;
        }

        var archiveRelPath = MapWindowsPathToArchiveRelativePath(canonical);
        if (!SnapshotIndexSerializer.IsSafeArchiveRelativePath(archiveRelPath))
        {
            warnings.Add(_logRedactor.Redact($"Skipped file with unsafe archive relative path: '{canonical}'."));
            return;
        }

        destination[canonical] = new PlannedCaptureFile(
            canonical,
            archiveRelPath,
            sizeBytes,
            manifestId,
            appId,
            ruleId,
            classification,
            personalPathSanitize);
    }

    private static bool IsProtectedDpapiPath(string canonicalPath, HashSet<string> dpapiTargetPaths)
    {
        if (dpapiTargetPaths.Count == 0)
        {
            return false;
        }

        if (dpapiTargetPaths.Contains(canonicalPath))
        {
            return true;
        }

        foreach (var dpapiPath in dpapiTargetPaths)
        {
            if (WindowsPathNormalizer.IsUnderDirectory(canonicalPath, dpapiPath))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsExcludedByGlob(string canonicalFilePath, string rootDir, IReadOnlyList<string> excludeGlobs)
    {
        var relative = WindowsPathNormalizer.IsUnderDirectory(canonicalFilePath, rootDir)
            ? WindowsPathNormalizer.GetRelativePath(rootDir, canonicalFilePath)
            : string.Empty;
        var fileName = WindowsPathNormalizer.GetFileName(canonicalFilePath);

        for (var i = 0; i < excludeGlobs.Count; i++)
        {
            var pattern = excludeGlobs[i];
            if (string.IsNullOrWhiteSpace(pattern))
            {
                continue;
            }

            if (WindowsPathNormalizer.MatchesGlob(canonicalFilePath, pattern)
                || (!string.IsNullOrEmpty(relative) && WindowsPathNormalizer.MatchesGlob(relative, pattern))
                || (!pattern.Contains('\\', StringComparison.Ordinal)
                    && !pattern.Contains('/', StringComparison.Ordinal)
                    && !string.IsNullOrEmpty(fileName)
                    && WindowsPathNormalizer.MatchesGlob(fileName, pattern)))
            {
                return true;
            }
        }

        return false;
    }

    private static IReadOnlyList<string> CollectExcludeGlobs(
        Dictionary<string, ManifestDefinition> manifestsById,
        string manifestId,
        string ruleId)
    {
        if (!manifestsById.TryGetValue(manifestId, out var manifest))
        {
            return [];
        }

        var globs = new List<string>();
        if (manifest.BackupRules.ExcludeCaches.Count > 0)
        {
            globs.AddRange(manifest.BackupRules.ExcludeCaches);
        }

        foreach (var pathRule in manifest.Paths)
        {
            if (string.Equals(pathRule.Id, ruleId, StringComparison.OrdinalIgnoreCase) && pathRule.ExcludeGlobs.Count > 0)
            {
                globs.AddRange(pathRule.ExcludeGlobs);
            }
        }

        return globs;
    }

    private static bool ShouldIncludeManifestInMode(ManifestDefinition manifest, BackupKind mode) => mode switch
    {
        BackupKind.FullSnapshot => manifest.BackupRules.IncludeInSnapshot,
        BackupKind.PersonalClone => manifest.BackupRules.IncludeInPersonalClone,
        BackupKind.CombinedSnapshotAndClone => manifest.BackupRules.IncludeInSnapshot || manifest.BackupRules.IncludeInPersonalClone,
        _ => false
    };

    private static string MapWindowsPathToArchiveRelativePath(string canonicalWindowsPath)
    {
        var parsed = WindowsPathNormalizer.Parse(canonicalWindowsPath);
        return parsed.Kind == WindowsPathKind.Drive
            ? $"files/drives/{parsed.DriveLetter!.Value}/{string.Join('/', parsed.Segments)}"
            : $"files/unc/{parsed.UncServer}/{parsed.UncShare}/{string.Join('/', parsed.Segments)}";
    }

    private static bool TryParseRegistryTargetPath(string targetPath, out RegistryHive hive, out string subKey)
    {
        hive = default;
        subKey = string.Empty;
        if (string.IsNullOrWhiteSpace(targetPath))
        {
            return false;
        }

        var normalized = targetPath.Trim().Replace('/', '\\');
        var sep = normalized.IndexOf('\\');
        if (sep <= 0 || sep == normalized.Length - 1)
        {
            return false;
        }

        var prefix = normalized[..sep];
        subKey = normalized[(sep + 1)..].Trim('\\');
        if (string.IsNullOrWhiteSpace(subKey))
        {
            return false;
        }

        if (prefix.Equals("HKLM", StringComparison.OrdinalIgnoreCase) || prefix.Equals("HKEY_LOCAL_MACHINE", StringComparison.OrdinalIgnoreCase))
        {
            hive = RegistryHive.Hklm;
            return true;
        }

        if (prefix.Equals("HKCU", StringComparison.OrdinalIgnoreCase) || prefix.Equals("HKEY_CURRENT_USER", StringComparison.OrdinalIgnoreCase))
        {
            hive = RegistryHive.Hkcu;
            return true;
        }

        if (prefix.Equals("HKU", StringComparison.OrdinalIgnoreCase) || prefix.Equals("HKEY_USERS", StringComparison.OrdinalIgnoreCase))
        {
            hive = RegistryHive.Hku;
            return true;
        }

        if (prefix.Equals("HKCR", StringComparison.OrdinalIgnoreCase) || prefix.Equals("HKEY_CLASSES_ROOT", StringComparison.OrdinalIgnoreCase))
        {
            hive = RegistryHive.Hkcr;
            return true;
        }

        return false;
    }

    private static string FormatHivePrefix(RegistryHive hive) => hive switch
    {
        RegistryHive.Hklm => "HKLM",
        RegistryHive.Hkcu => "HKCU",
        RegistryHive.Hku => "HKU",
        RegistryHive.Hkcr => "HKCR",
        _ => hive.ToString()
    };

    private static string MapSafeTier2HookLabel(SystemImageHookKind kind) => kind switch
    {
        SystemImageHookKind.Wbadmin => "wbadmin",
        SystemImageHookKind.DismWim => "dism-wim",
        SystemImageHookKind.CustomCommand => "custom-hook",
        _ => "custom-hook"
    };

    private void RegisterPassphraseForRedaction(ReadOnlyMemory<byte> passphraseUtf8)
    {
        try
        {
            var text = SecurityUtilities.StrictUtf8NoBom.GetString(passphraseUtf8.Span);
            _logRedactor.RegisterSecret(text);
        }
        catch (DecoderFallbackException)
        {
            // Binary non-UTF8 passphrase cannot appear as UTF-8 text; still safe to continue.
        }
    }

    private void CleanupTempFiles(List<string> tempFiles)
    {
        foreach (var tempPath in tempFiles)
        {
            try
            {
                if (_platform.FileSystem.FileExists(tempPath))
                {
                    _platform.FileSystem.DeleteFile(tempPath);
                }
            }
            catch (IOException)
            {
                // Best-effort cleanup of temp sibling files.
            }
            catch (UnauthorizedAccessException)
            {
                // Best-effort cleanup of temp sibling files.
            }
        }
    }

    private sealed record PlannedCaptureFile(
        string SourcePath,
        string ArchiveRelativePath,
        long SizeBytes,
        string ManifestId,
        string? AppId,
        string RuleId,
        DataClassification Classification,
        bool PersonalPathSanitize);

    private sealed record PlannedRegistryKey(
        RegistryHive Hive,
        string SubKey,
        string ManifestId,
        string? AppId,
        DataClassification Classification);

    private sealed record CapturePlan(
        DryRunPlan Plan,
        string NormalizedOutputDirectory,
        VolumeInfo Volume,
        bool VolumeApproved,
        long EstimatedPayloadBytes,
        int DpapiCount,
        long DpapiBytes,
        IReadOnlyList<PlannedCaptureFile> Files,
        IReadOnlyList<PlannedRegistryKey> RegistryKeys,
        IReadOnlyList<DetectedApp> InstalledApps,
        IReadOnlyList<ServiceStateInfo> Services,
        IReadOnlyList<PowerPlanInfo> PowerPlans,
        IReadOnlyList<ScheduledTaskInfo> ScheduledTasks,
        IReadOnlyList<StartupEntryInfo> StartupEntries,
        string? DismDefaultAssociationsXml,
        IReadOnlyList<DpapiGuidanceItem> DpapiGuidance);

    private sealed class RegistryKeyComparer : IEqualityComparer<(RegistryHive Hive, string SubKey)>
    {
        public bool Equals((RegistryHive Hive, string SubKey) x, (RegistryHive Hive, string SubKey) y) =>
            x.Hive == y.Hive && string.Equals(x.SubKey, y.SubKey, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((RegistryHive Hive, string SubKey) obj) =>
            HashCode.Combine(obj.Hive, StringComparer.OrdinalIgnoreCase.GetHashCode(obj.SubKey));
    }
}
