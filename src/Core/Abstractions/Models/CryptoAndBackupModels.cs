namespace WinShift.Core.Abstractions.Models;

/// <summary>
/// Binary framing and security DoS-bound constants for the encrypted <c>.wshift</c> v1 container.
/// </summary>
public static class WshiftFormatConstants
{
    public static ReadOnlySpan<byte> MagicBytes => "WSHFT\0\u0001\0"u8;

    public const int FixedHeaderSizeBytes = 68;
    public const ushort FormatVersion = 1;
    public const byte KdfArgon2id = 0x01;
    public const byte CipherAes256GcmChunked = 0x01;
    public const int SaltLengthBytes = 32;
    public const int NoncePrefixLengthBytes = 4;
    public const int NonceLengthBytes = 12;
    public const int GcmTagLengthBytes = 16;
    public const uint MinArgon2MemoryKiB = 19456;
    public const uint MaxArgon2MemoryKiB = 1048576;
    public const uint MinArgon2Iterations = 2;
    public const uint MaxArgon2Iterations = 64;
    public const uint MinArgon2Parallelism = 1;
    public const uint MaxArgon2Parallelism = 16;
    public const uint MinChunkSizeBytes = 4096;
    public const uint MaxChunkSizeBytes = 16777216;
    public const uint DefaultChunkSizeBytes = 65536;
    public const uint MaxPublicMetadataBytes = 65536;
    public const string HkdfAeadKeyInfo = "winshift-v1-aead-key";
    public const string DefaultBundleFileName = "bundle.wshift";
    public const string DefaultMetadataFileName = "bundle-meta.json";
    public const string DefaultChecksumsFileName = "SHA256SUMS.txt";
}

public readonly record struct Argon2Parameters(uint MemoryKiB, uint Iterations, uint Parallelism)
{
    /// <summary>RFC 9106 / OWASP offline vault default: 64 MiB, 3 iterations, 4 lanes.</summary>
    public static Argon2Parameters Standard => new(65536, 3, 4);

    /// <summary>Hardened paranoid preset: 256 MiB, 4 iterations, 4 lanes.</summary>
    public static Argon2Parameters Paranoid => new(262144, 4, 4);

    /// <summary>OWASP minimum compliant preset: 19 MiB, 2 iterations, 1 lane (safe for fast tests).</summary>
    public static Argon2Parameters MinimumCompliant => new(19456, 2, 1);

    /// <summary>
    /// Validates RFC 9106 invariant (<c>m &gt;= 8 * p</c>) and DoS safety bounds.
    /// </summary>
    public bool IsWithinSafeBounds()
    {
        return MemoryKiB >= WshiftFormatConstants.MinArgon2MemoryKiB
            && MemoryKiB <= WshiftFormatConstants.MaxArgon2MemoryKiB
            && Iterations >= WshiftFormatConstants.MinArgon2Iterations
            && Iterations <= WshiftFormatConstants.MaxArgon2Iterations
            && Parallelism >= WshiftFormatConstants.MinArgon2Parallelism
            && Parallelism <= WshiftFormatConstants.MaxArgon2Parallelism
            && MemoryKiB >= 8UL * Parallelism;
    }
}

public sealed record WshiftHeader(
    ushort FormatVersion,
    byte KdfId,
    byte CipherId,
    uint Argon2MemoryKiB,
    uint Argon2Iterations,
    uint Argon2Parallelism,
    uint ChunkSizeBytes,
    ReadOnlyMemory<byte> Salt,
    ReadOnlyMemory<byte> NoncePrefix,
    string PublicMetadataJson,
    ReadOnlyMemory<byte> RawHeaderBytes);

public sealed record BundleCapabilities(
    bool RevertSnapshot,
    bool PersonalClone);

/// <summary>
/// Plaintext <c>bundle-meta.json</c> contract.
/// MUST NEVER contain PII, usernames, emails, host paths, or secret material.
/// </summary>
public sealed record BundleMetadata(
    int FormatVersion,
    string BundleId,
    DateTimeOffset CreatedAtUtc,
    BackupKind Mode,
    BundleCapabilities Capabilities,
    string ArchiveFileName,
    string ArchiveSha256,
    long ArchiveSizeBytes,
    string Cipher,
    string Kdf,
    uint KdfMemoryKiB,
    uint KdfIterations,
    uint KdfParallelism,
    ClassificationSummary ClassificationCounts,
    bool IncludesTier2RestorePoint = false,
    string? Tier2HookLabel = null);

public sealed record ChecksumEntry(
    string FileName,
    string Sha256Hex);

public sealed record SnapshotIndexEntry(
    string EntryId,
    string ManifestId,
    string? AppId,
    string RuleId,
    ScannedItemKind Kind,
    string LogicalPath,
    string ArchiveRelativePath,
    DataClassification Classification,
    long SizeBytes,
    string Sha256Hex,
    bool PersonalPathSanitize);

/// <summary>
/// Sensitive snapshot index stored EXCLUSIVELY inside the encrypted <c>bundle.wshift</c> archive.
/// </summary>
public sealed record SnapshotIndex(
    string SchemaVersion,
    string BundleId,
    DateTimeOffset CreatedAtUtc,
    BackupKind Mode,
    string SourceMachineName,
    string SourceOsVersion,
    string SourceUserName,
    string? SourceUserSid,
    string SourceUserProfilePath,
    IReadOnlyList<SnapshotIndexEntry> Entries,
    IReadOnlyList<RegistryKeySnapshot> RegistrySnapshots,
    IReadOnlyList<DetectedApp> InstalledApps,
    IReadOnlyList<ServiceStateInfo> Services,
    IReadOnlyList<PowerPlanInfo> PowerPlans,
    IReadOnlyList<ScheduledTaskInfo> ScheduledTasks,
    IReadOnlyList<StartupEntryInfo> StartupEntries,
    string? DismDefaultAssociationsXml,
    IReadOnlyList<DpapiGuidanceItem> DpapiItems);

public sealed record BackupRequest
{
    public BackupRequest(
        string outputDirectory,
        BackupKind mode = BackupKind.CombinedSnapshotAndClone,
        string? manifestsDirectory = null,
        IReadOnlyList<string>? additionalManifestDirectories = null,
        IReadOnlyList<string>? includeManifestIds = null,
        IReadOnlyList<string>? additionalPersonalPaths = null,
        Argon2Parameters? kdfParameters = null,
        uint chunkSizeBytes = WshiftFormatConstants.DefaultChunkSizeBytes,
        bool createTier2RestorePoint = false,
        SystemImageHookSpec? tier2ImageHook = null,
        bool allowSystemDriveTarget = false)
    {
        OutputDirectory = outputDirectory;
        Mode = mode;
        ManifestsDirectory = manifestsDirectory;
        AdditionalManifestDirectories = additionalManifestDirectories ?? [];
        IncludeManifestIds = includeManifestIds ?? [];
        AdditionalPersonalPaths = additionalPersonalPaths ?? [];
        KdfParameters = kdfParameters ?? Argon2Parameters.Standard;
        ChunkSizeBytes = chunkSizeBytes;
        CreateTier2RestorePoint = createTier2RestorePoint;
        Tier2ImageHook = tier2ImageHook;
        AllowSystemDriveTarget = allowSystemDriveTarget;
    }

    public string OutputDirectory { get; init; }
    public BackupKind Mode { get; init; }
    public string? ManifestsDirectory { get; init; }
    public IReadOnlyList<string> AdditionalManifestDirectories { get; init; }
    public IReadOnlyList<string> IncludeManifestIds { get; init; }
    public IReadOnlyList<string> AdditionalPersonalPaths { get; init; }
    public Argon2Parameters KdfParameters { get; init; }
    public uint ChunkSizeBytes { get; init; }
    public bool CreateTier2RestorePoint { get; init; }
    public SystemImageHookSpec? Tier2ImageHook { get; init; }
    public bool AllowSystemDriveTarget { get; init; }
}

public sealed record BackupResult(
    bool Succeeded,
    WinShiftExitCode ExitCode,
    bool WasDryRun,
    DryRunPlan Plan,
    string? OutputDirectory = null,
    string? BundleFilePath = null,
    string? MetadataFilePath = null,
    string? ChecksumsFilePath = null,
    BundleMetadata? Metadata = null,
    RestorePointInfo? RestorePoint = null,
    string? RecoveryGuidePath = null,
    IReadOnlyList<string>? Warnings = null,
    string? ErrorMessage = null);

public sealed record VerifyRequest(
    string BundleDirectory,
    bool DeepDecryptVerify = false,
    bool CheckResaleGateEligibility = true);

public sealed record VerifyResult(
    bool IsValid,
    WinShiftExitCode ExitCode,
    string BundleDirectory,
    bool ChecksumsValid,
    bool HeaderValid,
    bool? DeepDecryptValid,
    bool? InnerFileHashesValid,
    int VerifiedInnerEntryCount,
    BundleMetadata? Metadata,
    SafetyGateResult? ResaleGateStatus,
    IReadOnlyList<string> Errors,
    IReadOnlyList<string> Warnings);
