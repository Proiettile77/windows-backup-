using System.Text.Json.Serialization;

namespace WinShift.Core.Abstractions.Models;

public enum SafetyGateViolationCode
{
    BackupDirectoryMissing,
    MissingBundleFile,
    MissingMetadataFile,
    MissingChecksumsFile,
    SystemDriveTargetForbidden,
    MissingRevertSnapshotCapability,
    MissingPersonalCloneCapability,
    BundleChecksumMismatch,
    MetadataChecksumMismatch,
    InvalidMetadataFormat,
    HeaderTamperedOrInvalid
}

public sealed record SafetyGateViolation(
    SafetyGateViolationCode Code,
    string Message,
    string? Detail = null);

public sealed record SafetyGateResult
{
    private readonly bool _passedRequested;
    private readonly string _backupDirectory = string.Empty;
    private readonly IReadOnlyList<SafetyGateViolation> _violations = [];

    [JsonConstructor]
    public SafetyGateResult(
        bool passed = false,
        string backupDirectory = "",
        VolumeInfo? volume = null,
        BundleMetadata? metadata = null,
        IReadOnlyList<SafetyGateViolation>? violations = null)
    {
        _backupDirectory = backupDirectory ?? string.Empty;
        Volume = volume;
        Metadata = metadata;
        _violations = SnapshotViolations(violations);
        _passedRequested = passed && IsStructurallyEligible();
    }

    private SafetyGateResult(SafetyGateResult original)
    {
        _backupDirectory = original._backupDirectory;
        Volume = original.Volume;
        Metadata = original.Metadata;
        _violations = original._violations;
        _passedRequested = original.Passed;
    }

    public bool Passed
    {
        get => _passedRequested && IsStructurallyEligible();
        init => _passedRequested = value;
    }

    public string BackupDirectory
    {
        get => _backupDirectory;
        init => _backupDirectory = value ?? string.Empty;
    }

    public VolumeInfo? Volume { get; init; }

    public BundleMetadata? Metadata { get; init; }

    public IReadOnlyList<SafetyGateViolation> Violations
    {
        get => _violations;
        init => _violations = SnapshotViolations(value);
    }

    public bool Equals(SafetyGateResult? other)
    {
        if (ReferenceEquals(this, other))
        {
            return true;
        }

        if (other is null)
        {
            return false;
        }

        return Passed == other.Passed
            && string.Equals(_backupDirectory, other._backupDirectory, StringComparison.Ordinal)
            && EqualityComparer<VolumeInfo?>.Default.Equals(Volume, other.Volume)
            && EqualityComparer<BundleMetadata?>.Default.Equals(Metadata, other.Metadata)
            && _violations.SequenceEqual(other._violations);
    }

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Passed);
        hash.Add(StringComparer.Ordinal.GetHashCode(_backupDirectory));
        hash.Add(Volume);
        hash.Add(Metadata);
        hash.Add(_violations.Count);
        for (var i = 0; i < _violations.Count; i++)
        {
            hash.Add(_violations[i]);
        }

        return hash.ToHashCode();
    }

    private static IReadOnlyList<SafetyGateViolation> SnapshotViolations(IReadOnlyList<SafetyGateViolation>? violations) =>
        violations is null or { Count: 0 } ? [] : [.. violations];

    private bool IsStructurallyEligible()
    {
        return _violations.Count == 0
            && !string.IsNullOrWhiteSpace(_backupDirectory)
            && Volume is { IsApprovedResaleBackupTarget: true }
            && Volume.Kind is VolumeKind.SecondaryFixed or VolumeKind.ExternalRemovable or VolumeKind.NetworkNas
            && Metadata?.Capabilities is { RevertSnapshot: true, PersonalClone: true };
    }
}

public enum OperationRisk
{
    Info,
    Low,
    Medium,
    High,
    Destructive
}

public enum OperationKind
{
    ReadFile,
    WriteFile,
    DeleteFile,
    DeleteDirectory,
    ScrubFile,
    ExportRegistry,
    WriteRegistry,
    DeleteRegistry,
    InjectDefaultHive,
    ScrubRegistry,
    InstallApp,
    UninstallApp,
    ResetApp,
    ConfigureService,
    DeleteService,
    RemoveAppx,
    ExportPowerPlan,
    ImportPowerPlan,
    ImportDismAssociations,
    CreateLocalAdmin,
    DeleteUserProfile,
    ScheduleDeferredHandover,
    UnlinkCloudAccount,
    PurgeCredentials,
    PurgeWifiAndBluetooth,
    ClearSystemArtifacts,
    CreateRestorePoint,
    InvokeSystemImageHook,
    RunSsdTrim,
    RunFreeSpaceWipe,
    PurgeLocalVssShadows,
    SkipDpapiWithGuidance,
    RunPrivacyAudit
}

public sealed record PlannedOperation(
    string Id,
    OperationKind Kind,
    OperationRisk Risk,
    string Target,
    string Description,
    DataClassification? Classification = null,
    long EstimatedBytes = 0,
    bool RequiresElevation = false,
    string? ManifestId = null,
    string? AppId = null);

public sealed record ConfirmationToken(
    string Value,
    string CanonicalPayloadHash,
    DateTimeOffset ComputedAtUtc);

public sealed record DryRunPlan(
    string PlanId,
    WinShiftOperationMode Mode,
    DateTimeOffset CreatedAtUtc,
    bool RequiresElevation,
    long TotalEstimatedBytes,
    IReadOnlyList<PlannedOperation> Operations,
    IReadOnlyList<string> Warnings,
    IReadOnlyList<DpapiGuidanceItem> DpapiGuidance,
    IReadOnlyDictionary<string, string> DeterministicParameters,
    SafetyGateResult? SafetyGate,
    string ConfirmationToken);
