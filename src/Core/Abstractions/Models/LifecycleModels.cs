namespace WinShift.Core.Abstractions.Models;

public enum ResalePolicyChoice
{
    KeepClean,
    UninstallCompletely,
    KeepIntact
}

public sealed record ResaleAppDecision(
    string AppId,
    string AppName,
    ResalePolicyChoice Policy,
    bool ConfirmedNoPersonalData = false);

public sealed record DpapiGuidanceItem(
    string ManifestId,
    string? AppId,
    string ItemId,
    string TargetPath,
    string Reason,
    string RecommendedAction);

public sealed record MigrationRequest
{
    public MigrationRequest(
        string bundleDirectory,
        string? manifestsDirectory = null,
        IReadOnlyList<string>? additionalManifestDirectories = null,
        IReadOnlyList<string>? includeManifestIds = null,
        bool restoreRegistry = true,
        bool restoreFiles = true,
        bool installAppsViaWinget = true,
        bool restoreServicesAndPowerPlans = true,
        bool restoreDefaultAssociations = true,
        bool allowPartialFailure = false)
    {
        BundleDirectory = bundleDirectory;
        ManifestsDirectory = manifestsDirectory;
        AdditionalManifestDirectories = additionalManifestDirectories ?? [];
        IncludeManifestIds = includeManifestIds ?? [];
        RestoreRegistry = restoreRegistry;
        RestoreFiles = restoreFiles;
        InstallAppsViaWinget = installAppsViaWinget;
        RestoreServicesAndPowerPlans = restoreServicesAndPowerPlans;
        RestoreDefaultAssociations = restoreDefaultAssociations;
        AllowPartialFailure = allowPartialFailure;
    }

    public string BundleDirectory { get; init; }
    public string? ManifestsDirectory { get; init; }
    public IReadOnlyList<string> AdditionalManifestDirectories { get; init; }
    public IReadOnlyList<string> IncludeManifestIds { get; init; }
    public bool RestoreRegistry { get; init; }
    public bool RestoreFiles { get; init; }
    public bool InstallAppsViaWinget { get; init; }
    public bool RestoreServicesAndPowerPlans { get; init; }
    public bool RestoreDefaultAssociations { get; init; }
    public bool AllowPartialFailure { get; init; }
}

public sealed record MigrationPlan(
    DryRunPlan Plan,
    string BundleId,
    string SourceMachineName,
    string SourceOsVersion,
    IReadOnlyList<string> PortableItemsToRestore,
    IReadOnlyList<string> PersonalItemsToRestore,
    IReadOnlyList<DpapiGuidanceItem> DpapiExclusions,
    IReadOnlyList<DetectedApp> AppsToInstall,
    IReadOnlyList<string> CrossMachineWarnings);

public sealed record MigrationResult(
    bool Succeeded,
    WinShiftExitCode ExitCode,
    bool WasDryRun,
    MigrationPlan Plan,
    int FilesRestoredCount,
    int RegistryKeysRestoredCount,
    int AppsInstalledCount,
    IReadOnlyList<DpapiGuidanceItem> DpapiGuidanceChecklist,
    IReadOnlyList<string> Warnings,
    string? ErrorMessage = null);

public sealed record ResaleRequest
{
    public ResaleRequest(
        string verifiedBackupDirectory,
        string newAdminUsername = "Owner",
        string? sellerUsername = null,
        IReadOnlyList<string>? sellerEmails = null,
        IReadOnlyList<string>? customIdentifiers = null,
        IReadOnlyList<string>? customForbiddenPaths = null,
        string? manifestsDirectory = null,
        IReadOnlyList<string>? additionalManifestDirectories = null,
        IReadOnlyList<ResaleAppDecision>? appDecisions = null,
        bool preserveHkcuTweaksInDefaultProfile = true,
        bool preserveDefaultAssociationsViaDism = true,
        bool preserveWindhawkClean = true,
        bool enableSsdTrim = true,
        bool enableFreeSpaceWipeCipherW = false,
        bool acknowledgeCipherWSsdWearWarning = false,
        bool purgeLocalVssShadows = false,
        bool acknowledgeLocalVssPurge = false,
        bool runPostSanitizeAudit = true,
        string? auditOutputDirectory = null)
    {
        VerifiedBackupDirectory = verifiedBackupDirectory;
        NewAdminUsername = newAdminUsername;
        SellerUsername = sellerUsername;
        SellerEmails = sellerEmails ?? [];
        CustomIdentifiers = customIdentifiers ?? [];
        CustomForbiddenPaths = customForbiddenPaths ?? [];
        ManifestsDirectory = manifestsDirectory;
        AdditionalManifestDirectories = additionalManifestDirectories ?? [];
        AppDecisions = appDecisions ?? [];
        PreserveHkcuTweaksInDefaultProfile = preserveHkcuTweaksInDefaultProfile;
        PreserveDefaultAssociationsViaDism = preserveDefaultAssociationsViaDism;
        PreserveWindhawkClean = preserveWindhawkClean;
        EnableSsdTrim = enableSsdTrim;
        EnableFreeSpaceWipeCipherW = enableFreeSpaceWipeCipherW;
        AcknowledgeCipherWSsdWearWarning = acknowledgeCipherWSsdWearWarning;
        PurgeLocalVssShadows = purgeLocalVssShadows;
        AcknowledgeLocalVssPurge = acknowledgeLocalVssPurge;
        RunPostSanitizeAudit = runPostSanitizeAudit;
        AuditOutputDirectory = auditOutputDirectory;
    }

    public string VerifiedBackupDirectory { get; init; }
    public string NewAdminUsername { get; init; }
    public string? SellerUsername { get; init; }
    public IReadOnlyList<string> SellerEmails { get; init; }
    public IReadOnlyList<string> CustomIdentifiers { get; init; }
    public IReadOnlyList<string> CustomForbiddenPaths { get; init; }
    public string? ManifestsDirectory { get; init; }
    public IReadOnlyList<string> AdditionalManifestDirectories { get; init; }
    public IReadOnlyList<ResaleAppDecision> AppDecisions { get; init; }
    public bool PreserveHkcuTweaksInDefaultProfile { get; init; }
    public bool PreserveDefaultAssociationsViaDism { get; init; }
    public bool PreserveWindhawkClean { get; init; }
    public bool EnableSsdTrim { get; init; }
    public bool EnableFreeSpaceWipeCipherW { get; init; }
    public bool AcknowledgeCipherWSsdWearWarning { get; init; }
    public bool PurgeLocalVssShadows { get; init; }
    public bool AcknowledgeLocalVssPurge { get; init; }
    public bool RunPostSanitizeAudit { get; init; }
    public string? AuditOutputDirectory { get; init; }
}

public sealed record DeferredHandoverSpec
{
    [System.Text.Json.Serialization.JsonConstructor]
    public DeferredHandoverSpec()
        : this(string.Empty, string.Empty, string.Empty, "Owner")
    {
    }

    public DeferredHandoverSpec(
        string sellerUsername,
        string sellerSid,
        string sellerProfilePath,
        string newAdminUsername,
        string? auditOutputDirectory = null,
        IReadOnlyList<string>? sellerEmails = null,
        IReadOnlyList<string>? customIdentifiers = null,
        IReadOnlyList<string>? customForbiddenPaths = null,
        bool enableSsdTrim = true,
        bool enableFreeSpaceWipeCipherW = false,
        bool purgeLocalVssShadows = false,
        DateTimeOffset? scheduledAtUtc = null)
    {
        SellerUsername = sellerUsername;
        SellerSid = sellerSid;
        SellerProfilePath = sellerProfilePath;
        NewAdminUsername = newAdminUsername;
        AuditOutputDirectory = auditOutputDirectory;
        SellerEmails = sellerEmails ?? [];
        CustomIdentifiers = customIdentifiers ?? [];
        CustomForbiddenPaths = customForbiddenPaths ?? [];
        EnableSsdTrim = enableSsdTrim;
        EnableFreeSpaceWipeCipherW = enableFreeSpaceWipeCipherW;
        PurgeLocalVssShadows = purgeLocalVssShadows;
        ScheduledAtUtc = scheduledAtUtc ?? DateTimeOffset.UtcNow;
    }

    public string SellerUsername { get; init; }
    public string SellerSid { get; init; }
    public string SellerProfilePath { get; init; }
    public string NewAdminUsername { get; init; }
    public string? AuditOutputDirectory { get; init; }
    public IReadOnlyList<string> SellerEmails { get; init; }
    public IReadOnlyList<string> CustomIdentifiers { get; init; }
    public IReadOnlyList<string> CustomForbiddenPaths { get; init; }
    public bool EnableSsdTrim { get; init; }
    public bool EnableFreeSpaceWipeCipherW { get; init; }
    public bool PurgeLocalVssShadows { get; init; }
    public DateTimeOffset ScheduledAtUtc { get; init; }
}

public sealed record ResalePlan(
    DryRunPlan Plan,
    SafetyGateResult SafetyGate,
    string NewAdminUsername,
    string SellerUsername,
    IReadOnlyList<ResaleAppDecision> AppDecisions,
    bool RequiresDeferredPhase2,
    bool HasBitLockerWarning,
    int LocalVssShadowCount,
    bool RequiresKeepIntactConfirmation,
    bool RequiresCipherWWearAcknowledgement,
    IReadOnlyList<string> BlockingErrors);

public sealed record DefaultHiveInjectionReport(
    bool Succeeded,
    string HiveFilePath,
    int KeysInjected,
    int ValuesInjected,
    int ValuesSkippedForPersonalPaths,
    int ValuesNormalizedToUserProfile,
    bool DismAssociationsImported,
    bool HiveCleanlyUnloaded,
    IReadOnlyList<string> Warnings);

public sealed record WindhawkSanitizeReport(
    bool WasPresent,
    bool Succeeded,
    bool ServiceRestarted,
    int RegistryValuesScrubbed,
    int FilesScrubbed,
    IReadOnlyList<string> ScrubbedItems,
    IReadOnlyList<string> Warnings);

public sealed record ResaleResult(
    bool Succeeded,
    WinShiftExitCode ExitCode,
    bool WasDryRun,
    ResalePlan Plan,
    bool Phase1Completed,
    bool Phase2Completed,
    bool Phase2Deferred,
    DeferredHandoverSpec? DeferredHandover = null,
    string? CreatedAdminUsername = null,
    DefaultHiveInjectionReport? DefaultHiveReport = null,
    WindhawkSanitizeReport? WindhawkReport = null,
    AuditReport? AuditReport = null,
    AuditReportOutput? AuditReportOutput = null,
    IReadOnlyList<string>? Warnings = null,
    string? ErrorMessage = null);

public sealed record RevertSelection
{
    public RevertSelection(
        bool restoreAll = true,
        bool restoreRegistry = true,
        bool restoreFiles = true,
        bool restoreServices = true,
        bool restorePowerPlans = true,
        bool restoreScheduledTasks = true,
        bool restoreDefaultAssociations = true,
        bool restoreApps = true,
        IReadOnlyList<string>? manifestIds = null)
    {
        RestoreAll = restoreAll;
        RestoreRegistry = restoreRegistry;
        RestoreFiles = restoreFiles;
        RestoreServices = restoreServices;
        RestorePowerPlans = restorePowerPlans;
        RestoreScheduledTasks = restoreScheduledTasks;
        RestoreDefaultAssociations = restoreDefaultAssociations;
        RestoreApps = restoreApps;
        ManifestIds = manifestIds ?? [];
    }

    public bool RestoreAll { get; init; }
    public bool RestoreRegistry { get; init; }
    public bool RestoreFiles { get; init; }
    public bool RestoreServices { get; init; }
    public bool RestorePowerPlans { get; init; }
    public bool RestoreScheduledTasks { get; init; }
    public bool RestoreDefaultAssociations { get; init; }
    public bool RestoreApps { get; init; }
    public IReadOnlyList<string> ManifestIds { get; init; }
}

public sealed record RevertRequest(
    string SnapshotDirectory,
    RevertSelection? Selection = null,
    bool IncludeTier2Guidance = true,
    SystemImageHookSpec? Tier2RecoveryHook = null);

public sealed record RevertPlan(
    DryRunPlan Plan,
    string BundleId,
    DateTimeOffset SnapshotCreatedAtUtc,
    RevertSelection Selection,
    IReadOnlyList<string> TargetComponents,
    IReadOnlyList<string> Tier2Notes);

public sealed record RevertResult(
    bool Succeeded,
    WinShiftExitCode ExitCode,
    bool WasDryRun,
    RevertPlan Plan,
    int FilesRestoredCount,
    int RegistryKeysRestoredCount,
    int ServicesRestoredCount,
    int PowerPlansRestoredCount,
    int ScheduledTasksRestoredCount,
    int AppsRestoredCount,
    string? RecoveryGuidePath = null,
    IReadOnlyList<string>? Warnings = null,
    string? ErrorMessage = null);
