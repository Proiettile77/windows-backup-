namespace WinShift.Core.Abstractions.Models;

public enum AppInstallSource
{
    WinGet,
    RegistryUninstall64,
    RegistryUninstall32,
    MicrosoftStore,
    Portable,
    ManifestDetected
}

public enum ScannedItemKind
{
    File,
    Directory,
    RegistryKey,
    Service,
    PowerPlan,
    ScheduledTask,
    StartupEntry,
    DefaultAssociations
}

public sealed record DetectedApp(
    string Id,
    string Name,
    string? Version,
    string? Publisher,
    AppInstallSource Source,
    string? WingetId = null,
    string? PackageFamilyName = null,
    string? InstallLocation = null,
    string? UninstallCommand = null,
    string? QuietUninstallCommand = null,
    string? ManifestId = null,
    string? ManifestAppId = null,
    ResalePolicyChoice RecommendedResaleAction = ResalePolicyChoice.KeepClean,
    bool ContainsPersonalData = true,
    bool ContainsDpapiSecrets = false,
    bool AllowKeepIntactWithoutWarning = false);

public sealed record ScannedItem(
    string Id,
    string ManifestId,
    string? AppId,
    string RuleId,
    ScannedItemKind Kind,
    string TargetPath,
    DataClassification Classification,
    long EstimatedBytes,
    bool Exists,
    bool ContainsSecretsRisk,
    bool PersonalPathSanitize,
    ManifestBackupAction EffectiveBackupAction,
    ManifestMigrateAction EffectiveMigrateAction,
    string EffectiveSanitizeAction,
    string? DpapiGuidance = null);

public sealed record ClassificationSummary(
    int PortableCount,
    long PortableBytes,
    int DpapiCount,
    long DpapiBytes,
    int PersonalCount,
    long PersonalBytes);

public sealed record ScanRequest
{
    public ScanRequest(
        string? manifestsDirectory = null,
        IReadOnlyList<string>? additionalManifestDirectories = null,
        bool includeAppInventory = true,
        bool includeSystemState = true)
    {
        ManifestsDirectory = manifestsDirectory;
        AdditionalManifestDirectories = additionalManifestDirectories ?? [];
        IncludeAppInventory = includeAppInventory;
        IncludeSystemState = includeSystemState;
    }

    public string? ManifestsDirectory { get; init; }
    public IReadOnlyList<string> AdditionalManifestDirectories { get; init; }
    public bool IncludeAppInventory { get; init; }
    public bool IncludeSystemState { get; init; }
}

public sealed record ScanResult(
    DateTimeOffset ScannedAtUtc,
    string MachineName,
    string CurrentUser,
    bool IsElevated,
    IReadOnlyList<ManifestDefinition> LoadedManifests,
    IReadOnlyList<string> DetectedManifestIds,
    IReadOnlyList<DetectedApp> DetectedApps,
    IReadOnlyList<ScannedItem> Items,
    IReadOnlyList<DpapiGuidanceItem> DpapiNotices,
    ClassificationSummary Summary,
    IReadOnlyList<string> Warnings);
