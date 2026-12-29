namespace WinShift.Core.Abstractions.Models;

public enum DataClassification
{
    Portable,
    Dpapi,
    Personal
}

public static class DataClassificationExtensions
{
    public static string ToSchemaToken(this DataClassification classification) => classification switch
    {
        DataClassification.Portable => "portable",
        DataClassification.Dpapi => "dpapi",
        DataClassification.Personal => "personal",
        _ => throw new ArgumentOutOfRangeException(nameof(classification), classification, "Unknown data classification.")
    };

    public static string ToDisplayLabel(this DataClassification classification) => classification switch
    {
        DataClassification.Portable => "portable",
        DataClassification.Dpapi => "machine-bound-dpapi",
        DataClassification.Personal => "personal-sensitive",
        _ => throw new ArgumentOutOfRangeException(nameof(classification), classification, "Unknown data classification.")
    };
}

public enum ManifestCategory
{
    System,
    Customization,
    AiEcosystem,
    Browser,
    GamingComms,
    DevTools,
    Custom
}

public enum ManifestPathKind
{
    File,
    Directory,
    Glob
}

public enum ManifestBackupAction
{
    Include,
    Exclude
}

public enum ManifestMigrateAction
{
    Copy,
    SkipDpapiWithGuidance,
    Exclude
}

public enum ManifestPathSanitizeAction
{
    Delete,
    PreserveClean,
    PreserveIntact,
    ScrubPersonalPaths
}

public enum ManifestRegistrySanitizeAction
{
    Delete,
    PreserveClean,
    PreserveIntact,
    ScrubPersonalPaths,
    InjectToDefaultHive
}

public enum RegistryInheritTarget
{
    DefaultNtuser,
    DefaultUsrClassOrRunOnce
}

public enum ManifestServiceSanitizeAction
{
    PreserveIntact,
    StopAndDeleteOnUninstall,
    ResetToDefault
}

public enum ManifestTaskSanitizeAction
{
    PreserveIntact,
    PruneUserOwned,
    Delete
}

public enum ManifestStartupSanitizeAction
{
    PreserveIntact,
    PruneUninstalledAndUserPaths,
    Delete
}

public sealed record ManifestDetectRule
{
    public ManifestDetectRule(
        bool alwaysPresent = false,
        IReadOnlyList<string>? paths = null,
        IReadOnlyList<string>? registryKeys = null,
        IReadOnlyList<string>? wingetIds = null,
        IReadOnlyList<string>? appxPackages = null,
        IReadOnlyList<string>? services = null)
    {
        AlwaysPresent = alwaysPresent;
        Paths = paths ?? [];
        RegistryKeys = registryKeys ?? [];
        WingetIds = wingetIds ?? [];
        AppxPackages = appxPackages ?? [];
        Services = services ?? [];
    }

    public bool AlwaysPresent { get; init; }
    public IReadOnlyList<string> Paths { get; init; }
    public IReadOnlyList<string> RegistryKeys { get; init; }
    public IReadOnlyList<string> WingetIds { get; init; }
    public IReadOnlyList<string> AppxPackages { get; init; }
    public IReadOnlyList<string> Services { get; init; }
}

public sealed record ManifestPathRule
{
    public ManifestPathRule(
        string id,
        string path,
        ManifestPathKind kind,
        string? appId = null,
        string? description = null,
        DataClassification? classification = null,
        IReadOnlyList<string>? excludeGlobs = null,
        bool optional = true,
        bool containsSecretsRisk = false,
        bool personalPathSanitize = false,
        ManifestBackupAction? backupAction = null,
        ManifestMigrateAction? migrateAction = null,
        ManifestPathSanitizeAction? sanitizeAction = null,
        string? dpapiGuidance = null)
    {
        Id = id;
        Path = path;
        Kind = kind;
        AppId = appId;
        Description = description;
        Classification = classification;
        ExcludeGlobs = excludeGlobs ?? [];
        Optional = optional;
        ContainsSecretsRisk = containsSecretsRisk;
        PersonalPathSanitize = personalPathSanitize;
        BackupAction = backupAction;
        MigrateAction = migrateAction;
        SanitizeAction = sanitizeAction;
        DpapiGuidance = dpapiGuidance;
    }

    public string Id { get; init; }
    public string Path { get; init; }
    public ManifestPathKind Kind { get; init; }
    public string? AppId { get; init; }
    public string? Description { get; init; }
    public DataClassification? Classification { get; init; }
    public IReadOnlyList<string> ExcludeGlobs { get; init; }
    public bool Optional { get; init; }
    public bool ContainsSecretsRisk { get; init; }
    public bool PersonalPathSanitize { get; init; }
    public ManifestBackupAction? BackupAction { get; init; }
    public ManifestMigrateAction? MigrateAction { get; init; }
    public ManifestPathSanitizeAction? SanitizeAction { get; init; }
    public string? DpapiGuidance { get; init; }
}

public sealed record ManifestRegistryRule
{
    public ManifestRegistryRule(
        string id,
        RegistryHive hive,
        string subKey,
        string? appId = null,
        string? description = null,
        IReadOnlyList<string>? valueNames = null,
        IReadOnlyList<string>? excludeValuePatterns = null,
        bool inheritToDefaultUser = false,
        RegistryInheritTarget? inheritTarget = null,
        bool personalPathSanitize = false,
        bool containsSecretsRisk = false,
        bool optional = true,
        DataClassification? classification = null,
        ManifestBackupAction? backupAction = null,
        ManifestMigrateAction? migrateAction = null,
        ManifestRegistrySanitizeAction? sanitizeAction = null,
        string? dpapiGuidance = null)
    {
        Id = id;
        Hive = hive;
        SubKey = subKey;
        AppId = appId;
        Description = description;
        ValueNames = valueNames ?? [];
        ExcludeValuePatterns = excludeValuePatterns ?? [];
        InheritToDefaultUser = inheritToDefaultUser;
        InheritTarget = inheritTarget;
        PersonalPathSanitize = personalPathSanitize;
        ContainsSecretsRisk = containsSecretsRisk;
        Optional = optional;
        Classification = classification;
        BackupAction = backupAction;
        MigrateAction = migrateAction;
        SanitizeAction = sanitizeAction;
        DpapiGuidance = dpapiGuidance;
    }

    public string Id { get; init; }
    public RegistryHive Hive { get; init; }
    public string SubKey { get; init; }
    public string? AppId { get; init; }
    public string? Description { get; init; }
    public IReadOnlyList<string> ValueNames { get; init; }
    public IReadOnlyList<string> ExcludeValuePatterns { get; init; }
    public bool InheritToDefaultUser { get; init; }
    public RegistryInheritTarget? InheritTarget { get; init; }
    public bool PersonalPathSanitize { get; init; }
    public bool ContainsSecretsRisk { get; init; }
    public bool Optional { get; init; }
    public DataClassification? Classification { get; init; }
    public ManifestBackupAction? BackupAction { get; init; }
    public ManifestMigrateAction? MigrateAction { get; init; }
    public ManifestRegistrySanitizeAction? SanitizeAction { get; init; }
    public string? DpapiGuidance { get; init; }
}

public sealed record ManifestBackupRules
{
    public ManifestBackupRules(
        bool includeInSnapshot,
        bool includeInPersonalClone,
        bool encryptRequired,
        IReadOnlyList<string>? excludeCaches = null)
    {
        IncludeInSnapshot = includeInSnapshot;
        IncludeInPersonalClone = includeInPersonalClone;
        EncryptRequired = encryptRequired;
        ExcludeCaches = excludeCaches ?? [];
    }

    public bool IncludeInSnapshot { get; init; }
    public bool IncludeInPersonalClone { get; init; }
    public bool EncryptRequired { get; init; }
    public IReadOnlyList<string> ExcludeCaches { get; init; }
}

public sealed record ManifestMigrateRules
{
    public ManifestMigrateRules(
        bool autoRestore,
        string? wingetId = null,
        string? dpapiGuidance = null,
        IReadOnlyList<string>? crossMachineWarnings = null)
    {
        AutoRestore = autoRestore;
        WingetId = wingetId;
        DpapiGuidance = dpapiGuidance;
        CrossMachineWarnings = crossMachineWarnings ?? [];
    }

    public bool AutoRestore { get; init; }
    public string? WingetId { get; init; }
    public string? DpapiGuidance { get; init; }
    public IReadOnlyList<string> CrossMachineWarnings { get; init; }
}

public sealed record ManifestSanitizeRules
{
    public ManifestSanitizeRules(
        ResalePolicyChoice defaultResaleAction,
        bool allowKeepIntactWithoutWarning = false,
        IReadOnlyList<string>? stopProcesses = null,
        IReadOnlyList<string>? stopServicesDuringModify = null,
        IReadOnlyList<string>? stopAndDeleteServicesOnUninstall = null,
        IReadOnlyList<string>? removeAppxPatternsOnUninstall = null,
        IReadOnlyList<string>? verifyAbsentOnAudit = null,
        string? notes = null)
    {
        DefaultResaleAction = defaultResaleAction;
        AllowKeepIntactWithoutWarning = allowKeepIntactWithoutWarning;
        StopProcesses = stopProcesses ?? [];
        StopServicesDuringModify = stopServicesDuringModify ?? [];
        StopAndDeleteServicesOnUninstall = stopAndDeleteServicesOnUninstall ?? [];
        RemoveAppxPatternsOnUninstall = removeAppxPatternsOnUninstall ?? [];
        VerifyAbsentOnAudit = verifyAbsentOnAudit ?? [];
        Notes = notes;
    }

    public ResalePolicyChoice DefaultResaleAction { get; init; }
    public bool AllowKeepIntactWithoutWarning { get; init; }
    public IReadOnlyList<string> StopProcesses { get; init; }
    public IReadOnlyList<string> StopServicesDuringModify { get; init; }
    public IReadOnlyList<string> StopAndDeleteServicesOnUninstall { get; init; }
    public IReadOnlyList<string> RemoveAppxPatternsOnUninstall { get; init; }
    public IReadOnlyList<string> VerifyAbsentOnAudit { get; init; }
    public string? Notes { get; init; }
}

public sealed record ManifestAppDefinition
{
    public ManifestAppDefinition(
        string id,
        string name,
        ResalePolicyChoice defaultResaleAction,
        ManifestDetectRule? detect = null,
        string? wingetId = null,
        bool allowKeepIntactWithoutWarning = false,
        IReadOnlyList<string>? stopProcesses = null,
        IReadOnlyList<string>? stopAndDeleteServicesOnUninstall = null,
        IReadOnlyList<string>? removeAppxPatternsOnUninstall = null,
        string? dpapiGuidance = null,
        string? notes = null)
    {
        Id = id;
        Name = name;
        DefaultResaleAction = defaultResaleAction;
        Detect = detect;
        WingetId = wingetId;
        AllowKeepIntactWithoutWarning = allowKeepIntactWithoutWarning;
        StopProcesses = stopProcesses ?? [];
        StopAndDeleteServicesOnUninstall = stopAndDeleteServicesOnUninstall ?? [];
        RemoveAppxPatternsOnUninstall = removeAppxPatternsOnUninstall ?? [];
        DpapiGuidance = dpapiGuidance;
        Notes = notes;
    }

    public string Id { get; init; }
    public string Name { get; init; }
    public ResalePolicyChoice DefaultResaleAction { get; init; }
    public ManifestDetectRule? Detect { get; init; }
    public string? WingetId { get; init; }
    public bool AllowKeepIntactWithoutWarning { get; init; }
    public IReadOnlyList<string> StopProcesses { get; init; }
    public IReadOnlyList<string> StopAndDeleteServicesOnUninstall { get; init; }
    public IReadOnlyList<string> RemoveAppxPatternsOnUninstall { get; init; }
    public string? DpapiGuidance { get; init; }
    public string? Notes { get; init; }
}

public sealed record ManifestServiceRule(
    string Id,
    string ServiceName,
    string? AppId = null,
    string? DisplayName = null,
    bool CaptureStartupType = true,
    bool IsProtected = false,
    ManifestBackupAction? BackupAction = null,
    ManifestMigrateAction? MigrateAction = null,
    ManifestServiceSanitizeAction? SanitizeAction = null);

public sealed record ManifestPowerPlanRules
{
    public ManifestPowerPlanRules(
        bool captureActiveScheme,
        bool exportCustomSchemes,
        bool preserveOnResale,
        IReadOnlyList<string>? schemeGuids = null)
    {
        CaptureActiveScheme = captureActiveScheme;
        ExportCustomSchemes = exportCustomSchemes;
        PreserveOnResale = preserveOnResale;
        SchemeGuids = schemeGuids ?? [];
    }

    public bool CaptureActiveScheme { get; init; }
    public bool ExportCustomSchemes { get; init; }
    public bool PreserveOnResale { get; init; }
    public IReadOnlyList<string> SchemeGuids { get; init; }
}

public sealed record ManifestScheduledTaskRule(
    string Id,
    string TaskPathPattern,
    string? AppId = null,
    bool ExcludeMicrosoft = true,
    bool AuditUserPrincipal = true,
    ManifestBackupAction? BackupAction = null,
    ManifestMigrateAction? MigrateAction = null,
    ManifestTaskSanitizeAction? SanitizeAction = null);

public sealed record ManifestStartupRule(
    string Id,
    string? AppId = null,
    RegistryHive? Hive = null,
    string? SubKey = null,
    string? FolderPath = null,
    ManifestBackupAction? BackupAction = null,
    ManifestMigrateAction? MigrateAction = null,
    ManifestStartupSanitizeAction? SanitizeAction = null);

public sealed record ManifestDefaultAssociationsRules(
    bool ExportViaDism,
    bool ImportViaDismOnResale,
    bool FilterRemovedApps = true);

public sealed record ManifestAuditRules
{
    public ManifestAuditRules(
        IReadOnlyList<string>? forbiddenPaths = null,
        IReadOnlyList<string>? forbiddenRegistryKeys = null,
        IReadOnlyList<string>? scanPathsForPiiAndSecrets = null,
        IReadOnlyList<string>? scanRegistryKeysForPersonalPaths = null,
        IReadOnlyList<string>? customSecretPatterns = null)
    {
        ForbiddenPaths = forbiddenPaths ?? [];
        ForbiddenRegistryKeys = forbiddenRegistryKeys ?? [];
        ScanPathsForPiiAndSecrets = scanPathsForPiiAndSecrets ?? [];
        ScanRegistryKeysForPersonalPaths = scanRegistryKeysForPersonalPaths ?? [];
        CustomSecretPatterns = customSecretPatterns ?? [];
    }

    public IReadOnlyList<string> ForbiddenPaths { get; init; }
    public IReadOnlyList<string> ForbiddenRegistryKeys { get; init; }
    public IReadOnlyList<string> ScanPathsForPiiAndSecrets { get; init; }
    public IReadOnlyList<string> ScanRegistryKeysForPersonalPaths { get; init; }
    public IReadOnlyList<string> CustomSecretPatterns { get; init; }
}

public sealed record ManifestDefinition
{
    public ManifestDefinition(
        string schemaVersion,
        string id,
        string name,
        string description,
        ManifestCategory category,
        ManifestDetectRule detect,
        DataClassification classification,
        IReadOnlyList<ManifestPathRule> paths,
        IReadOnlyList<ManifestRegistryRule> registryKeys,
        ManifestBackupRules backupRules,
        ManifestMigrateRules migrateRules,
        ManifestSanitizeRules sanitizeRules,
        IReadOnlyList<ManifestAppDefinition>? apps = null,
        IReadOnlyList<ManifestServiceRule>? services = null,
        ManifestPowerPlanRules? powerPlans = null,
        IReadOnlyList<ManifestScheduledTaskRule>? scheduledTasks = null,
        IReadOnlyList<ManifestStartupRule>? startupEntries = null,
        ManifestDefaultAssociationsRules? defaultAssociations = null,
        ManifestAuditRules? auditRules = null,
        string? sourceFilePath = null)
    {
        SchemaVersion = schemaVersion;
        Id = id;
        Name = name;
        Description = description;
        Category = category;
        Detect = detect;
        Classification = classification;
        Paths = paths ?? [];
        RegistryKeys = registryKeys ?? [];
        BackupRules = backupRules;
        MigrateRules = migrateRules;
        SanitizeRules = sanitizeRules;
        Apps = apps ?? [];
        Services = services ?? [];
        PowerPlans = powerPlans;
        ScheduledTasks = scheduledTasks ?? [];
        StartupEntries = startupEntries ?? [];
        DefaultAssociations = defaultAssociations;
        AuditRules = auditRules;
        SourceFilePath = sourceFilePath;
    }

    public string SchemaVersion { get; init; }
    public string Id { get; init; }
    public string Name { get; init; }
    public string Description { get; init; }
    public ManifestCategory Category { get; init; }
    public ManifestDetectRule Detect { get; init; }
    public DataClassification Classification { get; init; }
    public IReadOnlyList<ManifestPathRule> Paths { get; init; }
    public IReadOnlyList<ManifestRegistryRule> RegistryKeys { get; init; }
    public ManifestBackupRules BackupRules { get; init; }
    public ManifestMigrateRules MigrateRules { get; init; }
    public ManifestSanitizeRules SanitizeRules { get; init; }
    public IReadOnlyList<ManifestAppDefinition> Apps { get; init; }
    public IReadOnlyList<ManifestServiceRule> Services { get; init; }
    public ManifestPowerPlanRules? PowerPlans { get; init; }
    public IReadOnlyList<ManifestScheduledTaskRule> ScheduledTasks { get; init; }
    public IReadOnlyList<ManifestStartupRule> StartupEntries { get; init; }
    public ManifestDefaultAssociationsRules? DefaultAssociations { get; init; }
    public ManifestAuditRules? AuditRules { get; init; }
    public string? SourceFilePath { get; init; }
}

public sealed record ManifestValidationError(
    string InstanceLocation,
    string EvaluationPath,
    string Keyword,
    string Message,
    string? SourceFile = null);

public sealed record ManifestValidationResult(
    bool IsValid,
    IReadOnlyList<ManifestValidationError> Errors,
    ManifestDefinition? Manifest = null);
