using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Manifests;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Core.Discovery;

/// <summary>
/// Manifest-driven, strictly non-elevated system and sandbox scanner producing
/// discovered manifests, deduplicated applications, classified scanned items across all 8 kinds,
/// DPAPI migration notices, and exact classification byte/count summaries.
/// </summary>
public sealed class ScannerService : IScannerService
{
    private readonly IPlatformServices _platform;
    private readonly IManifestEngine _manifestEngine;
    private readonly AppDetector _appDetector;
    private readonly DpapiClassifier _dpapiClassifier;
    private readonly TemplatePathResolver _pathResolver;

    public ScannerService(
        IPlatformServices platform,
        IManifestEngine manifestEngine,
        AppDetector? appDetector = null,
        DpapiClassifier? dpapiClassifier = null)
    {
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));
        _manifestEngine = manifestEngine ?? throw new ArgumentNullException(nameof(manifestEngine));
        _appDetector = appDetector ?? new AppDetector(platform, manifestEngine);
        _dpapiClassifier = dpapiClassifier ?? new DpapiClassifier();
        _pathResolver = manifestEngine is ManifestEngine concrete
            ? concrete.PathResolver
            : new TemplatePathResolver(platform.EnvironmentProvider, platform.FileSystem);
    }

    public async Task<ScanResult> ScanAsync(ScanRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        // Strictly read-only / non-elevated: NEVER invoke EnsureElevated.
        var isElevated = _platform.PrivilegeChecker.IsElevated();
        var manifestsDirectory = ResolveManifestsDirectory(request.ManifestsDirectory);

        var loadedManifests = await _manifestEngine
            .LoadAllAsync(manifestsDirectory, request.AdditionalManifestDirectories, cancellationToken)
            .ConfigureAwait(false);

        IReadOnlyList<ServiceStateInfo> allServices = request.IncludeSystemState
            ? await _platform.SystemStateProvider.ListServicesAsync(cancellationToken).ConfigureAwait(false)
            : [];
        IReadOnlyList<PowerPlanInfo> allPowerPlans = request.IncludeSystemState
            ? await _platform.SystemStateProvider.ListPowerPlansAsync(cancellationToken).ConfigureAwait(false)
            : [];
        IReadOnlyList<ScheduledTaskInfo> allScheduledTasks = request.IncludeSystemState
            ? await _platform.SystemStateProvider.ListScheduledTasksAsync(cancellationToken).ConfigureAwait(false)
            : [];
        IReadOnlyList<StartupEntryInfo> allStartupEntries = request.IncludeSystemState
            ? await _platform.SystemStateProvider.ListStartupEntriesAsync(cancellationToken).ConfigureAwait(false)
            : [];

        IReadOnlyList<DetectedApp> detectedApps = request.IncludeAppInventory
            ? await _appDetector.DetectAllAsync(loadedManifests, cancellationToken).ConfigureAwait(false)
            : [];

        var concreteEngine = _manifestEngine as ManifestEngine;
        var detectedManifestIds = new List<string>();
        var items = new List<ScannedItem>();
        var warnings = new List<string>();

        foreach (var manifest in loadedManifests)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var isDetected = concreteEngine is not null
                ? await concreteEngine.IsManifestDetectedAsync(
                    manifest,
                    request.IncludeAppInventory ? detectedApps : null,
                    request.IncludeSystemState ? allServices : null,
                    cancellationToken).ConfigureAwait(false)
                : _manifestEngine.IsManifestDetected(manifest);

            if (!isDetected)
            {
                continue;
            }

            detectedManifestIds.Add(manifest.Id);

            ScanPathRules(manifest, items, warnings, cancellationToken);
            ScanRegistryRules(manifest, items, warnings);

            if (request.IncludeSystemState)
            {
                ScanServiceRules(manifest, allServices, items);
                ScanPowerPlanRules(manifest, allPowerPlans, items);
                ScanScheduledTaskRules(manifest, allScheduledTasks, items);
                ScanStartupRules(manifest, allStartupEntries, items);
                await ScanDefaultAssociationsRulesAsync(manifest, items, warnings, cancellationToken).ConfigureAwait(false);
            }
        }

        var dpapiNotices = _dpapiClassifier.BuildNotices(items);
        var summary = _dpapiClassifier.BuildClassificationSummary(items);

        return new ScanResult(
            ScannedAtUtc: _platform.Clock.UtcNow,
            MachineName: _platform.EnvironmentProvider.MachineName,
            CurrentUser: _platform.EnvironmentProvider.CurrentUserName,
            IsElevated: isElevated,
            LoadedManifests: loadedManifests,
            DetectedManifestIds: detectedManifestIds,
            DetectedApps: detectedApps,
            Items: items,
            DpapiNotices: dpapiNotices,
            Summary: summary,
            Warnings: warnings);
    }

    private string ResolveManifestsDirectory(string? requestedDirectory)
    {
        if (!string.IsNullOrWhiteSpace(requestedDirectory))
        {
            return requestedDirectory;
        }

        var defaultVirtualDir = WindowsPathNormalizer.Combine(_platform.EnvironmentProvider.ProgramDataPath, "WinShift", "manifests");
        if (_platform.FileSystem.DirectoryExists(defaultVirtualDir))
        {
            return defaultVirtualDir;
        }

        throw new WinShiftException(
            "ScanRequest.ManifestsDirectory must specify an existing manifests directory.",
            WinShiftExitCode.InvalidArgumentsOrSchema,
            "MANIFESTS_DIR_REQUIRED");
    }

    private void ScanPathRules(
        ManifestDefinition manifest,
        List<ScannedItem> items,
        List<string> warnings,
        CancellationToken cancellationToken)
    {
        foreach (var pathRule in manifest.Paths)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var policy = _dpapiClassifier.ClassifyPathRule(manifest, pathRule);
            var resolvedPattern = _manifestEngine.ResolvePathTemplate(pathRule.Path);
            var matches = _pathResolver.ExpandExistingPaths(resolvedPattern);

            var combinedExcludes = BuildCombinedExcludes(pathRule.ExcludeGlobs, manifest.BackupRules.ExcludeCaches);

            if (matches.Count == 0)
            {
                var missingKind = pathRule.Kind == ManifestPathKind.Directory
                    ? ScannedItemKind.Directory
                    : ScannedItemKind.File;

                items.Add(new ScannedItem(
                    Id: $"{manifest.Id}:{pathRule.Id}",
                    ManifestId: manifest.Id,
                    AppId: pathRule.AppId,
                    RuleId: pathRule.Id,
                    Kind: missingKind,
                    TargetPath: resolvedPattern,
                    Classification: policy.Classification,
                    EstimatedBytes: 0L,
                    Exists: false,
                    ContainsSecretsRisk: pathRule.ContainsSecretsRisk,
                    PersonalPathSanitize: pathRule.PersonalPathSanitize,
                    EffectiveBackupAction: policy.BackupAction,
                    EffectiveMigrateAction: policy.MigrateAction,
                    EffectiveSanitizeAction: policy.SanitizeAction,
                    DpapiGuidance: policy.DpapiGuidance));

                if (!pathRule.Optional)
                {
                    warnings.Add($"Required path rule '{manifest.Id}/{pathRule.Id}' was not found at '{resolvedPattern}'.");
                }

                continue;
            }

            for (var i = 0; i < matches.Count; i++)
            {
                var match = matches[i];
                var itemId = matches.Count == 1
                    ? $"{manifest.Id}:{pathRule.Id}"
                    : $"{manifest.Id}:{pathRule.Id}:{i}";

                var estimatedBytes = match.IsDirectory
                    ? CalculateDirectoryBytes(match.Path, combinedExcludes)
                    : (_platform.FileSystem.GetEntryInfo(match.Path)?.SizeBytes ?? 0L);

                items.Add(new ScannedItem(
                    Id: itemId,
                    ManifestId: manifest.Id,
                    AppId: pathRule.AppId,
                    RuleId: pathRule.Id,
                    Kind: match.IsDirectory ? ScannedItemKind.Directory : ScannedItemKind.File,
                    TargetPath: match.Path,
                    Classification: policy.Classification,
                    EstimatedBytes: estimatedBytes,
                    Exists: true,
                    ContainsSecretsRisk: pathRule.ContainsSecretsRisk,
                    PersonalPathSanitize: pathRule.PersonalPathSanitize,
                    EffectiveBackupAction: policy.BackupAction,
                    EffectiveMigrateAction: policy.MigrateAction,
                    EffectiveSanitizeAction: policy.SanitizeAction,
                    DpapiGuidance: policy.DpapiGuidance));
            }
        }
    }

    private long CalculateDirectoryBytes(string directoryPath, IReadOnlyList<string> excludePatterns)
    {
        if (!_platform.FileSystem.DirectoryExists(directoryPath))
        {
            return 0L;
        }

        var totalBytes = 0L;
        foreach (var file in _platform.FileSystem.EnumerateFiles(directoryPath, "*", recursive: true))
        {
            if (excludePatterns.Count > 0 && _pathResolver.IsExcluded(directoryPath, file, excludePatterns))
            {
                continue;
            }

            var info = _platform.FileSystem.GetEntryInfo(file);
            if (info is not null && !info.IsDirectory)
            {
                totalBytes += Math.Max(0L, info.SizeBytes);
            }
        }

        return totalBytes;
    }

    private void ScanRegistryRules(
        ManifestDefinition manifest,
        List<ScannedItem> items,
        List<string> warnings)
    {
        foreach (var regRule in manifest.RegistryKeys)
        {
            var policy = _dpapiClassifier.ClassifyRegistryRule(manifest, regRule);
            var exists = _platform.RegistryService.KeyExists(regRule.Hive, regRule.SubKey);
            var targetPath = $@"{FormatRegistryHive(regRule.Hive)}\{regRule.SubKey}";

            if (!exists && !regRule.Optional)
            {
                warnings.Add($"Required registry rule '{manifest.Id}/{regRule.Id}' was not found at '{targetPath}'.");
            }

            items.Add(new ScannedItem(
                Id: $"{manifest.Id}:reg:{regRule.Id}",
                ManifestId: manifest.Id,
                AppId: regRule.AppId,
                RuleId: regRule.Id,
                Kind: ScannedItemKind.RegistryKey,
                TargetPath: targetPath,
                Classification: policy.Classification,
                EstimatedBytes: 0L,
                Exists: exists,
                ContainsSecretsRisk: regRule.ContainsSecretsRisk,
                PersonalPathSanitize: regRule.PersonalPathSanitize,
                EffectiveBackupAction: policy.BackupAction,
                EffectiveMigrateAction: policy.MigrateAction,
                EffectiveSanitizeAction: policy.SanitizeAction,
                DpapiGuidance: policy.DpapiGuidance));
        }
    }

    private static void ScanServiceRules(
        ManifestDefinition manifest,
        IReadOnlyList<ServiceStateInfo> allServices,
        List<ScannedItem> items)
    {
        foreach (var svcRule in manifest.Services)
        {
            var found = allServices.FirstOrDefault(s =>
                string.Equals(s.ServiceName, svcRule.ServiceName, StringComparison.OrdinalIgnoreCase));

            var backupAction = svcRule.BackupAction ?? ManifestBackupAction.Include;
            var migrateAction = svcRule.MigrateAction ?? ManifestMigrateAction.Copy;
            var sanitizeAction = FormatServiceSanitizeAction(svcRule.SanitizeAction ?? ManifestServiceSanitizeAction.PreserveIntact);

            items.Add(new ScannedItem(
                Id: $"{manifest.Id}:svc:{svcRule.Id}",
                ManifestId: manifest.Id,
                AppId: svcRule.AppId,
                RuleId: svcRule.Id,
                Kind: ScannedItemKind.Service,
                TargetPath: $"service://{svcRule.ServiceName}",
                Classification: DataClassification.Portable,
                EstimatedBytes: 0L,
                Exists: found is not null,
                ContainsSecretsRisk: false,
                PersonalPathSanitize: false,
                EffectiveBackupAction: backupAction,
                EffectiveMigrateAction: migrateAction,
                EffectiveSanitizeAction: sanitizeAction));
        }
    }

    private static void ScanPowerPlanRules(
        ManifestDefinition manifest,
        IReadOnlyList<PowerPlanInfo> allPowerPlans,
        List<ScannedItem> items)
    {
        var rules = manifest.PowerPlans;
        if (rules is null)
        {
            return;
        }

        var matchedPlans = new Dictionary<string, PowerPlanInfo>(StringComparer.OrdinalIgnoreCase);
        var explicitGuids = new HashSet<string>(rules.SchemeGuids, StringComparer.OrdinalIgnoreCase);

        foreach (var plan in allPowerPlans)
        {
            var include = (rules.CaptureActiveScheme && plan.IsActive)
                || rules.ExportCustomSchemes
                || (explicitGuids.Count > 0 && explicitGuids.Contains(plan.Guid));

            if (include)
            {
                matchedPlans.TryAdd(plan.Guid, plan);
            }
        }

        var sanitizeAction = rules.PreserveOnResale ? "preserveIntact" : "resetToDefault";

        if (matchedPlans.Count == 0)
        {
            items.Add(new ScannedItem(
                Id: $"{manifest.Id}:powerplans",
                ManifestId: manifest.Id,
                AppId: null,
                RuleId: "power-plans",
                Kind: ScannedItemKind.PowerPlan,
                TargetPath: "powerplan://active",
                Classification: DataClassification.Portable,
                EstimatedBytes: 0L,
                Exists: false,
                ContainsSecretsRisk: false,
                PersonalPathSanitize: false,
                EffectiveBackupAction: ManifestBackupAction.Include,
                EffectiveMigrateAction: ManifestMigrateAction.Copy,
                EffectiveSanitizeAction: sanitizeAction));
            return;
        }

        foreach (var plan in matchedPlans.Values.OrderBy(static p => p.Guid, StringComparer.OrdinalIgnoreCase))
        {
            items.Add(new ScannedItem(
                Id: $"{manifest.Id}:powerplan:{plan.Guid}",
                ManifestId: manifest.Id,
                AppId: null,
                RuleId: "power-plans",
                Kind: ScannedItemKind.PowerPlan,
                TargetPath: $"powerplan://{plan.Guid}",
                Classification: DataClassification.Portable,
                EstimatedBytes: 0L,
                Exists: true,
                ContainsSecretsRisk: false,
                PersonalPathSanitize: false,
                EffectiveBackupAction: ManifestBackupAction.Include,
                EffectiveMigrateAction: ManifestMigrateAction.Copy,
                EffectiveSanitizeAction: sanitizeAction));
        }
    }

    private static void ScanScheduledTaskRules(
        ManifestDefinition manifest,
        IReadOnlyList<ScheduledTaskInfo> allTasks,
        List<ScannedItem> items)
    {
        foreach (var taskRule in manifest.ScheduledTasks)
        {
            var backupAction = taskRule.BackupAction ?? ManifestBackupAction.Include;
            var migrateAction = taskRule.MigrateAction ?? ManifestMigrateAction.Copy;
            var sanitizeAction = FormatTaskSanitizeAction(taskRule.SanitizeAction ?? ManifestTaskSanitizeAction.PruneUserOwned);

            var matchedTasks = allTasks
                .Where(task => MatchesScheduledTaskRule(task, taskRule))
                .OrderBy(static t => t.TaskPath, StringComparer.OrdinalIgnoreCase)
                .ToArray();

            if (matchedTasks.Length == 0)
            {
                items.Add(new ScannedItem(
                    Id: $"{manifest.Id}:task:{taskRule.Id}",
                    ManifestId: manifest.Id,
                    AppId: taskRule.AppId,
                    RuleId: taskRule.Id,
                    Kind: ScannedItemKind.ScheduledTask,
                    TargetPath: $"task://{taskRule.TaskPathPattern}",
                    Classification: DataClassification.Portable,
                    EstimatedBytes: 0L,
                    Exists: false,
                    ContainsSecretsRisk: false,
                    PersonalPathSanitize: false,
                    EffectiveBackupAction: backupAction,
                    EffectiveMigrateAction: migrateAction,
                    EffectiveSanitizeAction: sanitizeAction));
                continue;
            }

            for (var i = 0; i < matchedTasks.Length; i++)
            {
                var task = matchedTasks[i];
                var id = matchedTasks.Length == 1
                    ? $"{manifest.Id}:task:{taskRule.Id}"
                    : $"{manifest.Id}:task:{taskRule.Id}:{i}";

                items.Add(new ScannedItem(
                    Id: id,
                    ManifestId: manifest.Id,
                    AppId: taskRule.AppId,
                    RuleId: taskRule.Id,
                    Kind: ScannedItemKind.ScheduledTask,
                    TargetPath: $"task://{task.TaskPath}",
                    Classification: DataClassification.Portable,
                    EstimatedBytes: 0L,
                    Exists: true,
                    ContainsSecretsRisk: false,
                    PersonalPathSanitize: taskRule.AuditUserPrincipal,
                    EffectiveBackupAction: backupAction,
                    EffectiveMigrateAction: migrateAction,
                    EffectiveSanitizeAction: sanitizeAction));
            }
        }
    }

    private void ScanStartupRules(
        ManifestDefinition manifest,
        IReadOnlyList<StartupEntryInfo> allStartupEntries,
        List<ScannedItem> items)
    {
        foreach (var startupRule in manifest.StartupEntries)
        {
            var backupAction = startupRule.BackupAction ?? ManifestBackupAction.Include;
            var migrateAction = startupRule.MigrateAction ?? ManifestMigrateAction.Copy;
            var sanitizeAction = FormatStartupSanitizeAction(
                startupRule.SanitizeAction ?? ManifestStartupSanitizeAction.PruneUninstalledAndUserPaths);

            string targetPath;
            bool exists;

            if (startupRule.Hive.HasValue && !string.IsNullOrWhiteSpace(startupRule.SubKey))
            {
                targetPath = $@"{FormatRegistryHive(startupRule.Hive.Value)}\{startupRule.SubKey}";
                exists = _platform.RegistryService.KeyExists(startupRule.Hive.Value, startupRule.SubKey)
                    || allStartupEntries.Any(e => string.Equals(e.Source, targetPath, StringComparison.OrdinalIgnoreCase));
            }
            else if (!string.IsNullOrWhiteSpace(startupRule.FolderPath))
            {
                targetPath = _manifestEngine.ResolvePathTemplate(startupRule.FolderPath);
                exists = _platform.FileSystem.DirectoryExists(targetPath)
                    || allStartupEntries.Any(e => string.Equals(e.Source, targetPath, StringComparison.OrdinalIgnoreCase));
            }
            else
            {
                continue;
            }

            items.Add(new ScannedItem(
                Id: $"{manifest.Id}:startup:{startupRule.Id}",
                ManifestId: manifest.Id,
                AppId: startupRule.AppId,
                RuleId: startupRule.Id,
                Kind: ScannedItemKind.StartupEntry,
                TargetPath: targetPath,
                Classification: DataClassification.Portable,
                EstimatedBytes: 0L,
                Exists: exists,
                ContainsSecretsRisk: false,
                PersonalPathSanitize: true,
                EffectiveBackupAction: backupAction,
                EffectiveMigrateAction: migrateAction,
                EffectiveSanitizeAction: sanitizeAction));
        }
    }

    private async Task ScanDefaultAssociationsRulesAsync(
        ManifestDefinition manifest,
        List<ScannedItem> items,
        List<string> warnings,
        CancellationToken cancellationToken)
    {
        var rules = manifest.DefaultAssociations;
        if (rules is null || !rules.ExportViaDism)
        {
            return;
        }

        string? xml = null;
        if (!_platform.PrivilegeChecker.IsElevated())
        {
            warnings.Add("DISM default file associations export requires Administrator (UAC) elevation; skipped during standard-user scan.");
        }
        else
        {
            try
            {
                xml = await _platform.SystemStateProvider
                    .ExportDismDefaultAssociationsXmlAsync(cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (WinShiftException ex) when (ex.ExitCode == WinShiftExitCode.ElevationRequired)
            {
                warnings.Add("DISM default file associations export requires Administrator (UAC) elevation; skipped during standard-user scan.");
            }
        }

        items.Add(new ScannedItem(
            Id: $"{manifest.Id}:default-associations",
            ManifestId: manifest.Id,
            AppId: null,
            RuleId: "default-associations",
            Kind: ScannedItemKind.DefaultAssociations,
            TargetPath: "dism://default-associations",
            Classification: DataClassification.Portable,
            EstimatedBytes: 0L,
            Exists: !string.IsNullOrWhiteSpace(xml),
            ContainsSecretsRisk: false,
            PersonalPathSanitize: false,
            EffectiveBackupAction: ManifestBackupAction.Include,
            EffectiveMigrateAction: ManifestMigrateAction.Copy,
            EffectiveSanitizeAction: rules.ImportViaDismOnResale ? "preserveIntact" : "delete"));
    }

    private static bool MatchesScheduledTaskRule(ScheduledTaskInfo task, ManifestScheduledTaskRule rule)
    {
        if (rule.ExcludeMicrosoft
            && task.TaskPath.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (WindowsPathNormalizer.MatchesGlob(task.TaskPath, rule.TaskPathPattern))
        {
            return true;
        }

        if (rule.TaskPathPattern.EndsWith(@"\*", StringComparison.Ordinal))
        {
            var prefix = rule.TaskPathPattern[..^1];
            return task.TaskPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    private static IReadOnlyList<string> BuildCombinedExcludes(
        IReadOnlyList<string> ruleExcludes,
        IReadOnlyList<string> manifestCaches)
    {
        if (ruleExcludes.Count == 0 && manifestCaches.Count == 0)
        {
            return [];
        }

        var combined = new List<string>(ruleExcludes.Count + manifestCaches.Count);
        combined.AddRange(ruleExcludes);
        combined.AddRange(manifestCaches);
        return combined;
    }

    private static string FormatRegistryHive(RegistryHive hive) => hive switch
    {
        RegistryHive.Hklm => "HKLM",
        RegistryHive.Hkcu => "HKCU",
        RegistryHive.Hku => "HKU",
        RegistryHive.Hkcr => "HKCR",
        _ => throw new ArgumentOutOfRangeException(nameof(hive), hive, "Unknown registry hive.")
    };

    private static string FormatServiceSanitizeAction(ManifestServiceSanitizeAction action) => action switch
    {
        ManifestServiceSanitizeAction.PreserveIntact => "preserveIntact",
        ManifestServiceSanitizeAction.StopAndDeleteOnUninstall => "stopAndDeleteOnUninstall",
        ManifestServiceSanitizeAction.ResetToDefault => "resetToDefault",
        _ => throw new ArgumentOutOfRangeException(nameof(action), action, "Unknown service sanitize action.")
    };

    private static string FormatTaskSanitizeAction(ManifestTaskSanitizeAction action) => action switch
    {
        ManifestTaskSanitizeAction.PreserveIntact => "preserveIntact",
        ManifestTaskSanitizeAction.PruneUserOwned => "pruneUserOwned",
        ManifestTaskSanitizeAction.Delete => "delete",
        _ => throw new ArgumentOutOfRangeException(nameof(action), action, "Unknown task sanitize action.")
    };

    private static string FormatStartupSanitizeAction(ManifestStartupSanitizeAction action) => action switch
    {
        ManifestStartupSanitizeAction.PreserveIntact => "preserveIntact",
        ManifestStartupSanitizeAction.PruneUninstalledAndUserPaths => "pruneUninstalledAndUserPaths",
        ManifestStartupSanitizeAction.Delete => "delete",
        _ => throw new ArgumentOutOfRangeException(nameof(action), action, "Unknown startup sanitize action.")
    };
}
