using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Discovery;

public sealed record EffectiveRulePolicy(
    DataClassification Classification,
    string ClassificationLabel,
    ManifestBackupAction BackupAction,
    ManifestMigrateAction MigrateAction,
    string SanitizeAction,
    string? DpapiGuidance);

/// <summary>
/// Enforces honest 3-way classification (<c>portable</c>, <c>machine-bound-dpapi</c>, <c>personal-sensitive</c>),
/// defense-in-depth DPAPI guardrails (never raw cross-machine copy; always delete on Resale),
/// and 4-tier actionable DPAPI migration guidance resolution.
/// </summary>
public sealed class DpapiClassifier
{
    public const string DefaultDpapiGuidance =
        "This item is protected by Windows machine/user-bound DPAPI encryption and cannot be copied raw across different PCs. Use the application's built-in encrypted sync, native export feature, or sign in cleanly on the target PC.";

    public string GetDisplayLabel(DataClassification classification) => classification.ToDisplayLabel();

    public EffectiveRulePolicy ClassifyPathRule(ManifestDefinition manifest, ManifestPathRule rule)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(rule);

        var classification = rule.Classification ?? manifest.Classification;

        var backupAction = rule.BackupAction ?? (classification == DataClassification.Dpapi
            ? ManifestBackupAction.Exclude
            : (manifest.BackupRules.IncludeInSnapshot || manifest.BackupRules.IncludeInPersonalClone
                ? ManifestBackupAction.Include
                : ManifestBackupAction.Exclude));

        ManifestMigrateAction migrateAction;
        string sanitizeAction;

        if (classification == DataClassification.Dpapi)
        {
            if (rule.MigrateAction == ManifestMigrateAction.Copy)
            {
                throw new WinShiftException(
                    $"DPAPI-protected path rule '{manifest.Id}/{rule.Id}' cannot use migrateAction 'copy'. Machine-bound DPAPI blobs cannot be transferred raw across different PCs.",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "DPAPI_RAW_COPY_FORBIDDEN");
            }

            if (rule.SanitizeAction.HasValue && rule.SanitizeAction.Value != ManifestPathSanitizeAction.Delete)
            {
                throw new WinShiftException(
                    $"DPAPI-protected path rule '{manifest.Id}/{rule.Id}' must use sanitizeAction 'delete', not '{FormatPathSanitizeAction(rule.SanitizeAction.Value)}'.",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "DPAPI_SANITIZE_MUST_DELETE");
            }

            migrateAction = rule.MigrateAction ?? ManifestMigrateAction.SkipDpapiWithGuidance;
            sanitizeAction = "delete";
        }
        else
        {
            migrateAction = rule.MigrateAction
                ?? (manifest.MigrateRules.AutoRestore ? ManifestMigrateAction.Copy : ManifestMigrateAction.Exclude);

            sanitizeAction = rule.SanitizeAction.HasValue
                ? FormatPathSanitizeAction(rule.SanitizeAction.Value)
                : DeriveDefaultPathSanitizeAction(manifest, rule, classification);
        }

        string? guidance = classification == DataClassification.Dpapi
            || migrateAction == ManifestMigrateAction.SkipDpapiWithGuidance
            ? ResolveDpapiGuidance(manifest, rule.AppId, rule.DpapiGuidance)
            : null;

        return new EffectiveRulePolicy(
            Classification: classification,
            ClassificationLabel: classification.ToDisplayLabel(),
            BackupAction: backupAction,
            MigrateAction: migrateAction,
            SanitizeAction: sanitizeAction,
            DpapiGuidance: guidance);
    }

    public EffectiveRulePolicy ClassifyRegistryRule(ManifestDefinition manifest, ManifestRegistryRule rule)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(rule);

        var classification = rule.Classification ?? manifest.Classification;

        var backupAction = rule.BackupAction ?? (classification == DataClassification.Dpapi
            ? ManifestBackupAction.Exclude
            : (manifest.BackupRules.IncludeInSnapshot || manifest.BackupRules.IncludeInPersonalClone
                ? ManifestBackupAction.Include
                : ManifestBackupAction.Exclude));

        ManifestMigrateAction migrateAction;
        string sanitizeAction;

        if (rule.InheritToDefaultUser || rule.SanitizeAction == ManifestRegistrySanitizeAction.InjectToDefaultHive)
        {
            if (rule.Hive != RegistryHive.Hkcu || classification != DataClassification.Portable || rule.ContainsSecretsRisk)
            {
                throw new WinShiftException(
                    $"Registry rule '{manifest.Id}/{rule.Id}' cannot inject into Default\\NTUSER.DAT unless hive is HKCU, classification is portable, and containsSecretsRisk is false.",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "DEFAULT_HIVE_INJECTION_UNSAFE");
            }
        }

        if (classification == DataClassification.Dpapi)
        {
            if (rule.MigrateAction == ManifestMigrateAction.Copy)
            {
                throw new WinShiftException(
                    $"DPAPI-protected registry rule '{manifest.Id}/{rule.Id}' cannot use migrateAction 'copy'. Machine-bound DPAPI secrets cannot be transferred raw across different PCs.",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "DPAPI_RAW_COPY_FORBIDDEN");
            }

            if (rule.SanitizeAction.HasValue && rule.SanitizeAction.Value != ManifestRegistrySanitizeAction.Delete)
            {
                throw new WinShiftException(
                    $"DPAPI-protected registry rule '{manifest.Id}/{rule.Id}' must use sanitizeAction 'delete', not '{FormatRegistrySanitizeAction(rule.SanitizeAction.Value)}'.",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "DPAPI_SANITIZE_MUST_DELETE");
            }

            migrateAction = rule.MigrateAction ?? ManifestMigrateAction.SkipDpapiWithGuidance;
            sanitizeAction = "delete";
        }
        else
        {
            migrateAction = rule.MigrateAction
                ?? (manifest.MigrateRules.AutoRestore ? ManifestMigrateAction.Copy : ManifestMigrateAction.Exclude);

            sanitizeAction = rule.SanitizeAction.HasValue
                ? FormatRegistrySanitizeAction(rule.SanitizeAction.Value)
                : DeriveDefaultRegistrySanitizeAction(manifest, rule, classification);
        }

        string? guidance = classification == DataClassification.Dpapi
            || migrateAction == ManifestMigrateAction.SkipDpapiWithGuidance
            ? ResolveDpapiGuidance(manifest, rule.AppId, rule.DpapiGuidance)
            : null;

        return new EffectiveRulePolicy(
            Classification: classification,
            ClassificationLabel: classification.ToDisplayLabel(),
            BackupAction: backupAction,
            MigrateAction: migrateAction,
            SanitizeAction: sanitizeAction,
            DpapiGuidance: guidance);
    }

    public string ResolveDpapiGuidance(ManifestDefinition manifest, string? appId, string? ruleGuidance)
    {
        ArgumentNullException.ThrowIfNull(manifest);

        if (!string.IsNullOrWhiteSpace(ruleGuidance))
        {
            return ruleGuidance.Trim();
        }

        if (!string.IsNullOrWhiteSpace(appId))
        {
            var matchedApp = manifest.Apps.FirstOrDefault(a =>
                string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));
            if (!string.IsNullOrWhiteSpace(matchedApp?.DpapiGuidance))
            {
                return matchedApp.DpapiGuidance.Trim();
            }
        }

        if (!string.IsNullOrWhiteSpace(manifest.MigrateRules.DpapiGuidance))
        {
            return manifest.MigrateRules.DpapiGuidance.Trim();
        }

        return DefaultDpapiGuidance;
    }

    public IReadOnlyList<DpapiGuidanceItem> BuildNotices(IReadOnlyList<ScannedItem> items)
    {
        ArgumentNullException.ThrowIfNull(items);

        var notices = new List<DpapiGuidanceItem>();
        var seen = new HashSet<(string ManifestId, string TargetPath)>(new NoticeKeyComparer());

        foreach (var item in items)
        {
            if (!item.Exists)
            {
                continue;
            }

            if (item.Classification != DataClassification.Dpapi
                && item.EffectiveMigrateAction != ManifestMigrateAction.SkipDpapiWithGuidance)
            {
                continue;
            }

            if (!seen.Add((item.ManifestId, item.TargetPath)))
            {
                continue;
            }

            var recommendedAction = !string.IsNullOrWhiteSpace(item.DpapiGuidance)
                ? item.DpapiGuidance
                : DefaultDpapiGuidance;

            notices.Add(new DpapiGuidanceItem(
                ManifestId: item.ManifestId,
                AppId: item.AppId,
                ItemId: item.Id,
                TargetPath: item.TargetPath,
                Reason: $"Classified as '{DataClassification.Dpapi.ToDisplayLabel()}' (Windows machine/user-bound DPAPI secret; cannot be migrated raw across PCs).",
                RecommendedAction: recommendedAction));
        }

        return notices
            .OrderBy(static n => n.ManifestId, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static n => n.ItemId, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static n => n.TargetPath, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public ClassificationSummary BuildClassificationSummary(IReadOnlyList<ScannedItem> items)
    {
        ArgumentNullException.ThrowIfNull(items);

        var portableCount = 0;
        var portableBytes = 0L;
        var dpapiCount = 0;
        var dpapiBytes = 0L;
        var personalCount = 0;
        var personalBytes = 0L;

        foreach (var item in items)
        {
            if (!item.Exists)
            {
                continue;
            }

            var bytes = Math.Max(0L, item.EstimatedBytes);
            switch (item.Classification)
            {
                case DataClassification.Portable:
                    portableCount++;
                    portableBytes += bytes;
                    break;
                case DataClassification.Dpapi:
                    dpapiCount++;
                    dpapiBytes += bytes;
                    break;
                case DataClassification.Personal:
                    personalCount++;
                    personalBytes += bytes;
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(items), item.Classification, "Unknown data classification.");
            }
        }

        return new ClassificationSummary(
            PortableCount: portableCount,
            PortableBytes: portableBytes,
            DpapiCount: dpapiCount,
            DpapiBytes: dpapiBytes,
            PersonalCount: personalCount,
            PersonalBytes: personalBytes);
    }

    private static string DeriveDefaultPathSanitizeAction(
        ManifestDefinition manifest,
        ManifestPathRule rule,
        DataClassification classification)
    {
        if (classification == DataClassification.Personal)
        {
            return "delete";
        }

        if (rule.PersonalPathSanitize)
        {
            return "scrubPersonalPaths";
        }

        return manifest.SanitizeRules.DefaultResaleAction switch
        {
            ResalePolicyChoice.UninstallCompletely => "delete",
            ResalePolicyChoice.KeepIntact => "preserveIntact",
            _ => "preserveClean"
        };
    }

    private static string DeriveDefaultRegistrySanitizeAction(
        ManifestDefinition manifest,
        ManifestRegistryRule rule,
        DataClassification classification)
    {
        if (rule.InheritToDefaultUser)
        {
            return "injectToDefaultHive";
        }

        if (classification == DataClassification.Personal)
        {
            return "delete";
        }

        if (rule.PersonalPathSanitize)
        {
            return "scrubPersonalPaths";
        }

        return manifest.SanitizeRules.DefaultResaleAction switch
        {
            ResalePolicyChoice.UninstallCompletely => "delete",
            ResalePolicyChoice.KeepIntact => "preserveIntact",
            _ => "preserveClean"
        };
    }

    private static string FormatPathSanitizeAction(ManifestPathSanitizeAction action) => action switch
    {
        ManifestPathSanitizeAction.Delete => "delete",
        ManifestPathSanitizeAction.PreserveClean => "preserveClean",
        ManifestPathSanitizeAction.PreserveIntact => "preserveIntact",
        ManifestPathSanitizeAction.ScrubPersonalPaths => "scrubPersonalPaths",
        _ => throw new ArgumentOutOfRangeException(nameof(action), action, "Unknown path sanitize action.")
    };

    private static string FormatRegistrySanitizeAction(ManifestRegistrySanitizeAction action) => action switch
    {
        ManifestRegistrySanitizeAction.Delete => "delete",
        ManifestRegistrySanitizeAction.PreserveClean => "preserveClean",
        ManifestRegistrySanitizeAction.PreserveIntact => "preserveIntact",
        ManifestRegistrySanitizeAction.ScrubPersonalPaths => "scrubPersonalPaths",
        ManifestRegistrySanitizeAction.InjectToDefaultHive => "injectToDefaultHive",
        _ => throw new ArgumentOutOfRangeException(nameof(action), action, "Unknown registry sanitize action.")
    };

    private sealed class NoticeKeyComparer : IEqualityComparer<(string ManifestId, string TargetPath)>
    {
        public bool Equals((string ManifestId, string TargetPath) x, (string ManifestId, string TargetPath) y) =>
            string.Equals(x.ManifestId, y.ManifestId, StringComparison.OrdinalIgnoreCase)
            && string.Equals(x.TargetPath, y.TargetPath, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((string ManifestId, string TargetPath) obj) =>
            HashCode.Combine(
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.ManifestId),
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.TargetPath));
    }
}
