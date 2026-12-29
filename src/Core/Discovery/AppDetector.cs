using System.Text;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Manifests;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Core.Discovery;

/// <summary>
/// 4-source application discovery and deterministic deduplication engine:
/// WinGet, Microsoft Store (Appx), Registry Uninstall (64-bit + WOW6432Node in HKLM/HKCU),
/// Portable apps, and declarative manifest/sub-app probes.
/// </summary>
public sealed class AppDetector
{
    private const string UninstallSubKeyHklm = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    private const string UninstallSubKeyHkcu = @"Software\Microsoft\Windows\CurrentVersion\Uninstall";
    private const string UninstallSubKeyHkcuWow64 = @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

    private static readonly HashSet<string> IgnoredReleaseTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "Update",
        "Hotfix",
        "Security Update"
    };

    private readonly IAppInventoryProvider _appInventoryProvider;
    private readonly IRegistryService _registryService;
    private readonly IManifestEngine _manifestEngine;
    private readonly ISystemStateProvider? _systemStateProvider;

    public AppDetector(
        IAppInventoryProvider appInventoryProvider,
        IRegistryService registryService,
        IManifestEngine manifestEngine,
        ISystemStateProvider? systemStateProvider = null)
    {
        _appInventoryProvider = appInventoryProvider ?? throw new ArgumentNullException(nameof(appInventoryProvider));
        _registryService = registryService ?? throw new ArgumentNullException(nameof(registryService));
        _manifestEngine = manifestEngine ?? throw new ArgumentNullException(nameof(manifestEngine));
        _systemStateProvider = systemStateProvider;
    }

    public AppDetector(IPlatformServices platform, IManifestEngine manifestEngine)
        : this(
            (platform ?? throw new ArgumentNullException(nameof(platform))).AppInventoryProvider,
            platform.RegistryService,
            manifestEngine,
            platform.SystemStateProvider)
    {
    }

    public async Task<IReadOnlyList<DetectedApp>> DetectAllAsync(
        IReadOnlyList<ManifestDefinition>? manifests = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var loadedManifests = manifests ?? [];
        var providerApps = await _appInventoryProvider.DetectAllAsync(cancellationToken).ConfigureAwait(false);
        var registryApps = ScanRegistryUninstallEntries();

        IReadOnlyList<ServiceStateInfo>? services = null;
        if (_systemStateProvider is not null && loadedManifests.Count > 0)
        {
            services = await _systemStateProvider.ListServicesAsync(cancellationToken).ConfigureAwait(false);
        }

        var manifestApps = await ProbeManifestAppsAsync(loadedManifests, providerApps, services, cancellationToken)
            .ConfigureAwait(false);

        var candidates = new List<DetectedApp>(providerApps.Count + registryApps.Count + manifestApps.Count);
        candidates.AddRange(providerApps);
        candidates.AddRange(registryApps);
        candidates.AddRange(manifestApps);

        var correlationTargets = BuildCorrelationTargets(loadedManifests);

        // Correlate every candidate before deduplication so differing display names
        // (e.g. WinGet "Brave" vs Registry "Brave Browser") unify cleanly via (ManifestId, ManifestAppId).
        var correlatedCandidates = new List<DetectedApp>(candidates.Count);
        foreach (var candidate in candidates)
        {
            correlatedCandidates.Add(CorrelateWithManifestTargets(candidate, correlationTargets));
        }

        var deduplicated = DeduplicateCandidates(correlatedCandidates);

        return deduplicated
            .OrderBy(static a => a.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static a => a.Id, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    private List<DetectedApp> ScanRegistryUninstallEntries()
    {
        var results = new List<DetectedApp>();

        ScanUninstallRoot(RegistryHive.Hklm, UninstallSubKeyHklm, RegistryViewMode.Registry64, AppInstallSource.RegistryUninstall64, results);
        ScanUninstallRoot(RegistryHive.Hklm, UninstallSubKeyHklm, RegistryViewMode.Registry32, AppInstallSource.RegistryUninstall32, results);
        ScanUninstallRoot(RegistryHive.Hkcu, UninstallSubKeyHkcu, RegistryViewMode.Default, AppInstallSource.RegistryUninstall64, results);
        ScanUninstallRoot(RegistryHive.Hkcu, UninstallSubKeyHkcuWow64, RegistryViewMode.Default, AppInstallSource.RegistryUninstall32, results);

        return results;
    }

    private void ScanUninstallRoot(
        RegistryHive hive,
        string rootSubKey,
        RegistryViewMode view,
        AppInstallSource source,
        List<DetectedApp> sink)
    {
        if (!_registryService.KeyExists(hive, rootSubKey, view))
        {
            return;
        }

        var subKeys = _registryService.EnumerateSubKeys(hive, rootSubKey, view);
        foreach (var childName in subKeys)
        {
            var fullSubKey = $@"{rootSubKey}\{childName}";
            var displayName = ReadStringValue(hive, fullSubKey, "DisplayName", view);
            if (string.IsNullOrWhiteSpace(displayName))
            {
                continue;
            }

            if (IsSystemComponent(hive, fullSubKey, view))
            {
                continue;
            }

            var parentKeyName = ReadStringValue(hive, fullSubKey, "ParentKeyName", view);
            if (!string.IsNullOrWhiteSpace(parentKeyName))
            {
                continue;
            }

            var releaseType = ReadStringValue(hive, fullSubKey, "ReleaseType", view);
            if (!string.IsNullOrWhiteSpace(releaseType) && IgnoredReleaseTypes.Contains(releaseType.Trim()))
            {
                continue;
            }

            var version = ReadStringValue(hive, fullSubKey, "DisplayVersion", view);
            var publisher = ReadStringValue(hive, fullSubKey, "Publisher", view);
            var installLocation = ReadStringValue(hive, fullSubKey, "InstallLocation", view);
            var uninstallString = ReadStringValue(hive, fullSubKey, "UninstallString", view);
            var quietUninstallString = ReadStringValue(hive, fullSubKey, "QuietUninstallString", view);

            var id = SlugifyIdentifier(string.IsNullOrWhiteSpace(childName) ? displayName : childName);
            sink.Add(new DetectedApp(
                Id: id,
                Name: displayName.Trim(),
                Version: NormalizeOptionalString(version),
                Publisher: NormalizeOptionalString(publisher),
                Source: source,
                InstallLocation: NormalizeOptionalString(installLocation),
                UninstallCommand: NormalizeOptionalString(uninstallString),
                QuietUninstallCommand: NormalizeOptionalString(quietUninstallString)));
        }
    }

    private string? ReadStringValue(RegistryHive hive, string subKey, string valueName, RegistryViewMode view)
    {
        var value = _registryService.GetValue(hive, subKey, valueName, view);
        return value?.Kind is RegistryValueKind.String or RegistryValueKind.ExpandString
            ? value.StringValue
            : null;
    }

    private bool IsSystemComponent(RegistryHive hive, string subKey, RegistryViewMode view)
    {
        var value = _registryService.GetValue(hive, subKey, "SystemComponent", view);
        if (value is null)
        {
            return false;
        }

        if (value.NumericValue.HasValue && value.NumericValue.Value == 1)
        {
            return true;
        }

        return string.Equals(value.StringValue?.Trim(), "1", StringComparison.Ordinal);
    }

    private async Task<List<DetectedApp>> ProbeManifestAppsAsync(
        IReadOnlyList<ManifestDefinition> manifests,
        IReadOnlyList<DetectedApp> preFetchedApps,
        IReadOnlyList<ServiceStateInfo>? preFetchedServices,
        CancellationToken cancellationToken)
    {
        var probed = new List<DetectedApp>();
        var concreteEngine = _manifestEngine as ManifestEngine;

        foreach (var manifest in manifests)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (manifest.Apps.Count > 0)
            {
                foreach (var appDef in manifest.Apps)
                {
                    if (appDef.Detect is null)
                    {
                        continue;
                    }

                    var matched = concreteEngine is not null
                        ? await concreteEngine.IsDetectRuleMatchedAsync(appDef.Detect, preFetchedApps, preFetchedServices, cancellationToken).ConfigureAwait(false)
                        : _manifestEngine.IsManifestDetected(manifest with { Detect = appDef.Detect });

                    if (!matched)
                    {
                        continue;
                    }

                    var wingetId = appDef.WingetId ?? appDef.Detect.WingetIds.FirstOrDefault();
                    probed.Add(new DetectedApp(
                        Id: appDef.Id,
                        Name: appDef.Name,
                        Version: null,
                        Publisher: null,
                        Source: AppInstallSource.ManifestDetected,
                        WingetId: wingetId,
                        ManifestId: manifest.Id,
                        ManifestAppId: appDef.Id,
                        RecommendedResaleAction: appDef.DefaultResaleAction));
                }
            }
            else if (manifest.Category != ManifestCategory.System || !string.IsNullOrWhiteSpace(manifest.MigrateRules.WingetId))
            {
                var matched = concreteEngine is not null
                    ? await concreteEngine.IsManifestDetectedAsync(manifest, preFetchedApps, preFetchedServices, cancellationToken).ConfigureAwait(false)
                    : _manifestEngine.IsManifestDetected(manifest);

                if (!matched)
                {
                    continue;
                }

                var wingetId = manifest.MigrateRules.WingetId ?? manifest.Detect.WingetIds.FirstOrDefault();
                probed.Add(new DetectedApp(
                    Id: manifest.Id,
                    Name: manifest.Name,
                    Version: null,
                    Publisher: null,
                    Source: AppInstallSource.ManifestDetected,
                    WingetId: wingetId,
                    ManifestId: manifest.Id,
                    ManifestAppId: manifest.Id,
                    RecommendedResaleAction: manifest.SanitizeRules.DefaultResaleAction));
            }
        }

        return probed;
    }

    private List<AppCorrelationTarget> BuildCorrelationTargets(IReadOnlyList<ManifestDefinition> manifests)
    {
        var targets = new List<AppCorrelationTarget>();

        foreach (var manifest in manifests)
        {
            if (manifest.Apps.Count > 0)
            {
                foreach (var appDef in manifest.Apps)
                {
                    var appPaths = manifest.Paths
                        .Where(p => string.Equals(p.AppId, appDef.Id, StringComparison.OrdinalIgnoreCase))
                        .ToArray();
                    var appRegKeys = manifest.RegistryKeys
                        .Where(r => string.Equals(r.AppId, appDef.Id, StringComparison.OrdinalIgnoreCase))
                        .ToArray();

                    var (containsPersonal, containsDpapi) = EvaluateAppSensitivity(manifest, appPaths, appRegKeys);
                    var allowKeepIntact = !containsPersonal
                        && !containsDpapi
                        && appDef.AllowKeepIntactWithoutWarning;

                    var wingetIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    if (!string.IsNullOrWhiteSpace(appDef.WingetId))
                    {
                        wingetIds.Add(appDef.WingetId);
                    }

                    if (appDef.Detect is not null)
                    {
                        foreach (var id in appDef.Detect.WingetIds)
                        {
                            wingetIds.Add(id);
                        }
                    }

                    var appxPatterns = appDef.Detect?.AppxPackages.ToArray() ?? [];
                    var detectPaths = ResolveNonWildcardDetectPaths(appDef.Detect?.Paths);

                    targets.Add(new AppCorrelationTarget(
                        ManifestId: manifest.Id,
                        ManifestAppId: appDef.Id,
                        AppName: appDef.Name,
                        WingetIds: wingetIds,
                        AppxPatterns: appxPatterns,
                        DetectPaths: detectPaths,
                        RecommendedResaleAction: appDef.DefaultResaleAction,
                        ContainsPersonalData: containsPersonal,
                        ContainsDpapiSecrets: containsDpapi,
                        AllowKeepIntactWithoutWarning: allowKeepIntact));
                }
            }
            else if (manifest.Category != ManifestCategory.System || !string.IsNullOrWhiteSpace(manifest.MigrateRules.WingetId))
            {
                var (containsPersonal, containsDpapi) = EvaluateAppSensitivity(manifest, manifest.Paths, manifest.RegistryKeys);
                var allowKeepIntact = !containsPersonal
                    && !containsDpapi
                    && manifest.SanitizeRules.AllowKeepIntactWithoutWarning;

                var wingetIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                if (!string.IsNullOrWhiteSpace(manifest.MigrateRules.WingetId))
                {
                    wingetIds.Add(manifest.MigrateRules.WingetId);
                }

                foreach (var id in manifest.Detect.WingetIds)
                {
                    wingetIds.Add(id);
                }

                var appxPatterns = manifest.Detect.AppxPackages.ToArray();
                var detectPaths = ResolveNonWildcardDetectPaths(manifest.Detect.Paths);

                targets.Add(new AppCorrelationTarget(
                    ManifestId: manifest.Id,
                    ManifestAppId: manifest.Id,
                    AppName: manifest.Name,
                    WingetIds: wingetIds,
                    AppxPatterns: appxPatterns,
                    DetectPaths: detectPaths,
                    RecommendedResaleAction: manifest.SanitizeRules.DefaultResaleAction,
                    ContainsPersonalData: containsPersonal,
                    ContainsDpapiSecrets: containsDpapi,
                    AllowKeepIntactWithoutWarning: allowKeepIntact));
            }
        }

        return targets;
    }

    private (bool ContainsPersonal, bool ContainsDpapi) EvaluateAppSensitivity(
        ManifestDefinition manifest,
        IReadOnlyList<ManifestPathRule> paths,
        IReadOnlyList<ManifestRegistryRule> registryKeys)
    {
        var hasDpapi = false;
        var hasPersonalOrSecrets = false;

        foreach (var pathRule in paths)
        {
            var eff = _manifestEngine.GetEffectiveClassification(manifest, pathRule);
            if (eff == DataClassification.Dpapi)
            {
                hasDpapi = true;
                hasPersonalOrSecrets = true;
            }
            else if (eff == DataClassification.Personal || pathRule.ContainsSecretsRisk)
            {
                hasPersonalOrSecrets = true;
            }
        }

        foreach (var regRule in registryKeys)
        {
            var eff = _manifestEngine.GetEffectiveClassification(manifest, regRule);
            if (eff == DataClassification.Dpapi)
            {
                hasDpapi = true;
                hasPersonalOrSecrets = true;
            }
            else if (eff == DataClassification.Personal || regRule.ContainsSecretsRisk)
            {
                hasPersonalOrSecrets = true;
            }
        }

        if (paths.Count == 0 && registryKeys.Count == 0)
        {
            // Fail closed when an app has no explicit path/registry rules.
            hasDpapi = manifest.Classification == DataClassification.Dpapi;
            hasPersonalOrSecrets = manifest.Classification != DataClassification.Portable;
        }

        return (hasPersonalOrSecrets, hasDpapi);
    }

    private IReadOnlyList<string> ResolveNonWildcardDetectPaths(IReadOnlyList<string>? rawPaths)
    {
        if (rawPaths is null || rawPaths.Count == 0)
        {
            return [];
        }

        var resolved = new List<string>(rawPaths.Count);
        foreach (var raw in rawPaths)
        {
            try
            {
                var path = _manifestEngine.ResolvePathTemplate(raw);
                if (!TemplatePathResolver.ContainsWildcards(path))
                {
                    resolved.Add(path);
                }
            }
            catch (WinShiftException)
            {
                // Ignore unresolvable optional detection hints during correlation.
            }
        }

        return resolved;
    }

    private static DetectedApp CorrelateWithManifestTargets(
        DetectedApp candidate,
        IReadOnlyList<AppCorrelationTarget> targets)
    {
        AppCorrelationTarget? matched = null;

        if (!string.IsNullOrWhiteSpace(candidate.ManifestId) && !string.IsNullOrWhiteSpace(candidate.ManifestAppId))
        {
            matched = targets.FirstOrDefault(t =>
                string.Equals(t.ManifestId, candidate.ManifestId, StringComparison.OrdinalIgnoreCase)
                && string.Equals(t.ManifestAppId, candidate.ManifestAppId, StringComparison.OrdinalIgnoreCase));
        }

        matched ??= FindBestCorrelationTarget(candidate, targets);

        if (matched is null)
        {
            // Fail closed for uncorrelated third-party applications.
            return candidate with
            {
                ContainsPersonalData = true,
                ContainsDpapiSecrets = candidate.ContainsDpapiSecrets,
                AllowKeepIntactWithoutWarning = false
            };
        }

        return candidate with
        {
            ManifestId = matched.ManifestId,
            ManifestAppId = matched.ManifestAppId,
            WingetId = candidate.WingetId ?? matched.WingetIds.FirstOrDefault(),
            RecommendedResaleAction = matched.RecommendedResaleAction,
            ContainsPersonalData = matched.ContainsPersonalData,
            ContainsDpapiSecrets = matched.ContainsDpapiSecrets,
            AllowKeepIntactWithoutWarning = matched.AllowKeepIntactWithoutWarning
        };
    }

    private static AppCorrelationTarget? FindBestCorrelationTarget(
        DetectedApp candidate,
        IReadOnlyList<AppCorrelationTarget> targets)
    {
        if (!string.IsNullOrWhiteSpace(candidate.WingetId))
        {
            var byWinget = targets.FirstOrDefault(t => t.WingetIds.Contains(candidate.WingetId));
            if (byWinget is not null)
            {
                return byWinget;
            }
        }

        if (!string.IsNullOrWhiteSpace(candidate.PackageFamilyName) || candidate.Source == AppInstallSource.MicrosoftStore)
        {
            foreach (var target in targets)
            {
                foreach (var pattern in target.AppxPatterns)
                {
                    if ((!string.IsNullOrWhiteSpace(candidate.PackageFamilyName)
                            && WindowsPathNormalizer.MatchesSimpleWildcard(candidate.PackageFamilyName, pattern))
                        || WindowsPathNormalizer.MatchesSimpleWildcard(candidate.Name, pattern)
                        || WindowsPathNormalizer.MatchesSimpleWildcard(candidate.Id, pattern))
                    {
                        return target;
                    }
                }
            }
        }

        foreach (var target in targets)
        {
            if (string.Equals(candidate.Name, target.AppName, StringComparison.OrdinalIgnoreCase)
                || string.Equals(candidate.Id, target.ManifestAppId, StringComparison.OrdinalIgnoreCase)
                || string.Equals(candidate.Name, target.ManifestAppId, StringComparison.OrdinalIgnoreCase))
            {
                return target;
            }
        }

        if (!string.IsNullOrWhiteSpace(candidate.InstallLocation)
            && WindowsPathNormalizer.TryNormalize(candidate.InstallLocation, out var normInstall, out _))
        {
            foreach (var target in targets)
            {
                foreach (var detectPath in target.DetectPaths)
                {
                    if (WindowsPathNormalizer.IsUnderDirectory(normInstall, detectPath)
                        || WindowsPathNormalizer.IsUnderDirectory(detectPath, normInstall))
                    {
                        return target;
                    }
                }
            }
        }

        return null;
    }

    private static List<DetectedApp> DeduplicateCandidates(List<DetectedApp> candidates)
    {
        var ordered = candidates
            .OrderBy(static a => GetSourceRank(a.Source))
            .ThenBy(static a => a.Id, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var merged = new List<DetectedApp>(ordered.Length);

        foreach (var candidate in ordered)
        {
            var matchIndex = -1;
            for (var i = 0; i < merged.Count; i++)
            {
                if (IsSameApplication(merged[i], candidate))
                {
                    matchIndex = i;
                    break;
                }
            }

            if (matchIndex < 0)
            {
                merged.Add(candidate);
            }
            else
            {
                merged[matchIndex] = MergeAppMetadata(merged[matchIndex], candidate);
            }
        }

        return merged;
    }

    private static bool IsSameApplication(DetectedApp existing, DetectedApp candidate)
    {
        if (!string.IsNullOrWhiteSpace(existing.ManifestId)
            && !string.IsNullOrWhiteSpace(existing.ManifestAppId)
            && string.Equals(existing.ManifestId, candidate.ManifestId, StringComparison.OrdinalIgnoreCase)
            && string.Equals(existing.ManifestAppId, candidate.ManifestAppId, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(existing.WingetId)
            && !string.IsNullOrWhiteSpace(candidate.WingetId)
            && string.Equals(existing.WingetId, candidate.WingetId, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(existing.PackageFamilyName)
            && !string.IsNullOrWhiteSpace(candidate.PackageFamilyName)
            && string.Equals(existing.PackageFamilyName, candidate.PackageFamilyName, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (string.Equals(existing.Name.Trim(), candidate.Name.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return string.Equals(existing.Id, candidate.Id, StringComparison.OrdinalIgnoreCase);
    }

    private static DetectedApp MergeAppMetadata(DetectedApp winner, DetectedApp loser)
    {
        if (GetSourceRank(loser.Source) < GetSourceRank(winner.Source))
        {
            (winner, loser) = (loser, winner);
        }

        var containsPersonal = winner.ContainsPersonalData || loser.ContainsPersonalData;
        var containsDpapi = winner.ContainsDpapiSecrets || loser.ContainsDpapiSecrets;

        return winner with
        {
            Version = FirstNonEmpty(winner.Version, loser.Version),
            Publisher = FirstNonEmpty(winner.Publisher, loser.Publisher),
            WingetId = FirstNonEmpty(winner.WingetId, loser.WingetId),
            PackageFamilyName = FirstNonEmpty(winner.PackageFamilyName, loser.PackageFamilyName),
            InstallLocation = FirstNonEmpty(winner.InstallLocation, loser.InstallLocation),
            UninstallCommand = FirstNonEmpty(winner.UninstallCommand, loser.UninstallCommand),
            QuietUninstallCommand = FirstNonEmpty(winner.QuietUninstallCommand, loser.QuietUninstallCommand),
            ManifestId = FirstNonEmpty(winner.ManifestId, loser.ManifestId),
            ManifestAppId = FirstNonEmpty(winner.ManifestAppId, loser.ManifestAppId),
            ContainsPersonalData = containsPersonal,
            ContainsDpapiSecrets = containsDpapi,
            AllowKeepIntactWithoutWarning = !containsPersonal
                && !containsDpapi
                && (winner.AllowKeepIntactWithoutWarning && loser.AllowKeepIntactWithoutWarning)
        };
    }

    private static int GetSourceRank(AppInstallSource source) => source switch
    {
        AppInstallSource.WinGet => 0,
        AppInstallSource.MicrosoftStore => 1,
        AppInstallSource.RegistryUninstall64 => 2,
        AppInstallSource.RegistryUninstall32 => 3,
        AppInstallSource.Portable => 4,
        AppInstallSource.ManifestDetected => 5,
        _ => 6
    };

    private static string? FirstNonEmpty(string? primary, string? fallback) =>
        !string.IsNullOrWhiteSpace(primary) ? primary : (!string.IsNullOrWhiteSpace(fallback) ? fallback : null);

    private static string? NormalizeOptionalString(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static string SlugifyIdentifier(string raw)
    {
        var sb = new StringBuilder(raw.Length);
        var lastWasDash = true;

        foreach (var c in raw)
        {
            if (char.IsAsciiLetterOrDigit(c))
            {
                sb.Append(char.ToLowerInvariant(c));
                lastWasDash = false;
            }
            else if (!lastWasDash)
            {
                sb.Append('-');
                lastWasDash = true;
            }
        }

        var result = sb.ToString().Trim('-');
        return result.Length >= 2 ? result : $"app-{result}";
    }

    private sealed record AppCorrelationTarget(
        string ManifestId,
        string ManifestAppId,
        string AppName,
        HashSet<string> WingetIds,
        IReadOnlyList<string> AppxPatterns,
        IReadOnlyList<string> DetectPaths,
        ResalePolicyChoice RecommendedResaleAction,
        bool ContainsPersonalData,
        bool ContainsDpapiSecrets,
        bool AllowKeepIntactWithoutWarning);
}
