using System.Globalization;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Core.Planning;

/// <summary>
/// Read-only dry-run planner for Mode 2 (Exact Personal Clone cross-PC migration).
/// Explicitly separates <c>portable</c> and <c>personal-sensitive</c> items from
/// <c>machine-bound-dpapi</c> stores, never planning raw cross-PC copies of DPAPI blobs.
/// </summary>
public sealed class MigrationPlanner : IMigrationPlanner
{
    private readonly IPlatformServices _platform;
    private readonly ICryptoProvider _cryptoProvider;
    private readonly IVerifyService _verifyService;
    private readonly IConfirmationTokenService _confirmationTokenService;
    private readonly ILogRedactor _logRedactor;
    private readonly IManifestEngine? _manifestEngine;
    private readonly DryRunDiffBuilder _diffBuilder;
    private readonly BundleArchiveReader _bundleReader;

    public MigrationPlanner(
        IPlatformServices platform,
        ICryptoProvider cryptoProvider,
        IVerifyService verifyService,
        IConfirmationTokenService confirmationTokenService,
        ILogRedactor logRedactor,
        IManifestEngine? manifestEngine = null)
    {
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));
        _cryptoProvider = cryptoProvider ?? throw new ArgumentNullException(nameof(cryptoProvider));
        _verifyService = verifyService ?? throw new ArgumentNullException(nameof(verifyService));
        _confirmationTokenService = confirmationTokenService ?? throw new ArgumentNullException(nameof(confirmationTokenService));
        _logRedactor = logRedactor ?? throw new ArgumentNullException(nameof(logRedactor));
        _manifestEngine = manifestEngine;
        _diffBuilder = new DryRunDiffBuilder(_confirmationTokenService, _platform.Clock);
        _bundleReader = new BundleArchiveReader(_platform, _cryptoProvider, _verifyService, _logRedactor);
    }

    public async Task<MigrationPlan> PlanMigrationAsync(
        MigrationRequest request,
        ReadOnlyMemory<byte> passphraseUtf8,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        using var session = await _bundleReader.OpenVerifiedAsync(
            request.BundleDirectory,
            passphraseUtf8,
            requireRevertCapability: false,
            requirePersonalCloneCapability: true,
            cancellationToken).ConfigureAwait(false);

        return await BuildPlanFromSessionAsync(request, session, cancellationToken).ConfigureAwait(false);
    }

    internal async Task<MigrationPlan> BuildPlanFromSessionAsync(
        MigrationRequest request,
        DecryptedBundleSession session,
        CancellationToken cancellationToken)
    {
        var index = session.Index;
        var selectedManifestIds = BuildSelectedManifestSet(request.IncludeManifestIds);
        var loadedManifests = await TryLoadManifestsAsync(request.ManifestsDirectory, request.AdditionalManifestDirectories, cancellationToken)
            .ConfigureAwait(false);

        var operations = new List<PlannedOperation>();
        var portableItems = new List<string>();
        var personalItems = new List<string>();
        var dpapiExclusions = new List<DpapiGuidanceItem>();
        var seenDpapiKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var warnings = new List<string>();
        var crossMachineWarnings = new List<string>();

        var targetMachine = _platform.EnvironmentProvider.MachineName;
        var targetOs = _platform.EnvironmentProvider.OsVersion;
        var targetProfile = _platform.EnvironmentProvider.UserProfilePath;

        var isDifferentMachine = !string.Equals(index.SourceMachineName, targetMachine, StringComparison.OrdinalIgnoreCase);
        if (isDifferentMachine)
        {
            var warning = $"Cross-machine migration detected ('{index.SourceMachineName}' -> '{targetMachine}'): machine-bound DPAPI secrets are excluded and require guided export or clean re-login.";
            crossMachineWarnings.Add(warning);
            warnings.Add(warning);
        }

        if (!string.Equals(index.SourceOsVersion, targetOs, StringComparison.OrdinalIgnoreCase))
        {
            var osWarning = $"OS version difference detected ('{index.SourceOsVersion}' -> '{targetOs}'): hardware/OS-specific caches (e.g., Windhawk Engine\\Symbols) are skipped.";
            crossMachineWarnings.Add(osWarning);
            warnings.Add(osWarning);
        }

        // Seed DPAPI exclusions captured in the snapshot index (filtered by selected manifests if specified).
        foreach (var item in index.DpapiItems)
        {
            if (selectedManifestIds.Count > 0 && !selectedManifestIds.Contains(item.ManifestId))
            {
                continue;
            }

            AddDpapiGuidance(dpapiExclusions, seenDpapiKeys, item);
        }

        // 1. Files (honest 3-way separation + user profile path remapping).
        var opSeq = 1;
        if (request.RestoreFiles)
        {
            var orderedEntries = index.Entries
                .OrderBy(static e => e.ManifestId, StringComparer.OrdinalIgnoreCase)
                .ThenBy(static e => e.ArchiveRelativePath, StringComparer.OrdinalIgnoreCase);

            foreach (var entry in orderedEntries)
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (selectedManifestIds.Count > 0 && !selectedManifestIds.Contains(entry.ManifestId))
                {
                    continue;
                }

                // Cross-PC guard: NEVER restore OS-specific Windhawk symbol caches or manifest-excluded rules.
                if (IsExcludedOnMigrate(entry, loadedManifests))
                {
                    continue;
                }

                var remappedTarget = RemapUserProfilePath(entry.LogicalPath, index.SourceUserProfilePath, targetProfile);

                // NON-NEGOTIABLE DPAPI INVARIANT: Never plan WriteFile for machine-bound DPAPI blobs.
                if (entry.Classification == DataClassification.Dpapi || IsRuleDpapi(entry, loadedManifests))
                {
                    var guidance = new DpapiGuidanceItem(
                        ManifestId: entry.ManifestId,
                        AppId: entry.AppId,
                        ItemId: entry.RuleId,
                        TargetPath: remappedTarget,
                        Reason: "Protected by Windows DPAPI / Chromium ABE v20 (bound to source machine/user SID).",
                        RecommendedAction: "Use native browser/app sync or sign in cleanly on the target PC.");
                    AddDpapiGuidance(dpapiExclusions, seenDpapiKeys, guidance);

                    operations.Add(new PlannedOperation(
                        Id: $"mig-dpapi-{opSeq++:D5}",
                        Kind: OperationKind.SkipDpapiWithGuidance,
                        Risk: OperationRisk.Info,
                        Target: remappedTarget,
                        Description: $"Skip machine-bound DPAPI artifact '{entry.RuleId}' and emit guided re-login instructions.",
                        Classification: DataClassification.Dpapi,
                        EstimatedBytes: 0,
                        RequiresElevation: false,
                        ManifestId: entry.ManifestId,
                        AppId: entry.AppId));
                    continue;
                }

                if (entry.Classification == DataClassification.Portable)
                {
                    portableItems.Add(remappedTarget);
                }
                else
                {
                    personalItems.Add(remappedTarget);
                }

                var requiresElevation = RequiresElevationForPath(remappedTarget, targetProfile);
                operations.Add(new PlannedOperation(
                    Id: $"mig-file-{opSeq++:D5}",
                    Kind: OperationKind.WriteFile,
                    Risk: entry.Classification == DataClassification.Personal ? OperationRisk.Medium : OperationRisk.Low,
                    Target: remappedTarget,
                    Description: $"Restore {entry.Classification.ToDisplayLabel()} file from '{entry.ManifestId}/{entry.RuleId}'.",
                    Classification: entry.Classification,
                    EstimatedBytes: entry.SizeBytes,
                    RequiresElevation: requiresElevation,
                    ManifestId: entry.ManifestId,
                    AppId: entry.AppId));
            }
        }

        // Emit SkipDpapiWithGuidance ops for index-level DPAPI notices that had no archived file entry.
        foreach (var dpapi in dpapiExclusions)
        {
            var remapped = RemapUserProfilePath(dpapi.TargetPath, index.SourceUserProfilePath, targetProfile);
            if (!operations.Any(o => o.Kind == OperationKind.SkipDpapiWithGuidance && string.Equals(o.Target, remapped, StringComparison.OrdinalIgnoreCase)))
            {
                operations.Add(new PlannedOperation(
                    Id: $"mig-dpapi-{opSeq++:D5}",
                    Kind: OperationKind.SkipDpapiWithGuidance,
                    Risk: OperationRisk.Info,
                    Target: remapped,
                    Description: $"Skip DPAPI store '{dpapi.ItemId}': {dpapi.RecommendedAction}",
                    Classification: DataClassification.Dpapi,
                    EstimatedBytes: 0,
                    RequiresElevation: false,
                    ManifestId: dpapi.ManifestId,
                    AppId: dpapi.AppId));
            }
        }

        // 2. Registry snapshots (filtered by selected manifests, never importing DPAPI keys).
        if (request.RestoreRegistry)
        {
            foreach (var snapshot in index.RegistrySnapshots)
            {
                var matchedManifestId = FindManifestForRegistrySnapshot(snapshot, loadedManifests);
                if (selectedManifestIds.Count > 0
                    && (matchedManifestId is null || !selectedManifestIds.Contains(matchedManifestId)))
                {
                    continue;
                }

                if (IsDpapiRegistryKey(snapshot, loadedManifests))
                {
                    var keyTarget = $"{snapshot.Hive.ToString().ToUpperInvariant()}\\{snapshot.SubKey}";
                    AddDpapiGuidance(
                        dpapiExclusions,
                        seenDpapiKeys,
                        new DpapiGuidanceItem(
                            ManifestId: matchedManifestId ?? "dev-tools",
                            AppId: null,
                            ItemId: snapshot.SubKey,
                            TargetPath: keyTarget,
                            Reason: "Registry subtree contains Windows DPAPI-protected key material (e.g., OpenSSH Agent\\Keys).",
                            RecommendedAction: "Re-import private keys via 'ssh-add' on the target PC."));
                    continue;
                }

                var targetKey = $"{snapshot.Hive.ToString().ToUpperInvariant()}\\{snapshot.SubKey}";
                operations.Add(new PlannedOperation(
                    Id: $"mig-reg-{opSeq++:D5}",
                    Kind: OperationKind.WriteRegistry,
                    Risk: snapshot.Hive == RegistryHive.Hklm ? OperationRisk.Medium : OperationRisk.Low,
                    Target: targetKey,
                    Description: $"Restore registry subtree '{targetKey}' ({snapshot.Values.Count} value(s)).",
                    Classification: DataClassification.Portable,
                    EstimatedBytes: 0,
                    RequiresElevation: snapshot.Hive == RegistryHive.Hklm,
                    ManifestId: matchedManifestId));
            }
        }

        // 3. Apps to install via WinGet (skip already installed apps on target PC).
        var appsToInstall = new List<DetectedApp>();
        if (request.InstallAppsViaWinget)
        {
            var existingApps = await _platform.AppInventoryProvider.DetectAllAsync(cancellationToken).ConfigureAwait(false);
            var existingWingetIds = existingApps
                .Where(static a => !string.IsNullOrWhiteSpace(a.WingetId))
                .Select(static a => a.WingetId!)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            foreach (var app in index.InstalledApps.OrderBy(static a => a.Id, StringComparer.OrdinalIgnoreCase))
            {
                if (string.IsNullOrWhiteSpace(app.WingetId))
                {
                    continue;
                }

                if (selectedManifestIds.Count > 0)
                {
                    var appManifestId = app.ManifestId;
                    if (string.IsNullOrWhiteSpace(appManifestId) || !selectedManifestIds.Contains(appManifestId))
                    {
                        continue;
                    }
                }

                if (existingWingetIds.Contains(app.WingetId))
                {
                    continue;
                }

                appsToInstall.Add(app);
                operations.Add(new PlannedOperation(
                    Id: $"mig-app-{opSeq++:D5}",
                    Kind: OperationKind.InstallApp,
                    Risk: OperationRisk.Low,
                    Target: app.WingetId,
                    Description: $"Install '{app.Name}' via WinGet ({app.WingetId}{(string.IsNullOrWhiteSpace(app.Version) ? string.Empty : $" v{app.Version}")}).",
                    Classification: DataClassification.Portable,
                    EstimatedBytes: 0,
                    RequiresElevation: false,
                    ManifestId: app.ManifestId,
                    AppId: app.Id));
            }
        }

        // 4. Services & Power Plans (only when windows-tweaks is included or no manifest filter is set).
        if (request.RestoreServicesAndPowerPlans && (selectedManifestIds.Count == 0 || selectedManifestIds.Contains("windows-tweaks")))
        {
            foreach (var svc in index.Services.Where(static s => !s.IsProtected).OrderBy(static s => s.ServiceName, StringComparer.OrdinalIgnoreCase))
            {
                operations.Add(new PlannedOperation(
                    Id: $"mig-svc-{opSeq++:D5}",
                    Kind: OperationKind.ConfigureService,
                    Risk: OperationRisk.Medium,
                    Target: svc.ServiceName,
                    Description: $"Set service '{svc.ServiceName}' startup type to {svc.StartupType}.",
                    Classification: DataClassification.Portable,
                    EstimatedBytes: 0,
                    RequiresElevation: true,
                    ManifestId: "windows-tweaks"));
            }

            foreach (var plan in index.PowerPlans.Where(static p => p.IsActive || !string.IsNullOrWhiteSpace(p.ExportedPowBase64)))
            {
                operations.Add(new PlannedOperation(
                    Id: $"mig-pwr-{opSeq++:D5}",
                    Kind: OperationKind.ImportPowerPlan,
                    Risk: OperationRisk.Low,
                    Target: plan.Guid,
                    Description: $"Import/activate power plan '{plan.Name}' ({plan.Guid}).",
                    Classification: DataClassification.Portable,
                    EstimatedBytes: 0,
                    RequiresElevation: true,
                    ManifestId: "windows-tweaks"));
            }
        }

        // 5. Default associations via DISM.
        if (request.RestoreDefaultAssociations
            && !string.IsNullOrWhiteSpace(index.DismDefaultAssociationsXml)
            && (selectedManifestIds.Count == 0 || selectedManifestIds.Contains("windows-tweaks")))
        {
            operations.Add(new PlannedOperation(
                Id: $"mig-dism-{opSeq++:D5}",
                Kind: OperationKind.ImportDismAssociations,
                Risk: OperationRisk.Medium,
                Target: "DISM:DefaultAppAssociations",
                Description: "Import OEM default application associations via DISM (UCPD-safe).",
                Classification: DataClassification.Portable,
                EstimatedBytes: index.DismDefaultAssociationsXml.Length,
                RequiresElevation: true,
                ManifestId: "windows-tweaks"));
        }

        var deterministicParams = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["bundleDirectory"] = session.NormalizedBundleDirectory,
            ["bundleId"] = index.BundleId,
            ["includeManifestIds"] = string.Join(",", selectedManifestIds.OrderBy(static s => s, StringComparer.OrdinalIgnoreCase)),
            ["installAppsViaWinget"] = request.InstallAppsViaWinget.ToString(CultureInfo.InvariantCulture),
            ["restoreDefaultAssociations"] = request.RestoreDefaultAssociations.ToString(CultureInfo.InvariantCulture),
            ["restoreFiles"] = request.RestoreFiles.ToString(CultureInfo.InvariantCulture),
            ["restoreRegistry"] = request.RestoreRegistry.ToString(CultureInfo.InvariantCulture),
            ["restoreServicesAndPowerPlans"] = request.RestoreServicesAndPowerPlans.ToString(CultureInfo.InvariantCulture),
            ["targetUserProfile"] = targetProfile
        };

        var dryRunPlan = _diffBuilder.Build(
            WinShiftOperationMode.Migrate,
            operations,
            warnings,
            dpapiExclusions,
            deterministicParams);

        return new MigrationPlan(
            Plan: dryRunPlan,
            BundleId: index.BundleId,
            SourceMachineName: index.SourceMachineName,
            SourceOsVersion: index.SourceOsVersion,
            PortableItemsToRestore: portableItems,
            PersonalItemsToRestore: personalItems,
            DpapiExclusions: dpapiExclusions,
            AppsToInstall: appsToInstall,
            CrossMachineWarnings: crossMachineWarnings);
    }

    internal static string RemapUserProfilePath(string logicalPath, string sourceProfilePath, string targetProfilePath)
    {
        if (!WindowsPathNormalizer.TryNormalize(logicalPath, out var normalizedLogical, out _))
        {
            return logicalPath;
        }

        if (string.IsNullOrWhiteSpace(sourceProfilePath) || string.IsNullOrWhiteSpace(targetProfilePath))
        {
            return normalizedLogical;
        }

        var normalizedSource = WindowsPathNormalizer.Normalize(sourceProfilePath).TrimEnd('\\');
        var normalizedTarget = WindowsPathNormalizer.Normalize(targetProfilePath).TrimEnd('\\');

        if (string.Equals(normalizedLogical, normalizedSource, StringComparison.OrdinalIgnoreCase))
        {
            return normalizedTarget;
        }

        var prefixWithSlash = normalizedSource + "\\";
        if (normalizedLogical.StartsWith(prefixWithSlash, StringComparison.OrdinalIgnoreCase))
        {
            var suffix = normalizedLogical[prefixWithSlash.Length..];
            return WindowsPathNormalizer.Combine(normalizedTarget, suffix);
        }

        return normalizedLogical;
    }

    internal static bool IsExcludedOnMigrate(SnapshotIndexEntry entry, IReadOnlyList<ManifestDefinition> manifests)
    {
        // Always exclude OS-specific multi-GB Windhawk symbol caches across PCs.
        if (entry.LogicalPath.Contains(@"\Windhawk\Engine\Symbols", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var manifest = manifests.FirstOrDefault(m => string.Equals(m.Id, entry.ManifestId, StringComparison.OrdinalIgnoreCase));
        var rule = manifest?.Paths.FirstOrDefault(p => string.Equals(p.Id, entry.RuleId, StringComparison.OrdinalIgnoreCase));
        return rule?.MigrateAction == ManifestMigrateAction.Exclude;
    }

    internal static bool IsRuleDpapi(SnapshotIndexEntry entry, IReadOnlyList<ManifestDefinition> manifests)
    {
        var manifest = manifests.FirstOrDefault(m => string.Equals(m.Id, entry.ManifestId, StringComparison.OrdinalIgnoreCase));
        var rule = manifest?.Paths.FirstOrDefault(p => string.Equals(p.Id, entry.RuleId, StringComparison.OrdinalIgnoreCase));
        if (rule is not null)
        {
            if (rule.Classification == DataClassification.Dpapi || rule.MigrateAction == ManifestMigrateAction.SkipDpapiWithGuidance)
            {
                return true;
            }
        }

        // Defense-in-depth for well-known Chromium/Electron/Steam DPAPI stores.
        var fileName = WindowsPathNormalizer.GetFileName(entry.LogicalPath);
        if (string.Equals(fileName, "Local State", StringComparison.OrdinalIgnoreCase)
            || string.Equals(fileName, "Cookies", StringComparison.OrdinalIgnoreCase)
            || string.Equals(fileName, "Login Data", StringComparison.OrdinalIgnoreCase)
            || string.Equals(fileName, "Web Data", StringComparison.OrdinalIgnoreCase)
            || string.Equals(fileName, "Secure Preferences", StringComparison.OrdinalIgnoreCase)
            || string.Equals(fileName, "local.vdf", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    internal static bool IsDpapiRegistryKey(RegistryKeySnapshot snapshot, IReadOnlyList<ManifestDefinition> manifests)
    {
        if (snapshot.SubKey.Contains(@"OpenSSH\Agent\Keys", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        foreach (var manifest in manifests)
        {
            foreach (var rule in manifest.RegistryKeys)
            {
                if (rule.Hive == snapshot.Hive
                    && snapshot.SubKey.StartsWith(rule.SubKey, StringComparison.OrdinalIgnoreCase)
                    && (rule.Classification == DataClassification.Dpapi || rule.MigrateAction == ManifestMigrateAction.SkipDpapiWithGuidance))
                {
                    return true;
                }
            }
        }

        return false;
    }

    internal static string? FindManifestForRegistrySnapshot(RegistryKeySnapshot snapshot, IReadOnlyList<ManifestDefinition> manifests)
    {
        foreach (var manifest in manifests)
        {
            foreach (var rule in manifest.RegistryKeys)
            {
                if (rule.Hive == snapshot.Hive
                    && (string.Equals(snapshot.SubKey, rule.SubKey, StringComparison.OrdinalIgnoreCase)
                        || snapshot.SubKey.StartsWith(rule.SubKey + "\\", StringComparison.OrdinalIgnoreCase)))
                {
                    return manifest.Id;
                }
            }
        }

        if (snapshot.SubKey.Contains("Windhawk", StringComparison.OrdinalIgnoreCase))
        {
            return "windhawk";
        }

        if (snapshot.SubKey.Contains("OpenSSH", StringComparison.OrdinalIgnoreCase))
        {
            return "dev-tools";
        }

        return "windows-tweaks";
    }

    internal static bool RequiresElevationForPath(string normalizedPath, string userProfilePath)
    {
        var normalizedProfile = WindowsPathNormalizer.Normalize(userProfilePath).TrimEnd('\\');
        if (normalizedPath.StartsWith(normalizedProfile + "\\", StringComparison.OrdinalIgnoreCase)
            || string.Equals(normalizedPath, normalizedProfile, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return normalizedPath.StartsWith(@"C:\ProgramData\", StringComparison.OrdinalIgnoreCase)
            || normalizedPath.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase)
            || normalizedPath.StartsWith(@"C:\Program Files", StringComparison.OrdinalIgnoreCase);
    }

    private async Task<IReadOnlyList<ManifestDefinition>> TryLoadManifestsAsync(
        string? manifestsDirectory,
        IReadOnlyList<string> additionalDirectories,
        CancellationToken cancellationToken)
    {
        if (_manifestEngine is null || string.IsNullOrWhiteSpace(manifestsDirectory))
        {
            return [];
        }

        try
        {
            return await _manifestEngine.LoadAllAsync(manifestsDirectory, additionalDirectories, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (WinShiftException)
        {
            return [];
        }
    }

    private static HashSet<string> BuildSelectedManifestSet(IReadOnlyList<string> ids)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var id in ids)
        {
            if (!string.IsNullOrWhiteSpace(id))
            {
                set.Add(id.Trim());
            }
        }

        return set;
    }

    private static void AddDpapiGuidance(
        List<DpapiGuidanceItem> list,
        HashSet<string> seenKeys,
        DpapiGuidanceItem item)
    {
        var key = $"{item.ManifestId}|{item.ItemId}|{item.TargetPath}";
        if (seenKeys.Add(key))
        {
            list.Add(item);
        }
    }
}
