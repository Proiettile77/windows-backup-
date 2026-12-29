using System.Globalization;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;

namespace WinShift.Core.Planning;

/// <summary>
/// Read-only dry-run planner for Mode 1 (Tier 1 selective/bulk rollback + Tier 2 VSS/System Image guidance).
/// </summary>
public sealed class RevertPlanner : IRevertPlanner
{
    private readonly IPlatformServices _platform;
    private readonly ICryptoProvider _cryptoProvider;
    private readonly IVerifyService _verifyService;
    private readonly IConfirmationTokenService _confirmationTokenService;
    private readonly ILogRedactor _logRedactor;
    private readonly IManifestEngine? _manifestEngine;
    private readonly DryRunDiffBuilder _diffBuilder;
    private readonly BundleArchiveReader _bundleReader;

    public RevertPlanner(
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

    public async Task<RevertPlan> PlanRevertAsync(
        RevertRequest request,
        ReadOnlyMemory<byte> passphraseUtf8,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        using var session = await _bundleReader.OpenVerifiedAsync(
            request.SnapshotDirectory,
            passphraseUtf8,
            requireRevertCapability: true,
            requirePersonalCloneCapability: false,
            cancellationToken).ConfigureAwait(false);

        return await BuildPlanFromSessionAsync(request, session, manifestsDirectory: null, cancellationToken)
            .ConfigureAwait(false);
    }

    internal async Task<RevertPlan> BuildPlanFromSessionAsync(
        RevertRequest request,
        DecryptedBundleSession session,
        string? manifestsDirectory,
        CancellationToken cancellationToken)
    {
        var index = session.Index;
        var selection = request.Selection ?? new RevertSelection();
        var selectedManifests = new HashSet<string>(
            selection.ManifestIds.Where(static id => !string.IsNullOrWhiteSpace(id)).Select(static id => id.Trim()),
            StringComparer.OrdinalIgnoreCase);

        var loadedManifests = await TryLoadManifestsAsync(manifestsDirectory, cancellationToken).ConfigureAwait(false);

        var restoreFiles = selection.RestoreAll || selection.RestoreFiles;
        var restoreRegistry = selection.RestoreAll || selection.RestoreRegistry;
        var restoreServices = (selection.RestoreAll || selection.RestoreServices)
            && (selectedManifests.Count == 0 || selectedManifests.Contains("windows-tweaks") || selectedManifests.Contains("windhawk"));
        var restorePowerPlans = (selection.RestoreAll || selection.RestorePowerPlans)
            && (selectedManifests.Count == 0 || selectedManifests.Contains("windows-tweaks"));
        var restoreScheduledTasks = (selection.RestoreAll || selection.RestoreScheduledTasks)
            && (selectedManifests.Count == 0 || selectedManifests.Contains("windows-tweaks"));
        var restoreAssociations = (selection.RestoreAll || selection.RestoreDefaultAssociations)
            && (selectedManifests.Count == 0 || selectedManifests.Contains("windows-tweaks"));
        var restoreApps = selection.RestoreAll || selection.RestoreApps;

        var operations = new List<PlannedOperation>();
        var targetComponents = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var warnings = new List<string>();
        var tier2Notes = new List<string>();

        if (!string.Equals(index.SourceMachineName, _platform.EnvironmentProvider.MachineName, StringComparison.OrdinalIgnoreCase))
        {
            warnings.Add(
                $"Snapshot was captured on '{index.SourceMachineName}', but current machine is '{_platform.EnvironmentProvider.MachineName}'. For cross-PC migration, prefer 'plan-migrate'/'apply-migrate'.");
        }

        var opSeq = 1;

        // 1. Files
        if (restoreFiles)
        {
            foreach (var entry in index.Entries
                         .OrderBy(static e => e.ManifestId, StringComparer.OrdinalIgnoreCase)
                         .ThenBy(static e => e.ArchiveRelativePath, StringComparer.OrdinalIgnoreCase))
            {
                if (selectedManifests.Count > 0 && !selectedManifests.Contains(entry.ManifestId))
                {
                    continue;
                }

                targetComponents.Add(entry.ManifestId);
                operations.Add(new PlannedOperation(
                    Id: $"rev-file-{opSeq++:D5}",
                    Kind: OperationKind.WriteFile,
                    Risk: OperationRisk.Medium,
                    Target: entry.LogicalPath,
                    Description: $"Restore snapshot file '{entry.LogicalPath}' ({entry.ManifestId}/{entry.RuleId}).",
                    Classification: entry.Classification,
                    EstimatedBytes: entry.SizeBytes,
                    RequiresElevation: true,
                    ManifestId: entry.ManifestId,
                    AppId: entry.AppId));
            }
        }

        // 2. Registry
        if (restoreRegistry)
        {
            foreach (var reg in index.RegistrySnapshots)
            {
                var manifestId = MigrationPlanner.FindManifestForRegistrySnapshot(reg, loadedManifests);
                if (selectedManifests.Count > 0
                    && (manifestId is null || !selectedManifests.Contains(manifestId)))
                {
                    continue;
                }

                if (!string.IsNullOrWhiteSpace(manifestId))
                {
                    targetComponents.Add(manifestId);
                }

                var keyTarget = $"{reg.Hive.ToString().ToUpperInvariant()}\\{reg.SubKey}";
                operations.Add(new PlannedOperation(
                    Id: $"rev-reg-{opSeq++:D5}",
                    Kind: OperationKind.WriteRegistry,
                    Risk: reg.Hive == RegistryHive.Hklm ? OperationRisk.High : OperationRisk.Medium,
                    Target: keyTarget,
                    Description: $"Restore registry subtree '{keyTarget}' ({reg.Values.Count} value(s)).",
                    Classification: DataClassification.Portable,
                    EstimatedBytes: 0,
                    RequiresElevation: true,
                    ManifestId: manifestId));
            }
        }

        // 3. Services
        if (restoreServices)
        {
            foreach (var svc in index.Services.Where(static s => !s.IsProtected).OrderBy(static s => s.ServiceName, StringComparer.OrdinalIgnoreCase))
            {
                var svcManifest = string.Equals(svc.ServiceName, "Windhawk", StringComparison.OrdinalIgnoreCase)
                    ? "windhawk"
                    : "windows-tweaks";
                if (selectedManifests.Count > 0 && !selectedManifests.Contains(svcManifest))
                {
                    continue;
                }

                targetComponents.Add(svcManifest);
                operations.Add(new PlannedOperation(
                    Id: $"rev-svc-{opSeq++:D5}",
                    Kind: OperationKind.ConfigureService,
                    Risk: OperationRisk.Medium,
                    Target: svc.ServiceName,
                    Description: $"Restore service '{svc.ServiceName}' to {svc.StartupType} (running={svc.IsRunning}).",
                    Classification: DataClassification.Portable,
                    EstimatedBytes: 0,
                    RequiresElevation: true,
                    ManifestId: svcManifest));
            }
        }

        // 4. Power Plans
        if (restorePowerPlans)
        {
            foreach (var plan in index.PowerPlans.Where(static p => p.IsActive || !string.IsNullOrWhiteSpace(p.ExportedPowBase64)))
            {
                targetComponents.Add("windows-tweaks");
                operations.Add(new PlannedOperation(
                    Id: $"rev-pwr-{opSeq++:D5}",
                    Kind: OperationKind.ImportPowerPlan,
                    Risk: OperationRisk.Low,
                    Target: plan.Guid,
                    Description: $"Restore power plan '{plan.Name}' ({plan.Guid}).",
                    Classification: DataClassification.Portable,
                    EstimatedBytes: 0,
                    RequiresElevation: true,
                    ManifestId: "windows-tweaks"));
            }
        }

        // 5. Scheduled Tasks
        if (restoreScheduledTasks)
        {
            foreach (var task in index.ScheduledTasks.OrderBy(static t => t.TaskPath, StringComparer.OrdinalIgnoreCase))
            {
                targetComponents.Add("windows-tweaks");
                operations.Add(new PlannedOperation(
                    Id: $"rev-task-{opSeq++:D5}",
                    Kind: OperationKind.ConfigureService,
                    Risk: OperationRisk.Low,
                    Target: task.TaskPath,
                    Description: $"Restore scheduled task '{task.TaskName}' ({task.TaskPath}).",
                    Classification: DataClassification.Portable,
                    EstimatedBytes: 0,
                    RequiresElevation: true,
                    ManifestId: "windows-tweaks"));
            }
        }

        // 6. DISM Default Associations
        if (restoreAssociations && !string.IsNullOrWhiteSpace(index.DismDefaultAssociationsXml))
        {
            targetComponents.Add("windows-tweaks");
            operations.Add(new PlannedOperation(
                Id: $"rev-dism-{opSeq++:D5}",
                Kind: OperationKind.ImportDismAssociations,
                Risk: OperationRisk.Medium,
                Target: "DISM:DefaultAppAssociations",
                Description: "Restore OEM default application associations via DISM.",
                Classification: DataClassification.Portable,
                EstimatedBytes: index.DismDefaultAssociationsXml.Length,
                RequiresElevation: true,
                ManifestId: "windows-tweaks"));
        }

        // 7. Installed apps via WinGet
        if (restoreApps)
        {
            var existingApps = await _platform.AppInventoryProvider.DetectAllAsync(cancellationToken).ConfigureAwait(false);
            var existingWingetIds = existingApps
                .Where(static a => !string.IsNullOrWhiteSpace(a.WingetId))
                .Select(static a => a.WingetId!)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            foreach (var app in index.InstalledApps.OrderBy(static a => a.Id, StringComparer.OrdinalIgnoreCase))
            {
                if (string.IsNullOrWhiteSpace(app.WingetId) || existingWingetIds.Contains(app.WingetId))
                {
                    continue;
                }

                if (selectedManifests.Count > 0 && (string.IsNullOrWhiteSpace(app.ManifestId) || !selectedManifests.Contains(app.ManifestId)))
                {
                    continue;
                }

                if (!string.IsNullOrWhiteSpace(app.ManifestId))
                {
                    targetComponents.Add(app.ManifestId);
                }

                operations.Add(new PlannedOperation(
                    Id: $"rev-app-{opSeq++:D5}",
                    Kind: OperationKind.InstallApp,
                    Risk: OperationRisk.Low,
                    Target: app.WingetId,
                    Description: $"Reinstall app '{app.Name}' via WinGet ({app.WingetId}).",
                    Classification: DataClassification.Portable,
                    EstimatedBytes: 0,
                    RequiresElevation: true,
                    ManifestId: app.ManifestId,
                    AppId: app.Id));
            }
        }

        // 8. Optional Tier 2 Recovery Hook
        if (request.Tier2RecoveryHook is not null)
        {
            operations.Add(new PlannedOperation(
                Id: $"rev-tier2-{opSeq++:D5}",
                Kind: OperationKind.InvokeSystemImageHook,
                Risk: OperationRisk.High,
                Target: request.Tier2RecoveryHook.TargetVolumeOrPath,
                Description: $"Invoke Tier 2 {request.Tier2RecoveryHook.Kind} recovery hook targeting '{request.Tier2RecoveryHook.TargetVolumeOrPath}'.",
                Classification: DataClassification.Portable,
                EstimatedBytes: 0,
                RequiresElevation: true));
        }

        if (request.IncludeTier2Guidance)
        {
            tier2Notes.Add("Tier 1 rollback restores registry subtrees, services, power plans, Windhawk, Antigravity, and WinGet app inventory from the verified encrypted .wshift snapshot.");
            if (session.Metadata.IncludesTier2RestorePoint)
            {
                tier2Notes.Add("Tier 2 Windows System Restore Point was recorded alongside this snapshot (launch 'rstrui.exe' or WinRE System Restore for full OS volume state rollback).");
            }

            if (!string.IsNullOrWhiteSpace(session.Metadata.Tier2HookLabel))
            {
                tier2Notes.Add($"Tier 2 System Image Hook recorded: '{session.Metadata.Tier2HookLabel}'. See docs/RECOVERY_GUIDE.md for WinRE bare-metal wbadmin/DISM recovery.");
            }
            else
            {
                tier2Notes.Add("For bare-metal OS rollback after a cancelled resale, follow docs/RECOVERY_GUIDE.md (WinRE + wbadmin / DISM WIM + bcdboot).");
            }
        }

        var deterministicParams = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["bundleId"] = index.BundleId,
            ["manifestIds"] = string.Join(",", selectedManifests.OrderBy(static s => s, StringComparer.OrdinalIgnoreCase)),
            ["restoreAll"] = selection.RestoreAll.ToString(CultureInfo.InvariantCulture),
            ["restoreApps"] = restoreApps.ToString(CultureInfo.InvariantCulture),
            ["restoreDefaultAssociations"] = restoreAssociations.ToString(CultureInfo.InvariantCulture),
            ["restoreFiles"] = restoreFiles.ToString(CultureInfo.InvariantCulture),
            ["restorePowerPlans"] = restorePowerPlans.ToString(CultureInfo.InvariantCulture),
            ["restoreRegistry"] = restoreRegistry.ToString(CultureInfo.InvariantCulture),
            ["restoreScheduledTasks"] = restoreScheduledTasks.ToString(CultureInfo.InvariantCulture),
            ["restoreServices"] = restoreServices.ToString(CultureInfo.InvariantCulture),
            ["snapshotDirectory"] = session.NormalizedBundleDirectory,
            ["tier2HookKind"] = request.Tier2RecoveryHook?.Kind.ToString() ?? "None"
        };

        var dryRunPlan = _diffBuilder.Build(
            WinShiftOperationMode.Revert,
            operations,
            warnings,
            index.DpapiItems,
            deterministicParams,
            forceRequiresElevation: true);

        return new RevertPlan(
            Plan: dryRunPlan,
            BundleId: index.BundleId,
            SnapshotCreatedAtUtc: index.CreatedAtUtc,
            Selection: selection,
            TargetComponents: targetComponents.OrderBy(static c => c, StringComparer.OrdinalIgnoreCase).ToArray(),
            Tier2Notes: tier2Notes);
    }

    private async Task<IReadOnlyList<ManifestDefinition>> TryLoadManifestsAsync(
        string? manifestsDirectory,
        CancellationToken cancellationToken)
    {
        if (_manifestEngine is null || string.IsNullOrWhiteSpace(manifestsDirectory))
        {
            return [];
        }

        try
        {
            return await _manifestEngine.LoadAllAsync(manifestsDirectory, null, cancellationToken).ConfigureAwait(false);
        }
        catch (WinShiftException)
        {
            return [];
        }
    }
}
