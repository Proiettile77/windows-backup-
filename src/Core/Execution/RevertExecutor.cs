using System.Security.Cryptography;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Planning;

namespace WinShift.Core.Execution;

/// <summary>
/// Dry-run-first executor for Mode 1 (Full Snapshot &amp; Selective/Bulk Tier 1 Revert + Tier 2 VSS/Image hooks).
/// Enforces confirmation token matching, Administrator elevation, and inner SHA-256 integrity verification.
/// </summary>
public sealed class RevertExecutor : IRevertExecutor
{
    private readonly IPlatformServices _platform;
    private readonly ICryptoProvider _cryptoProvider;
    private readonly IVerifyService _verifyService;
    private readonly ISha256ChecksumService _checksumService;
    private readonly IConfirmationTokenService _confirmationTokenService;
    private readonly ILogRedactor _logRedactor;
    private readonly RevertPlanner _planner;
    private readonly BundleArchiveReader _bundleReader;

    public RevertExecutor(
        IPlatformServices platform,
        ICryptoProvider cryptoProvider,
        IVerifyService verifyService,
        ISha256ChecksumService checksumService,
        IConfirmationTokenService confirmationTokenService,
        ILogRedactor logRedactor,
        IManifestEngine? manifestEngine = null)
    {
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));
        _cryptoProvider = cryptoProvider ?? throw new ArgumentNullException(nameof(cryptoProvider));
        _verifyService = verifyService ?? throw new ArgumentNullException(nameof(verifyService));
        _checksumService = checksumService ?? throw new ArgumentNullException(nameof(checksumService));
        _confirmationTokenService = confirmationTokenService ?? throw new ArgumentNullException(nameof(confirmationTokenService));
        _logRedactor = logRedactor ?? throw new ArgumentNullException(nameof(logRedactor));
        _planner = new RevertPlanner(platform, cryptoProvider, verifyService, confirmationTokenService, logRedactor, manifestEngine);
        _bundleReader = new BundleArchiveReader(platform, cryptoProvider, verifyService, logRedactor);
    }

    public async Task<RevertResult> ApplyRevertAsync(
        RevertRequest request,
        ReadOnlyMemory<byte> passphraseUtf8,
        string? confirmationToken,
        bool dryRun = true,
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

        var plan = await _planner.BuildPlanFromSessionAsync(request, session, manifestsDirectory: null, cancellationToken)
            .ConfigureAwait(false);

        if (dryRun)
        {
            return new RevertResult(
                Succeeded: true,
                ExitCode: WinShiftExitCode.Success,
                WasDryRun: true,
                Plan: plan,
                FilesRestoredCount: 0,
                RegistryKeysRestoredCount: 0,
                ServicesRestoredCount: 0,
                PowerPlansRestoredCount: 0,
                ScheduledTasksRestoredCount: 0,
                AppsRestoredCount: 0,
                Warnings: plan.Plan.Warnings);
        }

        // 1. Validate confirmation token FIRST (Exit 4, zero mutations).
        if (!_confirmationTokenService.ValidateToken(plan.Plan, confirmationToken))
        {
            return new RevertResult(
                Succeeded: false,
                ExitCode: WinShiftExitCode.ConfirmationRequired,
                WasDryRun: false,
                Plan: plan,
                FilesRestoredCount: 0,
                RegistryKeysRestoredCount: 0,
                ServicesRestoredCount: 0,
                PowerPlansRestoredCount: 0,
                ScheduledTasksRestoredCount: 0,
                AppsRestoredCount: 0,
                Warnings: plan.Plan.Warnings,
                ErrorMessage: "Dry-run confirmation token is missing or does not match the current revert plan.");
        }

        // 2. Enforce Administrator elevation (Exit 6, zero mutations).
        if (!_platform.PrivilegeChecker.IsElevated())
        {
            return new RevertResult(
                Succeeded: false,
                ExitCode: WinShiftExitCode.ElevationRequired,
                WasDryRun: false,
                Plan: plan,
                FilesRestoredCount: 0,
                RegistryKeysRestoredCount: 0,
                ServicesRestoredCount: 0,
                PowerPlansRestoredCount: 0,
                ScheduledTasksRestoredCount: 0,
                AppsRestoredCount: 0,
                Warnings: plan.Plan.Warnings,
                ErrorMessage: "Administrator elevation (UAC) is required to apply system snapshot revert.");
        }

        var selection = request.Selection ?? new RevertSelection();
        var selectedManifests = new HashSet<string>(
            selection.ManifestIds.Where(static id => !string.IsNullOrWhiteSpace(id)).Select(static id => id.Trim()),
            StringComparer.OrdinalIgnoreCase);

        var restoreFiles = selection.RestoreAll || selection.RestoreFiles;
        var restoreRegistry = selection.RestoreAll || selection.RestoreRegistry;
        var restoreServices = (selection.RestoreAll || selection.RestoreServices)
            && (selectedManifests.Count == 0 || selectedManifests.Contains("windows-tweaks") || selectedManifests.Contains("windhawk"));
        var restorePowerPlans = (selection.RestoreAll || selection.RestorePowerPlans)
            && (selectedManifests.Count == 0 || selectedManifests.Contains("windows-tweaks"));
        var restoreTasks = (selection.RestoreAll || selection.RestoreScheduledTasks)
            && (selectedManifests.Count == 0 || selectedManifests.Contains("windows-tweaks"));
        var restoreDism = (selection.RestoreAll || selection.RestoreDefaultAssociations)
            && (selectedManifests.Count == 0 || selectedManifests.Contains("windows-tweaks"));
        var restoreApps = selection.RestoreAll || selection.RestoreApps;

        var warnings = new List<string>(plan.Plan.Warnings);
        var filesRestored = 0;
        var registryRestored = 0;
        var servicesRestored = 0;
        var powerPlansRestored = 0;
        var tasksRestored = 0;
        var appsRestored = 0;
        var index = session.Index;

        // 1. Files
        if (restoreFiles)
        {
            foreach (var entry in index.Entries)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (selectedManifests.Count > 0 && !selectedManifests.Contains(entry.ManifestId))
                {
                    continue;
                }

                var bytes = await session.ExtractVerifiedEntryBytesAsync(entry, _checksumService, cancellationToken)
                    .ConfigureAwait(false);
                try
                {
                    var parentDir = WindowsPathNormalizer.GetParent(entry.LogicalPath);
                    if (!string.IsNullOrEmpty(parentDir))
                    {
                        _platform.FileSystem.CreateDirectory(parentDir);
                    }

                    await _platform.FileSystem.WriteAllBytesAsync(entry.LogicalPath, bytes, cancellationToken).ConfigureAwait(false);
                    filesRestored++;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(bytes);
                }
            }
        }

        // 2. Registry
        if (restoreRegistry)
        {
            foreach (var reg in index.RegistrySnapshots)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var manifestId = MigrationPlanner.FindManifestForRegistrySnapshot(reg, []);
                if (selectedManifests.Count > 0
                    && (manifestId is null || !selectedManifests.Contains(manifestId)))
                {
                    continue;
                }

                await _platform.RegistryService.ImportSubtreeAsync(reg, cancellationToken).ConfigureAwait(false);
                registryRestored++;
            }
        }

        // 3. Services
        if (restoreServices)
        {
            foreach (var svc in index.Services.Where(static s => !s.IsProtected))
            {
                var svcManifest = string.Equals(svc.ServiceName, "Windhawk", StringComparison.OrdinalIgnoreCase)
                    ? "windhawk"
                    : "windows-tweaks";
                if (selectedManifests.Count > 0 && !selectedManifests.Contains(svcManifest))
                {
                    continue;
                }

                try
                {
                    await _platform.SystemStateProvider.SetServiceStartupTypeAsync(svc.ServiceName, svc.StartupType, cancellationToken)
                        .ConfigureAwait(false);
                    if (svc.IsRunning)
                    {
                        await _platform.SystemStateProvider.StartServiceAsync(svc.ServiceName, cancellationToken).ConfigureAwait(false);
                    }
                    else
                    {
                        await _platform.SystemStateProvider.StopServiceAsync(svc.ServiceName, cancellationToken).ConfigureAwait(false);
                    }

                    servicesRestored++;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    warnings.Add(_logRedactor.Redact($"Service '{svc.ServiceName}' restore warning: {ex.Message}"));
                }
            }
        }

        // 4. Power Plans
        if (restorePowerPlans)
        {
            foreach (var powerPlan in index.PowerPlans.Where(static p => p.IsActive || !string.IsNullOrWhiteSpace(p.ExportedPowBase64)))
            {
                try
                {
                    if (!string.IsNullOrWhiteSpace(powerPlan.ExportedPowBase64))
                    {
                        var tempDir = WindowsPathNormalizer.Combine(_platform.EnvironmentProvider.LocalAppDataPath, "Temp");
                        _platform.FileSystem.CreateDirectory(tempDir);
                        var tempPow = WindowsPathNormalizer.Combine(tempDir, $"winshift-revert-{powerPlan.Guid}.pow");
                        var powBytes = Convert.FromBase64String(powerPlan.ExportedPowBase64);
                        await _platform.FileSystem.WriteAllBytesAsync(tempPow, powBytes, cancellationToken).ConfigureAwait(false);
                        await _platform.SystemStateProvider.ImportAndActivatePowerPlanAsync(tempPow, setActive: powerPlan.IsActive, cancellationToken)
                            .ConfigureAwait(false);
                        _platform.FileSystem.DeleteFile(tempPow);
                        powerPlansRestored++;
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    warnings.Add(_logRedactor.Redact($"Power plan '{powerPlan.Name}' restore warning: {ex.Message}"));
                }
            }
        }

        // 5. Scheduled Tasks
        if (restoreTasks)
        {
            foreach (var task in index.ScheduledTasks)
            {
                try
                {
                    await _platform.SystemStateProvider.ImportScheduledTaskAsync(task, cancellationToken).ConfigureAwait(false);
                    tasksRestored++;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    warnings.Add(_logRedactor.Redact($"Scheduled task '{task.TaskName}' restore warning: {ex.Message}"));
                }
            }
        }

        // 6. DISM Default Associations
        if (restoreDism && !string.IsNullOrWhiteSpace(index.DismDefaultAssociationsXml))
        {
            try
            {
                await _platform.SystemStateProvider.ImportDismDefaultAssociationsXmlAsync(index.DismDefaultAssociationsXml, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                warnings.Add(_logRedactor.Redact($"DISM associations restore warning: {ex.Message}"));
            }
        }

        // 7. Reinstall missing WinGet apps
        if (restoreApps)
        {
            var existingApps = await _platform.AppInventoryProvider.DetectAllAsync(cancellationToken).ConfigureAwait(false);
            var existingWingetIds = existingApps
                .Where(static a => !string.IsNullOrWhiteSpace(a.WingetId))
                .Select(static a => a.WingetId!)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            foreach (var app in index.InstalledApps)
            {
                if (string.IsNullOrWhiteSpace(app.WingetId) || existingWingetIds.Contains(app.WingetId))
                {
                    continue;
                }

                if (selectedManifests.Count > 0 && (string.IsNullOrWhiteSpace(app.ManifestId) || !selectedManifests.Contains(app.ManifestId)))
                {
                    continue;
                }

                var installResult = await _platform.AppInventoryProvider
                    .InstallViaWingetAsync(app.WingetId, app.Version, cancellationToken)
                    .ConfigureAwait(false);
                if (installResult.ExitCode == 0)
                {
                    appsRestored++;
                }
                else
                {
                    warnings.Add(_logRedactor.Redact($"WinGet reinstall for '{app.WingetId}' exited with code {installResult.ExitCode}."));
                }
            }
        }

        // 8. Optional Tier 2 Recovery Hook
        if (request.Tier2RecoveryHook is not null)
        {
            var hookRes = await _platform.VssIntegrationService
                .InvokeSystemImageHookAsync(request.Tier2RecoveryHook, dryRun: false, cancellationToken)
                .ConfigureAwait(false);
            if (!hookRes.Succeeded && !string.IsNullOrWhiteSpace(hookRes.ErrorMessage))
            {
                warnings.Add(_logRedactor.Redact($"Tier 2 hook warning: {hookRes.ErrorMessage}"));
            }
        }

        return new RevertResult(
            Succeeded: true,
            ExitCode: WinShiftExitCode.Success,
            WasDryRun: false,
            Plan: plan,
            FilesRestoredCount: filesRestored,
            RegistryKeysRestoredCount: registryRestored,
            ServicesRestoredCount: servicesRestored,
            PowerPlansRestoredCount: powerPlansRestored,
            ScheduledTasksRestoredCount: tasksRestored,
            AppsRestoredCount: appsRestored,
            Warnings: warnings);
    }
}
