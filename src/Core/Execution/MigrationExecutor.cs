using System.Security.Cryptography;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Planning;

namespace WinShift.Core.Execution;

/// <summary>
/// Dry-run-first executor for Mode 2 (Exact Personal Clone cross-PC migration).
/// Enforces confirmation tokens, optional elevation checks, inner SHA-256 verification,
/// user profile remapping, and strict non-copying of machine-bound DPAPI blobs.
/// </summary>
public sealed class MigrationExecutor : IMigrationExecutor
{
    private readonly IPlatformServices _platform;
    private readonly ICryptoProvider _cryptoProvider;
    private readonly IVerifyService _verifyService;
    private readonly ISha256ChecksumService _checksumService;
    private readonly IConfirmationTokenService _confirmationTokenService;
    private readonly ILogRedactor _logRedactor;
    private readonly MigrationPlanner _planner;
    private readonly BundleArchiveReader _bundleReader;
    private readonly IManifestEngine? _manifestEngine;

    public MigrationExecutor(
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
        _manifestEngine = manifestEngine;
        _planner = new MigrationPlanner(platform, cryptoProvider, verifyService, confirmationTokenService, logRedactor, manifestEngine);
        _bundleReader = new BundleArchiveReader(platform, cryptoProvider, verifyService, logRedactor);
    }

    public async Task<MigrationResult> ApplyMigrationAsync(
        MigrationRequest request,
        ReadOnlyMemory<byte> passphraseUtf8,
        string? confirmationToken,
        bool dryRun = true,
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

        var plan = await _planner.BuildPlanFromSessionAsync(request, session, cancellationToken).ConfigureAwait(false);

        if (dryRun)
        {
            return new MigrationResult(
                Succeeded: true,
                ExitCode: WinShiftExitCode.Success,
                WasDryRun: true,
                Plan: plan,
                FilesRestoredCount: 0,
                RegistryKeysRestoredCount: 0,
                AppsInstalledCount: 0,
                DpapiGuidanceChecklist: plan.DpapiExclusions,
                Warnings: plan.Plan.Warnings);
        }

        // 1. Validate confirmation token BEFORE any mutation.
        if (!_confirmationTokenService.ValidateToken(plan.Plan, confirmationToken))
        {
            return new MigrationResult(
                Succeeded: false,
                ExitCode: WinShiftExitCode.ConfirmationRequired,
                WasDryRun: false,
                Plan: plan,
                FilesRestoredCount: 0,
                RegistryKeysRestoredCount: 0,
                AppsInstalledCount: 0,
                DpapiGuidanceChecklist: plan.DpapiExclusions,
                Warnings: plan.Plan.Warnings,
                ErrorMessage: "Dry-run confirmation token is missing or does not match the current migration plan.");
        }

        // 2. Enforce elevation only if the plan contains system-mutating operations.
        if (plan.Plan.RequiresElevation && !_platform.PrivilegeChecker.IsElevated())
        {
            return new MigrationResult(
                Succeeded: false,
                ExitCode: WinShiftExitCode.ElevationRequired,
                WasDryRun: false,
                Plan: plan,
                FilesRestoredCount: 0,
                RegistryKeysRestoredCount: 0,
                AppsInstalledCount: 0,
                DpapiGuidanceChecklist: plan.DpapiExclusions,
                Warnings: plan.Plan.Warnings,
                ErrorMessage: "Administrator elevation is required to apply system-level migration operations (HKLM, ProgramData, services, or DISM).");
        }

        var selectedManifests = new HashSet<string>(
            request.IncludeManifestIds.Where(static id => !string.IsNullOrWhiteSpace(id)).Select(static id => id.Trim()),
            StringComparer.OrdinalIgnoreCase);

        var loadedManifests = await TryLoadManifestsAsync(request.ManifestsDirectory, request.AdditionalManifestDirectories, cancellationToken)
            .ConfigureAwait(false);

        var warnings = new List<string>(plan.Plan.Warnings);
        var filesRestored = 0;
        var registryRestored = 0;
        var appsInstalled = 0;
        var targetProfile = _platform.EnvironmentProvider.UserProfilePath;
        var index = session.Index;

        // 1. Restore verified non-DPAPI files with user profile path remapping.
        if (request.RestoreFiles)
        {
            foreach (var entry in index.Entries)
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (selectedManifests.Count > 0 && !selectedManifests.Contains(entry.ManifestId))
                {
                    continue;
                }

                if (entry.Classification == DataClassification.Dpapi
                    || MigrationPlanner.IsRuleDpapi(entry, loadedManifests)
                    || MigrationPlanner.IsExcludedOnMigrate(entry, loadedManifests))
                {
                    continue;
                }

                var targetPath = MigrationPlanner.RemapUserProfilePath(entry.LogicalPath, index.SourceUserProfilePath, targetProfile);
                var bytes = await session.ExtractVerifiedEntryBytesAsync(entry, _checksumService, cancellationToken).ConfigureAwait(false);
                try
                {
                    var parentDir = WindowsPathNormalizer.GetParent(targetPath);
                    if (!string.IsNullOrEmpty(parentDir))
                    {
                        _platform.FileSystem.CreateDirectory(parentDir);
                    }

                    await _platform.FileSystem.WriteAllBytesAsync(targetPath, bytes, cancellationToken).ConfigureAwait(false);
                    filesRestored++;
                }
                catch (Exception ex) when (request.AllowPartialFailure && ex is not OperationCanceledException)
                {
                    warnings.Add(_logRedactor.Redact($"Skipped file '{targetPath}': {ex.Message}"));
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(bytes);
                }
            }
        }

        // 2. Restore non-DPAPI registry snapshots.
        if (request.RestoreRegistry)
        {
            foreach (var snapshot in index.RegistrySnapshots)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var manifestId = MigrationPlanner.FindManifestForRegistrySnapshot(snapshot, loadedManifests);
                if (selectedManifests.Count > 0
                    && (manifestId is null || !selectedManifests.Contains(manifestId)))
                {
                    continue;
                }

                if (MigrationPlanner.IsDpapiRegistryKey(snapshot, loadedManifests))
                {
                    continue;
                }

                try
                {
                    await _platform.RegistryService.ImportSubtreeAsync(snapshot, cancellationToken).ConfigureAwait(false);
                    registryRestored++;
                }
                catch (Exception ex) when (request.AllowPartialFailure && ex is not OperationCanceledException)
                {
                    warnings.Add(_logRedactor.Redact($"Skipped registry key '{snapshot.Hive}\\{snapshot.SubKey}': {ex.Message}"));
                }
            }
        }

        // 3. Install portable app inventory via WinGet.
        if (request.InstallAppsViaWinget)
        {
            foreach (var app in plan.AppsToInstall)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (string.IsNullOrWhiteSpace(app.WingetId))
                {
                    continue;
                }

                var installRes = await _platform.AppInventoryProvider
                    .InstallViaWingetAsync(app.WingetId, app.Version, cancellationToken)
                    .ConfigureAwait(false);
                if (installRes.ExitCode == 0)
                {
                    appsInstalled++;
                }
                else
                {
                    var msg = $"WinGet install for '{app.WingetId}' returned exit code {installRes.ExitCode}.";
                    warnings.Add(_logRedactor.Redact(msg));
                    if (!request.AllowPartialFailure)
                    {
                        return new MigrationResult(
                            Succeeded: false,
                            ExitCode: WinShiftExitCode.UnhandledError,
                            WasDryRun: false,
                            Plan: plan,
                            FilesRestoredCount: filesRestored,
                            RegistryKeysRestoredCount: registryRestored,
                            AppsInstalledCount: appsInstalled,
                            DpapiGuidanceChecklist: plan.DpapiExclusions,
                            Warnings: warnings,
                            ErrorMessage: msg);
                    }
                }
            }
        }

        // 4. Restore services & power plans when included.
        if (request.RestoreServicesAndPowerPlans && (selectedManifests.Count == 0 || selectedManifests.Contains("windows-tweaks")))
        {
            foreach (var svc in index.Services.Where(static s => !s.IsProtected))
            {
                try
                {
                    await _platform.SystemStateProvider.SetServiceStartupTypeAsync(svc.ServiceName, svc.StartupType, cancellationToken)
                        .ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    warnings.Add(_logRedactor.Redact($"Could not configure service '{svc.ServiceName}': {ex.Message}"));
                }
            }

            foreach (var powerPlan in index.PowerPlans.Where(static p => p.IsActive && !string.IsNullOrWhiteSpace(p.ExportedPowBase64)))
            {
                try
                {
                    var tempDir = WindowsPathNormalizer.Combine(_platform.EnvironmentProvider.LocalAppDataPath, "Temp");
                    _platform.FileSystem.CreateDirectory(tempDir);
                    var tempPow = WindowsPathNormalizer.Combine(tempDir, $"winshift-pwr-{powerPlan.Guid}.pow");
                    var powBytes = Convert.FromBase64String(powerPlan.ExportedPowBase64!);
                    await _platform.FileSystem.WriteAllBytesAsync(tempPow, powBytes, cancellationToken).ConfigureAwait(false);
                    await _platform.SystemStateProvider.ImportAndActivatePowerPlanAsync(tempPow, setActive: powerPlan.IsActive, cancellationToken)
                        .ConfigureAwait(false);
                    _platform.FileSystem.DeleteFile(tempPow);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    warnings.Add(_logRedactor.Redact($"Could not restore power plan '{powerPlan.Name}': {ex.Message}"));
                }
            }
        }

        // 5. Restore DISM default app associations.
        if (request.RestoreDefaultAssociations
            && !string.IsNullOrWhiteSpace(index.DismDefaultAssociationsXml)
            && (selectedManifests.Count == 0 || selectedManifests.Contains("windows-tweaks")))
        {
            try
            {
                await _platform.SystemStateProvider.ImportDismDefaultAssociationsXmlAsync(index.DismDefaultAssociationsXml, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                warnings.Add(_logRedactor.Redact($"DISM default associations import warning: {ex.Message}"));
            }
        }

        return new MigrationResult(
            Succeeded: true,
            ExitCode: WinShiftExitCode.Success,
            WasDryRun: false,
            Plan: plan,
            FilesRestoredCount: filesRestored,
            RegistryKeysRestoredCount: registryRestored,
            AppsInstalledCount: appsInstalled,
            DpapiGuidanceChecklist: plan.DpapiExclusions,
            Warnings: warnings);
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
}
