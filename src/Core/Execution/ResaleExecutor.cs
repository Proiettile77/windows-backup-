using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Planning;

namespace WinShift.Core.Execution;

/// <summary>
/// Safe executor for Mode 3 (Resale / Sanitized Handover).
/// Enforces deterministic exit-code precedence:
/// <c>SafetyGateBlocked (3)</c> -&gt; <c>ConfirmationRequired (4)</c> -&gt; <c>ElevationRequired (6)</c> -&gt;
/// 2-Phase Clean-Profile Inheritance + Radical Wipe -&gt; Automatic Post-Sanitize Privacy Audit (<c>0</c> / <c>7</c>).
/// </summary>
public sealed class ResaleExecutor : IResaleExecutor
{
    public const string DefaultAuditOutputDirectory = @"C:\Users\Public\WinShift\Audit";

    private readonly IPlatformServices _platform;
    private readonly IResalePlanner _planner;
    private readonly IManifestEngine _manifestEngine;
    private readonly IDefaultHiveInjector _defaultHiveInjector;
    private readonly IWindhawkSanitizer _windhawkSanitizer;
    private readonly IPrivacyAuditor _privacyAuditor;
    private readonly IAuditReportRenderer _auditReportRenderer;
    private readonly IConfirmationTokenService _confirmationTokenService;
    private readonly ILogRedactor _logRedactor;

    public ResaleExecutor(
        IPlatformServices platform,
        IResalePlanner planner,
        IManifestEngine manifestEngine,
        IDefaultHiveInjector defaultHiveInjector,
        IWindhawkSanitizer windhawkSanitizer,
        IPrivacyAuditor privacyAuditor,
        IAuditReportRenderer auditReportRenderer,
        IConfirmationTokenService confirmationTokenService,
        ILogRedactor logRedactor)
    {
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));
        _planner = planner ?? throw new ArgumentNullException(nameof(planner));
        _manifestEngine = manifestEngine ?? throw new ArgumentNullException(nameof(manifestEngine));
        _defaultHiveInjector = defaultHiveInjector ?? throw new ArgumentNullException(nameof(defaultHiveInjector));
        _windhawkSanitizer = windhawkSanitizer ?? throw new ArgumentNullException(nameof(windhawkSanitizer));
        _privacyAuditor = privacyAuditor ?? throw new ArgumentNullException(nameof(privacyAuditor));
        _auditReportRenderer = auditReportRenderer ?? throw new ArgumentNullException(nameof(auditReportRenderer));
        _confirmationTokenService = confirmationTokenService ?? throw new ArgumentNullException(nameof(confirmationTokenService));
        _logRedactor = logRedactor ?? throw new ArgumentNullException(nameof(logRedactor));
    }

    public async Task<ResaleResult> ApplyResaleAsync(
        ResaleRequest request,
        ReadOnlyMemory<char> newAdminPassword,
        string? confirmationToken,
        bool dryRun = true,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        if (!newAdminPassword.IsEmpty)
        {
            _logRedactor.RegisterSecret(newAdminPassword.ToString());
        }

        foreach (var email in request.SellerEmails)
        {
            _logRedactor.RegisterSecret(email);
        }

        foreach (var id in request.CustomIdentifiers)
        {
            _logRedactor.RegisterSecret(id);
        }

        var plan = await _planner.PlanResaleAsync(request, cancellationToken).ConfigureAwait(false);

        // Dry-run returns plan with zero mutations (still surfacing SafetyGateBlocked exit code if gate failed).
        if (dryRun)
        {
            var dryCode = plan.SafetyGate.Passed ? WinShiftExitCode.Success : WinShiftExitCode.SafetyGateBlocked;
            return new ResaleResult(
                Succeeded: plan.SafetyGate.Passed,
                ExitCode: dryCode,
                WasDryRun: true,
                Plan: plan,
                Phase1Completed: false,
                Phase2Completed: false,
                Phase2Deferred: false,
                Warnings: plan.Plan.Warnings);
        }

        // PRECEDENCE 1 (Exit 3): NON-BYPASSABLE Hard Safety Gate (zero mutations on failure).
        if (!plan.SafetyGate.Passed)
        {
            return new ResaleResult(
                Succeeded: false,
                ExitCode: WinShiftExitCode.SafetyGateBlocked,
                WasDryRun: false,
                Plan: plan,
                Phase1Completed: false,
                Phase2Completed: false,
                Phase2Deferred: false,
                Warnings: plan.Plan.Warnings,
                ErrorMessage: "Resale blocked by Hard Safety Gate: verified external/non-C: revert snapshot + personal clone with valid SHA-256 checksums is mandatory.");
        }

        // PRECEDENCE 2 (Exit 4): Confirmation Token & Explicit Risk Acknowledgements (zero mutations on failure).
        if (!_confirmationTokenService.ValidateToken(plan.Plan, confirmationToken))
        {
            return new ResaleResult(
                Succeeded: false,
                ExitCode: WinShiftExitCode.ConfirmationRequired,
                WasDryRun: false,
                Plan: plan,
                Phase1Completed: false,
                Phase2Completed: false,
                Phase2Deferred: false,
                Warnings: plan.Plan.Warnings,
                ErrorMessage: "Dry-run confirmation token is missing or does not match the current Resale plan.");
        }

        if (plan.RequiresKeepIntactConfirmation)
        {
            return new ResaleResult(
                Succeeded: false,
                ExitCode: WinShiftExitCode.ConfirmationRequired,
                WasDryRun: false,
                Plan: plan,
                Phase1Completed: false,
                Phase2Completed: false,
                Phase2Deferred: false,
                Warnings: plan.Plan.Warnings,
                ErrorMessage: "One or more apps configured as KeepIntact require explicit confirmation that they contain no personal data.");
        }

        if (plan.RequiresCipherWWearAcknowledgement)
        {
            return new ResaleResult(
                Succeeded: false,
                ExitCode: WinShiftExitCode.ConfirmationRequired,
                WasDryRun: false,
                Plan: plan,
                Phase1Completed: false,
                Phase2Completed: false,
                Phase2Deferred: false,
                Warnings: plan.Plan.Warnings,
                ErrorMessage: "Opt-in free-space wipe ('cipher /w') requires explicit SSD wear warning acknowledgement.");
        }

        if (request.PurgeLocalVssShadows && !request.AcknowledgeLocalVssPurge)
        {
            return new ResaleResult(
                Succeeded: false,
                ExitCode: WinShiftExitCode.ConfirmationRequired,
                WasDryRun: false,
                Plan: plan,
                Phase1Completed: false,
                Phase2Completed: false,
                Phase2Deferred: false,
                Warnings: plan.Plan.Warnings,
                ErrorMessage: "Opt-in local VSS shadow copy purge requires explicit acknowledgement.");
        }

        // PRECEDENCE 3 (Exit 6): Administrator Elevation (zero mutations on failure).
        if (!_platform.PrivilegeChecker.IsElevated())
        {
            return new ResaleResult(
                Succeeded: false,
                ExitCode: WinShiftExitCode.ElevationRequired,
                WasDryRun: false,
                Plan: plan,
                Phase1Completed: false,
                Phase2Completed: false,
                Phase2Deferred: false,
                Warnings: plan.Plan.Warnings,
                ErrorMessage: "Administrator elevation (UAC) is required to apply Resale / Sanitized Handover.");
        }

        var warnings = new List<string>(plan.Plan.Warnings);
        var loadedManifests = await TryLoadManifestsAsync(request.ManifestsDirectory, request.AdditionalManifestDirectories, cancellationToken)
            .ConfigureAwait(false);
        var sellerUsername = plan.SellerUsername;
        var sellerProfiles = await _platform.UserProfileManager.ListProfilesAsync(cancellationToken).ConfigureAwait(false);
        var sellerProfileInfo = sellerProfiles.FirstOrDefault(p =>
            string.Equals(p.Username, sellerUsername, StringComparison.OrdinalIgnoreCase));
        var sellerSid = sellerProfileInfo?.Sid ?? _platform.EnvironmentProvider.CurrentUserSid;
        var sellerProfilePath = sellerProfileInfo?.ProfilePath ?? $@"C:\Users\{sellerUsername}";

        // Determine removed app IDs for DISM filtering & 3-state app execution.
        var removedAppIds = plan.AppDecisions
            .Where(static d => d.Policy == ResalePolicyChoice.UninstallCompletely)
            .Select(static d => d.AppId)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        // =========================================================================
        // PHASE 1: Clean-Profile Inheritance, Windhawk Preservation & Selective Apps
        // =========================================================================
        DefaultHiveInjectionReport? defaultHiveReport = null;
        if (request.PreserveHkcuTweaksInDefaultProfile || request.PreserveDefaultAssociationsViaDism)
        {
            var allHkcuRules = loadedManifests
                .SelectMany(static m => m.RegistryKeys)
                .Where(static r => r.Hive == RegistryHive.Hkcu)
                .ToArray();

            defaultHiveReport = await _defaultHiveInjector.InjectAllowlistedTweaksAsync(
                request.PreserveHkcuTweaksInDefaultProfile ? allHkcuRules : [],
                sellerUsername,
                request.PreserveDefaultAssociationsViaDism,
                removedAppIds,
                cancellationToken).ConfigureAwait(false);
            warnings.AddRange(defaultHiveReport.Warnings);
        }

        WindhawkSanitizeReport? windhawkReport = null;
        if (request.PreserveWindhawkClean)
        {
            var windhawkManifest = loadedManifests.FirstOrDefault(static m =>
                string.Equals(m.Id, "windhawk", StringComparison.OrdinalIgnoreCase))
                ?? CreateFallbackWindhawkManifest();

            windhawkReport = await _windhawkSanitizer.SanitizeForResaleAsync(
                windhawkManifest,
                sellerUsername,
                request.SellerEmails,
                dryRun: false,
                cancellationToken).ConfigureAwait(false);
            warnings.AddRange(windhawkReport.Warnings);
        }

        // Apply 3-state selective app decisions (KeepClean / UninstallCompletely / KeepIntact).
        await ApplyThreeStateAppPoliciesAsync(plan.AppDecisions, loadedManifests, sellerProfilePath, warnings, cancellationToken)
            .ConfigureAwait(false);

        // Create clean buyer local admin AFTER Default\NTUSER.DAT injection so buyer inherits tweaks automatically!
        var effectivePassword = newAdminPassword.IsEmpty ? "WinShift-Temp-Handover-1!".AsMemory() : newAdminPassword;
        var createdAdmin = await _platform.UserProfileManager
            .CreateLocalAdminAsync(plan.NewAdminUsername, effectivePassword, cancellationToken)
            .ConfigureAwait(false);

        var phase1Completed = true;

        // =========================================================================
        // PHASE 2: Radical Identity Wipe, Personal Ecosystem Destruction & OS Cleanup
        // =========================================================================
        // CRITICAL ORDER: Kill & unlink OneDrive/MSA FIRST before deleting any local files.
        await _platform.UserProfileManager.UnlinkMicrosoftAccountAndOneDriveAsync(sellerUsername, cancellationToken)
            .ConfigureAwait(false);
        _platform.RegistryService.DeleteSubKeyTree(RegistryHive.Hkcu, @"Software\Microsoft\OneDrive\Accounts");

        if (plan.RequiresDeferredPhase2)
        {
            var auditOutputDir = string.IsNullOrWhiteSpace(request.AuditOutputDirectory)
                ? DefaultAuditOutputDirectory
                : request.AuditOutputDirectory;

            var spec = new DeferredHandoverSpec(
                sellerUsername: sellerUsername,
                sellerSid: sellerSid ?? string.Empty,
                sellerProfilePath: sellerProfilePath,
                newAdminUsername: createdAdmin.Username,
                auditOutputDirectory: auditOutputDir,
                sellerEmails: request.SellerEmails,
                customIdentifiers: request.CustomIdentifiers,
                customForbiddenPaths: request.CustomForbiddenPaths,
                enableSsdTrim: request.EnableSsdTrim,
                enableFreeSpaceWipeCipherW: request.EnableFreeSpaceWipeCipherW,
                purgeLocalVssShadows: request.PurgeLocalVssShadows,
                scheduledAtUtc: _platform.Clock.UtcNow);

            await _platform.UserProfileManager.ScheduleDeferredHandoverAsync(spec, cancellationToken)
                .ConfigureAwait(false);

            return new ResaleResult(
                Succeeded: true,
                ExitCode: WinShiftExitCode.Success,
                WasDryRun: false,
                Plan: plan,
                Phase1Completed: phase1Completed,
                Phase2Completed: false,
                Phase2Deferred: true,
                DeferredHandover: spec,
                CreatedAdminUsername: createdAdmin.Username,
                DefaultHiveReport: defaultHiveReport,
                WindhawkReport: windhawkReport,
                Warnings: warnings);
        }

        // Inline Phase 2 (seller profile is unloaded / running from another admin or sandbox).
        DestroyPersonalEcosystems(sellerProfilePath, request.CustomForbiddenPaths, loadedManifests, warnings);

        await _platform.SystemStateProvider.PurgeCredentialManagerAndVaultAsync(cancellationToken).ConfigureAwait(false);
        await _platform.SystemStateProvider.PurgeOpenSshAgentKeysAsync(cancellationToken).ConfigureAwait(false);
        _platform.RegistryService.DeleteSubKeyTree(RegistryHive.Hkcu, @"Software\OpenSSH\Agent\Keys");
        await _platform.SystemStateProvider.PurgeWifiProfilesAsync(cancellationToken).ConfigureAwait(false);
        await _platform.SystemStateProvider.PurgeBluetoothPairingsAsync(cancellationToken).ConfigureAwait(false);
        await _platform.SystemStateProvider.ClearEventLogsAsync(cancellationToken).ConfigureAwait(false);
        await _platform.SystemStateProvider.ResetWindowsSearchIndexAsync(cancellationToken).ConfigureAwait(false);
        await _platform.SystemStateProvider.ClearDeliveryOptimizationCacheAsync(cancellationToken).ConfigureAwait(false);
        await _platform.SystemStateProvider.ClearSystemTempPrefetchAndWerAsync(cancellationToken).ConfigureAwait(false);

        // Clear BAM/DAM execution history & seller ProfileList registry artifacts.
        if (!string.IsNullOrWhiteSpace(sellerSid))
        {
            _platform.RegistryService.DeleteSubKeyTree(RegistryHive.Hklm, $@"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{sellerSid}");
            _platform.RegistryService.DeleteSubKeyTree(RegistryHive.Hklm, $@"SYSTEM\CurrentControlSet\Services\dam\State\UserSettings\{sellerSid}");
        }

        // Delete seller user profile completely.
        await _platform.UserProfileManager.DeleteUserProfileAsync(sellerUsername, cancellationToken).ConfigureAwait(false);
        if (_platform.FileSystem.DirectoryExists(sellerProfilePath))
        {
            _platform.FileSystem.DeleteDirectory(sellerProfilePath, recursive: true);
        }

        if (!string.IsNullOrWhiteSpace(sellerSid))
        {
            _platform.RegistryService.DeleteSubKeyTree(RegistryHive.Hklm, $@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sellerSid}");
        }

        // Optional SSD TRIM, opt-in local VSS purge, and opt-in cipher /w free-space wipe.
        if (request.EnableSsdTrim)
        {
            await _platform.VolumeProvider.RunSsdTrimAsync("C:", cancellationToken).ConfigureAwait(false);
        }

        if (request.PurgeLocalVssShadows && request.AcknowledgeLocalVssPurge)
        {
            await _platform.VssIntegrationService.PurgeLocalShadowCopiesAsync("C:", cancellationToken).ConfigureAwait(false);
        }

        if (request.EnableFreeSpaceWipeCipherW && request.AcknowledgeCipherWSsdWearWarning)
        {
            await _platform.SystemStateProvider.RunFreeSpaceWipeAsync("C:", cancellationToken).ConfigureAwait(false);
        }

        // =========================================================================
        // POST-SANITIZE FORENSIC PRIVACY AUDIT
        // =========================================================================
        AuditReport? auditReport = null;
        AuditReportOutput? auditOutput = null;
        var finalExitCode = WinShiftExitCode.Success;
        var succeeded = true;

        if (request.RunPostSanitizeAudit)
        {
            var auditOutputDir = string.IsNullOrWhiteSpace(request.AuditOutputDirectory)
                ? DefaultAuditOutputDirectory
                : request.AuditOutputDirectory;

            var auditReq = new AuditRequest(
                sellerUsername: sellerUsername,
                sellerSid: sellerSid,
                sellerEmails: request.SellerEmails,
                customIdentifiers: request.CustomIdentifiers,
                customForbiddenPaths: request.CustomForbiddenPaths,
                manifestsDirectory: request.ManifestsDirectory,
                sanitizeCompletedAtUtc: _platform.Clock.UtcNow,
                outputDirectory: auditOutputDir);

            auditReport = await _privacyAuditor.RunAuditAsync(auditReq, cancellationToken).ConfigureAwait(false);
            auditOutput = await _auditReportRenderer.WriteReportsAsync(auditReport, auditOutputDir, cancellationToken)
                .ConfigureAwait(false);

            if (auditReport.Verdict == AuditVerdict.Fail)
            {
                finalExitCode = WinShiftExitCode.AuditFailed;
                succeeded = false;
            }
        }

        return new ResaleResult(
            Succeeded: succeeded,
            ExitCode: finalExitCode,
            WasDryRun: false,
            Plan: plan,
            Phase1Completed: phase1Completed,
            Phase2Completed: true,
            Phase2Deferred: false,
            CreatedAdminUsername: createdAdmin.Username,
            DefaultHiveReport: defaultHiveReport,
            WindhawkReport: windhawkReport,
            AuditReport: auditReport,
            AuditReportOutput: auditOutput,
            Warnings: warnings,
            ErrorMessage: succeeded ? null : "Post-Sanitize Privacy Audit detected residual personal traces or secrets (see audit-report.json/html).");
    }

    private async Task ApplyThreeStateAppPoliciesAsync(
        IReadOnlyList<ResaleAppDecision> decisions,
        IReadOnlyList<ManifestDefinition> manifests,
        string sellerProfilePath,
        List<string> warnings,
        CancellationToken cancellationToken)
    {
        var installedApps = await _platform.AppInventoryProvider.DetectAllAsync(cancellationToken).ConfigureAwait(false);

        foreach (var decision in decisions)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (decision.Policy == ResalePolicyChoice.KeepIntact)
            {
                continue;
            }

            var matchingApp = installedApps.FirstOrDefault(a =>
                string.Equals(a.Id, decision.AppId, StringComparison.OrdinalIgnoreCase)
                || string.Equals(a.ManifestAppId, decision.AppId, StringComparison.OrdinalIgnoreCase));

            var manifestApp = FindManifestApp(manifests, decision.AppId, matchingApp, out var parentManifest);

            // Stop running processes before cleaning or uninstalling.
            var processesToStop = new List<string>();
            if (manifestApp is not null)
            {
                processesToStop.AddRange(manifestApp.StopProcesses);
            }

            if (parentManifest is not null && parentManifest.Apps.Count == 0)
            {
                processesToStop.AddRange(parentManifest.SanitizeRules.StopProcesses);
            }

            if (processesToStop.Count > 0)
            {
                await _platform.SystemStateProvider.StopProcessesByNameAsync(processesToStop, cancellationToken)
                    .ConfigureAwait(false);
            }

            if (decision.Policy == ResalePolicyChoice.UninstallCompletely)
            {
                // Stop & delete associated services (e.g., SignalRgb.Service).
                var servicesToDelete = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                if (manifestApp is not null)
                {
                    foreach (var svc in manifestApp.StopAndDeleteServicesOnUninstall)
                    {
                        servicesToDelete.Add(svc);
                    }
                }

                if (parentManifest is not null)
                {
                    foreach (var svcRule in parentManifest.Services.Where(s =>
                        s.SanitizeAction == ManifestServiceSanitizeAction.StopAndDeleteOnUninstall
                        && (string.IsNullOrWhiteSpace(s.AppId) || string.Equals(s.AppId, decision.AppId, StringComparison.OrdinalIgnoreCase))))
                    {
                        servicesToDelete.Add(svcRule.ServiceName);
                    }
                }

                foreach (var svcName in servicesToDelete)
                {
                    try
                    {
                        await _platform.SystemStateProvider.StopServiceAsync(svcName, cancellationToken).ConfigureAwait(false);
                        await _platform.SystemStateProvider.DeleteServiceAsync(svcName, cancellationToken).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        warnings.Add(_logRedactor.Redact($"Service deletion warning for '{svcName}': {ex.Message}"));
                    }
                }

                // Remove hidden/associated Appx packages.
                if (manifestApp is not null)
                {
                    foreach (var appxPattern in manifestApp.RemoveAppxPatternsOnUninstall)
                    {
                        await _platform.AppInventoryProvider.RemoveAppxPackagesMatchingAsync(appxPattern, cancellationToken)
                            .ConfigureAwait(false);
                    }
                }

                // Uninstall app via platform provider.
                if (matchingApp is not null)
                {
                    await _platform.AppInventoryProvider.UninstallAppAsync(matchingApp, cancellationToken)
                        .ConfigureAwait(false);

                    if (!string.IsNullOrWhiteSpace(matchingApp.InstallLocation)
                        && !matchingApp.InstallLocation.Equals(@"C:\Program Files", StringComparison.OrdinalIgnoreCase)
                        && !matchingApp.InstallLocation.Equals(@"C:\Program Files (x86)", StringComparison.OrdinalIgnoreCase)
                        && _platform.FileSystem.DirectoryExists(matchingApp.InstallLocation))
                    {
                        _platform.FileSystem.DeleteDirectory(matchingApp.InstallLocation, recursive: true);
                    }
                }

                // Delete all manifest paths belonging to this uninstalled app.
                DeleteManifestAppPaths(parentManifest, decision.AppId, sellerProfilePath, deleteAllForApp: true);
            }
            else if (decision.Policy == ResalePolicyChoice.KeepClean)
            {
                // Delete personal / DPAPI / delete-marked paths for this app while keeping the installed binary.
                DeleteManifestAppPaths(parentManifest, decision.AppId, sellerProfilePath, deleteAllForApp: false);
            }
        }
    }

    private void DeleteManifestAppPaths(
        ManifestDefinition? manifest,
        string appId,
        string sellerProfilePath,
        bool deleteAllForApp)
    {
        if (manifest is null)
        {
            return;
        }

        foreach (var rule in manifest.Paths)
        {
            if (!string.IsNullOrWhiteSpace(rule.AppId) && !string.Equals(rule.AppId, appId, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (manifest.Apps.Count > 0 && string.IsNullOrWhiteSpace(rule.AppId))
            {
                continue;
            }

            var effectiveClass = _manifestEngine.GetEffectiveClassification(manifest, rule);
            var shouldDelete = deleteAllForApp
                || rule.SanitizeAction == ManifestPathSanitizeAction.Delete
                || effectiveClass is DataClassification.Personal or DataClassification.Dpapi;

            if (!shouldDelete)
            {
                continue;
            }

            var resolved = _manifestEngine.ResolvePathTemplate(rule.Path, sellerProfilePath);
            if (resolved.Contains('*'))
            {
                continue;
            }

            DeletePathIfExists(resolved);
        }
    }

    private void DestroyPersonalEcosystems(
        string sellerProfilePath,
        IReadOnlyList<string> customForbiddenPaths,
        IReadOnlyList<ManifestDefinition> manifests,
        List<string> warnings)
    {
        var guaranteedPaths = new[]
        {
            $@"{sellerProfilePath}\.gemini",
            $@"{sellerProfilePath}\AppData\Roaming\Antigravity",
            $@"{sellerProfilePath}\.ssh",
            $@"{sellerProfilePath}\.gnupg",
            $@"{sellerProfilePath}\AppData\Local\BraveSoftware\Brave-Browser\User Data",
            $@"{sellerProfilePath}\AppData\Local\Google\Chrome\User Data",
            $@"{sellerProfilePath}\AppData\Local\Microsoft\Edge\User Data",
            $@"{sellerProfilePath}\AppData\Roaming\discord",
            $@"{sellerProfilePath}\AppData\Local\Steam",
            $@"{sellerProfilePath}\AppData\Local\EpicGamesLauncher",
            $@"{sellerProfilePath}\AppData\Roaming\PhoneBox",
            $@"{sellerProfilePath}\AppData\Local\PhoneBox"
        };

        foreach (var path in guaranteedPaths)
        {
            DeletePathIfExists(path);
        }

        foreach (var customPath in customForbiddenPaths)
        {
            if (!string.IsNullOrWhiteSpace(customPath) && WindowsPathNormalizer.TryNormalize(customPath, out var normalized, out _))
            {
                DeletePathIfExists(normalized);
            }
        }

        // Apply manifest-declared delete rules for personal/DPAPI items across all non-system manifests.
        foreach (var manifest in manifests)
        {
            if (string.Equals(manifest.Id, "windhawk", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            foreach (var rule in manifest.Paths)
            {
                var effectiveClass = _manifestEngine.GetEffectiveClassification(manifest, rule);
                if (rule.SanitizeAction == ManifestPathSanitizeAction.Delete
                    || (rule.SanitizeAction is null && effectiveClass is DataClassification.Personal or DataClassification.Dpapi))
                {
                    try
                    {
                        var resolved = _manifestEngine.ResolvePathTemplate(rule.Path, sellerProfilePath);
                        if (!resolved.Contains('*')
                            && !resolved.StartsWith(WindhawkSanitizer.DefaultProgramDataRoot, StringComparison.OrdinalIgnoreCase))
                        {
                            DeletePathIfExists(resolved);
                        }
                    }
                    catch (Exception ex)
                    {
                        warnings.Add(_logRedactor.Redact($"Could not resolve sanitize path '{rule.Path}': {ex.Message}"));
                    }
                }
            }
        }
    }

    private void DeletePathIfExists(string path)
    {
        if (_platform.FileSystem.DirectoryExists(path))
        {
            _platform.FileSystem.DeleteDirectory(path, recursive: true);
        }
        else if (_platform.FileSystem.FileExists(path))
        {
            _platform.FileSystem.DeleteFile(path);
        }
    }

    private async Task<IReadOnlyList<ManifestDefinition>> TryLoadManifestsAsync(
        string? manifestsDirectory,
        IReadOnlyList<string> additionalDirectories,
        CancellationToken cancellationToken)
    {
        var effectiveDir = manifestsDirectory;
        if (string.IsNullOrWhiteSpace(effectiveDir))
        {
            var defaultVirtualDir = WindowsPathNormalizer.Combine(_platform.EnvironmentProvider.ProgramDataPath, "WinShift", "manifests");
            if (_platform.FileSystem.DirectoryExists(defaultVirtualDir))
            {
                effectiveDir = defaultVirtualDir;
            }
        }

        if (string.IsNullOrWhiteSpace(effectiveDir))
        {
            return [];
        }

        try
        {
            return await _manifestEngine.LoadAllAsync(effectiveDir, additionalDirectories, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (WinShiftException)
        {
            return [];
        }
    }

    private static ManifestAppDefinition? FindManifestApp(
        IReadOnlyList<ManifestDefinition> manifests,
        string appId,
        DetectedApp? detectedApp,
        out ManifestDefinition? parentManifest)
    {
        foreach (var manifest in manifests)
        {
            var app = manifest.Apps.FirstOrDefault(a =>
                string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase)
                || (detectedApp is not null && string.Equals(a.Id, detectedApp.ManifestAppId, StringComparison.OrdinalIgnoreCase)));
            if (app is not null)
            {
                parentManifest = manifest;
                return app;
            }

            if (string.Equals(manifest.Id, appId, StringComparison.OrdinalIgnoreCase)
                || (detectedApp is not null && string.Equals(manifest.Id, detectedApp.ManifestId, StringComparison.OrdinalIgnoreCase)))
            {
                parentManifest = manifest;
                return null;
            }
        }

        parentManifest = null;
        return null;
    }

    private static ManifestDefinition CreateFallbackWindhawkManifest() =>
        new(
            schemaVersion: "1.0",
            id: "windhawk",
            name: "Windhawk",
            description: "Fallback Windhawk sanitize descriptor",
            category: ManifestCategory.Customization,
            detect: new ManifestDetectRule(paths: [WindhawkSanitizer.DefaultProgramDataRoot]),
            classification: DataClassification.Portable,
            paths: [],
            registryKeys: [],
            backupRules: new ManifestBackupRules(true, true, false),
            migrateRules: new ManifestMigrateRules(true, "RamenSoftware.Windhawk"),
            sanitizeRules: new ManifestSanitizeRules(ResalePolicyChoice.KeepClean));
}
