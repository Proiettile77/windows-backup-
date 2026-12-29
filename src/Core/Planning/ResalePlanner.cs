using System.Globalization;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Core.Planning;

/// <summary>
/// Read-only dry-run planner for Mode 3 (Resale / Sanitized Handover).
/// Unconditionally evaluates the non-bypassable Hard Safety Gate, enforces KeepIntact and opt-in
/// SSD/VSS guardrails, detects loaded seller profiles (2-phase handover), and produces a deterministic
/// confirmation-token-bound <see cref="ResalePlan"/>.
/// </summary>
public sealed class ResalePlanner : IResalePlanner
{
    private static readonly HashSet<string> ReservedWindowsUsernames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Default",
        "Default User",
        "Public",
        "All Users",
        "Administrator",
        "Guest",
        "WDAGUtilityAccount",
        "DefaultAccount",
        "SYSTEM",
        "LOCAL SERVICE",
        "NETWORK SERVICE"
    };

    private static readonly char[] InvalidWindowsUsernameChars = ['\\', '/', '[', ']', ':', ';', '|', '=', ',', '+', '*', '?', '<', '>', '"', '@'];

    private readonly IPlatformServices _platform;
    private readonly ISafetyGate _safetyGate;
    private readonly IScannerService _scannerService;
    private readonly IConfirmationTokenService _confirmationTokenService;
    private readonly DryRunDiffBuilder _diffBuilder;

    public ResalePlanner(
        IPlatformServices platform,
        ISafetyGate safetyGate,
        IScannerService scannerService,
        IConfirmationTokenService confirmationTokenService)
    {
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));
        _safetyGate = safetyGate ?? throw new ArgumentNullException(nameof(safetyGate));
        _scannerService = scannerService ?? throw new ArgumentNullException(nameof(scannerService));
        _confirmationTokenService = confirmationTokenService ?? throw new ArgumentNullException(nameof(confirmationTokenService));
        _diffBuilder = new DryRunDiffBuilder(_confirmationTokenService, _platform.Clock);
    }

    public async Task<ResalePlan> PlanResaleAsync(
        ResaleRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        // 1. NON-BYPASSABLE Hard Safety Gate evaluation (always runs first).
        var safetyGate = await _safetyGate.EvaluateResaleGateAsync(request.VerifiedBackupDirectory, cancellationToken)
            .ConfigureAwait(false);

        var sellerUsername = string.IsNullOrWhiteSpace(request.SellerUsername)
            ? _platform.EnvironmentProvider.CurrentUserName
            : request.SellerUsername.Trim();
        var newAdminUsername = string.IsNullOrWhiteSpace(request.NewAdminUsername)
            ? "Owner"
            : request.NewAdminUsername.Trim();

        ValidateNewAdminUsername(newAdminUsername, sellerUsername);

        var blockingErrors = new List<string>();
        var warnings = new List<string>();

        if (!safetyGate.Passed)
        {
            foreach (var v in safetyGate.Violations)
            {
                blockingErrors.Add($"[{v.Code}] {v.Message}");
            }
        }

        // 2. Scan system & manifests (strictly read-only, non-elevated).
        ScanResult? scanResult = null;
        if (!string.IsNullOrWhiteSpace(request.ManifestsDirectory)
            || _platform.FileSystem.DirectoryExists(WindowsPathNormalizer.Combine(_platform.EnvironmentProvider.ProgramDataPath, "WinShift", "manifests")))
        {
            scanResult = await _scannerService.ScanAsync(
                new ScanRequest(
                    manifestsDirectory: request.ManifestsDirectory,
                    additionalManifestDirectories: request.AdditionalManifestDirectories,
                    includeAppInventory: true,
                    includeSystemState: true),
                cancellationToken).ConfigureAwait(false);
        }

        var detectedApps = scanResult?.DetectedApps
            ?? await _platform.AppInventoryProvider.DetectAllAsync(cancellationToken).ConfigureAwait(false);

        var hostInfo = await _platform.SystemStateProvider.GetSystemHostInfoAsync(cancellationToken).ConfigureAwait(false);
        var bitLocker = await _platform.VolumeProvider.GetBitLockerStatusAsync("C:", cancellationToken).ConfigureAwait(false);
        var localVssCount = await _platform.VssIntegrationService.CountLocalShadowCopiesAsync("C:", cancellationToken).ConfigureAwait(false);
        if (localVssCount < hostInfo.LocalVssShadowCount)
        {
            localVssCount = hostInfo.LocalVssShadowCount;
        }

        var hasBitLockerWarning = hostInfo.BitLockerEnabled || bitLocker.IsEncrypted || bitLocker.HasMicrosoftAccountProtector;
        if (hasBitLockerWarning)
        {
            warnings.Add(
                "BitLocker encryption or Microsoft Account recovery protector is active on C:. Suspend/decrypt BitLocker or rotate the recovery key before handing the PC to a buyer.");
        }

        if (localVssCount > 0)
        {
            warnings.Add(
                $"Detected {localVssCount} local VSS shadow copy/copies on C: that may retain deleted seller files. Verify your external backup and consider opting in to '--purge-vss-shadows --ack-vss-purge'.");
        }

        if (hostInfo.IsEntraIdJoined)
        {
            warnings.Add("Machine is Entra ID / Azure AD joined. Disconnect from organization/work account before resale.");
        }

        // 3. Determine if seller profile is currently loaded (2-Phase Deferred Handover).
        var sellerLoaded = await _platform.UserProfileManager.IsProfileLoadedAsync(sellerUsername, cancellationToken)
            .ConfigureAwait(false);
        var requiresDeferredPhase2 = sellerLoaded;
        if (requiresDeferredPhase2)
        {
            warnings.Add(
                $"Seller profile '{sellerUsername}' is currently loaded/active. Phase 2 (profile deletion & final sweep) will be scheduled as a deferred SYSTEM handover task after signing out into '{newAdminUsername}'.");
        }

        // 4. Resolve 3-state app policies and KeepIntact confirmation guardrail.
        var resolvedDecisions = ResolveAppDecisions(detectedApps, request.AppDecisions, scanResult?.LoadedManifests ?? []);
        var requiresKeepIntactConfirmation = false;
        foreach (var decision in resolvedDecisions)
        {
            if (decision.Policy != ResalePolicyChoice.KeepIntact)
            {
                continue;
            }

            var matchingApp = detectedApps.FirstOrDefault(a =>
                string.Equals(a.Id, decision.AppId, StringComparison.OrdinalIgnoreCase)
                || string.Equals(a.ManifestAppId, decision.AppId, StringComparison.OrdinalIgnoreCase)
                || string.Equals(a.Name, decision.AppName, StringComparison.OrdinalIgnoreCase));

            var allowedWithoutWarning = matchingApp?.AllowKeepIntactWithoutWarning == true
                || (matchingApp is not null && !matchingApp.ContainsPersonalData);

            if (!allowedWithoutWarning && !decision.ConfirmedNoPersonalData)
            {
                requiresKeepIntactConfirmation = true;
                var msg = $"App '{decision.AppName}' ({decision.AppId}) is set to KeepIntact without explicit confirmation that it holds no personal data.";
                warnings.Add(msg);
                blockingErrors.Add(msg);
            }
        }

        // 5. Opt-in SSD cipher /w wear warning & VSS purge acknowledgement guardrails.
        var requiresCipherWAck = request.EnableFreeSpaceWipeCipherW && !request.AcknowledgeCipherWSsdWearWarning;
        if (request.EnableFreeSpaceWipeCipherW)
        {
            warnings.Add(
                "WARNING: Free-space wipe ('cipher /w:C:') causes heavy SSD write amplification/wear and cannot guarantee erasure of wear-leveled NAND blocks. Prefer SSD TRIM or manufacturer Secure Erase.");
            if (requiresCipherWAck)
            {
                blockingErrors.Add("Free-space wipe ('cipher /w') requires explicit SSD wear warning acknowledgement.");
            }
        }

        if (request.PurgeLocalVssShadows && !request.AcknowledgeLocalVssPurge)
        {
            blockingErrors.Add("Purging local VSS shadow copies on C: requires explicit acknowledgement.");
        }

        // 6. Build deterministic PlannedOperation list (all system-mutating steps require elevation).
        var operations = new List<PlannedOperation>();
        var opSeq = 1;

        if (request.PreserveHkcuTweaksInDefaultProfile)
        {
            operations.Add(new PlannedOperation(
                Id: $"resale-{opSeq++:D4}",
                Kind: OperationKind.InjectDefaultHive,
                Risk: OperationRisk.Medium,
                Target: @"C:\Users\Default\NTUSER.DAT",
                Description: $"Inject allowlisted, personal-path-sanitized HKCU optimizations into Default\\NTUSER.DAT for '{newAdminUsername}'.",
                Classification: DataClassification.Portable,
                RequiresElevation: true,
                ManifestId: "windows-tweaks"));
        }

        if (request.PreserveDefaultAssociationsViaDism)
        {
            operations.Add(new PlannedOperation(
                Id: $"resale-{opSeq++:D4}",
                Kind: OperationKind.ImportDismAssociations,
                Risk: OperationRisk.Low,
                Target: "DISM:DefaultAppAssociations",
                Description: "Export/filter/import clean OEM default app associations via DISM (avoiding UCPD.sys UserChoice locks).",
                Classification: DataClassification.Portable,
                RequiresElevation: true,
                ManifestId: "windows-tweaks"));
        }

        if (request.PreserveWindhawkClean)
        {
            operations.Add(new PlannedOperation(
                Id: $"resale-{opSeq++:D4}",
                Kind: OperationKind.ScrubRegistry,
                Risk: OperationRisk.Medium,
                Target: @"HKLM\SOFTWARE\Windhawk",
                Description: "Preserve Windhawk service/mods and scrub any hardcoded seller paths from HKLM\\SOFTWARE\\Windhawk and C:\\ProgramData\\Windhawk.",
                Classification: DataClassification.Portable,
                RequiresElevation: true,
                ManifestId: "windhawk"));
        }

        foreach (var decision in resolvedDecisions.OrderBy(static d => d.AppId, StringComparer.OrdinalIgnoreCase))
        {
            var kind = decision.Policy switch
            {
                ResalePolicyChoice.UninstallCompletely => OperationKind.UninstallApp,
                ResalePolicyChoice.KeepClean => OperationKind.ResetApp,
                _ => OperationKind.ReadFile
            };

            var risk = decision.Policy switch
            {
                ResalePolicyChoice.UninstallCompletely => OperationRisk.Destructive,
                ResalePolicyChoice.KeepClean => OperationRisk.Medium,
                _ => OperationRisk.Info
            };

            operations.Add(new PlannedOperation(
                Id: $"resale-{opSeq++:D4}",
                Kind: kind,
                Risk: risk,
                Target: decision.AppId,
                Description: $"Apply 3-state app policy '{decision.Policy}' to '{decision.AppName}'.",
                RequiresElevation: true,
                AppId: decision.AppId));
        }

        operations.Add(new PlannedOperation(
            Id: $"resale-{opSeq++:D4}",
            Kind: OperationKind.CreateLocalAdmin,
            Risk: OperationRisk.High,
            Target: newAdminUsername,
            Description: $"Create clean local administrator account '{newAdminUsername}' inheriting Default\\NTUSER.DAT.",
            RequiresElevation: true));

        operations.Add(new PlannedOperation(
            Id: $"resale-{opSeq++:D4}",
            Kind: OperationKind.UnlinkCloudAccount,
            Risk: OperationRisk.High,
            Target: sellerUsername,
            Description: $"Kill and unlink OneDrive & Microsoft Account for '{sellerUsername}' BEFORE deleting local profile files.",
            Classification: DataClassification.Personal,
            RequiresElevation: true));

        var sellerProfilePath = $@"C:\Users\{sellerUsername}";
        foreach (var personalEcosystem in new[]
                 {
                     $@"{sellerProfilePath}\.gemini",
                     $@"{sellerProfilePath}\.ssh",
                     $@"{sellerProfilePath}\.gnupg",
                     $@"{sellerProfilePath}\AppData\Roaming\PhoneBox"
                 })
        {
            operations.Add(new PlannedOperation(
                Id: $"resale-{opSeq++:D4}",
                Kind: OperationKind.DeleteDirectory,
                Risk: OperationRisk.Destructive,
                Target: personalEcosystem,
                Description: $"Irreversibly destroy personal ecosystem path '{personalEcosystem}'.",
                Classification: DataClassification.Personal,
                RequiresElevation: true));
        }

        foreach (var customPath in request.CustomForbiddenPaths.Where(static p => !string.IsNullOrWhiteSpace(p)).OrderBy(static p => p, StringComparer.OrdinalIgnoreCase))
        {
            operations.Add(new PlannedOperation(
                Id: $"resale-{opSeq++:D4}",
                Kind: OperationKind.DeleteFile,
                Risk: OperationRisk.Destructive,
                Target: customPath,
                Description: $"Destroy custom forbidden path '{customPath}'.",
                Classification: DataClassification.Personal,
                RequiresElevation: true));
        }

        operations.Add(new PlannedOperation(
            Id: $"resale-{opSeq++:D4}",
            Kind: OperationKind.PurgeCredentials,
            Risk: OperationRisk.Destructive,
            Target: "CredentialManager+OpenSshAgent",
            Description: "Purge Windows Credential Manager, Web Vault, and OpenSSH Agent\\Keys.",
            Classification: DataClassification.Dpapi,
            RequiresElevation: true));

        operations.Add(new PlannedOperation(
            Id: $"resale-{opSeq++:D4}",
            Kind: OperationKind.PurgeWifiAndBluetooth,
            Risk: OperationRisk.Destructive,
            Target: "WiFi+Bluetooth",
            Description: "Purge saved Wi-Fi profiles and Bluetooth BTHPORT pairings.",
            Classification: DataClassification.Personal,
            RequiresElevation: true));

        operations.Add(new PlannedOperation(
            Id: $"resale-{opSeq++:D4}",
            Kind: OperationKind.ClearSystemArtifacts,
            Risk: OperationRisk.Destructive,
            Target: "OSForensics(WSearch,EventLogs,Prefetch,WER,DeliveryOpt,BAM)",
            Description: "Reset Windows Search Index (Windows.edb + Windows.db*), clear Event Logs, Prefetch, WER, Minidumps, Delivery Optimization, and BAM state.",
            Classification: DataClassification.Personal,
            RequiresElevation: true));

        if (requiresDeferredPhase2)
        {
            operations.Add(new PlannedOperation(
                Id: $"resale-{opSeq++:D4}",
                Kind: OperationKind.ScheduleDeferredHandover,
                Risk: OperationRisk.Destructive,
                Target: sellerUsername,
                Description: $"Schedule deferred Phase 2 SYSTEM task to delete loaded seller profile '{sellerUsername}' on reboot.",
                Classification: DataClassification.Personal,
                RequiresElevation: true));
        }
        else
        {
            operations.Add(new PlannedOperation(
                Id: $"resale-{opSeq++:D4}",
                Kind: OperationKind.DeleteUserProfile,
                Risk: OperationRisk.Destructive,
                Target: sellerProfilePath,
                Description: $"Delete unloaded seller user profile '{sellerUsername}' ({sellerProfilePath}) and ProfileList SID key.",
                Classification: DataClassification.Personal,
                RequiresElevation: true));
        }

        if (request.EnableSsdTrim)
        {
            operations.Add(new PlannedOperation(
                Id: $"resale-{opSeq++:D4}",
                Kind: OperationKind.RunSsdTrim,
                Risk: OperationRisk.Low,
                Target: "C:",
                Description: "Execute SSD TRIM (Optimize-Volume -ReTrim) on C:.",
                RequiresElevation: true));
        }

        if (request.PurgeLocalVssShadows)
        {
            operations.Add(new PlannedOperation(
                Id: $"resale-{opSeq++:D4}",
                Kind: OperationKind.PurgeLocalVssShadows,
                Risk: OperationRisk.Destructive,
                Target: "C:",
                Description: "Purge local VSS shadow copies on C: (external verified backup already confirmed).",
                RequiresElevation: true));
        }

        if (request.EnableFreeSpaceWipeCipherW)
        {
            operations.Add(new PlannedOperation(
                Id: $"resale-{opSeq++:D4}",
                Kind: OperationKind.RunFreeSpaceWipe,
                Risk: OperationRisk.Destructive,
                Target: "C:",
                Description: "Execute opt-in free-space wipe ('cipher /w:C:') with acknowledged SSD wear risk.",
                RequiresElevation: true));
        }

        if (request.RunPostSanitizeAudit)
        {
            var auditDir = string.IsNullOrWhiteSpace(request.AuditOutputDirectory)
                ? @"C:\Users\Public\WinShift\Audit"
                : request.AuditOutputDirectory;
            operations.Add(new PlannedOperation(
                Id: $"resale-{opSeq++:D4}",
                Kind: OperationKind.RunPrivacyAudit,
                Risk: OperationRisk.Info,
                Target: auditDir,
                Description: $"Run Post-Sanitize Forensic Privacy Auditor and render audit-report.json + audit-report.html to '{auditDir}'.",
                RequiresElevation: false));
        }

        var deterministicParams = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["ackCipherW"] = request.AcknowledgeCipherWSsdWearWarning.ToString(CultureInfo.InvariantCulture),
            ["ackVssPurge"] = request.AcknowledgeLocalVssPurge.ToString(CultureInfo.InvariantCulture),
            ["appPolicies"] = string.Join(
                ";",
                resolvedDecisions
                    .OrderBy(static d => d.AppId, StringComparer.OrdinalIgnoreCase)
                    .Select(static d => $"{d.AppId.ToLowerInvariant()}={d.Policy}:{d.ConfirmedNoPersonalData}")),
            ["auditOutputDirectory"] = request.AuditOutputDirectory ?? @"C:\Users\Public\WinShift\Audit",
            ["backupDirectory"] = safetyGate.BackupDirectory,
            ["enableCipherW"] = request.EnableFreeSpaceWipeCipherW.ToString(CultureInfo.InvariantCulture),
            ["enableSsdTrim"] = request.EnableSsdTrim.ToString(CultureInfo.InvariantCulture),
            ["newAdminUsername"] = newAdminUsername,
            ["preserveDism"] = request.PreserveDefaultAssociationsViaDism.ToString(CultureInfo.InvariantCulture),
            ["preserveHkcu"] = request.PreserveHkcuTweaksInDefaultProfile.ToString(CultureInfo.InvariantCulture),
            ["preserveWindhawk"] = request.PreserveWindhawkClean.ToString(CultureInfo.InvariantCulture),
            ["purgeVssShadows"] = request.PurgeLocalVssShadows.ToString(CultureInfo.InvariantCulture),
            ["runAudit"] = request.RunPostSanitizeAudit.ToString(CultureInfo.InvariantCulture),
            ["sellerUsername"] = sellerUsername
        };

        var dryRunPlan = _diffBuilder.Build(
            WinShiftOperationMode.Resale,
            operations,
            warnings,
            scanResult?.DpapiNotices ?? [],
            deterministicParams,
            safetyGate: safetyGate,
            forceRequiresElevation: true);

        return new ResalePlan(
            Plan: dryRunPlan,
            SafetyGate: safetyGate,
            NewAdminUsername: newAdminUsername,
            SellerUsername: sellerUsername,
            AppDecisions: resolvedDecisions,
            RequiresDeferredPhase2: requiresDeferredPhase2,
            HasBitLockerWarning: hasBitLockerWarning,
            LocalVssShadowCount: localVssCount,
            RequiresKeepIntactConfirmation: requiresKeepIntactConfirmation,
            RequiresCipherWWearAcknowledgement: requiresCipherWAck,
            BlockingErrors: blockingErrors);
    }

    private static void ValidateNewAdminUsername(string newAdminUsername, string sellerUsername)
    {
        if (string.IsNullOrWhiteSpace(newAdminUsername) || newAdminUsername.Length > 20)
        {
            throw new WinShiftException(
                "New buyer administrator username must be between 1 and 20 characters.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_ADMIN_USERNAME");
        }

        if (newAdminUsername.IndexOfAny(InvalidWindowsUsernameChars) >= 0 || newAdminUsername.EndsWith('.'))
        {
            throw new WinShiftException(
                $"New buyer administrator username '{newAdminUsername}' contains invalid Windows account characters.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_ADMIN_USERNAME");
        }

        if (ReservedWindowsUsernames.Contains(newAdminUsername))
        {
            throw new WinShiftException(
                $"New buyer administrator username '{newAdminUsername}' is a reserved Windows account name.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "RESERVED_ADMIN_USERNAME");
        }

        if (string.Equals(newAdminUsername, sellerUsername, StringComparison.OrdinalIgnoreCase))
        {
            throw new WinShiftException(
                $"New buyer administrator username '{newAdminUsername}' cannot match the seller username '{sellerUsername}'.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "ADMIN_MATCHES_SELLER");
        }
    }

    private static IReadOnlyList<ResaleAppDecision> ResolveAppDecisions(
        IReadOnlyList<DetectedApp> detectedApps,
        IReadOnlyList<ResaleAppDecision> requestedDecisions,
        IReadOnlyList<ManifestDefinition> loadedManifests)
    {
        var explicitByKey = new Dictionary<string, ResaleAppDecision>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in requestedDecisions)
        {
            if (!string.IsNullOrWhiteSpace(d.AppId))
            {
                explicitByKey[d.AppId.Trim()] = d;
            }
        }

        var result = new List<ResaleAppDecision>();
        var handledExplicitKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var app in detectedApps.OrderBy(static a => a.Id, StringComparer.OrdinalIgnoreCase))
        {
            ResaleAppDecision? explicitDecision = null;
            if (explicitByKey.TryGetValue(app.Id, out var byId))
            {
                explicitDecision = byId;
                handledExplicitKeys.Add(app.Id);
            }
            else if (!string.IsNullOrWhiteSpace(app.ManifestAppId) && explicitByKey.TryGetValue(app.ManifestAppId, out var byManifestApp))
            {
                explicitDecision = byManifestApp;
                handledExplicitKeys.Add(app.ManifestAppId);
            }
            else if (!string.IsNullOrWhiteSpace(app.ManifestId) && explicitByKey.TryGetValue(app.ManifestId, out var byManifest))
            {
                explicitDecision = byManifest;
                handledExplicitKeys.Add(app.ManifestId);
            }

            if (explicitDecision is not null)
            {
                result.Add(explicitDecision with
                {
                    AppId = app.Id,
                    AppName = string.IsNullOrWhiteSpace(explicitDecision.AppName) ? app.Name : explicitDecision.AppName
                });
            }
            else
            {
                var defaultPolicy = ResolveDefaultPolicyForApp(app, loadedManifests);
                result.Add(new ResaleAppDecision(app.Id, app.Name, defaultPolicy, ConfirmedNoPersonalData: app.AllowKeepIntactWithoutWarning));
            }
        }

        // Preserve any explicit decisions targeting apps not currently in detectedApps.
        foreach (var kv in explicitByKey.OrderBy(static p => p.Key, StringComparer.OrdinalIgnoreCase))
        {
            if (!handledExplicitKeys.Contains(kv.Key))
            {
                result.Add(kv.Value);
            }
        }

        return result;
    }

    private static ResalePolicyChoice ResolveDefaultPolicyForApp(DetectedApp app, IReadOnlyList<ManifestDefinition> manifests)
    {
        foreach (var m in manifests)
        {
            var manifestApp = m.Apps.FirstOrDefault(a =>
                string.Equals(a.Id, app.Id, StringComparison.OrdinalIgnoreCase)
                || string.Equals(a.Id, app.ManifestAppId, StringComparison.OrdinalIgnoreCase));
            if (manifestApp is not null)
            {
                return manifestApp.DefaultResaleAction;
            }
        }

        return app.RecommendedResaleAction;
    }
}
