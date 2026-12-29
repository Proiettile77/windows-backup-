using System.ComponentModel;
using Spectre.Console.Cli;
using WinShift.Cli.Formatting;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Execution;

namespace WinShift.Cli.Commands;

// =========================================================================
// 1. scan
// =========================================================================
public sealed class ScanSettings : CommonCommandSettings
{
}

public sealed class ScanCommand : AsyncCommand<ScanSettings>
{
    public override async Task<int> ExecuteAsync(CommandContext context, ScanSettings settings, CancellationToken cancellationToken)
    {
        using var engine = CliHelpers.CreateEngine(settings);
        var manifestsDir = CliHelpers.ResolveManifestsDirectory(settings.ManifestsDir);
        CliOutput.WriteDiagnostic($"Running scan (manifestsDir={manifestsDir ?? "<default>"})", settings.Verbose, engine.LogRedactor);

        var result = await engine.ScannerService.ScanAsync(new ScanRequest(manifestsDirectory: manifestsDir)).ConfigureAwait(false);
        if (settings.Json)
        {
            CliOutput.WriteJson(result, engine.LogRedactor);
        }
        else
        {
            CliOutput.RenderScanSummary(result);
        }

        return (int)WinShiftExitCode.Success;
    }
}

// =========================================================================
// 2. backup
// =========================================================================
public sealed class BackupSettings : CommonCommandSettings
{
    [CommandOption("--output <VDIR>")]
    [Description("Target backup directory (virtual Windows path in sandbox mode).")]
    public string? Output { get; init; }

    [CommandOption("--mode <MODE>")]
    [Description("Backup mode: snapshot, clone, or full (default: full).")]
    public string? Mode { get; init; }

    [CommandOption("--passphrase-env <VAR>")]
    [Description("Environment variable name containing the backup passphrase.")]
    public string? PassphraseEnv { get; init; }

    [CommandOption("--passphrase-file <HOST_PATH>")]
    [Description("Host file path containing the UTF-8 backup passphrase.")]
    public string? PassphraseFile { get; init; }

    [CommandOption("--apply")]
    [Description("Apply the backup instead of running in default Dry-Run mode.")]
    public bool Apply { get; init; }

    [CommandOption("--confirm-token <HEX>")]
    [Description("64-char SHA-256 confirmation token from the backup dry-run plan.")]
    public string? ConfirmToken { get; init; }

    [CommandOption("--paranoid")]
    [Description("Use Argon2id Paranoid preset (256 MiB, 4 iterations, 4 lanes).")]
    public bool Paranoid { get; init; }

    [CommandOption("--create-restore-point")]
    [Description("Create a Tier 2 Windows System Restore Point alongside the snapshot.")]
    public bool CreateRestorePoint { get; init; }

    [CommandOption("--tier2-hook <HOOK>")]
    [Description("Optional Tier 2 System Image hook: none (default), wbadmin, or dism.")]
    public string? Tier2Hook { get; init; }

    [CommandOption("--tier2-target <VPATH>")]
    [Description("Target volume or WIM path for the Tier 2 System Image hook.")]
    public string? Tier2Target { get; init; }

    [CommandOption("--allow-system-drive")]
    [Description("Explicitly allow backup output on C: (still blocked by Resale Safety Gate).")]
    public bool AllowSystemDrive { get; init; }
}

public sealed class BackupCommand : AsyncCommand<BackupSettings>
{
    public override async Task<int> ExecuteAsync(CommandContext context, BackupSettings settings, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(settings.Output))
        {
            throw new WinShiftException("--output <vdir> is required.", WinShiftExitCode.InvalidArgumentsOrSchema, "OUTPUT_REQUIRED");
        }

        using var engine = CliHelpers.CreateEngine(settings);
        var mode = CliHelpers.ParseBackupMode(settings.Mode);
        var tier2Hook = CliHelpers.ParseTier2Hook(settings.Tier2Hook, settings.Tier2Target);
        var kdf = settings.Paranoid ? Argon2Parameters.Paranoid : Argon2Parameters.Standard;
        var manifestsDir = CliHelpers.ResolveManifestsDirectory(settings.ManifestsDir);

        byte[] passphrase = [];
        try
        {
            passphrase = CliHelpers.ResolvePassphraseUtf8(
                settings.PassphraseEnv,
                settings.PassphraseFile,
                engine.LogRedactor,
                required: settings.Apply);

            var request = new BackupRequest(
                outputDirectory: settings.Output,
                mode: mode,
                manifestsDirectory: manifestsDir,
                kdfParameters: kdf,
                createTier2RestorePoint: settings.CreateRestorePoint,
                tier2ImageHook: tier2Hook,
                allowSystemDriveTarget: settings.AllowSystemDrive);

            var result = await engine.BackupService.ExecuteBackupAsync(
                request,
                passphrase,
                settings.ConfirmToken,
                dryRun: !settings.Apply).ConfigureAwait(false);

            if (settings.Json)
            {
                CliOutput.WriteJson(result, engine.LogRedactor);
            }
            else
            {
                CliOutput.RenderDryRunPlan(result.Plan, result.WasDryRun ? "Backup Dry-Run Plan" : "Backup Completed");
            }

            return (int)result.ExitCode;
        }
        finally
        {
            CliHelpers.ZeroSecretBytes(passphrase);
        }
    }
}

// =========================================================================
// 3. verify
// =========================================================================
public sealed class VerifySettings : CommonCommandSettings
{
    [CommandArgument(0, "<BUNDLE_DIR>")]
    [Description("Bundle directory containing bundle.wshift, bundle-meta.json, and SHA256SUMS.txt.")]
    public string BundleDir { get; init; } = string.Empty;

    [CommandOption("--deep")]
    [Description("Authenticate and decrypt all .wshift chunks and verify inner SHA-256 hashes.")]
    public bool Deep { get; init; }

    [CommandOption("--passphrase-env <VAR>")]
    [Description("Environment variable containing passphrase (required for --deep).")]
    public string? PassphraseEnv { get; init; }

    [CommandOption("--passphrase-file <HOST_PATH>")]
    [Description("Host file path containing passphrase (required for --deep).")]
    public string? PassphraseFile { get; init; }

    [CommandOption("--check-resale-gate")]
    [Description("Evaluate Resale Safety Gate eligibility (default: true).")]
    public bool? CheckResaleGate { get; init; }
}

public sealed class VerifyCommand : AsyncCommand<VerifySettings>
{
    public override async Task<int> ExecuteAsync(CommandContext context, VerifySettings settings, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(settings.BundleDir))
        {
            throw new WinShiftException("Bundle directory argument is required.", WinShiftExitCode.InvalidArgumentsOrSchema, "BUNDLE_DIR_REQUIRED");
        }

        using var engine = CliHelpers.CreateEngine(settings);
        byte[] passphrase = [];
        try
        {
            if (settings.Deep)
            {
                passphrase = CliHelpers.ResolvePassphraseUtf8(
                    settings.PassphraseEnv,
                    settings.PassphraseFile,
                    engine.LogRedactor,
                    required: true);
            }

            var req = new VerifyRequest(
                BundleDirectory: settings.BundleDir,
                DeepDecryptVerify: settings.Deep,
                CheckResaleGateEligibility: settings.CheckResaleGate ?? true);

            var result = await engine.VerifyService.VerifyAsync(
                req,
                settings.Deep ? passphrase : null).ConfigureAwait(false);

            if (settings.Json)
            {
                CliOutput.WriteJson(result, engine.LogRedactor);
            }
            else
            {
                Console.WriteLine($"Verify '{result.BundleDirectory}': IsValid={result.IsValid}, Checksums={result.ChecksumsValid}, Header={result.HeaderValid}, ResaleGate={result.ResaleGateStatus?.Passed}");
            }

            return (int)result.ExitCode;
        }
        finally
        {
            CliHelpers.ZeroSecretBytes(passphrase);
        }
    }
}

// =========================================================================
// 4. plan-migrate
// =========================================================================
public sealed class PlanMigrateSettings : CommonCommandSettings
{
    [CommandOption("--from <BUNDLE_DIR>")]
    [Description("Verified encrypted personal clone bundle directory.")]
    public string? From { get; init; }

    [CommandOption("--passphrase-env <VAR>")]
    public string? PassphraseEnv { get; init; }

    [CommandOption("--passphrase-file <HOST_PATH>")]
    public string? PassphraseFile { get; init; }

    [CommandOption("--components <CSV>")]
    [Description("Optional comma-separated manifest IDs (e.g., windhawk,antigravity).")]
    public string? Components { get; init; }
}

public sealed class PlanMigrateCommand : AsyncCommand<PlanMigrateSettings>
{
    public override async Task<int> ExecuteAsync(CommandContext context, PlanMigrateSettings settings, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(settings.From))
        {
            throw new WinShiftException("--from <bundle-vdir> is required.", WinShiftExitCode.InvalidArgumentsOrSchema, "FROM_REQUIRED");
        }

        using var engine = CliHelpers.CreateEngine(settings);
        byte[] passphrase = [];
        try
        {
            passphrase = CliHelpers.ResolvePassphraseUtf8(settings.PassphraseEnv, settings.PassphraseFile, engine.LogRedactor, required: true);
            var req = new MigrationRequest(
                bundleDirectory: settings.From,
                manifestsDirectory: CliHelpers.ResolveManifestsDirectory(settings.ManifestsDir),
                includeManifestIds: CliHelpers.ParseCsvComponents(settings.Components));

            var plan = await engine.MigrationPlanner.PlanMigrationAsync(req, passphrase).ConfigureAwait(false);
            if (settings.Json)
            {
                CliOutput.WriteJson(plan, engine.LogRedactor);
            }
            else
            {
                CliOutput.RenderDryRunPlan(plan.Plan, "Migration Dry-Run Plan");
            }

            return (int)WinShiftExitCode.Success;
        }
        finally
        {
            CliHelpers.ZeroSecretBytes(passphrase);
        }
    }
}

// =========================================================================
// 5. apply-migrate
// =========================================================================
public sealed class ApplyMigrateSettings : CommonCommandSettings
{
    [CommandOption("--from <BUNDLE_DIR>")]
    public string? From { get; init; }

    [CommandOption("--confirm-token <HEX>")]
    public string? ConfirmToken { get; init; }

    [CommandOption("--passphrase-env <VAR>")]
    public string? PassphraseEnv { get; init; }

    [CommandOption("--passphrase-file <HOST_PATH>")]
    public string? PassphraseFile { get; init; }

    [CommandOption("--components <CSV>")]
    public string? Components { get; init; }
}

public sealed class ApplyMigrateCommand : AsyncCommand<ApplyMigrateSettings>
{
    public override async Task<int> ExecuteAsync(CommandContext context, ApplyMigrateSettings settings, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(settings.From))
        {
            throw new WinShiftException("--from <bundle-vdir> is required.", WinShiftExitCode.InvalidArgumentsOrSchema, "FROM_REQUIRED");
        }

        using var engine = CliHelpers.CreateEngine(settings);
        byte[] passphrase = [];
        try
        {
            passphrase = CliHelpers.ResolvePassphraseUtf8(settings.PassphraseEnv, settings.PassphraseFile, engine.LogRedactor, required: true);
            var req = new MigrationRequest(
                bundleDirectory: settings.From,
                manifestsDirectory: CliHelpers.ResolveManifestsDirectory(settings.ManifestsDir),
                includeManifestIds: CliHelpers.ParseCsvComponents(settings.Components));

            var result = await engine.MigrationExecutor.ApplyMigrationAsync(
                req,
                passphrase,
                settings.ConfirmToken,
                dryRun: false).ConfigureAwait(false);

            if (settings.Json)
            {
                CliOutput.WriteJson(result, engine.LogRedactor);
            }
            else
            {
                Console.WriteLine($"Migration Succeeded={result.Succeeded}, Files={result.FilesRestoredCount}, Registry={result.RegistryKeysRestoredCount}, Apps={result.AppsInstalledCount}, DPAPI Notices={result.DpapiGuidanceChecklist.Count}");
            }

            return (int)result.ExitCode;
        }
        finally
        {
            CliHelpers.ZeroSecretBytes(passphrase);
        }
    }
}

// =========================================================================
// 6 & 7. plan-resale / apply-resale
// =========================================================================
public abstract class ResaleBaseSettings : CommonCommandSettings
{
    [CommandOption("--backup-dir <VDIR>")]
    [Description("External or secondary non-C: directory containing the verified snapshot + personal clone.")]
    public string? BackupDir { get; init; }

    [CommandOption("--new-admin <NAME>")]
    [Description("Clean buyer local administrator account name (default: Owner).")]
    public string NewAdmin { get; init; } = "Owner";

    [CommandOption("--seller-user <NAME>")]
    [Description("Seller username to sanitize and remove (defaults to current user).")]
    public string? SellerUser { get; init; }

    [CommandOption("--seller-email <EMAIL>")]
    [Description("Seller email address to scrub and verify absent in post-sanitize audit (repeatable).")]
    public string[]? SellerEmail { get; init; }

    [CommandOption("--custom-marker <TEXT>")]
    [Description("Custom seller identifier to verify absent in post-sanitize audit (repeatable).")]
    public string[]? CustomMarker { get; init; }

    [CommandOption("--custom-forbidden-path <VPATH>")]
    [Description("Custom path to destroy and verify absent (repeatable).")]
    public string[]? CustomForbiddenPath { get; init; }

    [CommandOption("--app-policy <ENTRY>")]
    [Description("Per-app Resale policy '<appId>=KeepClean|UninstallCompletely|KeepIntact' (repeatable).")]
    public string[]? AppPolicy { get; init; }

    [CommandOption("--app-policies-file <HOST_JSON>")]
    [Description("Host JSON file containing an array of ResaleAppDecision entries.")]
    public string? AppPoliciesFile { get; init; }

    [CommandOption("--confirm-keep-intact <APP_ID>")]
    [Description("Explicitly confirm that an app set to KeepIntact holds no personal data (repeatable).")]
    public string[]? ConfirmKeepIntact { get; init; }

    [CommandOption("--enable-trim")]
    [Description("Enable SSD TRIM after cleanup (default: true).")]
    public bool? EnableTrim { get; init; }

    [CommandOption("--no-trim")]
    [Description("Disable SSD TRIM after cleanup.")]
    public bool NoTrim { get; init; }

    [CommandOption("--enable-cipher-w")]
    [Description("Opt-in free-space wipe ('cipher /w:C:'). Requires --ack-ssd-wear.")]
    public bool EnableCipherW { get; init; }

    [CommandOption("--ack-ssd-wear")]
    [Description("Acknowledge SSD wear warning for --enable-cipher-w.")]
    public bool AckSsdWear { get; init; }

    [CommandOption("--purge-vss-shadows")]
    [Description("Opt-in purge of local VSS shadow copies on C:. Requires --ack-vss-purge.")]
    public bool PurgeVssShadows { get; init; }

    [CommandOption("--ack-vss-purge")]
    [Description("Acknowledge local VSS shadow purge on C:.")]
    public bool AckVssPurge { get; init; }

    [CommandOption("--audit-output-dir <VDIR>")]
    [Description("Output directory for automatic post-sanitize audit reports (default: C:\\Users\\Public\\WinShift\\Audit).")]
    public string AuditOutputDir { get; init; } = ResaleExecutor.DefaultAuditOutputDirectory;

    internal ResaleRequest BuildRequest()
    {
        if (string.IsNullOrWhiteSpace(BackupDir))
        {
            throw new WinShiftException("--backup-dir <vdir> is required.", WinShiftExitCode.InvalidArgumentsOrSchema, "BACKUP_DIR_REQUIRED");
        }

        var decisions = CliHelpers.ParseResaleAppDecisions(AppPolicy, AppPoliciesFile, ConfirmKeepIntact);
        var effectiveTrim = !NoTrim && (EnableTrim ?? true);

        return new ResaleRequest(
            verifiedBackupDirectory: BackupDir,
            newAdminUsername: NewAdmin,
            sellerUsername: SellerUser,
            sellerEmails: SellerEmail ?? [],
            customIdentifiers: CustomMarker ?? [],
            customForbiddenPaths: CustomForbiddenPath ?? [],
            manifestsDirectory: CliHelpers.ResolveManifestsDirectory(ManifestsDir),
            appDecisions: decisions,
            enableSsdTrim: effectiveTrim,
            enableFreeSpaceWipeCipherW: EnableCipherW,
            acknowledgeCipherWSsdWearWarning: AckSsdWear,
            purgeLocalVssShadows: PurgeVssShadows,
            acknowledgeLocalVssPurge: AckVssPurge,
            runPostSanitizeAudit: true,
            auditOutputDirectory: AuditOutputDir);
    }
}

public sealed class PlanResaleSettings : ResaleBaseSettings
{
}

public sealed class PlanResaleCommand : AsyncCommand<PlanResaleSettings>
{
    public override async Task<int> ExecuteAsync(CommandContext context, PlanResaleSettings settings, CancellationToken cancellationToken)
    {
        using var engine = CliHelpers.CreateEngine(settings);
        var req = settings.BuildRequest();
        var plan = await engine.ResalePlanner.PlanResaleAsync(req).ConfigureAwait(false);

        if (settings.Json)
        {
            CliOutput.WriteJson(plan, engine.LogRedactor);
        }
        else
        {
            CliOutput.RenderDryRunPlan(plan.Plan, plan.SafetyGate.Passed ? "Resale Dry-Run Plan (Safety Gate PASSED)" : "Resale Dry-Run Plan (Safety Gate BLOCKED)");
        }

        return (int)(plan.SafetyGate.Passed ? WinShiftExitCode.Success : WinShiftExitCode.SafetyGateBlocked);
    }
}

public sealed class ApplyResaleSettings : ResaleBaseSettings
{
    [CommandOption("--confirm-token <HEX>")]
    [Description("64-char SHA-256 confirmation token from plan-resale.")]
    public string? ConfirmToken { get; init; }

    [CommandOption("--new-admin-password-env <VAR>")]
    [Description("Optional environment variable holding the password for the new buyer local admin account.")]
    public string? NewAdminPasswordEnv { get; init; }
}

public sealed class ApplyResaleCommand : AsyncCommand<ApplyResaleSettings>
{
    public override async Task<int> ExecuteAsync(CommandContext context, ApplyResaleSettings settings, CancellationToken cancellationToken)
    {
        using var engine = CliHelpers.CreateEngine(settings);
        var req = settings.BuildRequest();

        var adminPasswordChars = Array.Empty<char>();
        try
        {
            if (!string.IsNullOrWhiteSpace(settings.NewAdminPasswordEnv))
            {
                var rawPwd = Environment.GetEnvironmentVariable(settings.NewAdminPasswordEnv);
                if (!string.IsNullOrEmpty(rawPwd))
                {
                    engine.LogRedactor.RegisterSecret(rawPwd);
                    adminPasswordChars = rawPwd.ToCharArray();
                }
            }

            var result = await engine.ResaleExecutor.ApplyResaleAsync(
                req,
                adminPasswordChars.AsMemory(),
                settings.ConfirmToken,
                dryRun: false).ConfigureAwait(false);

            if (settings.Json)
            {
                CliOutput.WriteJson(result, engine.LogRedactor);
            }
            else
            {
                Console.WriteLine($"Resale ExitCode={result.ExitCode}, Phase1={result.Phase1Completed}, Phase2={result.Phase2Completed}, Deferred={result.Phase2Deferred}, Audit={result.AuditReport?.Verdict}");
            }

            return (int)result.ExitCode;
        }
        finally
        {
            if (adminPasswordChars.Length > 0)
            {
                Array.Clear(adminPasswordChars);
            }
        }
    }
}

// =========================================================================
// 8. audit
// =========================================================================
public sealed class AuditSettings : CommonCommandSettings
{
    [CommandOption("--seller-user <NAME>")]
    public string? SellerUser { get; init; }

    [CommandOption("--seller-sid <SID>")]
    public string? SellerSid { get; init; }

    [CommandOption("--seller-email <EMAIL>")]
    public string[]? SellerEmail { get; init; }

    [CommandOption("--custom-marker <TEXT>")]
    public string[]? CustomMarker { get; init; }

    [CommandOption("--custom-forbidden-path <VPATH>")]
    public string[]? CustomForbiddenPath { get; init; }

    [CommandOption("--output-dir <VDIR>")]
    public string? OutputDir { get; init; }
}

public sealed class AuditCommand : AsyncCommand<AuditSettings>
{
    public override async Task<int> ExecuteAsync(CommandContext context, AuditSettings settings, CancellationToken cancellationToken)
    {
        using var engine = CliHelpers.CreateEngine(settings);
        var req = new AuditRequest(
            sellerUsername: settings.SellerUser,
            sellerSid: settings.SellerSid,
            sellerEmails: settings.SellerEmail ?? [],
            customIdentifiers: settings.CustomMarker ?? [],
            customForbiddenPaths: settings.CustomForbiddenPath ?? [],
            manifestsDirectory: CliHelpers.ResolveManifestsDirectory(settings.ManifestsDir),
            outputDirectory: settings.OutputDir);

        var report = await engine.PrivacyAuditor.RunAuditAsync(req).ConfigureAwait(false);
        AuditReportOutput? output = null;
        if (!string.IsNullOrWhiteSpace(settings.OutputDir))
        {
            output = await engine.AuditReportRenderer.WriteReportsAsync(report, settings.OutputDir).ConfigureAwait(false);
        }

        if (settings.Json)
        {
            CliOutput.WriteJson(new AuditCommandJsonOutput(report, output), engine.LogRedactor);
        }
        else
        {
            Console.WriteLine($"Privacy Audit Verdict: {report.Verdict} (Critical={report.CriticalCount}, High={report.HighCount}, Warning={report.WarningCount}, Digest={report.ReportDigestSha256})");
        }

        return (int)(report.Verdict == AuditVerdict.Fail ? WinShiftExitCode.AuditFailed : WinShiftExitCode.Success);
    }
}

// =========================================================================
// 9. revert
// =========================================================================
public sealed class RevertSettings : CommonCommandSettings
{
    [CommandOption("--from <BUNDLE_DIR>")]
    public string? From { get; init; }

    [CommandOption("--passphrase-env <VAR>")]
    public string? PassphraseEnv { get; init; }

    [CommandOption("--passphrase-file <HOST_PATH>")]
    public string? PassphraseFile { get; init; }

    [CommandOption("--components <CSV>")]
    public string? Components { get; init; }

    [CommandOption("--apply")]
    public bool Apply { get; init; }

    [CommandOption("--confirm-token <HEX>")]
    public string? ConfirmToken { get; init; }

    [CommandOption("--write-recovery-guide <VDIR>")]
    public string? WriteRecoveryGuide { get; init; }
}

public sealed class RevertCommand : AsyncCommand<RevertSettings>
{
    public override async Task<int> ExecuteAsync(CommandContext context, RevertSettings settings, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(settings.From))
        {
            throw new WinShiftException("--from <bundle-vdir> is required.", WinShiftExitCode.InvalidArgumentsOrSchema, "FROM_REQUIRED");
        }

        using var engine = CliHelpers.CreateEngine(settings);
        byte[] passphrase = [];
        try
        {
            passphrase = CliHelpers.ResolvePassphraseUtf8(settings.PassphraseEnv, settings.PassphraseFile, engine.LogRedactor, required: true);
            var components = CliHelpers.ParseCsvComponents(settings.Components);
            var selection = components.Count > 0
                ? new RevertSelection(restoreAll: true, manifestIds: components)
                : new RevertSelection(restoreAll: true);

            var req = new RevertRequest(
                SnapshotDirectory: settings.From,
                Selection: selection,
                IncludeTier2Guidance: true);

            var result = await engine.RevertExecutor.ApplyRevertAsync(
                req,
                passphrase,
                settings.ConfirmToken,
                dryRun: !settings.Apply).ConfigureAwait(false);

            if (!string.IsNullOrWhiteSpace(settings.WriteRecoveryGuide) && result.ExitCode == WinShiftExitCode.Success)
            {
                var guidePath = await engine.Platform.VssIntegrationService
                    .WriteRecoveryGuideAsync(settings.WriteRecoveryGuide)
                    .ConfigureAwait(false);
                result = result with { RecoveryGuidePath = guidePath };
            }

            if (settings.Json)
            {
                CliOutput.WriteJson(result, engine.LogRedactor);
            }
            else
            {
                CliOutput.RenderDryRunPlan(result.Plan.Plan, result.WasDryRun ? "Revert Dry-Run Plan" : "Revert Completed");
            }

            return (int)result.ExitCode;
        }
        finally
        {
            CliHelpers.ZeroSecretBytes(passphrase);
        }
    }
}
