using System.Text.Json;
using WinShift.Core.Abstractions.Models;
using WinShift.E2E.Tests.Harness;

namespace WinShift.E2E.Tests.Tier1_FeatureCoverage;

[Trait("Tier", "Tier1")]
[Trait("Capability", "U-05")]
public sealed class U05_SafetyGateAndConfirmationTests
{
    private const string PassEnvVar = "WINSHIFT_E2E_GATE_PASS";

    [Fact]
    public async Task U05_T01_SafetyGate_BlocksResaleOnSystemDriveC_AndLoopbackAdminSharesWithExit3()
    {
        using var workspace = new E2ESandboxWorkspace("u05-t01");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: true)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };

        // Create a backup on C: (using --allow-system-drive for backup) — Resale Gate MUST still hard-block it!
        await CreateBackupAsync(workspace, manifestsDir, @"C:\WinShiftBackups\OnC", "full", env, allowSystemDrive: true);

        var cPlan = await WinShiftCliRunner.RunAsync(
            ["plan-resale", "--backup-dir", @"C:\WinShiftBackups\OnC", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        cPlan.AssertExitCode(WinShiftExitCode.SafetyGateBlocked, "U05_T01 plan-resale on C:");
        using var cDoc = cPlan.RequireJsonDocument("U05_T01 plan-resale on C:");
        var cGate = CliInvocationResult.RequireProperty(cDoc.RootElement, "safetyGate", "U05_T01");
        Assert.False(CliInvocationResult.RequireProperty(cGate, "passed", "U05_T01").GetBoolean());

        // Loopback C$ admin share MUST also be blocked with Exit 3
        var loopbackPlan = await WinShiftCliRunner.RunAsync(
            ["plan-resale", "--backup-dir", @"\\127.0.0.1\C$\WinShiftBackups\OnC", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        loopbackPlan.AssertExitCode(WinShiftExitCode.SafetyGateBlocked, "U05_T01 loopback C$ admin share");
    }

    [Fact]
    public async Task U05_T02_SafetyGate_BlocksResaleWhenBundleMissingOrMissingDualCapabilitiesWithExit3()
    {
        using var workspace = new E2ESandboxWorkspace("u05-t02");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: true)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };

        // 1. Missing backup directory -> Exit 3
        var missingDir = await WinShiftCliRunner.RunAsync(
            ["plan-resale", "--backup-dir", @"E:\WinShift\NonExistentBackup", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        missingDir.AssertExitCode(WinShiftExitCode.SafetyGateBlocked, "U05_T02 missing backup dir");

        // 2. Snapshot-only backup (personalClone=false) -> Exit 3
        await CreateBackupAsync(workspace, manifestsDir, @"E:\WinShift\SnapshotOnly", "snapshot", env);
        var snapOnly = await WinShiftCliRunner.RunAsync(
            ["plan-resale", "--backup-dir", @"E:\WinShift\SnapshotOnly", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        snapOnly.AssertExitCode(WinShiftExitCode.SafetyGateBlocked, "U05_T02 snapshot-only missing clone capability");

        // 3. Clone-only backup (revertSnapshot=false) -> Exit 3
        await CreateBackupAsync(workspace, manifestsDir, @"E:\WinShift\CloneOnly", "clone", env);
        var cloneOnly = await WinShiftCliRunner.RunAsync(
            ["plan-resale", "--backup-dir", @"E:\WinShift\CloneOnly", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        cloneOnly.AssertExitCode(WinShiftExitCode.SafetyGateBlocked, "U05_T02 clone-only missing revert capability");
    }

    [Fact]
    public async Task U05_T03_SafetyGate_BlocksResaleWhenLiveSha256MismatchesTamperedBundleWithExit3()
    {
        using var workspace = new E2ESandboxWorkspace("u05-t03");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: true)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };

        await CreateBackupAsync(workspace, manifestsDir, @"E:\WinShift\TamperedGate", "full", env);

        // Tamper 1 byte of bundle.wshift on E:
        var bundleFile = workspace.GetVirtualDriveHostPath('E', "WinShift", "TamperedGate", WshiftFormatConstants.DefaultBundleFileName);
        var bytes = File.ReadAllBytes(bundleFile);
        bytes[^1] ^= 0x55;
        File.WriteAllBytes(bundleFile, bytes);

        var hashBefore = workspace.ComputeSandboxSnapshotHash();
        var blockedApply = await WinShiftCliRunner.RunAsync(
            ["apply-resale", "--backup-dir", @"E:\WinShift\TamperedGate", "--confirm-token", new string('a', 64), "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        blockedApply.AssertExitCode(WinShiftExitCode.SafetyGateBlocked, "U05_T03 tampered bundle blocks apply-resale");
        Assert.Equal(hashBefore, workspace.ComputeSandboxSnapshotHash());
    }

    [Fact]
    public async Task U05_T04_ResaleConfirmation_BlocksMissingOrMismatchedTokenAndUnconfirmedKeepIntactWithExit4()
    {
        using var workspace = new E2ESandboxWorkspace("u05-t04");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: true)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };
        await CreateBackupAsync(workspace, manifestsDir, @"E:\WinShift\ValidExternal", "full", env);

        // 1. Mismatched confirmation token -> Exit 4 (zero mutations)
        var hashBefore = workspace.ComputeSandboxSnapshotHash();
        var badToken = await WinShiftCliRunner.RunAsync(
            ["apply-resale", "--backup-dir", @"E:\WinShift\ValidExternal", "--confirm-token", new string('b', 64), "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        badToken.AssertExitCode(WinShiftExitCode.ConfirmationRequired, "U05_T04 mismatched confirm token");
        Assert.Equal(hashBefore, workspace.ComputeSandboxSnapshotHash());

        // 2. KeepIntact on app with personal data (discord) WITHOUT --confirm-keep-intact discord -> Exit 4
        var keepIntactPlan = await WinShiftCliRunner.RunAsync(
            ["plan-resale", "--backup-dir", @"E:\WinShift\ValidExternal", "--app-policy", "discord=KeepIntact", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        keepIntactPlan.AssertExitCode(WinShiftExitCode.Success, "U05_T04 plan with KeepIntact");
        using var planDoc = keepIntactPlan.RequireJsonDocument("U05_T04 plan with KeepIntact");
        Assert.True(CliInvocationResult.RequireProperty(planDoc.RootElement, "requiresKeepIntactConfirmation", "U05_T04").GetBoolean());
        var token = CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(planDoc.RootElement, "plan", "U05_T04"),
            "confirmationToken",
            "U05_T04");

        var unconfirmedKeepIntact = await WinShiftCliRunner.RunAsync(
            ["apply-resale", "--backup-dir", @"E:\WinShift\ValidExternal", "--app-policy", "discord=KeepIntact", "--confirm-token", token, "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        unconfirmedKeepIntact.AssertExitCode(WinShiftExitCode.ConfirmationRequired, "U05_T04 unconfirmed KeepIntact blocked");
        Assert.Equal(hashBefore, workspace.ComputeSandboxSnapshotHash());
    }

    [Fact]
    public async Task U05_T05_ResaleOptInGuardrails_BlocksUnacknowledgedCipherWAndVssPurgeWithExit4_AndWarnsOnShadows()
    {
        using var workspace = new E2ESandboxWorkspace("u05-t05");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: true)
            .WithLocalVssShadows(3)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };
        await CreateBackupAsync(workspace, manifestsDir, @"E:\WinShift\GuardrailsSnap", "full", env);

        // Plan with --enable-cipher-w without --ack-ssd-wear flags warning & requires acknowledgement
        var cipherPlan = await WinShiftCliRunner.RunAsync(
            ["plan-resale", "--backup-dir", @"E:\WinShift\GuardrailsSnap", "--enable-cipher-w", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        cipherPlan.AssertExitCode(WinShiftExitCode.Success, "U05_T05 cipher plan");
        using var cipherDoc = cipherPlan.RequireJsonDocument("U05_T05 cipher plan");
        Assert.True(CliInvocationResult.RequireProperty(cipherDoc.RootElement, "requiresCipherWWearAcknowledgement", "U05_T05").GetBoolean());
        Assert.Equal(3, CliInvocationResult.RequireProperty(cipherDoc.RootElement, "localVssShadowCount", "U05_T05").GetInt32());
        Assert.True(CliInvocationResult.RequireProperty(cipherDoc.RootElement, "hasBitLockerWarning", "U05_T05").GetBoolean());
        var cipherToken = CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(cipherDoc.RootElement, "plan", "U05_T05"),
            "confirmationToken",
            "U05_T05");

        // Applying --enable-cipher-w without --ack-ssd-wear MUST fail with Exit 4
        var unackedCipher = await WinShiftCliRunner.RunAsync(
            ["apply-resale", "--backup-dir", @"E:\WinShift\GuardrailsSnap", "--enable-cipher-w", "--confirm-token", cipherToken, "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        unackedCipher.AssertExitCode(WinShiftExitCode.ConfirmationRequired, "U05_T05 unacknowledged cipher /w");

        // Applying --purge-vss-shadows without --ack-vss-purge MUST fail with Exit 4
        var vssPlan = await WinShiftCliRunner.RunAsync(
            ["plan-resale", "--backup-dir", @"E:\WinShift\GuardrailsSnap", "--purge-vss-shadows", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        vssPlan.AssertExitCode(WinShiftExitCode.Success, "U05_T05 vss plan");
        using var vssDoc = vssPlan.RequireJsonDocument("U05_T05 vss plan");
        var vssToken = CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(vssDoc.RootElement, "plan", "U05_T05"),
            "confirmationToken",
            "U05_T05");

        var unackedVss = await WinShiftCliRunner.RunAsync(
            ["apply-resale", "--backup-dir", @"E:\WinShift\GuardrailsSnap", "--purge-vss-shadows", "--confirm-token", vssToken, "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        unackedVss.AssertExitCode(WinShiftExitCode.ConfirmationRequired, "U05_T05 unacknowledged VSS purge");
    }

    [Fact]
    public async Task U05_T06_LeastPrivilegeUac_AllowsUnprivilegedPlanResale_AndBlocksUnprivilegedApplyResaleWithExit6()
    {
        using var workspace = new E2ESandboxWorkspace("u05-t06");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: false)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };
        await CreateBackupAsync(workspace, manifestsDir, @"E:\WinShift\UacCheckSnap", "full", env);

        // Unprivileged plan-resale succeeds (Exit 0)
        var plan = await WinShiftCliRunner.RunAsync(
            ["plan-resale", "--backup-dir", @"E:\WinShift\UacCheckSnap", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        plan.AssertExitCode(WinShiftExitCode.Success, "U05_T06 unprivileged plan-resale");
        using var planDoc = plan.RequireJsonDocument("U05_T06 unprivileged plan-resale");
        var token = CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(planDoc.RootElement, "plan", "U05_T06"),
            "confirmationToken",
            "U05_T06");

        // Unprivileged apply-resale with valid gate + valid token MUST fail with Exit 6 (ElevationRequired)
        var hashBefore = workspace.ComputeSandboxSnapshotHash();
        var apply = await WinShiftCliRunner.RunAsync(
            ["apply-resale", "--backup-dir", @"E:\WinShift\UacCheckSnap", "--confirm-token", token, "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        apply.AssertExitCode(WinShiftExitCode.ElevationRequired, "U05_T06 unprivileged apply-resale");
        Assert.Equal(hashBefore, workspace.ComputeSandboxSnapshotHash());
    }

    private static async Task CreateBackupAsync(
        E2ESandboxWorkspace workspace,
        string manifestsDir,
        string virtualOutputDir,
        string mode,
        IReadOnlyDictionary<string, string?> env,
        bool allowSystemDrive = false)
    {
        var dryArgs = new List<string>
        {
            "backup", "--output", virtualOutputDir, "--mode", mode,
            "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"
        };
        if (allowSystemDrive)
        {
            dryArgs.Add("--allow-system-drive");
        }

        var dryRun = await WinShiftCliRunner.RunAsync(dryArgs, workspace.WorkingDirectory, env);
        dryRun.AssertExitCode(WinShiftExitCode.Success, $"CreateBackupAsync dry-run ({virtualOutputDir})");
        using var dryDoc = dryRun.RequireJsonDocument($"CreateBackupAsync dry-run ({virtualOutputDir})");
        var token = CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(dryDoc.RootElement, "plan", "CreateBackupAsync"),
            "confirmationToken",
            "CreateBackupAsync");

        var applyArgs = new List<string>
        {
            "backup", "--output", virtualOutputDir, "--mode", mode,
            "--passphrase-env", PassEnvVar, "--apply", "--confirm-token", token,
            "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"
        };
        if (allowSystemDrive)
        {
            applyArgs.Add("--allow-system-drive");
        }

        var apply = await WinShiftCliRunner.RunAsync(applyArgs, workspace.WorkingDirectory, env);
        apply.AssertExitCode(WinShiftExitCode.Success, $"CreateBackupAsync apply ({virtualOutputDir})");
    }
}
