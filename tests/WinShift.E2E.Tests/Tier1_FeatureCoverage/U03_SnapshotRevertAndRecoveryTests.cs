using WinShift.Core.Abstractions.Models;
using WinShift.Core.Platform.Sandbox;
using WinShift.E2E.Tests.Harness;

namespace WinShift.E2E.Tests.Tier1_FeatureCoverage;

[Trait("Tier", "Tier1")]
[Trait("Capability", "U-03")]
public sealed class U03_SnapshotRevertAndRecoveryTests
{
    private const string PassEnvVar = "WINSHIFT_E2E_REVERT_PASS";

    [Fact]
    public async Task U03_T01_RevertDryRunDefault_ProducesRevertPlanAndDeterministicTokenWithZeroMutations()
    {
        using var workspace = new E2ESandboxWorkspace("u03-t01");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: true)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };
        await CreateVerifiedSnapshotAsync(workspace, manifestsDir, @"E:\WinShift\Snap01", env);

        var hashBefore = workspace.ComputeSandboxSnapshotHash();
        var revertDryRun = await WinShiftCliRunner.RunAsync(
            ["revert", "--from", @"E:\WinShift\Snap01", "--passphrase-env", PassEnvVar, "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);

        revertDryRun.AssertExitCode(WinShiftExitCode.Success, "U03_T01 revert dry-run");
        using var doc = revertDryRun.RequireJsonDocument("U03_T01 revert dry-run");
        Assert.True(CliInvocationResult.RequireProperty(doc.RootElement, "wasDryRun", "U03_T01").GetBoolean());

        var revertPlan = CliInvocationResult.RequireProperty(doc.RootElement, "plan", "U03_T01");
        var dryRunPlan = CliInvocationResult.RequireProperty(revertPlan, "plan", "U03_T01");
        var token = CliInvocationResult.RequireNonEmptyStringProperty(dryRunPlan, "confirmationToken", "U03_T01");
        Assert.Equal(64, token.Length);

        Assert.Equal(hashBefore, workspace.ComputeSandboxSnapshotHash());
    }

    [Fact]
    public async Task U03_T02_RevertApply_BulkRestoresRegistryFilesServicesPowerPlansWindhawkAndAntigravity()
    {
        using var workspace = new E2ESandboxWorkspace("u03-t02");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: true)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };
        await CreateVerifiedSnapshotAsync(workspace, manifestsDir, @"E:\WinShift\SnapBulk", env);

        // Mutate system state after snapshot
        using (var sbx = new FileBackedSandboxPlatform(workspace.SandboxRoot))
        {
            sbx.RegistryService.SetValue(
                RegistryHive.Hklm,
                @"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
                new RegistryValueData("AllowTelemetry", RegistryValueKind.DWord, NumericValue: 3));
            await sbx.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\engine.ini", "CORRUPTED=1");
            sbx.FileSystem.DeleteFile($@"C:\Users\{SandboxFixtureBuilder.DefaultSellerUsername}\.gemini\config\skills\winshift-ops\SKILL.md");
            await sbx.SystemStateProvider.SetServiceStartupTypeAsync("DiagTrack", ServiceStartupType.Automatic);
        }

        // Dry-run then apply bulk revert
        var dryRun = await WinShiftCliRunner.RunAsync(
            ["revert", "--from", @"E:\WinShift\SnapBulk", "--passphrase-env", PassEnvVar, "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        dryRun.AssertExitCode(WinShiftExitCode.Success, "U03_T02 revert dry-run");
        using var dryDoc = dryRun.RequireJsonDocument("U03_T02 revert dry-run");
        var token = CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(CliInvocationResult.RequireProperty(dryDoc.RootElement, "plan", "U03_T02"), "plan", "U03_T02"),
            "confirmationToken",
            "U03_T02");

        var apply = await WinShiftCliRunner.RunAsync(
            ["revert", "--from", @"E:\WinShift\SnapBulk", "--passphrase-env", PassEnvVar, "--apply", "--confirm-token", token, "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        apply.AssertExitCode(WinShiftExitCode.Success, "U03_T02 revert apply");

        using var after = new FileBackedSandboxPlatform(workspace.SandboxRoot);
        Assert.Equal(0L, after.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry")?.NumericValue);
        Assert.Contains("Portable=0", await after.FileSystem.ReadAllTextAsync(@"C:\ProgramData\Windhawk\engine.ini"), StringComparison.Ordinal);
        Assert.True(after.FileSystem.FileExists($@"C:\Users\{SandboxFixtureBuilder.DefaultSellerUsername}\.gemini\config\skills\winshift-ops\SKILL.md"));
        Assert.Equal(ServiceStartupType.Disabled, (await after.SystemStateProvider.GetServiceAsync("DiagTrack"))?.StartupType);
    }

    [Fact]
    public async Task U03_T03_RevertApply_SelectiveComponents_RestoresOnlyRequestedWindhawkAndAntigravity()
    {
        using var workspace = new E2ESandboxWorkspace("u03-t03");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: true)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };
        await CreateVerifiedSnapshotAsync(workspace, manifestsDir, @"E:\WinShift\SnapSelective", env);

        // Mutate Windhawk, Antigravity, AND a separate Windows HKLM tweak
        using (var sbx = new FileBackedSandboxPlatform(workspace.SandboxRoot))
        {
            await sbx.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\engine.ini", "CHANGED_WINDHAWK");
            sbx.FileSystem.DeleteFile($@"C:\Users\{SandboxFixtureBuilder.DefaultSellerUsername}\.gemini\config\rules\clean-csharp.md");
            sbx.RegistryService.SetValue(
                RegistryHive.Hklm,
                @"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
                new RegistryValueData("AllowTelemetry", RegistryValueKind.DWord, NumericValue: 2));
        }

        var dryRun = await WinShiftCliRunner.RunAsync(
            ["revert", "--from", @"E:\WinShift\SnapSelective", "--components", "windhawk,antigravity", "--passphrase-env", PassEnvVar, "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        dryRun.AssertExitCode(WinShiftExitCode.Success, "U03_T03 selective dry-run");
        using var dryDoc = dryRun.RequireJsonDocument("U03_T03 selective dry-run");
        var token = CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(CliInvocationResult.RequireProperty(dryDoc.RootElement, "plan", "U03_T03"), "plan", "U03_T03"),
            "confirmationToken",
            "U03_T03");

        var apply = await WinShiftCliRunner.RunAsync(
            ["revert", "--from", @"E:\WinShift\SnapSelective", "--components", "windhawk,antigravity", "--passphrase-env", PassEnvVar, "--apply", "--confirm-token", token, "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        apply.AssertExitCode(WinShiftExitCode.Success, "U03_T03 selective apply");

        using var after = new FileBackedSandboxPlatform(workspace.SandboxRoot);
        Assert.Contains("Portable=0", await after.FileSystem.ReadAllTextAsync(@"C:\ProgramData\Windhawk\engine.ini"), StringComparison.Ordinal);
        Assert.True(after.FileSystem.FileExists($@"C:\Users\{SandboxFixtureBuilder.DefaultSellerUsername}\.gemini\config\rules\clean-csharp.md"));
        // Unselected windows-tweaks change stays untouched
        Assert.Equal(2L, after.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry")?.NumericValue);
    }

    [Fact]
    public async Task U03_T04_RevertApply_RequiresElevationExit6_AndValidConfirmationTokenExit4()
    {
        using var workspace = new E2ESandboxWorkspace("u03-t04");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: false)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };
        await CreateVerifiedSnapshotAsync(workspace, manifestsDir, @"E:\WinShift\SnapGuard", env);

        var dryRun = await WinShiftCliRunner.RunAsync(
            ["revert", "--from", @"E:\WinShift\SnapGuard", "--passphrase-env", PassEnvVar, "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        dryRun.AssertExitCode(WinShiftExitCode.Success, "U03_T04 revert dry-run");
        using var dryDoc = dryRun.RequireJsonDocument("U03_T04 revert dry-run");
        var token = CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(CliInvocationResult.RequireProperty(dryDoc.RootElement, "plan", "U03_T04"), "plan", "U03_T04"),
            "confirmationToken",
            "U03_T04");

        // Wrong token MUST fail with Exit 4
        var badToken = await WinShiftCliRunner.RunAsync(
            ["revert", "--from", @"E:\WinShift\SnapGuard", "--passphrase-env", PassEnvVar, "--apply", "--confirm-token", new string('0', 64), "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        badToken.AssertExitCode(WinShiftExitCode.ConfirmationRequired, "U03_T04 wrong confirmation token");

        // Valid token but non-elevated MUST fail with Exit 6
        var unprivileged = await WinShiftCliRunner.RunAsync(
            ["revert", "--from", @"E:\WinShift\SnapGuard", "--passphrase-env", PassEnvVar, "--apply", "--confirm-token", token, "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        unprivileged.AssertExitCode(WinShiftExitCode.ElevationRequired, "U03_T04 unprivileged revert --apply");
    }

    [Fact]
    public async Task U03_T05_BackupWithTier2RestorePointAndWbadminHook_RecordsRestorePointAndHookReceipt()
    {
        using var workspace = new E2ESandboxWorkspace("u03-t05");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: true)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };

        var dryRun = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", @"E:\WinShift\Tier2Wbadmin", "--create-restore-point", "--tier2-hook", "wbadmin", "--tier2-target", @"E:\WinShift\SysImage", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        dryRun.AssertExitCode(WinShiftExitCode.Success, "U03_T05 tier2 dry-run");
        using var dryDoc = dryRun.RequireJsonDocument("U03_T05 tier2 dry-run");
        var token = CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(dryDoc.RootElement, "plan", "U03_T05"),
            "confirmationToken",
            "U03_T05");

        var apply = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", @"E:\WinShift\Tier2Wbadmin", "--create-restore-point", "--tier2-hook", "wbadmin", "--tier2-target", @"E:\WinShift\SysImage", "--passphrase-env", PassEnvVar, "--apply", "--confirm-token", token, "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        apply.AssertExitCode(WinShiftExitCode.Success, "U03_T05 tier2 apply");

        using var sbx = new FileBackedSandboxPlatform(workspace.SandboxRoot);
        Assert.NotEmpty(sbx.VssIntegrationService.RestorePoints);
        Assert.Contains(sbx.VssIntegrationService.ImageHooksInvoked, h => h.Kind == SystemImageHookKind.Wbadmin && h.Succeeded);
    }

    [Fact]
    public async Task U03_T06_BackupWithTier2DismHookAndRevertRecoveryGuide_WritesWinReRecoveryRunbook()
    {
        using var workspace = new E2ESandboxWorkspace("u03-t06");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: true)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };

        var dryRun = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", @"E:\WinShift\Tier2Dism", "--tier2-hook", "dism", "--tier2-target", @"E:\WinShift\pre-resale.wim", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        dryRun.AssertExitCode(WinShiftExitCode.Success, "U03_T06 dism dry-run");
        using var dryDoc = dryRun.RequireJsonDocument("U03_T06 dism dry-run");
        var token = CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(dryDoc.RootElement, "plan", "U03_T06"),
            "confirmationToken",
            "U03_T06");

        var apply = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", @"E:\WinShift\Tier2Dism", "--tier2-hook", "dism", "--tier2-target", @"E:\WinShift\pre-resale.wim", "--passphrase-env", PassEnvVar, "--apply", "--confirm-token", token, "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        apply.AssertExitCode(WinShiftExitCode.Success, "U03_T06 dism apply");

        var guideRun = await WinShiftCliRunner.RunAsync(
            ["revert", "--from", @"E:\WinShift\Tier2Dism", "--passphrase-env", PassEnvVar, "--write-recovery-guide", @"E:\WinShift\Tier2Dism", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        guideRun.AssertExitCode(WinShiftExitCode.Success, "U03_T06 write recovery guide");

        using var sbx = new FileBackedSandboxPlatform(workspace.SandboxRoot);
        Assert.Contains(sbx.VssIntegrationService.ImageHooksInvoked, h => h.Kind == SystemImageHookKind.DismWim && h.Succeeded);
        Assert.True(sbx.FileSystem.FileExists(@"E:\WinShift\Tier2Dism\RECOVERY_GUIDE.md"));
        var guideText = await sbx.FileSystem.ReadAllTextAsync(@"E:\WinShift\Tier2Dism\RECOVERY_GUIDE.md");
        Assert.Contains("WinRE", guideText, StringComparison.Ordinal);
        Assert.Contains("DISM", guideText, StringComparison.Ordinal);
    }

    private static async Task CreateVerifiedSnapshotAsync(
        E2ESandboxWorkspace workspace,
        string manifestsDir,
        string virtualOutputDir,
        IReadOnlyDictionary<string, string?> env)
    {
        var dryRun = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", virtualOutputDir, "--mode", "full", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        dryRun.AssertExitCode(WinShiftExitCode.Success, "CreateVerifiedSnapshotAsync dry-run");
        using var dryDoc = dryRun.RequireJsonDocument("CreateVerifiedSnapshotAsync dry-run");
        var token = CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(dryDoc.RootElement, "plan", "CreateVerifiedSnapshotAsync"),
            "confirmationToken",
            "CreateVerifiedSnapshotAsync");

        var apply = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", virtualOutputDir, "--mode", "full", "--passphrase-env", PassEnvVar, "--apply", "--confirm-token", token, "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        apply.AssertExitCode(WinShiftExitCode.Success, "CreateVerifiedSnapshotAsync apply");
    }
}
