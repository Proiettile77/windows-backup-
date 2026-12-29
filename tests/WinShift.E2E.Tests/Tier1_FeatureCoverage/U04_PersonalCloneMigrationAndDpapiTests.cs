using System.Text.Json;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Platform.Sandbox;
using WinShift.E2E.Tests.Harness;

namespace WinShift.E2E.Tests.Tier1_FeatureCoverage;

[Trait("Tier", "Tier1")]
[Trait("Capability", "U-04")]
public sealed class U04_PersonalCloneMigrationAndDpapiTests
{
    private const string PassEnvVar = "WINSHIFT_E2E_MIGRATE_PASS";

    [Fact]
    public async Task U04_T01_PlanMigrate_ClassifiesPortablePersonalAndDpapiExclusionsWithGuidance()
    {
        using var machineA = new E2ESandboxWorkspace("u04-t01-a");
        using var machineB = new E2ESandboxWorkspace("u04-t01-b");
        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };

        await CreateSourceBundleAndStageOnMachineBAsync(machineA, machineB, manifestsDir, env);

        var hashBefore = machineB.ComputeSandboxSnapshotHash();
        var planResult = await WinShiftCliRunner.RunAsync(
            ["plan-migrate", "--from", @"E:\WinShift\CloneBundle", "--passphrase-env", PassEnvVar, "--manifests-dir", manifestsDir, "--sandbox-root", machineB.SandboxRoot, "--json"],
            machineB.WorkingDirectory,
            env);

        planResult.AssertExitCode(WinShiftExitCode.Success, "U04_T01 plan-migrate");
        using var doc = planResult.RequireJsonDocument("U04_T01 plan-migrate");
        var root = doc.RootElement;

        var portableItems = CliInvocationResult.RequireProperty(root, "portableItemsToRestore", "U04_T01");
        var personalItems = CliInvocationResult.RequireProperty(root, "personalItemsToRestore", "U04_T01");
        var dpapiExclusions = CliInvocationResult.RequireProperty(root, "dpapiExclusions", "U04_T01");

        Assert.True(portableItems.GetArrayLength() > 0, "Expected portable items in migration plan.");
        Assert.True(personalItems.GetArrayLength() > 0, "Expected personal-sensitive items in encrypted clone migration plan.");
        Assert.True(dpapiExclusions.GetArrayLength() > 0, "Expected explicit DPAPI exclusions with guided re-login notices.");

        foreach (var exclusion in dpapiExclusions.EnumerateArray())
        {
            var guidance = CliInvocationResult.RequireNonEmptyStringProperty(exclusion, "recommendedAction", "U04_T01 dpapiGuidance");
            Assert.True(guidance.Length >= 10, "Each DPAPI exclusion must provide actionable guidance.");
        }

        Assert.Equal(hashBefore, machineB.ComputeSandboxSnapshotHash());
    }

    [Fact]
    public async Task U04_T02_ApplyMigrate_OnCleanMachineB_RestoresPortableAndPersonalCloneWithUserProfileRemap()
    {
        using var machineA = new E2ESandboxWorkspace("u04-t02-a");
        using var machineB = new E2ESandboxWorkspace("u04-t02-b");
        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };

        await CreateSourceBundleAndStageOnMachineBAsync(machineA, machineB, manifestsDir, env);

        var token = await PlanMigrateAndGetTokenAsync(machineB, manifestsDir, env);
        var apply = await WinShiftCliRunner.RunAsync(
            ["apply-migrate", "--from", @"E:\WinShift\CloneBundle", "--confirm-token", token, "--passphrase-env", PassEnvVar, "--manifests-dir", manifestsDir, "--sandbox-root", machineB.SandboxRoot, "--json"],
            machineB.WorkingDirectory,
            env);

        apply.AssertExitCode(WinShiftExitCode.Success, "U04_T02 apply-migrate");
        using var doc = apply.RequireJsonDocument("U04_T02 apply-migrate");
        Assert.True(CliInvocationResult.RequireProperty(doc.RootElement, "succeeded", "U04_T02").GetBoolean());
        Assert.True(CliInvocationResult.RequireProperty(doc.RootElement, "filesRestoredCount", "U04_T02").GetInt32() > 0);

        using var sbxB = new FileBackedSandboxPlatform(machineB.SandboxRoot);
        // Remapped to Machine B user profile (NewPcUser), NOT Machine A username (MarcoSeller)
        Assert.True(sbxB.FileSystem.FileExists(@"C:\Users\NewPcUser\.gemini\config\skills\winshift-ops\SKILL.md"));
        Assert.True(sbxB.FileSystem.FileExists(@"C:\Users\NewPcUser\.gemini\antigravity\brain\conv-001\notes.md"));
        Assert.True(sbxB.FileSystem.FileExists(@"C:\Users\NewPcUser\.ssh\id_ed25519"));
        Assert.False(sbxB.FileSystem.DirectoryExists($@"C:\Users\{SandboxFixtureBuilder.DefaultSellerUsername}"));
    }

    [Fact]
    public async Task U04_T03_ApplyMigrate_NeverRawCopiesDpapiBlobs_AndEmitsGuidedReLoginChecklist()
    {
        using var machineA = new E2ESandboxWorkspace("u04-t03-a");
        using var machineB = new E2ESandboxWorkspace("u04-t03-b");
        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };

        await CreateSourceBundleAndStageOnMachineBAsync(machineA, machineB, manifestsDir, env);

        var token = await PlanMigrateAndGetTokenAsync(machineB, manifestsDir, env);
        var apply = await WinShiftCliRunner.RunAsync(
            ["apply-migrate", "--from", @"E:\WinShift\CloneBundle", "--confirm-token", token, "--passphrase-env", PassEnvVar, "--manifests-dir", manifestsDir, "--sandbox-root", machineB.SandboxRoot, "--json"],
            machineB.WorkingDirectory,
            env);

        apply.AssertExitCode(WinShiftExitCode.Success, "U04_T03 apply-migrate");
        using var doc = apply.RequireJsonDocument("U04_T03 apply-migrate");
        var checklist = CliInvocationResult.RequireProperty(doc.RootElement, "dpapiGuidanceChecklist", "U04_T03");
        Assert.Equal(JsonValueKind.Array, checklist.ValueKind);
        Assert.True(checklist.GetArrayLength() > 0, "Expected non-empty guided re-login checklist for skipped DPAPI stores.");

        using var sbxB = new FileBackedSandboxPlatform(machineB.SandboxRoot);
        // Browser DPAPI / ABE v20 blobs MUST NEVER be raw-copied to Machine B
        Assert.False(sbxB.FileSystem.FileExists(@"C:\Users\NewPcUser\AppData\Local\BraveSoftware\Brave-Browser\User Data\Local State"));
        Assert.False(sbxB.FileSystem.FileExists(@"C:\Users\NewPcUser\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Network\Cookies"));
        Assert.False(sbxB.FileSystem.FileExists(@"C:\Users\NewPcUser\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Login Data"));
        // Portable browser bookmarks SHOULD migrate cleanly
        Assert.True(sbxB.FileSystem.FileExists(@"C:\Users\NewPcUser\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Bookmarks"));
    }

    [Fact]
    public async Task U04_T04_ApplyMigrate_InstallsPortableAppInventoryViaWingetAndRestoresAntigravityAndWindhawk()
    {
        using var machineA = new E2ESandboxWorkspace("u04-t04-a");
        using var machineB = new E2ESandboxWorkspace("u04-t04-b");
        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };

        await CreateSourceBundleAndStageOnMachineBAsync(machineA, machineB, manifestsDir, env);

        var token = await PlanMigrateAndGetTokenAsync(machineB, manifestsDir, env);
        var apply = await WinShiftCliRunner.RunAsync(
            ["apply-migrate", "--from", @"E:\WinShift\CloneBundle", "--confirm-token", token, "--passphrase-env", PassEnvVar, "--manifests-dir", manifestsDir, "--sandbox-root", machineB.SandboxRoot, "--json"],
            machineB.WorkingDirectory,
            env);

        apply.AssertExitCode(WinShiftExitCode.Success, "U04_T04 apply-migrate");
        using var doc = apply.RequireJsonDocument("U04_T04 apply-migrate");
        Assert.True(CliInvocationResult.RequireProperty(doc.RootElement, "appsInstalledCount", "U04_T04").GetInt32() > 0);

        using var sbxB = new FileBackedSandboxPlatform(machineB.SandboxRoot);
        Assert.True(sbxB.FileSystem.FileExists(@"C:\ProgramData\Windhawk\ModsSource\windows-11-taskbar-styler.wh.cpp"));
        Assert.False(sbxB.FileSystem.FileExists(@"C:\ProgramData\Windhawk\Engine\Symbols\explorer.pdb"), "Multi-GB OS-specific Windhawk Symbols must be excluded cross-PC.");
        Assert.Contains(sbxB.AppInventoryProvider.InstallHistory, entry => entry.Contains("RamenSoftware.Windhawk", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task U04_T05_ApplyMigrate_RequiresConfirmationTokenExit4_AndWrongPassphraseFailsExit5()
    {
        using var machineA = new E2ESandboxWorkspace("u04-t05-a");
        using var machineB = new E2ESandboxWorkspace("u04-t05-b");
        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };

        await CreateSourceBundleAndStageOnMachineBAsync(machineA, machineB, manifestsDir, env);

        // Wrong token MUST fail with Exit 4
        var badToken = await WinShiftCliRunner.RunAsync(
            ["apply-migrate", "--from", @"E:\WinShift\CloneBundle", "--confirm-token", new string('f', 64), "--passphrase-env", PassEnvVar, "--manifests-dir", manifestsDir, "--sandbox-root", machineB.SandboxRoot, "--json"],
            machineB.WorkingDirectory,
            env);
        badToken.AssertExitCode(WinShiftExitCode.ConfirmationRequired, "U04_T05 invalid token");

        // Wrong passphrase MUST fail with Exit 5
        var wrongEnv = new Dictionary<string, string?> { [PassEnvVar] = "Wrong-Clone-Passphrase!" };
        var badPass = await WinShiftCliRunner.RunAsync(
            ["plan-migrate", "--from", @"E:\WinShift\CloneBundle", "--passphrase-env", PassEnvVar, "--manifests-dir", manifestsDir, "--sandbox-root", machineB.SandboxRoot, "--json"],
            machineB.WorkingDirectory,
            wrongEnv);
        badPass.AssertExitCode(WinShiftExitCode.CryptoOrIntegrityFailure, "U04_T05 wrong passphrase");
    }

    [Fact]
    public async Task U04_T06_ApplyMigrate_SelectiveComponents_RestoresSubsetAndPreservesMachineBIdentity()
    {
        using var machineA = new E2ESandboxWorkspace("u04-t06-a");
        using var machineB = new E2ESandboxWorkspace("u04-t06-b");
        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };

        await CreateSourceBundleAndStageOnMachineBAsync(machineA, machineB, manifestsDir, env);

        var planResult = await WinShiftCliRunner.RunAsync(
            ["plan-migrate", "--from", @"E:\WinShift\CloneBundle", "--components", "antigravity", "--passphrase-env", PassEnvVar, "--manifests-dir", manifestsDir, "--sandbox-root", machineB.SandboxRoot, "--json"],
            machineB.WorkingDirectory,
            env);
        planResult.AssertExitCode(WinShiftExitCode.Success, "U04_T06 selective plan-migrate");
        using var planDoc = planResult.RequireJsonDocument("U04_T06 selective plan-migrate");
        var token = CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(planDoc.RootElement, "plan", "U04_T06"),
            "confirmationToken",
            "U04_T06");

        var apply = await WinShiftCliRunner.RunAsync(
            ["apply-migrate", "--from", @"E:\WinShift\CloneBundle", "--components", "antigravity", "--confirm-token", token, "--passphrase-env", PassEnvVar, "--manifests-dir", manifestsDir, "--sandbox-root", machineB.SandboxRoot, "--json"],
            machineB.WorkingDirectory,
            env);
        apply.AssertExitCode(WinShiftExitCode.Success, "U04_T06 selective apply-migrate");

        using var sbxB = new FileBackedSandboxPlatform(machineB.SandboxRoot);
        Assert.Equal("WINSHIFT-NEWPC-B", sbxB.EnvironmentProvider.MachineName);
        Assert.Equal("NewPcUser", sbxB.EnvironmentProvider.CurrentUserName);
        Assert.True(sbxB.FileSystem.FileExists(@"C:\Users\NewPcUser\.gemini\config\skills\winshift-ops\SKILL.md"));
        Assert.False(sbxB.FileSystem.FileExists(@"C:\ProgramData\Windhawk\engine.ini"), "Unselected windhawk component should not be restored.");
    }

    private static async Task CreateSourceBundleAndStageOnMachineBAsync(
        E2ESandboxWorkspace machineA,
        E2ESandboxWorkspace machineB,
        string manifestsDir,
        IReadOnlyDictionary<string, string?> env)
    {
        new SandboxFixtureBuilder(machineA)
            .WithFullPowerUserWorkstation(isElevated: true)
            .Build();

        new SandboxFixtureBuilder(machineB)
            .WithCleanMachineB("NewPcUser", "S-1-5-21-9000-8000-7000-1009", "WINSHIFT-NEWPC-B")
            .WithElevated(true)
            .Build();

        var dryRun = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", @"E:\WinShift\CloneBundle", "--mode", "full", "--manifests-dir", manifestsDir, "--sandbox-root", machineA.SandboxRoot, "--json"],
            machineA.WorkingDirectory,
            env);
        dryRun.AssertExitCode(WinShiftExitCode.Success, "CreateSourceBundle dry-run");
        using var dryDoc = dryRun.RequireJsonDocument("CreateSourceBundle dry-run");
        var token = CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(dryDoc.RootElement, "plan", "CreateSourceBundle"),
            "confirmationToken",
            "CreateSourceBundle");

        var apply = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", @"E:\WinShift\CloneBundle", "--mode", "full", "--passphrase-env", PassEnvVar, "--apply", "--confirm-token", token, "--manifests-dir", manifestsDir, "--sandbox-root", machineA.SandboxRoot, "--json"],
            machineA.WorkingDirectory,
            env);
        apply.AssertExitCode(WinShiftExitCode.Success, "CreateSourceBundle apply");

        // Attach the external USB drive's bundle directory onto Machine B's E: drive
        var srcBundleHost = machineA.GetVirtualDriveHostPath('E', "WinShift", "CloneBundle");
        var dstBundleHost = machineB.GetVirtualDriveHostPath('E', "WinShift", "CloneBundle");
        Directory.CreateDirectory(dstBundleHost);
        foreach (var file in Directory.EnumerateFiles(srcBundleHost))
        {
            File.Copy(file, Path.Combine(dstBundleHost, Path.GetFileName(file)), overwrite: true);
        }
    }

    private static async Task<string> PlanMigrateAndGetTokenAsync(
        E2ESandboxWorkspace machineB,
        string manifestsDir,
        IReadOnlyDictionary<string, string?> env)
    {
        var planResult = await WinShiftCliRunner.RunAsync(
            ["plan-migrate", "--from", @"E:\WinShift\CloneBundle", "--passphrase-env", PassEnvVar, "--manifests-dir", manifestsDir, "--sandbox-root", machineB.SandboxRoot, "--json"],
            machineB.WorkingDirectory,
            env);
        planResult.AssertExitCode(WinShiftExitCode.Success, "PlanMigrateAndGetTokenAsync");
        using var planDoc = planResult.RequireJsonDocument("PlanMigrateAndGetTokenAsync");
        return CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(planDoc.RootElement, "plan", "PlanMigrateAndGetTokenAsync"),
            "confirmationToken",
            "PlanMigrateAndGetTokenAsync");
    }
}
