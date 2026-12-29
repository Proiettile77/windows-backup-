using System.Text.Json;
using WinShift.Core.Abstractions.Models;
using WinShift.E2E.Tests.Harness;

namespace WinShift.E2E.Tests.Tier1_FeatureCoverage;

[Trait("Tier", "Tier1")]
[Trait("Capability", "U-02")]
public sealed class U02_EncryptedBackupAndVerifyTests
{
    private const string PassEnvVar = "WINSHIFT_E2E_BACKUP_PASS";

    [Fact]
    public async Task U02_T01_BackupDryRunDefault_EmitsPlanAndConfirmationTokenWithZeroWrites()
    {
        using var workspace = new E2ESandboxWorkspace("u02-t01");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: false)
            .Build();

        var hashBefore = workspace.ComputeSandboxSnapshotHash();
        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");

        var dryRun = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", @"E:\WinShift\DryRunSnap", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory);

        dryRun.AssertExitCode(WinShiftExitCode.Success, "U02_T01 backup dry-run");
        using var doc = dryRun.RequireJsonDocument("U02_T01 backup dry-run");
        var root = doc.RootElement;

        Assert.True(CliInvocationResult.RequireProperty(root, "succeeded", "U02_T01").GetBoolean());
        Assert.True(CliInvocationResult.RequireProperty(root, "wasDryRun", "U02_T01").GetBoolean());
        var plan = CliInvocationResult.RequireProperty(root, "plan", "U02_T01");
        var token = CliInvocationResult.RequireNonEmptyStringProperty(plan, "confirmationToken", "U02_T01");
        Assert.Equal(64, token.Length);

        var expectedHostDir = workspace.GetVirtualDriveHostPath('E', "WinShift", "DryRunSnap");
        Assert.False(Directory.Exists(expectedHostDir), "Dry-run backup MUST write zero files or directories.");
        Assert.Equal(hashBefore, workspace.ComputeSandboxSnapshotHash());
    }

    [Fact]
    public async Task U02_T02_BackupApply_CreatesValidWshiftV1HeaderZeroPiiMetadataAndSha256Sums()
    {
        using var workspace = new E2ESandboxWorkspace("u02-t02");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: false)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };

        var dryRun = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", @"E:\WinShift\FullBackup", "--mode", "full", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        dryRun.AssertExitCode(WinShiftExitCode.Success, "U02_T02 dry-run");
        using var dryDoc = dryRun.RequireJsonDocument("U02_T02 dry-run");
        var token = CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(dryDoc.RootElement, "plan", "U02_T02"),
            "confirmationToken",
            "U02_T02");

        var apply = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", @"E:\WinShift\FullBackup", "--mode", "full", "--passphrase-env", PassEnvVar, "--apply", "--confirm-token", token, "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);

        apply.AssertExitCode(WinShiftExitCode.Success, "U02_T02 apply");
        using var applyDoc = apply.RequireJsonDocument("U02_T02 apply");
        Assert.True(CliInvocationResult.RequireProperty(applyDoc.RootElement, "succeeded", "U02_T02").GetBoolean());
        Assert.False(CliInvocationResult.RequireProperty(applyDoc.RootElement, "wasDryRun", "U02_T02").GetBoolean());

        var bundleHostDir = workspace.GetVirtualDriveHostPath('E', "WinShift", "FullBackup");
        var header = BundleArtifactInspector.ParseHeaderFromFile(Path.Combine(bundleHostDir, WshiftFormatConstants.DefaultBundleFileName));
        Assert.Equal(Argon2Parameters.Standard.MemoryKiB, header.Argon2MemoryKiB);
        Assert.Equal(Argon2Parameters.Standard.Iterations, header.Argon2Iterations);
        Assert.Equal(Argon2Parameters.Standard.Parallelism, header.Argon2Parallelism);

        var metadata = BundleArtifactInspector.ReadBundleMetadata(bundleHostDir);
        Assert.Equal(BackupKind.CombinedSnapshotAndClone, metadata.Mode);
        Assert.True(metadata.Capabilities.RevertSnapshot);
        Assert.True(metadata.Capabilities.PersonalClone);

        BundleArtifactInspector.ParseAndVerifyChecksums(bundleHostDir);
        BundleArtifactInspector.AssertZeroPiiInMetadataAndHeader(
            bundleHostDir,
            SandboxFixtureBuilder.DefaultSellerUsername,
            SandboxFixtureBuilder.DefaultSellerSid,
            SandboxFixtureBuilder.DefaultSellerEmail,
            "WINSHIFT-WORKSTATION-A",
            SandboxFixtureBuilder.DefaultPassphrase);
    }

    [Fact]
    public async Task U02_T03_BackupParanoidMode_UsesParanoidArgon2idParametersAndIncludesFullTier1State()
    {
        using var workspace = new E2ESandboxWorkspace("u02-t03");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: false)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };

        var dryRun = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", @"E:\WinShift\ParanoidSnap", "--paranoid", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        dryRun.AssertExitCode(WinShiftExitCode.Success, "U02_T03 paranoid dry-run");
        using var dryDoc = dryRun.RequireJsonDocument("U02_T03 paranoid dry-run");
        var token = CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(dryDoc.RootElement, "plan", "U02_T03"),
            "confirmationToken",
            "U02_T03");

        var apply = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", @"E:\WinShift\ParanoidSnap", "--paranoid", "--passphrase-env", PassEnvVar, "--apply", "--confirm-token", token, "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        apply.AssertExitCode(WinShiftExitCode.Success, "U02_T03 paranoid apply");

        var bundleHostDir = workspace.GetVirtualDriveHostPath('E', "WinShift", "ParanoidSnap");
        var header = BundleArtifactInspector.ParseHeaderFromFile(Path.Combine(bundleHostDir, WshiftFormatConstants.DefaultBundleFileName));
        Assert.Equal(Argon2Parameters.Paranoid.MemoryKiB, header.Argon2MemoryKiB);
        Assert.Equal(Argon2Parameters.Paranoid.Iterations, header.Argon2Iterations);
        Assert.Equal(Argon2Parameters.Paranoid.Parallelism, header.Argon2Parallelism);

        var metadata = BundleArtifactInspector.ReadBundleMetadata(bundleHostDir);
        Assert.Equal(Argon2Parameters.Paranoid.MemoryKiB, metadata.KdfMemoryKiB);
        Assert.True(metadata.ClassificationCounts.PortableCount > 0);
        Assert.True(metadata.ClassificationCounts.PersonalCount > 0);
    }

    [Fact]
    public async Task U02_T04_Verify_ValidatesChecksumsHeaderAndDeepDecrypt_AndRejectsTamperedBundleWithExit5()
    {
        using var workspace = new E2ESandboxWorkspace("u02-t04");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: false)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };

        var dryRun = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", @"E:\WinShift\VerifyTarget", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        dryRun.AssertExitCode(WinShiftExitCode.Success, "U02_T04 backup dry-run");
        using var dryDoc = dryRun.RequireJsonDocument("U02_T04 backup dry-run");
        var token = CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(dryDoc.RootElement, "plan", "U02_T04"),
            "confirmationToken",
            "U02_T04");

        var apply = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", @"E:\WinShift\VerifyTarget", "--passphrase-env", PassEnvVar, "--apply", "--confirm-token", token, "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        apply.AssertExitCode(WinShiftExitCode.Success, "U02_T04 backup apply");

        // Deep verify with valid passphrase succeeds
        var deepOk = await WinShiftCliRunner.RunAsync(
            ["verify", @"E:\WinShift\VerifyTarget", "--deep", "--passphrase-env", PassEnvVar, "--check-resale-gate", "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        deepOk.AssertExitCode(WinShiftExitCode.Success, "U02_T04 deep verify valid");
        using var okDoc = deepOk.RequireJsonDocument("U02_T04 deep verify valid");
        Assert.True(CliInvocationResult.RequireProperty(okDoc.RootElement, "isValid", "U02_T04").GetBoolean());
        Assert.True(CliInvocationResult.RequireProperty(okDoc.RootElement, "checksumsValid", "U02_T04").GetBoolean());
        Assert.True(CliInvocationResult.RequireProperty(okDoc.RootElement, "headerValid", "U02_T04").GetBoolean());
        Assert.True(CliInvocationResult.RequireProperty(okDoc.RootElement, "deepDecryptValid", "U02_T04").GetBoolean());

        // Wrong passphrase MUST fail with Exit 5 (CryptoOrIntegrityFailure)
        var wrongEnv = new Dictionary<string, string?> { [PassEnvVar] = "Wrong-Passphrase-999!" };
        var wrongPass = await WinShiftCliRunner.RunAsync(
            ["verify", @"E:\WinShift\VerifyTarget", "--deep", "--passphrase-env", PassEnvVar, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            wrongEnv);
        wrongPass.AssertExitCode(WinShiftExitCode.CryptoOrIntegrityFailure, "U02_T04 wrong passphrase");

        // Flip 1 byte in ciphertext and verify MUST fail with Exit 5
        var bundleFile = workspace.GetVirtualDriveHostPath('E', "WinShift", "VerifyTarget", WshiftFormatConstants.DefaultBundleFileName);
        var bytes = File.ReadAllBytes(bundleFile);
        bytes[^1] ^= 0xFF;
        File.WriteAllBytes(bundleFile, bytes);

        var tampered = await WinShiftCliRunner.RunAsync(
            ["verify", @"E:\WinShift\VerifyTarget", "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        tampered.AssertExitCode(WinShiftExitCode.CryptoOrIntegrityFailure, "U02_T04 tampered bundle");
    }

    [Fact]
    public async Task U02_T05_BackupAndVerify_EnforceZeroPlaintextSecretsInArchiveMetadataAndLogs()
    {
        using var workspace = new E2ESandboxWorkspace("u02-t05");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: false)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };

        var dryRun = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", @"E:\WinShift\SecretHygiene", "--verbose", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        dryRun.AssertExitCode(WinShiftExitCode.Success, "U02_T05 dry-run");
        using var dryDoc = dryRun.RequireJsonDocument("U02_T05 dry-run");
        var token = CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(dryDoc.RootElement, "plan", "U02_T05"),
            "confirmationToken",
            "U02_T05");

        var apply = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", @"E:\WinShift\SecretHygiene", "--passphrase-env", PassEnvVar, "--apply", "--confirm-token", token, "--verbose", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        apply.AssertExitCode(WinShiftExitCode.Success, "U02_T05 apply");

        var canaries = new[]
        {
            SandboxFixtureBuilder.DefaultPassphrase,
            SandboxFixtureBuilder.DefaultCanaryGitHubToken,
            SandboxFixtureBuilder.DefaultCanaryOpenAiKey,
            SandboxFixtureBuilder.DefaultCanaryAnthropicKey,
            SandboxFixtureBuilder.DefaultCanaryAwsKey,
            SandboxFixtureBuilder.DefaultCanarySlackToken,
            SandboxFixtureBuilder.DefaultCanaryConversationSecret
        };

        apply.AssertNoSecretLeakage(canaries);
        var bundleHostDir = workspace.GetVirtualDriveHostPath('E', "WinShift", "SecretHygiene");
        BundleArtifactInspector.AssertNoPlaintextSecretBytes(bundleHostDir, canaries);
    }

    [Fact]
    public async Task U02_T06_Backup_RejectsRawPassphraseFlagAndEmptyPassphraseWithExit2_AndSupportsPassphraseFile()
    {
        using var workspace = new E2ESandboxWorkspace("u02-t06");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: false)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");

        // Raw --passphrase in argv MUST be rejected with Exit 2
        var rawFlagResult = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", @"E:\WinShift\BadRaw", "--passphrase", "ExposedInProcessList!", "--apply", "--confirm-token", new string('a', 64), "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory);
        rawFlagResult.AssertExitCode(WinShiftExitCode.InvalidArgumentsOrSchema, "U02_T06 raw --passphrase rejected");

        // Empty/whitespace passphrase file MUST be rejected with Exit 2
        var emptyPassFile = workspace.WriteHostFile("empty.pass", "   \n");
        var emptyPassResult = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", @"E:\WinShift\BadEmpty", "--passphrase-file", emptyPassFile, "--apply", "--confirm-token", new string('a', 64), "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory);
        emptyPassResult.AssertExitCode(WinShiftExitCode.InvalidArgumentsOrSchema, "U02_T06 empty passphrase rejected");

        // Valid host --passphrase-file with trailing CRLF succeeds end-to-end
        var validPassFile = workspace.WriteHostFile("valid.pass", SandboxFixtureBuilder.DefaultPassphrase + "\r\n");
        var dryRun = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", @"E:\WinShift\FilePassBackup", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory);
        dryRun.AssertExitCode(WinShiftExitCode.Success, "U02_T06 dry-run");
        using var dryDoc = dryRun.RequireJsonDocument("U02_T06 dry-run");
        var token = CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(dryDoc.RootElement, "plan", "U02_T06"),
            "confirmationToken",
            "U02_T06");

        var applyWithFile = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", @"E:\WinShift\FilePassBackup", "--passphrase-file", validPassFile, "--apply", "--confirm-token", token, "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory);
        applyWithFile.AssertExitCode(WinShiftExitCode.Success, "U02_T06 apply with --passphrase-file");
        applyWithFile.AssertNoSecretLeakage(SandboxFixtureBuilder.DefaultPassphrase);

        // Verify deep decryption using --passphrase-env (no trailing CRLF) proves trailing newline was stripped cleanly
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };
        var deepVerify = await WinShiftCliRunner.RunAsync(
            ["verify", @"E:\WinShift\FilePassBackup", "--deep", "--passphrase-env", PassEnvVar, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        deepVerify.AssertExitCode(WinShiftExitCode.Success, "U02_T06 deep verify after --passphrase-file");
        deepVerify.AssertNoSecretLeakage(SandboxFixtureBuilder.DefaultPassphrase);
    }
}
