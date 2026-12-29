using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using WinShift.Core.Abstractions.Models;
using WinShift.E2E.Tests.Harness;
using Xunit.Sdk;

namespace WinShift.E2E.Tests.SelfTests;

[Trait("Category", "HarnessSelfTest")]
public sealed class CliAndArtifactSelfTests
{
    [Fact]
    public async Task SelfTest06_WinShiftCliRunner_ResolvesRealCliDllNotOrphanApphostAndRunsM1Cli()
    {
        var cliDll = WinShiftCliRunner.ResolveCliDllPath();
        Assert.EndsWith("winshift.dll", cliDll, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(Path.Combine("src", "Cli", "bin"), cliDll, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Path.Combine("tests", "WinShift.E2E.Tests", "bin"), cliDll, StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(cliDll));

        using var workspace = new E2ESandboxWorkspace("cli-smoke");
        var result = await WinShiftCliRunner.RunAsync([], workspace.WorkingDirectory);

        Assert.False(result.TimedOut);
        result.AssertExitCode(WinShiftExitCode.Success, "M1 CLI baseline invocation");
        Assert.Contains("WinShift CLI", result.StandardOutput, StringComparison.Ordinal);
        Assert.Contains("\u2014", result.StandardOutput, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SelfTest07_WinShiftCliRunner_EnforcesTimeoutAndKillsRunawayChildProcessTree()
    {
        using var workspace = new E2ESandboxWorkspace("cli-timeout");

        var fileName = OperatingSystem.IsWindows() ? "cmd.exe" : "/bin/sh";
        string[] args = OperatingSystem.IsWindows()
            ? ["/c", "ping -n 30 127.0.0.1 > nul"]
            : ["-c", "sleep 30"];

        var startedAt = DateTimeOffset.UtcNow;
        var result = await WinShiftCliRunner.RunRawProcessAsync(
            fileName,
            args,
            workspace.WorkingDirectory,
            timeout: TimeSpan.FromMilliseconds(400));
        var elapsed = DateTimeOffset.UtcNow - startedAt;

        Assert.True(result.TimedOut, "Runaway child process should be terminated and marked TimedOut=true.");
        Assert.Equal(-1, result.ExitCode);
        Assert.True(elapsed < TimeSpan.FromSeconds(10), $"Timeout cleanup took unexpectedly long: {elapsed}.");
    }

    [Fact]
    public async Task SelfTest08_WinShiftCliRunner_IsolatesChildEnvironmentAndDetectsSecretLeakage()
    {
        const string envVarName = "WINSHIFT_E2E_ISOLATION_SECRET";
        const string secretValue = "WinShift-Child-Only-Secret-98765";

        Assert.Null(Environment.GetEnvironmentVariable(envVarName));

        using var workspace = new E2ESandboxWorkspace("cli-env");
        var fileName = OperatingSystem.IsWindows() ? "cmd.exe" : "/bin/sh";
        string[] args = OperatingSystem.IsWindows()
            ? ["/c", $"echo %{envVarName}%"]
            : ["-c", $"printf '%s' \"${envVarName}\""];

        var leakyResult = await WinShiftCliRunner.RunRawProcessAsync(
            fileName,
            args,
            workspace.WorkingDirectory,
            environmentVariables: new Dictionary<string, string?> { [envVarName] = secretValue });

        Assert.Equal(0, leakyResult.ExitCode);
        Assert.Contains(secretValue, leakyResult.StandardOutput, StringComparison.Ordinal);
        Assert.Null(Environment.GetEnvironmentVariable(envVarName));

        // AssertNoSecretLeakage MUST fail when the secret appears in stdout
        Assert.ThrowsAny<XunitException>(() => leakyResult.AssertNoSecretLeakage(secretValue));

        // AssertNoSecretLeakage MUST pass when output is clean
        var cleanResult = leakyResult with { StandardOutput = "redacted: ****8765", StandardError = string.Empty };
        cleanResult.AssertNoSecretLeakage(secretValue);
    }

    [Fact]
    public async Task SelfTest09_WinShiftCliRunner_RequireJsonDocumentFailsCleanlyWithXunitExceptionOnNonJson()
    {
        using var workspace = new E2ESandboxWorkspace("cli-non-json");
        var result = await WinShiftCliRunner.RunAsync(["--help"], workspace.WorkingDirectory);

        Assert.False(result.TryParseJson(out var doc, out var parseError));
        Assert.Null(doc);
        Assert.False(string.IsNullOrWhiteSpace(parseError));

        // Must fail cleanly via XunitException (NEVER raw JsonReaderException)
        var ex = Assert.ThrowsAny<XunitException>(() => result.RequireJsonDocument("self-test non-json"));
        Assert.Contains("Expected valid single JSON object", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void SelfTest10_BundleArtifactInspector_ValidatesWshiftHeaderChecksumsZeroPiiAndDetectsTamperingAndLeaks()
    {
        using var workspace = new E2ESandboxWorkspace("bundle-inspector");
        var bundleDir = Path.Combine(workspace.HostArtifactsRoot, "synthetic-bundle");
        Directory.CreateDirectory(bundleDir);

        const string publicMetaJson = """{"formatVersion":1,"bundleId":"syn-001","mode":"CombinedSnapshotAndClone"}""";
        var publicMetaBytes = Encoding.UTF8.GetBytes(publicMetaJson);
        var syntheticCiphertext = Encoding.UTF8.GetBytes("OPAQUE-CIPHERTEXT-BYTES-NO-SECRETS");

        var archiveBytes = new byte[WshiftFormatConstants.FixedHeaderSizeBytes + publicMetaBytes.Length + syntheticCiphertext.Length];
        WshiftFormatConstants.MagicBytes.CopyTo(archiveBytes.AsSpan(0, 8));
        BinaryPrimitives.WriteUInt16LittleEndian(archiveBytes.AsSpan(8, 2), WshiftFormatConstants.FormatVersion);
        archiveBytes[10] = WshiftFormatConstants.KdfArgon2id;
        archiveBytes[11] = WshiftFormatConstants.CipherAes256GcmChunked;
        BinaryPrimitives.WriteUInt32LittleEndian(archiveBytes.AsSpan(12, 4), Argon2Parameters.Standard.MemoryKiB);
        BinaryPrimitives.WriteUInt32LittleEndian(archiveBytes.AsSpan(16, 4), Argon2Parameters.Standard.Iterations);
        BinaryPrimitives.WriteUInt32LittleEndian(archiveBytes.AsSpan(20, 4), Argon2Parameters.Standard.Parallelism);
        BinaryPrimitives.WriteUInt32LittleEndian(archiveBytes.AsSpan(24, 4), WshiftFormatConstants.DefaultChunkSizeBytes);
        for (var i = 0; i < WshiftFormatConstants.SaltLengthBytes; i++)
        {
            archiveBytes[28 + i] = (byte)(i + 1);
        }

        archiveBytes[60] = 0xA1;
        archiveBytes[61] = 0xB2;
        archiveBytes[62] = 0xC3;
        archiveBytes[63] = 0xD4;
        BinaryPrimitives.WriteUInt32LittleEndian(archiveBytes.AsSpan(64, 4), (uint)publicMetaBytes.Length);
        publicMetaBytes.CopyTo(archiveBytes.AsSpan(68));
        syntheticCiphertext.CopyTo(archiveBytes.AsSpan(68 + publicMetaBytes.Length));

        var bundlePath = Path.Combine(bundleDir, WshiftFormatConstants.DefaultBundleFileName);
        File.WriteAllBytes(bundlePath, archiveBytes);

        var bundleSha = BundleArtifactInspector.ComputeSha256Hex(bundlePath);
        var metadata = new BundleMetadata(
            FormatVersion: 1,
            BundleId: "syn-001",
            CreatedAtUtc: new DateTimeOffset(2026, 12, 24, 12, 0, 0, TimeSpan.Zero),
            Mode: BackupKind.CombinedSnapshotAndClone,
            Capabilities: new BundleCapabilities(RevertSnapshot: true, PersonalClone: true),
            ArchiveFileName: WshiftFormatConstants.DefaultBundleFileName,
            ArchiveSha256: bundleSha,
            ArchiveSizeBytes: archiveBytes.Length,
            Cipher: "AES-256-GCM-Chunked",
            Kdf: "Argon2id",
            KdfMemoryKiB: Argon2Parameters.Standard.MemoryKiB,
            KdfIterations: Argon2Parameters.Standard.Iterations,
            KdfParallelism: Argon2Parameters.Standard.Parallelism,
            ClassificationCounts: new ClassificationSummary(4, 1024, 2, 512, 3, 2048));

        var metaPath = Path.Combine(bundleDir, WshiftFormatConstants.DefaultMetadataFileName);
        File.WriteAllText(metaPath, JsonSerializer.Serialize(metadata, BundleArtifactInspector.JsonOptions));

        var metaSha = BundleArtifactInspector.ComputeSha256Hex(metaPath);
        var sumsPath = Path.Combine(bundleDir, WshiftFormatConstants.DefaultChecksumsFileName);
        File.WriteAllText(sumsPath, $"{bundleSha}  bundle.wshift\n{metaSha}  bundle-meta.json\n");

        // Positive checks pass
        var header = BundleArtifactInspector.ParseHeaderFromFile(bundlePath);
        Assert.Equal(Argon2Parameters.Standard.MemoryKiB, header.Argon2MemoryKiB);
        var parsedMeta = BundleArtifactInspector.ReadBundleMetadata(bundleDir);
        Assert.True(parsedMeta.Capabilities.RevertSnapshot);
        Assert.True(parsedMeta.Capabilities.PersonalClone);
        var entries = BundleArtifactInspector.ParseAndVerifyChecksums(bundleDir);
        Assert.Equal(2, entries.Count);
        BundleArtifactInspector.AssertZeroPiiInMetadataAndHeader(bundleDir, "MarcoSeller", "marco.seller@example.test");
        BundleArtifactInspector.AssertNoPlaintextSecretBytes(bundleDir, SandboxFixtureBuilder.DefaultCanaryGitHubToken);

        // Plaintext secret detection catches BOTH UTF-8 and UTF-16LE encodings
        const string canary = "CANARY_SECRET_TOKEN_XYZ";
        Assert.True(BundleArtifactInspector.ContainsPlaintextSecretBytes(Encoding.UTF8.GetBytes($"xx{canary}yy"), canary));
        Assert.True(BundleArtifactInspector.ContainsPlaintextSecretBytes(Encoding.Unicode.GetBytes($"xx{canary}yy"), canary));
        Assert.False(BundleArtifactInspector.ContainsPlaintextSecretBytes(archiveBytes, canary));

        // Path traversal entry in SHA256SUMS.txt MUST be rejected
        File.WriteAllText(sumsPath, $"{bundleSha}  bundle.wshift\n{metaSha}  bundle-meta.json\n{metaSha}  ../outside.txt\n");
        Assert.False(BundleArtifactInspector.TryVerifyChecksums(bundleDir, out _, out var traversalErrors));
        Assert.Contains(traversalErrors, e => e.Contains("path traversal", StringComparison.OrdinalIgnoreCase));

        // Restore valid SHA256SUMS.txt, then flip 1 byte in ciphertext -> MUST be detected
        File.WriteAllText(sumsPath, $"{bundleSha}  bundle.wshift\n{metaSha}  bundle-meta.json\n");
        archiveBytes[^1] ^= 0x01;
        File.WriteAllBytes(bundlePath, archiveBytes);
        Assert.False(BundleArtifactInspector.TryVerifyChecksums(bundleDir, out _, out var tamperErrors));
        Assert.Contains(tamperErrors, e => e.Contains("SHA-256 mismatch", StringComparison.Ordinal));
    }

    [Fact]
    public void SelfTest11_AuditReportParser_ValidatesJsonHtmlDigestConsistencyAndDetectsUnredactedSecrets()
    {
        using var workspace = new E2ESandboxWorkspace("audit-parser");
        var digest = new string('f', 64);

        var report = new AuditReport(
            ReportId: "audit-self-test-01",
            SchemaVersion: "1.0",
            AuditedAtUtc: new DateTimeOffset(2026, 12, 24, 15, 0, 0, TimeSpan.Zero),
            MachineName: "WINSHIFT-HANDOVER-PC",
            Verdict: AuditVerdict.Fail,
            ScannedFileCount: 120,
            ScannedRegistryKeyCount: 45,
            CriticalCount: 1,
            HighCount: 0,
            WarningCount: 1,
            InfoCount: 0,
            Findings:
            [
                new AuditFinding(
                    "F-001",
                    ForensicCategory.SecretTokenMatch,
                    AuditSeverity.Critical,
                    @"C:\Users\Public\leaked.txt",
                    "GitHubPat",
                    "ghp_****9abc",
                    "a1b2c3d4",
                    "Delete file and revoke token."),
                new AuditFinding(
                    "F-002",
                    ForensicCategory.LockedSystemArtifactInconclusive,
                    AuditSeverity.Warning,
                    @"C:\Windows\AppCompat\Programs\Amcache.hve",
                    "LockedAmcache",
                    "Kernel-locked hive cannot be scrubbed on live OS.",
                    null,
                    "Documented Tier C limitation.")
            ],
            CheckedVectors: ["ResidualUserProfile", "SecretTokenMatch", "LockedSystemArtifactInconclusive"],
            HonestLimitations: ["Kernel-locked Amcache.hve"],
            ReportDigestSha256: digest);

        var jsonPath = workspace.WriteHostFile(
            "audit-report.json",
            JsonSerializer.Serialize(report, AuditReportParser.JsonOptions));
        var htmlPath = workspace.WriteHostFile(
            "audit-report.html",
            $"<!DOCTYPE html><html><body><h1>WinShift Privacy Audit</h1><p>Digest: {digest}</p><p>ghp_****9abc</p></body></html>");

        var parsed = AuditReportParser.LoadAndValidate(jsonPath, htmlPath);
        Assert.Equal(AuditVerdict.Fail, parsed.Report.Verdict);
        Assert.Equal(1, parsed.Report.CriticalCount);
        Assert.Equal(1, parsed.Report.WarningCount);
        AuditReportParser.AssertZeroUnredactedSecrets(parsed, SandboxFixtureBuilder.DefaultCanaryGitHubToken);

        // If raw unredacted token leaks into HTML, parser MUST fail via XunitException
        var leakyHtmlPath = workspace.WriteHostFile(
            "audit-report-leaky.html",
            $"<!DOCTYPE html><html><body><p>{digest}</p><p>{SandboxFixtureBuilder.DefaultCanaryGitHubToken}</p></body></html>");
        var leakyParsed = AuditReportParser.LoadAndValidate(jsonPath, leakyHtmlPath);
        Assert.ThrowsAny<XunitException>(() =>
            AuditReportParser.AssertZeroUnredactedSecrets(leakyParsed, SandboxFixtureBuilder.DefaultCanaryGitHubToken));
    }
}
