using WinShift.Core.Abstractions.Models;
using WinShift.Core.Platform.Sandbox;
using WinShift.E2E.Tests.Harness;

namespace WinShift.E2E.Tests.Tier1_FeatureCoverage;

[Trait("Tier", "Tier1")]
[Trait("Capability", "U-07")]
public sealed class U07_PrivacyAuditorAndReportsTests
{
    private const string PassEnvVar = "WINSHIFT_E2E_AUDIT_PASS";

    [Fact]
    public async Task U07_T01_Audit_CleanSanitizedHandover_ReturnsPassAndWritesConsistentJsonAndHtmlReports()
    {
        using var workspace = new E2ESandboxWorkspace("u07-t01");
        new SandboxFixtureBuilder(workspace)
            .WithCleanSanitizedHandover("Owner")
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var result = await WinShiftCliRunner.RunAsync(
            [
                "audit",
                "--seller-user", SandboxFixtureBuilder.DefaultSellerUsername,
                "--seller-sid", SandboxFixtureBuilder.DefaultSellerSid,
                "--seller-email", SandboxFixtureBuilder.DefaultSellerEmail,
                "--output-dir", @"C:\Users\Public\WinShift\Audit",
                "--manifests-dir", manifestsDir,
                "--sandbox-root", workspace.SandboxRoot,
                "--json"
            ],
            workspace.WorkingDirectory);

        result.AssertExitCode(WinShiftExitCode.Success, "U07_T01 clean audit");
        using var doc = result.RequireJsonDocument("U07_T01 clean audit");
        var reportNode = CliInvocationResult.RequireProperty(doc.RootElement, "report", "U07_T01");
        var verdict = CliInvocationResult.RequireNonEmptyStringProperty(reportNode, "verdict", "U07_T01");
        Assert.True(
            string.Equals(verdict, "Pass", StringComparison.OrdinalIgnoreCase)
            || string.Equals(verdict, "PassWithWarnings", StringComparison.OrdinalIgnoreCase),
            $"Expected Pass or PassWithWarnings on clean sanitized handover, got '{verdict}'.");

        var jsonHostPath = workspace.GetVirtualDriveHostPath('C', "Users", "Public", "WinShift", "Audit", "audit-report.json");
        var htmlHostPath = workspace.GetVirtualDriveHostPath('C', "Users", "Public", "WinShift", "Audit", "audit-report.html");
        var parsed = AuditReportParser.LoadAndValidate(jsonHostPath, htmlHostPath);
        Assert.Equal(0, parsed.Report.CriticalCount);
        Assert.Equal(0, parsed.Report.HighCount);
    }

    [Fact]
    public async Task U07_T02_Audit_DetectsResidualSellerProfileAntigravitySshBrowserAndPhoneBoxBakWithExit7()
    {
        using var workspace = new E2ESandboxWorkspace("u07-t02");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isProfileLoaded: false, isElevated: false)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var result = await WinShiftCliRunner.RunAsync(
            [
                "audit",
                "--seller-user", SandboxFixtureBuilder.DefaultSellerUsername,
                "--seller-sid", SandboxFixtureBuilder.DefaultSellerSid,
                "--seller-email", SandboxFixtureBuilder.DefaultSellerEmail,
                "--output-dir", @"C:\Users\Public\WinShift\AuditDirty",
                "--manifests-dir", manifestsDir,
                "--sandbox-root", workspace.SandboxRoot,
                "--json"
            ],
            workspace.WorkingDirectory);

        result.AssertExitCode(WinShiftExitCode.AuditFailed, "U07_T02 dirty audit");
        using var doc = result.RequireJsonDocument("U07_T02 dirty audit");
        var reportNode = CliInvocationResult.RequireProperty(doc.RootElement, "report", "U07_T02");
        Assert.Equal("Fail", CliInvocationResult.RequireNonEmptyStringProperty(reportNode, "verdict", "U07_T02"));

        var jsonHostPath = workspace.GetVirtualDriveHostPath('C', "Users", "Public", "WinShift", "AuditDirty", "audit-report.json");
        var htmlHostPath = workspace.GetVirtualDriveHostPath('C', "Users", "Public", "WinShift", "AuditDirty", "audit-report.html");
        var parsed = AuditReportParser.LoadAndValidate(jsonHostPath, htmlHostPath);

        Assert.Equal(AuditVerdict.Fail, parsed.Report.Verdict);
        Assert.True(parsed.Report.CriticalCount + parsed.Report.HighCount > 0);
        Assert.Contains(parsed.Report.Findings, f => f.Category == ForensicCategory.ResidualUserProfile);
        Assert.Contains(parsed.Report.Findings, f => f.Category == ForensicCategory.AntigravityArtifact);
        Assert.Contains(parsed.Report.Findings, f => f.Category == ForensicCategory.SshOrGpgKey);
        Assert.Contains(parsed.Report.Findings, f => f.Category == ForensicCategory.BrowserProfile);
        Assert.Contains(
            parsed.Report.Findings,
            f => f.Category == ForensicCategory.GamingOrCommsLeftover
                 || f.Location.Contains("PhoneBox", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task U07_T03_Audit_DetectsSecretTokensAndRedactsAllEvidenceInStdoutJsonAndHtmlReports()
    {
        using var workspace = new E2ESandboxWorkspace("u07-t03");
        new SandboxFixtureBuilder(workspace)
            .WithCleanSanitizedHandover("Owner")
            .WithFile(
                @"C:\Users\Public\stray-secrets.txt",
                $"GITHUB={SandboxFixtureBuilder.DefaultCanaryGitHubToken}\n"
                + $"OPENAI={SandboxFixtureBuilder.DefaultCanaryOpenAiKey}\n"
                + $"SLACK={SandboxFixtureBuilder.DefaultCanarySlackToken}\n"
                + $"CAM={SandboxFixtureBuilder.DefaultCanaryRtspUrl}\n")
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var result = await WinShiftCliRunner.RunAsync(
            [
                "audit",
                "--seller-user", SandboxFixtureBuilder.DefaultSellerUsername,
                "--output-dir", @"C:\Users\Public\WinShift\AuditRedaction",
                "--manifests-dir", manifestsDir,
                "--sandbox-root", workspace.SandboxRoot,
                "--json"
            ],
            workspace.WorkingDirectory);

        result.AssertExitCode(WinShiftExitCode.AuditFailed, "U07_T03 secret token detection");

        var rawSecrets = new[]
        {
            SandboxFixtureBuilder.DefaultCanaryGitHubToken,
            SandboxFixtureBuilder.DefaultCanaryOpenAiKey,
            SandboxFixtureBuilder.DefaultCanarySlackToken,
            SandboxFixtureBuilder.DefaultCanaryRtspUrl
        };

        // Raw secrets MUST NEVER appear unredacted in stdout, stderr, audit-report.json, or audit-report.html
        result.AssertNoSecretLeakage(rawSecrets);

        var jsonHostPath = workspace.GetVirtualDriveHostPath('C', "Users", "Public", "WinShift", "AuditRedaction", "audit-report.json");
        var htmlHostPath = workspace.GetVirtualDriveHostPath('C', "Users", "Public", "WinShift", "AuditRedaction", "audit-report.html");
        var parsed = AuditReportParser.LoadAndValidate(jsonHostPath, htmlHostPath);
        Assert.Contains(parsed.Report.Findings, f => f.Category == ForensicCategory.SecretTokenMatch);
        AuditReportParser.AssertZeroUnredactedSecrets(parsed, rawSecrets);
    }

    [Fact]
    public async Task U07_T04_Audit_DetectsWindhawkPersonalPathDefaultHiveLeakAndCustomForbiddenPath()
    {
        using var workspace = new E2ESandboxWorkspace("u07-t04");
        new SandboxFixtureBuilder(workspace)
            .WithCleanSanitizedHandover("Owner")
            .WithRegistryValue(
                RegistryHive.Hklm,
                @"SOFTWARE\Windhawk\Engine\Mods\leaky-mod\Settings",
                new RegistryValueData("LeakPath", RegistryValueKind.String, StringValue: @"C:\Users\MarcoSeller\Private\leak.txt"))
            .WithDefaultHiveValue(
                @"Software\LeakyApp",
                new RegistryValueData("UserDir", RegistryValueKind.String, StringValue: @"C:\Users\MarcoSeller\Docs"))
            .WithFile(@"C:\CustomForbidden\vault.kdbx", "FORBIDDEN-VAULT")
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var result = await WinShiftCliRunner.RunAsync(
            [
                "audit",
                "--seller-user", SandboxFixtureBuilder.DefaultSellerUsername,
                "--custom-forbidden-path", @"C:\CustomForbidden\vault.kdbx",
                "--output-dir", @"C:\Users\Public\WinShift\AuditVectors",
                "--manifests-dir", manifestsDir,
                "--sandbox-root", workspace.SandboxRoot,
                "--json"
            ],
            workspace.WorkingDirectory);

        result.AssertExitCode(WinShiftExitCode.AuditFailed, "U07_T04 planted leaks");
        var jsonHostPath = workspace.GetVirtualDriveHostPath('C', "Users", "Public", "WinShift", "AuditVectors", "audit-report.json");
        var htmlHostPath = workspace.GetVirtualDriveHostPath('C', "Users", "Public", "WinShift", "AuditVectors", "audit-report.html");
        var parsed = AuditReportParser.LoadAndValidate(jsonHostPath, htmlHostPath);

        Assert.Contains(parsed.Report.Findings, f => f.Category == ForensicCategory.WindhawkPersonalPath);
        Assert.Contains(parsed.Report.Findings, f => f.Category == ForensicCategory.DefaultHiveLeak);
        Assert.Contains(parsed.Report.Findings, f => f.Category == ForensicCategory.CustomForbiddenPath);
    }

    [Fact]
    public async Task U07_T05_Audit_ReportsLocalVssShadowsAndLockedSystemArtifactsAsExplicitWarnings()
    {
        using var workspace = new E2ESandboxWorkspace("u07-t05");
        new SandboxFixtureBuilder(workspace)
            .WithCleanSanitizedHandover("Owner")
            .WithLocalVssShadows(2)
            .WithFile(@"C:\Windows\AppCompat\Programs\Amcache.hve", "LOCKED-AMCACHE")
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var result = await WinShiftCliRunner.RunAsync(
            [
                "audit",
                "--seller-user", SandboxFixtureBuilder.DefaultSellerUsername,
                "--output-dir", @"C:\Users\Public\WinShift\AuditWarnings",
                "--manifests-dir", manifestsDir,
                "--sandbox-root", workspace.SandboxRoot,
                "--json"
            ],
            workspace.WorkingDirectory);

        result.AssertExitCode(WinShiftExitCode.Success, "U07_T05 warnings-only audit exits 0");
        using var doc = result.RequireJsonDocument("U07_T05 audit warnings");
        var jsonHostPath = workspace.GetVirtualDriveHostPath('C', "Users", "Public", "WinShift", "AuditWarnings", "audit-report.json");
        var htmlHostPath = workspace.GetVirtualDriveHostPath('C', "Users", "Public", "WinShift", "AuditWarnings", "audit-report.html");
        var parsed = AuditReportParser.LoadAndValidate(jsonHostPath, htmlHostPath);

        Assert.Equal(AuditVerdict.PassWithWarnings, parsed.Report.Verdict);
        Assert.Contains(parsed.Report.Findings, f => f.Category == ForensicCategory.LocalVssShadowWarning);
        Assert.Contains(parsed.Report.Findings, f => f.Category == ForensicCategory.LockedSystemArtifactInconclusive);
        Assert.NotEmpty(parsed.Report.HonestLimitations);
    }

    [Fact]
    public async Task U07_T06_ApplyResale_AutomaticallyRunsPostSanitizeAuditAndWritesDefaultPublicReports()
    {
        using var workspace = new E2ESandboxWorkspace("u07-t06");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isProfileLoaded: false, isElevated: true)
            .WithLocalVssShadows(0)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };

        // Create external verified backup first
        var dryBackup = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", @"E:\WinShift\AuditAutoSnap", "--mode", "full", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        dryBackup.AssertExitCode(WinShiftExitCode.Success, "U07_T06 backup dry-run");
        using var dryBackupDoc = dryBackup.RequireJsonDocument("U07_T06 backup dry-run");
        var backupToken = CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(dryBackupDoc.RootElement, "plan", "U07_T06"),
            "confirmationToken",
            "U07_T06");

        var applyBackup = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", @"E:\WinShift\AuditAutoSnap", "--mode", "full", "--passphrase-env", PassEnvVar, "--apply", "--confirm-token", backupToken, "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        applyBackup.AssertExitCode(WinShiftExitCode.Success, "U07_T06 backup apply");

        // Plan & apply resale WITHOUT overriding --audit-output-dir (defaults to C:\Users\Public\WinShift\Audit)
        var planResale = await WinShiftCliRunner.RunAsync(
            ["plan-resale", "--backup-dir", @"E:\WinShift\AuditAutoSnap", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        planResale.AssertExitCode(WinShiftExitCode.Success, "U07_T06 plan-resale");
        using var planResaleDoc = planResale.RequireJsonDocument("U07_T06 plan-resale");
        var resaleToken = CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(planResaleDoc.RootElement, "plan", "U07_T06"),
            "confirmationToken",
            "U07_T06");

        var applyResale = await WinShiftCliRunner.RunAsync(
            ["apply-resale", "--backup-dir", @"E:\WinShift\AuditAutoSnap", "--confirm-token", resaleToken, "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        applyResale.AssertExitCode(WinShiftExitCode.Success, "U07_T06 apply-resale");

        using var resaleDoc = applyResale.RequireJsonDocument("U07_T06 apply-resale");
        CliInvocationResult.RequireProperty(resaleDoc.RootElement, "auditReport", "U07_T06");
        CliInvocationResult.RequireProperty(resaleDoc.RootElement, "auditReportOutput", "U07_T06");

        var defaultJsonPath = workspace.GetVirtualDriveHostPath('C', "Users", "Public", "WinShift", "Audit", "audit-report.json");
        var defaultHtmlPath = workspace.GetVirtualDriveHostPath('C', "Users", "Public", "WinShift", "Audit", "audit-report.html");
        var parsed = AuditReportParser.LoadAndValidate(defaultJsonPath, defaultHtmlPath);
        Assert.NotEqual(AuditVerdict.Fail, parsed.Report.Verdict);
    }
}
