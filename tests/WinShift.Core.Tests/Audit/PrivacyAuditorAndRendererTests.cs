using WinShift.Core.Abstractions.Models;
using WinShift.Core.Execution;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Tests.Planning;
using Xunit;

namespace WinShift.Core.Tests.Audit;

public sealed class PrivacyAuditorAndRendererTests
{
    [Fact]
    public async Task PrivacyAuditor_CleanMachine_PassesAndRendersConsistentJsonAndHtml()
    {
        var platform = new InMemoryPlatform(currentUser: "Owner", currentUserSid: "S-1-5-21-1-2-3-1002", machineName: "CLEAN-PC");
        platform.FileSystem.CreateDirectory(@"C:\Users\Owner");
        platform.FileSystem.CreateDirectory(@"C:\Users\Default");
        await platform.FileSystem.WriteAllBytesAsync(@"C:\Users\Default\NTUSER.DAT", "{}"u8.ToArray());

        using var engine = new WinShiftEngine(platform, enableHostManifestSource: false);
        var report = await engine.PrivacyAuditor.RunAuditAsync(new AuditRequest(
            sellerUsername: "AliceSeller",
            sellerSid: "S-1-5-21-1-2-3-1001",
            sellerEmails: ["alice@example.com"],
            outputDirectory: @"C:\Users\Public\WinShift\Audit"));

        Assert.Equal(AuditVerdict.Pass, report.Verdict);
        Assert.Equal(0, report.CriticalCount);
        Assert.Equal(0, report.HighCount);
        Assert.Equal(17, report.CheckedVectors.Count);
        Assert.NotEmpty(report.HonestLimitations);
        Assert.Equal(64, report.ReportDigestSha256.Length);

        var output = await engine.AuditReportRenderer.WriteReportsAsync(report, @"C:\Users\Public\WinShift\Audit");
        Assert.True(platform.FileSystem.FileExists(output.JsonReportPath));
        Assert.True(platform.FileSystem.FileExists(output.HtmlReportPath));
        Assert.Equal(64, output.JsonSha256.Length);
        Assert.Equal(64, output.HtmlSha256.Length);

        var html = await platform.FileSystem.ReadAllTextAsync(output.HtmlReportPath);
        Assert.Contains(report.ReportDigestSha256, html, StringComparison.Ordinal);
        Assert.Contains("Pass", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task PrivacyAuditor_DetectsAllForensicVectors_AndStrictlyRedactsSecretTokensInJsonAndHtml()
    {
        var platform = PlannersTests.SeedPowerUserPlatform("DIRTY-PC", "AliceSeller", isElevated: true, vssShadows: 2);
        var ghToken = "ghp_0123456789abcdefghijklmnopqrstuvwxyzABCD";
        var openAiKey = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789";
        var rtspUrl = "rtsp://admin:SuperSecretCam99@192.168.1.50/live";

        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Public\leaked.txt", $"GH={ghToken}\nAI={openAiKey}\nCAM={rtspUrl}\nEMAIL=alice@example.com");
        await platform.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.db", "SEARCHDB");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Windows\Prefetch\DISCORD.EXE-12345678.pf", "PF");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Windows\SoftwareDistribution\DeliveryOptimization\Cache\chunk.dat", "DO");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Windows\AppCompat\Programs\Amcache.hve", "LOCKED");
        await platform.FileSystem.WriteAllTextAsync(@"C:\CustomForbidden\vault.kdbx", "VAULT");

        using (var hive = platform.RegistryHiveManager.LoadHive(DefaultHiveInjector.DefaultUserHivePath, "SEED_LEAK", RegistryHive.Hku))
        {
            hive.SetValue(@"Software\Leaky", new RegistryValueData("Path", RegistryValueKind.String, StringValue: @"C:\Users\AliceSeller\Docs"));
            hive.Unload();
        }

        using var engine = new WinShiftEngine(platform, enableHostManifestSource: false);
        var report = await engine.PrivacyAuditor.RunAuditAsync(new AuditRequest(
            sellerUsername: "AliceSeller",
            sellerSid: "S-1-5-21-1000-2000-3000-1001",
            sellerEmails: ["alice@example.com"],
            customForbiddenPaths: [@"C:\CustomForbidden\vault.kdbx"],
            outputDirectory: @"C:\Users\Public\WinShift\AuditOut"));

        Assert.Equal(AuditVerdict.Fail, report.Verdict);
        Assert.Contains(report.Findings, f => f.Category == ForensicCategory.ResidualUserProfile);
        Assert.Contains(report.Findings, f => f.Category == ForensicCategory.DefaultHiveLeak);
        Assert.Contains(report.Findings, f => f.Category == ForensicCategory.WindhawkPersonalPath);
        Assert.Contains(report.Findings, f => f.Category == ForensicCategory.AntigravityArtifact);
        Assert.Contains(report.Findings, f => f.Category == ForensicCategory.SshOrGpgKey);
        Assert.Contains(report.Findings, f => f.Category == ForensicCategory.BrowserProfile);
        Assert.Contains(report.Findings, f => f.Category == ForensicCategory.GamingOrCommsLeftover);
        Assert.Contains(report.Findings, f => f.Category == ForensicCategory.SearchIndexArtifact);
        Assert.Contains(report.Findings, f => f.Category == ForensicCategory.PrefetchOrWerOrDump);
        Assert.Contains(report.Findings, f => f.Category == ForensicCategory.EventLogOrDeliveryOpt);
        Assert.Contains(report.Findings, f => f.Category == ForensicCategory.CredentialOrOpenSshAgent);
        Assert.Contains(report.Findings, f => f.Category == ForensicCategory.WifiOrBluetooth);
        Assert.Contains(report.Findings, f => f.Category == ForensicCategory.PiiIdentifierMatch);
        Assert.Contains(report.Findings, f => f.Category == ForensicCategory.SecretTokenMatch);
        Assert.Contains(report.Findings, f => f.Category == ForensicCategory.LocalVssShadowWarning);
        Assert.Contains(report.Findings, f => f.Category == ForensicCategory.LockedSystemArtifactInconclusive);
        Assert.Contains(report.Findings, f => f.Category == ForensicCategory.CustomForbiddenPath);

        // Verify ZERO raw secret leakage in rendered JSON and HTML
        var json = engine.AuditReportRenderer.RenderJson(report);
        var html = engine.AuditReportRenderer.RenderHtml(report);
        foreach (var raw in new[] { ghToken, openAiKey, rtspUrl })
        {
            Assert.DoesNotContain(raw, json, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(raw, html, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task PrivacyAuditor_WarningsOnly_ReturnsPassWithWarnings()
    {
        var platform = new InMemoryPlatform(currentUser: "Owner", currentUserSid: "S-1-5-21-1-2-3-1002", machineName: "WARN-PC");
        platform.FileSystem.CreateDirectory(@"C:\Users\Owner");
        platform.VssIntegrationService.SetLocalShadowCopyCount(2);
        await platform.FileSystem.WriteAllTextAsync(@"C:\Windows\AppCompat\Programs\Amcache.hve", "LOCKED");

        using var engine = new WinShiftEngine(platform, enableHostManifestSource: false);
        var report = await engine.PrivacyAuditor.RunAuditAsync(new AuditRequest(sellerUsername: "AliceSeller"));

        Assert.Equal(AuditVerdict.PassWithWarnings, report.Verdict);
        Assert.Equal(0, report.CriticalCount);
        Assert.Equal(0, report.HighCount);
        Assert.True(report.WarningCount >= 2);
    }
}
