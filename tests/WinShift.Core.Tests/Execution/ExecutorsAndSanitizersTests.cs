using System.Text;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Execution;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Tests.Planning;
using Xunit;

namespace WinShift.Core.Tests.Execution;

public sealed class ExecutorsAndSanitizersTests
{
    private static readonly ReadOnlyMemory<byte> TestPassphrase = Encoding.UTF8.GetBytes("WinShift-M5-Test-Passphrase-2026!");

    [Fact]
    public async Task DefaultHiveInjector_InjectsAllowlistedTweaks_SanitizesOrSkipsSellerPaths_FiltersDism_AndUnloads()
    {
        var platform = PlannersTests.SeedPowerUserPlatform(userName: "AliceSeller");
        using var engine = new WinShiftEngine(platform, enableHostManifestSource: false);

        var rules = new[]
        {
            new ManifestRegistryRule("theme", RegistryHive.Hkcu, @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", inheritToDefaultUser: true),
            new ManifestRegistryRule("explorer", RegistryHive.Hkcu, @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", inheritToDefaultUser: true, personalPathSanitize: false),
            new ManifestRegistryRule("dpapi-blocked", RegistryHive.Hkcu, @"Software\OpenSSH\Agent\Keys", inheritToDefaultUser: true, classification: DataClassification.Dpapi)
        };

        var report = await engine.DefaultHiveInjector.InjectAllowlistedTweaksAsync(
            rules,
            "AliceSeller",
            importDismAssociations: true,
            removedAppIds: new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "discord" });

        Assert.True(report.Succeeded);
        Assert.True(report.HiveCleanlyUnloaded);
        Assert.True(report.KeysInjected >= 2);
        Assert.True(report.ValuesSkippedForPersonalPaths >= 1);
        Assert.True(report.DismAssociationsImported);
        Assert.Empty(platform.RegistryHiveManager.GetActiveMountKeys());

        using (var hive = platform.RegistryHiveManager.LoadHive(DefaultHiveInjector.DefaultUserHivePath, "CHK_DEF", RegistryHive.Hku))
        {
            Assert.Equal(0L, hive.GetValue(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme")?.NumericValue);
            Assert.Equal(0L, hive.GetValue(@"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt")?.NumericValue);
            Assert.Null(hive.GetValue(@"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "SellerCustomPath"));
            hive.Unload();
        }

        var dismXml = await platform.SystemStateProvider.ExportDismDefaultAssociationsXmlAsync();
        Assert.Contains("Brave", dismXml, StringComparison.Ordinal);
        Assert.DoesNotContain("Discord", dismXml, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task WindhawkSanitizer_PreservesModsAndRestartsService_WhileScrubbingSellerPaths()
    {
        var platform = PlannersTests.SeedPowerUserPlatform(userName: "AliceSeller");
        using var engine = new WinShiftEngine(platform, enableHostManifestSource: false);
        var manifests = await engine.ManifestEngine.LoadAllAsync(@"C:\ProgramData\WinShift\manifests");
        var whManifest = manifests.Single(m => m.Id == "windhawk");

        var report = await engine.WindhawkSanitizer.SanitizeForResaleAsync(
            whManifest,
            "AliceSeller",
            ["alice@example.com"],
            dryRun: false);

        Assert.True(report.WasPresent);
        Assert.True(report.Succeeded);
        Assert.True(report.ServiceRestarted);
        Assert.True(report.RegistryValuesScrubbed >= 1);
        Assert.True(report.FilesScrubbed >= 1);

        Assert.Equal("Dark", platform.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\Windhawk\Engine\Mods\taskbar\Settings", "Theme")?.StringValue);
        Assert.Null(platform.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\Windhawk\Engine\Mods\taskbar\Settings", "CustomPath"));
        Assert.True(platform.FileSystem.FileExists(@"C:\ProgramData\Windhawk\Engine\Mods\64\mod.dll"));
        var stateJson = await platform.FileSystem.ReadAllTextAsync(@"C:\ProgramData\Windhawk\Engine\ModsWritable\state.json");
        Assert.DoesNotContain("AliceSeller", stateJson, StringComparison.OrdinalIgnoreCase);
        Assert.True((await platform.SystemStateProvider.GetServiceAsync("Windhawk"))?.IsRunning);
    }

    [Fact]
    public async Task MigrationExecutor_FullRoundtrip_RestoresPortableAndPersonal_SkipsDpapi_AndInstallsApps()
    {
        var sourcePlatform = PlannersTests.SeedPowerUserPlatform("PC-A", "AliceSeller", isElevated: true);
        using var sourceEngine = new WinShiftEngine(sourcePlatform, enableHostManifestSource: false);
        await PlannersTests.CreateVerifiedBackupAsync(sourceEngine, @"E:\WinShift\CloneRt", BackupKind.CombinedSnapshotAndClone);

        var targetPlatform = PlannersTests.SeedCleanTargetPlatform("PC-B", "BobTarget", isElevated: true);
        PlannersTests.CopyVirtualDirectory(sourcePlatform.FileSystem, targetPlatform.FileSystem, @"E:\WinShift\CloneRt");
        using var targetEngine = new WinShiftEngine(targetPlatform, enableHostManifestSource: false);

        var req = new MigrationRequest(@"E:\WinShift\CloneRt");
        var plan = await targetEngine.MigrationPlanner.PlanMigrationAsync(req, TestPassphrase);

        // Wrong token -> Exit 4
        var badTokenRes = await targetEngine.MigrationExecutor.ApplyMigrationAsync(req, TestPassphrase, new string('0', 64), dryRun: false);
        Assert.Equal(WinShiftExitCode.ConfirmationRequired, badTokenRes.ExitCode);
        Assert.False(badTokenRes.Succeeded);

        // Unprivileged -> Exit 6
        targetPlatform.PrivilegeChecker.SetElevated(false);
        var unprivRes = await targetEngine.MigrationExecutor.ApplyMigrationAsync(req, TestPassphrase, plan.Plan.ConfirmationToken, dryRun: false);
        Assert.Equal(WinShiftExitCode.ElevationRequired, unprivRes.ExitCode);

        // Elevated + valid token -> Success
        targetPlatform.PrivilegeChecker.SetElevated(true);
        var applyRes = await targetEngine.MigrationExecutor.ApplyMigrationAsync(req, TestPassphrase, plan.Plan.ConfirmationToken, dryRun: false);
        Assert.True(applyRes.Succeeded, applyRes.ErrorMessage);
        Assert.Equal(WinShiftExitCode.Success, applyRes.ExitCode);
        Assert.True(applyRes.FilesRestoredCount > 0);
        Assert.True(applyRes.AppsInstalledCount > 0);
        Assert.NotEmpty(applyRes.DpapiGuidanceChecklist);

        Assert.True(targetPlatform.FileSystem.FileExists(@"C:\Users\BobTarget\.gemini\config\skills\test\SKILL.md"));
        Assert.True(targetPlatform.FileSystem.FileExists(@"C:\Users\BobTarget\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Bookmarks"));
        Assert.False(targetPlatform.FileSystem.FileExists(@"C:\Users\BobTarget\AppData\Local\BraveSoftware\Brave-Browser\User Data\Local State"));
        Assert.False(targetPlatform.FileSystem.DirectoryExists(@"C:\Users\AliceSeller"));
    }

    [Fact]
    public async Task RevertExecutor_RestoresMutatedSystemState_AndEnforcesTokenAndElevation()
    {
        var platform = PlannersTests.SeedPowerUserPlatform("PC-A", "AliceSeller", isElevated: true);
        using var engine = new WinShiftEngine(platform, enableHostManifestSource: false);
        await PlannersTests.CreateVerifiedBackupAsync(engine, @"E:\WinShift\RevRt", BackupKind.CombinedSnapshotAndClone);

        // Mutate state
        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Policies\Microsoft\Windows\DataCollection", new RegistryValueData("AllowTelemetry", RegistryValueKind.DWord, NumericValue: 3));
        await platform.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\engine.ini", "BROKEN");
        await platform.SystemStateProvider.SetServiceStartupTypeAsync("DiagTrack", ServiceStartupType.Automatic);

        var req = new RevertRequest(@"E:\WinShift\RevRt");
        var plan = await engine.RevertPlanner.PlanRevertAsync(req, TestPassphrase);

        // Wrong token -> Exit 4
        var badTok = await engine.RevertExecutor.ApplyRevertAsync(req, TestPassphrase, new string('a', 64), dryRun: false);
        Assert.Equal(WinShiftExitCode.ConfirmationRequired, badTok.ExitCode);

        // Non-elevated -> Exit 6
        platform.PrivilegeChecker.SetElevated(false);
        var noUac = await engine.RevertExecutor.ApplyRevertAsync(req, TestPassphrase, plan.Plan.ConfirmationToken, dryRun: false);
        Assert.Equal(WinShiftExitCode.ElevationRequired, noUac.ExitCode);

        // Valid elevated apply -> Success
        platform.PrivilegeChecker.SetElevated(true);
        var applied = await engine.RevertExecutor.ApplyRevertAsync(req, TestPassphrase, plan.Plan.ConfirmationToken, dryRun: false);
        Assert.True(applied.Succeeded, applied.ErrorMessage);
        Assert.Equal(0L, platform.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry")?.NumericValue);
        Assert.Equal("Portable=0", await platform.FileSystem.ReadAllTextAsync(@"C:\ProgramData\Windhawk\engine.ini"));
        Assert.Equal(ServiceStartupType.Disabled, (await platform.SystemStateProvider.GetServiceAsync("DiagTrack"))?.StartupType);
    }

    [Fact]
    public async Task ResaleExecutor_EnforcesStrictPrecedence_AndCompletesFullCleanProfileHandoverWithPassingAudit()
    {
        var platform = PlannersTests.SeedPowerUserPlatform("PC-A", "AliceSeller", isElevated: true, isProfileLoaded: false, vssShadows: 0);
        using var engine = new WinShiftEngine(platform, enableHostManifestSource: false);

        // Precedence 1: Missing backup -> Exit 3
        var gateBlocked = await engine.ResaleExecutor.ApplyResaleAsync(
            new ResaleRequest(@"E:\WinShift\Missing"),
            "BuyerPass!1".AsMemory(),
            new string('a', 64),
            dryRun: false);
        Assert.Equal(WinShiftExitCode.SafetyGateBlocked, gateBlocked.ExitCode);

        // Create verified external backup
        await PlannersTests.CreateVerifiedBackupAsync(engine, @"E:\WinShift\VerifiedOk", BackupKind.CombinedSnapshotAndClone);

        var req = new ResaleRequest(
            verifiedBackupDirectory: @"E:\WinShift\VerifiedOk",
            newAdminUsername: "BuyerClean",
            sellerUsername: "AliceSeller",
            sellerEmails: ["alice@example.com"],
            appDecisions:
            [
                new ResaleAppDecision("discord", "Discord", ResalePolicyChoice.UninstallCompletely),
                new ResaleAppDecision("signalrgb", "SignalRGB", ResalePolicyChoice.UninstallCompletely),
                new ResaleAppDecision("windhawk", "Windhawk", ResalePolicyChoice.KeepClean)
            ]);

        var plan = await engine.ResalePlanner.PlanResaleAsync(req);
        Assert.True(plan.SafetyGate.Passed);

        // Precedence 2: Bad token -> Exit 4
        var badToken = await engine.ResaleExecutor.ApplyResaleAsync(req, "BuyerPass!1".AsMemory(), new string('f', 64), dryRun: false);
        Assert.Equal(WinShiftExitCode.ConfirmationRequired, badToken.ExitCode);

        // Precedence 3: Non-elevated -> Exit 6
        platform.PrivilegeChecker.SetElevated(false);
        var noUac = await engine.ResaleExecutor.ApplyResaleAsync(req, "BuyerPass!1".AsMemory(), plan.Plan.ConfirmationToken, dryRun: false);
        Assert.Equal(WinShiftExitCode.ElevationRequired, noUac.ExitCode);

        // Full elevated execution -> Success + Clean Audit
        platform.PrivilegeChecker.SetElevated(true);
        var result = await engine.ResaleExecutor.ApplyResaleAsync(req, "BuyerPass!1".AsMemory(), plan.Plan.ConfirmationToken, dryRun: false);

        Assert.True(result.Succeeded, result.ErrorMessage);
        Assert.Equal(WinShiftExitCode.Success, result.ExitCode);
        Assert.True(result.Phase1Completed);
        Assert.True(result.Phase2Completed);
        Assert.False(result.Phase2Deferred);
        Assert.Equal("BuyerClean", result.CreatedAdminUsername);
        Assert.NotNull(result.AuditReport);
        Assert.NotEqual(AuditVerdict.Fail, result.AuditReport!.Verdict);
        Assert.NotNull(result.AuditReportOutput);
        Assert.True(platform.FileSystem.FileExists(result.AuditReportOutput!.JsonReportPath));
        Assert.True(platform.FileSystem.FileExists(result.AuditReportOutput.HtmlReportPath));

        // Seller profile & personal ecosystems destroyed, SignalRgb.Service deleted, HKLM & Windhawk preserved
        Assert.False(platform.FileSystem.DirectoryExists(@"C:\Users\AliceSeller"));
        Assert.Null(await platform.SystemStateProvider.GetServiceAsync("SignalRgb.Service"));
        Assert.Equal(0L, platform.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry")?.NumericValue);
        Assert.True(platform.FileSystem.FileExists(@"C:\ProgramData\Windhawk\Engine\Mods\64\mod.dll"));
    }

    [Fact]
    public async Task ResaleExecutor_WhenSellerProfileIsLoaded_CompletesPhase1AndSchedulesDeferredPhase2()
    {
        var platform = PlannersTests.SeedPowerUserPlatform("PC-A", "AliceSeller", isElevated: true, isProfileLoaded: true, vssShadows: 1);
        using var engine = new WinShiftEngine(platform, enableHostManifestSource: false);
        await PlannersTests.CreateVerifiedBackupAsync(engine, @"E:\WinShift\VerifiedDef", BackupKind.CombinedSnapshotAndClone);

        var req = new ResaleRequest(
            verifiedBackupDirectory: @"E:\WinShift\VerifiedDef",
            newAdminUsername: "Owner",
            sellerUsername: "AliceSeller",
            enableSsdTrim: true,
            purgeLocalVssShadows: true,
            acknowledgeLocalVssPurge: true);

        var plan = await engine.ResalePlanner.PlanResaleAsync(req);
        var res = await engine.ResaleExecutor.ApplyResaleAsync(req, "BuyerPass!1".AsMemory(), plan.Plan.ConfirmationToken, dryRun: false);

        Assert.True(res.Succeeded, res.ErrorMessage);
        Assert.True(res.Phase1Completed);
        Assert.False(res.Phase2Completed);
        Assert.True(res.Phase2Deferred);
        Assert.NotNull(res.DeferredHandover);
        Assert.Single(await platform.UserProfileManager.GetScheduledHandoversAsync());
    }
}
