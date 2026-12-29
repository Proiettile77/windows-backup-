using WinShift.Core.Abstractions.Models;
using WinShift.Core.Platform.Sandbox;
using WinShift.E2E.Tests.Harness;

namespace WinShift.E2E.Tests.Tier1_FeatureCoverage;

[Trait("Tier", "Tier1")]
[Trait("Capability", "U-06")]
public sealed class U06_ResaleSanitizedHandoverTests
{
    private const string PassEnvVar = "WINSHIFT_E2E_RESALE_PASS";

    [Fact]
    public async Task U06_T01_ApplyResale_PreservesHklmTweaksAndInjectsSanitizedHkcuIntoDefaultNtuserAndDism()
    {
        using var workspace = new E2ESandboxWorkspace("u06-t01");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isProfileLoaded: false, isElevated: true)
            .WithLocalVssShadows(0)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };
        await CreateVerifiedExternalBackupAsync(workspace, manifestsDir, @"E:\WinShift\PreResale", env);

        var apply = await PlanAndApplyResaleAsync(workspace, manifestsDir, @"E:\WinShift\PreResale", env);
        apply.AssertExitCode(WinShiftExitCode.Success, "U06_T01 apply-resale");

        using var after = new FileBackedSandboxPlatform(workspace.SandboxRoot);
        // HKLM system tweaks preserved intact
        Assert.Equal(0L, after.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "SystemResponsiveness")?.NumericValue);
        Assert.Equal(0L, after.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry")?.NumericValue);

        // Default\NTUSER.DAT cleanly unloaded (zero lingering mounts) and contains sanitized portable HKCU tweaks WITHOUT seller paths
        Assert.Empty(after.RegistryHiveManager.GetActiveMountKeys());
        using (var defaultHive = after.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "VERIFY_U06_T01", RegistryHive.Hku))
        {
            Assert.Equal(0L, defaultHive.GetValue(@"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt")?.NumericValue);
            Assert.Equal(0L, defaultHive.GetValue(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme")?.NumericValue);

            var sellerPathVal = defaultHive.GetValue(@"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "SellerCustomScriptPath")?.StringValue ?? string.Empty;
            Assert.DoesNotContain(SandboxFixtureBuilder.DefaultSellerUsername, sellerPathVal, StringComparison.OrdinalIgnoreCase);
            defaultHive.Unload();
        }

        // DISM OEM default associations preserved
        var dismXml = await after.SystemStateProvider.ExportDismDefaultAssociationsXmlAsync();
        Assert.Contains("DefaultAssociations", dismXml, StringComparison.Ordinal);
    }

    [Fact]
    public async Task U06_T02_ApplyResale_PreservesWindhawkAndScrubsHardcodedSellerPathsFromRegistryAndFiles()
    {
        using var workspace = new E2ESandboxWorkspace("u06-t02");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isProfileLoaded: false, isElevated: true)
            .WithLocalVssShadows(0)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };
        await CreateVerifiedExternalBackupAsync(workspace, manifestsDir, @"E:\WinShift\PreResaleWh", env);

        var apply = await PlanAndApplyResaleAsync(workspace, manifestsDir, @"E:\WinShift\PreResaleWh", env);
        apply.AssertExitCode(WinShiftExitCode.Success, "U06_T02 apply-resale");

        using var after = new FileBackedSandboxPlatform(workspace.SandboxRoot);
        // Windhawk core installation & compiled mods preserved and service running
        Assert.True(after.FileSystem.FileExists(@"C:\ProgramData\Windhawk\engine.ini"));
        Assert.True(after.FileSystem.FileExists(@"C:\ProgramData\Windhawk\Engine\Mods\64\windows-11-taskbar-styler.dll"));
        Assert.Equal("TranslucentDark", after.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\Windhawk\Engine\Mods\windows-11-taskbar-styler\Settings", "Theme")?.StringValue);
        Assert.True((await after.SystemStateProvider.GetServiceAsync("Windhawk"))?.IsRunning);

        // Hardcoded seller paths scrubbed from both HKLM\SOFTWARE\Windhawk and ModsWritable
        var scrubbedWallpaper = after.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\Windhawk\Engine\Mods\windows-11-taskbar-styler\Settings", "CustomWallpaperPath")?.StringValue ?? string.Empty;
        Assert.DoesNotContain(SandboxFixtureBuilder.DefaultSellerUsername, scrubbedWallpaper, StringComparison.OrdinalIgnoreCase);

        if (after.FileSystem.FileExists(@"C:\ProgramData\Windhawk\Engine\ModsWritable\custom-mod-state.json"))
        {
            var modState = await after.FileSystem.ReadAllTextAsync(@"C:\ProgramData\Windhawk\Engine\ModsWritable\custom-mod-state.json");
            Assert.DoesNotContain(SandboxFixtureBuilder.DefaultSellerUsername, modState, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task U06_T03_ApplyResale_EnforcesThreeStateAppPolicies_KeepCleanUninstallCompletelyKeepIntact()
    {
        using var workspace = new E2ESandboxWorkspace("u06-t03");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isProfileLoaded: false, isElevated: true)
            .WithLocalVssShadows(0)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };
        await CreateVerifiedExternalBackupAsync(workspace, manifestsDir, @"E:\WinShift\PreResaleApps", env);

        var extraArgs = new[]
        {
            "--app-policy", "brave=KeepClean",
            "--app-policy", "signalrgb=UninstallCompletely",
            "--app-policy", "discord=UninstallCompletely",
            "--app-policy", "librehardwaremonitor=KeepIntact",
            "--confirm-keep-intact", "librehardwaremonitor"
        };

        var apply = await PlanAndApplyResaleAsync(workspace, manifestsDir, @"E:\WinShift\PreResaleApps", env, extraArgs);
        apply.AssertExitCode(WinShiftExitCode.Success, "U06_T03 apply-resale 3-state apps");

        using var after = new FileBackedSandboxPlatform(workspace.SandboxRoot);
        var survivingApps = await after.AppInventoryProvider.DetectAllAsync();

        // KeepClean: Brave stays installed
        Assert.Contains(survivingApps, a => string.Equals(a.Id, "brave", StringComparison.OrdinalIgnoreCase));
        // UninstallCompletely: Discord & SignalRGB removed (including SignalRgb.Service)
        Assert.DoesNotContain(survivingApps, a => string.Equals(a.Id, "discord", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(survivingApps, a => string.Equals(a.Id, "signalrgb", StringComparison.OrdinalIgnoreCase));
        Assert.Null(await after.SystemStateProvider.GetServiceAsync("SignalRgb.Service"));
        // KeepIntact: LibreHardwareMonitor preserved intact
        Assert.Contains(survivingApps, a => string.Equals(a.Id, "librehardwaremonitor", StringComparison.OrdinalIgnoreCase));
        Assert.True(after.FileSystem.FileExists(@"C:\Tools\LibreHardwareMonitor\LibreHardwareMonitor.config"));
    }

    [Fact]
    public async Task U06_T04_ApplyResale_CreatesCleanBuyerLocalAdminInheritingDefaultHive_AndDeletesUnloadedSellerProfile()
    {
        using var workspace = new E2ESandboxWorkspace("u06-t04");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isProfileLoaded: false, isElevated: true)
            .WithLocalVssShadows(0)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };
        await CreateVerifiedExternalBackupAsync(workspace, manifestsDir, @"E:\WinShift\PreResaleUser", env);

        var apply = await PlanAndApplyResaleAsync(workspace, manifestsDir, @"E:\WinShift\PreResaleUser", env, ["--new-admin", "BuyerOwner"]);
        apply.AssertExitCode(WinShiftExitCode.Success, "U06_T04 apply-resale");

        using var after = new FileBackedSandboxPlatform(workspace.SandboxRoot);
        var profiles = await after.UserProfileManager.ListProfilesAsync();

        var buyer = Assert.Single(profiles, p => string.Equals(p.Username, "BuyerOwner", StringComparison.Ordinal));
        Assert.True(buyer.IsAdministrator);
        Assert.False(buyer.IsMicrosoftAccountLinked);

        // Buyer profile inherited injected Default\NTUSER.DAT tweaks
        using (var buyerHive = after.RegistryHiveManager.LoadHive($@"{buyer.ProfilePath}\NTUSER.DAT", "VERIFY_BUYER_U06", RegistryHive.Hku))
        {
            Assert.Equal(0L, buyerHive.GetValue(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme")?.NumericValue);
            buyerHive.Unload();
        }

        // Seller profile, directory, and ProfileList SID key completely removed
        Assert.DoesNotContain(profiles, p => string.Equals(p.Username, SandboxFixtureBuilder.DefaultSellerUsername, StringComparison.OrdinalIgnoreCase));
        Assert.False(after.FileSystem.DirectoryExists($@"C:\Users\{SandboxFixtureBuilder.DefaultSellerUsername}"));
        Assert.False(after.RegistryService.KeyExists(RegistryHive.Hklm, $@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{SandboxFixtureBuilder.DefaultSellerSid}"));
    }

    [Fact]
    public async Task U06_T05_ApplyResale_DestroysIdentityCloudWirelessOsForensicsAndPersonalEcosystems()
    {
        using var workspace = new E2ESandboxWorkspace("u06-t05");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isProfileLoaded: false, isElevated: true)
            .WithLocalVssShadows(0)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };
        await CreateVerifiedExternalBackupAsync(workspace, manifestsDir, @"E:\WinShift\PreResaleWipe", env);

        var apply = await PlanAndApplyResaleAsync(
            workspace,
            manifestsDir,
            @"E:\WinShift\PreResaleWipe",
            env,
            ["--seller-email", SandboxFixtureBuilder.DefaultSellerEmail]);
        apply.AssertExitCode(WinShiftExitCode.Success, "U06_T05 apply-resale wipe");

        using var after = new FileBackedSandboxPlatform(workspace.SandboxRoot);

        // OneDrive unlinked, CredMan / OpenSSH Agent / Wi-Fi / Bluetooth purged
        Assert.False(after.RegistryService.KeyExists(RegistryHive.Hkcu, @"Software\Microsoft\OneDrive\Accounts\Personal"));
        Assert.Equal(0, await after.SystemStateProvider.CountStoredCredentialsAsync());
        Assert.Empty(await after.SystemStateProvider.ListWifiProfilesAsync());
        Assert.Empty(await after.SystemStateProvider.ListBluetoothPairingsAsync());
        Assert.False(after.RegistryService.KeyExists(RegistryHive.Hkcu, @"Software\OpenSSH\Agent\Keys"));

        // OS forensic caches cleared (both Win10 Windows.edb and Win11 Windows.db*, Prefetch, WER, Minidump, DeliveryOpt, bam\State)
        Assert.False(after.FileSystem.FileExists(@"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb"));
        Assert.False(after.FileSystem.FileExists(@"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.db"));
        Assert.False(after.FileSystem.FileExists(@"C:\Windows\Prefetch\DISCORD.EXE-A1B2C3D4.pf"));
        Assert.False(after.FileSystem.FileExists(@"C:\Windows\Minidump\010126-12345-01.dmp"));
        Assert.False(after.RegistryService.KeyExists(RegistryHive.Hklm, $@"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{SandboxFixtureBuilder.DefaultSellerSid}"));

        // Guaranteed personal ecosystems destroyed
        Assert.False(after.FileSystem.DirectoryExists($@"C:\Users\{SandboxFixtureBuilder.DefaultSellerUsername}\.gemini"));
        Assert.False(after.FileSystem.DirectoryExists($@"C:\Users\{SandboxFixtureBuilder.DefaultSellerUsername}\.ssh"));
        Assert.False(after.FileSystem.FileExists($@"C:\Users\{SandboxFixtureBuilder.DefaultSellerUsername}\AppData\Roaming\PhoneBox\config.json.bak"));
    }

    [Fact]
    public async Task U06_T06_ApplyResale_SchedulesDeferredPhase2WhenSellerProfileIsLoaded_AndSupportsOptionalTrimAndVssPurge()
    {
        using var workspace = new E2ESandboxWorkspace("u06-t06");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isProfileLoaded: true, isElevated: true)
            .WithLocalVssShadows(2)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var env = new Dictionary<string, string?> { [PassEnvVar] = SandboxFixtureBuilder.DefaultPassphrase };
        await CreateVerifiedExternalBackupAsync(workspace, manifestsDir, @"E:\WinShift\PreResaleDeferred", env);

        var apply = await PlanAndApplyResaleAsync(
            workspace,
            manifestsDir,
            @"E:\WinShift\PreResaleDeferred",
            env,
            ["--enable-trim", "--purge-vss-shadows", "--ack-vss-purge"]);

        apply.AssertExitCode(WinShiftExitCode.Success, "U06_T06 apply-resale deferred");
        using var doc = apply.RequireJsonDocument("U06_T06 apply-resale deferred");
        Assert.True(CliInvocationResult.RequireProperty(doc.RootElement, "phase1Completed", "U06_T06").GetBoolean());
        Assert.True(CliInvocationResult.RequireProperty(doc.RootElement, "phase2Deferred", "U06_T06").GetBoolean());

        using var after = new FileBackedSandboxPlatform(workspace.SandboxRoot);
        var scheduled = await after.UserProfileManager.GetScheduledHandoversAsync();
        Assert.NotEmpty(scheduled);
        Assert.Contains(scheduled, h => string.Equals(h.SellerUsername, SandboxFixtureBuilder.DefaultSellerUsername, StringComparison.OrdinalIgnoreCase) && h.EnableSsdTrim && h.PurgeLocalVssShadows);
    }

    private static async Task CreateVerifiedExternalBackupAsync(
        E2ESandboxWorkspace workspace,
        string manifestsDir,
        string virtualOutputDir,
        IReadOnlyDictionary<string, string?> env)
    {
        var dry = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", virtualOutputDir, "--mode", "full", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        dry.AssertExitCode(WinShiftExitCode.Success, "CreateVerifiedExternalBackupAsync dry-run");
        using var dryDoc = dry.RequireJsonDocument("CreateVerifiedExternalBackupAsync dry-run");
        var token = CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(dryDoc.RootElement, "plan", "CreateVerifiedExternalBackupAsync"),
            "confirmationToken",
            "CreateVerifiedExternalBackupAsync");

        var apply = await WinShiftCliRunner.RunAsync(
            ["backup", "--output", virtualOutputDir, "--mode", "full", "--passphrase-env", PassEnvVar, "--apply", "--confirm-token", token, "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory,
            env);
        apply.AssertExitCode(WinShiftExitCode.Success, "CreateVerifiedExternalBackupAsync apply");
    }

    private static async Task<CliInvocationResult> PlanAndApplyResaleAsync(
        E2ESandboxWorkspace workspace,
        string manifestsDir,
        string backupDir,
        IReadOnlyDictionary<string, string?> env,
        IReadOnlyList<string>? extraArgs = null)
    {
        var planArgs = new List<string>
        {
            "plan-resale", "--backup-dir", backupDir,
            "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"
        };
        if (extraArgs is not null)
        {
            planArgs.AddRange(extraArgs);
        }

        var planResult = await WinShiftCliRunner.RunAsync(planArgs, workspace.WorkingDirectory, env);
        planResult.AssertExitCode(WinShiftExitCode.Success, "PlanAndApplyResaleAsync plan");
        using var planDoc = planResult.RequireJsonDocument("PlanAndApplyResaleAsync plan");
        var token = CliInvocationResult.RequireNonEmptyStringProperty(
            CliInvocationResult.RequireProperty(planDoc.RootElement, "plan", "PlanAndApplyResaleAsync"),
            "confirmationToken",
            "PlanAndApplyResaleAsync");

        var applyArgs = new List<string>
        {
            "apply-resale", "--backup-dir", backupDir, "--confirm-token", token,
            "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"
        };
        if (extraArgs is not null)
        {
            applyArgs.AddRange(extraArgs);
        }

        return await WinShiftCliRunner.RunAsync(applyArgs, workspace.WorkingDirectory, env);
    }
}
