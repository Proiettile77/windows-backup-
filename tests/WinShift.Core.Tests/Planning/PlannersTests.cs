using System.Text;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Execution;
using WinShift.Core.Platform.Sandbox;
using Xunit;

namespace WinShift.Core.Tests.Planning;

public sealed class PlannersTests
{
    private static readonly ReadOnlyMemory<byte> TestPassphrase = Encoding.UTF8.GetBytes("WinShift-M5-Test-Passphrase-2026!");

    [Fact]
    public async Task MigrationPlanner_SeparatesPortablePersonalAndDpapi_AndRemapsUserProfile()
    {
        var sourcePlatform = SeedPowerUserPlatform(machineName: "PC-A", userName: "AliceSeller", isElevated: true);
        using var sourceEngine = new WinShiftEngine(sourcePlatform, enableHostManifestSource: false);

        var bundleDir = @"E:\WinShift\Clone01";
        await CreateVerifiedBackupAsync(sourceEngine, bundleDir, BackupKind.CombinedSnapshotAndClone);

        // Copy bundle to clean Machine B with different username
        var targetPlatform = SeedCleanTargetPlatform(machineName: "PC-B", userName: "BobTarget", isElevated: true);
        CopyVirtualDirectory(sourcePlatform.FileSystem, targetPlatform.FileSystem, bundleDir);

        using var targetEngine = new WinShiftEngine(targetPlatform, enableHostManifestSource: false);
        var plan = await targetEngine.MigrationPlanner.PlanMigrationAsync(
            new MigrationRequest(bundleDir),
            TestPassphrase);

        Assert.Equal("PC-A", plan.SourceMachineName);
        Assert.NotEmpty(plan.PortableItemsToRestore);
        Assert.NotEmpty(plan.PersonalItemsToRestore);
        Assert.NotEmpty(plan.DpapiExclusions);
        Assert.NotEmpty(plan.CrossMachineWarnings);
        Assert.Equal(64, plan.Plan.ConfirmationToken.Length);

        // User profile remapped to BobTarget, never AliceSeller
        Assert.All(plan.PersonalItemsToRestore, p =>
            Assert.DoesNotContain("AliceSeller", p, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(plan.PersonalItemsToRestore, p =>
            p.Contains(@"C:\Users\BobTarget\.gemini", StringComparison.OrdinalIgnoreCase));

        // Zero WriteFile operations target DPAPI stores
        Assert.DoesNotContain(plan.Plan.Operations, o =>
            o.Kind == OperationKind.WriteFile && o.Classification == DataClassification.Dpapi);
        Assert.Contains(plan.Plan.Operations, o => o.Kind == OperationKind.SkipDpapiWithGuidance);
    }

    [Fact]
    public async Task MigrationPlanner_WrongPassphrase_ThrowsCryptoOrIntegrityFailure()
    {
        var platform = SeedPowerUserPlatform(machineName: "PC-A", userName: "AliceSeller", isElevated: true);
        using var engine = new WinShiftEngine(platform, enableHostManifestSource: false);
        await CreateVerifiedBackupAsync(engine, @"E:\WinShift\CloneErr", BackupKind.CombinedSnapshotAndClone);

        var ex = await Assert.ThrowsAsync<WinShiftException>(() =>
            engine.MigrationPlanner.PlanMigrationAsync(
                new MigrationRequest(@"E:\WinShift\CloneErr"),
                Encoding.UTF8.GetBytes("Wrong-Passphrase!")));

        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, ex.ExitCode);
    }

    [Fact]
    public async Task MigrationPlanner_SnapshotOnlyBundle_ThrowsInvalidArgumentsOrSchema()
    {
        var platform = SeedPowerUserPlatform(machineName: "PC-A", userName: "AliceSeller", isElevated: true);
        using var engine = new WinShiftEngine(platform, enableHostManifestSource: false);
        await CreateVerifiedBackupAsync(engine, @"E:\WinShift\SnapOnly", BackupKind.FullSnapshot);

        var ex = await Assert.ThrowsAsync<WinShiftException>(() =>
            engine.MigrationPlanner.PlanMigrationAsync(
                new MigrationRequest(@"E:\WinShift\SnapOnly"),
                TestPassphrase));

        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, ex.ExitCode);
    }

    [Fact]
    public async Task RevertPlanner_SupportsBulkAndSelectiveManifestFiltering_AndTier2Notes()
    {
        var platform = SeedPowerUserPlatform(machineName: "PC-A", userName: "AliceSeller", isElevated: true);
        using var engine = new WinShiftEngine(platform, enableHostManifestSource: false);
        await CreateVerifiedBackupAsync(engine, @"E:\WinShift\RevertSnap", BackupKind.CombinedSnapshotAndClone);

        var bulkPlan = await engine.RevertPlanner.PlanRevertAsync(
            new RevertRequest(@"E:\WinShift\RevertSnap", IncludeTier2Guidance: true),
            TestPassphrase);

        Assert.Equal(64, bulkPlan.Plan.ConfirmationToken.Length);
        Assert.True(bulkPlan.Plan.RequiresElevation);
        Assert.NotEmpty(bulkPlan.TargetComponents);
        Assert.NotEmpty(bulkPlan.Tier2Notes);

        var selectivePlan = await engine.RevertPlanner.PlanRevertAsync(
            new RevertRequest(
                @"E:\WinShift\RevertSnap",
                new RevertSelection(restoreAll: false, restoreFiles: true, restoreRegistry: false, manifestIds: ["antigravity"]),
                Tier2RecoveryHook: new SystemImageHookSpec(SystemImageHookKind.Wbadmin, @"E:\SysImage")),
            TestPassphrase);

        Assert.NotEqual(bulkPlan.Plan.ConfirmationToken, selectivePlan.Plan.ConfirmationToken);
        Assert.Contains(selectivePlan.Plan.Operations, o => o.Kind == OperationKind.InvokeSystemImageHook);
        Assert.All(
            selectivePlan.Plan.Operations.Where(o => o.Kind == OperationKind.WriteFile),
            o => Assert.Equal("antigravity", o.ManifestId));
    }

    [Fact]
    public async Task ResalePlanner_EnforcesHardSafetyGate_KeepIntact_CipherW_Vss_AndDeferredPhase2()
    {
        var platform = SeedPowerUserPlatform(machineName: "PC-A", userName: "AliceSeller", isElevated: true, isProfileLoaded: true, vssShadows: 3);
        using var engine = new WinShiftEngine(platform, enableHostManifestSource: false);

        // 1. Missing external backup -> SafetyGate fails
        var blockedPlan = await engine.ResalePlanner.PlanResaleAsync(
            new ResaleRequest(verifiedBackupDirectory: @"E:\WinShift\Missing"));
        Assert.False(blockedPlan.SafetyGate.Passed);
        Assert.NotEmpty(blockedPlan.BlockingErrors);

        // 2. Valid external backup + KeepIntact unconfirmed + cipher /w unacked + loaded profile
        await CreateVerifiedBackupAsync(engine, @"E:\WinShift\VerifiedResale", BackupKind.CombinedSnapshotAndClone);
        var plan = await engine.ResalePlanner.PlanResaleAsync(new ResaleRequest(
            verifiedBackupDirectory: @"E:\WinShift\VerifiedResale",
            newAdminUsername: "BuyerPC",
            appDecisions: [new ResaleAppDecision("discord", "Discord", ResalePolicyChoice.KeepIntact, ConfirmedNoPersonalData: false)],
            enableFreeSpaceWipeCipherW: true,
            acknowledgeCipherWSsdWearWarning: false,
            purgeLocalVssShadows: true,
            acknowledgeLocalVssPurge: false));

        Assert.True(plan.SafetyGate.Passed);
        Assert.True(plan.RequiresDeferredPhase2);
        Assert.True(plan.RequiresKeepIntactConfirmation);
        Assert.True(plan.RequiresCipherWWearAcknowledgement);
        Assert.Equal(3, plan.LocalVssShadowCount);
        Assert.Contains(plan.Plan.Operations, o => o.Kind == OperationKind.ScheduleDeferredHandover);

        // 3. Invalid or reserved admin username throws Exit 2
        var reservedEx = await Assert.ThrowsAsync<WinShiftException>(() =>
            engine.ResalePlanner.PlanResaleAsync(new ResaleRequest(@"E:\WinShift\VerifiedResale", newAdminUsername: "Administrator")));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, reservedEx.ExitCode);

        var sameAsSellerEx = await Assert.ThrowsAsync<WinShiftException>(() =>
            engine.ResalePlanner.PlanResaleAsync(new ResaleRequest(@"E:\WinShift\VerifiedResale", newAdminUsername: "AliceSeller")));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, sameAsSellerEx.ExitCode);
    }

    internal static InMemoryPlatform SeedPowerUserPlatform(
        string machineName = "PC-A",
        string userName = "AliceSeller",
        bool isElevated = true,
        bool isProfileLoaded = false,
        int vssShadows = 0)
    {
        const string sellerSid = "S-1-5-21-1000-2000-3000-1001";
        var platform = new InMemoryPlatform(
            currentUser: userName,
            currentUserSid: sellerSid,
            machineName: machineName,
            isElevated: isElevated);
        var userProfile = $@"C:\Users\{userName}";

        platform.VolumeProvider.SetBitLockerStatus(isEncrypted: true, hasMicrosoftAccountProtector: true);
        platform.VssIntegrationService.SetLocalShadowCopyCount(vssShadows);

        // Seed seller profile & Default\NTUSER.DAT
        platform.FileSystem.CreateDirectory(@"C:\Users\Default");
        platform.FileSystem.WriteAllBytesAsync(@"C:\Users\Default\NTUSER.DAT", Encoding.UTF8.GetBytes("{}")).GetAwaiter().GetResult();
        platform.FileSystem.CreateDirectory(userProfile);
        platform.UserProfileManager.SeedProfile(new UserProfileInfo(userName, sellerSid, userProfile, isProfileLoaded, false, true, true, true, "alice@example.com"));

        // Seed minimal valid manifests in C:\ProgramData\WinShift\manifests
        SeedMinimalManifests(platform.FileSystem);

        // Seed files across Antigravity, Windhawk, Browser (portable + DPAPI), SSH, PhoneBox
        platform.FileSystem.WriteAllTextAsync($@"{userProfile}\.gemini\config\skills\test\SKILL.md", "# Skill").GetAwaiter().GetResult();
        platform.FileSystem.WriteAllTextAsync($@"{userProfile}\.gemini\antigravity\brain\conv1\notes.md", "private notes").GetAwaiter().GetResult();
        platform.FileSystem.WriteAllTextAsync($@"{userProfile}\.ssh\id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET\n-----END OPENSSH PRIVATE KEY-----").GetAwaiter().GetResult();
        platform.FileSystem.WriteAllTextAsync($@"{userProfile}\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Bookmarks", "{\"roots\":{}}").GetAwaiter().GetResult();
        platform.FileSystem.WriteAllTextAsync($@"{userProfile}\AppData\Local\BraveSoftware\Brave-Browser\User Data\Local State", "{\"os_crypt\":{\"encrypted_key\":\"v20\"}}").GetAwaiter().GetResult();
        platform.FileSystem.WriteAllTextAsync($@"{userProfile}\AppData\Roaming\PhoneBox\config.json.bak", "{\"rtsp\":\"rtsp://admin:pass@192.168.1.5/s\"}").GetAwaiter().GetResult();
        platform.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\engine.ini", "Portable=0").GetAwaiter().GetResult();
        platform.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\Engine\Mods\64\mod.dll", "DLL").GetAwaiter().GetResult();
        platform.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\Engine\ModsWritable\state.json", $"{{\"dir\":\"C:\\\\Users\\\\{userName}\\\\Wallpapers\"}}").GetAwaiter().GetResult();

        // Seed registry
        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Policies\Microsoft\Windows\DataCollection", new RegistryValueData("AllowTelemetry", RegistryValueKind.DWord, NumericValue: 0));
        platform.RegistryService.SetValue(RegistryHive.Hkcu, @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", new RegistryValueData("AppsUseLightTheme", RegistryValueKind.DWord, NumericValue: 0));
        platform.RegistryService.SetValue(RegistryHive.Hkcu, @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", new RegistryValueData("HideFileExt", RegistryValueKind.DWord, NumericValue: 0));
        platform.RegistryService.SetValue(RegistryHive.Hkcu, @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", new RegistryValueData("SellerCustomPath", RegistryValueKind.String, StringValue: $@"C:\Users\{userName}\Scripts\run.ps1"));
        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Windhawk\Engine\Mods\taskbar\Settings", new RegistryValueData("Theme", RegistryValueKind.String, StringValue: "Dark"));
        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Windhawk\Engine\Mods\taskbar\Settings", new RegistryValueData("CustomPath", RegistryValueKind.String, StringValue: $@"C:\Users\{userName}\pic.png"));
        platform.RegistryService.SetValue(RegistryHive.Hkcu, @"Software\OpenSSH\Agent\Keys", new RegistryValueData("key1", RegistryValueKind.Binary, BinaryValue: new byte[] { 1, 2, 3 }));
        platform.RegistryService.SetValue(RegistryHive.Hklm, $@"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{sellerSid}", new RegistryValueData("app", RegistryValueKind.Binary, BinaryValue: new byte[] { 1 }));

        // Seed apps, services, credentials, Wi-Fi, Bluetooth, DISM
        platform.AppInventoryProvider.SeedApp(new DetectedApp("windhawk", "Windhawk", "1.5.1", "Ramen Software", AppInstallSource.WinGet, WingetId: "RamenSoftware.Windhawk", ManifestId: "windhawk", RecommendedResaleAction: ResalePolicyChoice.KeepClean, ContainsPersonalData: false, AllowKeepIntactWithoutWarning: true));
        platform.AppInventoryProvider.SeedApp(new DetectedApp("discord", "Discord", "1.0.9", "Discord Inc.", AppInstallSource.RegistryUninstall64, WingetId: "Discord.Discord", ManifestId: "gaming-comms", ManifestAppId: "discord", RecommendedResaleAction: ResalePolicyChoice.UninstallCompletely, ContainsPersonalData: true));
        platform.AppInventoryProvider.SeedApp(new DetectedApp("signalrgb", "SignalRGB", "2.4", "WhirlwindFX", AppInstallSource.RegistryUninstall64, ManifestId: "gaming-comms", ManifestAppId: "signalrgb", RecommendedResaleAction: ResalePolicyChoice.KeepClean, ContainsPersonalData: true));
        platform.SystemStateProvider.SeedService(new ServiceStateInfo("Windhawk", "Windhawk Service", ServiceStartupType.Automatic, true, false));
        platform.SystemStateProvider.SeedService(new ServiceStateInfo("DiagTrack", "Connected User Experiences", ServiceStartupType.Disabled, false, false));
        platform.SystemStateProvider.SeedService(new ServiceStateInfo("SignalRgb.Service", "SignalRGB Service", ServiceStartupType.Automatic, true, false));
        platform.SystemStateProvider.SeedCredential(new StoredCredentialInfo("GitHub", "Generic", userName));
        platform.SystemStateProvider.SeedWifiProfile("HomeWiFi-5G");
        platform.SystemStateProvider.SeedBluetoothDevice("PixelBuds-Pro");
        platform.SystemStateProvider.ImportDismDefaultAssociationsXmlAsync("<DefaultAssociations><Association Identifier=\".html\" ProgId=\"BraveHTML\" ApplicationName=\"Brave\" /><Association Identifier=\".disc\" ProgId=\"DiscordURL\" ApplicationName=\"Discord\" /></DefaultAssociations>").GetAwaiter().GetResult();

        return platform;
    }

    internal static InMemoryPlatform SeedCleanTargetPlatform(string machineName = "PC-B", string userName = "BobTarget", bool isElevated = true)
    {
        var platform = new InMemoryPlatform(
            currentUser: userName,
            currentUserSid: "S-1-5-21-9000-8000-7000-1009",
            machineName: machineName,
            isElevated: isElevated);
        platform.FileSystem.CreateDirectory($@"C:\Users\{userName}");
        return platform;
    }

    internal static async Task CreateVerifiedBackupAsync(WinShiftEngine engine, string outputDir, BackupKind mode)
    {
        var req = new BackupRequest(outputDir, mode, kdfParameters: Argon2Parameters.MinimumCompliant);
        var plan = await engine.BackupService.PlanBackupAsync(req);
        var res = await engine.BackupService.ExecuteBackupAsync(req, TestPassphrase, plan.ConfirmationToken, dryRun: false);
        Assert.True(res.Succeeded, res.ErrorMessage);
    }

    internal static void CopyVirtualDirectory(InMemoryFileSystem src, InMemoryFileSystem dst, string dir)
    {
        dst.CreateDirectory(dir);
        foreach (var file in src.EnumerateFiles(dir, "*", recursive: false))
        {
            var data = src.ReadAllBytesAsync(file).GetAwaiter().GetResult();
            dst.WriteAllBytesAsync(file, data).GetAwaiter().GetResult();
        }
    }

    private static void SeedMinimalManifests(InMemoryFileSystem fs)
    {
        const string dir = @"C:\ProgramData\WinShift\manifests";
        fs.CreateDirectory(dir);

        var repoManifestsDir = FindRepoManifestsDir();
        foreach (var file in Directory.EnumerateFiles(repoManifestsDir, "*.yaml"))
        {
            var name = Path.GetFileName(file);
            var text = File.ReadAllText(file);
            fs.WriteAllTextAsync($@"{dir}\{name}", text).GetAwaiter().GetResult();
        }
    }

    private static string FindRepoManifestsDir()
    {
        var current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current is not null)
        {
            var candidate = Path.Combine(current.FullName, "manifests");
            if (Directory.Exists(candidate) && File.Exists(Path.Combine(candidate, "windhawk.yaml")))
            {
                return candidate;
            }

            current = current.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate repository manifests/ directory.");
    }
}
