using WinShift.Core.Abstractions.Models;
using WinShift.Core.Discovery;
using WinShift.Core.Manifests;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Core.Tests.Discovery;

public sealed class AppDetectorTests
{
    private static ManifestDefinition BuildSampleMultiAppManifest()
    {
        return new ManifestDefinition(
            schemaVersion: "1.0",
            id: "suite",
            name: "Sample Suite",
            description: "Multi-app manifest for AppDetector testing.",
            category: ManifestCategory.Custom,
            detect: new ManifestDetectRule(paths: [@"%LOCALAPPDATA%\Brave", @"%PROGRAMFILES%\CleanTool"]),
            classification: DataClassification.Personal,
            paths:
            [
                new ManifestPathRule(
                    id: "brave-cookies",
                    path: @"%LOCALAPPDATA%\Brave\Cookies",
                    kind: ManifestPathKind.File,
                    appId: "brave",
                    classification: DataClassification.Dpapi,
                    migrateAction: ManifestMigrateAction.SkipDpapiWithGuidance,
                    sanitizeAction: ManifestPathSanitizeAction.Delete,
                    dpapiGuidance: "Use Brave Sync."),
                new ManifestPathRule(
                    id: "clean-config",
                    path: @"%PROGRAMFILES%\CleanTool\config.xml",
                    kind: ManifestPathKind.File,
                    appId: "clean-tool",
                    classification: DataClassification.Portable,
                    containsSecretsRisk: false,
                    migrateAction: ManifestMigrateAction.Copy,
                    sanitizeAction: ManifestPathSanitizeAction.PreserveIntact)
            ],
            registryKeys: [],
            backupRules: new ManifestBackupRules(true, true, encryptRequired: true),
            migrateRules: new ManifestMigrateRules(true),
            sanitizeRules: new ManifestSanitizeRules(ResalePolicyChoice.KeepClean, allowKeepIntactWithoutWarning: false),
            apps:
            [
                new ManifestAppDefinition(
                    id: "brave",
                    name: "Brave Browser",
                    defaultResaleAction: ResalePolicyChoice.KeepClean,
                    detect: new ManifestDetectRule(paths: [@"%LOCALAPPDATA%\Brave"], wingetIds: ["Brave.Brave"]),
                    wingetId: "Brave.Brave",
                    allowKeepIntactWithoutWarning: false),
                new ManifestAppDefinition(
                    id: "clean-tool",
                    name: "Clean Tool",
                    defaultResaleAction: ResalePolicyChoice.KeepClean,
                    detect: new ManifestDetectRule(paths: [@"%PROGRAMFILES%\CleanTool"]),
                    allowKeepIntactWithoutWarning: true,
                    notes: "Pure hardware utility with zero personal data.")
            ]);
    }

    [Fact]
    public async Task DetectAllAsync_DiscoversAllFourSourcesAndFiltersSystemComponentsAndUpdates()
    {
        var platform = new InMemoryPlatform(currentUser: "Seller");

        // Source 1: WinGet + Store + Portable via IAppInventoryProvider
        platform.AppInventoryProvider.SeedApp(new DetectedApp("wg-git", "Git", "2.47", "Git", AppInstallSource.WinGet, WingetId: "Git.Git"));
        platform.AppInventoryProvider.SeedApp(new DetectedApp("ms-wt", "Windows Terminal", "1.21", "Microsoft", AppInstallSource.MicrosoftStore, PackageFamilyName: "Microsoft.WindowsTerminal_8wekyb3d8bbwe"));
        platform.AppInventoryProvider.SeedApp(new DetectedApp("port-util", "Portable Tool", "1.0", null, AppInstallSource.Portable, InstallLocation: @"C:\Tools\PortableTool"));

        // Source 2: Registry Uninstall 64-bit HKLM, 32-bit HKLM (WOW6432Node), HKCU, plus filtered entries
        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\App64", new RegistryValueData("DisplayName", RegistryValueKind.String, StringValue: "SixtyFour App"), RegistryViewMode.Registry64);
        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\App64", new RegistryValueData("DisplayVersion", RegistryValueKind.String, StringValue: "3.1"), RegistryViewMode.Registry64);
        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\App64", new RegistryValueData("UninstallString", RegistryValueKind.String, StringValue: @"C:\App64\uninst.exe"), RegistryViewMode.Registry64);

        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\App32", new RegistryValueData("DisplayName", RegistryValueKind.String, StringValue: "ThirtyTwo App"), RegistryViewMode.Registry32);

        platform.RegistryService.SetValue(RegistryHive.Hkcu, @"Software\Microsoft\Windows\CurrentVersion\Uninstall\UserApp", new RegistryValueData("DisplayName", RegistryValueKind.String, StringValue: "Per-User App"));

        // Must be filtered out: SystemComponent=1 and ParentKeyName non-empty
        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SysComp", new RegistryValueData("DisplayName", RegistryValueKind.String, StringValue: "Hidden System Component"), RegistryViewMode.Registry64);
        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SysComp", new RegistryValueData("SystemComponent", RegistryValueKind.DWord, NumericValue: 1), RegistryViewMode.Registry64);

        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PatchEntry", new RegistryValueData("DisplayName", RegistryValueKind.String, StringValue: "KB Update"), RegistryViewMode.Registry64);
        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PatchEntry", new RegistryValueData("ParentKeyName", RegistryValueKind.String, StringValue: "App64"), RegistryViewMode.Registry64);

        var engine = new ManifestEngine(platform);
        var detector = new AppDetector(platform, engine);

        var apps = await detector.DetectAllAsync();

        Assert.Contains(apps, a => a.Name == "Git" && a.Source == AppInstallSource.WinGet);
        Assert.Contains(apps, a => a.Name == "Windows Terminal" && a.Source == AppInstallSource.MicrosoftStore);
        Assert.Contains(apps, a => a.Name == "Portable Tool" && a.Source == AppInstallSource.Portable);
        Assert.Contains(apps, a => a.Name == "SixtyFour App" && a.Source == AppInstallSource.RegistryUninstall64 && a.UninstallCommand == @"C:\App64\uninst.exe");
        Assert.Contains(apps, a => a.Name == "ThirtyTwo App" && a.Source == AppInstallSource.RegistryUninstall32);
        Assert.Contains(apps, a => a.Name == "Per-User App" && a.Source == AppInstallSource.RegistryUninstall64);
        Assert.DoesNotContain(apps, a => a.Name == "Hidden System Component");
        Assert.DoesNotContain(apps, a => a.Name == "KB Update");
    }

    [Fact]
    public async Task DetectAllAsync_DeduplicatesWithPrecedenceBackfillsMetadataAndCorrelatesFailClosed()
    {
        var platform = new InMemoryPlatform(currentUser: "Seller");

        // Brave appears in WinGet, Registry Uninstall (with UninstallCommand), AND Manifest detect path
        platform.AppInventoryProvider.SeedApp(new DetectedApp("wg-brave", "Brave", "1.73", "Brave Software", AppInstallSource.WinGet, WingetId: "Brave.Brave"));
        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\BraveSoftware", new RegistryValueData("DisplayName", RegistryValueKind.String, StringValue: "Brave Browser"), RegistryViewMode.Registry64);
        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\BraveSoftware", new RegistryValueData("UninstallString", RegistryValueKind.String, StringValue: @"C:\Program Files\Brave\uninstall.exe"), RegistryViewMode.Registry64);
        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\BraveSoftware", new RegistryValueData("InstallLocation", RegistryValueKind.String, StringValue: @"C:\Program Files\Brave"), RegistryViewMode.Registry64);
        platform.FileSystem.CreateDirectory(@"C:\Users\Seller\AppData\Local\Brave");

        // CleanTool detected via Manifest path probe only
        platform.FileSystem.CreateDirectory(@"C:\Program Files\CleanTool");

        // Unknown app (must fail closed: ContainsPersonalData=true, AllowKeepIntactWithoutWarning=false)
        platform.AppInventoryProvider.SeedApp(new DetectedApp("unknown-app", "Mystery App", "1.0", "Unknown", AppInstallSource.Portable));

        var engine = new ManifestEngine(platform);
        var detector = new AppDetector(platform, engine);

        var apps = await detector.DetectAllAsync([BuildSampleMultiAppManifest()]);

        // Exactly ONE merged Brave entry winning with WinGet source + backfilled UninstallCommand/InstallLocation
        var braveEntries = apps.Where(a => a.ManifestAppId == "brave").ToArray();
        Assert.Single(braveEntries);
        var brave = braveEntries[0];
        Assert.Equal(AppInstallSource.WinGet, brave.Source);
        Assert.Equal("suite", brave.ManifestId);
        Assert.Equal(@"C:\Program Files\Brave\uninstall.exe", brave.UninstallCommand);
        Assert.Equal(@"C:\Program Files\Brave", brave.InstallLocation);
        Assert.True(brave.ContainsDpapiSecrets);
        Assert.True(brave.ContainsPersonalData);
        Assert.False(brave.AllowKeepIntactWithoutWarning);

        // CleanTool has only portable rules and explicit opt-in -> AllowKeepIntactWithoutWarning == true
        var cleanTool = apps.Single(a => a.ManifestAppId == "clean-tool");
        Assert.Equal(AppInstallSource.ManifestDetected, cleanTool.Source);
        Assert.False(cleanTool.ContainsPersonalData);
        Assert.False(cleanTool.ContainsDpapiSecrets);
        Assert.True(cleanTool.AllowKeepIntactWithoutWarning);

        // Unknown app fails closed
        var unknown = apps.Single(a => a.Id == "unknown-app");
        Assert.Null(unknown.ManifestId);
        Assert.True(unknown.ContainsPersonalData);
        Assert.False(unknown.AllowKeepIntactWithoutWarning);
    }

    [Fact]
    public async Task DetectAllAsync_FiltersUpdatesStringSystemComponentAndCorrelatesByInstallLocationAndPackageFamily()
    {
        var platform = new InMemoryPlatform(currentUser: "Seller");

        // String SystemComponent = "1" and ReleaseType = "Hotfix" must be filtered out
        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\StrSys", new RegistryValueData("DisplayName", RegistryValueKind.String, StringValue: "String SysComp"), RegistryViewMode.Registry64);
        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\StrSys", new RegistryValueData("SystemComponent", RegistryValueKind.String, StringValue: "1"), RegistryViewMode.Registry64);

        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\KbHotfix", new RegistryValueData("DisplayName", RegistryValueKind.String, StringValue: "Security Hotfix"), RegistryViewMode.Registry64);
        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\KbHotfix", new RegistryValueData("ReleaseType", RegistryValueKind.String, StringValue: "Hotfix"), RegistryViewMode.Registry64);

        // InstallLocation correlation against manifest detect path + short punctuation subkey name
        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{A}", new RegistryValueData("DisplayName", RegistryValueKind.String, StringValue: "Hardware Sensor Utility"), RegistryViewMode.Registry64);
        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{A}", new RegistryValueData("InstallLocation", RegistryValueKind.String, StringValue: @"C:\Program Files\CleanTool"), RegistryViewMode.Registry64);

        // PackageFamilyName deduplication across Store + Portable
        platform.AppInventoryProvider.SeedApp(new DetectedApp("store-dup", "Store App A", "1.0", "Pub", AppInstallSource.MicrosoftStore, PackageFamilyName: "Vendor.SharedPkg_123"));
        platform.AppInventoryProvider.SeedApp(new DetectedApp("port-dup", "Store App B", "1.0", "Pub", AppInstallSource.Portable, PackageFamilyName: "Vendor.SharedPkg_123", InstallLocation: @"C:\Apps\Shared"));

        var engine = new ManifestEngine(platform);
        var detector = new AppDetector(platform, engine);

        var apps = await detector.DetectAllAsync([BuildSampleMultiAppManifest()]);

        Assert.DoesNotContain(apps, a => a.Name == "String SysComp");
        Assert.DoesNotContain(apps, a => a.Name == "Security Hotfix");

        var correlated = apps.Single(a => a.ManifestAppId == "clean-tool");
        Assert.Equal("Hardware Sensor Utility", correlated.Name);
        Assert.True(correlated.AllowKeepIntactWithoutWarning);

        var storeApps = apps.Where(a => a.PackageFamilyName == "Vendor.SharedPkg_123").ToArray();
        Assert.Single(storeApps);
        Assert.Equal(AppInstallSource.MicrosoftStore, storeApps[0].Source);
        Assert.Equal(@"C:\Apps\Shared", storeApps[0].InstallLocation);
    }
}
