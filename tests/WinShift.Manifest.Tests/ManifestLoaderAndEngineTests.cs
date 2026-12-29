using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Manifests;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Manifest.Tests;

public sealed class ManifestLoaderAndEngineTests
{
    private static string BuildMinimalManifestYaml(
        string id,
        string detectBlock = "  alwaysPresent: true",
        string classification = "portable") => $"""
        schemaVersion: "1.0"
        id: {id}
        name: Manifest {id}
        description: Test manifest {id}.
        category: custom
        detect:
        {detectBlock}
        classification: {classification}
        paths:
          - id: default-file
            path: '%APPDATA%\{id}\config.json'
            kind: file
          - id: override-personal
            path: '%APPDATA%\{id}\history.db'
            kind: file
            classification: personal
            sanitizeAction: delete
        registryKeys:
          - id: reg-default
            hive: HKCU
            subKey: 'Software\{id}'
          - id: reg-override
            hive: HKCU
            subKey: 'Software\{id}\Tokens'
            classification: dpapi
            migrateAction: skipDpapiWithGuidance
            sanitizeAction: delete
            dpapiGuidance: 'Re-authenticate on target PC.'
        backupRules:
          includeInSnapshot: true
          includeInPersonalClone: true
          encryptRequired: true
        migrateRules:
          autoRestore: true
        sanitizeRules:
          defaultResaleAction: KeepClean
          allowKeepIntactWithoutWarning: false
        """;

    [Fact]
    public async Task ManifestLoader_LoadsYamlYmlJsonDeterministicallyAndDeduplicatesDirectories()
    {
        var platform = new InMemoryPlatform();
        await platform.FileSystem.WriteAllTextAsync(@"C:\manifests\b-app.yaml", BuildMinimalManifestYaml("b-app"));
        await platform.FileSystem.WriteAllTextAsync(@"C:\manifests\a-app.yml", BuildMinimalManifestYaml("a-app"));
        await platform.FileSystem.WriteAllTextAsync(@"C:\manifests\notes.txt", "ignored");
        await platform.FileSystem.WriteAllTextAsync(@"C:\extra\c-app.json", """
            {
              "schemaVersion": "1.0",
              "id": "c-app",
              "name": "C App",
              "description": "Extra JSON manifest",
              "category": "custom",
              "detect": { "alwaysPresent": true },
              "classification": "portable",
              "paths": [],
              "registryKeys": [],
              "backupRules": { "includeInSnapshot": true, "includeInPersonalClone": true, "encryptRequired": false },
              "migrateRules": { "autoRestore": true },
              "sanitizeRules": { "defaultResaleAction": "KeepClean" }
            }
            """);

        var loader = new ManifestLoader(platform.FileSystem);
        var loaded = await loader.LoadAllAsync(
            @"C:\manifests",
            additionalDirectories: [@"c:\manifests\", @"C:\extra"]);

        Assert.Equal(3, loaded.Count);
        Assert.Equal(["a-app", "b-app", "c-app"], loaded.Select(m => m.Id).ToArray());
    }

    [Fact]
    public async Task ManifestLoader_RejectsDuplicateManifestIdsCaseInsensitively()
    {
        var platform = new InMemoryPlatform();
        await platform.FileSystem.WriteAllTextAsync(@"C:\manifests\one.yaml", BuildMinimalManifestYaml("dup-app"));
        await platform.FileSystem.WriteAllTextAsync(@"C:\extra\two.yaml", BuildMinimalManifestYaml("dup-app"));

        var loader = new ManifestLoader(platform.FileSystem);

        var ex = await Assert.ThrowsAsync<WinShiftException>(() =>
            loader.LoadAllAsync(@"C:\manifests", additionalDirectories: [@"C:\extra"]));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, ex.ExitCode);
    }

    [Fact]
    public async Task ManifestLoader_RejectsMissingDirectoryAndInvalidSchema()
    {
        var platform = new InMemoryPlatform();
        var loader = new ManifestLoader(platform.FileSystem);

        var missingEx = await Assert.ThrowsAsync<WinShiftException>(() =>
            loader.LoadAllAsync(@"C:\does-not-exist"));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, missingEx.ExitCode);

        await platform.FileSystem.WriteAllTextAsync(@"C:\bad\broken.yaml", "schemaVersion: \"1.0\"\nid: broken\n");
        var invalidEx = await Assert.ThrowsAsync<WinShiftException>(() => loader.LoadAllAsync(@"C:\bad"));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, invalidEx.ExitCode);
    }

    [Fact]
    public async Task ManifestEngine_DetectsViaAllSixProbeTypesAndResolvesEffectiveClassification()
    {
        var platform = new InMemoryPlatform(currentUser: "Alice");
        IManifestEngine engine = new ManifestEngine(platform);
        var concrete = (ManifestEngine)engine;

        // 1. AlwaysPresent
        var alwaysRes = await engine.ValidateManifestTextAsync(BuildMinimalManifestYaml("probe-always", "  alwaysPresent: true"));
        Assert.True(engine.IsManifestDetected(alwaysRes.Manifest!));

        // 2. Glob Path probe
        var pathRes = await engine.ValidateManifestTextAsync(BuildMinimalManifestYaml("probe-path", "  paths:\n    - '%APPDATA%\\MyTool*'"));
        Assert.False(engine.IsManifestDetected(pathRes.Manifest!));
        platform.FileSystem.CreateDirectory(@"C:\Users\Alice\AppData\Roaming\MyToolPro");
        Assert.True(engine.IsManifestDetected(pathRes.Manifest!));

        // 3. Registry probe
        var regRes = await engine.ValidateManifestTextAsync(BuildMinimalManifestYaml("probe-reg", "  registryKeys:\n    - 'HKLM\\SOFTWARE\\Vendor\\Tool'"));
        Assert.False(engine.IsManifestDetected(regRes.Manifest!));
        platform.RegistryService.CreateKey(RegistryHive.Hklm, @"SOFTWARE\Vendor\Tool");
        Assert.True(engine.IsManifestDetected(regRes.Manifest!));

        // 4. Service probe
        var svcRes = await engine.ValidateManifestTextAsync(BuildMinimalManifestYaml("probe-svc", "  services:\n    - 'CustomToolSvc'"));
        Assert.False(await concrete.IsManifestDetectedAsync(svcRes.Manifest!));
        platform.SystemStateProvider.SeedService(new ServiceStateInfo("CustomToolSvc", "Custom Tool", ServiceStartupType.Automatic, true, false));
        Assert.True(await concrete.IsManifestDetectedAsync(svcRes.Manifest!));

        // 5. WinGet ID probe
        var wingetRes = await engine.ValidateManifestTextAsync(BuildMinimalManifestYaml("probe-winget", "  wingetIds:\n    - 'Acme.Widget'"));
        Assert.False(await concrete.IsManifestDetectedAsync(wingetRes.Manifest!));
        platform.AppInventoryProvider.SeedApp(new DetectedApp("acme-widget", "Widget", "1.0", "Acme", AppInstallSource.WinGet, WingetId: "Acme.Widget"));
        Assert.True(await concrete.IsManifestDetectedAsync(wingetRes.Manifest!));

        // 6. Appx wildcard probe
        var appxRes = await engine.ValidateManifestTextAsync(BuildMinimalManifestYaml("probe-appx", "  appxPackages:\n    - '*AcmeStore*'"));
        Assert.False(await concrete.IsManifestDetectedAsync(appxRes.Manifest!));
        platform.AppInventoryProvider.SeedApp(new DetectedApp("store-app", "Acme Store App", "2.0", "Acme", AppInstallSource.MicrosoftStore, PackageFamilyName: "AcmeStoreApp_8wekyb3d8bbwe"));
        Assert.True(await concrete.IsManifestDetectedAsync(appxRes.Manifest!));

        // Effective classification inheritance & override
        var m = alwaysRes.Manifest!;
        Assert.Equal(DataClassification.Portable, engine.GetEffectiveClassification(m, m.Paths[0]));
        Assert.Equal(DataClassification.Personal, engine.GetEffectiveClassification(m, m.Paths[1]));
        Assert.Equal(DataClassification.Portable, engine.GetEffectiveClassification(m, m.RegistryKeys[0]));
        Assert.Equal(DataClassification.Dpapi, engine.GetEffectiveClassification(m, m.RegistryKeys[1]));
        Assert.Equal(@"C:\Users\Alice\AppData\Roaming\x", engine.ResolvePathTemplate(@"%APPDATA%\x"));
    }

    [Fact]
    public async Task ManifestLoader_RejectsEmptyInvalidAndMissingFileOrDirectoryPaths()
    {
        var platform = new InMemoryPlatform();
        var loader = new ManifestLoader(platform.FileSystem);

        var emptyDirEx = await Assert.ThrowsAsync<WinShiftException>(() => loader.LoadAllAsync("   "));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, emptyDirEx.ExitCode);

        var invalidDirEx = await Assert.ThrowsAsync<WinShiftException>(() => loader.LoadAllAsync(@"relative\dir"));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, invalidDirEx.ExitCode);

        var emptyFileEx = await Assert.ThrowsAsync<WinShiftException>(() => loader.LoadFileAsync(""));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, emptyFileEx.ExitCode);

        var invalidFileEx = await Assert.ThrowsAsync<WinShiftException>(() => loader.LoadFileAsync(@"relative\a.yaml"));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, invalidFileEx.ExitCode);

        var missingFileEx = await Assert.ThrowsAsync<WinShiftException>(() => loader.LoadFileAsync(@"C:\manifests\missing.yaml"));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, missingFileEx.ExitCode);
    }

    [Fact]
    public async Task ManifestEngine_SyncIsManifestDetected_CoversServicesWingetAppxAndHkuHkcrHives()
    {
        var platform = new InMemoryPlatform(currentUser: "Alice");
        var engine = new ManifestEngine(platform);

        var svcManifest = (await engine.ValidateManifestTextAsync(BuildMinimalManifestYaml("sync-svc", "  services:\n    - 'SyncSvc'"))).Manifest!;
        Assert.False(engine.IsManifestDetected(svcManifest));
        platform.SystemStateProvider.SeedService(new ServiceStateInfo("SyncSvc", "Sync Svc", ServiceStartupType.Manual, false, false));
        Assert.True(engine.IsManifestDetected(svcManifest));

        // Pre-fetched services path on IsDetectRuleMatched
        Assert.True(engine.IsDetectRuleMatched(svcManifest.Detect, preFetchedServices: [new ServiceStateInfo("SyncSvc", "Sync Svc", ServiceStartupType.Manual, false, false)]));

        var wingetManifest = (await engine.ValidateManifestTextAsync(BuildMinimalManifestYaml("sync-wg", "  wingetIds:\n    - 'Sync.App'"))).Manifest!;
        Assert.False(engine.IsManifestDetected(wingetManifest));
        platform.AppInventoryProvider.SeedApp(new DetectedApp("sync-app", "Sync App", "1.0", "Sync", AppInstallSource.WinGet, WingetId: "Sync.App"));
        Assert.True(engine.IsManifestDetected(wingetManifest));

        // MicrosoftStore match via App Name when PackageFamilyName is absent
        var appxManifest = (await engine.ValidateManifestTextAsync(BuildMinimalManifestYaml("sync-appx", "  appxPackages:\n    - '*StoreWidget*'"))).Manifest!;
        platform.AppInventoryProvider.SeedApp(new DetectedApp("store-widget-id", "My StoreWidget App", "1.0", "Vendor", AppInstallSource.MicrosoftStore));
        Assert.True(engine.IsManifestDetected(appxManifest));

        // HKU and HKCR full registry paths
        var hkuManifest = (await engine.ValidateManifestTextAsync(BuildMinimalManifestYaml("sync-hku", "  registryKeys:\n    - 'HKU\\.DEFAULT\\Software\\Probe'"))).Manifest!;
        Assert.False(engine.IsManifestDetected(hkuManifest));
        platform.RegistryService.CreateKey(RegistryHive.Hku, @".DEFAULT\Software\Probe");
        Assert.True(engine.IsManifestDetected(hkuManifest));

        var hkcrManifest = (await engine.ValidateManifestTextAsync(BuildMinimalManifestYaml("sync-hkcr", "  registryKeys:\n    - 'HKCR\\CustomProto'"))).Manifest!;
        Assert.False(engine.IsManifestDetected(hkcrManifest));
        platform.RegistryService.CreateKey(RegistryHive.Hkcr, "CustomProto");
        Assert.True(engine.IsManifestDetected(hkcrManifest));
    }
}
