using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Discovery;
using WinShift.Core.Manifests;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Core.Tests.Discovery;

public sealed class ScannerServiceTests
{
    private const string ComprehensiveManifestYaml = """
        schemaVersion: "1.0"
        id: full-scan-manifest
        name: Full Scan Manifest
        description: Covers all eight ScannedItemKinds for ScannerService testing.
        category: custom
        detect:
          alwaysPresent: true
        classification: personal
        paths:
          - id: portable-dir
            path: '%APPDATA%\ScanApp\Configs'
            kind: directory
            classification: portable
            excludeGlobs:
              - '*\Cache\**'
              - '*.tmp'
            migrateAction: copy
            sanitizeAction: preserveClean
          - id: dpapi-secret
            path: '%APPDATA%\ScanApp\token.dpapi'
            kind: file
            classification: dpapi
            containsSecretsRisk: true
            backupAction: exclude
            migrateAction: skipDpapiWithGuidance
            sanitizeAction: delete
            dpapiGuidance: 'Sign in cleanly on the target machine.'
          - id: required-missing
            path: '%APPDATA%\ScanApp\must-exist.json'
            kind: file
            classification: portable
            optional: false
            migrateAction: copy
            sanitizeAction: preserveClean
        registryKeys:
          - id: existing-reg
            hive: HKCU
            subKey: 'Software\ScanApp'
            classification: portable
            migrateAction: copy
            sanitizeAction: preserveClean
          - id: required-missing-reg
            hive: HKCU
            subKey: 'Software\ScanApp\MissingRequired'
            classification: portable
            optional: false
            migrateAction: copy
            sanitizeAction: preserveClean
        services:
          - id: scan-svc
            serviceName: WSearch
            sanitizeAction: preserveIntact
        powerPlans:
          captureActiveScheme: true
          exportCustomSchemes: true
          preserveOnResale: true
        scheduledTasks:
          - id: non-ms-tasks
            taskPathPattern: '\*'
            excludeMicrosoft: true
            auditUserPrincipal: true
            sanitizeAction: pruneUserOwned
        startupEntries:
          - id: hkcu-run
            hive: HKCU
            subKey: 'Software\Microsoft\Windows\CurrentVersion\Run'
            sanitizeAction: delete
          - id: user-startup-dir
            folderPath: '%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup'
            sanitizeAction: delete
        defaultAssociations:
          exportViaDism: true
          importViaDismOnResale: true
        backupRules:
          includeInSnapshot: true
          includeInPersonalClone: true
          encryptRequired: true
          excludeCaches:
            - 'CodeCache\**'
        migrateRules:
          autoRestore: true
        sanitizeRules:
          defaultResaleAction: KeepClean
          allowKeepIntactWithoutWarning: false
        """;

    [Fact]
    public async Task ScanAsync_RunsStrictlyNonElevatedAndNeverCallsEnsureElevated()
    {
        var basePlatform = new InMemoryPlatform(currentUser: "Seller", isElevated: false);
        await basePlatform.FileSystem.WriteAllTextAsync(@"C:\manifests\full.yaml", ComprehensiveManifestYaml);
        var guardedPlatform = new EnsureElevatedForbiddenPlatform(basePlatform);

        var engine = new ManifestEngine(guardedPlatform);
        IScannerService scanner = new ScannerService(guardedPlatform, engine);

        var result = await scanner.ScanAsync(new ScanRequest(manifestsDirectory: @"C:\manifests"));

        Assert.False(result.IsElevated);
        Assert.Equal("Seller", result.CurrentUser);
        Assert.Equal("WINSHIFT-SANDBOX", result.MachineName);
        Assert.Equal(basePlatform.Clock.UtcNow, result.ScannedAtUtc);
    }

    [Fact]
    public async Task ScanAsync_EnumeratesAllEightKindsComputesExcludedDirectoryBytesAndEmitsWarnings()
    {
        var platform = new InMemoryPlatform(currentUser: "Seller", isElevated: false);
        await platform.FileSystem.WriteAllTextAsync(@"C:\manifests\full.yaml", ComprehensiveManifestYaml);

        // Files & directory with excluded cache/tmp files
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\AppData\Roaming\ScanApp\Configs\settings.json", new string('x', 120));
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\AppData\Roaming\ScanApp\Configs\sub\Cache\blob.bin", new string('c', 10_000));
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\AppData\Roaming\ScanApp\Configs\CodeCache\junk.bin", new string('k', 5_000));
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\AppData\Roaming\ScanApp\Configs\scratch.tmp", new string('t', 2_000));
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\AppData\Roaming\ScanApp\token.dpapi", new string('d', 64));

        // Registry + Startup + Tasks
        platform.RegistryService.SetValue(RegistryHive.Hkcu, @"Software\ScanApp", new RegistryValueData("Theme", RegistryValueKind.String, StringValue: "Dark"));
        platform.RegistryService.SetValue(RegistryHive.Hkcu, @"Software\Microsoft\Windows\CurrentVersion\Run", new RegistryValueData("MyApp", RegistryValueKind.String, StringValue: @"C:\MyApp.exe"));
        platform.FileSystem.CreateDirectory(@"C:\Users\Seller\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup");
        platform.SystemStateProvider.SeedScheduledTask(new ScheduledTaskInfo(@"\Microsoft\Windows\Defrag", "Defrag", "Microsoft", "SYSTEM", true));
        platform.SystemStateProvider.SeedScheduledTask(new ScheduledTaskInfo(@"\Vendor\CustomJob", "CustomJob", "Seller", "Seller", true));

        var engine = new ManifestEngine(platform);
        var scanner = new ScannerService(platform, engine);

        var result = await scanner.ScanAsync(new ScanRequest(manifestsDirectory: @"C:\manifests"));

        Assert.Contains("full-scan-manifest", result.DetectedManifestIds);

        // All 8 ScannedItemKinds present
        var kinds = result.Items.Select(i => i.Kind).Distinct().ToHashSet();
        Assert.Contains(ScannedItemKind.File, kinds);
        Assert.Contains(ScannedItemKind.Directory, kinds);
        Assert.Contains(ScannedItemKind.RegistryKey, kinds);
        Assert.Contains(ScannedItemKind.Service, kinds);
        Assert.Contains(ScannedItemKind.PowerPlan, kinds);
        Assert.Contains(ScannedItemKind.ScheduledTask, kinds);
        Assert.Contains(ScannedItemKind.StartupEntry, kinds);
        Assert.Contains(ScannedItemKind.DefaultAssociations, kinds);

        // Directory byte estimate excludes Cache/**, CodeCache/**, and *.tmp
        var dirItem = result.Items.Single(i => i.RuleId == "portable-dir");
        Assert.True(dirItem.Exists);
        Assert.Equal(120L, dirItem.EstimatedBytes);

        // DPAPI notice emitted for existing token.dpapi
        Assert.Single(result.DpapiNotices);
        Assert.Equal("Sign in cleanly on the target machine.", result.DpapiNotices[0].RecommendedAction);

        // Missing non-optional rules emit warnings
        Assert.Contains(result.Warnings, w => w.Contains("required-missing", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Warnings, w => w.Contains("required-missing-reg", StringComparison.OrdinalIgnoreCase));

        // Summary matches existing items exactly
        var existing = result.Items.Where(i => i.Exists).ToArray();
        Assert.Equal(existing.Count(i => i.Classification == DataClassification.Portable), result.Summary.PortableCount);
        Assert.Equal(existing.Where(i => i.Classification == DataClassification.Portable).Sum(i => i.EstimatedBytes), result.Summary.PortableBytes);
        Assert.Equal(existing.Count(i => i.Classification == DataClassification.Dpapi), result.Summary.DpapiCount);
        Assert.Equal(existing.Where(i => i.Classification == DataClassification.Dpapi).Sum(i => i.EstimatedBytes), result.Summary.DpapiBytes);
        Assert.Equal(existing.Count(i => i.Classification == DataClassification.Personal), result.Summary.PersonalCount);
        Assert.Equal(existing.Where(i => i.Classification == DataClassification.Personal).Sum(i => i.EstimatedBytes), result.Summary.PersonalBytes);
    }

    [Fact]
    public async Task ScanAsync_RespectsIncludeAppInventoryAndIncludeSystemStateFlags()
    {
        var platform = new InMemoryPlatform();
        await platform.FileSystem.WriteAllTextAsync(@"C:\manifests\full.yaml", ComprehensiveManifestYaml);
        platform.AppInventoryProvider.SeedApp(new DetectedApp("app1", "App One", "1.0", "Vendor", AppInstallSource.WinGet));

        var engine = new ManifestEngine(platform);
        var scanner = new ScannerService(platform, engine);

        var result = await scanner.ScanAsync(new ScanRequest(
            manifestsDirectory: @"C:\manifests",
            includeAppInventory: false,
            includeSystemState: false));

        Assert.Empty(result.DetectedApps);
        Assert.DoesNotContain(result.Items, i => i.Kind is ScannedItemKind.Service or ScannedItemKind.PowerPlan or ScannedItemKind.ScheduledTask or ScannedItemKind.StartupEntry or ScannedItemKind.DefaultAssociations);
    }

    [Fact]
    public async Task ScanAsync_MissingManifestsDirectory_ThrowsInvalidArgumentsOrSchema()
    {
        var platform = new InMemoryPlatform();
        var engine = new ManifestEngine(platform);
        var scanner = new ScannerService(platform, engine);

        var ex = await Assert.ThrowsAsync<WinShiftException>(() =>
            scanner.ScanAsync(new ScanRequest(manifestsDirectory: @"C:\no-such-manifests")));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, ex.ExitCode);

        var defaultMissingEx = await Assert.ThrowsAsync<WinShiftException>(() =>
            scanner.ScanAsync(new ScanRequest()));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, defaultMissingEx.ExitCode);
    }

    [Fact]
    public async Task ScanAsync_ResolvesDefaultProgramDataManifestsDirAndCoversActionFormattingVariants()
    {
        var platform = new InMemoryPlatform();
        const string variantManifest = """
            schemaVersion: "1.0"
            id: action-variants
            name: Action Variants
            description: Exercises service, task, startup, and power-plan scan variants.
            category: system
            detect:
              alwaysPresent: true
            classification: portable
            paths: []
            registryKeys: []
            services:
              - id: svc-reset
                serviceName: ResetSvc
                sanitizeAction: resetToDefault
              - id: svc-del
                serviceName: DelSvc
                sanitizeAction: stopAndDeleteOnUninstall
            powerPlans:
              captureActiveScheme: false
              exportCustomSchemes: false
              preserveOnResale: false
              schemeGuids:
                - '11111111-1111-1111-1111-111111111111'
            scheduledTasks:
              - id: task-keep
                taskPathPattern: '\KeepMe'
                sanitizeAction: preserveIntact
              - id: task-del
                taskPathPattern: '\DeleteMe'
                sanitizeAction: delete
            startupEntries:
              - id: start-keep
                hive: HKLM
                subKey: 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
                sanitizeAction: preserveIntact
            backupRules:
              includeInSnapshot: true
              includeInPersonalClone: true
              encryptRequired: false
            migrateRules:
              autoRestore: true
            sanitizeRules:
              defaultResaleAction: KeepClean
            """;

        await platform.FileSystem.WriteAllTextAsync(@"C:\ProgramData\WinShift\manifests\variants.yaml", variantManifest);
        platform.SystemStateProvider.SeedScheduledTask(new ScheduledTaskInfo(@"\KeepMe", "KeepMe", "Admin", "SYSTEM", true));

        var engine = new ManifestEngine(platform);
        var scanner = new ScannerService(platform, engine);

        var result = await scanner.ScanAsync(new ScanRequest());

        Assert.Contains("action-variants", result.DetectedManifestIds);
        Assert.Contains(result.Items, i => i.RuleId == "svc-reset" && i.EffectiveSanitizeAction == "resetToDefault");
        Assert.Contains(result.Items, i => i.RuleId == "svc-del" && i.EffectiveSanitizeAction == "stopAndDeleteOnUninstall");
        Assert.Contains(result.Items, i => i.Kind == ScannedItemKind.PowerPlan && !i.Exists && i.EffectiveSanitizeAction == "resetToDefault");
        Assert.Contains(result.Items, i => i.RuleId == "task-keep" && i.Exists && i.EffectiveSanitizeAction == "preserveIntact");
        Assert.Contains(result.Items, i => i.RuleId == "task-del" && !i.Exists && i.EffectiveSanitizeAction == "delete");
        Assert.Contains(result.Items, i => i.RuleId == "start-keep" && i.EffectiveSanitizeAction == "preserveIntact");
    }

    private sealed class EnsureElevatedForbiddenPlatform : IPlatformServices
    {
        private readonly InMemoryPlatform _inner;

        public EnsureElevatedForbiddenPlatform(InMemoryPlatform inner)
        {
            _inner = inner;
            PrivilegeChecker = new ThrowingEnsureElevatedPrivilegeChecker(inner.PrivilegeChecker);
        }

        public bool IsSandbox => _inner.IsSandbox;
        public IFileSystem FileSystem => _inner.FileSystem;
        public IVolumeProvider VolumeProvider => _inner.VolumeProvider;
        public IRegistryService RegistryService => _inner.RegistryService;
        public IRegistryHiveManager RegistryHiveManager => _inner.RegistryHiveManager;
        public IUserProfileManager UserProfileManager => _inner.UserProfileManager;
        public IAppInventoryProvider AppInventoryProvider => _inner.AppInventoryProvider;
        public ISystemStateProvider SystemStateProvider => _inner.SystemStateProvider;
        public IVssIntegrationService VssIntegrationService => _inner.VssIntegrationService;
        public IPrivilegeChecker PrivilegeChecker { get; }
        public IProcessRunner ProcessRunner => _inner.ProcessRunner;
        public IEnvironmentProvider EnvironmentProvider => _inner.EnvironmentProvider;
        public IClock Clock => _inner.Clock;
    }

    private sealed class ThrowingEnsureElevatedPrivilegeChecker : IPrivilegeChecker
    {
        private readonly IPrivilegeChecker _inner;

        public ThrowingEnsureElevatedPrivilegeChecker(IPrivilegeChecker inner)
        {
            _inner = inner;
        }

        public bool IsElevated() => _inner.IsElevated();
        public bool HasPrivilege(string privilegeName) => _inner.HasPrivilege(privilegeName);
        public bool HasBackupAndRestorePrivileges() => _inner.HasBackupAndRestorePrivileges();
        public bool TryEnableBackupAndRestorePrivileges(out string? errorMessage) => _inner.TryEnableBackupAndRestorePrivileges(out errorMessage);
        public void EnsureElevated(string operationName) =>
            throw new InvalidOperationException($"ScannerService must never call EnsureElevated (called with '{operationName}').");
    }
}
