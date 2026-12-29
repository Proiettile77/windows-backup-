using WinShift.Core.Abstractions.Models;
using WinShift.Core.Discovery;

namespace WinShift.Core.Tests.Discovery;

public sealed class DpapiClassifierTests
{
    private static ManifestDefinition BuildManifest(
        DataClassification rootClassification = DataClassification.Personal,
        string? manifestGuidance = null,
        string? appGuidance = null)
    {
        return new ManifestDefinition(
            schemaVersion: "1.0",
            id: "test-manifest",
            name: "Test Manifest",
            description: "Classifier test manifest",
            category: ManifestCategory.Custom,
            detect: new ManifestDetectRule(alwaysPresent: true),
            classification: rootClassification,
            paths: [],
            registryKeys: [],
            backupRules: new ManifestBackupRules(true, true, encryptRequired: rootClassification != DataClassification.Portable),
            migrateRules: new ManifestMigrateRules(true, dpapiGuidance: manifestGuidance),
            sanitizeRules: new ManifestSanitizeRules(ResalePolicyChoice.KeepClean),
            apps:
            [
                new ManifestAppDefinition(
                    id: "sub-app",
                    name: "Sub App",
                    defaultResaleAction: ResalePolicyChoice.KeepClean,
                    dpapiGuidance: appGuidance)
            ]);
    }

    [Theory]
    [InlineData(DataClassification.Portable, "portable")]
    [InlineData(DataClassification.Dpapi, "machine-bound-dpapi")]
    [InlineData(DataClassification.Personal, "personal-sensitive")]
    public void GetDisplayLabel_ReturnsHonestThreeWayLabels(DataClassification classification, string expectedLabel)
    {
        var classifier = new DpapiClassifier();

        Assert.Equal(expectedLabel, classifier.GetDisplayLabel(classification));
    }

    [Fact]
    public void ClassifyPathRule_DefenseInDepth_RejectsDpapiCopyAndNonDeleteSanitize()
    {
        var classifier = new DpapiClassifier();
        var manifest = BuildManifest();

        var copyRule = new ManifestPathRule(
            id: "bad-copy",
            path: @"%LOCALAPPDATA%\App\Cookies",
            kind: ManifestPathKind.File,
            classification: DataClassification.Dpapi,
            migrateAction: ManifestMigrateAction.Copy,
            sanitizeAction: ManifestPathSanitizeAction.Delete);

        var copyEx = Assert.Throws<WinShiftException>(() => classifier.ClassifyPathRule(manifest, copyRule));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, copyEx.ExitCode);

        var preserveRule = new ManifestPathRule(
            id: "bad-sanitize",
            path: @"%LOCALAPPDATA%\App\Cookies",
            kind: ManifestPathKind.File,
            classification: DataClassification.Dpapi,
            migrateAction: ManifestMigrateAction.SkipDpapiWithGuidance,
            sanitizeAction: ManifestPathSanitizeAction.PreserveClean,
            dpapiGuidance: "Re-authenticate cleanly on target machine.");

        var sanEx = Assert.Throws<WinShiftException>(() => classifier.ClassifyPathRule(manifest, preserveRule));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, sanEx.ExitCode);
    }

    [Fact]
    public void ClassifyRegistryRule_DefenseInDepth_RejectsDpapiCopyAndNonDeleteSanitize()
    {
        var classifier = new DpapiClassifier();
        var manifest = BuildManifest();

        var copyRule = new ManifestRegistryRule(
            id: "bad-reg-copy",
            hive: RegistryHive.Hkcu,
            subKey: @"Software\OpenSSH\Agent\Keys",
            classification: DataClassification.Dpapi,
            migrateAction: ManifestMigrateAction.Copy,
            sanitizeAction: ManifestRegistrySanitizeAction.Delete);

        var copyEx = Assert.Throws<WinShiftException>(() => classifier.ClassifyRegistryRule(manifest, copyRule));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, copyEx.ExitCode);

        var preserveRule = new ManifestRegistryRule(
            id: "bad-reg-preserve",
            hive: RegistryHive.Hkcu,
            subKey: @"Software\OpenSSH\Agent\Keys",
            classification: DataClassification.Dpapi,
            migrateAction: ManifestMigrateAction.SkipDpapiWithGuidance,
            sanitizeAction: ManifestRegistrySanitizeAction.PreserveIntact,
            dpapiGuidance: "Re-add SSH keys with ssh-add on target machine.");

        var sanEx = Assert.Throws<WinShiftException>(() => classifier.ClassifyRegistryRule(manifest, preserveRule));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, sanEx.ExitCode);
    }

    [Fact]
    public void ResolveDpapiGuidance_FollowsFourTierFallbackChain()
    {
        var classifier = new DpapiClassifier();
        var manifestWithBoth = BuildManifest(
            manifestGuidance: "Manifest-level guidance text.",
            appGuidance: "App-level guidance text.");

        Assert.Equal("Rule-level guidance text.", classifier.ResolveDpapiGuidance(manifestWithBoth, "sub-app", "Rule-level guidance text."));
        Assert.Equal("App-level guidance text.", classifier.ResolveDpapiGuidance(manifestWithBoth, "sub-app", null));
        Assert.Equal("Manifest-level guidance text.", classifier.ResolveDpapiGuidance(manifestWithBoth, "other-app", null));

        var manifestNone = BuildManifest(manifestGuidance: null, appGuidance: null);
        Assert.Equal(DpapiClassifier.DefaultDpapiGuidance, classifier.ResolveDpapiGuidance(manifestNone, "sub-app", null));
    }

    [Fact]
    public void BuildNoticesAndSummary_AggregatesOnlyExistingItemsAccurately()
    {
        var classifier = new DpapiClassifier();
        ScannedItem[] items =
        [
            new("m:p1", "m", null, "p1", ScannedItemKind.File, @"C:\a.json", DataClassification.Portable, 100, true, false, false, ManifestBackupAction.Include, ManifestMigrateAction.Copy, "preserveClean"),
            new("m:p2", "m", null, "p2", ScannedItemKind.File, @"C:\missing.json", DataClassification.Portable, 999, false, false, false, ManifestBackupAction.Include, ManifestMigrateAction.Copy, "preserveClean"),
            new("m:d1", "m", "app1", "d1", ScannedItemKind.File, @"C:\cookies", DataClassification.Dpapi, 250, true, true, false, ManifestBackupAction.Exclude, ManifestMigrateAction.SkipDpapiWithGuidance, "delete", "Use browser sync."),
            new("m:d2", "m", "app1", "d2", ScannedItemKind.File, @"C:\missing-cookies", DataClassification.Dpapi, 500, false, true, false, ManifestBackupAction.Exclude, ManifestMigrateAction.SkipDpapiWithGuidance, "delete", "Use browser sync."),
            new("m:s1", "m", "app1", "s1", ScannedItemKind.Directory, @"C:\history", DataClassification.Personal, 400, true, true, false, ManifestBackupAction.Include, ManifestMigrateAction.Copy, "delete")
        ];

        var notices = classifier.BuildNotices(items);
        var summary = classifier.BuildClassificationSummary(items);

        Assert.Single(notices);
        Assert.Equal("m:d1", notices[0].ItemId);
        Assert.Contains("machine-bound-dpapi", notices[0].Reason, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("Use browser sync.", notices[0].RecommendedAction);

        Assert.Equal(1, summary.PortableCount);
        Assert.Equal(100, summary.PortableBytes);
        Assert.Equal(1, summary.DpapiCount);
        Assert.Equal(250, summary.DpapiBytes);
        Assert.Equal(1, summary.PersonalCount);
        Assert.Equal(400, summary.PersonalBytes);
    }

    [Fact]
    public void ClassifyRegistryRule_DefenseInDepth_RejectsUnsafeDefaultHiveInjection()
    {
        var classifier = new DpapiClassifier();
        var manifest = BuildManifest(rootClassification: DataClassification.Portable);

        var hklmInherit = new ManifestRegistryRule(
            id: "hklm-inherit",
            hive: RegistryHive.Hklm,
            subKey: @"SOFTWARE\Test",
            inheritToDefaultUser: true,
            classification: DataClassification.Portable);

        var hklmEx = Assert.Throws<WinShiftException>(() => classifier.ClassifyRegistryRule(manifest, hklmInherit));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, hklmEx.ExitCode);

        var personalInherit = new ManifestRegistryRule(
            id: "personal-inherit",
            hive: RegistryHive.Hkcu,
            subKey: @"Software\Test",
            inheritToDefaultUser: true,
            classification: DataClassification.Personal);

        var persEx = Assert.Throws<WinShiftException>(() => classifier.ClassifyRegistryRule(manifest, personalInherit));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, persEx.ExitCode);
    }

    [Fact]
    public void ClassifyPathAndRegistryRules_DerivesDefaultSanitizeActionsWhenOmitted()
    {
        var classifier = new DpapiClassifier();

        var keepCleanManifest = BuildManifest(rootClassification: DataClassification.Portable);
        var keepIntactManifest = keepCleanManifest with
        {
            SanitizeRules = new ManifestSanitizeRules(ResalePolicyChoice.KeepIntact, allowKeepIntactWithoutWarning: true, notes: "Clean")
        };
        var uninstallManifest = keepCleanManifest with
        {
            SanitizeRules = new ManifestSanitizeRules(ResalePolicyChoice.UninstallCompletely)
        };

        // Path defaults
        Assert.Equal("delete", classifier.ClassifyPathRule(keepCleanManifest, new ManifestPathRule("p1", @"C:\a", ManifestPathKind.File, classification: DataClassification.Personal)).SanitizeAction);
        Assert.Equal("scrubPersonalPaths", classifier.ClassifyPathRule(keepCleanManifest, new ManifestPathRule("p2", @"C:\a", ManifestPathKind.File, personalPathSanitize: true)).SanitizeAction);
        Assert.Equal("preserveClean", classifier.ClassifyPathRule(keepCleanManifest, new ManifestPathRule("p3", @"C:\a", ManifestPathKind.File)).SanitizeAction);
        Assert.Equal("preserveIntact", classifier.ClassifyPathRule(keepIntactManifest, new ManifestPathRule("p4", @"C:\a", ManifestPathKind.File)).SanitizeAction);
        Assert.Equal("delete", classifier.ClassifyPathRule(uninstallManifest, new ManifestPathRule("p5", @"C:\a", ManifestPathKind.File)).SanitizeAction);

        // Registry defaults
        Assert.Equal("injectToDefaultHive", classifier.ClassifyRegistryRule(keepCleanManifest, new ManifestRegistryRule("r1", RegistryHive.Hkcu, @"Software\A", inheritToDefaultUser: true)).SanitizeAction);
        Assert.Equal("delete", classifier.ClassifyRegistryRule(keepCleanManifest, new ManifestRegistryRule("r2", RegistryHive.Hkcu, @"Software\A", classification: DataClassification.Personal)).SanitizeAction);
        Assert.Equal("scrubPersonalPaths", classifier.ClassifyRegistryRule(keepCleanManifest, new ManifestRegistryRule("r3", RegistryHive.Hklm, @"SOFTWARE\A", personalPathSanitize: true)).SanitizeAction);
        Assert.Equal("preserveClean", classifier.ClassifyRegistryRule(keepCleanManifest, new ManifestRegistryRule("r4", RegistryHive.Hklm, @"SOFTWARE\A")).SanitizeAction);
        Assert.Equal("preserveIntact", classifier.ClassifyRegistryRule(keepIntactManifest, new ManifestRegistryRule("r5", RegistryHive.Hklm, @"SOFTWARE\A")).SanitizeAction);
        Assert.Equal("delete", classifier.ClassifyRegistryRule(uninstallManifest, new ManifestRegistryRule("r6", RegistryHive.Hklm, @"SOFTWARE\A")).SanitizeAction);
    }
}
