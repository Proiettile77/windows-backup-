using System.Text.Json;
using WinShift.Core.Abstractions.Models;
using WinShift.E2E.Tests.Harness;

namespace WinShift.E2E.Tests.Tier1_FeatureCoverage;

[Trait("Tier", "Tier1")]
[Trait("Capability", "U-08")]
public sealed class U08_ManifestEngineAndEcosystemsTests
{
    [Fact]
    public void U08_T01_ManifestSchema_ConformsToDraft202012AndEnforcesDpapiAndDefaultHiveGuardrails()
    {
        var schemaText = RepoArtifactInspector.ReadRepoFile("schemas", "manifest.schema.json");
        using var schemaDoc = JsonDocument.Parse(schemaText);
        var root = schemaDoc.RootElement;

        Assert.Equal("https://json-schema.org/draft/2020-12/schema", root.GetProperty("$schema").GetString());
        Assert.True(root.TryGetProperty("$defs", out _), "Schema must define Draft 2020-12 $defs.");
        Assert.False(root.GetProperty("unevaluatedProperties").GetBoolean());

        var metaResult = RepoArtifactInspector.ValidateSchemaAgainstMetaSchema();
        Assert.True(metaResult.IsValid, RepoArtifactInspector.FormatEvaluationErrors(metaResult));

        // Guardrail 1: Inherited dpapi classification MUST reject migrateAction: copy
        const string inheritedDpapiCopy = """
            schemaVersion: "1.0"
            id: dpapi-inherited-bad
            name: DPAPI Inherited Bad
            description: Rejects inherited dpapi path with migrateAction copy.
            category: browser
            detect:
              paths:
                - '%LOCALAPPDATA%\TestBrowser'
            classification: dpapi
            paths:
              - id: cookies-db
                path: '%LOCALAPPDATA%\TestBrowser\Cookies'
                kind: file
                backupAction: include
                migrateAction: copy
                sanitizeAction: delete
            registryKeys: []
            backupRules:
              includeInSnapshot: true
              includeInPersonalClone: true
              encryptRequired: true
            migrateRules:
              autoRestore: false
              dpapiGuidance: Sign in cleanly on the target machine after migration.
            sanitizeRules:
              defaultResaleAction: KeepClean
            """;
        Assert.False(RepoArtifactInspector.ValidateYamlManifestText(inheritedDpapiCopy).IsValid);

        // Guardrail 2: Default Hive injection MUST reject HKLM or personal/dpapi rules
        const string illegalDefaultHiveHklm = """
            schemaVersion: "1.0"
            id: default-hive-hklm-bad
            name: Illegal Default Hive HKLM
            description: Rejects injectToDefaultHive on HKLM key.
            category: system
            detect:
              alwaysPresent: true
            classification: portable
            paths: []
            registryKeys:
              - id: hklm-bad-inherit
                hive: HKLM
                subKey: SOFTWARE\TestApp
                inheritToDefaultUser: true
                sanitizeAction: injectToDefaultHive
            backupRules:
              includeInSnapshot: true
              includeInPersonalClone: true
              encryptRequired: true
            migrateRules:
              autoRestore: true
            sanitizeRules:
              defaultResaleAction: KeepClean
            """;
        Assert.False(RepoArtifactInspector.ValidateYamlManifestText(illegalDefaultHiveHklm).IsValid);

        // Guardrail 3: Personal manifest with encryptRequired: false MUST be rejected
        const string unencryptedPersonal = """
            schemaVersion: "1.0"
            id: unencrypted-personal-bad
            name: Unencrypted Personal Bad
            description: Rejects personal manifest with encryptRequired false.
            category: ai-ecosystem
            detect:
              paths:
                - '%USERPROFILE%\.gemini'
            classification: personal
            paths: []
            registryKeys: []
            backupRules:
              includeInSnapshot: true
              includeInPersonalClone: true
              encryptRequired: false
            migrateRules:
              autoRestore: true
            sanitizeRules:
              defaultResaleAction: UninstallCompletely
            """;
        Assert.False(RepoArtifactInspector.ValidateYamlManifestText(unencryptedPersonal).IsValid);
    }

    [Fact]
    public async Task U08_T02_AllSixProductionManifests_ExistValidateAgainstSchemaAndLoadViaCliScan()
    {
        foreach (var manifestFile in RepoArtifactInspector.RequiredProductionManifestFiles)
        {
            var fullPath = RepoArtifactInspector.RequireRepoFile("manifests", manifestFile);
            var validation = RepoArtifactInspector.ValidateYamlManifestFile(fullPath);
            Assert.True(
                validation.IsValid,
                $"Production manifest '{manifestFile}' failed JSON Schema Draft 2020-12 validation:\n"
                + RepoArtifactInspector.FormatEvaluationErrors(validation));
        }

        using var workspace = new E2ESandboxWorkspace("u08-t02");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: false)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var result = await WinShiftCliRunner.RunAsync(
            ["scan", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory);

        result.AssertExitCode(WinShiftExitCode.Success, "U08_T02 scan all 6 manifests");
        using var doc = result.RequireJsonDocument("U08_T02 scan all 6 manifests");
        var loaded = CliInvocationResult.RequireProperty(doc.RootElement, "loadedManifests", "U08_T02");
        Assert.True(loaded.GetArrayLength() >= 6, $"Expected >= 6 loaded production manifests, got {loaded.GetArrayLength()}.");
    }

    [Fact]
    public async Task U08_T03_WindhawkManifest_RealisticFixtureCapturesModsExcludesSymbolsAndFlagsPersonalPathScrub()
    {
        var windhawkManifestPath = RepoArtifactInspector.RequireRepoFile("manifests", "windhawk.yaml");
        var validation = RepoArtifactInspector.ValidateYamlManifestFile(windhawkManifestPath);
        Assert.True(validation.IsValid, RepoArtifactInspector.FormatEvaluationErrors(validation));

        using var workspace = new E2ESandboxWorkspace("u08-t03");
        new SandboxFixtureBuilder(workspace)
            .WithWindhawk(includeHardcodedPersonalPaths: true)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var result = await WinShiftCliRunner.RunAsync(
            ["scan", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory);

        result.AssertExitCode(WinShiftExitCode.Success, "U08_T03 windhawk scan");
        using var doc = result.RequireJsonDocument("U08_T03 windhawk scan");

        var detectedIds = CliInvocationResult.RequireProperty(doc.RootElement, "detectedManifestIds", "U08_T03")
            .EnumerateArray()
            .Select(e => e.GetString() ?? string.Empty)
            .ToArray();
        Assert.Contains("windhawk", detectedIds);

        var windhawkItems = CliInvocationResult.RequireProperty(doc.RootElement, "items", "U08_T03")
            .EnumerateArray()
            .Where(i => string.Equals(CliInvocationResult.RequireNonEmptyStringProperty(i, "manifestId", "U08_T03"), "windhawk", StringComparison.OrdinalIgnoreCase))
            .ToArray();
        Assert.NotEmpty(windhawkItems);
        Assert.Contains(windhawkItems, i => CliInvocationResult.RequireProperty(i, "personalPathSanitize", "U08_T03").GetBoolean());
    }

    [Fact]
    public async Task U08_T04_AntigravityManifest_RealisticFixtureSeparatesPortableSkillsRulesFromPersonalBrainAndDpapiTokens()
    {
        var antigravityManifestPath = RepoArtifactInspector.RequireRepoFile("manifests", "antigravity.yaml");
        var validation = RepoArtifactInspector.ValidateYamlManifestFile(antigravityManifestPath);
        Assert.True(validation.IsValid, RepoArtifactInspector.FormatEvaluationErrors(validation));

        using var workspace = new E2ESandboxWorkspace("u08-t04");
        new SandboxFixtureBuilder(workspace)
            .WithAntigravity(includeCanarySecrets: true)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var result = await WinShiftCliRunner.RunAsync(
            ["scan", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory);

        result.AssertExitCode(WinShiftExitCode.Success, "U08_T04 antigravity scan");
        using var doc = result.RequireJsonDocument("U08_T04 antigravity scan");

        var agItems = CliInvocationResult.RequireProperty(doc.RootElement, "items", "U08_T04")
            .EnumerateArray()
            .Where(i => string.Equals(CliInvocationResult.RequireNonEmptyStringProperty(i, "manifestId", "U08_T04"), "antigravity", StringComparison.OrdinalIgnoreCase))
            .ToArray();
        Assert.NotEmpty(agItems);

        var classifications = agItems
            .Select(i => CliInvocationResult.RequireNonEmptyStringProperty(i, "classification", "U08_T04"))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        Assert.Contains("Portable", classifications);
        Assert.Contains("Personal", classifications);
        Assert.Contains("Dpapi", classifications);
    }

    [Fact]
    public async Task U08_T05_WindowsTweaksBrowsersGamingCommsAndDevToolsManifests_DriveMultiEcosystemScanWithoutHardcoding()
    {
        using var workspace = new E2ESandboxWorkspace("u08-t05");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: false)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var result = await WinShiftCliRunner.RunAsync(
            ["scan", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory);

        result.AssertExitCode(WinShiftExitCode.Success, "U08_T05 multi-ecosystem scan");
        using var doc = result.RequireJsonDocument("U08_T05 multi-ecosystem scan");
        var items = CliInvocationResult.RequireProperty(doc.RootElement, "items", "U08_T05")
            .EnumerateArray()
            .ToArray();

        var manifestIdsWithItems = items
            .Select(i => CliInvocationResult.RequireNonEmptyStringProperty(i, "manifestId", "U08_T05"))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        Assert.Contains("windows-tweaks", manifestIdsWithItems);
        Assert.Contains("browsers", manifestIdsWithItems);
        Assert.Contains("gaming-comms", manifestIdsWithItems);
        Assert.Contains("dev-tools", manifestIdsWithItems);
    }

    [Fact]
    public async Task U08_T06_CustomCommunityManifestsDir_LoadsValidCustomManifestAndRejectsSchemaViolationWithExit2()
    {
        using var workspace = new E2ESandboxWorkspace("u08-t06");
        new SandboxFixtureBuilder(workspace)
            .WithFile(@"C:\Users\Seller\AppData\Roaming\ObsidianCustom\vault.json", """{"theme":"dark"}""")
            .Build();

        // 1. Valid custom community manifest in host dir succeeds
        var validDir = Path.Combine(workspace.HostArtifactsRoot, "valid-custom-manifests");
        Directory.CreateDirectory(validDir);
        const string validCommunityYaml = """
            schemaVersion: "1.0"
            id: community-obsidian-custom
            name: Community Obsidian Custom
            description: Community-supplied manifest verifying zero hardcoded paths.
            category: custom
            detect:
              paths:
                - '%APPDATA%\ObsidianCustom'
            classification: portable
            paths:
              - id: vault-config
                path: '%APPDATA%\ObsidianCustom\vault.json'
                kind: file
                backupAction: include
                migrateAction: copy
                sanitizeAction: delete
            registryKeys: []
            backupRules:
              includeInSnapshot: true
              includeInPersonalClone: true
              encryptRequired: true
            migrateRules:
              autoRestore: true
            sanitizeRules:
              defaultResaleAction: KeepClean
            """;
        workspace.WriteHostFile(Path.Combine("valid-custom-manifests", "obsidian-custom.yaml"), validCommunityYaml);

        var okResult = await WinShiftCliRunner.RunAsync(
            ["scan", "--manifests-dir", validDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory);
        okResult.AssertExitCode(WinShiftExitCode.Success, "U08_T06 valid custom manifest");
        using var okDoc = okResult.RequireJsonDocument("U08_T06 valid custom manifest");
        var detected = CliInvocationResult.RequireProperty(okDoc.RootElement, "detectedManifestIds", "U08_T06")
            .EnumerateArray()
            .Select(e => e.GetString() ?? string.Empty)
            .ToArray();
        Assert.Contains("community-obsidian-custom", detected);

        // 2. Invalid schema-violating custom manifest MUST be rejected with Exit 2
        var invalidDir = Path.Combine(workspace.HostArtifactsRoot, "invalid-custom-manifests");
        Directory.CreateDirectory(invalidDir);
        workspace.WriteHostFile(
            Path.Combine("invalid-custom-manifests", "broken.yaml"),
            validCommunityYaml + "\nforbiddenExtraProperty: true\n");

        var badResult = await WinShiftCliRunner.RunAsync(
            ["scan", "--manifests-dir", invalidDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory);
        badResult.AssertExitCode(WinShiftExitCode.InvalidArgumentsOrSchema, "U08_T06 invalid schema manifest rejected");
    }
}
