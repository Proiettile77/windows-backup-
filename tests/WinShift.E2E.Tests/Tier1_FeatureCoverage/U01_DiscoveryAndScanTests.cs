using System.Text.Json;
using WinShift.Core.Abstractions.Models;
using WinShift.E2E.Tests.Harness;

namespace WinShift.E2E.Tests.Tier1_FeatureCoverage;

[Trait("Tier", "Tier1")]
[Trait("Capability", "U-01")]
public sealed class U01_DiscoveryAndScanTests
{
    [Fact]
    public async Task U01_T01_ScanJson_ReturnsCompleteScanResultAndDetectsAllSixEcosystems()
    {
        using var workspace = new E2ESandboxWorkspace("u01-t01");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: false)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var result = await WinShiftCliRunner.RunAsync(
            ["scan", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory);

        result.AssertExitCode(WinShiftExitCode.Success, "U01_T01 scan --json");
        using var doc = result.RequireJsonDocument("U01_T01 scan --json");
        var root = doc.RootElement;

        Assert.Equal("WINSHIFT-WORKSTATION-A", CliInvocationResult.RequireNonEmptyStringProperty(root, "machineName", "U01_T01"));
        Assert.Equal(SandboxFixtureBuilder.DefaultSellerUsername, CliInvocationResult.RequireNonEmptyStringProperty(root, "currentUser", "U01_T01"));

        var detectedIds = CliInvocationResult.RequireProperty(root, "detectedManifestIds", "U01_T01")
            .EnumerateArray()
            .Select(e => e.GetString() ?? string.Empty)
            .ToArray();

        Assert.Contains("windows-tweaks", detectedIds);
        Assert.Contains("windhawk", detectedIds);
        Assert.Contains("antigravity", detectedIds);
        Assert.Contains("browsers", detectedIds);
        Assert.Contains("gaming-comms", detectedIds);
        Assert.Contains("dev-tools", detectedIds);

        var items = CliInvocationResult.RequireProperty(root, "items", "U01_T01");
        Assert.Equal(JsonValueKind.Array, items.ValueKind);
        Assert.True(items.GetArrayLength() > 0, "Expected scan to discover manifest-driven items.");
    }

    [Fact]
    public async Task U01_T02_Scan_DiscoversAppsAcrossAllFourSources_WinGetRegistryStoreAndPortable()
    {
        using var workspace = new E2ESandboxWorkspace("u01-t02");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: false)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var result = await WinShiftCliRunner.RunAsync(
            ["scan", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory);

        result.AssertExitCode(WinShiftExitCode.Success, "U01_T02 scan apps");
        using var doc = result.RequireJsonDocument("U01_T02 scan apps");
        var apps = CliInvocationResult.RequireProperty(doc.RootElement, "detectedApps", "U01_T02")
            .EnumerateArray()
            .ToArray();

        Assert.NotEmpty(apps);

        var sources = apps
            .Select(a => CliInvocationResult.RequireNonEmptyStringProperty(a, "source", "U01_T02 app.source"))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        Assert.Contains("WinGet", sources);
        Assert.True(
            sources.Contains("RegistryUninstall64") || sources.Contains("RegistryUninstall32"),
            "Expected Registry Uninstall app source in scan results.");
        Assert.Contains("MicrosoftStore", sources);
        Assert.Contains("Portable", sources);
    }

    [Fact]
    public async Task U01_T03_Scan_PopulatesThreeWayClassificationSummary_PortableDpapiPersonal()
    {
        using var workspace = new E2ESandboxWorkspace("u01-t03");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: false)
            .Build();

        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");
        var result = await WinShiftCliRunner.RunAsync(
            ["scan", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory);

        result.AssertExitCode(WinShiftExitCode.Success, "U01_T03 scan summary");
        using var doc = result.RequireJsonDocument("U01_T03 scan summary");
        var summary = CliInvocationResult.RequireProperty(doc.RootElement, "summary", "U01_T03");

        Assert.True(CliInvocationResult.RequireProperty(summary, "portableCount", "U01_T03").GetInt32() > 0, "Expected portable items.");
        Assert.True(CliInvocationResult.RequireProperty(summary, "dpapiCount", "U01_T03").GetInt32() > 0, "Expected machine-bound DPAPI items.");
        Assert.True(CliInvocationResult.RequireProperty(summary, "personalCount", "U01_T03").GetInt32() > 0, "Expected personal-sensitive items.");

        var dpapiNotices = CliInvocationResult.RequireProperty(doc.RootElement, "dpapiNotices", "U01_T03");
        Assert.Equal(JsonValueKind.Array, dpapiNotices.ValueKind);
        Assert.True(dpapiNotices.GetArrayLength() > 0, "Expected honest DPAPI guidance notices in scan output.");
    }

    [Fact]
    public async Task U01_T04_Scan_RunsUnprivilegedWithoutUacAndMutatesZeroSandboxFiles()
    {
        using var workspace = new E2ESandboxWorkspace("u01-t04");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: false)
            .Build();

        var hashBefore = workspace.ComputeSandboxSnapshotHash();
        var manifestsDir = RepoArtifactInspector.GetRepoPath("manifests");

        var result = await WinShiftCliRunner.RunAsync(
            ["scan", "--manifests-dir", manifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory);

        result.AssertExitCode(WinShiftExitCode.Success, "U01_T04 unprivileged scan");
        using var doc = result.RequireJsonDocument("U01_T04 unprivileged scan");
        Assert.False(CliInvocationResult.RequireProperty(doc.RootElement, "isElevated", "U01_T04").GetBoolean());

        var hashAfter = workspace.ComputeSandboxSnapshotHash();
        Assert.Equal(hashBefore, hashAfter);
    }

    [Fact]
    public async Task U01_T05_SandboxRoot_IsolatesFromHostOsAndRejectsInvalidArgumentsWithExitCode2()
    {
        using var workspace = new E2ESandboxWorkspace("u01-t05");
        new SandboxFixtureBuilder(workspace)
            .WithSellerUser("IsolatedUser", "S-1-5-21-1111-2222-3333-1010")
            .WithMachine("SANDBOX-ISO-HOST")
            .Build();

        // 1. Valid custom manifest scan inside sandbox MUST report sandbox identity, NOT host OS identity
        var isoManifestDir = Path.Combine(workspace.HostArtifactsRoot, "iso-manifests");
        Directory.CreateDirectory(isoManifestDir);
        workspace.WriteHostFile(
            Path.Combine("iso-manifests", "iso-probe.yaml"),
            """
            schemaVersion: "1.0"
            id: iso-probe
            name: Isolation Probe
            description: Minimal manifest verifying sandbox identity isolation.
            category: custom
            detect:
              alwaysPresent: true
            classification: portable
            paths: []
            registryKeys: []
            backupRules:
              includeInSnapshot: true
              includeInPersonalClone: true
              encryptRequired: true
            migrateRules:
              autoRestore: true
            sanitizeRules:
              defaultResaleAction: KeepClean
            """);

        var isoResult = await WinShiftCliRunner.RunAsync(
            ["scan", "--manifests-dir", isoManifestDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory);
        isoResult.AssertExitCode(WinShiftExitCode.Success, "U01_T05 isolated sandbox scan");
        using var isoDoc = isoResult.RequireJsonDocument("U01_T05 isolated sandbox scan");
        Assert.Equal("SANDBOX-ISO-HOST", CliInvocationResult.RequireNonEmptyStringProperty(isoDoc.RootElement, "machineName", "U01_T05"));
        Assert.Equal("IsolatedUser", CliInvocationResult.RequireNonEmptyStringProperty(isoDoc.RootElement, "currentUser", "U01_T05"));

        // 2. Non-existent --manifests-dir MUST fail deterministically with Exit 2 + JSON error envelope
        var missingManifestsDir = Path.Combine(workspace.HostArtifactsRoot, "does-not-exist-manifests");
        var badDirResult = await WinShiftCliRunner.RunAsync(
            ["scan", "--manifests-dir", missingManifestsDir, "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory);

        badDirResult.AssertExitCode(WinShiftExitCode.InvalidArgumentsOrSchema, "U01_T05 missing --manifests-dir");
        using var errDoc = badDirResult.RequireJsonDocument("U01_T05 error envelope");
        Assert.Equal(2, CliInvocationResult.RequireProperty(errDoc.RootElement, "exitCode", "U01_T05").GetInt32());
    }

    [Fact]
    public async Task U01_T06_Cli_RejectsUnknownSubcommandOrInvalidOptionWithDeterministicExitCode2AndJsonError()
    {
        using var workspace = new E2ESandboxWorkspace("u01-t06");

        var unknownCmd = await WinShiftCliRunner.RunAsync(
            ["nonexistent-subcommand", "--json"],
            workspace.WorkingDirectory);
        unknownCmd.AssertExitCode(WinShiftExitCode.InvalidArgumentsOrSchema, "U01_T06 unknown subcommand");
        using var cmdErrDoc = unknownCmd.RequireJsonDocument("U01_T06 unknown subcommand error JSON");
        Assert.Equal(2, CliInvocationResult.RequireProperty(cmdErrDoc.RootElement, "exitCode", "U01_T06").GetInt32());

        var unknownFlag = await WinShiftCliRunner.RunAsync(
            ["scan", "--force-bypass-all", "--sandbox-root", workspace.SandboxRoot, "--json"],
            workspace.WorkingDirectory);
        unknownFlag.AssertExitCode(WinShiftExitCode.InvalidArgumentsOrSchema, "U01_T06 unknown flag");
        using var flagErrDoc = unknownFlag.RequireJsonDocument("U01_T06 unknown flag error JSON");
        Assert.Equal(2, CliInvocationResult.RequireProperty(flagErrDoc.RootElement, "exitCode", "U01_T06").GetInt32());
    }
}
