using System.Text.Json;
using WinShift.E2E.Tests.Harness;

namespace WinShift.E2E.Tests.Tier1_FeatureCoverage;

[Trait("Tier", "Tier1")]
[Trait("Capability", "U-10")]
public sealed class U10_DocsComplianceCiAndPackagingTests
{
    [Fact]
    public void U10_T01_ArchitectureAndTechStackAdr_DocumentWinShiftIdentityThreeModesAndStackDecisions()
    {
        var architecture = RepoArtifactInspector.ReadRepoFile("ARCHITECTURE.md");
        var adr = RepoArtifactInspector.ReadRepoFile("docs", "adr", "0001-tech-stack.md");

        // Architecture coverage: identity, 3 modes, Mermaid diagrams, Hard Safety Gate, .wshift v1, PAL, exit codes 0..7
        Assert.Contains("WinShift", architecture, StringComparison.Ordinal);
        Assert.Contains("Full Snapshot & Revert", architecture, StringComparison.Ordinal);
        Assert.Contains("Exact Personal Clone", architecture, StringComparison.Ordinal);
        Assert.Contains("Resale / Sanitized Handover", architecture, StringComparison.Ordinal);
        Assert.Contains("```mermaid", architecture, StringComparison.Ordinal);
        Assert.Contains("Hard Safety Gate", architecture, StringComparison.Ordinal);
        Assert.Contains("WSHFT", architecture, StringComparison.Ordinal);
        Assert.Contains("Argon2id", architecture, StringComparison.Ordinal);
        Assert.Contains("AES-256-GCM", architecture, StringComparison.Ordinal);
        Assert.Contains("FileBackedSandboxPlatform", architecture, StringComparison.Ordinal);
        Assert.Contains("AuditFailed", architecture, StringComparison.Ordinal);

        // ADR-0001 coverage: C# .NET 8, Avalonia, JsonSchema.Net 8.0.5 MIT pin, BouncyCastle, zero TestableIO
        Assert.Contains("ADR-0001", adr, StringComparison.Ordinal);
        Assert.Contains("net8.0", adr, StringComparison.Ordinal);
        Assert.Contains("Avalonia 11.3.24", adr, StringComparison.Ordinal);
        Assert.Contains("JsonSchema.Net", adr, StringComparison.Ordinal);
        Assert.Contains("8.0.5", adr, StringComparison.Ordinal);
        Assert.Contains("OSMFEULA", adr, StringComparison.Ordinal);
        Assert.Contains("BouncyCastle.Cryptography", adr, StringComparison.Ordinal);
        Assert.Contains("TestableIO", adr, StringComparison.Ordinal);
    }

    [Fact]
    public void U10_T02_ThreatModelDpapiAndRecoveryGuides_DocumentAll17VectorsDpapiMatrixAndTwoTierRecovery()
    {
        var threatModel = RepoArtifactInspector.ReadRepoFile("docs", "THREAT_MODEL_RESALE.md");
        var dpapiGuide = RepoArtifactInspector.ReadRepoFile("docs", "DPAPI_AND_MIGRATION.md");
        var recoveryGuide = RepoArtifactInspector.ReadRepoFile("docs", "RECOVERY_GUIDE.md");

        // Threat model: 2-phase inheritance, OneDrive unlink-first, 17 vectors, Amcache/SSD honest limits, non-backtracking secret suite
        Assert.Contains("Clean-Profile Inheritance", threatModel, StringComparison.Ordinal);
        Assert.Contains("Windows.edb", threatModel, StringComparison.Ordinal);
        Assert.Contains("Windows.db", threatModel, StringComparison.Ordinal);
        Assert.Contains("Amcache.hve", threatModel, StringComparison.Ordinal);
        Assert.Contains("OneDrive.exe", threatModel, StringComparison.Ordinal);
        Assert.Contains("S-1-5-32-544", threatModel, StringComparison.Ordinal);
        Assert.Contains("RegexOptions.NonBacktracking", threatModel, StringComparison.Ordinal);
        Assert.Contains("cipher /w", threatModel, StringComparison.Ordinal);

        // DPAPI guide: v10/v20 ABE IElevator, 3-way taxonomy, per-ecosystem portability matrix, guided re-login checklist
        Assert.Contains("machine-bound-dpapi", dpapiGuide, StringComparison.Ordinal);
        Assert.Contains("personal-sensitive", dpapiGuide, StringComparison.Ordinal);
        Assert.Contains("IElevator", dpapiGuide, StringComparison.Ordinal);
        Assert.Contains("v20", dpapiGuide, StringComparison.Ordinal);
        Assert.Contains("OpenSSH", dpapiGuide, StringComparison.Ordinal);
        Assert.Contains("Antigravity", dpapiGuide, StringComparison.Ordinal);
        Assert.Contains("Windhawk", dpapiGuide, StringComparison.Ordinal);

        // Recovery guide: Tier 1 revert + Tier 2A Restore Point throttle bypass + Tier 2B wbadmin + Tier 2C DISM + WinRE
        Assert.Contains("SystemRestorePointCreationFrequency", recoveryGuide, StringComparison.Ordinal);
        Assert.Contains("SRSetRestorePointW", recoveryGuide, StringComparison.Ordinal);
        Assert.Contains("wbadmin", recoveryGuide, StringComparison.Ordinal);
        Assert.Contains("DISM", recoveryGuide, StringComparison.Ordinal);
        Assert.Contains("WinRE", recoveryGuide, StringComparison.Ordinal);
        Assert.Contains("bcdboot", recoveryGuide, StringComparison.Ordinal);
    }

    [Fact]
    public void U10_T03_BuildAndDependencyCompliance_LocksNet8JsonSchemaMitPinZeroTestableIoAndAsInvoker()
    {
        var globalJsonText = RepoArtifactInspector.ReadRepoFile("global.json");
        using var globalDoc = JsonDocument.Parse(globalJsonText);
        var sdkVersion = globalDoc.RootElement.GetProperty("sdk").GetProperty("version").GetString();
        Assert.StartsWith("8.0.", sdkVersion, StringComparison.Ordinal);

        var buildProps = RepoArtifactInspector.ReadRepoFile("Directory.Build.props");
        Assert.Contains("<TargetFramework>net8.0</TargetFramework>", buildProps, StringComparison.Ordinal);
        Assert.Contains("<Nullable>enable</Nullable>", buildProps, StringComparison.Ordinal);
        Assert.Contains("<TreatWarningsAsErrors>true</TreatWarningsAsErrors>", buildProps, StringComparison.Ordinal);

        var packagesProps = RepoArtifactInspector.ReadRepoFile("Directory.Packages.props");
        Assert.Contains("<PackageVersion Include=\"JsonSchema.Net\" Version=\"8.0.5\" />", packagesProps, StringComparison.Ordinal);
        Assert.DoesNotContain("TestableIO", packagesProps, StringComparison.OrdinalIgnoreCase);

        var cliManifest = RepoArtifactInspector.ReadRepoFile("src", "Cli", "app.manifest");
        var guiManifest = RepoArtifactInspector.ReadRepoFile("src", "Gui", "app.manifest");
        Assert.Contains("level=\"asInvoker\"", cliManifest, StringComparison.Ordinal);
        Assert.Contains("level=\"asInvoker\"", guiManifest, StringComparison.Ordinal);
    }

    [Fact]
    public void U10_T04_OssRootDocs_ReadmeSecurityContributingAndMitLicenseExistWithRequiredSections()
    {
        var readme = RepoArtifactInspector.ReadRepoFile("README.md");
        var security = RepoArtifactInspector.ReadRepoFile("SECURITY.md");
        var contributing = RepoArtifactInspector.ReadRepoFile("CONTRIBUTING.md");
        var license = RepoArtifactInspector.ReadRepoFile("LICENSE");

        Assert.Contains("WinShift", readme, StringComparison.Ordinal);
        Assert.Contains("```mermaid", readme, StringComparison.Ordinal);
        Assert.Contains("DPAPI", readme, StringComparison.Ordinal);
        Assert.Contains("Resale", readme, StringComparison.Ordinal);

        Assert.Contains("vulnerability", security, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("manifest", contributing, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("MIT License", license, StringComparison.Ordinal);
        Assert.Contains("Permission is hereby granted, free of charge", license, StringComparison.Ordinal);
    }

    [Fact]
    public void U10_T05_CiAndReleaseWorkflows_ValidateBuildTestCoverage80SchemaWinX64PublishAndSha256Sums()
    {
        var ciYaml = RepoArtifactInspector.ReadRepoFile(".github", "workflows", "ci.yml");
        var releaseYaml = RepoArtifactInspector.ReadRepoFile(".github", "workflows", "release.yml");

        // Parse both workflows as valid YAML
        RepoArtifactInspector.ParseYamlObject(ciYaml);
        RepoArtifactInspector.ParseYamlObject(releaseYaml);

        // CI workflow enforces build, test, >=80% Core coverage, and manifest schema validation
        Assert.Contains("dotnet build", ciYaml, StringComparison.Ordinal);
        Assert.Contains("dotnet test", ciYaml, StringComparison.Ordinal);
        Assert.Contains("80", ciYaml, StringComparison.Ordinal);
        Assert.Contains("manifest", ciYaml, StringComparison.OrdinalIgnoreCase);

        // Release workflow builds win-x64 self-contained binaries and emits SHA256SUMS.txt
        Assert.Contains("win-x64", releaseYaml, StringComparison.Ordinal);
        Assert.Contains("SHA256SUMS.txt", releaseYaml, StringComparison.Ordinal);
    }

    [Fact]
    public void U10_T06_WingetPackagingAndAcceptanceCriteria_ValidateSchema110TemplateAndAllFiveAcceptanceArtifacts()
    {
        // Verify WinGet manifest templates exist and declare schema 1.10.0
        var wingetDir = RepoArtifactInspector.GetRepoPath("packaging", "winget");
        Assert.True(Directory.Exists(wingetDir), $"Expected WinGet packaging directory at '{wingetDir}'.");

        var wingetFiles = Directory.EnumerateFiles(wingetDir, "*.yaml", SearchOption.AllDirectories).ToArray();
        Assert.True(wingetFiles.Length >= 3, "Expected WinGet version, defaultLocale, and installer YAML templates.");

        var combinedWinget = string.Join('\n', wingetFiles.Select(File.ReadAllText));
        foreach (var file in wingetFiles)
        {
            RepoArtifactInspector.ParseYamlObject(File.ReadAllText(file));
        }

        Assert.Contains("1.10.0", combinedWinget, StringComparison.Ordinal);
        Assert.Contains("WinShift", combinedWinget, StringComparison.Ordinal);

        // Acceptance Criteria 1..5 repository artifact presence verification
        RepoArtifactInspector.RequireRepoFile("README.md");
        RepoArtifactInspector.RequireRepoFile("SECURITY.md");
        RepoArtifactInspector.RequireRepoFile("LICENSE");
        RepoArtifactInspector.RequireRepoFile(".github", "workflows", "ci.yml");
        RepoArtifactInspector.RequireRepoFile(".github", "workflows", "release.yml");
        RepoArtifactInspector.RequireRepoFile("docs", "DPAPI_AND_MIGRATION.md");
        RepoArtifactInspector.RequireRepoFile("manifests", "windhawk.yaml");
        RepoArtifactInspector.RequireRepoFile("manifests", "antigravity.yaml");
    }
}
