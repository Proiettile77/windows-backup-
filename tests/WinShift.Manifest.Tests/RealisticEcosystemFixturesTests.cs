using System.Text.RegularExpressions;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Discovery;
using WinShift.Core.Manifests;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Manifest.Tests;

public sealed class RealisticEcosystemFixturesTests
{
    private static readonly string[] RequiredManifestFiles =
    [
        "windows-tweaks.yaml",
        "windhawk.yaml",
        "antigravity.yaml",
        "browsers.yaml",
        "gaming-comms.yaml",
        "dev-tools.yaml"
    ];

    private static string ResolveRepoManifestsDirectory()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "manifests");
            var schemaCandidate = Path.Combine(dir.FullName, "schemas", "manifest.schema.json");
            if (Directory.Exists(candidate) && File.Exists(schemaCandidate))
            {
                return candidate;
            }

            dir = dir.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate repository manifests/ directory.");
    }

    private static async Task SeedProductionManifestsIntoSandboxAsync(InMemoryPlatform platform, string targetDir = @"C:\WinShift\manifests")
    {
        var repoDir = ResolveRepoManifestsDirectory();
        foreach (var fileName in RequiredManifestFiles)
        {
            var fullPath = Path.Combine(repoDir, fileName);
            Assert.True(File.Exists(fullPath), $"Production manifest '{fileName}' must exist at '{fullPath}'.");
            var content = await File.ReadAllTextAsync(fullPath);
            await platform.FileSystem.WriteAllTextAsync($@"{targetDir}\{fileName}", content);
        }
    }

    [Theory]
    [InlineData("windows-tweaks.yaml", "windows-tweaks")]
    [InlineData("windhawk.yaml", "windhawk")]
    [InlineData("antigravity.yaml", "antigravity")]
    [InlineData("browsers.yaml", "browsers")]
    [InlineData("gaming-comms.yaml", "gaming-comms")]
    [InlineData("dev-tools.yaml", "dev-tools")]
    public void ProductionManifest_PassesStrictJsonSchemaAndSemanticAndRegexValidation(string fileName, string expectedId)
    {
        var repoDir = ResolveRepoManifestsDirectory();
        var fullPath = Path.Combine(repoDir, fileName);
        Assert.True(File.Exists(fullPath), $"Missing production manifest: {fullPath}");

        var validator = new ManifestSchemaValidator();
        var result = validator.Validate(File.ReadAllText(fullPath), isYaml: true, sourceFile: fileName);

        Assert.True(result.IsValid, $"{fileName} failed validation: {string.Join("; ", result.Errors.Select(e => $"{e.InstanceLocation} [{e.Keyword}]: {e.Message}"))}");
        Assert.NotNull(result.Manifest);
        Assert.Equal(expectedId, result.Manifest!.Id);

        // Verify all customSecretPatterns compile cleanly under linear-time NonBacktracking regex engine
        if (result.Manifest.AuditRules is not null)
        {
            foreach (var pattern in result.Manifest.AuditRules.CustomSecretPatterns)
            {
                var regex = new Regex(pattern, RegexOptions.NonBacktracking);
                Assert.NotNull(regex);
            }
        }
    }

    [Fact]
    public async Task AllSixProductionManifests_LoadTogetherWithZeroDuplicateIds()
    {
        var platform = new InMemoryPlatform(currentUser: "Seller");
        await SeedProductionManifestsIntoSandboxAsync(platform);

        var loader = new ManifestLoader(platform.FileSystem);
        var loaded = await loader.LoadAllAsync(@"C:\WinShift\manifests");

        Assert.Equal(6, loaded.Count);
        Assert.Equal(6, loaded.Select(m => m.Id).Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }

    [Fact]
    public async Task RealisticWindhawkFixture_ScansPortableModsAndExcludesSymbolCache()
    {
        var platform = new InMemoryPlatform(currentUser: "Seller");
        await SeedProductionManifestsIntoSandboxAsync(platform);

        await platform.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\Engine\Mods\taskbar-styler.dll", new string('A', 400));
        await platform.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\ModsSource\taskbar-styler.wh.cpp", new string('B', 200));
        await platform.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\Engine\ModsWritable\taskbar-styler\config.ini", new string('C', 150));
        await platform.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\Engine\ModsWritable\taskbar-styler\SymbolCache\explorer.pdb", new string('Z', 50_000));
        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Windhawk\Engine\Mods", new RegistryValueData("Enabled", RegistryValueKind.DWord, NumericValue: 1));
        platform.SystemStateProvider.SeedService(new ServiceStateInfo("Windhawk", "Windhawk", ServiceStartupType.Automatic, true, false));

        var engine = new ManifestEngine(platform);
        var scanner = new ScannerService(platform, engine);

        var result = await scanner.ScanAsync(new ScanRequest(manifestsDirectory: @"C:\WinShift\manifests"));

        Assert.Contains("windhawk", result.DetectedManifestIds);
        var modsWritable = result.Items.Single(i => i.ManifestId == "windhawk" && i.RuleId == "mods-writable");
        Assert.True(modsWritable.Exists);
        Assert.Equal(DataClassification.Portable, modsWritable.Classification);
        Assert.Equal(150L, modsWritable.EstimatedBytes); // SymbolCache *.pdb excluded!
        Assert.Contains(result.Items, i => i.ManifestId == "windhawk" && i.Kind == ScannedItemKind.Service && i.Exists);
    }

    [Fact]
    public async Task RealisticAntigravityFixture_SeparatesPortableConfigsPersonalBrainAndDpapiTokens()
    {
        var platform = new InMemoryPlatform(currentUser: "Seller");
        await SeedProductionManifestsIntoSandboxAsync(platform);

        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\.gemini\config\config.json", "{\"theme\":\"dark\"}");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\.gemini\config\skills\my-skill\SKILL.md", "# Skill");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\.gemini\config\rules\safety.md", "# Rule");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\.gemini\config\plugins\github\plugin.json", "{}");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\.gemini\config\mcp_config.json", "{\"mcpServers\":{}}");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\.gemini\antigravity\brain\conv-1\plan.md", "private conversation");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\.gemini\antigravity\conversations\conv-1.json", "{}");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\.gemini\antigravity\mcp_oauth_tokens.json", "dpapi-token");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\AppData\Roaming\Antigravity\Local State", "{\"os_crypt\":{}}");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\AppData\Roaming\Antigravity\User\settings.json", "{}");

        var engine = new ManifestEngine(platform);
        var scanner = new ScannerService(platform, engine);

        var result = await scanner.ScanAsync(new ScanRequest(manifestsDirectory: @"C:\WinShift\manifests"));

        Assert.Contains("antigravity", result.DetectedManifestIds);
        var agManifest = result.LoadedManifests.Single(m => m.Id == "antigravity");
        Assert.True(agManifest.BackupRules.EncryptRequired);
        Assert.False(agManifest.SanitizeRules.AllowKeepIntactWithoutWarning);

        var skills = result.Items.Single(i => i.ManifestId == "antigravity" && i.RuleId == "gemini-skills");
        Assert.True(skills.Exists);
        Assert.Equal(DataClassification.Portable, skills.Classification);
        Assert.Equal(ManifestMigrateAction.Copy, skills.EffectiveMigrateAction);
        Assert.Equal("delete", skills.EffectiveSanitizeAction);

        var brain = result.Items.Single(i => i.ManifestId == "antigravity" && i.RuleId == "antigravity-brain");
        Assert.True(brain.Exists);
        Assert.Equal(DataClassification.Personal, brain.Classification);
        Assert.Equal(ManifestMigrateAction.Copy, brain.EffectiveMigrateAction);
        Assert.Equal("delete", brain.EffectiveSanitizeAction);

        var oauth = result.Items.Single(i => i.ManifestId == "antigravity" && i.RuleId == "mcp-oauth-tokens");
        Assert.True(oauth.Exists);
        Assert.Equal(DataClassification.Dpapi, oauth.Classification);
        Assert.Equal(ManifestMigrateAction.SkipDpapiWithGuidance, oauth.EffectiveMigrateAction);
        Assert.Equal("delete", oauth.EffectiveSanitizeAction);

        Assert.Contains(result.DpapiNotices, n => n.ManifestId == "antigravity" && n.TargetPath.EndsWith("mcp_oauth_tokens.json", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.DpapiNotices, n => n.ManifestId == "antigravity" && n.TargetPath.EndsWith("Local State", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task RealisticFullPowerUserEcosystem_BrowsersGamingDevToolsWindowsTweaks()
    {
        var platform = new InMemoryPlatform(currentUser: "Seller");
        await SeedProductionManifestsIntoSandboxAsync(platform);

        // Browsers: Brave multi-profile
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\AppData\Local\BraveSoftware\Brave-Browser\User Data\Local State", "v20-abe");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Bookmarks", "{}");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\AppData\Local\BraveSoftware\Brave-Browser\User Data\Profile 1\Network\Cookies", "dpapi");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\History", "history");

        // Gaming-Comms: Steam, Epic, Discord, SignalRGB, PhoneBox, LibreHardwareMonitor
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\AppData\Local\Steam\local.vdf", "dpapi-steam");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\AppData\Local\EpicGamesLauncher\Saved\webcache_4430\data", "epic");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\AppData\Roaming\discord\Local State", "dpapi-discord");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\AppData\Roaming\PhoneBox\config.json", "{\"token\":\"abc\"}");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Program Files\LibreHardwareMonitor\LibreHardwareMonitor.config", "<xml/>");
        platform.SystemStateProvider.SeedService(new ServiceStateInfo("SignalRgb.Service", "SignalRGB", ServiceStartupType.Automatic, true, false));
        platform.AppInventoryProvider.SeedApp(new DetectedApp("signalrgb-appx", "SignalRGB", "2.4", "WhirlwindFX", AppInstallSource.MicrosoftStore, PackageFamilyName: "WhirlwindFX.SignalRgb_12345"));

        // Dev-Tools: OpenSSH registry DPAPI, VS Code, PowerShell history, Windows Terminal Store glob
        platform.RegistryService.SetValue(RegistryHive.Hkcu, @"Software\OpenSSH\Agent\Keys", new RegistryValueData("k1", RegistryValueKind.Binary, BinaryValue: new byte[] { 1, 2, 3 }));
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\AppData\Roaming\Code\User\globalStorage\state.vscdb", "dpapi-vscode");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt", "git status");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\AppData\Local\Packages\Microsoft.WindowsTerminal_8wekyb3d8bbwe\LocalState\settings.json", "{}");

        // Windows-Tweaks: HKCU classic context menu + scheduled task (1 Microsoft excluded, 1 custom included)
        platform.RegistryService.SetValue(RegistryHive.Hkcu, @"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32", new RegistryValueData(string.Empty, RegistryValueKind.String, StringValue: string.Empty));
        platform.SystemStateProvider.SeedScheduledTask(new ScheduledTaskInfo(@"\Microsoft\Windows\Update", "Update", "Microsoft", "SYSTEM", true));
        platform.SystemStateProvider.SeedScheduledTask(new ScheduledTaskInfo(@"\CustomVendor\AutoTune", "AutoTune", "Seller", "Seller", true));

        var engine = new ManifestEngine(platform);
        var scanner = new ScannerService(platform, engine);
        var result = await scanner.ScanAsync(new ScanRequest(manifestsDirectory: @"C:\WinShift\manifests"));

        Assert.Contains("windows-tweaks", result.DetectedManifestIds);
        Assert.Contains("browsers", result.DetectedManifestIds);
        Assert.Contains("gaming-comms", result.DetectedManifestIds);
        Assert.Contains("dev-tools", result.DetectedManifestIds);

        Assert.Contains(result.DpapiNotices, n => n.ManifestId == "browsers" && n.AppId == "brave");
        Assert.Contains(result.DpapiNotices, n => n.ManifestId == "gaming-comms" && n.AppId == "steam");
        Assert.Contains(result.DpapiNotices, n => n.ManifestId == "gaming-comms" && n.AppId == "discord");
        Assert.Contains(result.DpapiNotices, n => n.ManifestId == "dev-tools" && n.AppId == "openssh");
        Assert.Contains(result.DpapiNotices, n => n.ManifestId == "dev-tools" && n.AppId == "vscode");

        // Verify LibreHardwareMonitor AllowKeepIntactWithoutWarning == true while browsers/discord are false
        var lhm = result.DetectedApps.Single(a => a.ManifestAppId == "libre-hardware-monitor");
        Assert.True(lhm.AllowKeepIntactWithoutWarning);
        Assert.False(lhm.ContainsPersonalData);
        Assert.False(lhm.ContainsDpapiSecrets);

        var brave = result.DetectedApps.Single(a => a.ManifestAppId == "brave");
        Assert.False(brave.AllowKeepIntactWithoutWarning);
        Assert.True(brave.ContainsDpapiSecrets);

        // Verify Microsoft task excluded and custom task included
        Assert.DoesNotContain(result.Items, i => i.Kind == ScannedItemKind.ScheduledTask && i.TargetPath.Contains(@"\Microsoft\", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Items, i => i.Kind == ScannedItemKind.ScheduledTask && i.TargetPath.Contains("AutoTune", StringComparison.OrdinalIgnoreCase));

        // Verify ClassificationSummary exactness
        var existing = result.Items.Where(i => i.Exists).ToArray();
        Assert.Equal(existing.Count(i => i.Classification == DataClassification.Portable), result.Summary.PortableCount);
        Assert.Equal(existing.Where(i => i.Classification == DataClassification.Portable).Sum(i => i.EstimatedBytes), result.Summary.PortableBytes);
        Assert.Equal(existing.Count(i => i.Classification == DataClassification.Dpapi), result.Summary.DpapiCount);
        Assert.Equal(existing.Where(i => i.Classification == DataClassification.Dpapi).Sum(i => i.EstimatedBytes), result.Summary.DpapiBytes);
        Assert.Equal(existing.Count(i => i.Classification == DataClassification.Personal), result.Summary.PersonalCount);
        Assert.Equal(existing.Where(i => i.Classification == DataClassification.Personal).Sum(i => i.EstimatedBytes), result.Summary.PersonalBytes);
    }

    [Fact]
    public async Task RealisticFileBackedSandboxFixture_AllSixManifestsScanCleanlyAndDisposeTempDir()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"winshift-m3-sandbox-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            using var sandbox = new FileBackedSandboxPlatform(tempRoot);
            var repoDir = ResolveRepoManifestsDirectory();
            const string sandboxManifestsDir = @"C:\ProgramData\WinShift\manifests";

            foreach (var fileName in RequiredManifestFiles)
            {
                var content = await File.ReadAllTextAsync(Path.Combine(repoDir, fileName));
                await sandbox.FileSystem.WriteAllTextAsync($@"{sandboxManifestsDir}\{fileName}", content);
            }

            var userProfile = sandbox.EnvironmentProvider.UserProfilePath;
            var appData = sandbox.EnvironmentProvider.AppDataPath;
            var localAppData = sandbox.EnvironmentProvider.LocalAppDataPath;

            // Seed all 6 ecosystems on disk inside FileBackedSandboxPlatform
            await sandbox.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\ModsSource\mod.wh.cpp", "// mod");
            await sandbox.FileSystem.WriteAllTextAsync($@"{userProfile}\.gemini\config\skills\git\SKILL.md", "# git");
            await sandbox.FileSystem.WriteAllTextAsync($@"{userProfile}\.gemini\antigravity\brain\c1\plan.md", "secret");
            await sandbox.FileSystem.WriteAllTextAsync($@"{userProfile}\.gemini\antigravity\mcp_oauth_tokens.json", "tok");
            await sandbox.FileSystem.WriteAllTextAsync($@"{appData}\Antigravity IDE\User\settings.json", "{}");
            await sandbox.FileSystem.WriteAllTextAsync($@"{localAppData}\Google\Chrome\User Data\Local State", "v20");
            await sandbox.FileSystem.WriteAllTextAsync($@"{localAppData}\Microsoft\Edge\User Data\Default\Bookmarks", "{}");
            await sandbox.FileSystem.WriteAllTextAsync($@"{appData}\PhoneBox\config.json.bak", "{\"slack\":\"xoxp-test\"}");
            await sandbox.FileSystem.WriteAllTextAsync($@"{appData}\PhoneBox\wifi-adb-phones.json", "[]");
            await sandbox.FileSystem.WriteAllTextAsync($@"{userProfile}\.gitconfig", "[user]\nname=Seller\n");
            await sandbox.FileSystem.WriteAllTextAsync($@"{localAppData}\Microsoft\Windows Terminal\settings.json", "{}");
            sandbox.RegistryService.SetValue(RegistryHive.Hkcu, @"Software\OpenSSH\Agent\Keys", new RegistryValueData("key", RegistryValueKind.Binary, BinaryValue: new byte[] { 9, 8 }));
            sandbox.SystemStateProvider.SeedService(new ServiceStateInfo("Windhawk", "Windhawk", ServiceStartupType.Automatic, true, false));
            sandbox.SystemStateProvider.SeedService(new ServiceStateInfo("ssh-agent", "OpenSSH Agent", ServiceStartupType.Automatic, true, false));

            var engine = new ManifestEngine(sandbox);
            var scanner = new ScannerService(sandbox, engine);

            // Omit ManifestsDirectory so ScannerService resolves default C:\ProgramData\WinShift\manifests inside sandbox!
            var result = await scanner.ScanAsync(new ScanRequest());

            Assert.Equal(6, result.LoadedManifests.Count);
            Assert.Equal(6, result.DetectedManifestIds.Count);
            Assert.Contains(result.Items, i => i.ManifestId == "gaming-comms" && i.RuleId == "phonebox-config-bak" && i.Exists);
            Assert.Contains(result.Items, i => i.ManifestId == "gaming-comms" && i.RuleId == "phonebox-wifi-adb" && i.Exists);
            Assert.Contains(result.Items, i => i.ManifestId == "antigravity" && i.RuleId == "antigravity-user-settings" && i.Exists);
            Assert.Contains(result.DpapiNotices, n => n.ManifestId == "browsers" && n.AppId == "chrome");
            Assert.Contains(result.DpapiNotices, n => n.ManifestId == "antigravity");
            Assert.Contains(result.DpapiNotices, n => n.ManifestId == "dev-tools" && n.AppId == "openssh");
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }

        Assert.False(Directory.Exists(tempRoot));
    }
}
