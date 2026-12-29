using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.E2E.Tests.Harness;

/// <summary>
/// Fluent builder that seeds realistic Windows 10/11 power-user sandbox fixtures strictly through
/// frozen M1 public <see cref="FileBackedSandboxPlatform"/> APIs (zero internal type coupling).
/// </summary>
public sealed class SandboxFixtureBuilder
{
    public const string DefaultPassphrase = "WinShift-E2E-Passphrase!2026#Safe";
    public const string DefaultSellerUsername = "MarcoSeller";
    public const string DefaultSellerSid = "S-1-5-21-1000-2000-3000-1005";
    public const string DefaultSellerEmail = "marco.seller@example.test";
    public static readonly string DefaultCanaryGitHubToken = string.Concat("ghp", "_", "WinShiftTestCanaryToken0123456789abc");
    public static readonly string DefaultCanaryOpenAiKey = string.Join('-', "sk", "proj", "WinShiftSyntheticTestKey0123456789abcdef0123456789");
    public static readonly string DefaultCanaryAnthropicKey = string.Join('-', "sk", "ant", "api03", "WinShiftSyntheticTestKey0123456789abcdef0123456789");
    public static readonly string DefaultCanaryGeminiKey = string.Concat("AIza", "SyWinShiftSyntheticTestKey012345678");
    public static readonly string DefaultCanaryAwsKey = string.Concat("AKIA", "WINSHIFTCANARY01");
    public static readonly string DefaultCanarySlackToken = string.Join('-', "xoxb", "1234567890", "1234567890", "WinShiftTestSlackCanary");
    public const string DefaultCanaryDiscordToken = "dQw4w9WgXcQ:V2luU2hpZnRTeW50aGV0aWNEaXNjb3JkVG9rZW5DYW5hcnk=";
    public static readonly string DefaultCanarySshPrivateKey =
        string.Concat("-----BEGIN ", "OPENSSH PRIVATE KEY-----\nWINSHIFT_SYNTHETIC_SSH_KEY_CANARY_998877\n-----END ", "OPENSSH PRIVATE KEY-----\n");
    public const string DefaultCanaryRtspUrl = "rtsp://camadmin:WinShiftCamPass99@192.168.1.42:554/stream1";
    public const string DefaultCanaryConversationSecret = "WINSHIFT-ANTIGRAVITY-BRAIN-SECRET-CANARY-4242";

    private readonly string _sandboxRoot;
    private string? _machineName;
    private string? _osVersion;
    private string _sellerUsername = "Seller";
    private string _sellerSid = "S-1-5-21-1000-2000-3000-1001";
    private string? _sellerEmail = DefaultSellerEmail;
    private bool _sellerProfileLoaded = true;
    private bool _sellerMsaLinked;
    private bool _sellerOneDriveLinked;
    private bool _isElevated;
    private DateTimeOffset? _fixedUtcNow;
    private int _localVssShadowCount;
    private bool _bitLockerEncrypted;
    private bool _bitLockerMsaProtector;
    private bool _seedWindowsTweaks;
    private bool _seedWindhawk;
    private bool _windhawkIncludeHardcodedPaths = true;
    private bool _seedAntigravity;
    private bool _antigravityIncludeCanarySecrets = true;
    private bool _seedBrowsers;
    private bool _browsersIncludeDpapiStores = true;
    private bool _seedGamingAndComms;
    private bool _gamingIncludePersonalTraces = true;
    private bool _seedDevTools;
    private bool _devToolsIncludeSshAndGpg = true;
    private bool _seedFourSourceApps;
    private bool _seedOsForensicArtifacts;
    private bool _cleanMachineBMode;
    private string? _cleanMachineBUser;
    private bool _cleanHandoverMode;
    private string _cleanHandoverBuyer = "Owner";
    private readonly List<Action<FileBackedSandboxPlatform>> _customActions = [];

    public SandboxFixtureBuilder(string sandboxRoot)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxRoot);
        _sandboxRoot = sandboxRoot;
    }

    public SandboxFixtureBuilder(E2ESandboxWorkspace workspace)
    {
        ArgumentNullException.ThrowIfNull(workspace);
        _sandboxRoot = workspace.SandboxRoot;
    }

    public SandboxFixtureBuilder WithMachine(string machineName, string osVersion = "Windows 11 Pro 24H2")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(machineName);
        ArgumentException.ThrowIfNullOrWhiteSpace(osVersion);
        _machineName = machineName;
        _osVersion = osVersion;
        return this;
    }

    public SandboxFixtureBuilder WithSellerUser(
        string username,
        string sid = DefaultSellerSid,
        string? email = DefaultSellerEmail,
        bool isLoaded = true,
        bool isMicrosoftAccountLinked = true,
        bool isOneDriveLinked = true)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(username);
        ArgumentException.ThrowIfNullOrWhiteSpace(sid);
        _sellerUsername = username;
        _sellerSid = sid;
        _sellerEmail = email;
        _sellerProfileLoaded = isLoaded;
        _sellerMsaLinked = isMicrosoftAccountLinked;
        _sellerOneDriveLinked = isOneDriveLinked;
        return this;
    }

    public SandboxFixtureBuilder WithElevated(bool isElevated)
    {
        _isElevated = isElevated;
        return this;
    }

    public SandboxFixtureBuilder WithFixedClock(DateTimeOffset utcNow)
    {
        _fixedUtcNow = utcNow.ToUniversalTime();
        return this;
    }

    public SandboxFixtureBuilder WithLocalVssShadows(int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        _localVssShadowCount = count;
        return this;
    }

    public SandboxFixtureBuilder WithBitLocker(bool isEncrypted, bool hasMicrosoftAccountProtector = false)
    {
        _bitLockerEncrypted = isEncrypted;
        _bitLockerMsaProtector = hasMicrosoftAccountProtector;
        return this;
    }

    public SandboxFixtureBuilder WithWindowsTweaks()
    {
        _seedWindowsTweaks = true;
        return this;
    }

    public SandboxFixtureBuilder WithWindhawk(bool includeHardcodedPersonalPaths = true)
    {
        _seedWindhawk = true;
        _windhawkIncludeHardcodedPaths = includeHardcodedPersonalPaths;
        return this;
    }

    public SandboxFixtureBuilder WithAntigravity(bool includeCanarySecrets = true)
    {
        _seedAntigravity = true;
        _antigravityIncludeCanarySecrets = includeCanarySecrets;
        return this;
    }

    public SandboxFixtureBuilder WithBrowsers(bool includeDpapiStores = true)
    {
        _seedBrowsers = true;
        _browsersIncludeDpapiStores = includeDpapiStores;
        return this;
    }

    public SandboxFixtureBuilder WithGamingAndComms(bool includePersonalTraces = true)
    {
        _seedGamingAndComms = true;
        _gamingIncludePersonalTraces = includePersonalTraces;
        return this;
    }

    public SandboxFixtureBuilder WithDevTools(bool includeSshAndGpg = true)
    {
        _seedDevTools = true;
        _devToolsIncludeSshAndGpg = includeSshAndGpg;
        return this;
    }

    public SandboxFixtureBuilder WithFourSourceApps()
    {
        _seedFourSourceApps = true;
        return this;
    }

    public SandboxFixtureBuilder WithOsForensicArtifacts()
    {
        _seedOsForensicArtifacts = true;
        return this;
    }

    /// <summary>
    /// Seeds a full realistic Windows 10/11 power-user workstation across all 6 manifest ecosystems,
    /// 4 app installation sources, and OS forensic vectors.
    /// </summary>
    public SandboxFixtureBuilder WithFullPowerUserWorkstation(
        string sellerUsername = DefaultSellerUsername,
        string sellerSid = DefaultSellerSid,
        bool isProfileLoaded = false,
        bool isElevated = true)
    {
        return WithMachine("WINSHIFT-WORKSTATION-A", "Windows 11 Pro 24H2")
            .WithSellerUser(sellerUsername, sellerSid, DefaultSellerEmail, isLoaded: isProfileLoaded, isMicrosoftAccountLinked: true, isOneDriveLinked: true)
            .WithElevated(isElevated)
            .WithFixedClock(new DateTimeOffset(2026, 12, 24, 10, 30, 0, TimeSpan.Zero))
            .WithLocalVssShadows(2)
            .WithBitLocker(isEncrypted: true, hasMicrosoftAccountProtector: true)
            .WithWindowsTweaks()
            .WithWindhawk(includeHardcodedPersonalPaths: true)
            .WithAntigravity(includeCanarySecrets: true)
            .WithBrowsers(includeDpapiStores: true)
            .WithGamingAndComms(includePersonalTraces: true)
            .WithDevTools(includeSshAndGpg: true)
            .WithFourSourceApps()
            .WithOsForensicArtifacts();
    }

    /// <summary>
    /// Configures a fresh target PC ("Machine B") with a different username, SID, and machine name
    /// for cross-PC Exact Personal Clone migration tests.
    /// </summary>
    public SandboxFixtureBuilder WithCleanMachineB(
        string targetUsername = "NewPcUser",
        string targetSid = "S-1-5-21-9000-8000-7000-1009",
        string machineName = "WINSHIFT-NEWPC-B")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(targetUsername);
        ArgumentException.ThrowIfNullOrWhiteSpace(targetSid);
        ArgumentException.ThrowIfNullOrWhiteSpace(machineName);
        _cleanMachineBMode = true;
        _cleanMachineBUser = targetUsername;
        _sellerUsername = targetUsername;
        _sellerSid = targetSid;
        _sellerEmail = null;
        _sellerProfileLoaded = true;
        _sellerMsaLinked = false;
        _sellerOneDriveLinked = false;
        _machineName = machineName;
        _osVersion = "Windows 11 Pro 24H2";
        return this;
    }

    /// <summary>
    /// Configures a cleanly sanitized handover machine (post-Resale state with only clean buyer admin,
    /// preserved HKLM/Default hive tweaks, clean Windhawk, and zero seller residue) for audit happy-path tests.
    /// </summary>
    public SandboxFixtureBuilder WithCleanSanitizedHandover(string buyerUsername = "Owner")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(buyerUsername);
        _cleanHandoverMode = true;
        _cleanHandoverBuyer = buyerUsername;
        _machineName = "WINSHIFT-HANDOVER-PC";
        _osVersion = "Windows 11 Pro 24H2";
        return this;
    }

    public SandboxFixtureBuilder WithFile(string virtualPath, string content)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(virtualPath);
        ArgumentNullException.ThrowIfNull(content);
        _customActions.Add(sbx => sbx.FileSystem.WriteAllTextAsync(virtualPath, content).GetAwaiter().GetResult());
        return this;
    }

    public SandboxFixtureBuilder WithRegistryValue(RegistryHive hive, string subKey, RegistryValueData value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subKey);
        ArgumentNullException.ThrowIfNull(value);
        _customActions.Add(sbx => sbx.RegistryService.SetValue(hive, subKey, value));
        return this;
    }

    public SandboxFixtureBuilder WithDefaultHiveValue(string subKey, RegistryValueData value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subKey);
        ArgumentNullException.ThrowIfNull(value);
        _customActions.Add(sbx =>
        {
            using var hive = sbx.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "SEED_DEFAULT_CUSTOM", RegistryHive.Hku);
            hive.SetValue(subKey, value);
            hive.Unload();
        });
        return this;
    }

    public SandboxFixtureBuilder WithCustomSetup(Action<FileBackedSandboxPlatform> setupAction)
    {
        ArgumentNullException.ThrowIfNull(setupAction);
        _customActions.Add(setupAction);
        return this;
    }

    public string Build()
    {
        using (var sbx = new FileBackedSandboxPlatform(_sandboxRoot))
        {
            if (_fixedUtcNow.HasValue)
            {
                sbx.Clock.Set(_fixedUtcNow.Value);
            }

            sbx.PrivilegeChecker.SetElevated(_isElevated);
            sbx.VolumeProvider.SetBitLockerStatus(_bitLockerEncrypted, _bitLockerMsaProtector);
            sbx.VssIntegrationService.SetLocalShadowCopyCount(_localVssShadowCount);

            if (_cleanHandoverMode)
            {
                SeedCleanSanitizedHandoverInternal(sbx);
            }
            else if (_cleanMachineBMode)
            {
                ConfigureActiveUserProfile(sbx, _cleanMachineBUser ?? "NewPcUser", _sellerSid, isLoaded: true, msaLinked: false, oneDriveLinked: false, email: null);
            }
            else
            {
                ConfigureActiveUserProfile(
                    sbx,
                    _sellerUsername,
                    _sellerSid,
                    _sellerProfileLoaded,
                    _sellerMsaLinked,
                    _sellerOneDriveLinked,
                    _sellerEmail);

                if (_seedWindowsTweaks)
                {
                    SeedWindowsTweaksInternal(sbx);
                }

                if (_seedWindhawk)
                {
                    SeedWindhawkInternal(sbx);
                }

                if (_seedAntigravity)
                {
                    SeedAntigravityInternal(sbx);
                }

                if (_seedBrowsers)
                {
                    SeedBrowsersInternal(sbx);
                }

                if (_seedGamingAndComms)
                {
                    SeedGamingAndCommsInternal(sbx);
                }

                if (_seedDevTools)
                {
                    SeedDevToolsInternal(sbx);
                }

                if (_seedFourSourceApps)
                {
                    SeedFourSourceAppsInternal(sbx);
                }

                if (_seedOsForensicArtifacts)
                {
                    SeedOsForensicArtifactsInternal(sbx);
                }
            }

            foreach (var customAction in _customActions)
            {
                customAction(sbx);
            }
        }

        if (!string.IsNullOrWhiteSpace(_machineName) || !string.IsNullOrWhiteSpace(_osVersion))
        {
            PatchPersistedMachineIdentity(_sandboxRoot, _machineName, _osVersion);
        }

        return _sandboxRoot;
    }

    private static void ConfigureActiveUserProfile(
        FileBackedSandboxPlatform sbx,
        string username,
        string sid,
        bool isLoaded,
        bool msaLinked,
        bool oneDriveLinked,
        string? email)
    {
        if (!string.Equals(username, "Seller", StringComparison.OrdinalIgnoreCase))
        {
            var existingProfiles = sbx.UserProfileManager.ListProfilesAsync().GetAwaiter().GetResult();
            if (existingProfiles.Any(p => string.Equals(p.Username, "Seller", StringComparison.OrdinalIgnoreCase)))
            {
                sbx.UserProfileManager.SetProfileLoaded("Seller", false);
                sbx.UserProfileManager.DeleteUserProfileAsync("Seller").GetAwaiter().GetResult();
            }
        }

        sbx.EnvironmentProvider.SetCurrentUser(username, sid);

        var profilePath = $@"C:\Users\{username}";
        sbx.FileSystem.CreateDirectory($@"{profilePath}\Desktop");
        sbx.FileSystem.CreateDirectory($@"{profilePath}\Documents");
        sbx.FileSystem.CreateDirectory($@"{profilePath}\AppData\Roaming");
        sbx.FileSystem.CreateDirectory($@"{profilePath}\AppData\Local\Temp");

        sbx.RegistryService.SetValue(
            RegistryHive.Hklm,
            $@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}",
            new RegistryValueData("ProfileImagePath", RegistryValueKind.ExpandString, StringValue: profilePath));

        sbx.UserProfileManager.SeedProfile(new UserProfileInfo(
            username,
            sid,
            profilePath,
            IsLoaded: isLoaded,
            IsSpecial: false,
            IsAdministrator: true,
            IsMicrosoftAccountLinked: msaLinked,
            IsOneDriveLinked: oneDriveLinked,
            LinkedEmail: email));

        if (oneDriveLinked)
        {
            sbx.FileSystem.WriteAllTextAsync($@"{profilePath}\OneDrive\Budget.txt", $"Owner: {email ?? username}").GetAwaiter().GetResult();
            sbx.RegistryService.SetValue(
                RegistryHive.Hkcu,
                @"Software\Microsoft\OneDrive\Accounts\Personal",
                new RegistryValueData("UserEmail", RegistryValueKind.String, StringValue: email ?? $"{username}@outlook.test"));
        }
    }

    private void SeedWindowsTweaksInternal(FileBackedSandboxPlatform sbx)
    {
        var userProfile = $@"C:\Users\{_sellerUsername}";

        // HKLM system tweaks preserved on Resale
        sbx.RegistryService.SetValue(
            RegistryHive.Hklm,
            @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile",
            new RegistryValueData("SystemResponsiveness", RegistryValueKind.DWord, NumericValue: 0));
        sbx.RegistryService.SetValue(
            RegistryHive.Hklm,
            @"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
            new RegistryValueData("AllowTelemetry", RegistryValueKind.DWord, NumericValue: 0));
        sbx.RegistryService.SetValue(
            RegistryHive.Hklm,
            @"SYSTEM\CurrentControlSet\Control\PriorityControl",
            new RegistryValueData("Win32PrioritySeparation", RegistryValueKind.DWord, NumericValue: 38));

        // Allowlisted portable HKCU tweaks intended for Default\NTUSER.DAT inheritance
        sbx.RegistryService.SetValue(
            RegistryHive.Hkcu,
            @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            new RegistryValueData("HideFileExt", RegistryValueKind.DWord, NumericValue: 0));
        sbx.RegistryService.SetValue(
            RegistryHive.Hkcu,
            @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            new RegistryValueData("Hidden", RegistryValueKind.DWord, NumericValue: 1));
        sbx.RegistryService.SetValue(
            RegistryHive.Hkcu,
            @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            new RegistryValueData("AppsUseLightTheme", RegistryValueKind.DWord, NumericValue: 0));
        sbx.RegistryService.SetValue(
            RegistryHive.Hkcu,
            @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            new RegistryValueData("SystemUsesLightTheme", RegistryValueKind.DWord, NumericValue: 0));
        sbx.RegistryService.SetValue(
            RegistryHive.Hkcu,
            @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            new RegistryValueData("SellerCustomScriptPath", RegistryValueKind.String, StringValue: $@"{userProfile}\Scripts\startup.ps1"));

        // Services (non-protected + protected OS guard check)
        sbx.SystemStateProvider.SeedService(new ServiceStateInfo("DiagTrack", "Connected User Experiences and Telemetry", ServiceStartupType.Disabled, IsRunning: false, IsProtected: false));
        sbx.SystemStateProvider.SeedService(new ServiceStateInfo("SysMain", "SysMain", ServiceStartupType.Disabled, IsRunning: false, IsProtected: false));
        sbx.SystemStateProvider.SeedService(new ServiceStateInfo("WinDefend", "Microsoft Defender Antivirus Service", ServiceStartupType.Automatic, IsRunning: true, IsProtected: true));

        // Power plan
        sbx.SystemStateProvider.SeedPowerPlan(new PowerPlanInfo(
            "e9a42b02-d5df-448d-aa00-03f14749eb61",
            "Ultimate Performance",
            IsActive: true,
            ExportedPowBase64: Convert.ToBase64String(Encoding.UTF8.GetBytes("WINSHIFT-ULTIMATE-POWER-PLAN-BINARY"))));

        // Scheduled tasks (user-owned vs machine-wide)
        sbx.SystemStateProvider.SeedScheduledTask(new ScheduledTaskInfo(
            $@"\CustomTasks\{_sellerUsername}BackupSync",
            $"{_sellerUsername}BackupSync",
            Author: _sellerUsername,
            UserId: _sellerSid,
            IsEnabled: true,
            XmlDefinition: $"<Task><Principals><Principal><UserId>{_sellerSid}</UserId></Principal></Principals></Task>"));

        // Startup entries
        sbx.SystemStateProvider.SeedStartupEntry(new StartupEntryInfo(
            "hkcu-run-seller-note",
            @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "SellerQuickLauncher",
            $@"""{userProfile}\Tools\launcher.exe""",
            IsEnabled: true));
        sbx.RegistryService.SetValue(
            RegistryHive.Hklm,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            new RegistryValueData("SellerHklmHelper", RegistryValueKind.String, StringValue: $@"{userProfile}\Tools\helper.exe"));

        // DISM default associations XML
        const string dismXml =
            """<?xml version="1.0" encoding="UTF-8"?><DefaultAssociations><Association Identifier=".txt" ProgId="Applications\notepad.exe" ApplicationName="Notepad" /></DefaultAssociations>""";
        sbx.SystemStateProvider.ImportDismDefaultAssociationsXmlAsync(dismXml).GetAwaiter().GetResult();
    }

    private void SeedWindhawkInternal(FileBackedSandboxPlatform sbx)
    {
        var userProfile = $@"C:\Users\{_sellerUsername}";

        sbx.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\engine.ini", "Portable=0\nStorage=Registry").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\ModsSource\windows-11-taskbar-styler.wh.cpp", "// ==WindhawkMod==\n// @id windows-11-taskbar-styler\n// ==/WindhawkMod==\n").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\Engine\Mods\64\windows-11-taskbar-styler.dll", "COMPILED-WINDHAWK-MOD-BINARY").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\Engine\Symbols\explorer.pdb", "DISPOSABLE-MULTI-GB-SYMBOL-CACHE").GetAwaiter().GetResult();

        sbx.RegistryService.SetValue(
            RegistryHive.Hklm,
            @"SOFTWARE\Windhawk\Engine\Settings",
            new RegistryValueData("ThemeMode", RegistryValueKind.String, StringValue: "Dark"));
        sbx.RegistryService.SetValue(
            RegistryHive.Hklm,
            @"SOFTWARE\Windhawk\Engine\Mods\windows-11-taskbar-styler\Settings",
            new RegistryValueData("Theme", RegistryValueKind.String, StringValue: "TranslucentDark"));

        if (_windhawkIncludeHardcodedPaths)
        {
            sbx.RegistryService.SetValue(
                RegistryHive.Hklm,
                @"SOFTWARE\Windhawk\Engine\Mods\windows-11-taskbar-styler\Settings",
                new RegistryValueData("CustomWallpaperPath", RegistryValueKind.String, StringValue: $@"{userProfile}\Pictures\private-wallpaper.png"));
            sbx.FileSystem.WriteAllTextAsync(
                @"C:\ProgramData\Windhawk\Engine\ModsWritable\custom-mod-state.json",
                $$"""{"theme":"TranslucentDark","personalExportDir":"C:\\Users\\{{_sellerUsername}}\\Documents\\Exports"}""").GetAwaiter().GetResult();
        }

        sbx.SystemStateProvider.SeedService(new ServiceStateInfo(
            "Windhawk",
            "Windhawk Service",
            ServiceStartupType.Automatic,
            IsRunning: true,
            IsProtected: false));
    }

    private void SeedAntigravityInternal(FileBackedSandboxPlatform sbx)
    {
        var userProfile = $@"C:\Users\{_sellerUsername}";
        var geminiRoot = $@"{userProfile}\.gemini";

        // Portable reusable Antigravity config, skills, rules, plugins, hooks
        sbx.FileSystem.WriteAllTextAsync($@"{geminiRoot}\config\config.json", """{"theme":"dark","model":"gemini-2.5-pro"}""").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync($@"{geminiRoot}\config\skills\winshift-ops\SKILL.md", "# WinShift Ops Skill\nReusable workflow instructions.").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync($@"{geminiRoot}\config\rules\clean-csharp.md", "Always enable nullable reference types.").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync($@"{geminiRoot}\config\plugins\repo-tools\plugin.json", """{"name":"repo-tools","version":"1.0.0"}""").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync($@"{geminiRoot}\config\hooks.json", """{"hooks":[]}""").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync($@"{geminiRoot}\GEMINI.md", "# Global Antigravity Instructions\n").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync($@"{geminiRoot}\antigravity-cli\skills\cli-helper\SKILL.md", "# CLI Helper Skill\n").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync($@"{userProfile}\AppData\Roaming\Antigravity\User\settings.json", """{"editor.fontSize":14}""").GetAwaiter().GetResult();

        // Personal-sensitive conversations, artifacts, and MCP env secrets
        var conversationBody = _antigravityIncludeCanarySecrets
            ? $"Private conversation for {_sellerEmail ?? _sellerUsername}: {DefaultCanaryConversationSecret} API={DefaultCanaryOpenAiKey}"
            : $"Private conversation for {_sellerUsername}";
        sbx.FileSystem.WriteAllTextAsync($@"{geminiRoot}\antigravity\brain\conv-001\notes.md", conversationBody).GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync($@"{geminiRoot}\antigravity\conversations\session-001.json", $$"""{"user":"{{_sellerEmail ?? _sellerUsername}}","secret":"{{DefaultCanaryConversationSecret}}"}""").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync(
            $@"{geminiRoot}\antigravity\mcp_config.json",
            _antigravityIncludeCanarySecrets
                ? JsonSerializer.Serialize(new
                {
                    mcpServers = new
                    {
                        github = new
                        {
                            env = new
                            {
                                GITHUB_TOKEN = DefaultCanaryGitHubToken,
                                GEMINI_API_KEY = DefaultCanaryGeminiKey
                            }
                        }
                    }
                })
                : """{"mcpServers":{}}""").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync($@"{geminiRoot}\oauth_creds.json", $$"""{"email":"{{_sellerEmail ?? _sellerUsername}}","refresh_token":"{{DefaultCanaryAnthropicKey}}"}""").GetAwaiter().GetResult();

        // Machine-bound DPAPI stores
        sbx.FileSystem.WriteAllTextAsync($@"{geminiRoot}\antigravity\mcp_oauth_tokens.json", """{"token":"DPAPI_ENCRYPTED_MCP_OAUTH"}""").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync($@"{userProfile}\AppData\Roaming\Antigravity\Local State", """{"os_crypt":{"encrypted_key":"RFBBUElfU1lOVEhFVElDX0tFWQ=="}}""").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync($@"{userProfile}\AppData\Roaming\Antigravity\Network\Cookies", "DPAPI-ANTIGRAVITY-COOKIES").GetAwaiter().GetResult();
    }

    private void SeedBrowsersInternal(FileBackedSandboxPlatform sbx)
    {
        var localAppData = $@"C:\Users\{_sellerUsername}\AppData\Local";
        var browserRoots = new[]
        {
            $@"{localAppData}\BraveSoftware\Brave-Browser\User Data",
            $@"{localAppData}\Google\Chrome\User Data",
            $@"{localAppData}\Microsoft\Edge\User Data"
        };

        foreach (var root in browserRoots)
        {
            // Portable multi-profile bookmarks & preferences
            foreach (var profileName in new[] { "Default", "Profile 1" })
            {
                sbx.FileSystem.WriteAllTextAsync($@"{root}\{profileName}\Bookmarks", """{"roots":{"bookmark_bar":{"children":[{"name":"WinShift"}]}}}""").GetAwaiter().GetResult();
                sbx.FileSystem.WriteAllTextAsync($@"{root}\{profileName}\Preferences", """{"profile":{"name":"Work"},"extensions":{"settings":{}}}""").GetAwaiter().GetResult();
                sbx.FileSystem.WriteAllTextAsync($@"{root}\{profileName}\History", $"SQLITE-HISTORY-{_sellerUsername}").GetAwaiter().GetResult();

                if (_browsersIncludeDpapiStores)
                {
                    sbx.FileSystem.WriteAllTextAsync($@"{root}\{profileName}\Network\Cookies", "v20-APP-BOUND-ENCRYPTED-COOKIES").GetAwaiter().GetResult();
                    sbx.FileSystem.WriteAllTextAsync($@"{root}\{profileName}\Login Data", "v20-APP-BOUND-ENCRYPTED-LOGINS").GetAwaiter().GetResult();
                    sbx.FileSystem.WriteAllTextAsync($@"{root}\{profileName}\Web Data", "v10-DPAPI-WEB-DATA").GetAwaiter().GetResult();
                }
            }

            if (_browsersIncludeDpapiStores)
            {
                sbx.FileSystem.WriteAllTextAsync(
                    $@"{root}\Local State",
                    """{"os_crypt":{"encrypted_key":"RFBBUElfVjEwX0tFWQ==","app_bound_encrypted_key":"QVBQQl9WMjBfU1lOVEhFVElDX0tFWQ=="}}""").GetAwaiter().GetResult();
            }
        }
    }

    private void SeedGamingAndCommsInternal(FileBackedSandboxPlatform sbx)
    {
        var userProfile = $@"C:\Users\{_sellerUsername}";
        var appData = $@"{userProfile}\AppData\Roaming";
        var localAppData = $@"{userProfile}\AppData\Local";

        // Steam
        sbx.FileSystem.WriteAllTextAsync(@"C:\Program Files (x86)\Steam\steamapps\libraryfolders.vdf", "\"libraryfolders\" { \"0\" { \"path\" \"D:\\\\Games\" } }").GetAwaiter().GetResult();
        if (_gamingIncludePersonalTraces)
        {
            sbx.FileSystem.WriteAllTextAsync($@"{localAppData}\Steam\local.vdf", "\"MachineUserConfigStore\" { \"ConnectCache\" \"DPAPI_STEAM_JWT\" }").GetAwaiter().GetResult();
            sbx.FileSystem.WriteAllTextAsync(@"C:\Program Files (x86)\Steam\config\loginusers.vdf", $"\"users\" {{ \"76561198000000001\" {{ \"AccountName\" \"{_sellerUsername}\" }} }}").GetAwaiter().GetResult();
            sbx.FileSystem.WriteAllTextAsync(@"C:\Program Files (x86)\Steam\userdata\123456\config\localconfig.vdf", "STEAM-USERDATA").GetAwaiter().GetResult();
            sbx.RegistryService.SetValue(RegistryHive.Hkcu, @"Software\Valve\Steam", new RegistryValueData("AutoLoginUser", RegistryValueKind.String, StringValue: _sellerUsername));
        }

        // Epic Games
        sbx.FileSystem.WriteAllTextAsync($@"{localAppData}\EpicGamesLauncher\Saved\Config\Windows\Engine.ini", "[Core.System]\nPaths=../../../Engine/Content").GetAwaiter().GetResult();
        if (_gamingIncludePersonalTraces)
        {
            sbx.FileSystem.WriteAllTextAsync($@"{localAppData}\EpicGamesLauncher\Saved\Config\Windows\GameUserSettings.ini", "[RememberMe]\nEnable=True\nData=DPAPI_EPIC_TOKEN").GetAwaiter().GetResult();
            sbx.FileSystem.WriteAllTextAsync($@"{localAppData}\EpicGamesLauncher\Saved\webcache_4430\Cookies", "EPIC-WEBCACHE-COOKIES").GetAwaiter().GetResult();
        }

        // Discord
        sbx.FileSystem.WriteAllTextAsync($@"{appData}\discord\settings.json", """{"MINIMIZE_TO_TRAY":true}""").GetAwaiter().GetResult();
        if (_gamingIncludePersonalTraces)
        {
            sbx.FileSystem.WriteAllTextAsync($@"{appData}\discord\Local State", """{"os_crypt":{"encrypted_key":"RFBBUElfRElTQ09SRF9LRVk="}}""").GetAwaiter().GetResult();
            sbx.FileSystem.WriteAllTextAsync($@"{appData}\discord\Local Storage\leveldb\000005.ldb", DefaultCanaryDiscordToken).GetAwaiter().GetResult();
        }

        // SignalRGB (including service + hidden Appx)
        sbx.FileSystem.WriteAllTextAsync($@"{userProfile}\Documents\WhirlwindFX\Plugins\custom-led.js", "// custom lighting effect").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync($@"{localAppData}\WhirlwindFX\SignalRgb\account.json", $$"""{"email":"{{_sellerEmail ?? _sellerUsername}}"}""").GetAwaiter().GetResult();
        sbx.SystemStateProvider.SeedService(new ServiceStateInfo("SignalRgb.Service", "SignalRGB Service", ServiceStartupType.Automatic, IsRunning: true, IsProtected: false));

        // PhoneBox (config.json AND config.json.bak + wifi-adb-phones.json)
        if (_gamingIncludePersonalTraces)
        {
            sbx.FileSystem.WriteAllTextAsync(
                $@"{appData}\PhoneBox\config.json",
                $$"""{"slackToken":"{{DefaultCanarySlackToken}}","cameraUrl":"{{DefaultCanaryRtspUrl}}"}""").GetAwaiter().GetResult();
            sbx.FileSystem.WriteAllTextAsync(
                $@"{appData}\PhoneBox\config.json.bak",
                $$"""{"slackToken":"{{DefaultCanarySlackToken}}","cameraUrl":"{{DefaultCanaryRtspUrl}}"}""").GetAwaiter().GetResult();
            sbx.FileSystem.WriteAllTextAsync(
                $@"{appData}\PhoneBox\wifi-adb-phones.json",
                """{"devices":[{"name":"MarcoPixel9","ip":"192.168.1.99"}]}""").GetAwaiter().GetResult();
        }

        // LibreHardwareMonitor (clean portable utility)
        sbx.FileSystem.WriteAllTextAsync(@"C:\Tools\LibreHardwareMonitor\LibreHardwareMonitor.config", "<configuration><appSettings /></configuration>").GetAwaiter().GetResult();
    }

    private void SeedDevToolsInternal(FileBackedSandboxPlatform sbx)
    {
        var userProfile = $@"C:\Users\{_sellerUsername}";
        var appData = $@"{userProfile}\AppData\Roaming";
        var localAppData = $@"{userProfile}\AppData\Local";

        // Git
        sbx.FileSystem.WriteAllTextAsync($@"{userProfile}\.gitconfig", $"[user]\n\tname = {_sellerUsername}\n\temail = {_sellerEmail ?? "seller@example.test"}\n").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync($@"{userProfile}\.git-credentials", $"https://{_sellerUsername}:{DefaultCanaryGitHubToken}@github.com\n").GetAwaiter().GetResult();

        // SSH & GPG
        if (_devToolsIncludeSshAndGpg)
        {
            sbx.FileSystem.WriteAllTextAsync($@"{userProfile}\.ssh\config", "Host github.com\n  IdentityFile ~/.ssh/id_ed25519\n").GetAwaiter().GetResult();
            sbx.FileSystem.WriteAllTextAsync($@"{userProfile}\.ssh\id_ed25519", DefaultCanarySshPrivateKey).GetAwaiter().GetResult();
            sbx.FileSystem.WriteAllTextAsync($@"{appData}\gnupg\private-keys-v1.d\ABCDEF01.key", "SYNTHETIC-GPG-PRIVATE-KEY").GetAwaiter().GetResult();
            sbx.SystemStateProvider.SeedOpenSshAgentKey("SHA256:WinShiftSyntheticAgentKey01");
        }

        // VS Code
        sbx.FileSystem.WriteAllTextAsync($@"{appData}\Code\User\settings.json", """{"workbench.colorTheme":"Default Dark Modern"}""").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync($@"{appData}\Code\User\globalStorage\state.vscdb", "secret://DPAPI-VSCODE-GITHUB-TOKEN").GetAwaiter().GetResult();

        // PowerShell profile & PSReadLine history
        sbx.FileSystem.WriteAllTextAsync($@"{userProfile}\Documents\PowerShell\Microsoft.PowerShell_profile.ps1", "Set-Alias ll Get-ChildItem").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync(
            $@"{appData}\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt",
            $"$env:AWS_ACCESS_KEY_ID='{DefaultCanaryAwsKey}'\ngit push origin main\n").GetAwaiter().GetResult();

        // Windows Terminal
        sbx.FileSystem.WriteAllTextAsync(
            $@"{localAppData}\Packages\Microsoft.WindowsTerminal_8wekyb3d8bbwe\LocalState\settings.json",
            """{"defaultProfile":"{574e775e-4f2a-5b96-ac1e-a2962a402336}"}""").GetAwaiter().GetResult();
    }

    private void SeedFourSourceAppsInternal(FileBackedSandboxPlatform sbx)
    {
        // 1. WinGet source
        sbx.AppInventoryProvider.SeedApp(new DetectedApp(
            "windhawk",
            "Windhawk",
            "1.5.1",
            "Ramen Software",
            AppInstallSource.WinGet,
            WingetId: "RamenSoftware.Windhawk",
            InstallLocation: @"C:\Program Files\Windhawk",
            ManifestId: "windhawk",
            ManifestAppId: "windhawk",
            RecommendedResaleAction: ResalePolicyChoice.KeepClean,
            ContainsPersonalData: false,
            ContainsDpapiSecrets: false,
            AllowKeepIntactWithoutWarning: false));

        sbx.AppInventoryProvider.SeedApp(new DetectedApp(
            "brave",
            "Brave Browser",
            "1.74.50",
            "Brave Software",
            AppInstallSource.WinGet,
            WingetId: "Brave.Brave",
            InstallLocation: @"C:\Program Files\BraveSoftware\Brave-Browser",
            ManifestId: "browsers",
            ManifestAppId: "brave",
            RecommendedResaleAction: ResalePolicyChoice.KeepClean,
            ContainsPersonalData: true,
            ContainsDpapiSecrets: true));

        sbx.AppInventoryProvider.SeedApp(new DetectedApp(
            "vscode",
            "Visual Studio Code",
            "1.96.2",
            "Microsoft Corporation",
            AppInstallSource.WinGet,
            WingetId: "Microsoft.VisualStudioCode",
            InstallLocation: @"C:\Program Files\Microsoft VS Code",
            ManifestId: "dev-tools",
            ManifestAppId: "vscode",
            RecommendedResaleAction: ResalePolicyChoice.UninstallCompletely,
            ContainsPersonalData: true,
            ContainsDpapiSecrets: true));

        // 2. Registry Uninstall 64-bit & 32-bit sources
        sbx.AppInventoryProvider.SeedApp(new DetectedApp(
            "discord",
            "Discord",
            "1.0.9175",
            "Discord Inc.",
            AppInstallSource.RegistryUninstall64,
            WingetId: "Discord.Discord",
            UninstallCommand: $@"C:\Users\{_sellerUsername}\AppData\Local\Discord\Update.exe --uninstall",
            ManifestId: "gaming-comms",
            ManifestAppId: "discord",
            RecommendedResaleAction: ResalePolicyChoice.UninstallCompletely,
            ContainsPersonalData: true,
            ContainsDpapiSecrets: true));

        sbx.AppInventoryProvider.SeedApp(new DetectedApp(
            "steam",
            "Steam",
            "2.10.91.91",
            "Valve Corporation",
            AppInstallSource.RegistryUninstall32,
            WingetId: "Valve.Steam",
            InstallLocation: @"C:\Program Files (x86)\Steam",
            UninstallCommand: @"C:\Program Files (x86)\Steam\uninstall.exe",
            ManifestId: "gaming-comms",
            ManifestAppId: "steam",
            RecommendedResaleAction: ResalePolicyChoice.KeepClean,
            ContainsPersonalData: true,
            ContainsDpapiSecrets: true));

        // 3. Microsoft Store Appx source
        sbx.AppInventoryProvider.SeedApp(new DetectedApp(
            "signalrgb",
            "SignalRGB",
            "2.4.12",
            "WhirlwindFX",
            AppInstallSource.MicrosoftStore,
            PackageFamilyName: "WhirlwindFX.SignalRgb_9x8y7z6w5v4u3",
            ManifestId: "gaming-comms",
            ManifestAppId: "signalrgb",
            RecommendedResaleAction: ResalePolicyChoice.UninstallCompletely,
            ContainsPersonalData: true,
            ContainsDpapiSecrets: true));

        sbx.AppInventoryProvider.SeedApp(new DetectedApp(
            "windows-terminal",
            "Windows Terminal",
            "1.21.3231.0",
            "Microsoft Corporation",
            AppInstallSource.MicrosoftStore,
            WingetId: "Microsoft.WindowsTerminal",
            PackageFamilyName: "Microsoft.WindowsTerminal_8wekyb3d8bbwe",
            ManifestId: "dev-tools",
            ManifestAppId: "windows-terminal",
            RecommendedResaleAction: ResalePolicyChoice.KeepClean,
            ContainsPersonalData: false,
            ContainsDpapiSecrets: false));

        // 4. Portable app source
        sbx.AppInventoryProvider.SeedApp(new DetectedApp(
            "librehardwaremonitor",
            "LibreHardwareMonitor",
            "0.9.3",
            "LibreHardwareMonitor",
            AppInstallSource.Portable,
            InstallLocation: @"C:\Tools\LibreHardwareMonitor",
            ManifestId: "gaming-comms",
            ManifestAppId: "librehardwaremonitor",
            RecommendedResaleAction: ResalePolicyChoice.KeepIntact,
            ContainsPersonalData: false,
            ContainsDpapiSecrets: false,
            AllowKeepIntactWithoutWarning: true));
    }

    private void SeedOsForensicArtifactsInternal(FileBackedSandboxPlatform sbx)
    {
        var userProfile = $@"C:\Users\{_sellerUsername}";

        // CredMan, Wi-Fi, Bluetooth, Event Logs
        sbx.SystemStateProvider.SeedCredential(new StoredCredentialInfo("git:https://github.com", "Generic", _sellerUsername));
        sbx.SystemStateProvider.SeedCredential(new StoredCredentialInfo("WindowsLive:target=virtualapp/didlogical", "DomainPassword", _sellerEmail));
        sbx.SystemStateProvider.SeedWifiProfile("HomeFiber-5G");
        sbx.SystemStateProvider.SeedWifiProfile("Office-Corp-WiFi");
        sbx.SystemStateProvider.SeedBluetoothDevice("Marco-WH1000XM5");
        sbx.SystemStateProvider.SeedEventLogChannel(new EventLogChannelInfo("Application", 42, IsProtected: false));
        sbx.SystemStateProvider.SeedEventLogChannel(new EventLogChannelInfo("Security", 128, IsProtected: false));
        sbx.SystemStateProvider.SeedEventLogChannel(new EventLogChannelInfo("Microsoft-Windows-LiveId/Operational", 5, IsProtected: true));

        // Windows Search Index (both Win10 Windows.edb AND Win11 Windows.db* + WAL/SHM)
        sbx.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb", $"ESE-INDEX-{_sellerUsername}").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.db", $"SQLITE-INDEX-{_sellerEmail}").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.db-wal", "WAL-DATA").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows-gather.db", "GATHER-DATA").GetAwaiter().GetResult();

        // System Temp, Prefetch, DeliveryOpt, WER, Minidump, BAM/DAM
        sbx.FileSystem.WriteAllTextAsync(@"C:\Windows\Temp\seller-temp.log", $"Temp for {_sellerUsername}").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync(@"C:\Windows\Prefetch\DISCORD.EXE-A1B2C3D4.pf", $"C:\\Users\\{_sellerUsername}\\AppData\\Local\\Discord\\Discord.exe").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync(@"C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache\pkg.bin", "DO-CACHE").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Microsoft\Windows\WER\ReportArchive\AppCrash_Antigravity\Report.wer", $"User={_sellerUsername}").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync(@"C:\Windows\Minidump\010126-12345-01.dmp", "KERNEL-MINIDUMP").GetAwaiter().GetResult();

        // User-profile forensic caches
        sbx.FileSystem.WriteAllTextAsync($@"{userProfile}\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\f01b4d95cf55d32a.automaticDestinations-ms", "JUMPLIST").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync($@"{userProfile}\AppData\Local\Microsoft\Windows\UsrClass.dat", "SHELLBAGS-USRCLASS").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync($@"{userProfile}\AppData\Local\Microsoft\Windows\Explorer\thumbcache_256.db", "THUMBCACHE").GetAwaiter().GetResult();
        sbx.FileSystem.WriteAllTextAsync($@"{userProfile}\AppData\Local\Microsoft\EdgeWebView\EBWebView\Default\Cookies", "WEBVIEW2-COOKIES").GetAwaiter().GetResult();

        // BAM / DAM entries keyed by seller SID
        sbx.RegistryService.SetValue(
            RegistryHive.Hklm,
            $@"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{_sellerSid}",
            new RegistryValueData($@"\Device\HarddiskVolume3\Users\{_sellerUsername}\AppData\Local\Discord\Discord.exe", RegistryValueKind.Binary, BinaryValue: new byte[] { 1, 2, 3, 4 }));

        // Locked kernel hive marker (Amcache.hve) for honest inconclusive reporting
        sbx.FileSystem.WriteAllTextAsync(@"C:\Windows\AppCompat\Programs\Amcache.hve", "KERNEL-LOCKED-AMCACHE-MARKER").GetAwaiter().GetResult();
    }

    private void SeedCleanSanitizedHandoverInternal(FileBackedSandboxPlatform sbx)
    {
        // Remove default Seller profile cleanly and create clean buyer Owner profile
        var existing = sbx.UserProfileManager.ListProfilesAsync().GetAwaiter().GetResult();
        foreach (var profile in existing)
        {
            if (!profile.IsSpecial)
            {
                sbx.UserProfileManager.SetProfileLoaded(profile.Username, false);
                sbx.UserProfileManager.DeleteUserProfileAsync(profile.Username).GetAwaiter().GetResult();
            }
        }

        // Inject clean portable tweaks into Default\NTUSER.DAT BEFORE creating buyer admin
        using (var defaultHive = sbx.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "CLEAN_DEFAULT_INIT", RegistryHive.Hku))
        {
            defaultHive.SetValue(
                @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                new RegistryValueData("AppsUseLightTheme", RegistryValueKind.DWord, NumericValue: 0));
            defaultHive.Unload();
        }

        var buyer = sbx.UserProfileManager.CreateLocalAdminAsync(_cleanHandoverBuyer, "BuyerCleanPass123!".AsMemory()).GetAwaiter().GetResult();
        sbx.EnvironmentProvider.SetCurrentUser(buyer.Username, buyer.Sid);

        // Clean HKLM tweaks + clean Windhawk (zero personal paths)
        sbx.RegistryService.SetValue(
            RegistryHive.Hklm,
            @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile",
            new RegistryValueData("SystemResponsiveness", RegistryValueKind.DWord, NumericValue: 0));
        sbx.RegistryService.SetValue(
            RegistryHive.Hklm,
            @"SOFTWARE\Windhawk\Engine\Mods\windows-11-taskbar-styler\Settings",
            new RegistryValueData("Theme", RegistryValueKind.String, StringValue: "TranslucentDark"));
        sbx.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\engine.ini", "Portable=0").GetAwaiter().GetResult();
        sbx.VssIntegrationService.SetLocalShadowCopyCount(_localVssShadowCount);
    }

    private static void PatchPersistedMachineIdentity(string sandboxRoot, string? machineName, string? osVersion)
    {
        var stateJsonPath = Path.Combine(sandboxRoot, "system", "state.json");
        if (!File.Exists(stateJsonPath))
        {
            return;
        }

        var rootNode = JsonNode.Parse(File.ReadAllText(stateJsonPath))?.AsObject();
        if (rootNode is null)
        {
            return;
        }

        if (!string.IsNullOrWhiteSpace(machineName))
        {
            rootNode["machineName"] = machineName;
        }

        if (!string.IsNullOrWhiteSpace(osVersion))
        {
            rootNode["osVersion"] = osVersion;
        }

        var options = new JsonSerializerOptions { WriteIndented = true };
        File.WriteAllText(stateJsonPath, rootNode.ToJsonString(options), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    }
}
