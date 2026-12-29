using System.Text.Json;
using System.Text.Json.Nodes;
using Json.Schema;
using YamlDotNet.Serialization;

namespace WinShift.Core.Tests.ContractTests;

public sealed class ManifestSchemaFixture
{
    public ManifestSchemaFixture()
    {
        SchemaPath = ResolveSchemaPath();
        SchemaText = File.ReadAllText(SchemaPath);
        CompiledSchema = BuildSchema(SchemaText);
    }

    public string SchemaPath { get; }

    public string SchemaText { get; }

    public JsonSchema CompiledSchema { get; }

    public static JsonSchema BuildSchema(string schemaText)
    {
        var options = new BuildOptions
        {
            Dialect = Dialect.Draft202012,
            SchemaRegistry = new SchemaRegistry()
        };
        return JsonSchema.FromText(schemaText, options);
    }

    public EvaluationResults EvaluateJson(string jsonText)
    {
        using var doc = JsonDocument.Parse(jsonText);
        var options = new EvaluationOptions
        {
            OutputFormat = OutputFormat.List,
            RequireFormatValidation = true
        };
        return CompiledSchema.Evaluate(doc.RootElement, options);
    }

    public EvaluationResults EvaluateYaml(string yamlText)
    {
        var deserializer = new DeserializerBuilder()
            .WithAttemptingUnquotedStringTypeDeserialization()
            .Build();
        var jsonSerializer = new SerializerBuilder()
            .JsonCompatible()
            .Build();

        var parsed = deserializer.Deserialize(yamlText)
            ?? throw new InvalidOperationException("YAML deserialized to null.");
        var jsonText = jsonSerializer.Serialize(parsed);
        return EvaluateJson(jsonText);
    }

    private static string ResolveSchemaPath()
    {
        var localCopy = Path.Combine(AppContext.BaseDirectory, "schemas", "manifest.schema.json");
        if (File.Exists(localCopy))
        {
            return localCopy;
        }

        var current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current is not null)
        {
            var candidate = Path.Combine(current.FullName, "schemas", "manifest.schema.json");
            if (File.Exists(candidate))
            {
                return candidate;
            }

            current = current.Parent;
        }

        throw new FileNotFoundException("Could not locate schemas/manifest.schema.json from test base directory.");
    }
}

public sealed class ManifestSchemaContractTests : IClassFixture<ManifestSchemaFixture>
{
    private readonly ManifestSchemaFixture _fixture;

    public ManifestSchemaContractTests(ManifestSchemaFixture fixture)
    {
        _fixture = fixture;
    }

    [Fact]
    public void Schema_ConformsTo_Draft202012MetaSchema()
    {
        using var schemaDoc = JsonDocument.Parse(_fixture.SchemaText);
        var root = schemaDoc.RootElement;

        Assert.Equal("https://json-schema.org/draft/2020-12/schema", root.GetProperty("$schema").GetString());
        Assert.True(root.TryGetProperty("$defs", out _), "Schema must use Draft 2020-12 $defs.");
        Assert.False(root.TryGetProperty("definitions", out _), "Schema must not use legacy Draft-07 definitions.");
        Assert.False(root.GetProperty("unevaluatedProperties").GetBoolean());

        var metaResult = MetaSchemas.Draft202012.Evaluate(
            root,
            new EvaluationOptions { OutputFormat = OutputFormat.List });

        Assert.True(metaResult.IsValid, FormatErrors(metaResult));
    }

    [Fact]
    public async Task Schema_IsolatedSchemaRegistry_AllowsRepeatedBuildsInParallel()
    {
        var tasks = Enumerable.Range(0, 8)
            .Select(_ => Task.Run(() => ManifestSchemaFixture.BuildSchema(_fixture.SchemaText)))
            .ToArray();

        var schemas = await Task.WhenAll(tasks);
        Assert.Equal(8, schemas.Length);
        Assert.All(schemas, Assert.NotNull);
    }

    [Theory]
    [MemberData(nameof(GetRealisticValidYamlManifests))]
    public void Schema_Accepts_RealisticManifestSamples(string scenarioName, string yaml)
    {
        var result = _fixture.EvaluateYaml(yaml);
        Assert.True(result.IsValid, $"Scenario '{scenarioName}' should be valid but failed: {FormatErrors(result)}");
    }

    [Fact]
    public void ValidManifest_InheritedTopLevelDpapi_WithExplicitPortableCopyOverride_Passes()
    {
        const string yaml = """
            schemaVersion: "1.0"
            id: dpapi-mixed-override
            name: Mixed DPAPI App
            description: Top-level DPAPI manifest where one rule explicitly overrides classification to portable.
            category: custom
            detect:
              paths:
                - '%APPDATA%\MixedApp'
            classification: dpapi
            paths:
              - id: auth-cookies
                path: '%APPDATA%\MixedApp\Cookies'
                kind: file
                migrateAction: skipDpapiWithGuidance
                sanitizeAction: delete
                dpapiGuidance: Sign in again on the target PC after migration completes.
              - id: ui-layout
                path: '%APPDATA%\MixedApp\layout.json'
                kind: file
                classification: portable
                migrateAction: copy
                sanitizeAction: preserveClean
            registryKeys:
              - id: agent-keys
                hive: HKCU
                subKey: Software\MixedApp\Keys
                migrateAction: exclude
                sanitizeAction: delete
            backupRules:
              includeInSnapshot: true
              includeInPersonalClone: true
              encryptRequired: true
            migrateRules:
              autoRestore: true
              dpapiGuidance: Re-authenticate inside MixedApp on the new PC.
            sanitizeRules:
              defaultResaleAction: KeepClean
            """;

        var result = _fixture.EvaluateYaml(yaml);
        Assert.True(result.IsValid, FormatErrors(result));
    }

    [Theory]
    [InlineData("schemaVersion")]
    [InlineData("id")]
    [InlineData("name")]
    [InlineData("description")]
    [InlineData("category")]
    [InlineData("detect")]
    [InlineData("classification")]
    [InlineData("paths")]
    [InlineData("registryKeys")]
    [InlineData("backupRules")]
    [InlineData("migrateRules")]
    [InlineData("sanitizeRules")]
    public void InvalidManifest_MissingRequiredTopLevelField_Fails(string missingField)
    {
        var manifest = CreateBaselinePortableJson();
        manifest.Remove(missingField);

        var result = _fixture.EvaluateJson(manifest.ToJsonString());
        Assert.False(result.IsValid, $"Removing required top-level field '{missingField}' must fail schema validation.");
    }

    [Fact]
    public void InvalidManifest_UnknownTopLevelProperty_BlockedByUnevaluatedProperties()
    {
        var manifest = CreateBaselinePortableJson();
        manifest["unexpectedRootProp"] = "should-fail";

        var result = _fixture.EvaluateJson(manifest.ToJsonString());
        Assert.False(result.IsValid);
    }

    [Theory]
    [InlineData("detect")]
    [InlineData("paths")]
    [InlineData("registryKeys")]
    [InlineData("backupRules")]
    [InlineData("migrateRules")]
    [InlineData("sanitizeRules")]
    public void InvalidManifest_UnknownNestedProperty_BlockedByUnevaluatedProperties(string targetSection)
    {
        var manifest = CreateBaselinePortableJson();

        if (targetSection is "paths" or "registryKeys")
        {
            var firstItem = manifest[targetSection]!.AsArray()[0]!.AsObject();
            firstItem["bogusNestedField"] = true;
        }
        else
        {
            manifest[targetSection]!.AsObject()["bogusNestedField"] = true;
        }

        var result = _fixture.EvaluateJson(manifest.ToJsonString());
        Assert.False(result.IsValid, $"Unknown property inside '{targetSection}' must be rejected.");
    }

    [Theory]
    [InlineData("Windhawk")]
    [InlineData("bad_slug")]
    [InlineData("-lead")]
    [InlineData("trail-")]
    [InlineData("a--b")]
    [InlineData("")]
    [InlineData("has space")]
    [InlineData("x")]
    public void InvalidManifest_InvalidSlugId_Fails(string badSlug)
    {
        var manifest = CreateBaselinePortableJson();
        manifest["id"] = badSlug;

        var result = _fixture.EvaluateJson(manifest.ToJsonString());
        Assert.False(result.IsValid, $"Slug '{badSlug}' must fail validation.");
    }

    [Theory]
    [InlineData("2.0")]
    [InlineData("1.0.0")]
    [InlineData("")]
    public void InvalidManifest_InvalidSchemaVersionString_Fails(string badVersion)
    {
        var manifest = CreateBaselinePortableJson();
        manifest["schemaVersion"] = badVersion;

        var result = _fixture.EvaluateJson(manifest.ToJsonString());
        Assert.False(result.IsValid);
    }

    [Fact]
    public void InvalidManifest_NumericSchemaVersion_Fails()
    {
        var manifest = CreateBaselinePortableJson();
        manifest["schemaVersion"] = 1;

        var result = _fixture.EvaluateJson(manifest.ToJsonString());
        Assert.False(result.IsValid);
    }

    [Fact]
    public void InvalidManifest_EmptyDetectWithoutAlwaysPresent_Fails()
    {
        var manifest = CreateBaselinePortableJson();
        manifest["detect"] = new JsonObject();

        var result = _fixture.EvaluateJson(manifest.ToJsonString());
        Assert.False(result.IsValid);
    }

    [Theory]
    [MemberData(nameof(GetDpapiLoopholeYamlPayloads))]
    public void Schema_Rejects_DpapiLoopholes(string loopholeName, string yaml)
    {
        var result = _fixture.EvaluateYaml(yaml);
        Assert.False(result.IsValid, $"DPAPI loophole '{loopholeName}' MUST be rejected by manifest.schema.json.");
    }

    [Theory]
    [MemberData(nameof(GetSecurityAndStructuralViolationPayloads))]
    public void Schema_Rejects_SecurityAndStructuralViolations(string violationName, string yaml)
    {
        var result = _fixture.EvaluateYaml(yaml);
        Assert.False(result.IsValid, $"Violation '{violationName}' MUST be rejected by manifest.schema.json.");
    }

    [Theory]
    [InlineData(@"\\.\PhysicalDrive0")]
    [InlineData(@"\\.\GLOBALROOT\Device\HarddiskVolume1")]
    [InlineData("C:\\Users\\Alice\\a\0b")]
    [InlineData("C:\\Users\\Alice\\a\nb")]
    [InlineData("C:\\Users\\Alice\\a\r\nb")]
    [InlineData("C:\\Users\\Alice\\a\u001Fb")]
    [InlineData("C:\\Users\\Alice\\a\u007Fb")]
    [InlineData(@"C:\Users\\Alice")]
    [InlineData(@"%USERPROFILE%\\foo")]
    [InlineData(@"\\NAS\backup\\sub")]
    [InlineData(@"C:\Users\Alice ")]
    [InlineData(@"C:\Users\Alice.")]
    [InlineData(@"C:\Users\Alice \file.txt")]
    [InlineData(@"C:\Users\Alice.\file.txt")]
    [InlineData(@"C:\Users\Alice\CON")]
    [InlineData(@"C:\Users\Alice\con.txt")]
    [InlineData(@"C:\Users\Alice\CON .txt")]
    [InlineData(@"C:\Users\Alice\NUL   .json")]
    [InlineData("C:\\Users\\Alice\\COM\u00B9.txt")]
    [InlineData("C:\\Users\\Alice\\LPT\u00B3")]
    public void Schema_WindowsPathOrGlob_RejectsDeviceControlDoubleSlashTrailingAndDosDevices(string badPath)
    {
        var manifest = CreateBaselinePortableJson();
        manifest["paths"]!.AsArray()[0]!.AsObject()["path"] = badPath;

        var result = _fixture.EvaluateJson(manifest.ToJsonString());
        Assert.False(result.IsValid, $"Malicious path '{badPath}' MUST be rejected by WindowsPathOrGlob.");
    }

    [Theory]
    [InlineData(@"hklm\SOFTWARE\Windhawk")]
    [InlineData(@"hkcu\Software\App")]
    [InlineData(@"HkLm\SOFTWARE\App")]
    [InlineData(@"hkey_current_user\Software\App")]
    [InlineData(@"HKCC\System\CurrentControlSet")]
    [InlineData(@"hkcc\System")]
    [InlineData(@"HKLM")]
    [InlineData(@"hkcu")]
    [InlineData(@"SOFTWARE\..\Evil")]
    [InlineData(@"..\Evil")]
    [InlineData(@"SOFTWARE\..")]
    [InlineData(@"SOFTWARE\App\")]
    [InlineData(@"\SOFTWARE\App")]
    [InlineData(@"SOFTWARE\\App")]
    [InlineData("SOFTWARE\\App\0Bad")]
    [InlineData("SOFTWARE\\App\nBad")]
    [InlineData("SOFTWARE\\App\u001FBad")]
    [InlineData("SOFTWARE\\App\u007FBad")]
    public void Schema_RegistrySubKey_RejectsCaseInsensitiveHivesTraversalTrailingAndControlChars(string badSubKey)
    {
        var manifest = CreateBaselinePortableJson();
        manifest["registryKeys"]!.AsArray()[0]!.AsObject()["subKey"] = badSubKey;

        var result = _fixture.EvaluateJson(manifest.ToJsonString());
        Assert.False(result.IsValid, $"Malicious registry subKey '{badSubKey}' MUST be rejected by RegistrySubKey.");
    }

    [Theory]
    [InlineData(@"\..\..\EvilTask")]
    [InlineData(@"\Vendor\..\Other")]
    [InlineData("\\Vendor\\Task\0Name")]
    [InlineData("\\Vendor\\Task\nName")]
    [InlineData("\\Vendor\\Task\u001FName")]
    [InlineData("\\Vendor\\Task\u007FName")]
    public void Schema_ScheduledTaskPathPattern_RejectsTraversalAndControlChars(string badTaskPattern)
    {
        var manifest = CreateBaselinePortableJson();
        manifest["scheduledTasks"] = new JsonArray(
            new JsonObject
            {
                ["id"] = "bad-task",
                ["taskPathPattern"] = badTaskPattern
            });

        var result = _fixture.EvaluateJson(manifest.ToJsonString());
        Assert.False(result.IsValid, $"Malicious taskPathPattern '{badTaskPattern}' MUST be rejected.");
    }

    public static TheoryData<string, string> GetRealisticValidYamlManifests() => new()
    {
        {
            "windhawk-portable",
            """
            schemaVersion: "1.0"
            id: windhawk
            name: Windhawk
            description: Windows customization marketplace with compiled mods and source files.
            category: customization
            detect:
              paths:
                - 'C:\ProgramData\Windhawk'
              registryKeys:
                - 'HKLM\SOFTWARE\Windhawk'
              wingetIds:
                - RamenSoftware.Windhawk
              services:
                - Windhawk
            classification: portable
            paths:
              - id: mods-source
                path: 'C:\ProgramData\Windhawk\ModsSource'
                kind: directory
                personalPathSanitize: true
                backupAction: include
                migrateAction: copy
                sanitizeAction: scrubPersonalPaths
              - id: engine-symbols-cache
                path: 'C:\ProgramData\Windhawk\Engine\Symbols'
                kind: directory
                backupAction: exclude
                migrateAction: exclude
                sanitizeAction: preserveClean
            registryKeys:
              - id: engine-mods
                hive: HKLM
                subKey: 'SOFTWARE\Windhawk\Engine\Mods'
                personalPathSanitize: true
                backupAction: include
                migrateAction: copy
                sanitizeAction: scrubPersonalPaths
            backupRules:
              includeInSnapshot: true
              includeInPersonalClone: true
              encryptRequired: false
              excludeCaches:
                - 'Engine\Symbols\**'
            migrateRules:
              autoRestore: true
              wingetId: RamenSoftware.Windhawk
            sanitizeRules:
              defaultResaleAction: KeepClean
              stopServicesDuringModify:
                - Windhawk
              notes: Preserves compiled Windhawk mods while scrubbing seller personal paths.
            services:
              - id: windhawk-service
                serviceName: Windhawk
                captureStartupType: true
                isProtected: false
                backupAction: include
                migrateAction: copy
                sanitizeAction: preserveIntact
            """
        },
        {
            "antigravity-personal-and-dpapi",
            """
            schemaVersion: "1.0"
            id: antigravity
            name: Google Antigravity
            description: Antigravity skills, rules, plugins, MCP config, brain conversations, and OAuth state.
            category: ai-ecosystem
            detect:
              paths:
                - '%USERPROFILE%\.gemini\antigravity'
                - '%USERPROFILE%\.gemini\config'
            classification: personal
            paths:
              - id: global-skills
                path: '%USERPROFILE%\.gemini\config\skills'
                kind: directory
                classification: portable
                backupAction: include
                migrateAction: copy
                sanitizeAction: delete
              - id: brain-conversations
                path: '%USERPROFILE%\.gemini\antigravity\brain'
                kind: directory
                classification: personal
                containsSecretsRisk: true
                backupAction: include
                migrateAction: copy
                sanitizeAction: delete
              - id: mcp-oauth-tokens
                path: '%USERPROFILE%\.gemini\antigravity\mcp_oauth_tokens.json'
                kind: file
                classification: dpapi
                containsSecretsRisk: true
                backupAction: exclude
                migrateAction: skipDpapiWithGuidance
                sanitizeAction: delete
                dpapiGuidance: Re-authorize remote MCP servers in Antigravity on the new PC.
            registryKeys: []
            backupRules:
              includeInSnapshot: true
              includeInPersonalClone: true
              encryptRequired: true
            migrateRules:
              autoRestore: true
              dpapiGuidance: Sign in to Google Antigravity and re-consent MCP plugins on the target machine.
            sanitizeRules:
              defaultResaleAction: UninstallCompletely
              verifyAbsentOnAudit:
                - '%USERPROFILE%\.gemini'
            auditRules:
              forbiddenPaths:
                - '%USERPROFILE%\.gemini'
              scanPathsForPiiAndSecrets:
                - '%USERPROFILE%\.gemini\config\mcp_config.json'
            """
        },
        {
            "windows-tweaks-system-extensions",
            """
            schemaVersion: "1.0"
            id: windows-tweaks
            name: Windows System Optimizations
            description: Machine-wide HKLM tweaks, allowlisted HKCU Default NTUSER injection, services, power plans, tasks, and DISM associations.
            category: system
            detect:
              alwaysPresent: true
            classification: portable
            paths: []
            registryKeys:
              - id: explorer-advanced
                hive: HKCU
                subKey: 'Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'
                valueNames:
                  - HideFileExt
                  - TaskbarAl
                inheritToDefaultUser: true
                inheritTarget: defaultNtuser
                classification: portable
                backupAction: include
                migrateAction: copy
                sanitizeAction: injectToDefaultHive
            backupRules:
              includeInSnapshot: true
              includeInPersonalClone: true
              encryptRequired: false
            migrateRules:
              autoRestore: true
            sanitizeRules:
              defaultResaleAction: KeepIntact
              allowKeepIntactWithoutWarning: true
              notes: Contains only allowlisted non-personal Windows optimization settings.
            services:
              - id: defender-protected
                serviceName: WinDefend
                isProtected: true
                sanitizeAction: preserveIntact
            powerPlans:
              captureActiveScheme: true
              exportCustomSchemes: true
              preserveOnResale: true
              schemeGuids:
                - '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
            scheduledTasks:
              - id: non-ms-tasks
                taskPathPattern: '\*'
                excludeMicrosoft: true
                auditUserPrincipal: true
                sanitizeAction: pruneUserOwned
            startupEntries:
              - id: hklm-run
                hive: HKLM
                subKey: 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
                sanitizeAction: pruneUninstalledAndUserPaths
              - id: common-startup-folder
                folderPath: '%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup'
                sanitizeAction: pruneUninstalledAndUserPaths
            defaultAssociations:
              exportViaDism: true
              importViaDismOnResale: true
              filterRemovedApps: true
            """
        },
        {
            "browsers-multi-app-dpapi",
            """
            schemaVersion: "1.0"
            id: browsers
            name: Chromium Browsers
            description: Brave, Chrome, and Edge separation between portable preferences and ABE v20/DPAPI stores.
            category: browser
            detect:
              paths:
                - '%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data'
                - '%LOCALAPPDATA%\Google\Chrome\User Data'
            classification: personal
            apps:
              - id: brave
                name: Brave Browser
                wingetId: Brave.Brave
                defaultResaleAction: KeepClean
                stopProcesses:
                  - brave.exe
                dpapiGuidance: Use Brave Sync or export bookmarks/passwords before switching machines.
            paths:
              - id: brave-cookies
                appId: brave
                path: '%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data\*\Network\Cookies'
                kind: glob
                classification: dpapi
                migrateAction: skipDpapiWithGuidance
                sanitizeAction: delete
                dpapiGuidance: Chromium App-Bound Encryption v20 cookies cannot be copied across PCs; sign in cleanly.
            registryKeys: []
            backupRules:
              includeInSnapshot: true
              includeInPersonalClone: true
              encryptRequired: true
            migrateRules:
              autoRestore: true
              dpapiGuidance: Use official browser sync for passwords and sessions.
            sanitizeRules:
              defaultResaleAction: KeepClean
            """
        },
        {
            "gaming-comms-multi-app-dpapi",
            """
            schemaVersion: "1.0"
            id: gaming-comms
            name: Gaming, RGB & Comms Suite
            description: Steam, Epic Games, Discord, SignalRGB, PhoneBox, and LibreHardwareMonitor.
            category: gaming-comms
            detect:
              paths:
                - '%PROGRAMFILES(X86)%\Steam'
                - '%APPDATA%\discord'
                - '%APPDATA%\PhoneBox'
              services:
                - SignalRgb.Service
            classification: personal
            apps:
              - id: steam
                name: Steam
                wingetId: Valve.Steam
                defaultResaleAction: UninstallCompletely
                stopProcesses:
                  - steam.exe
                dpapiGuidance: Sign in to Steam on the new PC after restoring portable userdata configs.
              - id: signalrgb
                name: SignalRGB
                defaultResaleAction: UninstallCompletely
                stopProcesses:
                  - SignalRgb.exe
                stopAndDeleteServicesOnUninstall:
                  - SignalRgb.Service
                removeAppxPatternsOnUninstall:
                  - '*WhirlwindFX*'
              - id: libre-hardware-monitor
                name: LibreHardwareMonitor
                defaultResaleAction: KeepClean
                allowKeepIntactWithoutWarning: true
                notes: Portable hardware telemetry utility with no personal account data.
            paths:
              - id: steam-local-vdf
                appId: steam
                path: '%PROGRAMFILES(X86)%\Steam\config\local.vdf'
                kind: file
                classification: dpapi
                containsSecretsRisk: true
                backupAction: exclude
                migrateAction: skipDpapiWithGuidance
                sanitizeAction: delete
                dpapiGuidance: Steam local.vdf is machine-bound via DPAPI; sign in cleanly on the target PC.
              - id: discord-leveldb
                path: '%APPDATA%\discord\Local Storage\leveldb'
                kind: directory
                classification: dpapi
                containsSecretsRisk: true
                backupAction: exclude
                migrateAction: skipDpapiWithGuidance
                sanitizeAction: delete
                dpapiGuidance: Discord Electron safeStorage tokens are DPAPI-bound; log in again on target PC.
              - id: phonebox-config-bak
                path: '%APPDATA%\PhoneBox\config.json.bak'
                kind: file
                classification: personal
                containsSecretsRisk: true
                backupAction: include
                migrateAction: copy
                sanitizeAction: delete
            registryKeys:
              - id: steam-user
                appId: steam
                hive: HKCU
                subKey: 'Software\Valve\Steam'
                classification: personal
                backupAction: include
                migrateAction: exclude
                sanitizeAction: delete
            backupRules:
              includeInSnapshot: true
              includeInPersonalClone: true
              encryptRequired: true
            migrateRules:
              autoRestore: true
              dpapiGuidance: Re-authenticate Steam, Epic Games, and Discord after migrating portable settings.
            sanitizeRules:
              defaultResaleAction: UninstallCompletely
              stopAndDeleteServicesOnUninstall:
                - SignalRgb.Service
              removeAppxPatternsOnUninstall:
                - '*SignalRgb*'
              verifyAbsentOnAudit:
                - '%APPDATA%\PhoneBox\config.json.bak'
                - '%APPDATA%\discord'
            """
        },
        {
            "dev-tools-ssh-terminal-vscode",
            """
            schemaVersion: "1.0"
            id: dev-tools
            name: Developer Toolchain
            description: Git, OpenSSH, GPG, VS Code, PowerShell profiles, and Windows Terminal.
            category: dev-tools
            detect:
              paths:
                - '%USERPROFILE%\.ssh'
                - '%USERPROFILE%\.gnupg'
                - '%LOCALAPPDATA%\Packages\Microsoft.WindowsTerminal_*\LocalState\settings.json'
              registryKeys:
                - 'HKCU\Software\OpenSSH\Agent\Keys'
            classification: personal
            paths:
              - id: ssh-keys
                path: '%USERPROFILE%\.ssh'
                kind: directory
                classification: personal
                containsSecretsRisk: true
                backupAction: include
                migrateAction: copy
                sanitizeAction: delete
              - id: gpg-keyring
                path: '%USERPROFILE%\.gnupg'
                kind: directory
                classification: personal
                containsSecretsRisk: true
                backupAction: include
                migrateAction: copy
                sanitizeAction: delete
              - id: windows-terminal-store
                path: '%LOCALAPPDATA%\Packages\Microsoft.WindowsTerminal_*\LocalState\settings.json'
                kind: glob
                classification: portable
                backupAction: include
                migrateAction: copy
                sanitizeAction: preserveClean
              - id: vscode-secrets-db
                path: '%APPDATA%\Code\User\globalStorage\state.vscdb'
                kind: file
                classification: dpapi
                containsSecretsRisk: true
                backupAction: exclude
                migrateAction: skipDpapiWithGuidance
                sanitizeAction: delete
                dpapiGuidance: VS Code secret:// entries use Electron DPAPI safeStorage; sign in with Settings Sync.
              - id: psreadline-history
                path: '%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
                kind: file
                classification: personal
                containsSecretsRisk: true
                backupAction: include
                migrateAction: exclude
                sanitizeAction: delete
            registryKeys:
              - id: openssh-agent-keys
                hive: HKCU
                subKey: 'Software\OpenSSH\Agent\Keys'
                classification: dpapi
                containsSecretsRisk: true
                backupAction: exclude
                migrateAction: skipDpapiWithGuidance
                sanitizeAction: delete
                dpapiGuidance: Windows OpenSSH ssh-agent keys are DPAPI-protected; re-add via ssh-add on target PC.
            backupRules:
              includeInSnapshot: true
              includeInPersonalClone: true
              encryptRequired: true
            migrateRules:
              autoRestore: true
              dpapiGuidance: Re-add SSH agent keys and re-authenticate Git Credential Manager and VS Code on target PC.
            sanitizeRules:
              defaultResaleAction: UninstallCompletely
              verifyAbsentOnAudit:
                - '%USERPROFILE%\.ssh'
                - '%USERPROFILE%\.gnupg'
            """
        }
    };

    public static TheoryData<string, string> GetDpapiLoopholeYamlPayloads() => new()
    {
        {
            "explicit-path-dpapi-copy",
            """
            schemaVersion: "1.0"
            id: bad-dpapi-1
            name: Bad DPAPI Path Copy
            description: Explicitly marks path dpapi with migrateAction copy.
            category: browser
            detect: { alwaysPresent: true }
            classification: portable
            paths:
              - id: cookies
                path: '%LOCALAPPDATA%\App\Cookies'
                kind: file
                classification: dpapi
                migrateAction: copy
                sanitizeAction: delete
            registryKeys: []
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: true }
            migrateRules: { autoRestore: true }
            sanitizeRules: { defaultResaleAction: KeepClean }
            """
        },
        {
            "explicit-path-dpapi-missing-migrateAction",
            """
            schemaVersion: "1.0"
            id: bad-dpapi-2
            name: Bad DPAPI Missing MigrateAction
            description: Explicitly marks path dpapi without migrateAction.
            category: browser
            detect: { alwaysPresent: true }
            classification: portable
            paths:
              - id: cookies
                path: '%LOCALAPPDATA%\App\Cookies'
                kind: file
                classification: dpapi
                sanitizeAction: delete
            registryKeys: []
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: true }
            migrateRules: { autoRestore: true }
            sanitizeRules: { defaultResaleAction: KeepClean }
            """
        },
        {
            "explicit-registry-dpapi-copy",
            """
            schemaVersion: "1.0"
            id: bad-dpapi-3
            name: Bad DPAPI Registry Copy
            description: Explicitly marks OpenSSH agent registry key dpapi with migrateAction copy.
            category: dev-tools
            detect: { alwaysPresent: true }
            classification: portable
            paths: []
            registryKeys:
              - id: openssh-keys
                hive: HKCU
                subKey: 'Software\OpenSSH\Agent\Keys'
                classification: dpapi
                migrateAction: copy
                sanitizeAction: delete
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: true }
            migrateRules: { autoRestore: true }
            sanitizeRules: { defaultResaleAction: KeepClean }
            """
        },
        {
            "inherited-toplevel-dpapi-path-copy",
            """
            schemaVersion: "1.0"
            id: bad-dpapi-4
            name: Inherited Top-Level DPAPI Path Copy
            description: Inherits top-level dpapi on path rule and attempts migrateAction copy.
            category: custom
            detect: { alwaysPresent: true }
            classification: dpapi
            paths:
              - id: local-state
                path: '%LOCALAPPDATA%\App\Local State'
                kind: file
                migrateAction: copy
                sanitizeAction: delete
            registryKeys: []
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: true }
            migrateRules:
              autoRestore: false
              dpapiGuidance: Re-authenticate manually on target machine.
            sanitizeRules: { defaultResaleAction: UninstallCompletely }
            """
        },
        {
            "inherited-toplevel-dpapi-registry-copy",
            """
            schemaVersion: "1.0"
            id: bad-dpapi-5a
            name: Inherited Top-Level DPAPI Registry Copy
            description: Inherits top-level dpapi on registry rule and sets migrateAction copy.
            category: custom
            detect: { alwaysPresent: true }
            classification: dpapi
            paths: []
            registryKeys:
              - id: secret-reg
                hive: HKCU
                subKey: 'Software\OpenSSH\Agent\Keys'
                migrateAction: copy
                sanitizeAction: delete
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: true }
            migrateRules:
              autoRestore: false
              dpapiGuidance: Re-add SSH keys with ssh-add on the new PC.
            sanitizeRules: { defaultResaleAction: UninstallCompletely }
            """
        },
        {
            "inherited-toplevel-dpapi-registry-missing-migrateAction",
            """
            schemaVersion: "1.0"
            id: bad-dpapi-5
            name: Inherited Top-Level DPAPI Registry Missing MigrateAction
            description: Inherits top-level dpapi on registry rule and omits migrateAction.
            category: custom
            detect: { alwaysPresent: true }
            classification: dpapi
            paths: []
            registryKeys:
              - id: secret-reg
                hive: HKCU
                subKey: 'Software\OpenSSH\Agent\Keys'
                sanitizeAction: delete
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: true }
            migrateRules:
              autoRestore: false
              dpapiGuidance: Re-add SSH keys with ssh-add on the new PC.
            sanitizeRules: { defaultResaleAction: UninstallCompletely }
            """
        },
        {
            "skipDpapiWithGuidance-missing-guidance",
            """
            schemaVersion: "1.0"
            id: bad-dpapi-6
            name: Missing DPAPI Guidance Text
            description: Uses skipDpapiWithGuidance without providing dpapiGuidance text.
            category: browser
            detect: { alwaysPresent: true }
            classification: personal
            paths:
              - id: cookies
                path: '%LOCALAPPDATA%\App\Cookies'
                kind: file
                classification: dpapi
                migrateAction: skipDpapiWithGuidance
                sanitizeAction: delete
            registryKeys: []
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: true }
            migrateRules: { autoRestore: true }
            sanitizeRules: { defaultResaleAction: KeepClean }
            """
        },
        {
            "explicit-dpapi-non-delete-sanitizeAction",
            """
            schemaVersion: "1.0"
            id: bad-dpapi-7
            name: DPAPI PreserveIntact Forbidden
            description: Attempts preserveIntact on a DPAPI item.
            category: browser
            detect: { alwaysPresent: true }
            classification: personal
            paths:
              - id: cookies
                path: '%LOCALAPPDATA%\App\Cookies'
                kind: file
                classification: dpapi
                migrateAction: exclude
                sanitizeAction: preserveIntact
            registryKeys: []
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: true }
            migrateRules: { autoRestore: true }
            sanitizeRules: { defaultResaleAction: KeepClean }
            """
        },
        {
            "inherited-dpapi-non-delete-sanitizeAction",
            """
            schemaVersion: "1.0"
            id: bad-dpapi-8
            name: Inherited DPAPI PreserveClean Forbidden
            description: Inherits top-level dpapi and sets sanitizeAction preserveClean.
            category: custom
            detect: { alwaysPresent: true }
            classification: dpapi
            paths:
              - id: vault-blob
                path: '%LOCALAPPDATA%\App\vault.bin'
                kind: file
                migrateAction: exclude
                sanitizeAction: preserveClean
            registryKeys: []
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: true }
            migrateRules:
              autoRestore: false
              dpapiGuidance: Sign in cleanly on the new PC.
            sanitizeRules: { defaultResaleAction: UninstallCompletely }
            """
        },
        {
            "explicit-path-dpapi-omitted-sanitizeAction",
            """
            schemaVersion: "1.0"
            id: bad-dpapi-9
            name: Explicit Path DPAPI Omitted SanitizeAction
            description: Explicit dpapi path item sets migrateAction exclude but omits sanitizeAction.
            category: browser
            detect: { alwaysPresent: true }
            classification: portable
            paths:
              - id: cookies
                path: '%LOCALAPPDATA%\App\Cookies'
                kind: file
                classification: dpapi
                migrateAction: exclude
            registryKeys: []
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: true }
            migrateRules: { autoRestore: true }
            sanitizeRules: { defaultResaleAction: KeepClean }
            """
        },
        {
            "inherited-path-dpapi-omitted-sanitizeAction",
            """
            schemaVersion: "1.0"
            id: bad-dpapi-10
            name: Inherited Path DPAPI Omitted SanitizeAction
            description: Inherited top-level dpapi path item sets migrateAction exclude but omits sanitizeAction.
            category: custom
            detect: { alwaysPresent: true }
            classification: dpapi
            paths:
              - id: vault-blob
                path: '%LOCALAPPDATA%\App\vault.bin'
                kind: file
                migrateAction: exclude
            registryKeys: []
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: true }
            migrateRules:
              autoRestore: false
              dpapiGuidance: Sign in cleanly on the new PC.
            sanitizeRules: { defaultResaleAction: UninstallCompletely }
            """
        },
        {
            "explicit-registry-dpapi-omitted-sanitizeAction",
            """
            schemaVersion: "1.0"
            id: bad-dpapi-11
            name: Explicit Registry DPAPI Omitted SanitizeAction
            description: Explicit dpapi registry item sets migrateAction exclude but omits sanitizeAction.
            category: dev-tools
            detect: { alwaysPresent: true }
            classification: portable
            paths: []
            registryKeys:
              - id: ssh-agent
                hive: HKCU
                subKey: 'Software\OpenSSH\Agent\Keys'
                classification: dpapi
                migrateAction: exclude
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: true }
            migrateRules: { autoRestore: true }
            sanitizeRules: { defaultResaleAction: KeepClean }
            """
        },
        {
            "inherited-registry-dpapi-omitted-sanitizeAction",
            """
            schemaVersion: "1.0"
            id: bad-dpapi-12
            name: Inherited Registry DPAPI Omitted SanitizeAction
            description: Inherited top-level dpapi registry item sets migrateAction exclude but omits sanitizeAction.
            category: dev-tools
            detect: { alwaysPresent: true }
            classification: dpapi
            paths: []
            registryKeys:
              - id: ssh-agent
                hive: HKCU
                subKey: 'Software\OpenSSH\Agent\Keys'
                migrateAction: exclude
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: true }
            migrateRules:
              autoRestore: false
              dpapiGuidance: Re-add SSH keys on target PC.
            sanitizeRules: { defaultResaleAction: UninstallCompletely }
            """
        },
        {
            "whitespace-only-toplevel-dpapiGuidance",
            """
            schemaVersion: "1.0"
            id: bad-dpapi-13
            name: Whitespace Only Top-Level Guidance
            description: Uses 10 spaces as top-level dpapiGuidance.
            category: custom
            detect: { alwaysPresent: true }
            classification: dpapi
            paths: []
            registryKeys: []
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: true }
            migrateRules:
              autoRestore: false
              dpapiGuidance: "          "
            sanitizeRules: { defaultResaleAction: UninstallCompletely }
            """
        },
        {
            "whitespace-only-item-dpapiGuidance",
            """
            schemaVersion: "1.0"
            id: bad-dpapi-14
            name: Whitespace Only Item Guidance
            description: Uses 10 spaces as item-level dpapiGuidance.
            category: browser
            detect: { alwaysPresent: true }
            classification: personal
            paths:
              - id: cookies
                path: '%LOCALAPPDATA%\App\Cookies'
                kind: file
                classification: dpapi
                migrateAction: skipDpapiWithGuidance
                sanitizeAction: delete
                dpapiGuidance: "          "
            registryKeys: []
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: true }
            migrateRules: { autoRestore: true }
            sanitizeRules: { defaultResaleAction: KeepClean }
            """
        }
    };

    public static TheoryData<string, string> GetSecurityAndStructuralViolationPayloads() => new()
    {
        {
            "personal-without-encryptRequired",
            """
            schemaVersion: "1.0"
            id: unencrypted-personal
            name: Unencrypted Personal
            description: Personal manifest attempting encryptRequired false.
            category: ai-ecosystem
            detect: { alwaysPresent: true }
            classification: personal
            paths: []
            registryKeys: []
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: false }
            migrateRules: { autoRestore: true }
            sanitizeRules: { defaultResaleAction: UninstallCompletely }
            """
        },
        {
            "containsSecretsRisk-without-encryptRequired",
            """
            schemaVersion: "1.0"
            id: unencrypted-secret-risk
            name: Unencrypted Secret Risk
            description: Portable manifest with containsSecretsRisk true but encryptRequired false.
            category: dev-tools
            detect: { alwaysPresent: true }
            classification: portable
            paths:
              - id: mcp-config
                path: '%USERPROFILE%\.gemini\config\mcp_config.json'
                kind: file
                containsSecretsRisk: true
            registryKeys: []
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: false }
            migrateRules: { autoRestore: true }
            sanitizeRules: { defaultResaleAction: KeepClean }
            """
        },
        {
            "hklm-inject-default-hive-forbidden",
            """
            schemaVersion: "1.0"
            id: bad-hklm-default
            name: HKLM Default Hive Injection
            description: Attempts injectToDefaultHive on HKLM key.
            category: system
            detect: { alwaysPresent: true }
            classification: portable
            paths: []
            registryKeys:
              - id: bad-key
                hive: HKLM
                subKey: 'SOFTWARE\Test'
                sanitizeAction: injectToDefaultHive
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: false }
            migrateRules: { autoRestore: true }
            sanitizeRules: { defaultResaleAction: KeepClean }
            """
        },
        {
            "personal-inheritToDefaultUser-without-portable-override",
            """
            schemaVersion: "1.0"
            id: bad-personal-default
            name: Personal Inherit Without Portable Override
            description: Top-level personal manifest injects HKCU key into Default NTUSER without portable override.
            category: system
            detect: { alwaysPresent: true }
            classification: personal
            paths: []
            registryKeys:
              - id: leak-key
                hive: HKCU
                subKey: 'Software\Test'
                inheritToDefaultUser: true
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: true }
            migrateRules: { autoRestore: true }
            sanitizeRules: { defaultResaleAction: KeepClean }
            """
        },
        {
            "dependentRequired-inheritTarget-without-inheritToDefaultUser",
            """
            schemaVersion: "1.0"
            id: bad-dependent-inherit
            name: Missing InheritToDefaultUser
            description: Sets inheritTarget without inheritToDefaultUser.
            category: system
            detect: { alwaysPresent: true }
            classification: portable
            paths: []
            registryKeys:
              - id: explorer
                hive: HKCU
                subKey: 'Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'
                inheritTarget: defaultNtuser
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: false }
            migrateRules: { autoRestore: true }
            sanitizeRules: { defaultResaleAction: KeepClean }
            """
        },
        {
            "dependentRequired-startup-hive-without-subKey",
            """
            schemaVersion: "1.0"
            id: bad-startup-dependent
            name: Missing Startup SubKey
            description: Sets hive on startup rule without subKey.
            category: system
            detect: { alwaysPresent: true }
            classification: portable
            paths: []
            registryKeys: []
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: false }
            migrateRules: { autoRestore: true }
            sanitizeRules: { defaultResaleAction: KeepClean }
            startupEntries:
              - id: broken-run
                hive: HKLM
            """
        },
        {
            "path-traversal-rejected",
            """
            schemaVersion: "1.0"
            id: bad-traversal
            name: Path Traversal
            description: Contains parent directory traversal segment.
            category: custom
            detect: { alwaysPresent: true }
            classification: portable
            paths:
              - id: escape
                path: 'C:\Users\..\Windows\System32'
                kind: directory
            registryKeys: []
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: false }
            migrateRules: { autoRestore: true }
            sanitizeRules: { defaultResaleAction: KeepClean }
            """
        },
        {
            "wildcard-on-file-kind-rejected",
            """
            schemaVersion: "1.0"
            id: bad-wildcard-file
            name: Wildcard On File
            description: Uses wildcard * while kind is file instead of glob.
            category: custom
            detect: { alwaysPresent: true }
            classification: portable
            paths:
              - id: wildcard-file
                path: '%APPDATA%\App\*.json'
                kind: file
            registryKeys: []
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: false }
            migrateRules: { autoRestore: true }
            sanitizeRules: { defaultResaleAction: KeepClean }
            """
        },
        {
            "subKey-with-hive-prefix-rejected",
            """
            schemaVersion: "1.0"
            id: bad-subkey-prefix
            name: SubKey Prefix
            description: Includes HKLM prefix inside subKey.
            category: system
            detect: { alwaysPresent: true }
            classification: portable
            paths: []
            registryKeys:
              - id: bad-reg
                hive: HKLM
                subKey: 'HKLM\SOFTWARE\Windhawk'
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: false }
            migrateRules: { autoRestore: true }
            sanitizeRules: { defaultResaleAction: KeepClean }
            """
        },
        {
            "protected-service-delete-rejected",
            """
            schemaVersion: "1.0"
            id: bad-protected-service
            name: Delete Protected Service
            description: Attempts stopAndDeleteOnUninstall on a protected OS service.
            category: system
            detect: { alwaysPresent: true }
            classification: portable
            paths: []
            registryKeys: []
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: false }
            migrateRules: { autoRestore: true }
            sanitizeRules: { defaultResaleAction: KeepClean }
            services:
              - id: defender
                serviceName: WinDefend
                isProtected: true
                sanitizeAction: stopAndDeleteOnUninstall
            """
        },
        {
            "allowKeepIntactWithoutWarning-missing-notes",
            """
            schemaVersion: "1.0"
            id: bad-keep-intact-no-notes
            name: Missing KeepIntact Justification
            description: Sets allowKeepIntactWithoutWarning true without notes.
            category: custom
            detect: { alwaysPresent: true }
            classification: portable
            paths: []
            registryKeys: []
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: false }
            migrateRules: { autoRestore: true }
            sanitizeRules:
              defaultResaleAction: KeepIntact
              allowKeepIntactWithoutWarning: true
            """
        },
        {
            "invalid-enum-value",
            """
            schemaVersion: "1.0"
            id: bad-enum
            name: Invalid Enum
            description: Uses unknown classification enum value.
            category: custom
            detect: { alwaysPresent: true }
            classification: secret-unknown
            paths: []
            registryKeys: []
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: false }
            migrateRules: { autoRestore: true }
            sanitizeRules: { defaultResaleAction: KeepClean }
            """
        },
        {
            "dpapi-toplevel-allowKeepIntactWithoutWarning-forbidden",
            """
            schemaVersion: "1.0"
            id: bad-keep-intact-dpapi
            name: DPAPI KeepIntact Without Warning
            description: Top-level dpapi manifest attempts allowKeepIntactWithoutWarning true.
            category: custom
            detect: { alwaysPresent: true }
            classification: dpapi
            paths: []
            registryKeys: []
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: true }
            migrateRules:
              autoRestore: false
              dpapiGuidance: Re-authenticate cleanly on the target machine.
            sanitizeRules:
              defaultResaleAction: KeepIntact
              allowKeepIntactWithoutWarning: true
              notes: Attempted bypass on DPAPI manifest.
            """
        },
        {
            "personal-toplevel-allowKeepIntactWithoutWarning-forbidden",
            """
            schemaVersion: "1.0"
            id: bad-keep-intact-personal
            name: Personal KeepIntact Without Warning
            description: Top-level personal manifest attempts allowKeepIntactWithoutWarning true.
            category: ai-ecosystem
            detect: { alwaysPresent: true }
            classification: personal
            paths: []
            registryKeys: []
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: true }
            migrateRules: { autoRestore: true }
            sanitizeRules:
              defaultResaleAction: KeepIntact
              allowKeepIntactWithoutWarning: true
              notes: Attempted bypass on personal manifest.
            """
        },
        {
            "secrets-risk-item-allowKeepIntactWithoutWarning-forbidden",
            """
            schemaVersion: "1.0"
            id: bad-keep-intact-secret-item
            name: Secret Risk Item KeepIntact Without Warning
            description: Portable manifest with containsSecretsRisk true item attempts allowKeepIntactWithoutWarning true.
            category: dev-tools
            detect: { alwaysPresent: true }
            classification: portable
            paths:
              - id: mcp-config
                path: '%USERPROFILE%\.gemini\config\mcp_config.json'
                kind: file
                containsSecretsRisk: true
            registryKeys: []
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: true }
            migrateRules: { autoRestore: true }
            sanitizeRules:
              defaultResaleAction: KeepIntact
              allowKeepIntactWithoutWarning: true
              notes: Attempted bypass when secrets risk exists.
            """
        },
        {
            "default-hive-injection-with-containsSecretsRisk-forbidden",
            """
            schemaVersion: "1.0"
            id: bad-default-hive-secrets
            name: Default Hive Injection With Secrets Risk
            description: Attempts inheritToDefaultUser and injectToDefaultHive on a registry key marked containsSecretsRisk true.
            category: system
            detect: { alwaysPresent: true }
            classification: portable
            paths: []
            registryKeys:
              - id: risky-key
                hive: HKCU
                subKey: 'Software\Vendor\SecretPref'
                classification: portable
                containsSecretsRisk: true
                inheritToDefaultUser: true
                sanitizeAction: injectToDefaultHive
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: true }
            migrateRules: { autoRestore: true }
            sanitizeRules: { defaultResaleAction: KeepClean }
            """
        },
        {
            "startup-entry-mixing-registry-and-folder-forbidden",
            """
            schemaVersion: "1.0"
            id: bad-mixed-startup
            name: Mixed Startup Entry
            description: Startup rule mixes hive+subKey and folderPath in one entry.
            category: system
            detect: { alwaysPresent: true }
            classification: portable
            paths: []
            registryKeys: []
            backupRules: { includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: false }
            migrateRules: { autoRestore: true }
            sanitizeRules: { defaultResaleAction: KeepClean }
            startupEntries:
              - id: mixed-entry
                hive: HKLM
                subKey: 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
                folderPath: '%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup'
            """
        }
    };

    private static JsonObject CreateBaselinePortableJson()
    {
        return new JsonObject
        {
            ["schemaVersion"] = "1.0",
            ["id"] = "baseline-portable",
            ["name"] = "Baseline Portable App",
            ["description"] = "Valid baseline manifest for contract mutation tests.",
            ["category"] = "custom",
            ["detect"] = new JsonObject
            {
                ["paths"] = new JsonArray(@"C:\ProgramData\BaselineApp")
            },
            ["classification"] = "portable",
            ["paths"] = new JsonArray(
                new JsonObject
                {
                    ["id"] = "config-file",
                    ["path"] = @"C:\ProgramData\BaselineApp\config.json",
                    ["kind"] = "file"
                }),
            ["registryKeys"] = new JsonArray(
                new JsonObject
                {
                    ["id"] = "settings-key",
                    ["hive"] = "HKLM",
                    ["subKey"] = @"SOFTWARE\BaselineApp"
                }),
            ["backupRules"] = new JsonObject
            {
                ["includeInSnapshot"] = true,
                ["includeInPersonalClone"] = true,
                ["encryptRequired"] = false
            },
            ["migrateRules"] = new JsonObject
            {
                ["autoRestore"] = true
            },
            ["sanitizeRules"] = new JsonObject
            {
                ["defaultResaleAction"] = "KeepClean"
            }
        };
    }

    private static string FormatErrors(EvaluationResults result)
    {
        if (result.IsValid)
        {
            return "Valid";
        }

        var lines = (result.Details ?? [])
            .Where(d => !d.IsValid && d.Errors is { Count: > 0 })
            .SelectMany(d => d.Errors!.Select(kvp => $"{d.InstanceLocation} [{kvp.Key}]: {kvp.Value}"))
            .ToArray();

        return lines.Length > 0 ? string.Join("; ", lines) : "Schema evaluation failed without detailed errors.";
    }
}
