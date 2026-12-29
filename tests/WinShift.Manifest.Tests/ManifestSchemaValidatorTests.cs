using System.Text;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Manifests;

namespace WinShift.Manifest.Tests;

public sealed class ManifestSchemaValidatorTests
{
    private const string ValidPortableYaml = """
        schemaVersion: "1.0"
        id: sample-portable
        name: Sample Portable App
        description: Minimal portable app manifest for validator testing.
        category: custom
        detect:
          paths:
            - '%PROGRAMDATA%\SampleApp'
        classification: portable
        paths:
          - id: config-file
            path: '%APPDATA%\SampleApp\config.json'
            kind: file
        registryKeys:
          - id: settings-key
            hive: HKLM
            subKey: 'SOFTWARE\SampleApp'
        backupRules:
          includeInSnapshot: true
          includeInPersonalClone: true
          encryptRequired: false
        migrateRules:
          autoRestore: true
        sanitizeRules:
          defaultResaleAction: KeepClean
        """;

    [Fact]
    public void Validate_ValidYaml_MapsAllFieldsAndSchemaTrueDefaults()
    {
        var validator = new ManifestSchemaValidator();
        const string yaml = """
            schemaVersion: "1.0"
            id: full-defaults-check
            name: Full Defaults Check
            description: Verifies explicit mapping and all six schema true defaults.
            category: ai-ecosystem
            detect:
              alwaysPresent: true
              paths:
                - '%USERPROFILE%\.sample'
              registryKeys:
                - 'HKCU\Software\Sample'
              wingetIds:
                - 'Vendor.SampleApp'
              appxPackages:
                - '*SampleApp*'
              services:
                - 'SampleSvc'
            classification: personal
            apps:
              - id: sample-sub
                name: Sample Sub
                defaultResaleAction: UninstallCompletely
                wingetId: 'Vendor.SampleApp'
                dpapiGuidance: 'Sign in cleanly on target PC after migration.'
            paths:
              - id: main-path
                appId: sample-sub
                path: '%USERPROFILE%\.sample\data'
                kind: directory
              - id: dpapi-token
                appId: sample-sub
                path: '%USERPROFILE%\.sample\token.bin'
                kind: file
                classification: dpapi
                optional: false
                containsSecretsRisk: true
                backupAction: exclude
                migrateAction: skipDpapiWithGuidance
                sanitizeAction: delete
                dpapiGuidance: 'Re-authenticate on the new PC.'
            registryKeys:
              - id: reg-portable
                appId: sample-sub
                hive: HKCU
                subKey: 'Software\Sample\Portable'
                classification: portable
                inheritToDefaultUser: true
                inheritTarget: defaultNtuser
                sanitizeAction: injectToDefaultHive
            services:
              - id: svc-one
                appId: sample-sub
                serviceName: SampleSvc
                sanitizeAction: preserveIntact
            powerPlans:
              captureActiveScheme: true
              exportCustomSchemes: true
              preserveOnResale: true
              schemeGuids:
                - '381b4222-f694-41f0-9685-ff5bb260df2e'
            scheduledTasks:
              - id: task-one
                appId: sample-sub
                taskPathPattern: '\SampleTask*'
                sanitizeAction: pruneUserOwned
            startupEntries:
              - id: startup-reg
                appId: sample-sub
                hive: HKLM
                subKey: 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
                sanitizeAction: pruneUninstalledAndUserPaths
              - id: startup-folder
                appId: sample-sub
                folderPath: '%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup'
                sanitizeAction: delete
            defaultAssociations:
              exportViaDism: true
              importViaDismOnResale: true
            auditRules:
              forbiddenPaths:
                - '%USERPROFILE%\.sample'
              customSecretPatterns:
                - 'SAMPLE_[A-Z0-9]{16}'
            backupRules:
              includeInSnapshot: true
              includeInPersonalClone: true
              encryptRequired: true
              excludeCaches:
                - 'Cache\**'
            migrateRules:
              autoRestore: true
              wingetId: 'Vendor.SampleApp'
              dpapiGuidance: 'Sign back in on the destination machine.'
              crossMachineWarnings:
                - 'DPAPI tokens will not copy across machines.'
            sanitizeRules:
              defaultResaleAction: UninstallCompletely
              allowKeepIntactWithoutWarning: false
              stopProcesses:
                - 'sample.exe'
            """;

        var result = validator.Validate(yaml, isYaml: true, sourceFile: @"C:\manifests\full.yaml");

        Assert.True(result.IsValid, string.Join("; ", result.Errors.Select(e => $"{e.InstanceLocation} [{e.Keyword}]: {e.Message}")));
        Assert.Empty(result.Errors);
        Assert.NotNull(result.Manifest);

        var m = result.Manifest!;
        Assert.Equal("1.0", m.SchemaVersion);
        Assert.Equal("full-defaults-check", m.Id);
        Assert.Equal(ManifestCategory.AiEcosystem, m.Category);
        Assert.Equal(DataClassification.Personal, m.Classification);
        Assert.Equal(@"C:\manifests\full.yaml", m.SourceFilePath);

        // Verify ALL 6 schema `= true` defaults when omitted in YAML
        Assert.True(m.Paths[0].Optional);
        Assert.False(m.Paths[1].Optional);
        Assert.True(m.RegistryKeys[0].Optional);
        Assert.True(m.Services[0].CaptureStartupType);
        Assert.True(m.ScheduledTasks[0].ExcludeMicrosoft);
        Assert.True(m.ScheduledTasks[0].AuditUserPrincipal);
        Assert.NotNull(m.DefaultAssociations);
        Assert.True(m.DefaultAssociations!.FilterRemovedApps);

        Assert.Equal(RegistryHive.Hkcu, m.RegistryKeys[0].Hive);
        Assert.Equal(RegistryInheritTarget.DefaultNtuser, m.RegistryKeys[0].InheritTarget);
        Assert.Equal(ManifestRegistrySanitizeAction.InjectToDefaultHive, m.RegistryKeys[0].SanitizeAction);
        Assert.Equal(ManifestMigrateAction.SkipDpapiWithGuidance, m.Paths[1].MigrateAction);
        Assert.Equal(ResalePolicyChoice.UninstallCompletely, m.SanitizeRules.DefaultResaleAction);
        Assert.Equal(2, m.StartupEntries.Count);
        Assert.Equal(RegistryHive.Hklm, m.StartupEntries[0].Hive);
        Assert.Equal(@"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup", m.StartupEntries[1].FolderPath);
    }

    [Fact]
    public async Task ValidateAsync_ValidJson_SucceedsAndMapsManifest()
    {
        var validator = new ManifestSchemaValidator();
        const string json = """
            {
              "schemaVersion": "1.0",
              "id": "json-sample",
              "name": "JSON Sample",
              "description": "Valid JSON manifest.",
              "category": "dev-tools",
              "detect": { "alwaysPresent": true },
              "classification": "portable",
              "paths": [],
              "registryKeys": [],
              "backupRules": {
                "includeInSnapshot": true,
                "includeInPersonalClone": true,
                "encryptRequired": false
              },
              "migrateRules": { "autoRestore": true },
              "sanitizeRules": { "defaultResaleAction": "KeepClean" }
            }
            """;

        var result = await validator.ValidateAsync(json, isYaml: false, sourceFile: @"C:\manifests\json-sample.json");

        Assert.True(result.IsValid);
        Assert.NotNull(result.Manifest);
        Assert.Equal("json-sample", result.Manifest!.Id);
        Assert.Equal(ManifestCategory.DevTools, result.Manifest.Category);
        Assert.Equal(@"C:\manifests\json-sample.json", result.Manifest.SourceFilePath);
    }

    [Fact]
    public void Validate_UnknownProperty_RejectedByUnevaluatedProperties()
    {
        var validator = new ManifestSchemaValidator();
        var yaml = ValidPortableYaml + "\nextraUnknownKey: true\n";

        var result = validator.Validate(yaml, isYaml: true, sourceFile: "bad.yaml");

        Assert.False(result.IsValid);
        Assert.Null(result.Manifest);
        Assert.NotEmpty(result.Errors);
        Assert.All(result.Errors, e => Assert.Equal("bad.yaml", e.SourceFile));
    }

    [Fact]
    public void Validate_DpapiPathWithCopyMigrateAction_Rejected()
    {
        var validator = new ManifestSchemaValidator();
        const string yaml = """
            schemaVersion: "1.0"
            id: dpapi-bad-copy
            name: Bad DPAPI Copy
            description: Must reject DPAPI with migrateAction copy.
            category: browser
            detect:
              alwaysPresent: true
            classification: personal
            paths:
              - id: cookies
                path: '%LOCALAPPDATA%\Test\Cookies'
                kind: file
                classification: dpapi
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
              allowKeepIntactWithoutWarning: false
            """;

        var result = validator.Validate(yaml);

        Assert.False(result.IsValid);
        Assert.NotEmpty(result.Errors);
    }

    [Fact]
    public void Validate_FileKindWithWildcardPath_Rejected()
    {
        var validator = new ManifestSchemaValidator();
        var yaml = ValidPortableYaml.Replace(@"%APPDATA%\SampleApp\config.json", @"%APPDATA%\SampleApp\*.json", StringComparison.Ordinal);

        var result = validator.Validate(yaml);

        Assert.False(result.IsValid);
        Assert.NotEmpty(result.Errors);
    }

    [Fact]
    public void Validate_EmptyAndCommentOnlyYaml_ReturnsYamlEmptyError()
    {
        var validator = new ManifestSchemaValidator();

        var emptyResult = validator.Validate("   \n# just a comment\n", isYaml: true, sourceFile: "empty.yaml");

        Assert.False(emptyResult.IsValid);
        Assert.Contains(emptyResult.Errors, e => e.Keyword == "yaml-empty");
    }

    [Fact]
    public void Validate_MultiDocumentYaml_RejectedWithYamlMultidoc()
    {
        var validator = new ManifestSchemaValidator();
        var multi = ValidPortableYaml + "\n---\n" + ValidPortableYaml;

        var result = validator.Validate(multi, isYaml: true);

        Assert.False(result.IsValid);
        Assert.Contains(result.Errors, e => e.Keyword == "yaml-multidoc");
    }

    [Fact]
    public void Validate_MalformedYamlSyntax_ReturnsYamlSyntaxError()
    {
        var validator = new ManifestSchemaValidator();

        var result = validator.Validate("schemaVersion: [unterminated", isYaml: true);

        Assert.False(result.IsValid);
        Assert.Contains(result.Errors, e => e.Keyword == "yaml-syntax");
    }

    [Fact]
    public void Validate_DuplicateYamlKeys_ReturnsYamlDuplicateKeyError()
    {
        var validator = new ManifestSchemaValidator();
        var dup = ValidPortableYaml + "\nid: duplicate-id\n";

        var result = validator.Validate(dup, isYaml: true);

        Assert.False(result.IsValid);
        Assert.Contains(result.Errors, e => e.Keyword == "yaml-duplicate-key");
    }

    [Fact]
    public void Validate_YamlAliasBomb_RejectedByNodeLimit()
    {
        var validator = new ManifestSchemaValidator();
        var sb = new StringBuilder();
        sb.AppendLine("a: &a [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]");
        sb.AppendLine("b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]");
        sb.AppendLine("c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]");
        sb.AppendLine("d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]");
        sb.AppendLine("e: [*d, *d, *d, *d, *d]");

        var result = validator.Validate(sb.ToString(), isYaml: true);

        Assert.False(result.IsValid);
        Assert.Contains(result.Errors, e => e.Keyword == "yaml-node-limit");
    }

    [Fact]
    public void Validate_YamlExcessiveDepth_RejectedByDepthLimit()
    {
        var validator = new ManifestSchemaValidator();
        var sb = new StringBuilder();
        for (var i = 0; i < ManifestSchemaValidator.MaxYamlDepth + 5; i++)
        {
            sb.Append('[');
        }

        sb.Append('1');
        for (var i = 0; i < ManifestSchemaValidator.MaxYamlDepth + 5; i++)
        {
            sb.Append(']');
        }

        var result = validator.Validate(sb.ToString(), isYaml: true);

        Assert.False(result.IsValid);
        Assert.Contains(result.Errors, e => e.Keyword == "yaml-depth");
    }

    [Fact]
    public void Validate_Yaml11YesNoScalars_TreatedAsStringsNotBooleans()
    {
        var validator = new ManifestSchemaValidator();
        var yaml = ValidPortableYaml.Replace("includeInSnapshot: true", "includeInSnapshot: yes", StringComparison.Ordinal);

        var result = validator.Validate(yaml, isYaml: true);

        Assert.False(result.IsValid);
        Assert.NotEmpty(result.Errors);
    }

    [Fact]
    public void Validate_UnquotedSchemaVersionFloat_RejectedAsNonString()
    {
        var validator = new ManifestSchemaValidator();
        var yaml = ValidPortableYaml.Replace("schemaVersion: \"1.0\"", "schemaVersion: 1.0", StringComparison.Ordinal);

        var result = validator.Validate(yaml, isYaml: true);

        Assert.False(result.IsValid);
        Assert.NotEmpty(result.Errors);
    }

    [Fact]
    public void Validate_YamlNanAndInfAndUnknownTags_Rejected()
    {
        var validator = new ManifestSchemaValidator();

        var nanResult = validator.Validate("x: .nan\n", isYaml: true);
        Assert.False(nanResult.IsValid);
        Assert.Contains(nanResult.Errors, e => e.Keyword == "yaml-number");

        var tagResult = validator.Validate("x: !custom foo\n", isYaml: true);
        Assert.False(tagResult.IsValid);
        Assert.Contains(tagResult.Errors, e => e.Keyword == "yaml-tag");
    }

    [Fact]
    public void Validate_JsonSyntaxAndDuplicateKey_Rejected()
    {
        var validator = new ManifestSchemaValidator();

        var syntaxResult = validator.Validate("{ invalid json", isYaml: false);
        Assert.False(syntaxResult.IsValid);
        Assert.Contains(syntaxResult.Errors, e => e.Keyword == "json-syntax");

        const string dupJson = """
            {
              "schemaVersion": "1.0",
              "id": "a",
              "id": "b"
            }
            """;
        var dupResult = validator.Validate(dupJson, isYaml: false);
        Assert.False(dupResult.IsValid);
        Assert.Contains(dupResult.Errors, e => e.Keyword == "json-duplicate-key");
    }

    [Fact]
    public void Validate_SemanticChecks_RejectDuplicateRuleIdsAndUnknownAppId()
    {
        var validator = new ManifestSchemaValidator();
        const string dupPathIdYaml = """
            schemaVersion: "1.0"
            id: sem-dup
            name: Semantic Duplicate Test
            description: Rejects duplicate rule IDs and unknown appIds.
            category: custom
            detect:
              alwaysPresent: true
            classification: portable
            apps:
              - id: known-app
                name: Known App
                defaultResaleAction: KeepClean
            paths:
              - id: same-rule
                appId: known-app
                path: '%APPDATA%\A\file1.json'
                kind: file
              - id: same-rule
                appId: missing-app
                path: '%APPDATA%\A\file2.json'
                kind: file
            registryKeys: []
            backupRules:
              includeInSnapshot: true
              includeInPersonalClone: true
              encryptRequired: false
            migrateRules:
              autoRestore: true
            sanitizeRules:
              defaultResaleAction: KeepClean
            """;

        var result = validator.Validate(dupPathIdYaml, isYaml: true);

        Assert.False(result.IsValid);
        Assert.Null(result.Manifest);
        Assert.Contains(result.Errors, e => e.Keyword == "duplicate-rule-id" && e.InstanceLocation == "/paths/1/id");
        Assert.Contains(result.Errors, e => e.Keyword == "unknown-app-id" && e.InstanceLocation == "/paths/1/appId");
    }

    [Fact]
    public void Constructors_MissingSchemaFileThrows_FromSchemaTextWorks()
    {
        Assert.Throws<FileNotFoundException>(() => new ManifestSchemaValidator(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"), "missing.schema.json")));

        var schemaPath = Path.Combine(AppContext.BaseDirectory, "schemas", "manifest.schema.json");
        var fromPath = new ManifestSchemaValidator(schemaPath);
        Assert.True(fromPath.Validate(ValidPortableYaml).IsValid);

        var fromText = ManifestSchemaValidator.FromSchemaText(File.ReadAllText(schemaPath));
        Assert.True(fromText.Validate(ValidPortableYaml).IsValid);
    }

    [Fact]
    public void Validate_MissingDpapiGuidanceOnSkipActionAndDpapiRoot_Rejected()
    {
        var validator = new ManifestSchemaValidator();

        const string missingRuleGuidance = """
            schemaVersion: "1.0"
            id: missing-rule-guidance
            name: Missing Rule Guidance
            description: Rejects skipDpapiWithGuidance without dpapiGuidance.
            category: browser
            detect:
              alwaysPresent: true
            classification: personal
            paths:
              - id: cookies
                path: '%LOCALAPPDATA%\App\Cookies'
                kind: file
                classification: dpapi
                migrateAction: skipDpapiWithGuidance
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
              allowKeepIntactWithoutWarning: false
            """;

        var ruleResult = validator.Validate(missingRuleGuidance);
        Assert.False(ruleResult.IsValid);
        Assert.NotEmpty(ruleResult.Errors);

        const string missingRootGuidance = """
            schemaVersion: "1.0"
            id: missing-root-guidance
            name: Missing Root Guidance
            description: Rejects root classification dpapi without migrateRules.dpapiGuidance.
            category: browser
            detect:
              alwaysPresent: true
            classification: dpapi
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
              allowKeepIntactWithoutWarning: false
            """;

        var rootResult = validator.Validate(missingRootGuidance);
        Assert.False(rootResult.IsValid);
        Assert.NotEmpty(rootResult.Errors);
    }

    [Fact]
    public void Validate_InheritToDefaultUserOnHklmAndDirectoryWildcard_Rejected()
    {
        var validator = new ManifestSchemaValidator();

        const string hklmInheritYaml = """
            schemaVersion: "1.0"
            id: bad-hklm-inherit
            name: Bad HKLM Inherit
            description: Rejects inheritToDefaultUser on HKLM key.
            category: system
            detect:
              alwaysPresent: true
            classification: portable
            paths: []
            registryKeys:
              - id: bad-key
                hive: HKLM
                subKey: 'SOFTWARE\Test'
                inheritToDefaultUser: true
                sanitizeAction: injectToDefaultHive
            backupRules:
              includeInSnapshot: true
              includeInPersonalClone: true
              encryptRequired: false
            migrateRules:
              autoRestore: true
            sanitizeRules:
              defaultResaleAction: KeepClean
            """;

        Assert.False(validator.Validate(hklmInheritYaml).IsValid);

        var dirWildcardYaml = ValidPortableYaml
            .Replace("kind: file", "kind: directory", StringComparison.Ordinal)
            .Replace(@"%APPDATA%\SampleApp\config.json", @"%APPDATA%\SampleApp\Profile*", StringComparison.Ordinal);

        Assert.False(validator.Validate(dirWildcardYaml).IsValid);
    }

    [Fact]
    public void Validate_YamlExplicitCoreTagsHexOctalOverflowCustomTagsAndCycle_HandledStrictly()
    {
        var validator = new ManifestSchemaValidator();

        Assert.False(validator.Validate(string.Empty, isYaml: true).IsValid);

        // Explicit core tags valid syntax (fails schema on root shape, not yaml-tag)
        const string coreTagsYaml = """
            s: !!str 123
            n: !!null ~
            b1: !!bool true
            b2: !!bool FALSE
            i1: !!int 42
            i2: 0x10
            i3: 0o10
            f1: !!float 3.14
            """;
        var coreTagsRes = validator.Validate(coreTagsYaml, isYaml: true);
        Assert.False(coreTagsRes.IsValid);
        Assert.DoesNotContain(coreTagsRes.Errors, e => e.Keyword is "yaml-tag" or "yaml-number" or "yaml-syntax");

        // Invalid explicit core tags and custom tags on scalar/mapping/sequence
        Assert.Contains(validator.Validate("b: !!bool maybe\n").Errors, e => e.Keyword == "yaml-tag");
        Assert.Contains(validator.Validate("i: !!int notanint\n").Errors, e => e.Keyword == "yaml-tag");
        Assert.Contains(validator.Validate("f: !!float notfloat\n").Errors, e => e.Keyword == "yaml-tag");
        Assert.Contains(validator.Validate("f: !!float .inf\n").Errors, e => e.Keyword == "yaml-number");
        Assert.Contains(validator.Validate("f: 1e309\n").Errors, e => e.Keyword == "yaml-number");
        Assert.Contains(validator.Validate("m: !customMap { a: 1 }\n").Errors, e => e.Keyword == "yaml-tag");
        Assert.Contains(validator.Validate("q: !customSeq [1, 2]\n").Errors, e => e.Keyword == "yaml-tag");

        // Cyclic YAML anchor/alias
        const string cyclicYaml = """
            a: &a
              self: *a
            """;
        var cycleResult = validator.Validate(cyclicYaml, isYaml: true);
        Assert.False(cycleResult.IsValid);
        Assert.Contains(cycleResult.Errors, e => e.Keyword is "yaml-cycle" or "yaml-syntax");
    }

    [Fact]
    public void Validate_JsonEmptyAndNestedArrayDuplicateKeys_RejectedWithPointer()
    {
        var validator = new ManifestSchemaValidator();

        var emptyJson = validator.Validate("   ", isYaml: false);
        Assert.False(emptyJson.IsValid);
        Assert.Contains(emptyJson.Errors, e => e.Keyword == "json-syntax");

        const string nestedDupJson = """
            {
              "paths": [
                { "id": "first" },
                { "id": "dup", "id": "dup2" }
              ]
            }
            """;
        var nestedResult = validator.Validate(nestedDupJson, isYaml: false);
        Assert.False(nestedResult.IsValid);
        Assert.Contains(nestedResult.Errors, e => e.Keyword == "json-duplicate-key" && e.InstanceLocation == "/paths/1/id");
    }

    [Fact]
    public void Validate_BacktrackingOrInvalidCustomSecretRegex_RejectedBySemantics()
    {
        var validator = new ManifestSchemaValidator();
        var lookaheadYaml = ValidPortableYaml + """

            auditRules:
              customSecretPatterns:
                - '(?=lookahead)secret'
                - '[unclosed'
            """;

        var result = validator.Validate(lookaheadYaml, isYaml: true);

        Assert.False(result.IsValid);
        Assert.Null(result.Manifest);
        Assert.Contains(result.Errors, e => e.Keyword == "invalid-secret-regex" && e.InstanceLocation == "/auditRules/customSecretPatterns/0");
        Assert.Contains(result.Errors, e => e.Keyword == "invalid-secret-regex" && e.InstanceLocation == "/auditRules/customSecretPatterns/1");
    }
}
