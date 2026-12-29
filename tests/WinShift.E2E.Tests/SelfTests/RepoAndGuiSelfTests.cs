using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless.XUnit;
using Avalonia.Styling;
using Avalonia.Themes.Fluent;
using WinShift.E2E.Tests.Harness;

namespace WinShift.E2E.Tests.SelfTests;

[Trait("Category", "HarnessSelfTest")]
public sealed class RepoAndGuiSelfTests
{
    [Fact]
    public void SelfTest12_RepoArtifactInspector_ValidatesManifestSchemaPositiveAndNegativeYamlCases()
    {
        var metaResult = RepoArtifactInspector.ValidateSchemaAgainstMetaSchema();
        Assert.True(metaResult.IsValid, RepoArtifactInspector.FormatEvaluationErrors(metaResult));

        const string validYaml = """
            schemaVersion: "1.0"
            id: sample-community-app
            name: Sample Community App
            description: Declarative manifest verifying JsonSchema.Net 8.0.5 YAML pipeline.
            category: custom
            detect:
              paths:
                - '%APPDATA%\SampleApp'
            classification: portable
            paths:
              - id: app-config
                path: '%APPDATA%\SampleApp\config.json'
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

        var validResult = RepoArtifactInspector.ValidateYamlManifestText(validYaml);
        Assert.True(validResult.IsValid, RepoArtifactInspector.FormatEvaluationErrors(validResult));

        // Reject missing required field (missing sanitizeRules)
        const string missingFieldYaml = """
            schemaVersion: "1.0"
            id: missing-sanitize
            name: Missing Sanitize
            description: Missing sanitizeRules required root field.
            category: custom
            detect:
              alwaysPresent: true
            classification: portable
            paths: []
            registryKeys: []
            backupRules:
              includeInSnapshot: true
              includeInPersonalClone: true
              encryptRequired: false
            migrateRules:
              autoRestore: true
            """;
        Assert.False(RepoArtifactInspector.ValidateYamlManifestText(missingFieldYaml).IsValid);

        // Reject unknown extra root property (unevaluatedProperties: false)
        const string extraPropertyYaml = validYaml + "\nrogueField: not-allowed\n";
        Assert.False(RepoArtifactInspector.ValidateYamlManifestText(extraPropertyYaml).IsValid);

        // Reject DPAPI path with migrateAction: copy
        const string illegalDpapiCopyYaml = """
            schemaVersion: "1.0"
            id: illegal-dpapi-copy
            name: Illegal DPAPI Copy
            description: Must be rejected because DPAPI cannot use migrateAction copy.
            category: browser
            detect:
              paths:
                - '%LOCALAPPDATA%\BadBrowser'
            classification: dpapi
            paths:
              - id: cookies
                path: '%LOCALAPPDATA%\BadBrowser\Cookies'
                kind: file
                classification: dpapi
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
              dpapiGuidance: Re-sign into browser sync cleanly on the new machine.
            sanitizeRules:
              defaultResaleAction: KeepClean
            """;
        Assert.False(RepoArtifactInspector.ValidateYamlManifestText(illegalDpapiCopyYaml).IsValid);
    }

    [Fact]
    public void SelfTest13_RepoArtifactInspector_VerifiesM1DocsBuildPinsZeroTestableIoAndAsInvokerManifests()
    {
        var architecture = RepoArtifactInspector.ReadRepoFile("ARCHITECTURE.md");
        var adr = RepoArtifactInspector.ReadRepoFile("docs", "adr", "0001-tech-stack.md");
        var threatModel = RepoArtifactInspector.ReadRepoFile("docs", "THREAT_MODEL_RESALE.md");
        var dpapiGuide = RepoArtifactInspector.ReadRepoFile("docs", "DPAPI_AND_MIGRATION.md");
        var recoveryGuide = RepoArtifactInspector.ReadRepoFile("docs", "RECOVERY_GUIDE.md");
        var packagesProps = RepoArtifactInspector.ReadRepoFile("Directory.Packages.props");
        var cliManifest = RepoArtifactInspector.ReadRepoFile("src", "Cli", "app.manifest");
        var guiManifest = RepoArtifactInspector.ReadRepoFile("src", "Gui", "app.manifest");

        Assert.Contains("WinShift", architecture, StringComparison.Ordinal);
        Assert.Contains("JsonSchema.Net", adr, StringComparison.Ordinal);
        Assert.Contains("Amcache.hve", threatModel, StringComparison.Ordinal);
        Assert.Contains("machine-bound-dpapi", dpapiGuide, StringComparison.Ordinal);
        Assert.Contains("wbadmin", recoveryGuide, StringComparison.Ordinal);

        Assert.Contains("Include=\"JsonSchema.Net\" Version=\"8.0.5\"", packagesProps, StringComparison.Ordinal);
        Assert.DoesNotContain("TestableIO", packagesProps, StringComparison.OrdinalIgnoreCase);

        Assert.Contains("level=\"asInvoker\"", cliManifest, StringComparison.Ordinal);
        Assert.Contains("level=\"asInvoker\"", guiManifest, StringComparison.Ordinal);
    }

    [AvaloniaFact]
    public void SelfTest14_GuiHeadlessDriver_LaunchesM1MainWindowDarkFluentThemeAndRestoresEnvOnDispose()
    {
        var originalSandboxVar = Environment.GetEnvironmentVariable(GuiHeadlessDriver.SandboxRootEnvVar);

        using var workspace = new E2ESandboxWorkspace("gui-selftest");
        using (var driver = new GuiHeadlessDriver(workspace.SandboxRoot))
        {
            Assert.Equal(workspace.SandboxRoot, Environment.GetEnvironmentVariable(GuiHeadlessDriver.SandboxRootEnvVar));

            var app = Application.Current;
            Assert.NotNull(app);
            Assert.Equal(ThemeVariant.Dark, app.RequestedThemeVariant);
            Assert.Contains(app.Styles, s => s is FluentTheme);

            var window = driver.OpenMainWindow();
            Assert.Equal("WinShift", window.Title);

            var textBlocks = GuiHeadlessDriver.GetAllTextBlocks(window);
            Assert.NotEmpty(textBlocks);
            Assert.Contains(textBlocks, tb => string.Equals(tb.Text, "WinShift", StringComparison.Ordinal));

            // Missing AutomationId returns null cleanly
            Assert.Null(GuiHeadlessDriver.FindByAutomationId<Button>(window, "NonExistent.Control.Id"));

            // Zero-business-logic IL audit passes on M1 GUI assembly
            GuiHeadlessDriver.AssertGuiAssemblyHasZeroBusinessLogicCoupling();
        }

        Assert.Equal(originalSandboxVar, Environment.GetEnvironmentVariable(GuiHeadlessDriver.SandboxRootEnvVar));
    }

    [AvaloniaFact]
    public void SelfTest15_GuiHeadlessDriver_InvokesMvvmCommandAndRadioButton_AndIlAuditorDetectsDeleteCalls()
    {
        var commandExecuted = false;
        var testButton = new Button
        {
            Content = "Run",
            Command = new TestDelegateCommand(() => commandExecuted = true)
        };
        var testRadio = new RadioButton { Content = "Mode 3", IsChecked = false };
        var hostWindow = new Window
        {
            Content = new StackPanel
            {
                Children = { testButton, testRadio }
            }
        };

        hostWindow.Show();
        try
        {
            GuiHeadlessDriver.PumpUi();
            GuiHeadlessDriver.ClickButton(testButton);
            Assert.True(commandExecuted, "ClickButton must execute Button.Command via AutomationPeer.");

            GuiHeadlessDriver.ClickButton(testRadio);
            Assert.True(testRadio.IsChecked, "ClickButton must select RadioButton via AutomationPeer.");
        }
        finally
        {
            hostWindow.Close();
            GuiHeadlessDriver.PumpUi(2);
        }

        // Prove the PE IL metadata auditor genuinely catches destructive System.IO.Directory.Delete calls
        // (WinShift.E2E.Tests.dll itself calls File.Delete / Directory.Delete inside E2ESandboxWorkspace).
        var selfAssemblyPath = typeof(E2ESandboxWorkspace).Assembly.Location;
        var selfViolations = GuiHeadlessDriver.AuditAssemblyForBusinessLogicViolations(selfAssemblyPath);
        Assert.Contains(selfViolations, v => v.Contains("System.IO.Directory.Delete", StringComparison.Ordinal));
    }

    private sealed class TestDelegateCommand(Action execute) : System.Windows.Input.ICommand
    {
        public event EventHandler? CanExecuteChanged
        {
            add { }
            remove { }
        }

        public bool CanExecute(object? parameter) => true;

        public void Execute(object? parameter) => execute();
    }
}
