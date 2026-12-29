using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless.XUnit;
using Avalonia.Styling;
using Avalonia.Themes.Fluent;
using WinShift.E2E.Tests.Harness;

namespace WinShift.E2E.Tests.Tier1_FeatureCoverage;

[Trait("Tier", "Tier1")]
[Trait("Capability", "U-09")]
public sealed class U09_DarkDesktopGuiWizardTests
{
    [AvaloniaFact]
    public void U09_T01_GuiApp_UsesDarkFluentThemeAsInvokerManifestAndZeroBusinessLogicBoundary()
    {
        var guiAppManifest = RepoArtifactInspector.ReadRepoFile("src", "Gui", "app.manifest");
        Assert.Contains("level=\"asInvoker\"", guiAppManifest, StringComparison.Ordinal);
        Assert.Contains("PerMonitorV2", guiAppManifest, StringComparison.Ordinal);
        Assert.Contains("longPathAware", guiAppManifest, StringComparison.Ordinal);

        GuiHeadlessDriver.AssertGuiAssemblyHasZeroBusinessLogicCoupling();

        using var workspace = new E2ESandboxWorkspace("u09-t01");
        using var driver = new GuiHeadlessDriver(workspace.SandboxRoot, RepoArtifactInspector.GetRepoPath("manifests"));

        var app = Application.Current;
        Assert.NotNull(app);
        Assert.Equal(ThemeVariant.Dark, app.RequestedThemeVariant);
        Assert.Contains(app.Styles, style => style is FluentTheme);

        var window = driver.OpenMainWindow();
        Assert.Equal("WinShift", window.Title);
        Assert.NotEmpty(GuiHeadlessDriver.GetAllTextBlocks(window));
    }

    [AvaloniaFact]
    public void U09_T02_GuiWizard_NavigatesThreeLifecycleModesAndDisplaysScanThreeWayCounters()
    {
        using var workspace = new E2ESandboxWorkspace("u09-t02");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: false)
            .Build();

        using var driver = new GuiHeadlessDriver(workspace.SandboxRoot, RepoArtifactInspector.GetRepoPath("manifests"));
        var window = driver.OpenMainWindow();

        // Verify 3-mode wizard controls exist and can be selected
        GuiHeadlessDriver.RequireControl<Control>(window, "Wizard.Root");
        var mode1 = GuiHeadlessDriver.RequireControl<Button>(window, "Wizard.Mode.SnapshotRevert");
        var mode2 = GuiHeadlessDriver.RequireControl<Button>(window, "Wizard.Mode.PersonalClone");
        var mode3 = GuiHeadlessDriver.RequireControl<Button>(window, "Wizard.Mode.ResaleHandover");

        GuiHeadlessDriver.ClickButton(mode1);
        GuiHeadlessDriver.ClickButton(mode2);
        GuiHeadlessDriver.ClickButton(mode3);

        // Run scan and verify 3-way classification counters appear
        var scanButton = GuiHeadlessDriver.RequireControl<Button>(window, "Scan.RunButton");
        GuiHeadlessDriver.ClickButton(scanButton);

        var portableCount = GuiHeadlessDriver.RequireControl<TextBlock>(window, "Scan.Count.Portable");
        var dpapiCount = GuiHeadlessDriver.RequireControl<TextBlock>(window, "Scan.Count.Dpapi");
        var personalCount = GuiHeadlessDriver.RequireControl<TextBlock>(window, "Scan.Count.Personal");

        GuiHeadlessDriver.WaitUntil(() =>
            !string.IsNullOrWhiteSpace(portableCount.Text)
            && !string.IsNullOrWhiteSpace(dpapiCount.Text)
            && !string.IsNullOrWhiteSpace(personalCount.Text));

        Assert.False(string.IsNullOrWhiteSpace(portableCount.Text));
        Assert.False(string.IsNullOrWhiteSpace(dpapiCount.Text));
        Assert.False(string.IsNullOrWhiteSpace(personalCount.Text));
    }

    [AvaloniaFact]
    public void U09_T03_GuiSafetyGate_BlocksResaleApplyButtonUntilVerifiedExternalBackupPassesGate()
    {
        using var workspace = new E2ESandboxWorkspace("u09-t03");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: true)
            .Build();

        using var driver = new GuiHeadlessDriver(workspace.SandboxRoot, RepoArtifactInspector.GetRepoPath("manifests"));
        var window = driver.OpenMainWindow();

        var resaleMode = GuiHeadlessDriver.RequireControl<Button>(window, "Wizard.Mode.ResaleHandover");
        GuiHeadlessDriver.ClickButton(resaleMode);

        var gateInput = GuiHeadlessDriver.RequireControl<TextBox>(window, "SafetyGate.BackupPathInput");
        var gateVerify = GuiHeadlessDriver.RequireControl<Button>(window, "SafetyGate.VerifyButton");
        var gateBadge = GuiHeadlessDriver.RequireControl<TextBlock>(window, "SafetyGate.StatusBadge");
        var applyResale = GuiHeadlessDriver.RequireControl<Button>(window, "Resale.ApplyButton");

        // System drive C: backup path MUST keep Resale ApplyButton disabled and badge BLOCKED
        GuiHeadlessDriver.SetText(gateInput, @"C:\WinShiftBackups\InvalidOnC");
        GuiHeadlessDriver.ClickButton(gateVerify);
        GuiHeadlessDriver.WaitUntil(() => (gateBadge.Text ?? string.Empty).Contains("BLOCKED", StringComparison.OrdinalIgnoreCase));

        Assert.False(applyResale.IsEnabled, "Resale.ApplyButton MUST stay disabled when Hard Safety Gate is blocked.");
        Assert.Contains("BLOCKED", gateBadge.Text ?? string.Empty, StringComparison.OrdinalIgnoreCase);
    }

    [AvaloniaFact]
    public void U09_T04_GuiAppChecklist_SupportsThreeStatesAndRequiresConfirmationDialogForKeepIntact()
    {
        using var workspace = new E2ESandboxWorkspace("u09-t04");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: true)
            .Build();

        using var driver = new GuiHeadlessDriver(workspace.SandboxRoot, RepoArtifactInspector.GetRepoPath("manifests"));
        var window = driver.OpenMainWindow();

        var resaleMode = GuiHeadlessDriver.RequireControl<Button>(window, "Wizard.Mode.ResaleHandover");
        GuiHeadlessDriver.ClickButton(resaleMode);

        var scanButton = GuiHeadlessDriver.RequireControl<Button>(window, "Scan.RunButton");
        GuiHeadlessDriver.ClickButton(scanButton);

        GuiHeadlessDriver.RequireControl<ItemsControl>(window, "Checklist.AppList");
        GuiHeadlessDriver.WaitUntil(() => GuiHeadlessDriver.FindByAutomationId<ComboBox>(window, "Checklist.PolicySelector.discord") is not null);
        var discordPolicy = GuiHeadlessDriver.RequireControl<ComboBox>(window, "Checklist.PolicySelector.discord");

        // Selecting KeepIntact on an app containing personal data MUST surface KeepIntact confirmation dialog
        GuiHeadlessDriver.SelectComboBoxItem(discordPolicy, "KeepIntact");
        var dialog = GuiHeadlessDriver.RequireControl<Control>(window, "Checklist.KeepIntactDialog");
        Assert.True(dialog.IsVisible, "KeepIntact warning dialog MUST become visible when KeepIntact is chosen on personal app.");

        var confirmBtn = GuiHeadlessDriver.RequireControl<Button>(window, "Checklist.KeepIntactConfirmButton");
        Assert.False(confirmBtn.IsEnabled, "KeepIntact confirm button MUST stay disabled until acknowledgement checkbox is checked.");

        var confirmBox = GuiHeadlessDriver.RequireControl<CheckBox>(window, "Checklist.KeepIntactConfirmCheckBox");
        GuiHeadlessDriver.SetCheckBox(confirmBox, true);
        Assert.True(confirmBtn.IsEnabled);
    }

    [AvaloniaFact]
    public void U09_T05_GuiDryRunDiff_DisplaysOperationsWarningsAndGatesApplyBehindConfirmationToken()
    {
        using var workspace = new E2ESandboxWorkspace("u09-t05");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: false)
            .Build();

        using var driver = new GuiHeadlessDriver(workspace.SandboxRoot, RepoArtifactInspector.GetRepoPath("manifests"));
        var window = driver.OpenMainWindow();

        var backupMode = GuiHeadlessDriver.RequireControl<Button>(window, "Wizard.Mode.SnapshotRevert");
        GuiHeadlessDriver.ClickButton(backupMode);

        var outputInput = GuiHeadlessDriver.RequireControl<TextBox>(window, "Backup.OutputPathInput");
        var dryRunBtn = GuiHeadlessDriver.RequireControl<Button>(window, "Backup.DryRunButton");
        var applyBtn = GuiHeadlessDriver.RequireControl<Button>(window, "Backup.ApplyButton");

        GuiHeadlessDriver.SetText(outputInput, @"E:\WinShift\GuiDryRun");
        GuiHeadlessDriver.ClickButton(dryRunBtn);

        GuiHeadlessDriver.RequireControl<Control>(window, "Diff.PreviewPanel");
        var tokenText = GuiHeadlessDriver.RequireControl<TextBlock>(window, "Diff.ConfirmationTokenText");
        var tokenInput = GuiHeadlessDriver.RequireControl<TextBox>(window, "Diff.ConfirmationTokenInput");

        GuiHeadlessDriver.WaitUntil(() => !string.IsNullOrWhiteSpace(tokenText.Text));

        Assert.False(string.IsNullOrWhiteSpace(tokenText.Text));
        Assert.False(applyBtn.IsEnabled, "Apply button MUST remain disabled until matching confirmation token is entered.");

        GuiHeadlessDriver.SetText(tokenInput, tokenText.Text!);
        Assert.True(applyBtn.IsEnabled, "Apply button should enable once matching confirmation token is provided.");
    }

    [AvaloniaFact]
    public void U09_T06_GuiUacAndAuditViewer_DisplaysPrivilegeIndicatorAndRendersPrivacyAuditVerdictAndFindings()
    {
        using var workspace = new E2ESandboxWorkspace("u09-t06");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation(isElevated: false)
            .Build();

        using var driver = new GuiHeadlessDriver(workspace.SandboxRoot, RepoArtifactInspector.GetRepoPath("manifests"));
        var window = driver.OpenMainWindow();

        var uacBadge = GuiHeadlessDriver.RequireControl<TextBlock>(window, "Uac.PrivilegeBadge");
        Assert.False(string.IsNullOrWhiteSpace(uacBadge.Text));

        var auditRunButton = GuiHeadlessDriver.RequireControl<Button>(window, "Audit.RunButton");
        GuiHeadlessDriver.ClickButton(auditRunButton);

        GuiHeadlessDriver.RequireControl<Control>(window, "Audit.ViewerPanel");
        var verdictBadge = GuiHeadlessDriver.RequireControl<TextBlock>(window, "Audit.VerdictBadge");
        var digestText = GuiHeadlessDriver.RequireControl<TextBlock>(window, "Audit.ReportDigestText");

        GuiHeadlessDriver.WaitUntil(() =>
            !string.IsNullOrWhiteSpace(verdictBadge.Text)
            && !string.IsNullOrWhiteSpace(digestText.Text));

        Assert.False(string.IsNullOrWhiteSpace(verdictBadge.Text));
        Assert.False(string.IsNullOrWhiteSpace(digestText.Text));
    }
}
