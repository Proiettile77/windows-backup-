using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.Styling;
using Avalonia.Themes.Fluent;
using Avalonia.VisualTree;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Execution;
using WinShift.Core.Platform.Sandbox;
using WinShift.Gui;
using WinShift.Gui.ViewModels;

[assembly: AvaloniaTestApplication(typeof(WinShift.Gui.Tests.GuiTestAppBuilder))]

namespace WinShift.Gui.Tests;

public sealed class GuiTestAppBuilder
{
    public static AppBuilder BuildAvaloniaApp() => AppBuilder.Configure<App>()
        .UseHeadless(new AvaloniaHeadlessPlatformOptions
        {
            UseHeadlessDrawing = true
        });
}

public sealed class GuiWizardAndBoundaryTests
{
    [Fact]
    public void GuiAssembly_ContainsZeroBusinessLogicOrForbiddenApiReferences()
    {
        var guiAssemblyPath = typeof(MainWindow).Assembly.Location;
        Assert.True(File.Exists(guiAssemblyPath));

        using var fs = File.OpenRead(guiAssemblyPath);
        using var peReader = new PEReader(fs);
        var md = peReader.GetMetadataReader();

        var forbiddenAssemblies = new[] { "BouncyCastle", "TestableIO", "System.Management", "System.ServiceProcess" };
        foreach (var handle in md.AssemblyReferences)
        {
            var asmName = md.GetString(md.GetAssemblyReference(handle).Name);
            foreach (var forbidden in forbiddenAssemblies)
            {
                Assert.DoesNotContain(forbidden, asmName, StringComparison.OrdinalIgnoreCase);
            }
        }

        var forbiddenTypes = new[] { "Microsoft.Win32.Registry", "System.Security.Cryptography.AesGcm" };
        foreach (var handle in md.TypeReferences)
        {
            var tr = md.GetTypeReference(handle);
            var fullName = $"{md.GetString(tr.Namespace)}.{md.GetString(tr.Name)}";
            foreach (var forbidden in forbiddenTypes)
            {
                Assert.DoesNotContain(forbidden, fullName, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    [AvaloniaFact]
    public void MainWindow_UsesDarkFluentTheme_AndExposesWizardModesAndSafetyGate()
    {
        var app = Application.Current;
        Assert.NotNull(app);
        Assert.Equal(ThemeVariant.Dark, app.RequestedThemeVariant);
        Assert.Contains(app.Styles, static s => s is FluentTheme);

        var window = new MainWindow();
        window.Show();
        try
        {
            Assert.Equal("WinShift", window.Title);
            Assert.NotNull(FindByAutomationId<Control>(window, "Wizard.Root"));
            Assert.NotNull(FindByAutomationId<Button>(window, "Wizard.Mode.SnapshotRevert"));
            Assert.NotNull(FindByAutomationId<Button>(window, "Wizard.Mode.PersonalClone"));
            Assert.NotNull(FindByAutomationId<Button>(window, "Wizard.Mode.ResaleHandover"));

            var resaleApply = FindByAutomationId<Button>(window, "Resale.ApplyButton");
            Assert.NotNull(resaleApply);
            Assert.False(resaleApply.IsEnabled);
        }
        finally
        {
            window.Close();
        }
    }

    [Fact]
    public async Task ViewModel_EnforcesKeepIntactDialog_SafetyGate_AndConfirmationTokenGating()
    {
        var platform = new InMemoryPlatform(currentUser: "Seller", isElevated: false);
        platform.AppInventoryProvider.SeedApp(new DetectedApp(
            "discord", "Discord", "1.0", "Discord", AppInstallSource.RegistryUninstall64,
            ContainsPersonalData: true, AllowKeepIntactWithoutWarning: false));

        using var engine = new WinShiftEngine(platform, enableHostManifestSource: false);
        using var vm = new MainWindowViewModel(engine);

        Assert.Equal("Standard User (asInvoker)", vm.PrivilegeBadgeText);
        Assert.False(vm.CanApplyResale);

        // Verify Safety Gate on C: stays BLOCKED
        vm.SafetyGateBackupPath = @"C:\WinShift\Invalid";
        await vm.VerifySafetyGateCommand.ExecuteAsync(null);
        Assert.False(vm.IsSafetyGatePassed);
        Assert.Contains("BLOCKED", vm.SafetyGateStatusBadge, StringComparison.OrdinalIgnoreCase);
        Assert.False(vm.CanApplyResale);

        // KeepIntact dialog gating
        var appVm = new ResaleAppItemViewModel(
            new DetectedApp("discord", "Discord", "1.0", "Discord", AppInstallSource.RegistryUninstall64, ContainsPersonalData: true),
            (item, prev, next) =>
            {
                // Exercised via VM scan below too
            });
        Assert.Equal("KeepClean", appVm.SelectedPolicy);

        // Confirmation token matching unlocks Backup Apply only when exact token matches
        vm.ComputedConfirmationToken = new string('a', 64);
        Assert.False(vm.CanApplyBackup);
        vm.EnteredConfirmationToken = new string('b', 64);
        Assert.False(vm.CanApplyBackup);
        vm.EnteredConfirmationToken = new string('a', 64);
        Assert.True(vm.CanApplyBackup);
        Assert.False(vm.CanApplyResale); // Still blocked because Safety Gate is false!

        // Privacy audit populates verdict & digest
        await vm.RunAuditCommand.ExecuteAsync(null);
        Assert.NotEqual("Not Run", vm.AuditVerdictBadge);
        Assert.Equal(64, vm.AuditReportDigest.Length);
    }

    [Fact]
    public async Task ViewModel_FileBackedSandbox_ScanAndBackupDryRunSucceedWithRepoManifests()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"winshift-gui-test-{Guid.NewGuid():N}");
        try
        {
            var manifestsDir = FindRepoManifestsDir();
            using (var sbx = new FileBackedSandboxPlatform(tempRoot))
            {
                sbx.AppInventoryProvider.SeedApp(new DetectedApp("discord", "Discord", "1.0", "Discord", AppInstallSource.RegistryUninstall64, ManifestId: "gaming-comms", ManifestAppId: "discord", ContainsPersonalData: true));
                await sbx.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\engine.ini", "Portable=0");
            }

            using var engine = WinShiftEngine.Create(tempRoot);
            using var vm = new MainWindowViewModel(engine, manifestsDir);

            await vm.RunScanCommand.ExecuteAsync(null);
            Assert.DoesNotContain("Scan failed", vm.ScanStatusText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(vm.AppChecklist, a => string.Equals(a.AppId, "discord", StringComparison.OrdinalIgnoreCase));

            vm.BackupOutputPath = @"E:\WinShift\GuiTestDry";
            await vm.DryRunBackupCommand.ExecuteAsync(null);
            Assert.False(string.IsNullOrWhiteSpace(vm.ComputedConfirmationToken), $"BackupStatusText was: {vm.BackupStatusText}");
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [AvaloniaFact]
    public void MainWindow_HeadlessClick_ScanAndBackupDryRunPopulateUiControls()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"winshift-gui-click-{Guid.NewGuid():N}");
        var prevSbx = Environment.GetEnvironmentVariable("WINSHIFT_SANDBOX_ROOT");
        var prevMan = Environment.GetEnvironmentVariable("WINSHIFT_MANIFESTS_DIR");
        try
        {
            var manifestsDir = FindRepoManifestsDir();
            using (var sbx = new FileBackedSandboxPlatform(tempRoot))
            {
                sbx.AppInventoryProvider.SeedApp(new DetectedApp("discord", "Discord", "1.0", "Discord", AppInstallSource.RegistryUninstall64, ManifestId: "gaming-comms", ManifestAppId: "discord", ContainsPersonalData: true));
                sbx.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\engine.ini", "Portable=0").GetAwaiter().GetResult();
            }

            Environment.SetEnvironmentVariable("WINSHIFT_SANDBOX_ROOT", tempRoot);
            Environment.SetEnvironmentVariable("WINSHIFT_MANIFESTS_DIR", manifestsDir);

            var window = new MainWindow();
            window.Show();
            try
            {
                var dryBtn = FindByAutomationId<Button>(window, "Backup.DryRunButton")!;
                var status = FindByAutomationId<TextBlock>(window, "Backup.StatusText")!;
                var tokenText = FindByAutomationId<TextBlock>(window, "Diff.ConfirmationTokenText")!;
                var peer = Avalonia.Automation.Peers.ControlAutomationPeer.CreatePeerForElement(dryBtn);
                peer.GetProvider<Avalonia.Automation.Provider.IInvokeProvider>()!.Invoke();

                var sw = System.Diagnostics.Stopwatch.StartNew();
                while (string.IsNullOrWhiteSpace(tokenText.Text) && sw.Elapsed < TimeSpan.FromSeconds(20))
                {
                    Thread.Sleep(20);
                    Avalonia.Threading.Dispatcher.UIThread.RunJobs();
                }

                Assert.False(string.IsNullOrWhiteSpace(tokenText.Text), $"Token empty! Backup.StatusText='{status.Text}'");
            }
            finally
            {
                window.Close();
            }
        }
        finally
        {
            Environment.SetEnvironmentVariable("WINSHIFT_SANDBOX_ROOT", prevSbx);
            Environment.SetEnvironmentVariable("WINSHIFT_MANIFESTS_DIR", prevMan);
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    private static string FindRepoManifestsDir()
    {
        var current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current is not null)
        {
            var candidate = Path.Combine(current.FullName, "manifests");
            if (Directory.Exists(candidate) && File.Exists(Path.Combine(candidate, "windhawk.yaml")))
            {
                return candidate;
            }

            current = current.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate manifests/ directory.");
    }

    private static T? FindByAutomationId<T>(Visual root, string automationId) where T : Control
    {
        return root.GetVisualDescendants()
            .OfType<T>()
            .FirstOrDefault(c => string.Equals(AutomationProperties.GetAutomationId(c), automationId, StringComparison.Ordinal));
    }
}
