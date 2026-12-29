using Avalonia.Controls;
using WinShift.Core.Execution;
using WinShift.Gui.ViewModels;

namespace WinShift.Gui;

public partial class MainWindow : Window
{
    private readonly MainWindowViewModel _viewModel;

    public MainWindow()
    {
        InitializeComponent();

        var sandboxRoot = Environment.GetEnvironmentVariable("WINSHIFT_SANDBOX_ROOT");
        var manifestsDir = Environment.GetEnvironmentVariable("WINSHIFT_MANIFESTS_DIR");

        var engine = !string.IsNullOrWhiteSpace(sandboxRoot)
            ? WinShiftEngine.Create(sandboxRoot)
            : (OperatingSystem.IsWindows()
                ? WinShiftEngine.Create(sandboxRoot: null)
                : new WinShiftEngine(new Core.Platform.Sandbox.InMemoryPlatform(), enableHostManifestSource: true));

        _viewModel = new MainWindowViewModel(engine, manifestsDir);
        DataContext = _viewModel;

        Closed += (_, _) => _viewModel.Dispose();
    }
}
