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
        if (string.IsNullOrWhiteSpace(manifestsDir) && string.IsNullOrWhiteSpace(sandboxRoot))
        {
            manifestsDir = AutoDiscoverManifestsDirectory();
        }

        var engine = !string.IsNullOrWhiteSpace(sandboxRoot)
            ? WinShiftEngine.Create(sandboxRoot)
            : (OperatingSystem.IsWindows()
                ? WinShiftEngine.Create(sandboxRoot: null)
                : new WinShiftEngine(new Core.Platform.Sandbox.InMemoryPlatform(), enableHostManifestSource: true));

        _viewModel = new MainWindowViewModel(engine, manifestsDir, onRequestClose: Close);
        DataContext = _viewModel;

        if (string.IsNullOrWhiteSpace(sandboxRoot) && OperatingSystem.IsWindows())
        {
            Opened += (_, _) => _ = _viewModel.CheckForUpdatesSilentAsync();
        }

        Closed += (_, _) => _viewModel.Dispose();
    }

    private async void OnCopyConfirmationTokenClick(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        var token = _viewModel.ComputedConfirmationToken;
        if (string.IsNullOrWhiteSpace(token))
        {
            return;
        }

        var clipboard = TopLevel.GetTopLevel(this)?.Clipboard;
        if (clipboard is not null)
        {
            await clipboard.SetTextAsync(token);
            _viewModel.MarkTokenCopied();
        }
    }

    private static string? AutoDiscoverManifestsDirectory()
    {
        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "manifests"),
            Path.Combine(Directory.GetCurrentDirectory(), "manifests")
        };

        foreach (var candidate in candidates)
        {
            if (Directory.Exists(candidate))
            {
                return candidate;
            }
        }

        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (var i = 0; i < 4 && dir is not null; i++, dir = dir.Parent)
        {
            var probe = Path.Combine(dir.FullName, "manifests");
            if (Directory.Exists(probe))
            {
                return probe;
            }
        }

        return null;
    }
}
