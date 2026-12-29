using System.Diagnostics;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Automation.Peers;
using Avalonia.Automation.Provider;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.LogicalTree;
using Avalonia.Threading;
using Avalonia.VisualTree;
using WinShift.Gui;

namespace WinShift.E2E.Tests.Harness;

/// <summary>
/// Opaque-box headless Avalonia driver for <see cref="MainWindow"/> using strictly
/// <c>WINSHIFT_SANDBOX_ROOT</c> / <c>WINSHIFT_MANIFESTS_DIR</c> environment binding and
/// <see cref="AutomationProperties.AutomationIdProperty"/> / <see cref="AutomationProperties.NameProperty"/>
/// visual-tree queries (zero M6B ViewModel type coupling).
/// </summary>
public sealed class GuiHeadlessDriver : IDisposable
{
    public const string SandboxRootEnvVar = "WINSHIFT_SANDBOX_ROOT";
    public const string ManifestsDirEnvVar = "WINSHIFT_MANIFESTS_DIR";

    private static readonly string[] ForbiddenAssemblySubstrings =
    [
        "BouncyCastle",
        "Microsoft.Win32.Registry",
        "System.Management",
        "System.ServiceProcess",
        "TestableIO"
    ];

    private static readonly string[] ForbiddenTypeSubstrings =
    [
        "Microsoft.Win32.Registry",
        "AesGcm",
        "BouncyCastle",
        "System.Management",
        "System.ServiceProcess",
        "TestableIO"
    ];

    private static readonly string[] ForbiddenDeleteOwnerTypes =
    [
        "System.IO.File",
        "System.IO.Directory",
        "System.IO.FileInfo",
        "System.IO.DirectoryInfo"
    ];

    private readonly string? _previousSandboxRoot;
    private readonly string? _previousManifestsDir;
    private readonly List<Window> _openedWindows = [];
    private bool _disposed;

    public GuiHeadlessDriver(string? sandboxRoot = null, string? manifestsDir = null)
    {
        _previousSandboxRoot = Environment.GetEnvironmentVariable(SandboxRootEnvVar);
        _previousManifestsDir = Environment.GetEnvironmentVariable(ManifestsDirEnvVar);

        Environment.SetEnvironmentVariable(SandboxRootEnvVar, sandboxRoot);
        Environment.SetEnvironmentVariable(ManifestsDirEnvVar, manifestsDir);
    }

    public MainWindow OpenMainWindow()
    {
        var window = new MainWindow();
        _openedWindows.Add(window);
        window.Show();
        PumpUi();
        return window;
    }

    public static void PumpUi(int iterations = 6)
    {
        for (var i = 0; i < iterations; i++)
        {
            Dispatcher.UIThread.RunJobs();
        }
    }

    /// <summary>
    /// Repeatedly pumps the Avalonia UI dispatcher until <paramref name="condition"/> returns <c>true</c>
    /// or <paramref name="timeout"/> elapses (supporting asynchronous MVVM commands cleanly).
    /// </summary>
    public static bool WaitUntil(Func<bool> condition, TimeSpan? timeout = null)
    {
        ArgumentNullException.ThrowIfNull(condition);
        var limit = timeout ?? TimeSpan.FromSeconds(25);
        var sw = Stopwatch.StartNew();

        PumpUi(4);
        while (!condition())
        {
            if (sw.Elapsed >= limit)
            {
                return false;
            }

            Thread.Sleep(15);
            Dispatcher.UIThread.RunJobs();
        }

        PumpUi(2);
        return true;
    }

    public static TControl? FindByAutomationId<TControl>(Window window, string automationId)
        where TControl : Control
    {
        ArgumentNullException.ThrowIfNull(window);
        ArgumentException.ThrowIfNullOrWhiteSpace(automationId);

        foreach (var control in EnumerateAllControls<TControl>(window))
        {
            if (string.Equals(AutomationProperties.GetAutomationId(control), automationId, StringComparison.Ordinal))
            {
                return control;
            }
        }

        return null;
    }

    public static TControl? FindByAutomationName<TControl>(Window window, string automationName)
        where TControl : Control
    {
        ArgumentNullException.ThrowIfNull(window);
        ArgumentException.ThrowIfNullOrWhiteSpace(automationName);

        foreach (var control in EnumerateAllControls<TControl>(window))
        {
            if (string.Equals(AutomationProperties.GetName(control), automationName, StringComparison.Ordinal))
            {
                return control;
            }
        }

        return null;
    }

    public static TControl RequireControl<TControl>(Window window, string automationId)
        where TControl : Control
    {
        var found = FindByAutomationId<TControl>(window, automationId);
        if (found is null)
        {
            Assert.Fail(
                $"Expected GUI control of type '{typeof(TControl).Name}' with AutomationId '{automationId}' "
                + $"in MainWindow visual/logical tree, but none was found.");
        }

        return found!;
    }

    /// <summary>
    /// Invokes a <see cref="Button"/> (including <see cref="RadioButton"/> and <see cref="ToggleButton"/>)
    /// through Avalonia's <see cref="ControlAutomationPeer"/> so both <c>Click</c> handlers,
    /// <see cref="Button.Command"/> MVVM bindings, and toggle/selection states fire authentically.
    /// </summary>
    public static void ClickButton(Button button)
    {
        ArgumentNullException.ThrowIfNull(button);
        Assert.True(
            button.IsEnabled,
            $"Cannot click disabled button '{AutomationProperties.GetAutomationId(button) ?? button.Name ?? button.Content?.ToString()}'.");

        var peer = ControlAutomationPeer.CreatePeerForElement(button);
        if (peer.GetProvider<IInvokeProvider>() is { } invokeProvider)
        {
            invokeProvider.Invoke();
        }
        else if (peer.GetProvider<ISelectionItemProvider>() is { } selectionProvider)
        {
            selectionProvider.Select();
        }
        else if (peer.GetProvider<IToggleProvider>() is { } toggleProvider)
        {
            toggleProvider.Toggle();
        }
        else
        {
            button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (button.Command is not null && button.Command.CanExecute(button.CommandParameter))
            {
                button.Command.Execute(button.CommandParameter);
            }
        }

        PumpUi();
    }

    public static void SetText(TextBox textBox, string text)
    {
        ArgumentNullException.ThrowIfNull(textBox);
        textBox.Text = text;
        PumpUi();
    }

    public static void SetCheckBox(CheckBox checkBox, bool isChecked)
    {
        ArgumentNullException.ThrowIfNull(checkBox);
        checkBox.IsChecked = isChecked;
        PumpUi();
    }

    public static void SelectComboBoxItem(ComboBox comboBox, string itemText)
    {
        ArgumentNullException.ThrowIfNull(comboBox);
        ArgumentException.ThrowIfNullOrWhiteSpace(itemText);

        var items = comboBox.Items;
        for (var i = 0; i < items.Count; i++)
        {
            var item = items[i];
            var text = item is ContentControl cc
                ? cc.Content?.ToString()
                : item?.ToString();

            if (string.Equals(text, itemText, StringComparison.OrdinalIgnoreCase))
            {
                comboBox.SelectedIndex = i;
                PumpUi();
                return;
            }
        }

        Assert.Fail(
            $"ComboBox '{AutomationProperties.GetAutomationId(comboBox) ?? comboBox.Name}' does not contain item '{itemText}'.");
    }

    public static IReadOnlyList<TextBlock> GetAllTextBlocks(Window window)
    {
        ArgumentNullException.ThrowIfNull(window);
        return EnumerateAllControls<TextBlock>(window).ToArray();
    }

    /// <summary>
    /// Audits compiled <c>WinShift.Gui.dll</c> assembly references and IL metadata tables
    /// (<c>AssemblyRef</c>, <c>TypeRef</c>, <c>MemberRef</c>) to enforce the Zero-Business-Logic GUI boundary
    /// (no direct Registry, Crypto, WMI, ServiceController, TestableIO, or destructive file/directory deletion).
    /// </summary>
    public static void AssertGuiAssemblyHasZeroBusinessLogicCoupling()
    {
        var guiAssembly = typeof(MainWindow).Assembly;
        var assemblyPath = guiAssembly.Location;
        Assert.True(File.Exists(assemblyPath), $"Expected compiled WinShift.Gui assembly at '{assemblyPath}'.");

        var violations = AuditAssemblyForBusinessLogicViolations(assemblyPath);
        Assert.True(
            violations.Count == 0,
            $"WinShift.Gui violates Zero-Business-Logic boundary:\n{string.Join('\n', violations)}");
    }

    /// <summary>
    /// Inspects PE metadata tables (<c>AssemblyRef</c>, <c>TypeRef</c>, <c>MemberRef</c>) of the specified
    /// managed assembly and returns all business-logic boundary violations found.
    /// </summary>
    public static IReadOnlyList<string> AuditAssemblyForBusinessLogicViolations(string assemblyPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(assemblyPath);
        Assert.True(File.Exists(assemblyPath), $"Assembly not found for IL metadata audit: '{assemblyPath}'.");

        var violations = new List<string>();
        using var stream = File.OpenRead(assemblyPath);
        using var peReader = new PEReader(stream);
        var reader = peReader.GetMetadataReader();

        foreach (var asmRefHandle in reader.AssemblyReferences)
        {
            var asmRef = reader.GetAssemblyReference(asmRefHandle);
            var asmName = reader.GetString(asmRef.Name);
            foreach (var forbidden in ForbiddenAssemblySubstrings)
            {
                if (asmName.Contains(forbidden, StringComparison.OrdinalIgnoreCase))
                {
                    violations.Add($"AssemblyRef '{asmName}' matches forbidden dependency '{forbidden}'.");
                }
            }
        }

        foreach (var typeRefHandle in reader.TypeReferences)
        {
            var typeRef = reader.GetTypeReference(typeRefHandle);
            var ns = reader.GetString(typeRef.Namespace);
            var name = reader.GetString(typeRef.Name);
            var fullName = string.IsNullOrEmpty(ns) ? name : $"{ns}.{name}";

            foreach (var forbidden in ForbiddenTypeSubstrings)
            {
                if (fullName.Contains(forbidden, StringComparison.OrdinalIgnoreCase))
                {
                    violations.Add($"TypeRef '{fullName}' matches forbidden type '{forbidden}'.");
                }
            }
        }

        foreach (var memberRefHandle in reader.MemberReferences)
        {
            var memberRef = reader.GetMemberReference(memberRefHandle);
            var memberName = reader.GetString(memberRef.Name);
            if (!string.Equals(memberName, "Delete", StringComparison.Ordinal))
            {
                continue;
            }

            if (memberRef.Parent.Kind == HandleKind.TypeReference)
            {
                var parentType = reader.GetTypeReference((TypeReferenceHandle)memberRef.Parent);
                var parentNs = reader.GetString(parentType.Namespace);
                var parentName = reader.GetString(parentType.Name);
                var parentFull = string.IsNullOrEmpty(parentNs) ? parentName : $"{parentNs}.{parentName}";

                if (ForbiddenDeleteOwnerTypes.Contains(parentFull, StringComparer.Ordinal))
                {
                    violations.Add($"MemberRef '{parentFull}.{memberName}' performs direct destructive filesystem deletion.");
                }
            }
        }

        return violations;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;

        try
        {
            for (var i = _openedWindows.Count - 1; i >= 0; i--)
            {
                _openedWindows[i].Close();
            }

            _openedWindows.Clear();
            PumpUi(2);
        }
        finally
        {
            Environment.SetEnvironmentVariable(SandboxRootEnvVar, _previousSandboxRoot);
            Environment.SetEnvironmentVariable(ManifestsDirEnvVar, _previousManifestsDir);
        }
    }

    private static IEnumerable<TControl> EnumerateAllControls<TControl>(Window window)
        where TControl : Control
    {
        var seen = new HashSet<Control>();

        if (window is TControl self && seen.Add(window))
        {
            yield return self;
        }

        foreach (var visual in window.GetVisualDescendants().OfType<TControl>())
        {
            if (seen.Add(visual))
            {
                yield return visual;
            }
        }

        foreach (var logical in window.GetLogicalDescendants().OfType<TControl>())
        {
            if (seen.Add(logical))
            {
                yield return logical;
            }
        }
    }
}
