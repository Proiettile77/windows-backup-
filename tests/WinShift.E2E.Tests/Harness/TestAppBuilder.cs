using Avalonia;
using Avalonia.Headless;
using WinShift.Gui;

[assembly: AvaloniaTestApplication(typeof(WinShift.E2E.Tests.Harness.TestAppBuilder))]

namespace WinShift.E2E.Tests.Harness;

/// <summary>
/// Configures Avalonia Headless rendering for <see cref="Avalonia.Headless.XUnit.AvaloniaFactAttribute"/>
/// GUI tests without imposing Avalonia dispatcher overhead on standard CLI/Core/Sandbox xUnit facts.
/// </summary>
public sealed class TestAppBuilder
{
    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>()
            .UseHeadless(new AvaloniaHeadlessPlatformOptions
            {
                UseHeadlessDrawing = true
            });
}
