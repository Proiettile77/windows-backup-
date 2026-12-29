using System.Diagnostics;

namespace WinShift.Gui.Services;

public interface IUacElevator
{
    bool TryRelaunchElevated(out string statusMessage);
}

public sealed class WindowsUacElevator : IUacElevator
{
    public bool TryRelaunchElevated(out string statusMessage)
    {
        if (!OperatingSystem.IsWindows())
        {
            statusMessage = "On-demand UAC relaunch is only available on Windows 10/11 (running in sandbox/non-Windows mode).";
            return false;
        }

        var exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath))
        {
            statusMessage = "Could not determine current WinShift GUI executable path for UAC relaunch.";
            return false;
        }

        try
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = exePath,
                UseShellExecute = true,
                Verb = "runas"
            };
            Process.Start(startInfo);
            statusMessage = "Launched elevated WinShift administrator session via UAC.";
            return true;
        }
        catch (Exception ex)
        {
            statusMessage = $"UAC elevation prompt was cancelled or unavailable: {ex.Message}";
            return false;
        }
    }
}
