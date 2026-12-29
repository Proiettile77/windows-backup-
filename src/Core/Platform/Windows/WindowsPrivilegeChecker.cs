using System.Globalization;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Platform.Windows.Native;

namespace WinShift.Core.Platform.Windows;

/// <summary>
/// Production Windows 10/11 implementation of <see cref="IPrivilegeChecker"/>.
/// Explicitly verifies both <c>AdjustTokenPrivileges</c> return status and <c>GetLastPInvokeError() == 0</c>
/// to detect <c>ERROR_NOT_ALL_ASSIGNED (1300)</c>.
/// </summary>
public sealed class WindowsPrivilegeChecker : IPrivilegeChecker
{
    private readonly IPrivilegeNativeBackend? _backend;

    public WindowsPrivilegeChecker()
        : this(OperatingSystem.IsWindows() ? new LiveWindowsPrivilegeBackend() : null)
    {
    }

    internal WindowsPrivilegeChecker(IPrivilegeNativeBackend? backend)
    {
        _backend = backend;
    }

    public bool IsElevated() => RequireBackend().IsProcessElevated();

    public bool HasPrivilege(string privilegeName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(privilegeName);
        return RequireBackend().HasTokenPrivilege(privilegeName);
    }

    public bool HasBackupAndRestorePrivileges()
    {
        return HasPrivilege(Win32Constants.SeBackupPrivilegeName)
            && HasPrivilege(Win32Constants.SeRestorePrivilegeName);
    }

    public bool TryEnableBackupAndRestorePrivileges(out string? errorMessage)
    {
        var backend = RequireBackend();

        var backupResult = backend.TryEnableTokenPrivilege(Win32Constants.SeBackupPrivilegeName);
        if (!backupResult.Succeeded || backupResult.LastError != Win32Constants.ERROR_SUCCESS)
        {
            errorMessage = FormatPrivilegeEnableError(Win32Constants.SeBackupPrivilegeName, backupResult.LastError);
            return false;
        }

        var restoreResult = backend.TryEnableTokenPrivilege(Win32Constants.SeRestorePrivilegeName);
        if (!restoreResult.Succeeded || restoreResult.LastError != Win32Constants.ERROR_SUCCESS)
        {
            errorMessage = FormatPrivilegeEnableError(Win32Constants.SeRestorePrivilegeName, restoreResult.LastError);
            return false;
        }

        errorMessage = null;
        return true;
    }

    public void EnsureElevated(string operationName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(operationName);
        if (!IsElevated())
        {
            throw new WinShiftException(
                $"Operation '{operationName}' requires Administrator (UAC) elevation.",
                WinShiftExitCode.ElevationRequired,
                "ELEVATION_REQUIRED");
        }
    }

    private static string FormatPrivilegeEnableError(string privilegeName, int win32Error)
    {
        if (win32Error == Win32Constants.ERROR_NOT_ALL_ASSIGNED)
        {
            return $"Failed to enable '{privilegeName}': ERROR_NOT_ALL_ASSIGNED (1300). Administrator elevation with backup/restore privileges is required.";
        }

        return string.Format(
            CultureInfo.InvariantCulture,
            "Failed to enable '{0}': Win32 error {1}.",
            privilegeName,
            win32Error);
    }

    private IPrivilegeNativeBackend RequireBackend() =>
        _backend ?? throw new PlatformNotSupportedException("WindowsPrivilegeChecker requires Windows 10 or Windows 11.");
}
