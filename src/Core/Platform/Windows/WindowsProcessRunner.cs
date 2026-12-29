using System.Diagnostics;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Platform.Windows.Native;

namespace WinShift.Core.Platform.Windows;

/// <summary>
/// Production Windows 10/11 implementation of <see cref="IProcessRunner"/> enforcing ArgumentList-only invocation,
/// explicit <c>wmic.exe</c> prohibition, and input injection defense.
/// </summary>
public sealed class WindowsProcessRunner : IProcessRunner
{
    private readonly IProcessNativeBackend? _backend;
    private readonly IPrivilegeChecker? _privilegeChecker;

    public WindowsProcessRunner(IPrivilegeChecker? privilegeChecker = null)
        : this(OperatingSystem.IsWindows() ? new LiveWindowsProcessBackend() : null, privilegeChecker)
    {
    }

    internal WindowsProcessRunner(IProcessNativeBackend? backend, IPrivilegeChecker? privilegeChecker = null)
    {
        _backend = backend;
        _privilegeChecker = privilegeChecker;
    }

    public Task<ProcessResult> RunAsync(ProcessRequest request, CancellationToken cancellationToken = default)
    {
        WindowsInputValidators.ValidateProcessRequest(request);
        cancellationToken.ThrowIfCancellationRequested();

        if (request.RequireElevation)
        {
            _privilegeChecker?.EnsureElevated(request.FileName);
        }

        var backend = _backend
            ?? throw new PlatformNotSupportedException("WindowsProcessRunner requires Windows 10 or Windows 11.");

        return backend.ExecuteAsync(request, cancellationToken);
    }

    internal static ProcessStartInfo BuildProcessStartInfo(ProcessRequest validatedRequest)
    {
        ArgumentNullException.ThrowIfNull(validatedRequest);
        var startInfo = new ProcessStartInfo
        {
            FileName = validatedRequest.FileName,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        if (!string.IsNullOrWhiteSpace(validatedRequest.WorkingDirectory))
        {
            startInfo.WorkingDirectory = validatedRequest.WorkingDirectory;
        }

        foreach (var arg in validatedRequest.Arguments)
        {
            startInfo.ArgumentList.Add(arg);
        }

        if (validatedRequest.EnvironmentVariables is not null)
        {
            foreach (var kvp in validatedRequest.EnvironmentVariables)
            {
                startInfo.Environment[kvp.Key] = kvp.Value;
            }
        }

        return startInfo;
    }
}
