using System.Text.RegularExpressions;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Platform.Windows.Native;

namespace WinShift.Core.Platform.Windows;

/// <summary>
/// Production Windows 10/11 implementation of <see cref="IEnvironmentProvider"/>.
/// </summary>
public sealed partial class WindowsEnvironmentProvider : IEnvironmentProvider
{
    private readonly IEnvironmentNativeBackend? _backend;

    public WindowsEnvironmentProvider()
        : this(OperatingSystem.IsWindows() ? new LiveWindowsEnvironmentBackend() : null)
    {
    }

    internal WindowsEnvironmentProvider(IEnvironmentNativeBackend? backend)
    {
        _backend = backend;
    }

    [GeneratedRegex("%([A-Za-z0-9_()]+)%", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex EnvTokenRegex();

    public string MachineName => RequireBackend().MachineName;

    public string OsVersion => RequireBackend().OsVersion;

    public string CurrentUserName => RequireBackend().CurrentUserName;

    public string CurrentUserSid => RequireBackend().CurrentUserSid;

    public string SystemDrive
    {
        get
        {
            var backend = RequireBackend();
            var raw = backend.GetEnvironmentVariable("SYSTEMDRIVE");
            if (!string.IsNullOrWhiteSpace(raw) && raw.Length >= 2 && char.IsAsciiLetter(raw[0]) && raw[1] == ':')
            {
                return $"{char.ToUpperInvariant(raw[0])}:";
            }

            var windowsDir = backend.GetFolderPath(Environment.SpecialFolder.Windows);
            if (!string.IsNullOrWhiteSpace(windowsDir) && windowsDir.Length >= 2 && char.IsAsciiLetter(windowsDir[0]) && windowsDir[1] == ':')
            {
                return $"{char.ToUpperInvariant(windowsDir[0])}:";
            }

            return "C:";
        }
    }

    public string SystemRootPath => ResolvePath("SYSTEMROOT", "WINDIR", Environment.SpecialFolder.Windows, $@"{SystemDrive}\Windows");

    public string UserProfilePath => ResolvePath("USERPROFILE", null, Environment.SpecialFolder.UserProfile, $@"{SystemDrive}\Users\{CurrentUserName}");

    public string AppDataPath => ResolvePath("APPDATA", null, Environment.SpecialFolder.ApplicationData, $@"{UserProfilePath}\AppData\Roaming");

    public string LocalAppDataPath => ResolvePath("LOCALAPPDATA", null, Environment.SpecialFolder.LocalApplicationData, $@"{UserProfilePath}\AppData\Local");

    public string ProgramDataPath => ResolvePath("PROGRAMDATA", null, Environment.SpecialFolder.CommonApplicationData, $@"{SystemDrive}\ProgramData");

    public string ProgramFilesPath => ResolvePath("PROGRAMFILES", null, Environment.SpecialFolder.ProgramFiles, $@"{SystemDrive}\Program Files");

    public string ProgramFilesX86Path => ResolvePath("PROGRAMFILES(X86)", null, Environment.SpecialFolder.ProgramFilesX86, $@"{SystemDrive}\Program Files (x86)");

    public string? GetEnvironmentVariable(string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        return RequireBackend().GetEnvironmentVariable(name);
    }

    public string ExpandEnvironmentVariables(string template)
    {
        ArgumentNullException.ThrowIfNull(template);
        if (template.Length == 0 || !template.Contains('%', StringComparison.Ordinal))
        {
            return template;
        }

        var backend = RequireBackend();
        return EnvTokenRegex().Replace(template, match =>
        {
            var varName = match.Groups[1].Value;
            var direct = backend.GetEnvironmentVariable(varName);
            if (direct is not null)
            {
                return direct;
            }

            return ResolveDerivedVariable(varName) ?? match.Value;
        });
    }

    private string ResolvePath(string primaryVar, string? secondaryVar, Environment.SpecialFolder fallbackFolder, string defaultValue)
    {
        var backend = RequireBackend();
        var value = backend.GetEnvironmentVariable(primaryVar);
        if (!string.IsNullOrWhiteSpace(value))
        {
            return value.TrimEnd('\\');
        }

        if (secondaryVar is not null)
        {
            value = backend.GetEnvironmentVariable(secondaryVar);
            if (!string.IsNullOrWhiteSpace(value))
            {
                return value.TrimEnd('\\');
            }
        }

        var folder = backend.GetFolderPath(fallbackFolder);
        if (!string.IsNullOrWhiteSpace(folder))
        {
            return folder.TrimEnd('\\');
        }

        return defaultValue;
    }

    private string? ResolveDerivedVariable(string varName)
    {
        return varName.ToUpperInvariant() switch
        {
            "USERPROFILE" => UserProfilePath,
            "APPDATA" => AppDataPath,
            "LOCALAPPDATA" => LocalAppDataPath,
            "PROGRAMDATA" => ProgramDataPath,
            "PROGRAMFILES" => ProgramFilesPath,
            "PROGRAMFILES(X86)" => ProgramFilesX86Path,
            "SYSTEMROOT" or "WINDIR" => SystemRootPath,
            "SYSTEMDRIVE" => SystemDrive,
            "USERNAME" => CurrentUserName,
            "COMPUTERNAME" => MachineName,
            _ => null
        };
    }

    private IEnvironmentNativeBackend RequireBackend() =>
        _backend ?? throw new PlatformNotSupportedException("WindowsEnvironmentProvider requires Windows 10 or Windows 11.");
}
