using System.Text.RegularExpressions;
using WinShift.Core.Abstractions.Platform;

namespace WinShift.Core.Platform.Sandbox;

/// <summary>
/// Virtual Windows environment provider completely isolated from host OS environment variables.
/// </summary>
public sealed class InMemoryEnvironmentProvider : IEnvironmentProvider
{
    private static readonly Regex EnvTokenRegex = new(
        "%([A-Za-z0-9_()]+)%",
        RegexOptions.Compiled | RegexOptions.NonBacktracking);

    private readonly object _sync;
    private readonly PersistedSystemState _state;
    private readonly Action? _onMutated;

    public InMemoryEnvironmentProvider(
        string currentUser = "Seller",
        string currentUserSid = "S-1-5-21-1000-2000-3000-1001",
        string machineName = "WINSHIFT-SANDBOX",
        string osVersion = "Windows 11 Pro 24H2")
        : this(
            new PersistedSystemState
            {
                CurrentUser = currentUser,
                SellerSid = currentUserSid,
                MachineName = machineName,
                OsVersion = osVersion
            },
            null,
            null)
    {
    }

    internal InMemoryEnvironmentProvider(PersistedSystemState state, Action? onMutated, object? stateSync = null)
    {
        _sync = stateSync ?? new object();
        _state = state;
        _onMutated = onMutated;
    }

    public string MachineName
    {
        get
        {
            lock (_sync)
            {
                return _state.MachineName;
            }
        }
    }

    public string OsVersion
    {
        get
        {
            lock (_sync)
            {
                return _state.OsVersion;
            }
        }
    }

    public string CurrentUserName
    {
        get
        {
            lock (_sync)
            {
                return _state.CurrentUser;
            }
        }
    }

    public string CurrentUserSid
    {
        get
        {
            lock (_sync)
            {
                return _state.SellerSid;
            }
        }
    }

    public string SystemDrive => "C:";

    public string UserProfilePath => $@"C:\Users\{CurrentUserName}";

    public string AppDataPath => $@"{UserProfilePath}\AppData\Roaming";

    public string LocalAppDataPath => $@"{UserProfilePath}\AppData\Local";

    public string ProgramDataPath => @"C:\ProgramData";

    public string ProgramFilesPath => @"C:\Program Files";

    public string ProgramFilesX86Path => @"C:\Program Files (x86)";

    public string SystemRootPath => @"C:\Windows";

    public void SetCurrentUser(string username, string? sid = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(username);
        lock (_sync)
        {
            _state.CurrentUser = username;
            if (!string.IsNullOrWhiteSpace(sid))
            {
                _state.SellerSid = sid;
            }

            _onMutated?.Invoke();
        }
    }

    public void SetEnvironmentVariable(string name, string? value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        lock (_sync)
        {
            if (value is null)
            {
                _state.EnvironmentVariables.Remove(name);
            }
            else
            {
                _state.EnvironmentVariables[name] = value;
            }

            _onMutated?.Invoke();
        }
    }

    public string? GetEnvironmentVariable(string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        lock (_sync)
        {
            if (_state.EnvironmentVariables.TryGetValue(name, out var customValue))
            {
                return customValue;
            }

            return BuildDerivedVariables().TryGetValue(name, out var derived) ? derived : null;
        }
    }

    public string ExpandEnvironmentVariables(string template)
    {
        ArgumentNullException.ThrowIfNull(template);
        if (template.Length == 0 || !template.Contains('%'))
        {
            return template;
        }

        lock (_sync)
        {
            var merged = BuildDerivedVariables();
            foreach (var kvp in _state.EnvironmentVariables)
            {
                merged[kvp.Key] = kvp.Value;
            }

            return EnvTokenRegex.Replace(template, match =>
            {
                var varName = match.Groups[1].Value;
                return merged.TryGetValue(varName, out var replacement) ? replacement : match.Value;
            });
        }
    }

    private Dictionary<string, string> BuildDerivedVariables()
    {
        var user = _state.CurrentUser;
        var profile = $@"C:\Users\{user}";
        return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["USERPROFILE"] = profile,
            ["APPDATA"] = $@"{profile}\AppData\Roaming",
            ["LOCALAPPDATA"] = $@"{profile}\AppData\Local",
            ["PROGRAMDATA"] = @"C:\ProgramData",
            ["PROGRAMFILES"] = @"C:\Program Files",
            ["PROGRAMFILES(X86)"] = @"C:\Program Files (x86)",
            ["SYSTEMROOT"] = @"C:\Windows",
            ["WINDIR"] = @"C:\Windows",
            ["SYSTEMDRIVE"] = "C:",
            ["HOMEDRIVE"] = "C:",
            ["HOMEPATH"] = $@"\Users\{user}",
            ["TEMP"] = $@"{profile}\AppData\Local\Temp",
            ["TMP"] = $@"{profile}\AppData\Local\Temp",
            ["USERNAME"] = user,
            ["COMPUTERNAME"] = _state.MachineName
        };
    }
}
