using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Core.Platform.Windows.Native;

/// <summary>
/// Strict allowlist input validators, command parsers, and safety classifiers for Windows platform adapters.
/// </summary>
internal static partial class WindowsInputValidators
{
    private static readonly HashSet<string> ReservedSystemHiveNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "SOFTWARE",
        "SYSTEM",
        "SAM",
        "SECURITY",
        "HARDWARE",
        "BCD00000000",
        "COMPONENTS",
        "DRIVERS",
        ".DEFAULT"
    };

    private static readonly HashSet<string> ReservedProfileUsernames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Default",
        "Public",
        "Administrator",
        "Guest",
        "All Users",
        "Default User",
        "DefaultAccount",
        "WDAGUtilityAccount",
        "SYSTEM",
        "LocalService",
        "NetworkService"
    };

    private static readonly HashSet<string> ForbiddenUninstallBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd",
        "cmd.exe",
        "wmic",
        "wmic.exe"
    };

    private static readonly char[] ShellMetaChars = ['&', '|', ';', '<', '>', '`', '\r', '\n', '\0'];

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._\-+]{0,127}$", RegexOptions.CultureInvariant)]
    private static partial Regex WingetIdRegex();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._\-+]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex WingetVersionRegex();

    [GeneratedRegex(@"^[A-Za-z0-9._\-*]{1,128}$", RegexOptions.CultureInvariant)]
    private static partial Regex AppxPatternRegex();

    public static string NormalizeRelativeSubKey(string subKey)
    {
        ArgumentNullException.ThrowIfNull(subKey);
        for (var i = 0; i < subKey.Length; i++)
        {
            var c = subKey[i];
            if (c == '\0' || c < 0x20 || c == 0x7F)
            {
                throw new ArgumentException("Registry subkey contains invalid control or null character.", nameof(subKey));
            }
        }

        var parts = subKey.Replace('/', '\\').Split('\\', StringSplitOptions.RemoveEmptyEntries);
        return string.Join('\\', parts);
    }

    public static void ValidateMountKeyName(string mountKeyName)
    {
        if (string.IsNullOrWhiteSpace(mountKeyName))
        {
            throw new ArgumentException("Mount key name cannot be empty or whitespace.", nameof(mountKeyName));
        }

        if (mountKeyName.Trim() != mountKeyName)
        {
            throw new ArgumentException(
                $"Mount key name '{mountKeyName}' cannot contain leading or trailing whitespace.",
                nameof(mountKeyName));
        }

        if (mountKeyName is "." or "..")
        {
            throw new ArgumentException(
                $"Mount key name '{mountKeyName}' cannot be '.' or '..'.",
                nameof(mountKeyName));
        }

        for (var i = 0; i < mountKeyName.Length; i++)
        {
            var c = mountKeyName[i];
            if (c is '\\' or '/' or '\0' || c < 0x20 || c == 0x7F)
            {
                throw new ArgumentException(
                    $"Mount key name '{mountKeyName}' must be a single valid registry subkey segment.",
                    nameof(mountKeyName));
            }
        }

        if (ReservedSystemHiveNames.Contains(mountKeyName))
        {
            throw new ArgumentException(
                $"Mount key name '{mountKeyName}' is a reserved Windows system hive name.",
                nameof(mountKeyName));
        }
    }

    public static string ValidateGuid(string guid, string paramName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(guid, paramName);
        if (!Guid.TryParse(guid.Trim(), out var parsed))
        {
            throw new ArgumentException($"Invalid GUID '{guid}'.", paramName);
        }

        return parsed.ToString("D");
    }

    public static string ValidateWingetId(string wingetId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(wingetId);
        var trimmed = wingetId.Trim();
        if (!WingetIdRegex().IsMatch(trimmed))
        {
            throw new ArgumentException($"Invalid WinGet package identifier '{wingetId}'.", nameof(wingetId));
        }

        return trimmed;
    }

    public static string ValidateWingetVersion(string version)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(version);
        var trimmed = version.Trim();
        if (!WingetVersionRegex().IsMatch(trimmed))
        {
            throw new ArgumentException($"Invalid WinGet package version '{version}'.", nameof(version));
        }

        return trimmed;
    }

    public static string ValidateAppxPattern(string pattern)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pattern);
        var trimmed = pattern.Trim();
        if (!AppxPatternRegex().IsMatch(trimmed))
        {
            throw new ArgumentException($"Invalid Appx package name pattern '{pattern}'.", nameof(pattern));
        }

        return trimmed;
    }

    public static string ValidateScheduledTaskPath(string taskPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(taskPath);
        if (taskPath.Trim() != taskPath)
        {
            throw new ArgumentException($"Scheduled task path '{taskPath}' cannot have leading or trailing whitespace.", nameof(taskPath));
        }

        if (!taskPath.StartsWith('\\') || taskPath.EndsWith('\\'))
        {
            throw new ArgumentException($"Scheduled task path '{taskPath}' must start with '\\' and specify a task name.", nameof(taskPath));
        }

        for (var i = 0; i < taskPath.Length; i++)
        {
            var c = taskPath[i];
            if (c == '\0' || c < 0x20 || c == 0x7F || c == '/')
            {
                throw new ArgumentException($"Scheduled task path '{taskPath}' contains invalid characters.", nameof(taskPath));
            }
        }

        var segments = taskPath.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0)
        {
            throw new ArgumentException($"Scheduled task path '{taskPath}' must specify a task name.", nameof(taskPath));
        }

        foreach (var segment in segments)
        {
            if (segment is "." or "..")
            {
                throw new ArgumentException($"Scheduled task path '{taskPath}' cannot contain relative segments.", nameof(taskPath));
            }
        }

        return taskPath;
    }

    public static string ValidateEventLogChannel(string channelName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(channelName);
        if (channelName.Trim() != channelName)
        {
            throw new ArgumentException($"Event log channel '{channelName}' cannot have leading or trailing whitespace.", nameof(channelName));
        }

        if (channelName.StartsWith('-') || channelName.StartsWith('/'))
        {
            throw new ArgumentException($"Event log channel '{channelName}' cannot start with '-' or '/'.", nameof(channelName));
        }

        for (var i = 0; i < channelName.Length; i++)
        {
            var c = channelName[i];
            if (c == '\0' || c < 0x20 || c == 0x7F)
            {
                throw new ArgumentException($"Event log channel '{channelName}' contains control or null characters.", nameof(channelName));
            }
        }

        return channelName;
    }

    public static string ValidateUsername(string username)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(username);

        if (username.Length > 20 || username.Trim() != username || username.EndsWith('.'))
        {
            throw new ArgumentException($"Invalid Windows username: '{username}'.", nameof(username));
        }

        if (username is "." or "..")
        {
            throw new ArgumentException($"Invalid Windows username: '{username}'.", nameof(username));
        }

        for (var i = 0; i < username.Length; i++)
        {
            var c = username[i];
            if (c == '\0' || c < 0x20 || c == 0x7F)
            {
                throw new ArgumentException($"Invalid Windows username: '{username}'.", nameof(username));
            }
        }

        if (username.IndexOfAny(['\\', '/', ':', '*', '?', '"', '<', '>', '|', '[', ']', ';', '=', ',', '+']) >= 0)
        {
            throw new ArgumentException($"Invalid Windows username: '{username}'.", nameof(username));
        }

        if (ReservedProfileUsernames.Contains(username))
        {
            throw new ArgumentException(
                $"Cannot use reserved Windows profile or account name '{username}'.",
                nameof(username));
        }

        try
        {
            var profilePath = WindowsPathNormalizer.CombineContained(@"C:\Users", username);
            var parsed = WindowsPathNormalizer.Parse(profilePath);
            if (parsed.Segments.Count != 2
                || !string.Equals(parsed.Segments[0], "Users", StringComparison.OrdinalIgnoreCase)
                || !string.Equals(parsed.Segments[1], username, StringComparison.OrdinalIgnoreCase))
            {
                throw new ArgumentException($"Username '{username}' must resolve directly under 'C:\\Users'.", nameof(username));
            }
        }
        catch (ArgumentException ex)
        {
            throw new ArgumentException($"Invalid Windows username: '{username}'. {ex.Message}", nameof(username), ex);
        }

        return username;
    }

    public static void ValidateProcessRequest(ProcessRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (string.IsNullOrWhiteSpace(request.FileName))
        {
            throw new ArgumentException("Process executable FileName cannot be null or whitespace.", nameof(request));
        }

        if (ContainsNewlineOrNull(request.FileName))
        {
            throw new ArgumentException("Process executable FileName cannot contain null or newline characters.", nameof(request));
        }

        var fileNameOnly = ExtractExecutableName(request.FileName);
        if (string.Equals(fileNameOnly, "wmic", StringComparison.OrdinalIgnoreCase)
            || string.Equals(fileNameOnly, "wmic.exe", StringComparison.OrdinalIgnoreCase))
        {
            throw new WinShiftException(
                "wmic.exe is deprecated on Windows 11 and strictly forbidden by WinShift; use native WMI/CIM or Win32 APIs.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "WMIC_FORBIDDEN");
        }

        if (request.WorkingDirectory is not null && ContainsNewlineOrNull(request.WorkingDirectory))
        {
            throw new ArgumentException("Process WorkingDirectory cannot contain null or newline characters.", nameof(request));
        }

        foreach (var arg in request.Arguments)
        {
            if (arg is null || arg.Contains('\0', StringComparison.Ordinal))
            {
                throw new ArgumentException("Process argument cannot be null or contain embedded null characters.", nameof(request));
            }
        }

        if (request.EnvironmentVariables is not null)
        {
            foreach (var kvp in request.EnvironmentVariables)
            {
                if (string.IsNullOrWhiteSpace(kvp.Key)
                    || ContainsNewlineOrNull(kvp.Key)
                    || kvp.Key.Contains('=', StringComparison.Ordinal))
                {
                    throw new ArgumentException($"Invalid environment variable name '{kvp.Key}'.", nameof(request));
                }

                if (kvp.Value is null || kvp.Value.Contains('\0', StringComparison.Ordinal))
                {
                    throw new ArgumentException($"Invalid environment variable value for '{kvp.Key}'.", nameof(request));
                }
            }
        }
    }

    public static (string Executable, IReadOnlyList<string> Arguments) ParseSafeUninstallCommand(string commandLine)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(commandLine);

        if (commandLine.IndexOfAny(ShellMetaChars) >= 0
            || commandLine.Contains("$(", StringComparison.Ordinal)
            || commandLine.Contains("%COMSPEC%", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                "Uninstall command contains forbidden shell metacharacters or command-substitution sequences.",
                nameof(commandLine));
        }

        var tokens = new List<string>();
        var current = new StringBuilder();
        var inQuotes = false;

        for (var i = 0; i < commandLine.Length; i++)
        {
            var c = commandLine[i];
            if (c == '"')
            {
                inQuotes = !inQuotes;
                continue;
            }

            if (char.IsWhiteSpace(c) && !inQuotes)
            {
                if (current.Length > 0)
                {
                    tokens.Add(current.ToString());
                    current.Clear();
                }

                continue;
            }

            current.Append(c);
        }

        if (inQuotes)
        {
            throw new ArgumentException("Uninstall command contains an unterminated quote.", nameof(commandLine));
        }

        if (current.Length > 0)
        {
            tokens.Add(current.ToString());
        }

        if (tokens.Count == 0 || string.IsNullOrWhiteSpace(tokens[0]))
        {
            throw new ArgumentException("Uninstall command does not contain an executable path.", nameof(commandLine));
        }

        var executable = tokens[0];
        var exeName = ExtractExecutableName(executable);
        if (ForbiddenUninstallBinaries.Contains(exeName))
        {
            throw new ArgumentException(
                $"Uninstall command executable '{exeName}' is forbidden for security reasons.",
                nameof(commandLine));
        }

        var args = tokens.Count > 1 ? tokens.GetRange(1, tokens.Count - 1) : [];
        return (executable, args);
    }

    public static void ValidateDefaultAssociationsXml(string xmlContent)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(xmlContent);

        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersFromEntities = 1024,
            IgnoreComments = true,
            IgnoreWhitespace = true
        };

        try
        {
            using var stringReader = new StringReader(xmlContent);
            using var xmlReader = XmlReader.Create(stringReader, settings);
            var rootFound = false;

            while (xmlReader.Read())
            {
                if (xmlReader.NodeType == XmlNodeType.Element && !rootFound)
                {
                    rootFound = true;
                    if (!string.Equals(xmlReader.LocalName, "DefaultAssociations", StringComparison.Ordinal))
                    {
                        throw new InvalidDataException(
                            $"Expected XML root element 'DefaultAssociations', found '{xmlReader.LocalName}'.");
                    }
                }
            }

            if (!rootFound)
            {
                throw new InvalidDataException("Default app associations XML contains no root element.");
            }
        }
        catch (XmlException ex)
        {
            throw new InvalidDataException($"Invalid or unsafe DefaultAppAssociations XML: {ex.Message}", ex);
        }
    }

    public static bool IsSafeSidFormat(string? sid)
    {
        if (string.IsNullOrWhiteSpace(sid) || !sid.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        for (var i = 4; i < sid.Length; i++)
        {
            var c = sid[i];
            if (!char.IsAsciiDigit(c) && c != '-')
            {
                return false;
            }
        }

        return sid.Length > 4 && sid[^1] != '-';
    }

    public static (string? ParentSubKey, string LeafName) SplitRegistryParentAndLeaf(string normalizedSubKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(normalizedSubKey);
        var lastSep = normalizedSubKey.LastIndexOf('\\');
        return lastSep >= 0
            ? (normalizedSubKey[..lastSep], normalizedSubKey[(lastSep + 1)..])
            : (null, normalizedSubKey);
    }

    private static bool ContainsNewlineOrNull(string text)
    {
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (c is '\0' or '\r' or '\n')
            {
                return true;
            }
        }

        return false;
    }

    private static string ExtractExecutableName(string fileName)
    {
        var normalized = fileName.Replace('/', '\\').Trim();
        var lastSlash = normalized.LastIndexOf('\\');
        return lastSlash >= 0 ? normalized[(lastSlash + 1)..] : normalized;
    }
}
