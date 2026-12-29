using System.Text.RegularExpressions;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Core.Manifests;

public sealed record ResolvedPathMatch(string Path, bool IsDirectory);

/// <summary>
/// Strictly PAL-backed Windows template path resolver and wildcard expander.
/// Never reads host OS environment variables or host filesystem directly.
/// </summary>
public sealed partial class TemplatePathResolver
{
    private static readonly char[] WildcardChars = ['*', '?'];
    private static readonly char[] IllegalWildcardSegmentChars = ['<', '>', ':', '"', '|'];

    private readonly IEnvironmentProvider _environmentProvider;
    private readonly IFileSystem _fileSystem;

    public TemplatePathResolver(IEnvironmentProvider environmentProvider, IFileSystem fileSystem)
    {
        _environmentProvider = environmentProvider ?? throw new ArgumentNullException(nameof(environmentProvider));
        _fileSystem = fileSystem ?? throw new ArgumentNullException(nameof(fileSystem));
    }

    public static bool ContainsWildcards(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        return path.IndexOfAny(WildcardChars) >= 0;
    }

    public string ResolvePathTemplate(string templatePath, string? userProfileOverride = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(templatePath);

        ValidateBasicCharactersAndNoTraversal(templatePath, "Path template");

        Dictionary<string, string>? overrideVariables = null;
        if (userProfileOverride is not null)
        {
            overrideVariables = BuildUserProfileOverrideMap(userProfileOverride);
        }

        var expanded = EnvTokenRegex().Replace(templatePath, match =>
        {
            var varName = match.Groups[1].Value;
            if (overrideVariables is not null && overrideVariables.TryGetValue(varName, out var overridden))
            {
                return overridden;
            }

            var resolved = ResolveEnvironmentVariable(varName);
            if (string.IsNullOrEmpty(resolved))
            {
                throw new WinShiftException(
                    $"Unresolved environment variable '%{varName}%' in path template '{templatePath}'.",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "UNRESOLVED_ENV_VAR");
            }

            return resolved;
        });

        if (UnresolvedTokenCheckRegex().IsMatch(expanded))
        {
            throw new WinShiftException(
                $"Path template '{templatePath}' contains an unresolved environment variable token after expansion ('{expanded}').",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "UNRESOLVED_ENV_VAR");
        }

        ValidateBasicCharactersAndNoTraversal(expanded, "Expanded path");

        if (!ContainsWildcards(expanded))
        {
            if (!WindowsPathNormalizer.TryParse(expanded, out var parsed, out var error))
            {
                throw new WinShiftException(
                    $"Invalid resolved Windows path '{expanded}': {error}",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "INVALID_WINDOWS_PATH");
            }

            return parsed.CanonicalPath;
        }

        var (root, isDrive, segments) = ParseAndValidateWildcardPath(expanded);
        return AssembleCanonicalPath(root, isDrive, segments);
    }

    public IReadOnlyList<ResolvedPathMatch> ExpandExistingPaths(string resolvedPattern)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(resolvedPattern);
        ValidateBasicCharactersAndNoTraversal(resolvedPattern, "Resolved pattern");

        if (!ContainsWildcards(resolvedPattern))
        {
            if (!WindowsPathNormalizer.TryParse(resolvedPattern, out var parsed, out var error))
            {
                throw new WinShiftException(
                    $"Invalid Windows path '{resolvedPattern}': {error}",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "INVALID_WINDOWS_PATH");
            }

            if (_fileSystem.FileExists(parsed.CanonicalPath))
            {
                return [new ResolvedPathMatch(parsed.CanonicalPath, IsDirectory: false)];
            }

            if (_fileSystem.DirectoryExists(parsed.CanonicalPath))
            {
                return [new ResolvedPathMatch(parsed.CanonicalPath, IsDirectory: true)];
            }

            return [];
        }

        var (root, _, segments) = ParseAndValidateWildcardPath(resolvedPattern);
        if (segments.Count == 0 || !_fileSystem.DirectoryExists(root))
        {
            return [];
        }

        var currentDirectories = new List<string> { root };

        for (var i = 0; i < segments.Count - 1; i++)
        {
            var segment = segments[i];
            var nextDirectories = new List<string>();
            var seenDirs = new HashSet<string>(WindowsPathNormalizer.PathComparer);

            foreach (var dir in currentDirectories)
            {
                if (!_fileSystem.DirectoryExists(dir))
                {
                    continue;
                }

                if (segment == "**")
                {
                    if (seenDirs.Add(dir))
                    {
                        nextDirectories.Add(dir);
                    }

                    foreach (var subDir in _fileSystem.EnumerateDirectories(dir, "*", recursive: true))
                    {
                        if (seenDirs.Add(subDir))
                        {
                            nextDirectories.Add(subDir);
                        }
                    }
                }
                else if (ContainsWildcards(segment))
                {
                    foreach (var subDir in _fileSystem.EnumerateDirectories(dir, segment, recursive: false))
                    {
                        if (seenDirs.Add(subDir))
                        {
                            nextDirectories.Add(subDir);
                        }
                    }
                }
                else
                {
                    var candidate = WindowsPathNormalizer.Combine(dir, segment);
                    if (_fileSystem.DirectoryExists(candidate) && seenDirs.Add(candidate))
                    {
                        nextDirectories.Add(candidate);
                    }
                }
            }

            currentDirectories = nextDirectories;
            if (currentDirectories.Count == 0)
            {
                return [];
            }
        }

        var leafSegment = segments[^1];
        var matchedMap = new Dictionary<string, ResolvedPathMatch>(WindowsPathNormalizer.PathComparer);

        foreach (var dir in currentDirectories)
        {
            if (!_fileSystem.DirectoryExists(dir))
            {
                continue;
            }

            if (leafSegment == "**")
            {
                foreach (var subDir in _fileSystem.EnumerateDirectories(dir, "*", recursive: true))
                {
                    matchedMap.TryAdd(subDir, new ResolvedPathMatch(subDir, IsDirectory: true));
                }

                foreach (var file in _fileSystem.EnumerateFiles(dir, "*", recursive: true))
                {
                    matchedMap.TryAdd(file, new ResolvedPathMatch(file, IsDirectory: false));
                }
            }
            else if (ContainsWildcards(leafSegment))
            {
                foreach (var file in _fileSystem.EnumerateFiles(dir, leafSegment, recursive: false))
                {
                    matchedMap.TryAdd(file, new ResolvedPathMatch(file, IsDirectory: false));
                }

                foreach (var subDir in _fileSystem.EnumerateDirectories(dir, leafSegment, recursive: false))
                {
                    matchedMap.TryAdd(subDir, new ResolvedPathMatch(subDir, IsDirectory: true));
                }
            }
            else
            {
                var candidate = WindowsPathNormalizer.Combine(dir, leafSegment);
                if (_fileSystem.FileExists(candidate))
                {
                    matchedMap.TryAdd(candidate, new ResolvedPathMatch(candidate, IsDirectory: false));
                }
                else if (_fileSystem.DirectoryExists(candidate))
                {
                    matchedMap.TryAdd(candidate, new ResolvedPathMatch(candidate, IsDirectory: true));
                }
            }
        }

        return matchedMap.Values
            .OrderBy(static m => m.Path, WindowsPathNormalizer.PathComparer)
            .ToArray();
    }

    public bool IsExcluded(string baseDirectory, string candidatePath, IReadOnlyList<string>? excludePatterns)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(baseDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(candidatePath);

        if (excludePatterns is null || excludePatterns.Count == 0)
        {
            return false;
        }

        var normBase = _fileSystem.NormalizePath(baseDirectory);
        var normCandidate = _fileSystem.NormalizePath(candidatePath);

        var isUnder = WindowsPathNormalizer.IsUnderDirectory(normCandidate, normBase);
        var relative = isUnder ? WindowsPathNormalizer.GetRelativePath(normBase, normCandidate) : string.Empty;
        var fileName = WindowsPathNormalizer.GetFileName(normCandidate);

        foreach (var rawPattern in excludePatterns)
        {
            if (string.IsNullOrWhiteSpace(rawPattern))
            {
                continue;
            }

            var normPattern = rawPattern.Trim().Replace('/', '\\');
            if (IsAbsolutePathLike(normPattern))
            {
                if (WindowsPathNormalizer.MatchesGlob(normCandidate, normPattern))
                {
                    return true;
                }

                continue;
            }

            if (!isUnder)
            {
                continue;
            }

            var relativePattern = normPattern.TrimStart('\\');
            if (relativePattern.Length == 0)
            {
                continue;
            }

            if (relative.Length > 0)
            {
                if (WindowsPathNormalizer.MatchesGlob(relative, relativePattern)
                    || WindowsPathNormalizer.MatchesGlob(relative, $@"**\{relativePattern}"))
                {
                    return true;
                }

                if (relativePattern.EndsWith(@"\**", StringComparison.Ordinal))
                {
                    var dirPrefix = relativePattern[..^3];
                    if (dirPrefix.Length > 0
                        && (WindowsPathNormalizer.MatchesGlob(relative, dirPrefix)
                            || WindowsPathNormalizer.MatchesGlob(relative, $@"**\{dirPrefix}")))
                    {
                        return true;
                    }
                }
            }

            if (!relativePattern.Contains('\\', StringComparison.Ordinal)
                && fileName.Length > 0
                && WindowsPathNormalizer.MatchesSimpleWildcard(fileName, relativePattern))
            {
                return true;
            }
        }

        return false;
    }

    private Dictionary<string, string> BuildUserProfileOverrideMap(string userProfileOverride)
    {
        ValidateBasicCharactersAndNoTraversal(userProfileOverride, "UserProfile override");
        if (!WindowsPathNormalizer.TryParse(userProfileOverride, out var parsed, out var error))
        {
            throw new WinShiftException(
                $"Invalid userProfileOverride '{userProfileOverride}': {error}",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_USER_PROFILE_OVERRIDE");
        }

        var profile = parsed.CanonicalPath;
        var userName = parsed.Segments.Count > 0 ? parsed.Segments[^1] : _environmentProvider.CurrentUserName;
        var homeDrive = parsed.DriveLetter.HasValue ? $"{parsed.DriveLetter.Value}:" : _environmentProvider.SystemDrive;
        var homePath = parsed.DriveLetter.HasValue
            ? (parsed.Segments.Count == 0 ? @"\" : $@"\{string.Join('\\', parsed.Segments)}")
            : profile;
        var localAppData = WindowsPathNormalizer.Combine(profile, "AppData", "Local");
        var temp = WindowsPathNormalizer.Combine(localAppData, "Temp");

        return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["USERPROFILE"] = profile,
            ["APPDATA"] = WindowsPathNormalizer.Combine(profile, "AppData", "Roaming"),
            ["LOCALAPPDATA"] = localAppData,
            ["TEMP"] = temp,
            ["TMP"] = temp,
            ["USERNAME"] = userName,
            ["HOMEDRIVE"] = homeDrive,
            ["HOMEPATH"] = homePath
        };
    }

    private string? ResolveEnvironmentVariable(string name)
    {
        var value = _environmentProvider.GetEnvironmentVariable(name);
        if (!string.IsNullOrEmpty(value))
        {
            return value;
        }

        return name.ToUpperInvariant() switch
        {
            "USERPROFILE" => _environmentProvider.UserProfilePath,
            "APPDATA" => _environmentProvider.AppDataPath,
            "LOCALAPPDATA" => _environmentProvider.LocalAppDataPath,
            "PROGRAMDATA" => _environmentProvider.ProgramDataPath,
            "PROGRAMFILES" => _environmentProvider.ProgramFilesPath,
            "PROGRAMFILES(X86)" => _environmentProvider.ProgramFilesX86Path,
            "SYSTEMROOT" or "WINDIR" => _environmentProvider.SystemRootPath,
            "SYSTEMDRIVE" => _environmentProvider.SystemDrive,
            "USERNAME" => _environmentProvider.CurrentUserName,
            "COMPUTERNAME" => _environmentProvider.MachineName,
            _ => null
        };
    }

    private static void ValidateBasicCharactersAndNoTraversal(string value, string label)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new WinShiftException(
                $"{label} cannot be empty or whitespace.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_PATH_EMPTY");
        }

        if (char.IsWhiteSpace(value[0]) || char.IsWhiteSpace(value[^1]))
        {
            throw new WinShiftException(
                $"{label} '{value}' cannot have leading or trailing whitespace.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_PATH_WHITESPACE");
        }

        foreach (var c in value)
        {
            if (c == '\0' || c < 0x20 || c == 0x7F)
            {
                throw new WinShiftException(
                    $"{label} contains forbidden null or control characters.",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "INVALID_PATH_CONTROL_CHAR");
            }
        }

        var slashNormalized = value.Replace('/', '\\');
        if (slashNormalized.StartsWith(@"\\?\", StringComparison.Ordinal)
            || slashNormalized.StartsWith(@"\\.\", StringComparison.Ordinal)
            || slashNormalized.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            throw new WinShiftException(
                $"{label} '{value}' uses a forbidden Windows device namespace prefix.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "FORBIDDEN_DEVICE_PREFIX");
        }

        var parts = slashNormalized.Split('\\');
        foreach (var part in parts)
        {
            if (part == "..")
            {
                throw new WinShiftException(
                    $"{label} '{value}' contains forbidden parent directory traversal ('..').",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "PATH_TRAVERSAL_FORBIDDEN");
            }
        }
    }

    private static (string Root, bool IsDrive, List<string> Segments) ParseAndValidateWildcardPath(string expanded)
    {
        var slashNormalized = expanded.Replace('/', '\\');
        string root;
        bool isDrive;
        string remainder;

        if (slashNormalized.Length >= 3
            && IsAsciiLetter(slashNormalized[0])
            && slashNormalized[1] == ':'
            && slashNormalized[2] == '\\')
        {
            isDrive = true;
            root = $"{char.ToUpperInvariant(slashNormalized[0])}:\\";
            remainder = slashNormalized[3..];
        }
        else if (slashNormalized.StartsWith(@"\\", StringComparison.Ordinal))
        {
            var uncBody = slashNormalized[2..];
            var uncParts = uncBody.Split('\\');
            if (uncParts.Length < 2
                || string.IsNullOrWhiteSpace(uncParts[0])
                || string.IsNullOrWhiteSpace(uncParts[1])
                || ContainsWildcards(uncParts[0])
                || ContainsWildcards(uncParts[1]))
            {
                throw new WinShiftException(
                    $"Invalid UNC wildcard root in '{expanded}'.",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "INVALID_UNC_WILDCARD_ROOT");
            }

            if (!WindowsPathNormalizer.TryParse($@"\\{uncParts[0]}\{uncParts[1]}", out var uncParsed, out var uncError))
            {
                throw new WinShiftException(
                    $"Invalid UNC root in '{expanded}': {uncError}",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "INVALID_UNC_WILDCARD_ROOT");
            }

            isDrive = false;
            root = uncParsed.Root;
            remainder = uncParts.Length > 2 ? string.Join('\\', uncParts.Skip(2)) : string.Empty;
        }
        else
        {
            throw new WinShiftException(
                $"Wildcard path '{expanded}' must start with a Windows drive root or UNC share.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_WILDCARD_ROOT");
        }

        var rawSegments = remainder.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        var validated = new List<string>(rawSegments.Length);

        foreach (var segment in rawSegments)
        {
            if (segment == ".")
            {
                continue;
            }

            if (segment == "..")
            {
                throw new WinShiftException(
                    $"Wildcard path '{expanded}' contains forbidden '..' segment.",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "PATH_TRAVERSAL_FORBIDDEN");
            }

            if (ContainsWildcards(segment))
            {
                if (string.IsNullOrWhiteSpace(segment)
                    || segment.IndexOfAny(IllegalWildcardSegmentChars) >= 0
                    || segment[^1] is ' ' or '.')
                {
                    throw new WinShiftException(
                        $"Wildcard segment '{segment}' in '{expanded}' contains illegal characters or trailing space/period.",
                        WinShiftExitCode.InvalidArgumentsOrSchema,
                        "INVALID_WILDCARD_SEGMENT");
                }
            }
            else if (!WindowsPathNormalizer.TryParse($@"C:\{segment}", out _, out var segError))
            {
                throw new WinShiftException(
                    $"Invalid path segment '{segment}' in '{expanded}': {segError}",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "INVALID_PATH_SEGMENT");
            }

            validated.Add(segment);
        }

        return (root, isDrive, validated);
    }

    private static string AssembleCanonicalPath(string root, bool isDrive, List<string> segments)
    {
        if (segments.Count == 0)
        {
            return root;
        }

        return isDrive
            ? $"{root}{string.Join('\\', segments)}"
            : $@"{root}\{string.Join('\\', segments)}";
    }

    private static bool IsAbsolutePathLike(string normPattern)
    {
        return (normPattern.Length >= 3 && IsAsciiLetter(normPattern[0]) && normPattern[1] == ':' && normPattern[2] == '\\')
            || normPattern.StartsWith(@"\\", StringComparison.Ordinal);
    }

    private static bool IsAsciiLetter(char c) => (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');

    [GeneratedRegex("%([A-Za-z0-9_()]+)%", RegexOptions.NonBacktracking)]
    private static partial Regex EnvTokenRegex();

    [GeneratedRegex(@"%[A-Za-z0-9_()\-]+%", RegexOptions.NonBacktracking)]
    private static partial Regex UnresolvedTokenCheckRegex();
}
