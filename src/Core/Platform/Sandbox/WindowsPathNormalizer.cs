using System.Diagnostics.CodeAnalysis;
using System.IO.Enumeration;
using System.Text;
using System.Text.RegularExpressions;

namespace WinShift.Core.Platform.Sandbox;

public enum WindowsPathKind
{
    Drive,
    Unc
}

public sealed record NormalizedWindowsPath(
    WindowsPathKind Kind,
    string CanonicalPath,
    string Root,
    char? DriveLetter,
    string? UncServer,
    string? UncShare,
    IReadOnlyList<string> Segments);

/// <summary>
/// Cross-platform Windows drive and UNC path parser, canonicalizer, comparator, and security validator.
/// Guarantees identical case-insensitive Windows semantics on both Linux and Windows hosts.
/// </summary>
public static class WindowsPathNormalizer
{
    private static readonly HashSet<string> ReservedDosDeviceNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "COM\u00B9", "COM\u00B2", "COM\u00B3",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        "LPT\u00B9", "LPT\u00B2", "LPT\u00B3"
    };

    private static readonly char[] IllegalSegmentChars = ['<', '>', ':', '"', '|', '?', '*'];

    public static StringComparer PathComparer => StringComparer.OrdinalIgnoreCase;

    public static StringComparison PathComparison => StringComparison.OrdinalIgnoreCase;

    public static NormalizedWindowsPath Parse(string path)
    {
        if (!TryParse(path, out var parsed, out var error))
        {
            throw new ArgumentException(error ?? "Invalid Windows path.", nameof(path));
        }

        return parsed;
    }

    public static bool TryParse(
        string? path,
        [NotNullWhen(true)] out NormalizedWindowsPath? parsed,
        out string? error)
    {
        parsed = null;
        error = null;

        if (string.IsNullOrWhiteSpace(path))
        {
            error = "Path cannot be null, empty, or whitespace.";
            return false;
        }

        if (char.IsWhiteSpace(path[0]) || char.IsWhiteSpace(path[^1]))
        {
            error = "Path cannot have leading or trailing whitespace.";
            return false;
        }

        for (var i = 0; i < path.Length; i++)
        {
            var c = path[i];
            if (c == '\0')
            {
                error = "Path contains null byte.";
                return false;
            }

            if (c < 0x20 || c == 0x7F)
            {
                error = "Path contains control character.";
                return false;
            }
        }

        var slashNormalized = path.Replace('/', '\\');

        if (slashNormalized.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            error = @"Extended-length Windows device prefix '\\?\' is not permitted.";
            return false;
        }

        if (slashNormalized.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            error = @"Win32 device namespace prefix '\\.\' is not permitted.";
            return false;
        }

        if (slashNormalized.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            error = @"NT object manager prefix '\??\' is not permitted.";
            return false;
        }

        WindowsPathKind kind;
        char? driveLetter = null;
        string? uncServer = null;
        string? uncShare = null;
        string root;
        string remainder;

        if (slashNormalized.Length >= 2 && IsAsciiLetter(slashNormalized[0]) && slashNormalized[1] == ':')
        {
            if (slashNormalized.Length < 3 || slashNormalized[2] != '\\')
            {
                error = @"Drive-relative paths (e.g. 'C:relative' or bare 'C:') are not permitted; use an explicit rooted path like 'C:\...'.";
                return false;
            }

            kind = WindowsPathKind.Drive;
            driveLetter = char.ToUpperInvariant(slashNormalized[0]);
            root = $"{driveLetter.Value}:\\";
            remainder = slashNormalized[3..];
        }
        else if (slashNormalized.StartsWith(@"\\", StringComparison.Ordinal))
        {
            if (slashNormalized.Length >= 3 && slashNormalized[2] == '\\')
            {
                error = "Malformed UNC path with empty server segment.";
                return false;
            }

            var uncBody = slashNormalized[2..];
            var parts = uncBody.Split('\\');
            if (parts.Length < 2 || string.IsNullOrEmpty(parts[0]) || string.IsNullOrEmpty(parts[1]))
            {
                error = @"Malformed UNC path; expected '\\SERVER\share'.";
                return false;
            }

            var server = parts[0];
            var share = parts[1];
            if (server is "." or ".." || share is "." or "..")
            {
                error = "UNC server or share segment cannot be '.' or '..'.";
                return false;
            }

            if (!ValidateSegment(server, out error) || !ValidateSegment(share, out error))
            {
                return false;
            }

            kind = WindowsPathKind.Unc;
            uncServer = server.ToUpperInvariant();
            uncShare = share;
            root = $@"\\{uncServer}\{uncShare}";
            remainder = parts.Length > 2 ? string.Join('\\', parts.Skip(2)) : string.Empty;
        }
        else
        {
            error = @"Path must be an absolute Windows drive path (e.g. C:\...) or UNC path (e.g. \\SERVER\share\...).";
            return false;
        }

        var rawSegments = remainder.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        var resolved = new List<string>(rawSegments.Length);

        foreach (var segment in rawSegments)
        {
            if (segment == ".")
            {
                continue;
            }

            if (segment == "..")
            {
                if (resolved.Count == 0)
                {
                    error = "Path traversal ('..') escapes above volume or UNC share root.";
                    return false;
                }

                resolved.RemoveAt(resolved.Count - 1);
                continue;
            }

            if (!ValidateSegment(segment, out error))
            {
                return false;
            }

            resolved.Add(segment);
        }

        var canonicalPath = kind == WindowsPathKind.Drive
            ? (resolved.Count == 0 ? root : $"{root}{string.Join('\\', resolved)}")
            : (resolved.Count == 0 ? root : $@"{root}\{string.Join('\\', resolved)}");

        parsed = new NormalizedWindowsPath(
            kind,
            canonicalPath,
            root,
            driveLetter,
            uncServer,
            uncShare,
            resolved);
        return true;
    }

    public static string Normalize(string path) => Parse(path).CanonicalPath;

    public static bool TryNormalize(
        string? path,
        [NotNullWhen(true)] out string? canonicalPath,
        out string? error)
    {
        if (TryParse(path, out var parsed, out error))
        {
            canonicalPath = parsed.CanonicalPath;
            return true;
        }

        canonicalPath = null;
        return false;
    }

    public static bool AreEqual(string? left, string? right)
    {
        if (!TryNormalize(left, out var normLeft, out _) || !TryNormalize(right, out var normRight, out _))
        {
            return false;
        }

        return string.Equals(normLeft, normRight, PathComparison);
    }

    public static string GetRoot(string path) => Parse(path).Root;

    public static string? GetParent(string path)
    {
        var parsed = Parse(path);
        if (parsed.Segments.Count == 0)
        {
            return null;
        }

        if (parsed.Segments.Count == 1)
        {
            return parsed.Root;
        }

        var parentSegments = parsed.Segments.Take(parsed.Segments.Count - 1);
        return parsed.Kind == WindowsPathKind.Drive
            ? $"{parsed.Root}{string.Join('\\', parentSegments)}"
            : $@"{parsed.Root}\{string.Join('\\', parentSegments)}";
    }

    public static string GetFileName(string path)
    {
        var parsed = Parse(path);
        return parsed.Segments.Count == 0 ? string.Empty : parsed.Segments[^1];
    }

    public static string GetExtension(string path)
    {
        var fileName = GetFileName(path);
        var lastDot = fileName.LastIndexOf('.');
        if (lastDot <= 0 || lastDot == fileName.Length - 1)
        {
            return string.Empty;
        }

        return fileName[lastDot..];
    }

    public static string Combine(string basePath, params string[] relativeParts)
    {
        var normalizedBase = Normalize(basePath);
        ArgumentNullException.ThrowIfNull(relativeParts);

        var sb = new StringBuilder(normalizedBase);
        foreach (var rawPart in relativeParts)
        {
            if (string.IsNullOrEmpty(rawPart))
            {
                continue;
            }

            foreach (var c in rawPart)
            {
                if (c == '\0' || c < 0x20 || c == 0x7F)
                {
                    throw new ArgumentException("Relative path part contains invalid null or control characters.", nameof(relativeParts));
                }
            }

            if (rawPart[0] is '\\' or '/' || (rawPart.Length >= 2 && IsAsciiLetter(rawPart[0]) && rawPart[1] == ':'))
            {
                throw new ArgumentException($"Relative path part '{rawPart}' cannot override root.", nameof(relativeParts));
            }

            if (sb.Length > 0 && sb[^1] != '\\')
            {
                sb.Append('\\');
            }

            sb.Append(rawPart);
        }

        return Normalize(sb.ToString());
    }

    public static string CombineContained(string baseDirectory, string relativePath)
    {
        var normalizedBase = Normalize(baseDirectory);
        var combined = Combine(normalizedBase, relativePath);
        if (!IsUnderDirectory(combined, normalizedBase))
        {
            throw new ArgumentException(
                $"Combined path '{combined}' escapes base directory '{normalizedBase}'.",
                nameof(relativePath));
        }

        return combined;
    }

    public static string GetRelativePath(string rootDirectory, string fullPath)
    {
        var normRoot = Normalize(rootDirectory);
        var normFull = Normalize(fullPath);

        if (!IsUnderDirectory(normFull, normRoot))
        {
            throw new ArgumentException($"Path '{normFull}' is not under '{normRoot}'.", nameof(fullPath));
        }

        if (string.Equals(normFull, normRoot, PathComparison))
        {
            return string.Empty;
        }

        return normRoot.EndsWith('\\')
            ? normFull[normRoot.Length..]
            : normFull[(normRoot.Length + 1)..];
    }

    public static bool IsUnderDirectory(string candidatePath, string directoryPath)
    {
        var candidate = Normalize(candidatePath);
        var directory = Normalize(directoryPath);

        if (string.Equals(candidate, directory, PathComparison))
        {
            return true;
        }

        if (directory.EndsWith('\\'))
        {
            return candidate.StartsWith(directory, PathComparison);
        }

        return candidate.Length > directory.Length
            && candidate[directory.Length] == '\\'
            && candidate.StartsWith(directory, PathComparison);
    }

    public static char NormalizeDriveLetter(string driveInput)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(driveInput);
        var trimmed = driveInput.Trim();

        if (trimmed.Length == 1 && IsAsciiLetter(trimmed[0]))
        {
            return char.ToUpperInvariant(trimmed[0]);
        }

        if (trimmed.Length == 2 && IsAsciiLetter(trimmed[0]) && trimmed[1] == ':')
        {
            return char.ToUpperInvariant(trimmed[0]);
        }

        if (trimmed.Length == 3 && IsAsciiLetter(trimmed[0]) && trimmed[1] == ':' && trimmed[2] is '\\' or '/')
        {
            return char.ToUpperInvariant(trimmed[0]);
        }

        throw new ArgumentException($"Invalid Windows drive letter specification: '{driveInput}'.", nameof(driveInput));
    }

    public static bool MatchesSimpleWildcard(string fileName, string searchPattern)
    {
        ArgumentNullException.ThrowIfNull(fileName);
        ArgumentException.ThrowIfNullOrWhiteSpace(searchPattern);

        if (searchPattern is "*" or "*.*")
        {
            return true;
        }

        return FileSystemName.MatchesSimpleExpression(searchPattern, fileName, ignoreCase: true);
    }

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, Regex> GlobRegexCache = new(StringComparer.Ordinal);
    private const int MaxGlobRegexCacheSize = 2048;

    public static bool MatchesGlob(string canonicalPath, string globPattern)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(canonicalPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(globPattern);

        var normPath = canonicalPath.Replace('/', '\\');
        var normGlob = globPattern.Replace('/', '\\');

        if (GlobRegexCache.Count >= MaxGlobRegexCacheSize)
        {
            GlobRegexCache.Clear();
        }

        var regex = GlobRegexCache.GetOrAdd(normGlob, static pattern =>
        {
            var regexBuilder = new StringBuilder("^");
            var i = 0;
            while (i < pattern.Length)
            {
                if (i + 1 < pattern.Length && pattern[i] == '*' && pattern[i + 1] == '*')
                {
                    if (i + 2 < pattern.Length && pattern[i + 2] == '\\')
                    {
                        regexBuilder.Append(@"(?:.*\\)?");
                        i += 3;
                    }
                    else
                    {
                        regexBuilder.Append(".*");
                        i += 2;
                    }
                }
                else if (pattern[i] == '*')
                {
                    regexBuilder.Append(@"[^\\]*");
                    i++;
                }
                else if (pattern[i] == '?')
                {
                    regexBuilder.Append(@"[^\\]");
                    i++;
                }
                else
                {
                    regexBuilder.Append(Regex.Escape(pattern[i].ToString()));
                    i++;
                }
            }

            regexBuilder.Append('$');
            return new Regex(regexBuilder.ToString(), RegexOptions.IgnoreCase | RegexOptions.NonBacktracking);
        });

        return regex.IsMatch(normPath);
    }

    private static bool ValidateSegment(string segment, out string? error)
    {
        error = null;

        if (string.IsNullOrWhiteSpace(segment))
        {
            error = "Path segment cannot be empty or whitespace.";
            return false;
        }

        if (segment.IndexOfAny(IllegalSegmentChars) >= 0)
        {
            error = $"Path segment '{segment}' contains illegal Windows filename characters.";
            return false;
        }

        if (segment[^1] is ' ' or '.')
        {
            error = $"Path segment '{segment}' cannot end with a trailing space or period.";
            return false;
        }

        var dotIndex = segment.IndexOf('.');
        var baseName = (dotIndex >= 0 ? segment[..dotIndex] : segment).TrimEnd(' ');
        if (ReservedDosDeviceNames.Contains(baseName))
        {
            error = $"Path segment '{segment}' uses a reserved Windows DOS device name.";
            return false;
        }

        return true;
    }

    private static bool IsAsciiLetter(char c) => (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}
