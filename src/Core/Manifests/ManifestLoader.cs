using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Core.Manifests;

/// <summary>
/// Loads and validates declarative YAML/JSON manifests strictly through <see cref="IFileSystem"/>.
/// </summary>
public sealed class ManifestLoader
{
    private static readonly HashSet<string> SupportedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".yaml",
        ".yml",
        ".json"
    };

    private readonly IFileSystem _fileSystem;
    private readonly ManifestSchemaValidator _validator;

    public ManifestLoader(IFileSystem fileSystem, ManifestSchemaValidator? validator = null)
    {
        _fileSystem = fileSystem ?? throw new ArgumentNullException(nameof(fileSystem));
        _validator = validator ?? new ManifestSchemaValidator();
    }

    public async Task<IReadOnlyList<ManifestDefinition>> LoadAllAsync(
        string manifestsDirectory,
        IReadOnlyList<string>? additionalDirectories = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(manifestsDirectory))
        {
            throw new WinShiftException(
                "Manifests directory path cannot be empty.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "MANIFEST_DIR_EMPTY");
        }

        cancellationToken.ThrowIfCancellationRequested();

        var orderedDirs = new List<string>();
        var seenDirs = new HashSet<string>(WindowsPathNormalizer.PathComparer);

        AddCanonicalDirectory(manifestsDirectory, orderedDirs, seenDirs);
        if (additionalDirectories is not null)
        {
            foreach (var extra in additionalDirectories)
            {
                if (!string.IsNullOrWhiteSpace(extra))
                {
                    AddCanonicalDirectory(extra, orderedDirs, seenDirs);
                }
            }
        }

        var loaded = new List<ManifestDefinition>();
        var seenIds = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        foreach (var dir in orderedDirs)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (!_fileSystem.DirectoryExists(dir))
            {
                throw new WinShiftException(
                    $"Manifest directory '{dir}' does not exist.",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "MANIFEST_DIR_NOT_FOUND");
            }

            var files = _fileSystem.EnumerateFiles(dir, "*", recursive: false)
                .Where(static path => SupportedExtensions.Contains(Path.GetExtension(path)))
                .OrderBy(static path => path, StringComparer.OrdinalIgnoreCase)
                .ToArray();

            foreach (var filePath in files)
            {
                var manifest = await LoadFileAsync(filePath, cancellationToken).ConfigureAwait(false);
                if (seenIds.TryGetValue(manifest.Id, out var existingSource))
                {
                    throw new WinShiftException(
                        $"Duplicate manifest id '{manifest.Id}' found in '{filePath}' (already declared in '{existingSource}').",
                        WinShiftExitCode.InvalidArgumentsOrSchema,
                        "DUPLICATE_MANIFEST_ID");
                }

                seenIds[manifest.Id] = filePath;
                loaded.Add(manifest);
            }
        }

        return loaded;
    }

    public async Task<ManifestDefinition> LoadFileAsync(
        string filePath,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            throw new WinShiftException(
                "Manifest file path cannot be empty.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "MANIFEST_FILE_EMPTY");
        }

        cancellationToken.ThrowIfCancellationRequested();

        string normalized;
        try
        {
            normalized = _fileSystem.NormalizePath(filePath);
        }
        catch (ArgumentException ex)
        {
            throw new WinShiftException(
                $"Invalid manifest file path '{filePath}': {ex.Message}",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_MANIFEST_PATH",
                ex);
        }

        if (!_fileSystem.FileExists(normalized))
        {
            throw new WinShiftException(
                $"Manifest file '{normalized}' does not exist.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "MANIFEST_FILE_NOT_FOUND");
        }

        var extension = Path.GetExtension(normalized);
        var isYaml = !string.Equals(extension, ".json", StringComparison.OrdinalIgnoreCase);

        var content = await _fileSystem.ReadAllTextAsync(normalized, cancellationToken).ConfigureAwait(false);
        var validation = await _validator.ValidateAsync(content, isYaml, normalized, cancellationToken).ConfigureAwait(false);

        if (!validation.IsValid || validation.Manifest is null)
        {
            var details = string.Join(
                "; ",
                validation.Errors.Select(static e => $"{e.InstanceLocation} [{e.Keyword}]: {e.Message}"));
            throw new WinShiftException(
                $"Manifest '{normalized}' failed validation: {details}",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "MANIFEST_SCHEMA_INVALID");
        }

        return validation.Manifest;
    }

    private void AddCanonicalDirectory(string rawDirectory, List<string> orderedDirs, HashSet<string> seenDirs)
    {
        string normalized;
        try
        {
            normalized = _fileSystem.NormalizePath(rawDirectory);
        }
        catch (ArgumentException ex)
        {
            throw new WinShiftException(
                $"Invalid manifest directory path '{rawDirectory}': {ex.Message}",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_MANIFEST_DIR",
                ex);
        }

        if (seenDirs.Add(normalized))
        {
            orderedDirs.Add(normalized);
        }
    }
}
