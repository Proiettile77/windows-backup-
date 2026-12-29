using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Services;

public interface IManifestEngine
{
    Task<ManifestValidationResult> ValidateManifestTextAsync(
        string content,
        bool isYaml = true,
        string? sourceFile = null,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<ManifestDefinition>> LoadAllAsync(
        string manifestsDirectory,
        IReadOnlyList<string>? additionalDirectories = null,
        CancellationToken cancellationToken = default);

    bool IsManifestDetected(ManifestDefinition manifest);

    string ResolvePathTemplate(string templatePath, string? userProfileOverride = null);

    DataClassification GetEffectiveClassification(ManifestDefinition manifest, ManifestPathRule rule);

    DataClassification GetEffectiveClassification(ManifestDefinition manifest, ManifestRegistryRule rule);
}
