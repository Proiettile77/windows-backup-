using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Core.Manifests;

/// <summary>
/// Declarative manifest engine evaluating validation, loading, template resolution, detection probes,
/// and effective classifications strictly from loaded manifests and PAL abstractions.
/// </summary>
public sealed class ManifestEngine : IManifestEngine
{
    private readonly IFileSystem _fileSystem;
    private readonly IRegistryService _registryService;
    private readonly IEnvironmentProvider _environmentProvider;
    private readonly IAppInventoryProvider? _appInventoryProvider;
    private readonly ISystemStateProvider? _systemStateProvider;

    public ManifestEngine(
        IFileSystem fileSystem,
        IRegistryService registryService,
        IEnvironmentProvider environmentProvider,
        IAppInventoryProvider? appInventoryProvider = null,
        ISystemStateProvider? systemStateProvider = null,
        ManifestSchemaValidator? validator = null,
        IFileSystem? manifestSourceFileSystem = null)
    {
        _fileSystem = fileSystem ?? throw new ArgumentNullException(nameof(fileSystem));
        _registryService = registryService ?? throw new ArgumentNullException(nameof(registryService));
        _environmentProvider = environmentProvider ?? throw new ArgumentNullException(nameof(environmentProvider));
        _appInventoryProvider = appInventoryProvider;
        _systemStateProvider = systemStateProvider;

        Validator = validator ?? new ManifestSchemaValidator();
        PathResolver = new TemplatePathResolver(_environmentProvider, _fileSystem);
        Loader = new ManifestLoader(manifestSourceFileSystem ?? _fileSystem, Validator);
    }

    public ManifestEngine(
        IPlatformServices platform,
        ManifestSchemaValidator? validator = null,
        IFileSystem? manifestSourceFileSystem = null)
        : this(
            (platform ?? throw new ArgumentNullException(nameof(platform))).FileSystem,
            platform.RegistryService,
            platform.EnvironmentProvider,
            platform.AppInventoryProvider,
            platform.SystemStateProvider,
            validator,
            manifestSourceFileSystem)
    {
    }

    public ManifestSchemaValidator Validator { get; }

    public TemplatePathResolver PathResolver { get; }

    public ManifestLoader Loader { get; }

    public Task<ManifestValidationResult> ValidateManifestTextAsync(
        string content,
        bool isYaml = true,
        string? sourceFile = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(content);
        return Validator.ValidateAsync(content, isYaml, sourceFile, cancellationToken);
    }

    public Task<IReadOnlyList<ManifestDefinition>> LoadAllAsync(
        string manifestsDirectory,
        IReadOnlyList<string>? additionalDirectories = null,
        CancellationToken cancellationToken = default)
    {
        return Loader.LoadAllAsync(manifestsDirectory, additionalDirectories, cancellationToken);
    }

    public bool IsManifestDetected(ManifestDefinition manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        return IsDetectRuleMatched(manifest.Detect);
    }

    public Task<bool> IsManifestDetectedAsync(
        ManifestDefinition manifest,
        IReadOnlyList<DetectedApp>? preFetchedApps = null,
        IReadOnlyList<ServiceStateInfo>? preFetchedServices = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        return IsDetectRuleMatchedAsync(manifest.Detect, preFetchedApps, preFetchedServices, cancellationToken);
    }

    public bool IsDetectRuleMatched(
        ManifestDetectRule rule,
        IReadOnlyList<DetectedApp>? preFetchedApps = null,
        IReadOnlyList<ServiceStateInfo>? preFetchedServices = null)
    {
        ArgumentNullException.ThrowIfNull(rule);

        if (IsSyncProbeMatched(rule))
        {
            return true;
        }

        if (rule.Services.Count > 0)
        {
            if (preFetchedServices is not null)
            {
                if (MatchesServices(rule.Services, preFetchedServices))
                {
                    return true;
                }
            }
            else if (_systemStateProvider is not null)
            {
                foreach (var serviceName in rule.Services)
                {
                    if (_systemStateProvider.GetServiceAsync(serviceName).GetAwaiter().GetResult() is not null)
                    {
                        return true;
                    }
                }
            }
        }

        if (rule.WingetIds.Count > 0 || rule.AppxPackages.Count > 0)
        {
            var apps = preFetchedApps ?? (_appInventoryProvider is not null
                ? _appInventoryProvider.DetectAllAsync().GetAwaiter().GetResult()
                : []);

            if (MatchesApps(rule, apps))
            {
                return true;
            }
        }

        return false;
    }

    public async Task<bool> IsDetectRuleMatchedAsync(
        ManifestDetectRule rule,
        IReadOnlyList<DetectedApp>? preFetchedApps = null,
        IReadOnlyList<ServiceStateInfo>? preFetchedServices = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(rule);
        cancellationToken.ThrowIfCancellationRequested();

        if (IsSyncProbeMatched(rule))
        {
            return true;
        }

        if (rule.Services.Count > 0)
        {
            if (preFetchedServices is not null)
            {
                if (MatchesServices(rule.Services, preFetchedServices))
                {
                    return true;
                }
            }
            else if (_systemStateProvider is not null)
            {
                foreach (var serviceName in rule.Services)
                {
                    var found = await _systemStateProvider.GetServiceAsync(serviceName, cancellationToken).ConfigureAwait(false);
                    if (found is not null)
                    {
                        return true;
                    }
                }
            }
        }

        if (rule.WingetIds.Count > 0 || rule.AppxPackages.Count > 0)
        {
            var apps = preFetchedApps;
            if (apps is null && _appInventoryProvider is not null)
            {
                apps = await _appInventoryProvider.DetectAllAsync(cancellationToken).ConfigureAwait(false);
            }

            if (apps is not null && MatchesApps(rule, apps))
            {
                return true;
            }
        }

        return false;
    }

    public string ResolvePathTemplate(string templatePath, string? userProfileOverride = null)
    {
        return PathResolver.ResolvePathTemplate(templatePath, userProfileOverride);
    }

    public DataClassification GetEffectiveClassification(ManifestDefinition manifest, ManifestPathRule rule)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(rule);
        return rule.Classification ?? manifest.Classification;
    }

    public DataClassification GetEffectiveClassification(ManifestDefinition manifest, ManifestRegistryRule rule)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(rule);
        return rule.Classification ?? manifest.Classification;
    }

    private bool IsSyncProbeMatched(ManifestDetectRule rule)
    {
        if (rule.AlwaysPresent)
        {
            return true;
        }

        foreach (var rawPath in rule.Paths)
        {
            var resolved = PathResolver.ResolvePathTemplate(rawPath);
            if (PathResolver.ExpandExistingPaths(resolved).Count > 0)
            {
                return true;
            }
        }

        foreach (var fullRegistryKey in rule.RegistryKeys)
        {
            if (TryParseFullRegistryPath(fullRegistryKey, out var hive, out var subKey)
                && _registryService.KeyExists(hive, subKey))
            {
                return true;
            }
        }

        return false;
    }

    private static bool MatchesServices(IReadOnlyList<string> ruleServices, IReadOnlyList<ServiceStateInfo> availableServices)
    {
        foreach (var required in ruleServices)
        {
            foreach (var service in availableServices)
            {
                if (string.Equals(service.ServiceName, required, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool MatchesApps(ManifestDetectRule rule, IReadOnlyList<DetectedApp> apps)
    {
        if (apps.Count == 0)
        {
            return false;
        }

        foreach (var wingetId in rule.WingetIds)
        {
            foreach (var app in apps)
            {
                if (!string.IsNullOrWhiteSpace(app.WingetId)
                    && string.Equals(app.WingetId, wingetId, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        foreach (var appxPattern in rule.AppxPackages)
        {
            foreach (var app in apps)
            {
                if (!string.IsNullOrWhiteSpace(app.PackageFamilyName)
                    && WindowsPathNormalizer.MatchesSimpleWildcard(app.PackageFamilyName, appxPattern))
                {
                    return true;
                }

                if (app.Source == AppInstallSource.MicrosoftStore
                    && (WindowsPathNormalizer.MatchesSimpleWildcard(app.Name, appxPattern)
                        || WindowsPathNormalizer.MatchesSimpleWildcard(app.Id, appxPattern)))
                {
                    return true;
                }
            }
        }

        return false;
    }

    internal static bool TryParseFullRegistryPath(string fullPath, out RegistryHive hive, out string subKey)
    {
        hive = default;
        subKey = string.Empty;

        if (string.IsNullOrWhiteSpace(fullPath))
        {
            return false;
        }

        var idx = fullPath.IndexOf('\\');
        if (idx <= 0 || idx == fullPath.Length - 1)
        {
            return false;
        }

        var prefix = fullPath[..idx];
        subKey = fullPath[(idx + 1)..];

        switch (prefix.ToUpperInvariant())
        {
            case "HKLM":
            case "HKEY_LOCAL_MACHINE":
                hive = RegistryHive.Hklm;
                return true;
            case "HKCU":
            case "HKEY_CURRENT_USER":
                hive = RegistryHive.Hkcu;
                return true;
            case "HKU":
            case "HKEY_USERS":
                hive = RegistryHive.Hku;
                return true;
            case "HKCR":
            case "HKEY_CLASSES_ROOT":
                hive = RegistryHive.Hkcr;
                return true;
            default:
                return false;
        }
    }
}
