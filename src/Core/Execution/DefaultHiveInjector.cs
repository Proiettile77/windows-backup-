using System.Text.RegularExpressions;
using System.Xml.Linq;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Core.Execution;

/// <summary>
/// Implements Phase 1 Clean-Profile Inheritance by injecting allowlisted, personal-path-sanitized
/// <c>HKCU</c> optimizations into <c>C:\Users\Default\NTUSER.DAT</c> with guaranteed deterministic unload,
/// paired with UCPD-safe DISM OEM default app association filtering.
/// </summary>
public sealed class DefaultHiveInjector : IDefaultHiveInjector
{
    public const string DefaultUserHivePath = @"C:\Users\Default\NTUSER.DAT";

    private static readonly string[] ForbiddenForensicSubKeyFragments =
    [
        @"Explorer\RunMRU",
        @"Explorer\TypedPaths",
        @"Explorer\ComDlg32",
        @"Explorer\WordWheelQuery",
        @"Explorer\RecentDocs",
        @"Explorer\MountPoints2",
        @"Explorer\UserAssist",
        @"BagMRU",
        @"Bags",
        @"Software\OpenSSH\Agent\Keys",
        @"Software\Microsoft\OneDrive\Accounts"
    ];

    private readonly IPlatformServices _platform;
    private readonly ILogRedactor _logRedactor;

    public DefaultHiveInjector(IPlatformServices platform, ILogRedactor logRedactor)
    {
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));
        _logRedactor = logRedactor ?? throw new ArgumentNullException(nameof(logRedactor));
    }

    public async Task<DefaultHiveInjectionReport> InjectAllowlistedTweaksAsync(
        IReadOnlyList<ManifestRegistryRule> hkcuRules,
        string sellerUsername,
        bool importDismAssociations,
        IReadOnlySet<string>? removedAppIds = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(hkcuRules);
        if (string.IsNullOrWhiteSpace(sellerUsername))
        {
            throw new ArgumentException("Seller username cannot be empty.", nameof(sellerUsername));
        }

        cancellationToken.ThrowIfCancellationRequested();

        var warnings = new List<string>();
        var keysInjected = 0;
        var valuesInjected = 0;
        var valuesSkippedForPersonalPaths = 0;
        var valuesNormalizedToUserProfile = 0;
        var dismImported = false;

        var allowlistedRules = hkcuRules
            .Where(static r => r.Hive == RegistryHive.Hkcu
                && (r.InheritToDefaultUser || r.SanitizeAction == ManifestRegistrySanitizeAction.InjectToDefaultHive)
                && r.Classification != DataClassification.Dpapi
                && r.Classification != DataClassification.Personal
                && !IsForbiddenForensicKey(r.SubKey))
            .ToArray();

        var mountKeyName = $"WINSHIFT_DEFAULT_{Guid.NewGuid():N}";
        var hiveUnloaded = false;

        if (!_platform.FileSystem.FileExists(DefaultUserHivePath))
        {
            warnings.Add($"Default user hive '{DefaultUserHivePath}' was not found; skipped HKCU inheritance injection.");
        }
        else
        {
            IMountedHive? mountedHive = null;
            try
            {
                mountedHive = _platform.RegistryHiveManager.LoadHive(DefaultUserHivePath, mountKeyName, RegistryHive.Hku);

                foreach (var rule in allowlistedRules)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    var snapshot = await _platform.RegistryService.ExportSubtreeAsync(RegistryHive.Hkcu, rule.SubKey, cancellationToken)
                        .ConfigureAwait(false);
                    if (snapshot is null)
                    {
                        continue;
                    }

                    InjectSnapshotRecursive(
                        mountedHive,
                        snapshot,
                        rule,
                        sellerUsername,
                        ref keysInjected,
                        ref valuesInjected,
                        ref valuesSkippedForPersonalPaths,
                        ref valuesNormalizedToUserProfile);
                }
            }
            finally
            {
                if (mountedHive is not null)
                {
                    try
                    {
                        mountedHive.Unload();
                    }
                    finally
                    {
                        mountedHive.Dispose();
                    }
                }

                hiveUnloaded = !_platform.RegistryHiveManager.IsHiveMounted(mountKeyName, RegistryHive.Hku);
            }
        }

        if (importDismAssociations)
        {
            try
            {
                var exportedXml = await _platform.SystemStateProvider.ExportDismDefaultAssociationsXmlAsync(cancellationToken)
                    .ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(exportedXml))
                {
                    var filteredXml = FilterRemovedAppsFromDismXml(exportedXml, removedAppIds);
                    await _platform.SystemStateProvider.ImportDismDefaultAssociationsXmlAsync(filteredXml, cancellationToken)
                        .ConfigureAwait(false);
                    dismImported = true;
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                warnings.Add(_logRedactor.Redact($"DISM OEM default app association import skipped: {ex.Message}"));
            }
        }

        return new DefaultHiveInjectionReport(
            Succeeded: hiveUnloaded || !_platform.FileSystem.FileExists(DefaultUserHivePath),
            HiveFilePath: DefaultUserHivePath,
            KeysInjected: keysInjected,
            ValuesInjected: valuesInjected,
            ValuesSkippedForPersonalPaths: valuesSkippedForPersonalPaths,
            ValuesNormalizedToUserProfile: valuesNormalizedToUserProfile,
            DismAssociationsImported: dismImported,
            HiveCleanlyUnloaded: hiveUnloaded,
            Warnings: warnings);
    }

    private static void InjectSnapshotRecursive(
        IMountedHive targetHive,
        RegistryKeySnapshot node,
        ManifestRegistryRule rule,
        string sellerUsername,
        ref int keysInjected,
        ref int valuesInjected,
        ref int valuesSkippedForPersonalPaths,
        ref int valuesNormalizedToUserProfile)
    {
        if (IsForbiddenForensicKey(node.SubKey))
        {
            return;
        }

        var valueAllowlist = rule.ValueNames.Count > 0
            ? new HashSet<string>(rule.ValueNames, StringComparer.OrdinalIgnoreCase)
            : null;

        var wroteKey = false;
        foreach (var value in node.Values)
        {
            if (valueAllowlist is not null && !valueAllowlist.Contains(value.Name))
            {
                continue;
            }

            if (MatchesExcludePattern(value.Name, rule.ExcludeValuePatterns))
            {
                continue;
            }

            if (!TrySanitizeValue(value, sellerUsername, rule.PersonalPathSanitize, out var sanitizedValue, out var wasNormalized))
            {
                valuesSkippedForPersonalPaths++;
                continue;
            }

            if (!wroteKey)
            {
                targetHive.CreateKey(node.SubKey);
                keysInjected++;
                wroteKey = true;
            }

            targetHive.SetValue(node.SubKey, sanitizedValue!);
            valuesInjected++;
            if (wasNormalized)
            {
                valuesNormalizedToUserProfile++;
            }
        }

        foreach (var child in node.SubKeys)
        {
            InjectSnapshotRecursive(
                targetHive,
                child,
                rule,
                sellerUsername,
                ref keysInjected,
                ref valuesInjected,
                ref valuesSkippedForPersonalPaths,
                ref valuesNormalizedToUserProfile);
        }
    }

    internal static bool TrySanitizeValue(
        RegistryValueData value,
        string sellerUsername,
        bool allowUserProfileNormalization,
        out RegistryValueData? sanitized,
        out bool wasNormalized)
    {
        wasNormalized = false;
        sanitized = value;

        if (value.Kind is RegistryValueKind.String or RegistryValueKind.ExpandString)
        {
            var raw = value.StringValue ?? string.Empty;
            if (!ContainsSellerReference(raw, sellerUsername))
            {
                return true;
            }

            if (!allowUserProfileNormalization)
            {
                sanitized = null;
                return false;
            }

            var normalized = ReplaceSellerProfilePrefix(raw, sellerUsername);
            if (ContainsSellerReference(normalized, sellerUsername))
            {
                sanitized = null;
                return false;
            }

            sanitized = value with
            {
                Kind = RegistryValueKind.ExpandString,
                StringValue = normalized
            };
            wasNormalized = true;
            return true;
        }

        if (value.Kind == RegistryValueKind.MultiString && value.MultiStringValue is not null)
        {
            var result = new List<string>(value.MultiStringValue.Count);
            foreach (var item in value.MultiStringValue)
            {
                if (!ContainsSellerReference(item, sellerUsername))
                {
                    result.Add(item);
                    continue;
                }

                if (!allowUserProfileNormalization)
                {
                    sanitized = null;
                    return false;
                }

                var normalized = ReplaceSellerProfilePrefix(item, sellerUsername);
                if (ContainsSellerReference(normalized, sellerUsername))
                {
                    sanitized = null;
                    return false;
                }

                result.Add(normalized);
                wasNormalized = true;
            }

            sanitized = value with { MultiStringValue = result };
            return true;
        }

        return true;
    }

    internal static bool ContainsSellerReference(string text, string sellerUsername)
    {
        if (string.IsNullOrEmpty(text) || string.IsNullOrWhiteSpace(sellerUsername))
        {
            return false;
        }

        return text.Contains($@"\Users\{sellerUsername}", StringComparison.OrdinalIgnoreCase)
            || text.Contains($"/Users/{sellerUsername}", StringComparison.OrdinalIgnoreCase)
            || text.Contains(sellerUsername, StringComparison.OrdinalIgnoreCase);
    }

    private static string ReplaceSellerProfilePrefix(string text, string sellerUsername)
    {
        var pattern = $@"(?i)[A-Z]:[\\/]Users[\\/]{Regex.Escape(sellerUsername)}(?=[\\/""'\s]|$)";
        return Regex.Replace(text, pattern, "%USERPROFILE%", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    }

    private static bool IsForbiddenForensicKey(string subKey)
    {
        foreach (var fragment in ForbiddenForensicSubKeyFragments)
        {
            if (subKey.Contains(fragment, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool MatchesExcludePattern(string valueName, IReadOnlyList<string> excludePatterns)
    {
        foreach (var pattern in excludePatterns)
        {
            if (string.IsNullOrWhiteSpace(pattern))
            {
                continue;
            }

            if (WindowsPathNormalizer.MatchesSimpleWildcard(valueName, pattern)
                || valueName.Contains(pattern.Trim('*'), StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    internal static string FilterRemovedAppsFromDismXml(string xmlContent, IReadOnlySet<string>? removedAppIds)
    {
        if (removedAppIds is null || removedAppIds.Count == 0)
        {
            return xmlContent;
        }

        try
        {
            var doc = XDocument.Parse(xmlContent);
            var associations = doc.Descendants("Association").ToArray();
            foreach (var elem in associations)
            {
                var progId = elem.Attribute("ProgId")?.Value ?? string.Empty;
                var appName = elem.Attribute("ApplicationName")?.Value ?? string.Empty;

                var matchesRemoved = removedAppIds.Any(id =>
                    !string.IsNullOrWhiteSpace(id)
                    && (progId.Contains(id, StringComparison.OrdinalIgnoreCase)
                        || appName.Contains(id, StringComparison.OrdinalIgnoreCase)));

                if (matchesRemoved)
                {
                    elem.Remove();
                }
            }

            return doc.ToString();
        }
        catch (System.Xml.XmlException)
        {
            return xmlContent;
        }
    }
}
