using System.Text.RegularExpressions;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Core.Execution;

/// <summary>
/// Preserves Windhawk's system installation, compiled mods, and portable settings on Resale while
/// scrubbing hardcoded seller profile paths and emails from <c>HKLM\SOFTWARE\Windhawk</c> and
/// <c>C:\ProgramData\Windhawk</c> writable config files.
/// </summary>
public sealed class WindhawkSanitizer : IWindhawkSanitizer
{
    public const string DefaultProgramDataRoot = @"C:\ProgramData\Windhawk";
    public const string DefaultRegistryRoot = @"SOFTWARE\Windhawk";
    public const string WindhawkServiceName = "Windhawk";

    private static readonly HashSet<string> ScrubbableTextExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".json",
        ".ini",
        ".cfg",
        ".conf",
        ".txt",
        ".xml",
        ".yaml",
        ".yml",
        ".log"
    };

    private readonly IPlatformServices _platform;
    private readonly ILogRedactor _logRedactor;

    public WindhawkSanitizer(IPlatformServices platform, ILogRedactor logRedactor)
    {
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));
        _logRedactor = logRedactor ?? throw new ArgumentNullException(nameof(logRedactor));
    }

    public async Task<WindhawkSanitizeReport> SanitizeForResaleAsync(
        ManifestDefinition windhawkManifest,
        string sellerUsername,
        IReadOnlyList<string> sellerEmails,
        bool dryRun = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(windhawkManifest);
        if (string.IsNullOrWhiteSpace(sellerUsername))
        {
            throw new ArgumentException("Seller username cannot be empty.", nameof(sellerUsername));
        }

        cancellationToken.ThrowIfCancellationRequested();

        var programDataExists = _platform.FileSystem.DirectoryExists(DefaultProgramDataRoot);
        var regExists = _platform.RegistryService.KeyExists(RegistryHive.Hklm, DefaultRegistryRoot);
        if (!programDataExists && !regExists)
        {
            return new WindhawkSanitizeReport(
                WasPresent: false,
                Succeeded: true,
                ServiceRestarted: false,
                RegistryValuesScrubbed: 0,
                FilesScrubbed: 0,
                ScrubbedItems: [],
                Warnings: []);
        }

        var scrubbedItems = new List<string>();
        var warnings = new List<string>();
        var registryValuesScrubbed = 0;
        var filesScrubbed = 0;
        var serviceRestarted = false;

        var serviceInfo = await _platform.SystemStateProvider.GetServiceAsync(WindhawkServiceName, cancellationToken)
            .ConfigureAwait(false);
        var wasRunning = serviceInfo?.IsRunning == true;

        try
        {
            if (wasRunning && !dryRun)
            {
                await _platform.SystemStateProvider.StopServiceAsync(WindhawkServiceName, cancellationToken)
                    .ConfigureAwait(false);
            }

            // 1. Scrub hardcoded personal paths/emails from HKLM\SOFTWARE\Windhawk.
            if (regExists)
            {
                ScrubRegistrySubtree(
                    DefaultRegistryRoot,
                    sellerUsername,
                    sellerEmails,
                    dryRun,
                    scrubbedItems,
                    ref registryValuesScrubbed);
            }

            // 2. Scrub writable text config files under C:\ProgramData\Windhawk (preserving compiled mods & engine.ini).
            if (programDataExists)
            {
                var files = _platform.FileSystem.EnumerateFiles(DefaultProgramDataRoot, "*", recursive: true);
                foreach (var filePath in files)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    var info = _platform.FileSystem.GetEntryInfo(filePath);
                    if (info is null || info.IsDirectory || info.IsSymlinkOrReparsePoint || info.SizeBytes > 4 * 1024 * 1024)
                    {
                        continue;
                    }

                    var ext = WindowsPathNormalizer.GetExtension(filePath);
                    if (!ScrubbableTextExtensions.Contains(ext))
                    {
                        continue;
                    }

                    var content = await _platform.FileSystem.ReadAllTextAsync(filePath, cancellationToken).ConfigureAwait(false);
                    if (!ContainsPersonalMarker(content, sellerUsername, sellerEmails))
                    {
                        continue;
                    }

                    var cleaned = ScrubTextContent(content, sellerUsername, sellerEmails);
                    if (!dryRun)
                    {
                        await _platform.FileSystem.WriteAllTextAsync(filePath, cleaned, cancellationToken).ConfigureAwait(false);
                    }

                    filesScrubbed++;
                    scrubbedItems.Add(filePath);
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            warnings.Add(_logRedactor.Redact($"Windhawk sanitize warning: {ex.Message}"));
        }
        finally
        {
            if (wasRunning && !dryRun)
            {
                await _platform.SystemStateProvider.StartServiceAsync(WindhawkServiceName, cancellationToken)
                    .ConfigureAwait(false);
                serviceRestarted = true;
            }
        }

        return new WindhawkSanitizeReport(
            WasPresent: true,
            Succeeded: warnings.Count == 0,
            ServiceRestarted: serviceRestarted,
            RegistryValuesScrubbed: registryValuesScrubbed,
            FilesScrubbed: filesScrubbed,
            ScrubbedItems: scrubbedItems,
            Warnings: warnings);
    }

    private void ScrubRegistrySubtree(
        string subKey,
        string sellerUsername,
        IReadOnlyList<string> sellerEmails,
        bool dryRun,
        List<string> scrubbedItems,
        ref int registryValuesScrubbed)
    {
        var values = _platform.RegistryService.EnumerateValues(RegistryHive.Hklm, subKey);
        foreach (var val in values)
        {
            if (val.Kind is RegistryValueKind.String or RegistryValueKind.ExpandString)
            {
                var raw = val.StringValue ?? string.Empty;
                if (ContainsPersonalMarker(raw, sellerUsername, sellerEmails))
                {
                    if (!dryRun)
                    {
                        _platform.RegistryService.DeleteValue(RegistryHive.Hklm, subKey, val.Name);
                    }

                    registryValuesScrubbed++;
                    scrubbedItems.Add($@"HKLM\{subKey}::{val.Name}");
                }
            }
            else if (val.Kind == RegistryValueKind.MultiString && val.MultiStringValue is not null)
            {
                if (val.MultiStringValue.Any(item => ContainsPersonalMarker(item, sellerUsername, sellerEmails)))
                {
                    if (!dryRun)
                    {
                        var filtered = val.MultiStringValue
                            .Where(item => !ContainsPersonalMarker(item, sellerUsername, sellerEmails))
                            .ToArray();
                        if (filtered.Length == 0)
                        {
                            _platform.RegistryService.DeleteValue(RegistryHive.Hklm, subKey, val.Name);
                        }
                        else
                        {
                            _platform.RegistryService.SetValue(RegistryHive.Hklm, subKey, val with { MultiStringValue = filtered });
                        }
                    }

                    registryValuesScrubbed++;
                    scrubbedItems.Add($@"HKLM\{subKey}::{val.Name}");
                }
            }
        }

        var childKeys = _platform.RegistryService.EnumerateSubKeys(RegistryHive.Hklm, subKey);
        foreach (var child in childKeys)
        {
            ScrubRegistrySubtree($@"{subKey}\{child}", sellerUsername, sellerEmails, dryRun, scrubbedItems, ref registryValuesScrubbed);
        }
    }

    internal static bool ContainsPersonalMarker(string content, string sellerUsername, IReadOnlyList<string> sellerEmails)
    {
        if (string.IsNullOrEmpty(content))
        {
            return false;
        }

        if (content.Contains(sellerUsername, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        foreach (var email in sellerEmails)
        {
            if (!string.IsNullOrWhiteSpace(email) && content.Contains(email, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    internal static string ScrubTextContent(string content, string sellerUsername, IReadOnlyList<string> sellerEmails)
    {
        var cleaned = content;

        // Replace full Windows profile paths referencing the seller (both escaped JSON \\ and standard \).
        var escapedPathPattern = $@"(?i)[A-Z]:\\\\Users\\\\{Regex.Escape(sellerUsername)}(?:\\\\[^""\r\n,]*)?";
        cleaned = Regex.Replace(cleaned, escapedPathPattern, string.Empty, RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

        var rawPathPattern = $@"(?i)[A-Z]:[\\/]Users[\\/]{Regex.Escape(sellerUsername)}(?:[\\/][^""'\r\n,]*)?";
        cleaned = Regex.Replace(cleaned, rawPathPattern, string.Empty, RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

        cleaned = Regex.Replace(cleaned, Regex.Escape(sellerUsername), string.Empty, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

        foreach (var email in sellerEmails)
        {
            if (!string.IsNullOrWhiteSpace(email))
            {
                cleaned = Regex.Replace(cleaned, Regex.Escape(email), string.Empty, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
            }
        }

        return cleaned;
    }
}
