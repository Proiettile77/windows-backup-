using System.Text.Json;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Platform.Windows.Native;

namespace WinShift.Core.Platform.Windows;

/// <summary>
/// Production Windows 10/11 implementation of <see cref="IAppInventoryProvider"/> supporting
/// 4-source app detection (Registry64+HKCU, Registry32, WinGet, and Microsoft Store Appx packages),
/// strict allowlist validation, and injection-safe env-var PowerShell invocation.
/// </summary>
public sealed class WindowsAppInventoryProvider : IAppInventoryProvider
{
    internal const string UninstallSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    private static readonly char[] LineSeparators = ['\r', '\n'];

    private readonly IRegistryService _registryService;
    private readonly IProcessRunner _processRunner;
    private readonly IFileSystem _fileSystem;
    private readonly IEnvironmentProvider _environment;
    private readonly IPrivilegeChecker _privilegeChecker;

    public WindowsAppInventoryProvider(
        IRegistryService? registryService = null,
        IProcessRunner? processRunner = null,
        IFileSystem? fileSystem = null,
        IEnvironmentProvider? environmentProvider = null,
        IPrivilegeChecker? privilegeChecker = null)
    {
        _registryService = registryService ?? new WindowsRegistryService();
        _processRunner = processRunner ?? new WindowsProcessRunner();
        _fileSystem = fileSystem ?? new WindowsFileSystem();
        _environment = environmentProvider ?? new WindowsEnvironmentProvider();
        _privilegeChecker = privilegeChecker ?? new WindowsPrivilegeChecker();
    }

    public async Task<IReadOnlyList<DetectedApp>> DetectAllAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var detected = new List<DetectedApp>();
        var seenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddIfNew(DetectedApp app)
        {
            if (seenIds.Add($"{app.Source}:{app.Id}"))
            {
                detected.Add(app);
            }
        }

        // Source 1: 64-bit HKLM + HKCU Registry Uninstall entries
        foreach (var app in EnumerateRegistryUninstall(RegistryHive.Hklm, RegistryViewMode.Registry64, AppInstallSource.RegistryUninstall64))
        {
            AddIfNew(app);
        }

        foreach (var app in EnumerateRegistryUninstall(RegistryHive.Hkcu, RegistryViewMode.Default, AppInstallSource.RegistryUninstall64))
        {
            AddIfNew(app);
        }

        // Source 2: 32-bit WOW6432Node Registry Uninstall entries
        foreach (var app in EnumerateRegistryUninstall(RegistryHive.Hklm, RegistryViewMode.Registry32, AppInstallSource.RegistryUninstall32))
        {
            AddIfNew(app);
        }

        // Source 3: WinGet packages (best-effort graceful fallback if winget is unavailable)
        foreach (var app in await DetectWingetPackagesAsync(cancellationToken).ConfigureAwait(false))
        {
            AddIfNew(app);
        }

        // Source 4: Microsoft Store / Appx packages via PowerShell (handles both single JSON object {} and array [])
        foreach (var app in await DetectAppxPackagesAsync(cancellationToken).ConfigureAwait(false))
        {
            AddIfNew(app);
        }

        return detected
            .OrderBy(static a => a.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static a => a.Source)
            .ToArray();
    }

    public async Task<string> ExportWingetInventoryJsonAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var tempFile = WindowsPathNormalizer.Combine(
            _environment.LocalAppDataPath,
            $@"Temp\winshift-winget-export-{Guid.NewGuid():N}.json");

        try
        {
            var result = await _processRunner.RunAsync(
                new ProcessRequest(
                    ResolveWingetExecutable(),
                    ["export", "-o", tempFile, "--include-versions", "--accept-source-agreements"],
                    timeout: TimeSpan.FromMinutes(2)),
                cancellationToken).ConfigureAwait(false);

            if (result.ExitCode != 0 || !_fileSystem.FileExists(tempFile))
            {
                throw new InvalidOperationException(
                    $"winget export failed (exit code {result.ExitCode}): {result.StandardError}");
            }

            return await _fileSystem.ReadAllTextAsync(tempFile, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            if (_fileSystem.FileExists(tempFile))
            {
                _fileSystem.DeleteFile(tempFile);
            }
        }
    }

    public Task<ProcessResult> InstallViaWingetAsync(
        string wingetId,
        string? version = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var validId = WindowsInputValidators.ValidateWingetId(wingetId);
        var args = new List<string>
        {
            "install",
            "--id",
            validId,
            "--exact",
            "--silent",
            "--accept-package-agreements",
            "--accept-source-agreements"
        };

        if (!string.IsNullOrWhiteSpace(version))
        {
            args.Add("--version");
            args.Add(WindowsInputValidators.ValidateWingetVersion(version));
        }

        return _processRunner.RunAsync(
            new ProcessRequest(ResolveWingetExecutable(), args, timeout: TimeSpan.FromMinutes(15)),
            cancellationToken);
    }

    public async Task<ProcessResult> UninstallAppAsync(
        DetectedApp app,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(app);
        cancellationToken.ThrowIfCancellationRequested();

        if (app.Source == AppInstallSource.MicrosoftStore)
        {
            var pattern = !string.IsNullOrWhiteSpace(app.Name) ? app.Name : app.Id;
            var removed = await RemoveAppxPackagesMatchingAsync(pattern, cancellationToken).ConfigureAwait(false);
            return new ProcessResult(0, string.Join(Environment.NewLine, removed), string.Empty);
        }

        if (!string.IsNullOrWhiteSpace(app.WingetId))
        {
            var validId = WindowsInputValidators.ValidateWingetId(app.WingetId);
            return await _processRunner.RunAsync(
                new ProcessRequest(
                    ResolveWingetExecutable(),
                    ["uninstall", "--id", validId, "--exact", "--silent", "--accept-source-agreements"],
                    timeout: TimeSpan.FromMinutes(10),
                    requireElevation: true),
                cancellationToken).ConfigureAwait(false);
        }

        var rawCmd = !string.IsNullOrWhiteSpace(app.QuietUninstallCommand)
            ? app.QuietUninstallCommand
            : app.UninstallCommand;

        if (string.IsNullOrWhiteSpace(rawCmd))
        {
            throw new InvalidOperationException(
                $"No safe uninstall command or WinGet identifier is available for '{app.Name}' ({app.Id}).");
        }

        var (executable, arguments) = WindowsInputValidators.ParseSafeUninstallCommand(rawCmd);
        _privilegeChecker.EnsureElevated("UninstallApp");

        return await _processRunner.RunAsync(
            new ProcessRequest(executable, arguments, timeout: TimeSpan.FromMinutes(10), requireElevation: true),
            cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<string>> RemoveAppxPackagesMatchingAsync(
        string namePattern,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var validatedPattern = WindowsInputValidators.ValidateAppxPattern(namePattern);
        var powershellPath = $@"{_environment.SystemRootPath}\System32\WindowsPowerShell\v1.0\powershell.exe";

        const string psScript =
            "$pattern = $env:WINSHIFT_APPX_PATTERN; " +
            "$pkgs = @(Get-AppxPackage -AllUsers -Name $pattern -ErrorAction SilentlyContinue); " +
            "if ($pkgs.Count -eq 0) { $pkgs = @(Get-AppxPackage -Name $pattern -ErrorAction SilentlyContinue) }; " +
            "foreach ($pkg in $pkgs) { " +
            "Remove-AppxPackage -Package $pkg.PackageFullName -ErrorAction SilentlyContinue; " +
            "Write-Output $pkg.PackageFamilyName }";

        var result = await _processRunner.RunAsync(
            new ProcessRequest(
                powershellPath,
                ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", psScript],
                environmentVariables: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["WINSHIFT_APPX_PATTERN"] = validatedPattern
                },
                timeout: TimeSpan.FromMinutes(5)),
            cancellationToken).ConfigureAwait(false);

        if (result.ExitCode != 0 && string.IsNullOrWhiteSpace(result.StandardOutput))
        {
            throw new InvalidOperationException(
                $"Failed to remove Appx packages matching '{validatedPattern}' (exit code {result.ExitCode}): {result.StandardError}");
        }

        return result.StandardOutput
            .Split(LineSeparators, StringSplitOptions.RemoveEmptyEntries)
            .Select(static s => s.Trim())
            .Where(static s => !string.IsNullOrEmpty(s))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    internal static IReadOnlyList<DetectedApp> ParseWingetExportJson(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return [];
        }

        var apps = new List<DetectedApp>();
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("Sources", out var sources) || sources.ValueKind != JsonValueKind.Array)
            {
                return [];
            }

            foreach (var source in sources.EnumerateArray())
            {
                if (!source.TryGetProperty("Packages", out var packages) || packages.ValueKind != JsonValueKind.Array)
                {
                    continue;
                }

                foreach (var pkg in packages.EnumerateArray())
                {
                    var pkgId = GetOptionalString(pkg, "PackageIdentifier");
                    if (string.IsNullOrWhiteSpace(pkgId))
                    {
                        continue;
                    }

                    var version = GetOptionalString(pkg, "Version");
                    var normalizedId = pkgId.ToLowerInvariant().Replace('.', '-');
                    apps.Add(new DetectedApp(
                        normalizedId,
                        pkgId,
                        version,
                        Publisher: null,
                        AppInstallSource.WinGet,
                        WingetId: pkgId));
                }
            }
        }
        catch (JsonException)
        {
            return [];
        }

        return apps;
    }

    internal static IReadOnlyList<DetectedApp> ParseAppxPackagesJson(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return [];
        }

        var apps = new List<DetectedApp>();
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var element in doc.RootElement.EnumerateArray())
                {
                    TryAddAppxElement(element, apps);
                }
            }
            else if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                // PowerShell ConvertTo-Json returns a single object {} instead of [] when exactly 1 item exists.
                TryAddAppxElement(doc.RootElement, apps);
            }
        }
        catch (JsonException)
        {
            return [];
        }

        return apps;
    }

    private IEnumerable<DetectedApp> EnumerateRegistryUninstall(
        RegistryHive hive,
        RegistryViewMode view,
        AppInstallSource source)
    {
        var results = new List<DetectedApp>();
        foreach (var subKeyName in _registryService.EnumerateSubKeys(hive, UninstallSubKey, view))
        {
            var fullKey = $@"{UninstallSubKey}\{subKeyName}";
            var sysComp = _registryService.GetValue(hive, fullKey, "SystemComponent", view)?.NumericValue;
            if (sysComp == 1)
            {
                continue;
            }

            var parentKey = _registryService.GetValue(hive, fullKey, "ParentKeyName", view)?.StringValue;
            if (!string.IsNullOrWhiteSpace(parentKey))
            {
                continue;
            }

            var displayName = _registryService.GetValue(hive, fullKey, "DisplayName", view)?.StringValue;
            if (string.IsNullOrWhiteSpace(displayName))
            {
                continue;
            }

            var version = _registryService.GetValue(hive, fullKey, "DisplayVersion", view)?.StringValue;
            var publisher = _registryService.GetValue(hive, fullKey, "Publisher", view)?.StringValue;
            var installLocation = _registryService.GetValue(hive, fullKey, "InstallLocation", view)?.StringValue;
            var uninstall = _registryService.GetValue(hive, fullKey, "UninstallString", view)?.StringValue;
            var quietUninstall = _registryService.GetValue(hive, fullKey, "QuietUninstallString", view)?.StringValue;

            results.Add(new DetectedApp(
                subKeyName,
                displayName.Trim(),
                version,
                publisher,
                source,
                InstallLocation: installLocation,
                UninstallCommand: uninstall,
                QuietUninstallCommand: quietUninstall));
        }

        return results;
    }

    private async Task<IReadOnlyList<DetectedApp>> DetectWingetPackagesAsync(CancellationToken cancellationToken)
    {
        try
        {
            var json = await ExportWingetInventoryJsonAsync(cancellationToken).ConfigureAwait(false);
            return ParseWingetExportJson(json);
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or PlatformNotSupportedException)
        {
            return [];
        }
    }

    private async Task<IReadOnlyList<DetectedApp>> DetectAppxPackagesAsync(CancellationToken cancellationToken)
    {
        var powershellPath = $@"{_environment.SystemRootPath}\System32\WindowsPowerShell\v1.0\powershell.exe";
        const string command =
            "Get-AppxPackage | Select-Object Name, PackageFamilyName, Version, Publisher, InstallLocation | ConvertTo-Json -Depth 3 -Compress";

        try
        {
            var result = await _processRunner.RunAsync(
                new ProcessRequest(
                    powershellPath,
                    ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command],
                    timeout: TimeSpan.FromMinutes(1)),
                cancellationToken).ConfigureAwait(false);

            return result.ExitCode == 0 ? ParseAppxPackagesJson(result.StandardOutput) : [];
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or PlatformNotSupportedException)
        {
            return [];
        }
    }

    private static void TryAddAppxElement(JsonElement element, List<DetectedApp> destination)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            return;
        }

        var name = GetOptionalString(element, "Name");
        if (string.IsNullOrWhiteSpace(name))
        {
            return;
        }

        var family = GetOptionalString(element, "PackageFamilyName");
        var version = GetOptionalString(element, "Version");
        var publisher = GetOptionalString(element, "Publisher");
        var installLocation = GetOptionalString(element, "InstallLocation");

        destination.Add(new DetectedApp(
            family ?? name,
            name,
            version,
            publisher,
            AppInstallSource.MicrosoftStore,
            PackageFamilyName: family,
            InstallLocation: installLocation));
    }

    private static string? GetOptionalString(JsonElement obj, string propertyName)
    {
        if (obj.TryGetProperty(propertyName, out var prop) && prop.ValueKind == JsonValueKind.String)
        {
            return prop.GetString();
        }

        return null;
    }

    private string ResolveWingetExecutable() =>
        $@"{_environment.LocalAppDataPath}\Microsoft\WindowsApps\winget.exe";
}
