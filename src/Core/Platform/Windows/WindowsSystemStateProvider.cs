using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Platform.Windows.Native;

namespace WinShift.Core.Platform.Windows;

/// <summary>
/// Production Windows 10/11 implementation of <see cref="ISystemStateProvider"/> covering all 32 PAL operations:
/// protected OS service guardrails, <c>AutomaticDelayed</c> SCM support, locale-independent <c>powercfg</c>/<c>netsh</c>,
/// <c>DISM</c> OEM default associations (handling <c>UCPD.sys</c>), zero-secret CredMan/Vault, OpenSSH <c>Agent\Keys</c>,
/// Bluetooth <c>BTHPORT</c> with graceful <c>ERROR_ACCESS_DENIED</c>, EventLogs skipping protected channels,
/// Win10/Win11 <c>WSearch</c> reset, Delivery Optimization, Temp/Prefetch/WER, and opt-in <c>cipher /w</c> wear gate.
/// </summary>
public sealed partial class WindowsSystemStateProvider : ISystemStateProvider
{
    internal const string OpenSshAgentKeysSubKey = @"Software\OpenSSH\Agent\Keys";
    internal const string BluetoothKeysSubKey = @"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Keys";
    internal const string BluetoothDevicesSubKey = @"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices";
    internal const string RunRegistrySubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    internal const string CurrentVersionSubKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

    private static readonly char[] LineSeparators = ['\r', '\n'];

    private static readonly HashSet<string> ProtectedWindowsServices = new(StringComparer.OrdinalIgnoreCase)
    {
        "RpcSs",
        "DcomLaunch",
        "RpcEptMapper",
        "SamSs",
        "LSM",
        "BFE",
        "MpsSvc",
        "WinDefend",
        "CryptSvc",
        "EventLog",
        "PlugPlay",
        "Power",
        "ProfSvc",
        "TrustedInstaller",
        "Winmgmt",
        "Dhcp",
        "Dnscache",
        "nsi",
        "LanmanWorkstation",
        "CoreMessagingRegistrar",
        "BrokerInfrastructure",
        "SystemEventsBroker",
        "Schedule",
        "StateRepository",
        "UserManager"
    };

    private static readonly string[] SearchIndexFilePatterns =
    [
        "Windows.edb",
        "Windows.db*",
        "Windows-gather.db*",
        "Windows-usn.db*",
        "edb*.log",
        "edb.chk",
        "Tmp.edb"
    ];

    private readonly ISystemStateNativeBackend? _backend;
    private readonly IFileSystem _fileSystem;
    private readonly IRegistryService _registryService;
    private readonly IProcessRunner _processRunner;
    private readonly IPrivilegeChecker _privilegeChecker;
    private readonly IEnvironmentProvider _environment;
    private readonly IVolumeProvider _volumeProvider;
    private readonly IVssIntegrationService? _vssService;

    public WindowsSystemStateProvider(
        IFileSystem? fileSystem = null,
        IRegistryService? registryService = null,
        IProcessRunner? processRunner = null,
        IPrivilegeChecker? privilegeChecker = null,
        IEnvironmentProvider? environmentProvider = null,
        IVolumeProvider? volumeProvider = null,
        IVssIntegrationService? vssService = null)
        : this(
            OperatingSystem.IsWindows() ? new LiveWindowsSystemStateBackend() : null,
            fileSystem ?? new WindowsFileSystem(),
            registryService ?? new WindowsRegistryService(),
            processRunner ?? new WindowsProcessRunner(),
            privilegeChecker ?? new WindowsPrivilegeChecker(),
            environmentProvider ?? new WindowsEnvironmentProvider(),
            volumeProvider ?? new WindowsVolumeProvider(),
            vssService)
    {
    }

    internal WindowsSystemStateProvider(
        ISystemStateNativeBackend? backend,
        IFileSystem fileSystem,
        IRegistryService registryService,
        IProcessRunner processRunner,
        IPrivilegeChecker privilegeChecker,
        IEnvironmentProvider environmentProvider,
        IVolumeProvider volumeProvider,
        IVssIntegrationService? vssService = null)
    {
        _backend = backend;
        _fileSystem = fileSystem ?? throw new ArgumentNullException(nameof(fileSystem));
        _registryService = registryService ?? throw new ArgumentNullException(nameof(registryService));
        _processRunner = processRunner ?? throw new ArgumentNullException(nameof(processRunner));
        _privilegeChecker = privilegeChecker ?? throw new ArgumentNullException(nameof(privilegeChecker));
        _environment = environmentProvider ?? throw new ArgumentNullException(nameof(environmentProvider));
        _volumeProvider = volumeProvider ?? throw new ArgumentNullException(nameof(volumeProvider));
        _vssService = vssService;
    }

    /// <summary>
    /// Defense-in-depth SSD wear warning acknowledgement gate for <see cref="RunFreeSpaceWipeAsync(string, CancellationToken)"/>.
    /// Defaults to <see langword="false"/> so unacknowledged <c>cipher /w</c> calls are hard-blocked with zero process execution.
    /// </summary>
    public bool CipherWSsdWearWarningAcknowledged { get; set; }

    [GeneratedRegex(@"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\s*\(([^)]+)\)\s*(\*)?", RegexOptions.CultureInvariant)]
    private static partial Regex PowerPlanLineRegex();

    [GeneratedRegex(@"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})", RegexOptions.CultureInvariant)]
    private static partial Regex StandaloneGuidRegex();

    [GeneratedRegex(@"AzureAdJoined\s*:\s*YES", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex EntraIdJoinedRegex();

    public Task<IReadOnlyList<ServiceStateInfo>> ListServicesAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var services = RequireBackend()
            .ListServices()
            .Select(static s => s with { IsProtected = s.IsProtected || IsProtectedService(s.ServiceName) })
            .OrderBy(static s => s.ServiceName, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        return Task.FromResult<IReadOnlyList<ServiceStateInfo>>(services);
    }

    public Task<ServiceStateInfo?> GetServiceAsync(string serviceName, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);
        cancellationToken.ThrowIfCancellationRequested();
        var service = RequireBackend().GetService(serviceName);
        if (service is not null)
        {
            service = service with { IsProtected = service.IsProtected || IsProtectedService(service.ServiceName) };
        }

        return Task.FromResult(service);
    }

    public Task SetServiceStartupTypeAsync(
        string serviceName,
        ServiceStartupType startupType,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);
        cancellationToken.ThrowIfCancellationRequested();
        _privilegeChecker.EnsureElevated("SetServiceStartupType");

        var backend = RequireBackend();
        var existing = backend.GetService(serviceName)
            ?? throw new KeyNotFoundException($"Windows service '{serviceName}' not found.");

        if ((existing.IsProtected || IsProtectedService(serviceName)) && startupType == ServiceStartupType.Disabled)
        {
            throw new InvalidOperationException($"Cannot disable protected Windows OS service '{serviceName}'.");
        }

        backend.SetServiceStartupType(serviceName, startupType);
        return Task.CompletedTask;
    }

    public Task StopServiceAsync(string serviceName, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);
        cancellationToken.ThrowIfCancellationRequested();
        _privilegeChecker.EnsureElevated("StopService");

        var backend = RequireBackend();
        var existing = backend.GetService(serviceName);
        if (existing is null)
        {
            return Task.CompletedTask;
        }

        if (existing.IsProtected || IsProtectedService(serviceName))
        {
            throw new InvalidOperationException($"Cannot stop protected Windows OS service '{serviceName}'.");
        }

        backend.StopService(serviceName);
        return Task.CompletedTask;
    }

    public Task StartServiceAsync(string serviceName, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);
        cancellationToken.ThrowIfCancellationRequested();
        _privilegeChecker.EnsureElevated("StartService");

        var backend = RequireBackend();
        if (backend.GetService(serviceName) is not null)
        {
            backend.StartService(serviceName);
        }

        return Task.CompletedTask;
    }

    public Task DeleteServiceAsync(string serviceName, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);
        cancellationToken.ThrowIfCancellationRequested();
        _privilegeChecker.EnsureElevated("DeleteService");

        var backend = RequireBackend();
        var existing = backend.GetService(serviceName);
        if (existing is null)
        {
            return Task.CompletedTask;
        }

        if (existing.IsProtected || IsProtectedService(serviceName))
        {
            throw new InvalidOperationException($"Cannot delete protected Windows OS service '{serviceName}'.");
        }

        backend.DeleteService(serviceName);
        return Task.CompletedTask;
    }

    public Task<int> StopProcessesByNameAsync(
        IReadOnlyList<string> processNames,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(processNames);
        cancellationToken.ThrowIfCancellationRequested();

        var sanitized = processNames
            .Where(static n => !string.IsNullOrWhiteSpace(n))
            .Select(static n => n.Trim().EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                ? n.Trim()[..^4]
                : n.Trim())
            .Where(static n => !string.IsNullOrEmpty(n))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        if (sanitized.Length == 0)
        {
            return Task.FromResult(0);
        }

        return Task.FromResult(RequireBackend().StopProcessesByName(sanitized));
    }

    public async Task<IReadOnlyList<PowerPlanInfo>> ListPowerPlansAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var result = await _processRunner.RunAsync(
            new ProcessRequest(GetSystem32ToolPath("powercfg.exe"), ["/list"], timeout: TimeSpan.FromSeconds(30)),
            cancellationToken).ConfigureAwait(false);

        if (result.ExitCode != 0)
        {
            throw new InvalidOperationException($"powercfg /list failed (exit code {result.ExitCode}): {result.StandardError}");
        }

        return ParsePowerPlans(result.StandardOutput);
    }

    public async Task<string> ExportPowerPlanAsync(
        string schemeGuid,
        string destinationFilePath,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var validGuid = WindowsInputValidators.ValidateGuid(schemeGuid, nameof(schemeGuid));
        var normalizedDest = WindowsPathNormalizer.Normalize(destinationFilePath);

        var parent = WindowsPathNormalizer.GetParent(normalizedDest);
        if (parent is not null && !_fileSystem.DirectoryExists(parent))
        {
            _fileSystem.CreateDirectory(parent);
        }

        var result = await _processRunner.RunAsync(
            new ProcessRequest(GetSystem32ToolPath("powercfg.exe"), ["/export", normalizedDest, validGuid], timeout: TimeSpan.FromSeconds(30)),
            cancellationToken).ConfigureAwait(false);

        if (result.ExitCode != 0)
        {
            throw new InvalidOperationException($"powercfg /export failed for '{validGuid}' (exit code {result.ExitCode}): {result.StandardError}");
        }

        return normalizedDest;
    }

    public async Task<string> ImportAndActivatePowerPlanAsync(
        string sourceFilePath,
        bool setActive = true,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var normalizedSrc = WindowsPathNormalizer.Normalize(sourceFilePath);
        if (!_fileSystem.FileExists(normalizedSrc))
        {
            throw new FileNotFoundException($"Power plan export file not found: '{normalizedSrc}'.", normalizedSrc);
        }

        _privilegeChecker.EnsureElevated("ImportAndActivatePowerPlan");

        var importRes = await _processRunner.RunAsync(
            new ProcessRequest(GetSystem32ToolPath("powercfg.exe"), ["/import", normalizedSrc], timeout: TimeSpan.FromSeconds(30), requireElevation: true),
            cancellationToken).ConfigureAwait(false);

        if (importRes.ExitCode != 0)
        {
            throw new InvalidOperationException($"powercfg /import failed (exit code {importRes.ExitCode}): {importRes.StandardError}");
        }

        var match = StandaloneGuidRegex().Match(importRes.StandardOutput);
        if (!match.Success)
        {
            throw new InvalidDataException($"Unable to extract imported power scheme GUID from powercfg output: '{importRes.StandardOutput}'.");
        }

        var importedGuid = match.Groups[1].Value.ToLowerInvariant();
        if (setActive)
        {
            var actRes = await _processRunner.RunAsync(
                new ProcessRequest(GetSystem32ToolPath("powercfg.exe"), ["/setactive", importedGuid], timeout: TimeSpan.FromSeconds(30), requireElevation: true),
                cancellationToken).ConfigureAwait(false);
            if (actRes.ExitCode != 0)
            {
                throw new InvalidOperationException($"powercfg /setactive failed for '{importedGuid}' (exit code {actRes.ExitCode}): {actRes.StandardError}");
            }
        }

        return importedGuid;
    }

    public async Task<IReadOnlyList<ScheduledTaskInfo>> ListScheduledTasksAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var result = await _processRunner.RunAsync(
            new ProcessRequest(GetSystem32ToolPath("schtasks.exe"), ["/Query", "/FO", "CSV", "/V"], timeout: TimeSpan.FromSeconds(45)),
            cancellationToken).ConfigureAwait(false);

        if (result.ExitCode != 0)
        {
            return [];
        }

        return ParseScheduledTasksCsv(result.StandardOutput);
    }

    public async Task DeleteScheduledTaskAsync(string taskPath, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var validPath = WindowsInputValidators.ValidateScheduledTaskPath(taskPath);
        _privilegeChecker.EnsureElevated("DeleteScheduledTask");

        var result = await _processRunner.RunAsync(
            new ProcessRequest(GetSystem32ToolPath("schtasks.exe"), ["/Delete", "/TN", validPath, "/F"], timeout: TimeSpan.FromSeconds(30), requireElevation: true),
            cancellationToken).ConfigureAwait(false);

        if (result.ExitCode != 0 && !result.StandardError.Contains("cannot find", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"schtasks /Delete failed for '{validPath}' (exit code {result.ExitCode}): {result.StandardError}");
        }
    }

    public async Task ImportScheduledTaskAsync(ScheduledTaskInfo task, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(task);
        cancellationToken.ThrowIfCancellationRequested();
        var validPath = WindowsInputValidators.ValidateScheduledTaskPath(task.TaskPath);
        if (string.IsNullOrWhiteSpace(task.XmlDefinition))
        {
            throw new ArgumentException("ScheduledTaskInfo.XmlDefinition is required for task import.", nameof(task));
        }

        ValidateTaskXmlSafety(task.XmlDefinition);
        _privilegeChecker.EnsureElevated("ImportScheduledTask");

        var tempXml = WindowsPathNormalizer.Combine(_environment.LocalAppDataPath, $@"Temp\winshift-task-{Guid.NewGuid():N}.xml");
        try
        {
            await _fileSystem.WriteAllTextAsync(tempXml, task.XmlDefinition, cancellationToken).ConfigureAwait(false);
            var result = await _processRunner.RunAsync(
                new ProcessRequest(GetSystem32ToolPath("schtasks.exe"), ["/Create", "/TN", validPath, "/XML", tempXml, "/F"], timeout: TimeSpan.FromSeconds(30), requireElevation: true),
                cancellationToken).ConfigureAwait(false);

            if (result.ExitCode != 0)
            {
                throw new InvalidOperationException($"schtasks /Create failed for '{validPath}' (exit code {result.ExitCode}): {result.StandardError}");
            }
        }
        finally
        {
            if (_fileSystem.FileExists(tempXml))
            {
                _fileSystem.DeleteFile(tempXml);
            }
        }
    }

    public Task<IReadOnlyList<StartupEntryInfo>> ListStartupEntriesAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var entries = new List<StartupEntryInfo>();

        AddRegistryStartupEntries(entries, RegistryHive.Hklm, RegistryViewMode.Registry64, "hklm-run", "HKLM\\Run");
        AddRegistryStartupEntries(entries, RegistryHive.Hklm, RegistryViewMode.Registry32, "hklm32-run", "HKLM32\\Run");
        AddRegistryStartupEntries(entries, RegistryHive.Hkcu, RegistryViewMode.Default, "hkcu-run", "HKCU\\Run");

        AddStartupFolderEntries(entries, $@"{_environment.AppDataPath}\Microsoft\Windows\Start Menu\Programs\Startup", "UserStartupFolder");
        AddStartupFolderEntries(entries, $@"{_environment.ProgramDataPath}\Microsoft\Windows\Start Menu\Programs\Startup", "CommonStartupFolder");

        return Task.FromResult<IReadOnlyList<StartupEntryInfo>>(entries);
    }

    public Task RemoveStartupEntryAsync(string startupEntryId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(startupEntryId);
        cancellationToken.ThrowIfCancellationRequested();

        if (startupEntryId.StartsWith("hklm-run:", StringComparison.OrdinalIgnoreCase))
        {
            _privilegeChecker.EnsureElevated("RemoveStartupEntry");
            _ = _registryService.DeleteValue(RegistryHive.Hklm, RunRegistrySubKey, startupEntryId["hklm-run:".Length..], RegistryViewMode.Registry64);
        }
        else if (startupEntryId.StartsWith("hklm32-run:", StringComparison.OrdinalIgnoreCase))
        {
            _privilegeChecker.EnsureElevated("RemoveStartupEntry");
            _ = _registryService.DeleteValue(RegistryHive.Hklm, RunRegistrySubKey, startupEntryId["hklm32-run:".Length..], RegistryViewMode.Registry32);
        }
        else if (startupEntryId.StartsWith("hkcu-run:", StringComparison.OrdinalIgnoreCase))
        {
            _ = _registryService.DeleteValue(RegistryHive.Hkcu, RunRegistrySubKey, startupEntryId["hkcu-run:".Length..], RegistryViewMode.Default);
        }
        else if (startupEntryId.StartsWith("startup-file:", StringComparison.OrdinalIgnoreCase))
        {
            var filePath = startupEntryId["startup-file:".Length..];
            if (_fileSystem.FileExists(filePath))
            {
                _fileSystem.DeleteFile(filePath);
            }
        }
        else
        {
            throw new ArgumentException($"Unsupported startup entry identifier format: '{startupEntryId}'.", nameof(startupEntryId));
        }

        return Task.CompletedTask;
    }

    public async Task<string> ExportDismDefaultAssociationsXmlAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _privilegeChecker.EnsureElevated("ExportDismDefaultAssociationsXml");

        var tempXml = WindowsPathNormalizer.Combine(_environment.LocalAppDataPath, $@"Temp\winshift-assoc-export-{Guid.NewGuid():N}.xml");
        try
        {
            var result = await _processRunner.RunAsync(
                new ProcessRequest(
                    GetSystem32ToolPath("dism.exe"),
                    ["/Online", $"/Export-DefaultAppAssociations:{tempXml}"],
                    timeout: TimeSpan.FromMinutes(2),
                    requireElevation: true),
                cancellationToken).ConfigureAwait(false);

            if (result.ExitCode != 0 || !_fileSystem.FileExists(tempXml))
            {
                throw new InvalidOperationException($"DISM /Export-DefaultAppAssociations failed (exit code {result.ExitCode}): {result.StandardError}");
            }

            var xml = await _fileSystem.ReadAllTextAsync(tempXml, cancellationToken).ConfigureAwait(false);
            WindowsInputValidators.ValidateDefaultAssociationsXml(xml);
            return xml;
        }
        finally
        {
            if (_fileSystem.FileExists(tempXml))
            {
                _fileSystem.DeleteFile(tempXml);
            }
        }
    }

    public async Task ImportDismDefaultAssociationsXmlAsync(string xmlContent, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        WindowsInputValidators.ValidateDefaultAssociationsXml(xmlContent);
        _privilegeChecker.EnsureElevated("ImportDismDefaultAssociationsXml");

        var tempXml = WindowsPathNormalizer.Combine(_environment.LocalAppDataPath, $@"Temp\winshift-assoc-import-{Guid.NewGuid():N}.xml");
        try
        {
            await _fileSystem.WriteAllTextAsync(tempXml, xmlContent, cancellationToken).ConfigureAwait(false);

            // DISM updates the OEM DefaultAppAssociations store cleanly without hitting Windows 11 UCPD.sys UserChoice driver locks.
            var result = await _processRunner.RunAsync(
                new ProcessRequest(
                    GetSystem32ToolPath("dism.exe"),
                    ["/Online", $"/Import-DefaultAppAssociations:{tempXml}"],
                    timeout: TimeSpan.FromMinutes(2),
                    requireElevation: true),
                cancellationToken).ConfigureAwait(false);

            if (result.ExitCode != 0)
            {
                throw new InvalidOperationException($"DISM /Import-DefaultAppAssociations failed (exit code {result.ExitCode}): {result.StandardError}");
            }
        }
        finally
        {
            if (_fileSystem.FileExists(tempXml))
            {
                _fileSystem.DeleteFile(tempXml);
            }
        }
    }

    public Task<int> PurgeCredentialManagerAndVaultAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(RequireBackend().DeleteAllCredentialsAndVaultItems());
    }

    public Task<int> CountStoredCredentialsAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(RequireBackend().EnumerateCredentials().Count);
    }

    public Task<IReadOnlyList<StoredCredentialInfo>> ListStoredCredentialsAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var list = RequireBackend()
            .EnumerateCredentials()
            .Select(static c => new StoredCredentialInfo(c.TargetName, MapCredentialTypeName(c.Type), c.UserName))
            .ToArray();
        return Task.FromResult<IReadOnlyList<StoredCredentialInfo>>(list);
    }

    public Task<int> PurgeOpenSshAgentKeysAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var subKeys = _registryService.EnumerateSubKeys(RegistryHive.Hkcu, OpenSshAgentKeysSubKey);
        var values = _registryService.EnumerateValues(RegistryHive.Hkcu, OpenSshAgentKeysSubKey);
        var deleted = _registryService.DeleteSubKeyTree(RegistryHive.Hkcu, OpenSshAgentKeysSubKey);
        if (!deleted)
        {
            return Task.FromResult(0);
        }

        return Task.FromResult(Math.Max(Math.Max(subKeys.Count, values.Count), 1));
    }

    public async Task<int> PurgeWifiProfilesAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var profiles = await ListWifiProfilesAsync(cancellationToken).ConfigureAwait(false);
        if (profiles.Count == 0)
        {
            return 0;
        }

        _privilegeChecker.EnsureElevated("PurgeWifiProfiles");
        var res = await _processRunner.RunAsync(
            new ProcessRequest(GetSystem32ToolPath("netsh.exe"), ["wlan", "delete", "profile", "name=*"], timeout: TimeSpan.FromSeconds(30), requireElevation: true),
            cancellationToken).ConfigureAwait(false);

        if (res.ExitCode != 0)
        {
            throw new InvalidOperationException($"netsh wlan delete profile failed (exit code {res.ExitCode}): {res.StandardError}");
        }

        return profiles.Count;
    }

    public async Task<IReadOnlyList<string>> ListWifiProfilesAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var res = await _processRunner.RunAsync(
            new ProcessRequest(GetSystem32ToolPath("netsh.exe"), ["wlan", "show", "profiles"], timeout: TimeSpan.FromSeconds(30)),
            cancellationToken).ConfigureAwait(false);

        if (res.ExitCode != 0 || string.IsNullOrWhiteSpace(res.StandardOutput))
        {
            return [];
        }

        return ParseWifiProfiles(res.StandardOutput);
    }

    public Task<int> PurgeBluetoothPairingsAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _privilegeChecker.EnsureElevated("PurgeBluetoothPairings");

        var backend = RequireBackend();
        var removed = 0;
        foreach (var device in backend.EnumerateBluetoothDevices())
        {
            if (backend.RemoveBluetoothDevice(device.Address))
            {
                removed++;
            }
        }

        var regRemoved = 0;
        try
        {
            if (_registryService.DeleteSubKeyTree(RegistryHive.Hklm, BluetoothDevicesSubKey))
            {
                regRemoved++;
            }
        }
        catch (UnauthorizedAccessException)
        {
            // BTHPORT\Parameters\Devices may be restricted depending on driver ACLs; continue safely.
        }

        try
        {
            if (_registryService.DeleteSubKeyTree(RegistryHive.Hklm, BluetoothKeysSubKey))
            {
                regRemoved++;
            }
        }
        catch (UnauthorizedAccessException)
        {
            // BTHPORT\Parameters\Keys is SYSTEM-owned (ERROR_ACCESS_DENIED for regular admins); degrade gracefully.
        }

        return Task.FromResult(Math.Max(removed, regRemoved));
    }

    public Task<IReadOnlyList<string>> ListBluetoothPairingsAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var device in RequireBackend().EnumerateBluetoothDevices())
        {
            if (!string.IsNullOrWhiteSpace(device.Name))
            {
                names.Add(device.Name);
            }
        }

        try
        {
            foreach (var subKey in _registryService.EnumerateSubKeys(RegistryHive.Hklm, BluetoothDevicesSubKey))
            {
                var friendly = _registryService.GetValue(RegistryHive.Hklm, $@"{BluetoothDevicesSubKey}\{subKey}", "Name")?.StringValue;
                names.Add(!string.IsNullOrWhiteSpace(friendly) ? friendly : subKey);
            }
        }
        catch (UnauthorizedAccessException)
        {
            // Graceful handling of SYSTEM-restricted BTHPORT registry nodes.
        }

        return Task.FromResult<IReadOnlyList<string>>(names.OrderBy(static n => n, StringComparer.OrdinalIgnoreCase).ToArray());
    }

    public Task<IReadOnlyList<EventLogChannelInfo>> ListEventLogsAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(RequireBackend().ListEventLogs());
    }

    public Task<EventLogClearResult> ClearEventLogsAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _privilegeChecker.EnsureElevated("ClearEventLogs");

        var backend = RequireBackend();
        var channels = backend.ListEventLogs();
        var cleared = 0;
        var skipped = new List<string>();
        var warnings = new List<string>();

        foreach (var channel in channels)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (channel.IsProtected)
            {
                skipped.Add(channel.ChannelName);
                warnings.Add($"Protected or analytical ETW channel '{channel.ChannelName}' skipped without aborting.");
                continue;
            }

            var validChannel = WindowsInputValidators.ValidateEventLogChannel(channel.ChannelName);
            var (ok, accessDenied, warning) = backend.ClearEventLogChannel(validChannel);
            if (ok)
            {
                cleared++;
            }
            else
            {
                skipped.Add(validChannel);
                warnings.Add(accessDenied
                    ? $"Protected ETW channel '{validChannel}' returned ERROR_ACCESS_DENIED; skipped without aborting."
                    : $"Channel '{validChannel}' could not be cleared: {warning ?? "unknown error"}.");
            }
        }

        return Task.FromResult(new EventLogClearResult(cleared, skipped, warnings));
    }

    public async Task ResetWindowsSearchIndexAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _privilegeChecker.EnsureElevated("ResetWindowsSearchIndex");

        var wsearch = await GetServiceAsync("WSearch", cancellationToken).ConfigureAwait(false);
        var wasRunning = wsearch?.IsRunning == true;
        if (wasRunning)
        {
            await StopServiceAsync("WSearch", cancellationToken).ConfigureAwait(false);
        }

        try
        {
            var searchDir = $@"{_environment.ProgramDataPath}\Microsoft\Search\Data\Applications\Windows";
            if (_fileSystem.DirectoryExists(searchDir))
            {
                var deletedPaths = new HashSet<string>(WindowsPathNormalizer.PathComparer);
                foreach (var pattern in SearchIndexFilePatterns)
                {
                    foreach (var file in _fileSystem.EnumerateFiles(searchDir, pattern, recursive: false))
                    {
                        if (deletedPaths.Add(file))
                        {
                            _fileSystem.DeleteFile(file);
                        }
                    }
                }
            }
        }
        finally
        {
            if (wasRunning)
            {
                await StartServiceAsync("WSearch", CancellationToken.None).ConfigureAwait(false);
            }
        }
    }

    public async Task ClearDeliveryOptimizationCacheAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _privilegeChecker.EnsureElevated("ClearDeliveryOptimizationCache");

        var doSvc = await GetServiceAsync("DoSvc", cancellationToken).ConfigureAwait(false);
        var wasRunning = doSvc?.IsRunning == true;
        if (wasRunning)
        {
            await StopServiceAsync("DoSvc", cancellationToken).ConfigureAwait(false);
        }

        try
        {
            ClearDirectoryContentsBestEffort($@"{_environment.SystemRootPath}\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache");
            ClearDirectoryContentsBestEffort($@"{_environment.SystemRootPath}\SoftwareDistribution\DeliveryOptimization\Cache");
        }
        finally
        {
            if (wasRunning)
            {
                await StartServiceAsync("DoSvc", CancellationToken.None).ConfigureAwait(false);
            }
        }
    }

    public Task ClearSystemTempPrefetchAndWerAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ClearDirectoryContentsBestEffort($@"{_environment.SystemRootPath}\Temp");
        ClearDirectoryContentsBestEffort($@"{_environment.SystemRootPath}\Prefetch");
        ClearDirectoryContentsBestEffort($@"{_environment.ProgramDataPath}\Microsoft\Windows\WER");
        ClearDirectoryContentsBestEffort($@"{_environment.SystemRootPath}\Minidump");

        var memoryDump = $@"{_environment.SystemRootPath}\MEMORY.DMP";
        if (_fileSystem.FileExists(memoryDump))
        {
            try
            {
                _fileSystem.DeleteFile(memoryDump);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Skip locked crash dump without aborting remaining artifact cleanup.
            }
        }

        return Task.CompletedTask;
    }

    public Task<ProcessResult> RunFreeSpaceWipeAsync(string driveLetter, CancellationToken cancellationToken = default) =>
        RunFreeSpaceWipeAsync(driveLetter, CipherWSsdWearWarningAcknowledged, cancellationToken);

    public Task<ProcessResult> RunFreeSpaceWipeAsync(
        string driveLetter,
        bool acknowledgeSsdWearWarning,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var letter = WindowsPathNormalizer.NormalizeDriveLetter(driveLetter);

        if (!acknowledgeSsdWearWarning)
        {
            throw new WinShiftException(
                "Free-space wipe via 'cipher /w' causes heavy write amplification and SSD wear. Explicit acknowledgement of the SSD wear warning is required before execution.",
                WinShiftExitCode.ConfirmationRequired,
                "SSD_WEAR_WARNING_ACK_REQUIRED");
        }

        _privilegeChecker.EnsureElevated("RunFreeSpaceWipe");

        return _processRunner.RunAsync(
            new ProcessRequest(
                GetSystem32ToolPath("cipher.exe"),
                [$"/w:{letter}:\\"],
                timeout: TimeSpan.FromHours(6),
                requireElevation: true),
            cancellationToken);
    }

    public async Task<SystemHostInfo> GetSystemHostInfoAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var buildNumber = _registryService.GetValue(RegistryHive.Hklm, CurrentVersionSubKey, "CurrentBuildNumber")?.StringValue ?? "0";
        var ubr = _registryService.GetValue(RegistryHive.Hklm, CurrentVersionSubKey, "UBR")?.NumericValue;
        var osBuild = ubr.HasValue
            ? string.Format(CultureInfo.InvariantCulture, "{0}.{1}", buildNumber, ubr.Value)
            : buildNumber;

        var bitLocker = await _volumeProvider.GetBitLockerStatusAsync(_environment.SystemDrive, cancellationToken).ConfigureAwait(false);

        var shadowCount = 0;
        if (_vssService is not null)
        {
            shadowCount = await _vssService.CountLocalShadowCopiesAsync(_environment.SystemDrive, cancellationToken).ConfigureAwait(false);
        }

        var isEntraIdJoined = false;
        try
        {
            var dsreg = await _processRunner.RunAsync(
                new ProcessRequest(GetSystem32ToolPath("dsregcmd.exe"), ["/status"], timeout: TimeSpan.FromSeconds(20)),
                cancellationToken).ConfigureAwait(false);
            if (dsreg.ExitCode == 0 && EntraIdJoinedRegex().IsMatch(dsreg.StandardOutput))
            {
                isEntraIdJoined = true;
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or PlatformNotSupportedException)
        {
            isEntraIdJoined = false;
        }

        return new SystemHostInfo(
            _environment.MachineName,
            _environment.OsVersion,
            osBuild,
            bitLocker.IsEncrypted,
            shadowCount,
            isEntraIdJoined);
    }

    internal static bool IsProtectedService(string serviceName) => ProtectedWindowsServices.Contains(serviceName);

    internal static uint MapStartupTypeToWin32(ServiceStartupType startupType) => startupType switch
    {
        ServiceStartupType.Boot => Win32Constants.SERVICE_BOOT_START,
        ServiceStartupType.System => Win32Constants.SERVICE_SYSTEM_START,
        ServiceStartupType.Automatic or ServiceStartupType.AutomaticDelayed => Win32Constants.SERVICE_AUTO_START,
        ServiceStartupType.Manual => Win32Constants.SERVICE_DEMAND_START,
        ServiceStartupType.Disabled => Win32Constants.SERVICE_DISABLED,
        _ => throw new ArgumentOutOfRangeException(nameof(startupType), startupType, "Unsupported startup type.")
    };

    internal static ServiceStartupType MapWin32ToStartupType(uint dwStartType, bool isDelayedAutoStart) => dwStartType switch
    {
        Win32Constants.SERVICE_BOOT_START => ServiceStartupType.Boot,
        Win32Constants.SERVICE_SYSTEM_START => ServiceStartupType.System,
        Win32Constants.SERVICE_AUTO_START => isDelayedAutoStart ? ServiceStartupType.AutomaticDelayed : ServiceStartupType.Automatic,
        Win32Constants.SERVICE_DISABLED => ServiceStartupType.Disabled,
        _ => ServiceStartupType.Manual
    };

    internal static IReadOnlyList<PowerPlanInfo> ParsePowerPlans(string output)
    {
        var plans = new List<PowerPlanInfo>();
        foreach (var line in output.Split(LineSeparators, StringSplitOptions.RemoveEmptyEntries))
        {
            var match = PowerPlanLineRegex().Match(line);
            if (!match.Success)
            {
                continue;
            }

            var guid = match.Groups[1].Value.ToLowerInvariant();
            var name = match.Groups[2].Value.Trim();
            var isActive = match.Groups[3].Success;
            plans.Add(new PowerPlanInfo(guid, name, isActive));
        }

        return plans;
    }

    internal static IReadOnlyList<string> ParseWifiProfiles(string output)
    {
        var profiles = new List<string>();
        var pastSeparator = false;
        foreach (var rawLine in output.Split(LineSeparators, StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (line.StartsWith("---", StringComparison.Ordinal))
            {
                pastSeparator = true;
                continue;
            }

            if (!pastSeparator)
            {
                continue;
            }

            var colonIdx = line.IndexOf(':', StringComparison.Ordinal);
            if (colonIdx <= 0 || colonIdx >= line.Length - 1)
            {
                continue;
            }

            var profileName = line[(colonIdx + 1)..].Trim();
            if (!string.IsNullOrEmpty(profileName))
            {
                profiles.Add(profileName);
            }
        }

        return profiles.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    internal static IReadOnlyList<ScheduledTaskInfo> ParseScheduledTasksCsv(string csv)
    {
        if (string.IsNullOrWhiteSpace(csv))
        {
            return [];
        }

        var tasks = new List<ScheduledTaskInfo>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var lines = csv.Split(LineSeparators, StringSplitOptions.RemoveEmptyEntries);
        if (lines.Length <= 1)
        {
            return [];
        }

        var headers = ParseCsvRow(lines[0]);
        var idxTaskName = FindHeaderIndex(headers, "TaskName");
        var idxAuthor = FindHeaderIndex(headers, "Author");
        var idxRunAs = FindHeaderIndex(headers, "Run As User");
        var idxState = FindHeaderIndex(headers, "Scheduled Task State");
        if (idxTaskName < 0)
        {
            idxTaskName = 1;
        }

        for (var i = 1; i < lines.Length; i++)
        {
            var cols = ParseCsvRow(lines[i]);
            if (cols.Count <= idxTaskName)
            {
                continue;
            }

            var taskPath = cols[idxTaskName].Trim();
            if (!taskPath.StartsWith('\\') || !seen.Add(taskPath))
            {
                continue;
            }

            var lastSlash = taskPath.LastIndexOf('\\');
            var name = lastSlash >= 0 ? taskPath[(lastSlash + 1)..] : taskPath;
            var author = idxAuthor >= 0 && idxAuthor < cols.Count ? cols[idxAuthor].Trim() : null;
            var userId = idxRunAs >= 0 && idxRunAs < cols.Count ? cols[idxRunAs].Trim() : null;
            var state = idxState >= 0 && idxState < cols.Count ? cols[idxState].Trim() : "Enabled";
            var isEnabled = !string.Equals(state, "Disabled", StringComparison.OrdinalIgnoreCase);

            tasks.Add(new ScheduledTaskInfo(taskPath, name, author, userId, isEnabled));
        }

        return tasks;
    }

    private static string MapCredentialTypeName(uint credType) => credType switch
    {
        Win32Constants.CRED_TYPE_GENERIC => "Generic",
        Win32Constants.CRED_TYPE_DOMAIN_PASSWORD => "DomainPassword",
        Win32Constants.CRED_TYPE_DOMAIN_CERTIFICATE => "DomainCertificate",
        Win32Constants.CRED_TYPE_DOMAIN_VISIBLE_PASSWORD => "DomainVisiblePassword",
        Win32Constants.CRED_TYPE_GENERIC_CERTIFICATE => "GenericCertificate",
        Win32Constants.CRED_TYPE_DOMAIN_EXTENDED => "DomainExtended",
        _ => string.Format(CultureInfo.InvariantCulture, "Type{0}", credType)
    };

    private void AddRegistryStartupEntries(
        List<StartupEntryInfo> destination,
        RegistryHive hive,
        RegistryViewMode view,
        string idPrefix,
        string sourceLabel)
    {
        foreach (var value in _registryService.EnumerateValues(hive, RunRegistrySubKey, view))
        {
            if (string.IsNullOrWhiteSpace(value.Name))
            {
                continue;
            }

            var cmd = value.StringValue ?? string.Empty;
            destination.Add(new StartupEntryInfo($"{idPrefix}:{value.Name}", sourceLabel, value.Name, cmd, IsEnabled: true));
        }
    }

    private void AddStartupFolderEntries(List<StartupEntryInfo> destination, string folderPath, string sourceLabel)
    {
        if (!_fileSystem.DirectoryExists(folderPath))
        {
            return;
        }

        foreach (var file in _fileSystem.EnumerateFiles(folderPath, "*", recursive: false))
        {
            var fileName = WindowsPathNormalizer.GetFileName(file);
            if (string.Equals(fileName, "desktop.ini", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            destination.Add(new StartupEntryInfo($"startup-file:{file}", sourceLabel, fileName, file, IsEnabled: true));
        }
    }

    private void ClearDirectoryContentsBestEffort(string directoryPath)
    {
        if (!_fileSystem.DirectoryExists(directoryPath))
        {
            return;
        }

        foreach (var file in _fileSystem.EnumerateFiles(directoryPath, "*", recursive: false))
        {
            try
            {
                _fileSystem.DeleteFile(file);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Skip locked in-use temp/cache files without aborting cleanup.
            }
        }

        foreach (var dir in _fileSystem.EnumerateDirectories(directoryPath, "*", recursive: false))
        {
            try
            {
                _fileSystem.DeleteDirectory(dir, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Skip locked subdirectories without aborting cleanup.
            }
        }
    }

    private static void ValidateTaskXmlSafety(string xml)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersFromEntities = 1024
        };

        try
        {
            using var sr = new StringReader(xml);
            using var reader = XmlReader.Create(sr, settings);
            while (reader.Read())
            {
            }
        }
        catch (XmlException ex)
        {
            throw new InvalidDataException($"Invalid or unsafe Scheduled Task XML: {ex.Message}", ex);
        }
    }

    private static List<string> ParseCsvRow(string line)
    {
        var cols = new List<string>();
        var current = new StringBuilder();
        var inQuotes = false;

        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (c == '"')
            {
                if (inQuotes && i + 1 < line.Length && line[i + 1] == '"')
                {
                    current.Append('"');
                    i++;
                }
                else
                {
                    inQuotes = !inQuotes;
                }
            }
            else if (c == ',' && !inQuotes)
            {
                cols.Add(current.ToString());
                current.Clear();
            }
            else
            {
                current.Append(c);
            }
        }

        cols.Add(current.ToString());
        return cols;
    }

    private static int FindHeaderIndex(List<string> headers, string expected)
    {
        for (var i = 0; i < headers.Count; i++)
        {
            if (string.Equals(headers[i].Trim(), expected, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    private string GetSystem32ToolPath(string exeName) => $@"{_environment.SystemRootPath}\System32\{exeName}";

    private ISystemStateNativeBackend RequireBackend() =>
        _backend ?? throw new PlatformNotSupportedException("WindowsSystemStateProvider requires Windows 10 or Windows 11.");
}
