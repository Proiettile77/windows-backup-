using System.Text;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;

namespace WinShift.Core.Platform.Sandbox;

public sealed class InMemorySystemStateProvider : ISystemStateProvider
{
    private const string SearchIndexDir = @"C:\ProgramData\Microsoft\Search\Data\Applications\Windows";
    private const string DeliveryOptCacheDir = @"C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache";
    private const string SystemTempDir = @"C:\Windows\Temp";
    private const string PrefetchDir = @"C:\Windows\Prefetch";
    private const string WerDir = @"C:\ProgramData\Microsoft\Windows\WER";
    private const string MinidumpDir = @"C:\Windows\Minidump";
    private const string MemoryDumpFile = @"C:\Windows\MEMORY.DMP";
    private const string OpenSshAgentKeysSubKey = @"Software\OpenSSH\Agent\Keys";
    private const string BluetoothKeysSubKey = @"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Keys";
    private const string BluetoothDevicesSubKey = @"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices";

    private readonly object _sync;
    private readonly IFileSystem _fileSystem;
    private readonly IRegistryService _registryService;
    private readonly IClock _clock;
    private readonly PersistedSystemState _state;
    private readonly Action? _onMutated;

    public InMemorySystemStateProvider(
        IFileSystem fileSystem,
        IRegistryService registryService,
        IClock clock)
        : this(fileSystem, registryService, clock, PersistedSystemState.CreateDefault(), null, null)
    {
    }

    internal InMemorySystemStateProvider(
        IFileSystem fileSystem,
        IRegistryService registryService,
        IClock clock,
        PersistedSystemState state,
        Action? onMutated,
        object? stateSync = null)
    {
        _sync = stateSync ?? new object();
        _fileSystem = fileSystem ?? throw new ArgumentNullException(nameof(fileSystem));
        _registryService = registryService ?? throw new ArgumentNullException(nameof(registryService));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _state = state;
        _onMutated = onMutated;
    }

    public IReadOnlyList<string> StoppedProcesses
    {
        get
        {
            lock (_sync)
            {
                return _state.StoppedProcesses.ToArray();
            }
        }
    }

    public IReadOnlyList<(string DriveLetter, DateTimeOffset ExecutedAtUtc)> FreeSpaceWipeHistory
    {
        get
        {
            lock (_sync)
            {
                return _state.FreeSpaceWipeRuns
                    .Select(r => (r.DriveLetter, r.ExecutedAtUtc))
                    .ToArray();
            }
        }
    }

    public DateTimeOffset? SearchIndexResetAtUtc
    {
        get
        {
            lock (_sync)
            {
                return _state.SearchIndexResetAtUtc;
            }
        }
    }

    public DateTimeOffset? DeliveryOptClearedAtUtc
    {
        get
        {
            lock (_sync)
            {
                return _state.DeliveryOptClearedAtUtc;
            }
        }
    }

    public void SeedService(ServiceStateInfo service)
    {
        ArgumentNullException.ThrowIfNull(service);
        lock (_sync)
        {
            _state.Services.RemoveAll(s => string.Equals(s.ServiceName, service.ServiceName, StringComparison.OrdinalIgnoreCase));
            _state.Services.Add(service);
            _onMutated?.Invoke();
        }
    }

    public void SeedPowerPlan(PowerPlanInfo plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        lock (_sync)
        {
            _state.PowerPlans.RemoveAll(p => string.Equals(p.Guid, plan.Guid, StringComparison.OrdinalIgnoreCase));
            _state.PowerPlans.Add(plan);
            _onMutated?.Invoke();
        }
    }

    public void SeedScheduledTask(ScheduledTaskInfo task)
    {
        ArgumentNullException.ThrowIfNull(task);
        lock (_sync)
        {
            _state.ScheduledTasks.RemoveAll(t => string.Equals(t.TaskPath, task.TaskPath, StringComparison.OrdinalIgnoreCase));
            _state.ScheduledTasks.Add(task);
            _onMutated?.Invoke();
        }
    }

    public void SeedStartupEntry(StartupEntryInfo entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        lock (_sync)
        {
            _state.StartupEntries.RemoveAll(e => string.Equals(e.Id, entry.Id, StringComparison.OrdinalIgnoreCase));
            _state.StartupEntries.Add(entry);
            _onMutated?.Invoke();
        }
    }

    public void SeedCredential(StoredCredentialInfo credential)
    {
        ArgumentNullException.ThrowIfNull(credential);
        lock (_sync)
        {
            _state.Credentials.Add(credential);
            _onMutated?.Invoke();
        }
    }

    public void SeedWifiProfile(string ssid)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ssid);
        lock (_sync)
        {
            if (!_state.WifiProfiles.Contains(ssid, StringComparer.OrdinalIgnoreCase))
            {
                _state.WifiProfiles.Add(ssid);
                _onMutated?.Invoke();
            }
        }
    }

    public void SeedBluetoothDevice(string deviceName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(deviceName);
        lock (_sync)
        {
            if (!_state.BluetoothDevices.Contains(deviceName, StringComparer.OrdinalIgnoreCase))
            {
                _state.BluetoothDevices.Add(deviceName);
                _onMutated?.Invoke();
            }
        }
    }

    public void SeedOpenSshAgentKey(string keyFingerprint)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyFingerprint);
        lock (_sync)
        {
            if (!_state.OpenSshAgentKeys.Contains(keyFingerprint, StringComparer.OrdinalIgnoreCase))
            {
                _state.OpenSshAgentKeys.Add(keyFingerprint);
            }

            _onMutated?.Invoke();
        }

        _registryService.SetValue(
            RegistryHive.Hkcu,
            $@"{OpenSshAgentKeysSubKey}\{keyFingerprint}",
            new RegistryValueData("Blob", RegistryValueKind.Binary, BinaryValue: Encoding.UTF8.GetBytes("DPAPI_SIMULATED_KEY")));
    }

    public void SeedEventLogChannel(EventLogChannelInfo channel)
    {
        ArgumentNullException.ThrowIfNull(channel);
        lock (_sync)
        {
            _state.EventLogs.RemoveAll(c => string.Equals(c.ChannelName, channel.ChannelName, StringComparison.OrdinalIgnoreCase));
            _state.EventLogs.Add(channel);
            _onMutated?.Invoke();
        }
    }

    public Task<IReadOnlyList<ServiceStateInfo>> ListServicesAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            return Task.FromResult<IReadOnlyList<ServiceStateInfo>>(_state.Services.ToArray());
        }
    }

    public Task<ServiceStateInfo?> GetServiceAsync(string serviceName, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            return Task.FromResult(_state.Services.FirstOrDefault(s =>
                string.Equals(s.ServiceName, serviceName, StringComparison.OrdinalIgnoreCase)));
        }
    }

    public Task SetServiceStartupTypeAsync(
        string serviceName,
        ServiceStartupType startupType,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            var idx = _state.Services.FindIndex(s => string.Equals(s.ServiceName, serviceName, StringComparison.OrdinalIgnoreCase));
            if (idx < 0)
            {
                throw new KeyNotFoundException($"Windows service '{serviceName}' not found.");
            }

            if (_state.Services[idx].IsProtected && startupType == ServiceStartupType.Disabled)
            {
                throw new InvalidOperationException($"Cannot disable protected Windows OS service '{serviceName}'.");
            }

            _state.Services[idx] = _state.Services[idx] with { StartupType = startupType };
            _onMutated?.Invoke();
        }

        return Task.CompletedTask;
    }

    public Task StopServiceAsync(string serviceName, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            var idx = _state.Services.FindIndex(s => string.Equals(s.ServiceName, serviceName, StringComparison.OrdinalIgnoreCase));
            if (idx >= 0)
            {
                if (_state.Services[idx].IsProtected)
                {
                    throw new InvalidOperationException($"Cannot stop protected Windows OS service '{serviceName}'.");
                }

                _state.Services[idx] = _state.Services[idx] with { IsRunning = false };
                _onMutated?.Invoke();
            }
        }

        return Task.CompletedTask;
    }

    public Task StartServiceAsync(string serviceName, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            var idx = _state.Services.FindIndex(s => string.Equals(s.ServiceName, serviceName, StringComparison.OrdinalIgnoreCase));
            if (idx >= 0)
            {
                _state.Services[idx] = _state.Services[idx] with { IsRunning = true };
                _onMutated?.Invoke();
            }
        }

        return Task.CompletedTask;
    }

    public Task DeleteServiceAsync(string serviceName, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            var existing = _state.Services.FirstOrDefault(s =>
                string.Equals(s.ServiceName, serviceName, StringComparison.OrdinalIgnoreCase));
            if (existing is null)
            {
                return Task.CompletedTask;
            }

            if (existing.IsProtected)
            {
                throw new InvalidOperationException($"Cannot delete protected Windows OS service '{serviceName}'.");
            }

            _state.Services.Remove(existing);
            _onMutated?.Invoke();
        }

        return Task.CompletedTask;
    }

    public Task<int> StopProcessesByNameAsync(
        IReadOnlyList<string> processNames,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(processNames);
        cancellationToken.ThrowIfCancellationRequested();
        var count = 0;
        lock (_sync)
        {
            foreach (var name in processNames)
            {
                if (!string.IsNullOrWhiteSpace(name))
                {
                    _state.StoppedProcesses.Add(name);
                    count++;
                }
            }

            if (count > 0)
            {
                _onMutated?.Invoke();
            }
        }

        return Task.FromResult(count);
    }

    public Task<IReadOnlyList<PowerPlanInfo>> ListPowerPlansAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            return Task.FromResult<IReadOnlyList<PowerPlanInfo>>(_state.PowerPlans.ToArray());
        }
    }

    public async Task<string> ExportPowerPlanAsync(
        string schemeGuid,
        string destinationFilePath,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(schemeGuid);
        var normalizedDest = WindowsPathNormalizer.Normalize(destinationFilePath);

        PowerPlanInfo plan;
        lock (_sync)
        {
            plan = _state.PowerPlans.FirstOrDefault(p =>
                string.Equals(p.Guid, schemeGuid, StringComparison.OrdinalIgnoreCase))
                ?? throw new KeyNotFoundException($"Power plan '{schemeGuid}' not found.");
        }

        var json = SandboxJsonStore.Serialize(plan);
        await _fileSystem.WriteAllTextAsync(normalizedDest, json, cancellationToken).ConfigureAwait(false);
        return normalizedDest;
    }

    public async Task<string> ImportAndActivatePowerPlanAsync(
        string sourceFilePath,
        bool setActive = true,
        CancellationToken cancellationToken = default)
    {
        var normalizedSrc = WindowsPathNormalizer.Normalize(sourceFilePath);
        var json = await _fileSystem.ReadAllTextAsync(normalizedSrc, cancellationToken).ConfigureAwait(false);
        var imported = SandboxJsonStore.Deserialize<PowerPlanInfo>(json);

        lock (_sync)
        {
            if (setActive)
            {
                for (var i = 0; i < _state.PowerPlans.Count; i++)
                {
                    _state.PowerPlans[i] = _state.PowerPlans[i] with { IsActive = false };
                }
            }

            _state.PowerPlans.RemoveAll(p => string.Equals(p.Guid, imported.Guid, StringComparison.OrdinalIgnoreCase));
            _state.PowerPlans.Add(imported with { IsActive = setActive });
            _onMutated?.Invoke();
        }

        return imported.Guid;
    }

    public Task<IReadOnlyList<ScheduledTaskInfo>> ListScheduledTasksAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            return Task.FromResult<IReadOnlyList<ScheduledTaskInfo>>(_state.ScheduledTasks.ToArray());
        }
    }

    public Task DeleteScheduledTaskAsync(string taskPath, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(taskPath);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            var removed = _state.ScheduledTasks.RemoveAll(t =>
                string.Equals(t.TaskPath, taskPath, StringComparison.OrdinalIgnoreCase));
            if (removed > 0)
            {
                _onMutated?.Invoke();
            }
        }

        return Task.CompletedTask;
    }

    public Task ImportScheduledTaskAsync(ScheduledTaskInfo task, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(task);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            _state.ScheduledTasks.RemoveAll(t =>
                string.Equals(t.TaskPath, task.TaskPath, StringComparison.OrdinalIgnoreCase));
            _state.ScheduledTasks.Add(task);
            _onMutated?.Invoke();
        }

        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<StartupEntryInfo>> ListStartupEntriesAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            return Task.FromResult<IReadOnlyList<StartupEntryInfo>>(_state.StartupEntries.ToArray());
        }
    }

    public Task RemoveStartupEntryAsync(string startupEntryId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(startupEntryId);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            var removed = _state.StartupEntries.RemoveAll(e =>
                string.Equals(e.Id, startupEntryId, StringComparison.OrdinalIgnoreCase));
            if (removed > 0)
            {
                _onMutated?.Invoke();
            }
        }

        return Task.CompletedTask;
    }

    public Task<string> ExportDismDefaultAssociationsXmlAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            return Task.FromResult(_state.DefaultAppAssociationsXml);
        }
    }

    public Task ImportDismDefaultAssociationsXmlAsync(string xmlContent, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(xmlContent);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            _state.DefaultAppAssociationsXml = xmlContent;
            _onMutated?.Invoke();
        }

        return Task.CompletedTask;
    }

    public Task<int> PurgeCredentialManagerAndVaultAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            var count = _state.Credentials.Count;
            _state.Credentials.Clear();
            if (count > 0)
            {
                _onMutated?.Invoke();
            }

            return Task.FromResult(count);
        }
    }

    public Task<int> CountStoredCredentialsAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            return Task.FromResult(_state.Credentials.Count);
        }
    }

    public Task<IReadOnlyList<StoredCredentialInfo>> ListStoredCredentialsAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            return Task.FromResult<IReadOnlyList<StoredCredentialInfo>>(_state.Credentials.ToArray());
        }
    }

    public Task<int> PurgeOpenSshAgentKeysAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var registryPurged = _registryService.DeleteSubKeyTree(RegistryHive.Hkcu, OpenSshAgentKeysSubKey);
        lock (_sync)
        {
            var count = _state.OpenSshAgentKeys.Count;
            _state.OpenSshAgentKeys.Clear();
            if (count > 0 || registryPurged)
            {
                _onMutated?.Invoke();
            }

            return Task.FromResult(Math.Max(count, registryPurged ? 1 : 0));
        }
    }

    public Task<int> PurgeWifiProfilesAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            var count = _state.WifiProfiles.Count;
            _state.WifiProfiles.Clear();
            if (count > 0)
            {
                _onMutated?.Invoke();
            }

            return Task.FromResult(count);
        }
    }

    public Task<IReadOnlyList<string>> ListWifiProfilesAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            return Task.FromResult<IReadOnlyList<string>>(_state.WifiProfiles.ToArray());
        }
    }

    public Task<int> PurgeBluetoothPairingsAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var deletedKeys = _registryService.DeleteSubKeyTree(RegistryHive.Hklm, BluetoothKeysSubKey);
        var deletedDevices = _registryService.DeleteSubKeyTree(RegistryHive.Hklm, BluetoothDevicesSubKey);
        var registryPurged = deletedKeys || deletedDevices;
        lock (_sync)
        {
            var count = _state.BluetoothDevices.Count;
            _state.BluetoothDevices.Clear();
            if (count > 0 || registryPurged)
            {
                _onMutated?.Invoke();
            }

            return Task.FromResult(Math.Max(count, registryPurged ? 1 : 0));
        }
    }

    public Task<IReadOnlyList<string>> ListBluetoothPairingsAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            return Task.FromResult<IReadOnlyList<string>>(_state.BluetoothDevices.ToArray());
        }
    }

    public Task<IReadOnlyList<EventLogChannelInfo>> ListEventLogsAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            return Task.FromResult<IReadOnlyList<EventLogChannelInfo>>(_state.EventLogs.ToArray());
        }
    }

    public Task<EventLogClearResult> ClearEventLogsAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var cleared = 0;
        var skipped = new List<string>();
        var warnings = new List<string>();

        lock (_sync)
        {
            for (var i = 0; i < _state.EventLogs.Count; i++)
            {
                var channel = _state.EventLogs[i];
                if (channel.IsProtected)
                {
                    skipped.Add(channel.ChannelName);
                    warnings.Add($"Protected ETW channel '{channel.ChannelName}' could not be cleared (ERROR_ACCESS_DENIED); skipped without aborting.");
                    continue;
                }

                _state.EventLogs[i] = channel with { EntryCount = 0 };
                cleared++;
            }

            _onMutated?.Invoke();
        }

        return Task.FromResult(new EventLogClearResult(cleared, skipped, warnings));
    }

    public async Task ResetWindowsSearchIndexAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var wsearch = await GetServiceAsync("WSearch", cancellationToken).ConfigureAwait(false);
        var wasRunning = wsearch?.IsRunning == true;
        if (wasRunning)
        {
            await StopServiceAsync("WSearch", cancellationToken).ConfigureAwait(false);
        }

        try
        {
            if (_fileSystem.DirectoryExists(SearchIndexDir))
            {
                var indexPatterns = new[] { "Windows.edb", "Windows.db*", "Windows-gather.db*", "Windows-usn.db*" };
                foreach (var pattern in indexPatterns)
                {
                    foreach (var file in _fileSystem.EnumerateFiles(SearchIndexDir, pattern, recursive: false))
                    {
                        _fileSystem.DeleteFile(file);
                    }
                }
            }

            lock (_sync)
            {
                _state.SearchIndexResetAtUtc = _clock.UtcNow;
                _onMutated?.Invoke();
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

    public Task ClearDeliveryOptimizationCacheAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ClearDirectoryContentsIfExists(DeliveryOptCacheDir);
        lock (_sync)
        {
            _state.DeliveryOptClearedAtUtc = _clock.UtcNow;
            _onMutated?.Invoke();
        }

        return Task.CompletedTask;
    }

    public Task ClearSystemTempPrefetchAndWerAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ClearDirectoryContentsIfExists(SystemTempDir);
        ClearDirectoryContentsIfExists(PrefetchDir);
        ClearDirectoryContentsIfExists(WerDir);
        ClearDirectoryContentsIfExists(MinidumpDir);
        if (_fileSystem.FileExists(MemoryDumpFile))
        {
            _fileSystem.DeleteFile(MemoryDumpFile);
        }

        lock (_sync)
        {
            _state.TempPrefetchWerClearedAtUtc = _clock.UtcNow;
            _onMutated?.Invoke();
        }

        return Task.CompletedTask;
    }

    public Task<ProcessResult> RunFreeSpaceWipeAsync(string driveLetter, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var normalizedLetter = WindowsPathNormalizer.NormalizeDriveLetter(driveLetter);
        var driveToken = $"{normalizedLetter}:";

        lock (_sync)
        {
            _state.FreeSpaceWipeRuns.Add(new PersistedTrimRun
            {
                DriveLetter = driveToken,
                ExecutedAtUtc = _clock.UtcNow
            });
            _onMutated?.Invoke();
        }

        return Task.FromResult(new ProcessResult(
            0,
            $"Simulated opt-in cipher /w:{normalizedLetter}:\\ completed.",
            string.Empty));
    }

    public Task<SystemHostInfo> GetSystemHostInfoAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            return Task.FromResult(new SystemHostInfo(
                _state.MachineName,
                _state.OsVersion,
                _state.OsBuild,
                _state.BitLockerEnabled,
                _state.LocalVssShadowCount,
                _state.IsEntraIdJoined));
        }
    }

    private void ClearDirectoryContentsIfExists(string directoryPath)
    {
        if (!_fileSystem.DirectoryExists(directoryPath))
        {
            return;
        }

        foreach (var file in _fileSystem.EnumerateFiles(directoryPath, "*", recursive: false))
        {
            _fileSystem.DeleteFile(file);
        }

        foreach (var subDir in _fileSystem.EnumerateDirectories(directoryPath, "*", recursive: false))
        {
            _fileSystem.DeleteDirectory(subDir, recursive: true);
        }
    }
}
