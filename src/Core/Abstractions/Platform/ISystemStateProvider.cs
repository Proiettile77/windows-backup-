using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Platform;

public interface ISystemStateProvider
{
    Task<IReadOnlyList<ServiceStateInfo>> ListServicesAsync(CancellationToken cancellationToken = default);

    Task<ServiceStateInfo?> GetServiceAsync(string serviceName, CancellationToken cancellationToken = default);

    Task SetServiceStartupTypeAsync(
        string serviceName,
        ServiceStartupType startupType,
        CancellationToken cancellationToken = default);

    Task StopServiceAsync(string serviceName, CancellationToken cancellationToken = default);

    Task StartServiceAsync(string serviceName, CancellationToken cancellationToken = default);

    Task DeleteServiceAsync(string serviceName, CancellationToken cancellationToken = default);

    Task<int> StopProcessesByNameAsync(
        IReadOnlyList<string> processNames,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<PowerPlanInfo>> ListPowerPlansAsync(CancellationToken cancellationToken = default);

    Task<string> ExportPowerPlanAsync(
        string schemeGuid,
        string destinationFilePath,
        CancellationToken cancellationToken = default);

    Task<string> ImportAndActivatePowerPlanAsync(
        string sourceFilePath,
        bool setActive = true,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<ScheduledTaskInfo>> ListScheduledTasksAsync(CancellationToken cancellationToken = default);

    Task DeleteScheduledTaskAsync(string taskPath, CancellationToken cancellationToken = default);

    Task ImportScheduledTaskAsync(ScheduledTaskInfo task, CancellationToken cancellationToken = default);

    Task<IReadOnlyList<StartupEntryInfo>> ListStartupEntriesAsync(CancellationToken cancellationToken = default);

    Task RemoveStartupEntryAsync(string startupEntryId, CancellationToken cancellationToken = default);

    Task<string> ExportDismDefaultAssociationsXmlAsync(CancellationToken cancellationToken = default);

    Task ImportDismDefaultAssociationsXmlAsync(string xmlContent, CancellationToken cancellationToken = default);

    Task<int> PurgeCredentialManagerAndVaultAsync(CancellationToken cancellationToken = default);

    Task<int> CountStoredCredentialsAsync(CancellationToken cancellationToken = default);

    Task<IReadOnlyList<StoredCredentialInfo>> ListStoredCredentialsAsync(CancellationToken cancellationToken = default);

    Task<int> PurgeOpenSshAgentKeysAsync(CancellationToken cancellationToken = default);

    Task<int> PurgeWifiProfilesAsync(CancellationToken cancellationToken = default);

    Task<IReadOnlyList<string>> ListWifiProfilesAsync(CancellationToken cancellationToken = default);

    Task<int> PurgeBluetoothPairingsAsync(CancellationToken cancellationToken = default);

    Task<IReadOnlyList<string>> ListBluetoothPairingsAsync(CancellationToken cancellationToken = default);

    Task<IReadOnlyList<EventLogChannelInfo>> ListEventLogsAsync(CancellationToken cancellationToken = default);

    Task<EventLogClearResult> ClearEventLogsAsync(CancellationToken cancellationToken = default);

    Task ResetWindowsSearchIndexAsync(CancellationToken cancellationToken = default);

    Task ClearDeliveryOptimizationCacheAsync(CancellationToken cancellationToken = default);

    Task ClearSystemTempPrefetchAndWerAsync(CancellationToken cancellationToken = default);

    Task<ProcessResult> RunFreeSpaceWipeAsync(string driveLetter, CancellationToken cancellationToken = default);

    Task<SystemHostInfo> GetSystemHostInfoAsync(CancellationToken cancellationToken = default);
}
