using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Platform;

public interface IVssIntegrationService
{
    Task<RestorePointInfo> CreateRestorePointAsync(
        string description,
        CancellationToken cancellationToken = default);

    Task<int> CountLocalShadowCopiesAsync(
        string driveLetter = "C:",
        CancellationToken cancellationToken = default);

    Task<ProcessResult> PurgeLocalShadowCopiesAsync(
        string driveLetter = "C:",
        CancellationToken cancellationToken = default);

    Task<SystemImageHookResult> InvokeSystemImageHookAsync(
        SystemImageHookSpec spec,
        bool dryRun = false,
        CancellationToken cancellationToken = default);

    Task<string> WriteRecoveryGuideAsync(
        string destinationDirectory,
        CancellationToken cancellationToken = default);
}
