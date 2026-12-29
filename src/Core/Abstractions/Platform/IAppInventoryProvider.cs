using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Platform;

public interface IAppInventoryProvider
{
    Task<IReadOnlyList<DetectedApp>> DetectAllAsync(CancellationToken cancellationToken = default);

    Task<string> ExportWingetInventoryJsonAsync(CancellationToken cancellationToken = default);

    Task<ProcessResult> InstallViaWingetAsync(
        string wingetId,
        string? version = null,
        CancellationToken cancellationToken = default);

    Task<ProcessResult> UninstallAppAsync(
        DetectedApp app,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<string>> RemoveAppxPackagesMatchingAsync(
        string namePattern,
        CancellationToken cancellationToken = default);
}
