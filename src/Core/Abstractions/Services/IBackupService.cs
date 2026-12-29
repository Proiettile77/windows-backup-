using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Services;

public interface IBackupService
{
    Task<DryRunPlan> PlanBackupAsync(BackupRequest request, CancellationToken cancellationToken = default);

    Task<BackupResult> ExecuteBackupAsync(
        BackupRequest request,
        ReadOnlyMemory<byte> passphraseUtf8,
        string? confirmationToken,
        bool dryRun = true,
        CancellationToken cancellationToken = default);
}
