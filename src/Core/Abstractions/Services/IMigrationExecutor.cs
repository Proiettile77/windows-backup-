using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Services;

public interface IMigrationExecutor
{
    Task<MigrationResult> ApplyMigrationAsync(
        MigrationRequest request,
        ReadOnlyMemory<byte> passphraseUtf8,
        string? confirmationToken,
        bool dryRun = true,
        CancellationToken cancellationToken = default);
}
