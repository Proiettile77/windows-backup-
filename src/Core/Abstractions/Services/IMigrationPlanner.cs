using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Services;

public interface IMigrationPlanner
{
    Task<MigrationPlan> PlanMigrationAsync(
        MigrationRequest request,
        ReadOnlyMemory<byte> passphraseUtf8,
        CancellationToken cancellationToken = default);
}
