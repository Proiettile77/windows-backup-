using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Services;

public interface IRevertPlanner
{
    Task<RevertPlan> PlanRevertAsync(
        RevertRequest request,
        ReadOnlyMemory<byte> passphraseUtf8,
        CancellationToken cancellationToken = default);
}
