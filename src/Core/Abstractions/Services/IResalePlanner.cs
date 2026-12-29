using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Services;

public interface IResalePlanner
{
    Task<ResalePlan> PlanResaleAsync(
        ResaleRequest request,
        CancellationToken cancellationToken = default);
}
