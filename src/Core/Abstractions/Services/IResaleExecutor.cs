using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Services;

public interface IResaleExecutor
{
    Task<ResaleResult> ApplyResaleAsync(
        ResaleRequest request,
        ReadOnlyMemory<char> newAdminPassword,
        string? confirmationToken,
        bool dryRun = true,
        CancellationToken cancellationToken = default);
}
