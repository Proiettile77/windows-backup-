using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Services;

public interface IRevertExecutor
{
    Task<RevertResult> ApplyRevertAsync(
        RevertRequest request,
        ReadOnlyMemory<byte> passphraseUtf8,
        string? confirmationToken,
        bool dryRun = true,
        CancellationToken cancellationToken = default);
}
