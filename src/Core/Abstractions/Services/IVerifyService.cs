using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Services;

public interface IVerifyService
{
    Task<VerifyResult> VerifyAsync(
        VerifyRequest request,
        ReadOnlyMemory<byte>? passphraseUtf8 = null,
        CancellationToken cancellationToken = default);
}
