using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Services;

public interface IScannerService
{
    Task<ScanResult> ScanAsync(ScanRequest request, CancellationToken cancellationToken = default);
}
