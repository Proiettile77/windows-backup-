using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Platform;

public interface IProcessRunner
{
    Task<ProcessResult> RunAsync(ProcessRequest request, CancellationToken cancellationToken = default);
}
