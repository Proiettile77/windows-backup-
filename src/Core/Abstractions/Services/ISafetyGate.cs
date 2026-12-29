using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Services;

public interface ISafetyGate
{
    /// <summary>
    /// Evaluates the non-bypassable 4-check Resale Backup-First Safety Gate.
    /// Failing any check blocks <c>apply-resale</c> with <see cref="WinShiftExitCode.SafetyGateBlocked"/>.
    /// </summary>
    Task<SafetyGateResult> EvaluateResaleGateAsync(
        string backupDirectory,
        CancellationToken cancellationToken = default);
}
