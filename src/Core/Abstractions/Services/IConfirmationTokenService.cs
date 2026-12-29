using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Services;

public interface IConfirmationTokenService
{
    /// <summary>
    /// Computes a deterministic SHA-256 confirmation token over canonical plan fields
    /// (<c>Mode</c>, ordered <c>Operations</c>, and <c>DeterministicParameters</c>), excluding volatile fields
    /// such as <c>PlanId</c> and <c>CreatedAtUtc</c> so separate CLI invocations recompute identical tokens.
    /// </summary>
    ConfirmationToken ComputeToken(DryRunPlan plan);

    /// <summary>
    /// Validates a user-provided token against the recomputed plan token using constant-time comparison.
    /// </summary>
    bool ValidateToken(DryRunPlan plan, string? providedToken);
}
