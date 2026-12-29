using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;

namespace WinShift.Core.Planning;

/// <summary>
/// Builds deterministic <see cref="DryRunPlan"/> instances with canonically ordered operations,
/// deduplicated warnings, and SHA-256 plan-bound confirmation tokens.
/// </summary>
public sealed class DryRunDiffBuilder
{
    private readonly IConfirmationTokenService _confirmationTokenService;
    private readonly IClock _clock;

    public DryRunDiffBuilder(IConfirmationTokenService confirmationTokenService, IClock clock)
    {
        _confirmationTokenService = confirmationTokenService ?? throw new ArgumentNullException(nameof(confirmationTokenService));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
    }

    public DryRunPlan Build(
        WinShiftOperationMode mode,
        IReadOnlyList<PlannedOperation> operations,
        IReadOnlyList<string> warnings,
        IReadOnlyList<DpapiGuidanceItem> dpapiGuidance,
        IReadOnlyDictionary<string, string> deterministicParameters,
        SafetyGateResult? safetyGate = null,
        bool? forceRequiresElevation = null)
    {
        ArgumentNullException.ThrowIfNull(operations);
        ArgumentNullException.ThrowIfNull(warnings);
        ArgumentNullException.ThrowIfNull(dpapiGuidance);
        ArgumentNullException.ThrowIfNull(deterministicParameters);

        var sortedOps = operations
            .OrderBy(static o => o.Id, StringComparer.Ordinal)
            .ThenBy(static o => o.Kind.ToString(), StringComparer.Ordinal)
            .ThenBy(static o => o.Target, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var uniqueWarnings = warnings
            .Where(static w => !string.IsNullOrWhiteSpace(w))
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        var sortedParams = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var kv in deterministicParameters)
        {
            sortedParams[kv.Key] = kv.Value ?? string.Empty;
        }

        long totalBytes = 0;
        var anyElevation = forceRequiresElevation ?? false;
        foreach (var op in sortedOps)
        {
            if (op.EstimatedBytes > 0)
            {
                totalBytes += op.EstimatedBytes;
            }

            if (op.RequiresElevation)
            {
                anyElevation = true;
            }
        }

        var createdAtUtc = _clock.UtcNow;
        var draft = new DryRunPlan(
            PlanId: "draft",
            Mode: mode,
            CreatedAtUtc: createdAtUtc,
            RequiresElevation: anyElevation,
            TotalEstimatedBytes: totalBytes,
            Operations: sortedOps,
            Warnings: uniqueWarnings,
            DpapiGuidance: dpapiGuidance,
            DeterministicParameters: sortedParams,
            SafetyGate: safetyGate,
            ConfirmationToken: string.Empty);

        var token = _confirmationTokenService.ComputeToken(draft);
        var planId = $"plan-{mode.ToString().ToLowerInvariant()}-{token.Value[..12]}";

        return draft with
        {
            PlanId = planId,
            ConfirmationToken = token.Value
        };
    }
}
