using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Services;

public interface IWindhawkSanitizer
{
    Task<WindhawkSanitizeReport> SanitizeForResaleAsync(
        ManifestDefinition windhawkManifest,
        string sellerUsername,
        IReadOnlyList<string> sellerEmails,
        bool dryRun = false,
        CancellationToken cancellationToken = default);
}
