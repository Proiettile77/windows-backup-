using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Services;

public interface IDefaultHiveInjector
{
    Task<DefaultHiveInjectionReport> InjectAllowlistedTweaksAsync(
        IReadOnlyList<ManifestRegistryRule> hkcuRules,
        string sellerUsername,
        bool importDismAssociations,
        IReadOnlySet<string>? removedAppIds = null,
        CancellationToken cancellationToken = default);
}
