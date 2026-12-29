using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Services;

public interface IPrivacyAuditor
{
    Task<AuditReport> RunAuditAsync(
        AuditRequest request,
        CancellationToken cancellationToken = default);
}
