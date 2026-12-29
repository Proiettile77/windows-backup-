using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Services;

public interface IAuditReportRenderer
{
    string RenderJson(AuditReport report);

    string RenderHtml(AuditReport report);

    Task<AuditReportOutput> WriteReportsAsync(
        AuditReport report,
        string outputDirectory,
        CancellationToken cancellationToken = default);
}
