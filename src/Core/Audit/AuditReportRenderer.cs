using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Core.Audit;

/// <summary>
/// Renders strictly redacted dual-format privacy audit reports (<c>audit-report.json</c> and
/// self-contained HTML <c>audit-report.html</c>) with verified SHA-256 digests.
/// </summary>
public sealed class AuditReportRenderer : IAuditReportRenderer
{
    public const string JsonFileName = "audit-report.json";
    public const string HtmlFileName = "audit-report.html";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly IFileSystem _fileSystem;
    private readonly ISha256ChecksumService _checksumService;
    private readonly ILogRedactor _logRedactor;

    public AuditReportRenderer(
        IFileSystem fileSystem,
        ISha256ChecksumService checksumService,
        ILogRedactor logRedactor)
    {
        _fileSystem = fileSystem ?? throw new ArgumentNullException(nameof(fileSystem));
        _checksumService = checksumService ?? throw new ArgumentNullException(nameof(checksumService));
        _logRedactor = logRedactor ?? throw new ArgumentNullException(nameof(logRedactor));
    }

    public string RenderJson(AuditReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        var sanitizedReport = SanitizeReportForRendering(report);
        var json = JsonSerializer.Serialize(sanitizedReport, JsonOptions);
        return _logRedactor.Redact(json);
    }

    public string RenderHtml(AuditReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        var r = SanitizeReportForRendering(report);

        var badgeClass = r.Verdict switch
        {
            AuditVerdict.Pass => "pass",
            AuditVerdict.PassWithWarnings => "warn",
            _ => "fail"
        };

        var sb = new StringBuilder(4096);
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"en\">");
        sb.AppendLine("<head>");
        sb.AppendLine("  <meta charset=\"utf-8\" />");
        sb.AppendLine("  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />");
        sb.AppendLine($"  <title>WinShift Post-Sanitize Privacy Audit Report - {Encode(r.ReportId)}</title>");
        sb.AppendLine("  <style>");
        sb.AppendLine("    body { font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: #0f1419; color: #e6edf3; margin: 2rem; line-height: 1.5; }");
        sb.AppendLine("    .card { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 1.25rem; margin-bottom: 1.25rem; }");
        sb.AppendLine("    .badge { display: inline-block; padding: 0.25rem 0.75rem; border-radius: 999px; font-weight: 700; font-size: 0.9rem; }");
        sb.AppendLine("    .pass { background: #1b4721; color: #7ee787; } .warn { background: #4d3800; color: #f2cc60; } .fail { background: #5a1e1e; color: #ff7b72; }");
        sb.AppendLine("    table { width: 100%; border-collapse: collapse; margin-top: 0.75rem; }");
        sb.AppendLine("    th, td { text-align: left; padding: 0.5rem; border-bottom: 1px solid #30363d; font-size: 0.9rem; vertical-align: top; }");
        sb.AppendLine("    th { color: #8b949e; } code { font-family: ui-monospace, Consolas, monospace; color: #79c0ff; }");
        sb.AppendLine("  </style>");
        sb.AppendLine("</head>");
        sb.AppendLine("<body>");
        sb.AppendLine("  <div class=\"card\">");
        sb.AppendLine("    <h1>WinShift Post-Sanitize Privacy Audit Report</h1>");
        sb.AppendLine($"    <p>Verdict: <span class=\"badge {badgeClass}\">{Encode(r.Verdict.ToString())}</span></p>");
        sb.AppendLine($"    <p>Report ID: <code>{Encode(r.ReportId)}</code> | Machine: <code>{Encode(r.MachineName)}</code> | Audited (UTC): <code>{Encode(r.AuditedAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture))}</code></p>");
        sb.AppendLine($"    <p>Report Digest (SHA-256): <code>{Encode(r.ReportDigestSha256)}</code></p>");
        sb.AppendLine($"    <p>Scanned Files: <strong>{r.ScannedFileCount}</strong> | Scanned Registry Keys: <strong>{r.ScannedRegistryKeyCount}</strong> | Critical: <strong>{r.CriticalCount}</strong> | High: <strong>{r.HighCount}</strong> | Warning: <strong>{r.WarningCount}</strong> | Info: <strong>{r.InfoCount}</strong></p>");
        sb.AppendLine("  </div>");

        sb.AppendLine("  <div class=\"card\">");
        sb.AppendLine("    <h2>Findings (Redacted)</h2>");
        if (r.Findings.Count == 0)
        {
            sb.AppendLine("    <p>No residual personal traces, credentials, or forbidden artifacts were detected.</p>");
        }
        else
        {
            sb.AppendLine("    <table><thead><tr><th>ID</th><th>Severity</th><th>Category</th><th>Location</th><th>Rule</th><th>Redacted Evidence</th><th>Remediation</th></tr></thead><tbody>");
            foreach (var f in r.Findings)
            {
                sb.Append("      <tr>")
                  .Append($"<td><code>{Encode(f.Id)}</code></td>")
                  .Append($"<td>{Encode(f.Severity.ToString())}</td>")
                  .Append($"<td>{Encode(f.Category.ToString())}</td>")
                  .Append($"<td><code>{Encode(f.Location)}</code></td>")
                  .Append($"<td>{Encode(f.RuleName)}</td>")
                  .Append($"<td>{Encode(f.RedactedEvidence)}</td>")
                  .Append($"<td>{Encode(f.Remediation)}</td>")
                  .AppendLine("</tr>");
            }

            sb.AppendLine("    </tbody></table>");
        }

        sb.AppendLine("  </div>");

        sb.AppendLine("  <div class=\"card\">");
        sb.AppendLine("    <h2>Checked Forensic Vectors</h2><ul>");
        foreach (var v in r.CheckedVectors)
        {
            sb.AppendLine($"      <li><code>{Encode(v)}</code></li>");
        }

        sb.AppendLine("    </ul>");
        sb.AppendLine("    <h2>Honest Security Limitations</h2><ul>");
        foreach (var lim in r.HonestLimitations)
        {
            sb.AppendLine($"      <li>{Encode(lim)}</li>");
        }

        sb.AppendLine("    </ul>");
        sb.AppendLine("  </div>");
        sb.AppendLine("</body>");
        sb.AppendLine("</html>");

        return _logRedactor.Redact(sb.ToString());
    }

    public async Task<AuditReportOutput> WriteReportsAsync(
        AuditReport report,
        string outputDirectory,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(report);
        if (string.IsNullOrWhiteSpace(outputDirectory))
        {
            throw new ArgumentException("Audit output directory cannot be empty.", nameof(outputDirectory));
        }

        cancellationToken.ThrowIfCancellationRequested();

        var normalizedDir = _fileSystem.NormalizePath(outputDirectory);
        _fileSystem.CreateDirectory(normalizedDir);

        var jsonPath = WindowsPathNormalizer.CombineContained(normalizedDir, JsonFileName);
        var htmlPath = WindowsPathNormalizer.CombineContained(normalizedDir, HtmlFileName);

        var jsonContent = RenderJson(report);
        var htmlContent = RenderHtml(report);

        await _fileSystem.WriteAllTextAsync(jsonPath, jsonContent, cancellationToken).ConfigureAwait(false);
        await _fileSystem.WriteAllTextAsync(htmlPath, htmlContent, cancellationToken).ConfigureAwait(false);

        var jsonSha256 = _checksumService.ComputeBytesSha256(Encoding.UTF8.GetBytes(jsonContent));
        var htmlSha256 = _checksumService.ComputeBytesSha256(Encoding.UTF8.GetBytes(htmlContent));

        return new AuditReportOutput(jsonPath, htmlPath, jsonSha256, htmlSha256);
    }

    private AuditReport SanitizeReportForRendering(AuditReport report)
    {
        var sanitizedFindings = report.Findings
            .Select(f => f with
            {
                Location = _logRedactor.Redact(f.Location),
                RedactedEvidence = _logRedactor.Redact(f.RedactedEvidence),
                Remediation = _logRedactor.Redact(f.Remediation)
            })
            .ToArray();

        return report with { Findings = sanitizedFindings };
    }

    private static string Encode(string value) => WebUtility.HtmlEncode(value);
}
