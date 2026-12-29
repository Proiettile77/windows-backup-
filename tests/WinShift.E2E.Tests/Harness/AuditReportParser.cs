using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using WinShift.Core.Abstractions.Models;

namespace WinShift.E2E.Tests.Harness;

public sealed record ParsedAuditArtifacts(
    AuditReport Report,
    string RawJson,
    string RawHtml);

/// <summary>
/// Parses and verifies dual-format Post-Sanitize Privacy Audit reports
/// (<c>audit-report.json</c> + <c>audit-report.html</c>) including count consistency,
/// digest alignment, and zero unredacted secret leakage.
/// </summary>
public static class AuditReportParser
{
    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter() }
    };

    public static ParsedAuditArtifacts LoadAndValidate(string jsonReportPath, string htmlReportPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(jsonReportPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(htmlReportPath);

        Assert.True(File.Exists(jsonReportPath), $"Expected audit JSON report at '{jsonReportPath}'.");
        Assert.True(File.Exists(htmlReportPath), $"Expected audit HTML report at '{htmlReportPath}'.");

        var rawJson = File.ReadAllText(jsonReportPath, Encoding.UTF8);
        var rawHtml = File.ReadAllText(htmlReportPath, Encoding.UTF8);

        Assert.False(string.IsNullOrWhiteSpace(rawJson), "audit-report.json must not be empty.");
        Assert.False(string.IsNullOrWhiteSpace(rawHtml), "audit-report.html must not be empty.");

        AuditReport? report = null;
        try
        {
            report = JsonSerializer.Deserialize<AuditReport>(rawJson, JsonOptions);
        }
        catch (JsonException ex)
        {
            Assert.Fail($"audit-report.json at '{jsonReportPath}' is malformed JSON: {ex.Message}");
        }

        Assert.NotNull(report);

        ValidateReportInvariants(report, rawHtml);
        return new ParsedAuditArtifacts(report, rawJson, rawHtml);
    }

    public static void ValidateReportInvariants(AuditReport report, string rawHtml)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentNullException.ThrowIfNull(rawHtml);

        Assert.False(string.IsNullOrWhiteSpace(report.ReportId), "AuditReport.ReportId must not be empty.");
        Assert.False(string.IsNullOrWhiteSpace(report.ReportDigestSha256), "AuditReport.ReportDigestSha256 must not be empty.");
        Assert.True(
            IsHexSha256(report.ReportDigestSha256),
            $"AuditReport.ReportDigestSha256 must be a 64-character hex SHA-256 digest, got '{report.ReportDigestSha256}'.");
        Assert.NotEmpty(report.CheckedVectors);

        var actualCritical = report.Findings.Count(f => f.Severity == AuditSeverity.Critical);
        var actualHigh = report.Findings.Count(f => f.Severity == AuditSeverity.High);
        var actualWarning = report.Findings.Count(f => f.Severity == AuditSeverity.Warning);
        var actualInfo = report.Findings.Count(f => f.Severity == AuditSeverity.Info);

        Assert.Equal(actualCritical, report.CriticalCount);
        Assert.Equal(actualHigh, report.HighCount);
        Assert.Equal(actualWarning, report.WarningCount);
        Assert.Equal(actualInfo, report.InfoCount);

        if (actualCritical > 0 || actualHigh > 0)
        {
            Assert.Equal(AuditVerdict.Fail, report.Verdict);
        }
        else
        {
            Assert.NotEqual(AuditVerdict.Fail, report.Verdict);
        }

        Assert.Contains("<html", rawHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("</html>", rawHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(report.ReportDigestSha256, rawHtml, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsHexSha256(string value)
    {
        if (value.Length != 64)
        {
            return false;
        }

        foreach (var ch in value)
        {
            var isHex = (ch is >= '0' and <= '9') || (ch is >= 'a' and <= 'f') || (ch is >= 'A' and <= 'F');
            if (!isHex)
            {
                return false;
            }
        }

        return true;
    }

    public static void AssertZeroUnredactedSecrets(ParsedAuditArtifacts artifacts, params string[] forbiddenRawSecrets)
    {
        ArgumentNullException.ThrowIfNull(artifacts);
        ArgumentNullException.ThrowIfNull(forbiddenRawSecrets);

        foreach (var secret in forbiddenRawSecrets)
        {
            if (string.IsNullOrEmpty(secret))
            {
                continue;
            }

            Assert.DoesNotContain(secret, artifacts.RawJson, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(secret, artifacts.RawHtml, StringComparison.OrdinalIgnoreCase);
        }
    }
}
