namespace WinShift.Core.Abstractions.Models;

public enum ForensicCategory
{
    ResidualUserProfile,
    DefaultHiveLeak,
    WindhawkPersonalPath,
    AntigravityArtifact,
    SshOrGpgKey,
    BrowserProfile,
    GamingOrCommsLeftover,
    SearchIndexArtifact,
    PrefetchOrWerOrDump,
    EventLogOrDeliveryOpt,
    CredentialOrOpenSshAgent,
    WifiOrBluetooth,
    PiiIdentifierMatch,
    SecretTokenMatch,
    LocalVssShadowWarning,
    LockedSystemArtifactInconclusive,
    CustomForbiddenPath
}

public enum AuditSeverity
{
    Info,
    Warning,
    High,
    Critical
}

public enum AuditVerdict
{
    Pass,
    PassWithWarnings,
    Fail
}

public sealed record AuditRequest
{
    public AuditRequest(
        string? sellerUsername = null,
        string? sellerSid = null,
        IReadOnlyList<string>? sellerEmails = null,
        IReadOnlyList<string>? customIdentifiers = null,
        IReadOnlyList<string>? customForbiddenPaths = null,
        string? manifestsDirectory = null,
        DateTimeOffset? sanitizeCompletedAtUtc = null,
        string? outputDirectory = null)
    {
        SellerUsername = sellerUsername;
        SellerSid = sellerSid;
        SellerEmails = sellerEmails ?? [];
        CustomIdentifiers = customIdentifiers ?? [];
        CustomForbiddenPaths = customForbiddenPaths ?? [];
        ManifestsDirectory = manifestsDirectory;
        SanitizeCompletedAtUtc = sanitizeCompletedAtUtc;
        OutputDirectory = outputDirectory;
    }

    public string? SellerUsername { get; init; }
    public string? SellerSid { get; init; }
    public IReadOnlyList<string> SellerEmails { get; init; }
    public IReadOnlyList<string> CustomIdentifiers { get; init; }
    public IReadOnlyList<string> CustomForbiddenPaths { get; init; }
    public string? ManifestsDirectory { get; init; }
    public DateTimeOffset? SanitizeCompletedAtUtc { get; init; }
    public string? OutputDirectory { get; init; }
}

public sealed record AuditFinding(
    string Id,
    ForensicCategory Category,
    AuditSeverity Severity,
    string Location,
    string RuleName,
    string RedactedEvidence,
    string? EvidenceSha256Prefix,
    string Remediation);

public sealed record AuditReport(
    string ReportId,
    string SchemaVersion,
    DateTimeOffset AuditedAtUtc,
    string MachineName,
    AuditVerdict Verdict,
    int ScannedFileCount,
    int ScannedRegistryKeyCount,
    int CriticalCount,
    int HighCount,
    int WarningCount,
    int InfoCount,
    IReadOnlyList<AuditFinding> Findings,
    IReadOnlyList<string> CheckedVectors,
    IReadOnlyList<string> HonestLimitations,
    string ReportDigestSha256);

public sealed record AuditReportOutput(
    string JsonReportPath,
    string HtmlReportPath,
    string JsonSha256,
    string HtmlSha256);
