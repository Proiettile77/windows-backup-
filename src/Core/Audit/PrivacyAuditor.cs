using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Execution;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Security;

namespace WinShift.Core.Audit;

/// <summary>
/// Post-Sanitize Forensic Privacy Auditor scanning all 17 <see cref="ForensicCategory"/> vectors
/// with guaranteed <see cref="RegexOptions.NonBacktracking"/> linear-time secret detection and strict
/// redaction (zero raw secret leakage).
/// </summary>
public sealed class PrivacyAuditor : IPrivacyAuditor
{
    private const long MaxScannedFileBytes = 2L * 1024 * 1024;
    private const RegexOptions LinearOptions = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant;
    private const RegexOptions LinearIgnoreCase = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase;
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromSeconds(2);

    private static readonly (string Name, Regex Pattern)[] SecretTokenPatterns =
    [
        ("PrivateKeyBlock", new Regex(@"-----BEGIN (?:[A-Z0-9-]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----", LinearOptions, RegexTimeout)),
        ("AgeSecretKey", new Regex(@"\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b", LinearOptions, RegexTimeout)),
        ("GitHubToken", new Regex(@"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9]{20,}_[A-Za-z0-9]{50,})\b", LinearOptions, RegexTimeout)),
        ("AnthropicApiKey", new Regex(@"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{20,}\b", LinearOptions, RegexTimeout)),
        ("OpenAiApiKey", new Regex(@"\bsk-(?:(?:proj|svcacct|admin|None)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{8,}T3BlbkFJ[A-Za-z0-9]{8,})\b", LinearOptions, RegexTimeout)),
        ("GoogleApiKey", new Regex(@"\bAIza[0-9A-Za-z_-]{35}\b", LinearOptions, RegexTimeout)),
        ("AwsAccessKeyId", new Regex(@"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b", LinearOptions, RegexTimeout)),
        ("SlackToken", new Regex(@"\b(?:xox[baprs]-[0-9A-Za-z-]{10,}|xapp-\d-[A-Z0-9]+-\d+-[a-z0-9]+)\b", LinearOptions, RegexTimeout)),
        ("DiscordDpapiMarker", new Regex(@"\bdQw4w9WgXcQ:[A-Za-z0-9+/=]{20,}", LinearOptions, RegexTimeout)),
        ("DiscordPlaintextToken", new Regex(@"\b(?:mfa\.[A-Za-z0-9_-]{84}|[MNO][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40})\b", LinearOptions, RegexTimeout)),
        ("EmbeddedUrlCredentials", new Regex(@"\b(?:rtsp|rtsps|https?|ftps?|sftp|ssh|smb|amqps?|postgres(?:ql)?|mongodb(?:\+srv)?|rediss?)://[^\s/@""':<>]+:[^\s/@""'<>]+@", LinearIgnoreCase, RegexTimeout)),
        ("JwtToken", new Regex(@"\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b", LinearOptions, RegexTimeout))
    ];

    private static readonly HashSet<string> ScannableTextExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".txt", ".json", ".bak", ".ini", ".cfg", ".conf", ".yaml", ".yml", ".xml", ".md", ".log",
        ".env", ".ps1", ".cmd", ".bat", ".sh", ".vdf", ".config", ".pem", ".key", ".pub", ".csv", ".toml"
    };

    private static readonly string[] AllCheckedVectors =
    [
        nameof(ForensicCategory.ResidualUserProfile),
        nameof(ForensicCategory.DefaultHiveLeak),
        nameof(ForensicCategory.WindhawkPersonalPath),
        nameof(ForensicCategory.AntigravityArtifact),
        nameof(ForensicCategory.SshOrGpgKey),
        nameof(ForensicCategory.BrowserProfile),
        nameof(ForensicCategory.GamingOrCommsLeftover),
        nameof(ForensicCategory.SearchIndexArtifact),
        nameof(ForensicCategory.PrefetchOrWerOrDump),
        nameof(ForensicCategory.EventLogOrDeliveryOpt),
        nameof(ForensicCategory.CredentialOrOpenSshAgent),
        nameof(ForensicCategory.WifiOrBluetooth),
        nameof(ForensicCategory.PiiIdentifierMatch),
        nameof(ForensicCategory.SecretTokenMatch),
        nameof(ForensicCategory.LocalVssShadowWarning),
        nameof(ForensicCategory.LockedSystemArtifactInconclusive),
        nameof(ForensicCategory.CustomForbiddenPath)
    ];

    private static readonly string[] StandardHonestLimitations =
    [
        "SSD flash translation layer (FTL) wear-leveling and over-provisioned NAND blocks cannot be deterministically verified by software; use hardware TRIM + manufacturer Secure Erase / NVMe Format for high-sensitivity drives.",
        "Kernel-locked OS forensic hives such as C:\\Windows\\AppCompat\\Programs\\Amcache.hve and C:\\Windows\\System32\\sru\\SRUDB.dat cannot be guaranteed scrubbed from a live running Windows instance.",
        "BitLocker recovery keys backed up to a Microsoft Account or Entra ID, as well as cloud-synced files (OneDrive, Google Drive, browser sync), must be managed in the respective cloud portal.",
        "Local NTFS $UsnJrnl, $MFT slack space, and unpurged local VSS shadow copies may retain historical file metadata unless explicitly purged or overwritten."
    ];

    private readonly IPlatformServices _platform;
    private readonly ILogRedactor _logRedactor;
    private readonly ISha256ChecksumService _checksumService;
    private readonly IManifestEngine? _manifestEngine;

    public PrivacyAuditor(
        IPlatformServices platform,
        ILogRedactor logRedactor,
        ISha256ChecksumService checksumService,
        IManifestEngine? manifestEngine = null)
    {
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));
        _logRedactor = logRedactor ?? throw new ArgumentNullException(nameof(logRedactor));
        _checksumService = checksumService ?? throw new ArgumentNullException(nameof(checksumService));
        _manifestEngine = manifestEngine;
    }

    public async Task<AuditReport> RunAuditAsync(
        AuditRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        foreach (var email in request.SellerEmails)
        {
            _logRedactor.RegisterSecret(email);
        }

        foreach (var custom in request.CustomIdentifiers)
        {
            _logRedactor.RegisterSecret(custom);
        }

        var ctx = new AuditContext();
        var sellerUser = string.IsNullOrWhiteSpace(request.SellerUsername) ? null : request.SellerUsername.Trim();
        var sellerSid = string.IsNullOrWhiteSpace(request.SellerSid) ? null : request.SellerSid.Trim();
        var piiMarkers = BuildPiiMarkers(sellerUser, sellerSid, request.SellerEmails, request.CustomIdentifiers);
        var excludedOutputDir = NormalizeOptionalDir(request.OutputDirectory);

        await AuditResidualUserProfilesAsync(sellerUser, sellerSid, ctx, cancellationToken).ConfigureAwait(false);
        AuditDefaultHive(piiMarkers, ctx);
        await AuditWindhawkAsync(piiMarkers, ctx, cancellationToken).ConfigureAwait(false);
        AuditUserEcosystemArtifacts(ctx);
        AuditSearchIndex(ctx);
        AuditPrefetchWerAndDumps(sellerSid, ctx);
        AuditDeliveryOptimization(ctx);
        await AuditCredentialsAndOpenSshAsync(ctx, cancellationToken).ConfigureAwait(false);
        await AuditWifiAndBluetoothAsync(ctx, cancellationToken).ConfigureAwait(false);
        await AuditFilesForPiiAndSecretsAsync(piiMarkers, excludedOutputDir, ctx, cancellationToken).ConfigureAwait(false);
        await AuditLocalVssShadowsAsync(ctx, cancellationToken).ConfigureAwait(false);
        AuditLockedSystemArtifacts(ctx);
        await AuditCustomAndManifestForbiddenPathsAsync(request, sellerUser, ctx, cancellationToken).ConfigureAwait(false);

        var criticalCount = ctx.Findings.Count(static f => f.Severity == AuditSeverity.Critical);
        var highCount = ctx.Findings.Count(static f => f.Severity == AuditSeverity.High);
        var warningCount = ctx.Findings.Count(static f => f.Severity == AuditSeverity.Warning);
        var infoCount = ctx.Findings.Count(static f => f.Severity == AuditSeverity.Info);

        var verdict = (criticalCount > 0 || highCount > 0)
            ? AuditVerdict.Fail
            : (warningCount > 0 ? AuditVerdict.PassWithWarnings : AuditVerdict.Pass);

        var auditedAtUtc = _platform.Clock.UtcNow;
        var machineName = _platform.EnvironmentProvider.MachineName;
        var reportId = $"audit-{auditedAtUtc.ToUniversalTime():yyyyMMddHHmmss}-{Guid.NewGuid():N}"[..32];

        var digest = ComputeReportDigest(reportId, auditedAtUtc, machineName, verdict, ctx.Findings);

        return new AuditReport(
            ReportId: reportId,
            SchemaVersion: "1.0",
            AuditedAtUtc: auditedAtUtc,
            MachineName: machineName,
            Verdict: verdict,
            ScannedFileCount: ctx.ScannedFileCount,
            ScannedRegistryKeyCount: ctx.ScannedRegistryKeyCount,
            CriticalCount: criticalCount,
            HighCount: highCount,
            WarningCount: warningCount,
            InfoCount: infoCount,
            Findings: ctx.Findings,
            CheckedVectors: AllCheckedVectors,
            HonestLimitations: StandardHonestLimitations,
            ReportDigestSha256: digest);
    }

    private async Task AuditResidualUserProfilesAsync(
        string? sellerUser,
        string? sellerSid,
        AuditContext ctx,
        CancellationToken cancellationToken)
    {
        var profiles = await _platform.UserProfileManager.ListProfilesAsync(cancellationToken).ConfigureAwait(false);
        foreach (var profile in profiles)
        {
            if ((!string.IsNullOrWhiteSpace(sellerUser) && string.Equals(profile.Username, sellerUser, StringComparison.OrdinalIgnoreCase))
                || (!string.IsNullOrWhiteSpace(sellerSid) && string.Equals(profile.Sid, sellerSid, StringComparison.OrdinalIgnoreCase)))
            {
                ctx.Add(
                    ForensicCategory.ResidualUserProfile,
                    AuditSeverity.Critical,
                    profile.ProfilePath,
                    "ResidualSellerProfileRegistered",
                    "Seller user profile is still registered in Win32_UserProfile / ProfileList.",
                    ComputeSha256Prefix(profile.Username),
                    "Remove the seller account and profile completely using Resale Phase 2.");
            }
        }

        if (!string.IsNullOrWhiteSpace(sellerUser))
        {
            var sellerDir = $@"C:\Users\{sellerUser}";
            if (_platform.FileSystem.DirectoryExists(sellerDir))
            {
                ctx.Add(
                    ForensicCategory.ResidualUserProfile,
                    AuditSeverity.Critical,
                    sellerDir,
                    "ResidualSellerProfileDirectory",
                    "Seller user profile directory still exists on C:\\Users.",
                    ComputeSha256Prefix(sellerDir),
                    "Delete the residual seller profile directory via Win32_UserProfile.Delete() / DeleteProfileW.");
            }
        }

        if (!string.IsNullOrWhiteSpace(sellerSid))
        {
            var profileListKey = $@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sellerSid}";
            ctx.ScannedRegistryKeyCount++;
            if (_platform.RegistryService.KeyExists(RegistryHive.Hklm, profileListKey))
            {
                ctx.Add(
                    ForensicCategory.ResidualUserProfile,
                    AuditSeverity.High,
                    $@"HKLM\{profileListKey}",
                    "ResidualProfileListSidKey",
                    "Residual seller SID key still present in ProfileList.",
                    ComputeSha256Prefix(sellerSid),
                    "Remove the residual seller SID entry from HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList.");
            }
        }
    }

    private void AuditDefaultHive(IReadOnlyList<string> piiMarkers, AuditContext ctx)
    {
        if (piiMarkers.Count == 0 || !_platform.FileSystem.FileExists(DefaultHiveInjector.DefaultUserHivePath))
        {
            return;
        }

        var mountKey = $"WINSHIFT_AUDIT_DEF_{Guid.NewGuid():N}";
        IMountedHive? hive = null;
        try
        {
            hive = _platform.RegistryHiveManager.LoadHive(DefaultHiveInjector.DefaultUserHivePath, mountKey, RegistryHive.Hku);
            ScanMountedHiveRecursive(hive, string.Empty, piiMarkers, ctx);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ctx.Add(
                ForensicCategory.LockedSystemArtifactInconclusive,
                AuditSeverity.Warning,
                DefaultHiveInjector.DefaultUserHivePath,
                "DefaultHiveAccessInconclusive",
                _logRedactor.Redact($"Could not inspect Default\\NTUSER.DAT: {ex.Message}"),
                null,
                "Re-run audit elevated to verify Default\\NTUSER.DAT contains zero seller path references.");
        }
        finally
        {
            if (hive is not null)
            {
                try
                {
                    hive.Unload();
                }
                finally
                {
                    hive.Dispose();
                }
            }
        }
    }

    private void ScanMountedHiveRecursive(IMountedHive hive, string subKey, IReadOnlyList<string> piiMarkers, AuditContext ctx)
    {
        ctx.ScannedRegistryKeyCount++;
        foreach (var val in hive.EnumerateValues(subKey))
        {
            var text = ExtractRegistryStringText(val);
            if (string.IsNullOrEmpty(text))
            {
                continue;
            }

            foreach (var marker in piiMarkers)
            {
                if (text.Contains(marker, StringComparison.OrdinalIgnoreCase))
                {
                    ctx.Add(
                        ForensicCategory.DefaultHiveLeak,
                        AuditSeverity.High,
                        $@"Default\NTUSER.DAT\{subKey}::{val.Name}",
                        "DefaultHivePersonalPathLeak",
                        $"Default user hive value '{val.Name}' contains a residual seller identifier/path ([REDACTED]).",
                        ComputeSha256Prefix(text),
                        "Remove or normalize the offending value in C:\\Users\\Default\\NTUSER.DAT.");
                    break;
                }
            }
        }

        foreach (var child in hive.EnumerateSubKeys(subKey))
        {
            var nextPath = string.IsNullOrEmpty(subKey) ? child : $@"{subKey}\{child}";
            ScanMountedHiveRecursive(hive, nextPath, piiMarkers, ctx);
        }
    }

    private async Task AuditWindhawkAsync(
        IReadOnlyList<string> piiMarkers,
        AuditContext ctx,
        CancellationToken cancellationToken)
    {
        if (piiMarkers.Count == 0)
        {
            return;
        }

        if (_platform.RegistryService.KeyExists(RegistryHive.Hklm, WindhawkSanitizer.DefaultRegistryRoot))
        {
            ScanRegistryForWindhawkLeaks(WindhawkSanitizer.DefaultRegistryRoot, piiMarkers, ctx);
        }

        if (_platform.FileSystem.DirectoryExists(WindhawkSanitizer.DefaultProgramDataRoot))
        {
            foreach (var file in _platform.FileSystem.EnumerateFiles(WindhawkSanitizer.DefaultProgramDataRoot, "*", recursive: true))
            {
                cancellationToken.ThrowIfCancellationRequested();
                var info = _platform.FileSystem.GetEntryInfo(file);
                if (info is null || info.IsDirectory || info.IsSymlinkOrReparsePoint || info.SizeBytes > MaxScannedFileBytes)
                {
                    continue;
                }

                if (!ScannableTextExtensions.Contains(WindowsPathNormalizer.GetExtension(file)))
                {
                    continue;
                }

                ctx.ScannedFileCount++;
                var content = await _platform.FileSystem.ReadAllTextAsync(file, cancellationToken).ConfigureAwait(false);
                foreach (var marker in piiMarkers)
                {
                    if (content.Contains(marker, StringComparison.OrdinalIgnoreCase))
                    {
                        ctx.Add(
                            ForensicCategory.WindhawkPersonalPath,
                            AuditSeverity.High,
                            file,
                            "WindhawkFilePersonalPathLeak",
                            "Windhawk configuration file contains a hardcoded seller path or identifier ([REDACTED]).",
                            ComputeSha256Prefix(marker),
                            "Run WindhawkSanitizer or manually remove personal paths from C:\\ProgramData\\Windhawk.");
                        break;
                    }
                }
            }
        }
    }

    private void ScanRegistryForWindhawkLeaks(string subKey, IReadOnlyList<string> piiMarkers, AuditContext ctx)
    {
        ctx.ScannedRegistryKeyCount++;
        foreach (var val in _platform.RegistryService.EnumerateValues(RegistryHive.Hklm, subKey))
        {
            var text = ExtractRegistryStringText(val);
            if (string.IsNullOrEmpty(text))
            {
                continue;
            }

            foreach (var marker in piiMarkers)
            {
                if (text.Contains(marker, StringComparison.OrdinalIgnoreCase))
                {
                    ctx.Add(
                        ForensicCategory.WindhawkPersonalPath,
                        AuditSeverity.High,
                        $@"HKLM\{subKey}::{val.Name}",
                        "WindhawkRegistryPersonalPathLeak",
                        $"Windhawk registry setting '{val.Name}' contains a residual seller path ([REDACTED]).",
                        ComputeSha256Prefix(text),
                        "Remove personal path values from HKLM\\SOFTWARE\\Windhawk.");
                    break;
                }
            }
        }

        foreach (var child in _platform.RegistryService.EnumerateSubKeys(RegistryHive.Hklm, subKey))
        {
            ScanRegistryForWindhawkLeaks($@"{subKey}\{child}", piiMarkers, ctx);
        }
    }

    private void AuditUserEcosystemArtifacts(AuditContext ctx)
    {
        if (!_platform.FileSystem.DirectoryExists(@"C:\Users"))
        {
            return;
        }

        foreach (var userDir in _platform.FileSystem.EnumerateDirectories(@"C:\Users", "*", recursive: false))
        {
            var folderName = WindowsPathNormalizer.GetFileName(userDir);
            if (string.Equals(folderName, "Default", StringComparison.OrdinalIgnoreCase)
                || string.Equals(folderName, "Default User", StringComparison.OrdinalIgnoreCase)
                || string.Equals(folderName, "All Users", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            CheckForbiddenDirOrFile($@"{userDir}\.gemini", ForensicCategory.AntigravityArtifact, AuditSeverity.Critical, "AntigravityGeminiResidual", ctx);
            CheckForbiddenDirOrFile($@"{userDir}\AppData\Roaming\Antigravity", ForensicCategory.AntigravityArtifact, AuditSeverity.High, "AntigravityAppDataResidual", ctx);

            CheckForbiddenDirOrFile($@"{userDir}\.ssh", ForensicCategory.SshOrGpgKey, AuditSeverity.Critical, "SshDirectoryResidual", ctx);
            CheckForbiddenDirOrFile($@"{userDir}\.gnupg", ForensicCategory.SshOrGpgKey, AuditSeverity.Critical, "GpgDirectoryResidual", ctx);

            CheckForbiddenDirOrFile($@"{userDir}\AppData\Local\BraveSoftware\Brave-Browser\User Data", ForensicCategory.BrowserProfile, AuditSeverity.High, "BraveProfileResidual", ctx);
            CheckForbiddenDirOrFile($@"{userDir}\AppData\Local\Google\Chrome\User Data", ForensicCategory.BrowserProfile, AuditSeverity.High, "ChromeProfileResidual", ctx);
            CheckForbiddenDirOrFile($@"{userDir}\AppData\Local\Microsoft\Edge\User Data", ForensicCategory.BrowserProfile, AuditSeverity.High, "EdgeProfileResidual", ctx);

            CheckForbiddenDirOrFile($@"{userDir}\AppData\Roaming\discord", ForensicCategory.GamingOrCommsLeftover, AuditSeverity.High, "DiscordProfileResidual", ctx);
            CheckForbiddenDirOrFile($@"{userDir}\AppData\Local\Steam", ForensicCategory.GamingOrCommsLeftover, AuditSeverity.High, "SteamLocalResidual", ctx);
            CheckForbiddenDirOrFile($@"{userDir}\AppData\Local\EpicGamesLauncher", ForensicCategory.GamingOrCommsLeftover, AuditSeverity.High, "EpicLauncherResidual", ctx);
            CheckForbiddenDirOrFile($@"{userDir}\AppData\Roaming\PhoneBox", ForensicCategory.GamingOrCommsLeftover, AuditSeverity.Critical, "PhoneBoxResidual", ctx);
            CheckForbiddenDirOrFile($@"{userDir}\AppData\Local\PhoneBox", ForensicCategory.GamingOrCommsLeftover, AuditSeverity.Critical, "PhoneBoxLocalResidual", ctx);
        }
    }

    private void CheckForbiddenDirOrFile(
        string path,
        ForensicCategory category,
        AuditSeverity severity,
        string ruleName,
        AuditContext ctx)
    {
        if (_platform.FileSystem.DirectoryExists(path) || _platform.FileSystem.FileExists(path))
        {
            ctx.ScannedFileCount++;
            ctx.Add(
                category,
                severity,
                path,
                ruleName,
                $"Forbidden personal/application artifact detected at '{path}'.",
                ComputeSha256Prefix(path),
                $"Delete '{path}' completely before handing over the PC.");
        }
    }

    private void AuditSearchIndex(AuditContext ctx)
    {
        const string searchDir = @"C:\ProgramData\Microsoft\Search\Data\Applications\Windows";
        if (!_platform.FileSystem.DirectoryExists(searchDir))
        {
            return;
        }

        foreach (var file in _platform.FileSystem.EnumerateFiles(searchDir, "*", recursive: false))
        {
            var name = WindowsPathNormalizer.GetFileName(file);
            if (string.Equals(name, "Windows.edb", StringComparison.OrdinalIgnoreCase)
                || name.StartsWith("Windows.db", StringComparison.OrdinalIgnoreCase))
            {
                ctx.ScannedFileCount++;
                ctx.Add(
                    ForensicCategory.SearchIndexArtifact,
                    AuditSeverity.High,
                    file,
                    "ResidualWindowsSearchIndex",
                    $"Residual Windows Search Index database '{name}' was not reset.",
                    ComputeSha256Prefix(file),
                    "Stop WSearch, delete Windows.edb and Windows.db*, and restart WSearch.");
            }
        }
    }

    private void AuditPrefetchWerAndDumps(string? sellerSid, AuditContext ctx)
    {
        CheckArtifactDirectoryNonEmpty(@"C:\Windows\Prefetch", "*.pf", ForensicCategory.PrefetchOrWerOrDump, AuditSeverity.High, "ResidualPrefetchArtifact", ctx);
        CheckArtifactDirectoryNonEmpty(@"C:\Windows\Minidump", "*.dmp", ForensicCategory.PrefetchOrWerOrDump, AuditSeverity.High, "ResidualMinidumpArtifact", ctx);
        CheckArtifactDirectoryNonEmpty(@"C:\ProgramData\Microsoft\Windows\WER\ReportArchive", "*", ForensicCategory.PrefetchOrWerOrDump, AuditSeverity.Warning, "ResidualWerArchive", ctx);
        CheckArtifactDirectoryNonEmpty(@"C:\ProgramData\Microsoft\Windows\WER\ReportQueue", "*", ForensicCategory.PrefetchOrWerOrDump, AuditSeverity.Warning, "ResidualWerQueue", ctx);

        if (!string.IsNullOrWhiteSpace(sellerSid))
        {
            var bamKey = $@"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{sellerSid}";
            ctx.ScannedRegistryKeyCount++;
            if (_platform.RegistryService.KeyExists(RegistryHive.Hklm, bamKey))
            {
                ctx.Add(
                    ForensicCategory.PrefetchOrWerOrDump,
                    AuditSeverity.High,
                    $@"HKLM\{bamKey}",
                    "ResidualBamUserState",
                    "Residual BAM execution history key still present for seller SID.",
                    ComputeSha256Prefix(sellerSid),
                    "Delete the seller SID key under HKLM\\SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings.");
            }
        }
    }

    private void AuditDeliveryOptimization(AuditContext ctx)
    {
        CheckArtifactDirectoryNonEmpty(
            @"C:\Windows\SoftwareDistribution\DeliveryOptimization\Cache",
            "*",
            ForensicCategory.EventLogOrDeliveryOpt,
            AuditSeverity.Warning,
            "ResidualDeliveryOptimizationCache",
            ctx);
    }

    private void CheckArtifactDirectoryNonEmpty(
        string dirPath,
        string pattern,
        ForensicCategory category,
        AuditSeverity severity,
        string ruleName,
        AuditContext ctx)
    {
        if (!_platform.FileSystem.DirectoryExists(dirPath))
        {
            return;
        }

        var files = _platform.FileSystem.EnumerateFiles(dirPath, pattern, recursive: true);
        if (files.Count > 0)
        {
            ctx.ScannedFileCount += files.Count;
            ctx.Add(
                category,
                severity,
                files[0],
                ruleName,
                $"Found {files.Count} residual artifact file(s) in '{dirPath}'.",
                ComputeSha256Prefix(files[0]),
                $"Clear all files under '{dirPath}'.");
        }
    }

    private async Task AuditCredentialsAndOpenSshAsync(AuditContext ctx, CancellationToken cancellationToken)
    {
        var credCount = await _platform.SystemStateProvider.CountStoredCredentialsAsync(cancellationToken).ConfigureAwait(false);
        if (credCount > 0)
        {
            ctx.Add(
                ForensicCategory.CredentialOrOpenSshAgent,
                AuditSeverity.Critical,
                "WindowsCredentialManager",
                "ResidualStoredCredentials",
                $"Detected {credCount} stored Credential Manager / Web Vault entry/entries.",
                null,
                "Purge all Windows Credential Manager and Web Vault entries.");
        }

        ctx.ScannedRegistryKeyCount++;
        if (_platform.RegistryService.KeyExists(RegistryHive.Hkcu, @"Software\OpenSSH\Agent\Keys"))
        {
            ctx.Add(
                ForensicCategory.CredentialOrOpenSshAgent,
                AuditSeverity.Critical,
                @"HKCU\Software\OpenSSH\Agent\Keys",
                "ResidualOpenSshAgentKeys",
                "Residual Windows OpenSSH Agent\\Keys registry store detected.",
                null,
                "Run 'ssh-add -D' and delete HKCU\\Software\\OpenSSH\\Agent\\Keys.");
        }
    }

    private async Task AuditWifiAndBluetoothAsync(AuditContext ctx, CancellationToken cancellationToken)
    {
        var wifi = await _platform.SystemStateProvider.ListWifiProfilesAsync(cancellationToken).ConfigureAwait(false);
        if (wifi.Count > 0)
        {
            ctx.Add(
                ForensicCategory.WifiOrBluetooth,
                AuditSeverity.High,
                "WindowsWlanProfiles",
                "ResidualWifiProfiles",
                $"Detected {wifi.Count} saved Wi-Fi profile(s).",
                null,
                "Run 'netsh wlan delete profile name=*' to remove saved wireless credentials.");
        }

        var bt = await _platform.SystemStateProvider.ListBluetoothPairingsAsync(cancellationToken).ConfigureAwait(false);
        if (bt.Count > 0)
        {
            ctx.Add(
                ForensicCategory.WifiOrBluetooth,
                AuditSeverity.Warning,
                @"HKLM\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices",
                "ResidualBluetoothPairings",
                $"Detected {bt.Count} saved Bluetooth device pairing(s).",
                null,
                "Remove paired Bluetooth devices before PC handover.");
        }
    }

    private async Task AuditFilesForPiiAndSecretsAsync(
        IReadOnlyList<string> piiMarkers,
        string? excludedOutputDir,
        AuditContext ctx,
        CancellationToken cancellationToken)
    {
        var roots = new[] { @"C:\Users", @"C:\ProgramData" };
        foreach (var root in roots)
        {
            if (!_platform.FileSystem.DirectoryExists(root))
            {
                continue;
            }

            IReadOnlyList<string> files;
            try
            {
                files = _platform.FileSystem.EnumerateFiles(root, "*", recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                continue;
            }

            foreach (var file in files)
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (IsInsideExcludedDirectory(file, excludedOutputDir)
                    || IsAuditReportFile(file)
                    || file.StartsWith(WindhawkSanitizer.DefaultProgramDataRoot + "\\", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var info = _platform.FileSystem.GetEntryInfo(file);
                if (info is null || info.IsDirectory || info.IsSymlinkOrReparsePoint || info.SizeBytes == 0 || info.SizeBytes > MaxScannedFileBytes)
                {
                    continue;
                }

                var ext = WindowsPathNormalizer.GetExtension(file);
                if (!ScannableTextExtensions.Contains(ext) && !string.IsNullOrEmpty(ext))
                {
                    continue;
                }

                ctx.ScannedFileCount++;
                string content;
                try
                {
                    content = await _platform.FileSystem.ReadAllTextAsync(file, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    ctx.Add(
                        ForensicCategory.LockedSystemArtifactInconclusive,
                        AuditSeverity.Warning,
                        file,
                        "LockedFileInconclusive",
                        _logRedactor.Redact($"Could not read file during audit: {ex.Message}"),
                        null,
                        "Inspect or remove this locked file offline or in WinRE.");
                    continue;
                }

                foreach (var (ruleName, regex) in SecretTokenPatterns)
                {
                    var match = regex.Match(content);
                    if (!match.Success)
                    {
                        continue;
                    }

                    var rawSecret = match.Value;
                    _logRedactor.RegisterSecret(rawSecret);
                    var redactedToken = _logRedactor.RedactTokenMatch(rawSecret);

                    ctx.Add(
                        ForensicCategory.SecretTokenMatch,
                        AuditSeverity.Critical,
                        file,
                        ruleName,
                        $"Detected {ruleName} secret pattern: {redactedToken}",
                        ComputeSha256Prefix(rawSecret),
                        $"Securely delete '{file}' and rotate the exposed credential immediately.");
                }

                foreach (var marker in piiMarkers)
                {
                    if (content.Contains(marker, StringComparison.OrdinalIgnoreCase))
                    {
                        ctx.Add(
                            ForensicCategory.PiiIdentifierMatch,
                            AuditSeverity.High,
                            file,
                            "ResidualPiiMarker",
                            $"Matched configured seller identifier/email in '{WindowsPathNormalizer.GetFileName(file)}' ([REDACTED]).",
                            ComputeSha256Prefix(marker),
                            $"Inspect and remove or sanitize '{file}'.");
                        break;
                    }
                }
            }
        }
    }

    private async Task AuditLocalVssShadowsAsync(AuditContext ctx, CancellationToken cancellationToken)
    {
        var shadowCount = await _platform.VssIntegrationService.CountLocalShadowCopiesAsync("C:", cancellationToken)
            .ConfigureAwait(false);
        var hostInfo = await _platform.SystemStateProvider.GetSystemHostInfoAsync(cancellationToken)
            .ConfigureAwait(false);
        var effectiveCount = Math.Max(shadowCount, hostInfo.LocalVssShadowCount);

        if (effectiveCount > 0)
        {
            ctx.Add(
                ForensicCategory.LocalVssShadowWarning,
                AuditSeverity.Warning,
                "VSS:C:",
                "LocalVssShadowsPresent",
                $"Detected {effectiveCount} local Volume Shadow Copy snapshot(s) on C: that may retain historical seller files.",
                null,
                "After verifying your external backup, opt in to '--purge-vss-shadows --ack-vss-purge' or run 'vssadmin delete shadows /for=C: /all'.");
        }
    }

    private void AuditLockedSystemArtifacts(AuditContext ctx)
    {
        var lockedSystemPaths = new[]
        {
            @"C:\Windows\AppCompat\Programs\Amcache.hve",
            @"C:\Windows\System32\sru\SRUDB.dat"
        };

        foreach (var path in lockedSystemPaths)
        {
            if (_platform.FileSystem.FileExists(path))
            {
                ctx.ScannedFileCount++;
                ctx.Add(
                    ForensicCategory.LockedSystemArtifactInconclusive,
                    AuditSeverity.Warning,
                    path,
                    "KernelLockedSystemForensicHive",
                    $"System-locked forensic hive '{WindowsPathNormalizer.GetFileName(path)}' cannot be scrubbed from a live Windows session.",
                    ComputeSha256Prefix(path),
                    "For zero-trace forensic disposal, perform an offline WinRE clean install or NVMe Secure Erase.");
            }
        }
    }

    private async Task AuditCustomAndManifestForbiddenPathsAsync(
        AuditRequest request,
        string? sellerUser,
        AuditContext ctx,
        CancellationToken cancellationToken)
    {
        var seen = new HashSet<string>(WindowsPathNormalizer.PathComparer);
        foreach (var customPath in request.CustomForbiddenPaths)
        {
            if (string.IsNullOrWhiteSpace(customPath))
            {
                continue;
            }

            if (!WindowsPathNormalizer.TryNormalize(customPath, out var normalized, out _))
            {
                continue;
            }

            if (seen.Add(normalized) && (_platform.FileSystem.FileExists(normalized) || _platform.FileSystem.DirectoryExists(normalized)))
            {
                ctx.ScannedFileCount++;
                ctx.Add(
                    ForensicCategory.CustomForbiddenPath,
                    AuditSeverity.High,
                    normalized,
                    "CustomForbiddenPathPresent",
                    $"User-specified forbidden path still exists: '{normalized}'.",
                    ComputeSha256Prefix(normalized),
                    $"Delete '{normalized}' before handing over the PC.");
            }
        }

        if (_manifestEngine is not null && !string.IsNullOrWhiteSpace(request.ManifestsDirectory) && !string.IsNullOrWhiteSpace(sellerUser))
        {
            try
            {
                var manifests = await _manifestEngine.LoadAllAsync(request.ManifestsDirectory, null, cancellationToken)
                    .ConfigureAwait(false);
                var sellerProfile = $@"C:\Users\{sellerUser}";
                foreach (var m in manifests)
                {
                    if (m.AuditRules is null)
                    {
                        continue;
                    }

                    foreach (var template in m.AuditRules.ForbiddenPaths)
                    {
                        var resolved = _manifestEngine.ResolvePathTemplate(template, sellerProfile);
                        if (resolved.Contains('*') || !seen.Add(resolved))
                        {
                            continue;
                        }

                        if (_platform.FileSystem.FileExists(resolved) || _platform.FileSystem.DirectoryExists(resolved))
                        {
                            ctx.ScannedFileCount++;
                            var alreadyFlagged = ctx.Findings.Any(f => string.Equals(f.Location, resolved, StringComparison.OrdinalIgnoreCase));
                            if (!alreadyFlagged)
                            {
                                ctx.Add(
                                    ForensicCategory.CustomForbiddenPath,
                                    AuditSeverity.High,
                                    resolved,
                                    $"ManifestForbiddenPath:{m.Id}",
                                    $"Manifest '{m.Id}' audit rule detected residual forbidden path.",
                                    ComputeSha256Prefix(resolved),
                                    $"Remove '{resolved}' before PC handover.");
                            }
                        }
                    }
                }
            }
            catch (WinShiftException)
            {
                // Ignore optional manifest load failure during standalone audit.
            }
        }
    }

    private string ComputeReportDigest(
        string reportId,
        DateTimeOffset auditedAtUtc,
        string machineName,
        AuditVerdict verdict,
        IReadOnlyList<AuditFinding> findings)
    {
        var sb = new StringBuilder();
        sb.Append(reportId).Append('|')
          .Append(auditedAtUtc.ToUniversalTime().ToString("O")).Append('|')
          .Append(machineName).Append('|')
          .Append(verdict).Append('|')
          .Append(findings.Count);

        foreach (var f in findings)
        {
            sb.Append('\n').Append(f.Id).Append('|').Append(f.Category).Append('|').Append(f.Severity)
              .Append('|').Append(f.Location).Append('|').Append(f.RuleName).Append('|').Append(f.RedactedEvidence);
        }

        return _checksumService.ComputeBytesSha256(Encoding.UTF8.GetBytes(sb.ToString()));
    }

    private static List<string> BuildPiiMarkers(
        string? sellerUser,
        string? sellerSid,
        IReadOnlyList<string> emails,
        IReadOnlyList<string> customIdentifiers)
    {
        var markers = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddMarker(string? value)
        {
            if (!string.IsNullOrWhiteSpace(value))
            {
                var trimmed = value.Trim();
                if (trimmed.Length >= 3 && seen.Add(trimmed))
                {
                    markers.Add(trimmed);
                }
            }
        }

        AddMarker(sellerUser);
        AddMarker(sellerSid);
        foreach (var email in emails)
        {
            AddMarker(email);
        }

        foreach (var custom in customIdentifiers)
        {
            AddMarker(custom);
        }

        return markers;
    }

    private static string? NormalizeOptionalDir(string? dir)
    {
        if (string.IsNullOrWhiteSpace(dir))
        {
            return null;
        }

        return WindowsPathNormalizer.TryNormalize(dir, out var normalized, out _)
            ? normalized.TrimEnd('\\')
            : null;
    }

    private static bool IsInsideExcludedDirectory(string filePath, string? excludedDir)
    {
        if (string.IsNullOrEmpty(excludedDir))
        {
            return false;
        }

        return filePath.StartsWith(excludedDir + "\\", StringComparison.OrdinalIgnoreCase)
            || string.Equals(filePath, excludedDir, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsAuditReportFile(string filePath)
    {
        var name = WindowsPathNormalizer.GetFileName(filePath);
        return string.Equals(name, "audit-report.json", StringComparison.OrdinalIgnoreCase)
            || string.Equals(name, "audit-report.html", StringComparison.OrdinalIgnoreCase);
    }

    private static string? ExtractRegistryStringText(RegistryValueData val)
    {
        return val.Kind switch
        {
            RegistryValueKind.String or RegistryValueKind.ExpandString => val.StringValue,
            RegistryValueKind.MultiString when val.MultiStringValue is not null => string.Join("\n", val.MultiStringValue),
            _ => null
        };
    }

    private static string ComputeSha256Prefix(string text)
    {
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(Encoding.UTF8.GetBytes(text), hash);
        return SecurityUtilities.ToLowerHex(hash)[..12];
    }

    private sealed class AuditContext
    {
        private int _nextId = 1;

        public List<AuditFinding> Findings { get; } = [];
        public int ScannedFileCount { get; set; }
        public int ScannedRegistryKeyCount { get; set; }

        public void Add(
            ForensicCategory category,
            AuditSeverity severity,
            string location,
            string ruleName,
            string redactedEvidence,
            string? evidenceSha256Prefix,
            string remediation)
        {
            Findings.Add(new AuditFinding(
                Id: $"F-{_nextId++:D4}",
                Category: category,
                Severity: severity,
                Location: location,
                RuleName: ruleName,
                RedactedEvidence: redactedEvidence,
                EvidenceSha256Prefix: evidenceSha256Prefix,
                Remediation: remediation));
        }
    }
}
