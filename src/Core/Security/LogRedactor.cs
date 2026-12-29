using System.Text;
using System.Text.RegularExpressions;
using WinShift.Core.Abstractions.Services;

namespace WinShift.Core.Security;

internal sealed record SecretPatternDefinition(string Name, Regex Pattern, string Replacement);

/// <summary>
/// Thread-safe secret &amp; credential redactor using interval-merged registered-secret matching
/// and 17 ordered <see cref="RegexOptions.NonBacktracking"/> built-in patterns.
/// </summary>
public sealed class LogRedactor : ILogRedactor
{
    public const string RedactedPlaceholder = "[REDACTED]";

    private const RegexOptions LinearOptions = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant;
    private const RegexOptions LinearIgnoreCaseOptions = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase;

    private static readonly TimeSpan RegexTimeout = TimeSpan.FromSeconds(2);

    private const string SensitiveKeyNames =
        @"passphrase|password|passwd|pwd|api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|oauth[_-]?token|session[_-]?token|private[_-]?key|aws[_-]?secret[_-]?access[_-]?key";

    private static readonly Regex EmbeddedUrlCredentialsRegex = new(
        @"(?<scheme>\b(?:rtsp|rtsps|https?|ftps?|sftp|ssh|smb|amqps?|postgres(?:ql)?|mongodb(?:\+srv)?|rediss?)://)[^\s/@""':<>]+:[^\s/@""'<>]+@",
        LinearIgnoreCaseOptions,
        RegexTimeout);

    private static readonly SecretPatternDefinition[] Patterns =
    [
        new(
            "PrivateKeyBlock",
            new Regex(
                @"-----BEGIN (?:[A-Z0-9-]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:[A-Z0-9-]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----",
                LinearOptions,
                RegexTimeout),
            RedactedPlaceholder),
        new(
            "PrivateKeyHeader",
            new Regex(
                @"-----BEGIN (?:[A-Z0-9-]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----",
                LinearOptions,
                RegexTimeout),
            RedactedPlaceholder),
        new(
            "AgeSecretKey",
            new Regex(
                @"\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b",
                LinearOptions,
                RegexTimeout),
            RedactedPlaceholder),
        new(
            "GitHubToken",
            new Regex(
                @"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9]{20,}_[A-Za-z0-9]{50,})\b",
                LinearOptions,
                RegexTimeout),
            RedactedPlaceholder),
        new(
            "AnthropicApiKey",
            new Regex(
                @"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{20,}\b",
                LinearOptions,
                RegexTimeout),
            RedactedPlaceholder),
        new(
            "OpenAiApiKey",
            new Regex(
                @"\bsk-(?:(?:proj|svcacct|admin|None)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{8,}T3BlbkFJ[A-Za-z0-9]{8,})\b",
                LinearOptions,
                RegexTimeout),
            RedactedPlaceholder),
        new(
            "GoogleApiKey",
            new Regex(
                @"\bAIza[0-9A-Za-z_-]{35}\b",
                LinearOptions,
                RegexTimeout),
            RedactedPlaceholder),
        new(
            "AwsAccessKeyId",
            new Regex(
                @"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b",
                LinearOptions,
                RegexTimeout),
            RedactedPlaceholder),
        new(
            "SlackToken",
            new Regex(
                @"\b(?:xox[baprs]-[0-9A-Za-z-]{10,}|xapp-\d-[A-Z0-9]+-\d+-[a-z0-9]+)\b",
                LinearOptions,
                RegexTimeout),
            RedactedPlaceholder),
        new(
            "DiscordDpapiMarker",
            new Regex(
                @"\bdQw4w9WgXcQ:[A-Za-z0-9+/=]{20,}",
                LinearOptions,
                RegexTimeout),
            RedactedPlaceholder),
        new(
            "DiscordPlaintextToken",
            new Regex(
                @"\b(?:mfa\.[A-Za-z0-9_-]{84}|[MNO][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40})\b",
                LinearOptions,
                RegexTimeout),
            RedactedPlaceholder),
        new(
            "AuthorizationHeader",
            new Regex(
                @"(?<prefix>\bAuthorization\s*[:=]\s*(?:Bearer|Basic|Token|Digest)\s+)[^\s""';,<>]+",
                LinearIgnoreCaseOptions,
                RegexTimeout),
            "${prefix}" + RedactedPlaceholder),
        new(
            "JwtToken",
            new Regex(
                @"\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b",
                LinearOptions,
                RegexTimeout),
            RedactedPlaceholder),
        new(
            "EmbeddedUrlCredentials",
            EmbeddedUrlCredentialsRegex,
            "${scheme}" + RedactedPlaceholder + "@"),
        new(
            "QuotedDoubleKeyValueSecret",
            new Regex(
                $@"(?<prefix>(?:[""']?\b(?:{SensitiveKeyNames})\b[""']?\s*[:=]\s*""))(?:\\.|[^""\\\r\n])+(?<suffix>"")",
                LinearIgnoreCaseOptions,
                RegexTimeout),
            "${prefix}" + RedactedPlaceholder + "${suffix}"),
        new(
            "QuotedSingleKeyValueSecret",
            new Regex(
                $@"(?<prefix>(?:[""']?\b(?:{SensitiveKeyNames})\b[""']?\s*[:=]\s*'))(?:\\.|[^'\\\r\n])+(?<suffix>')",
                LinearIgnoreCaseOptions,
                RegexTimeout),
            "${prefix}" + RedactedPlaceholder + "${suffix}"),
        new(
            "UnquotedKeyValueSecret",
            new Regex(
                $@"(?<prefix>\b(?:{SensitiveKeyNames})\b\s*[:=]\s*)(?:\[REDACTED\]|[^\s""'`;,<>}}\]]+)",
                LinearIgnoreCaseOptions,
                RegexTimeout),
            "${prefix}" + RedactedPlaceholder)
    ];

    private static readonly string[] KnownTokenPrefixes =
    [
        "dQw4w9WgXcQ:",
        "sk-ant-admin",
        "github_pat_",
        "sk-svcacct-",
        "sk-ant-api",
        "sk-admin-",
        "sk-proj-",
        "sk-None-",
        "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "xapp-",
        "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
        "AIza", "AKIA", "ASIA", "ABIA", "ACCA",
        "mfa.", "sk-", "eyJ"
    ];

    private readonly object _sync = new();
    private readonly HashSet<string> _registeredSecrets = new(StringComparer.Ordinal);
    private volatile string[] _sortedSecretsSnapshot = [];

    internal static IReadOnlyList<SecretPatternDefinition> BuiltInPatterns => Patterns;

    public void RegisterSecret(string? secret)
    {
        if (string.IsNullOrWhiteSpace(secret))
        {
            return;
        }

        lock (_sync)
        {
            if (_registeredSecrets.Add(secret))
            {
                _sortedSecretsSnapshot = _registeredSecrets
                    .OrderByDescending(static s => s.Length)
                    .ThenBy(static s => s, StringComparer.Ordinal)
                    .ToArray();
            }
        }
    }

    public string Redact(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return input ?? string.Empty;
        }

        var current = ReplaceRegisteredSecrets(input, _sortedSecretsSnapshot);

        for (var i = 0; i < Patterns.Length; i++)
        {
            var rule = Patterns[i];
            current = rule.Pattern.Replace(current, rule.Replacement);
        }

        return current;
    }

    public string RedactTokenMatch(string rawToken)
    {
        if (string.IsNullOrWhiteSpace(rawToken))
        {
            return RedactedPlaceholder;
        }

        if (rawToken.Contains('\r', StringComparison.Ordinal)
            || rawToken.Contains('\n', StringComparison.Ordinal)
            || rawToken.Contains("-----BEGIN ", StringComparison.OrdinalIgnoreCase))
        {
            return RedactedPlaceholder;
        }

        var secrets = _sortedSecretsSnapshot;
        for (var i = 0; i < secrets.Length; i++)
        {
            if (rawToken.Contains(secrets[i], StringComparison.Ordinal))
            {
                return RedactedPlaceholder;
            }
        }

        if (EmbeddedUrlCredentialsRegex.IsMatch(rawToken))
        {
            return Redact(rawToken);
        }

        foreach (var prefix in KnownTokenPrefixes)
        {
            if (rawToken.StartsWith(prefix, StringComparison.Ordinal))
            {
                // Require at least 8 hidden characters between prefix and 4-char suffix.
                if (rawToken.Length >= prefix.Length + 12)
                {
                    return $"{prefix}****{rawToken[^4..]}";
                }

                return RedactedPlaceholder;
            }
        }

        // Generic token: 4-char prefix + at least 8 hidden chars + 4-char suffix => >= 16 chars total.
        if (rawToken.Length >= 16)
        {
            return $"{rawToken[..4]}****{rawToken[^4..]}";
        }

        return RedactedPlaceholder;
    }

    private static string ReplaceRegisteredSecrets(string input, string[] secrets)
    {
        if (secrets.Length == 0)
        {
            return input;
        }

        List<(int Start, int End)>? intervals = null;

        for (var i = 0; i < secrets.Length; i++)
        {
            var secret = secrets[i];
            if (secret.Length > input.Length)
            {
                continue;
            }

            var searchPos = 0;
            while (searchPos <= input.Length - secret.Length)
            {
                var found = input.IndexOf(secret, searchPos, StringComparison.Ordinal);
                if (found < 0)
                {
                    break;
                }

                intervals ??= [];
                intervals.Add((found, found + secret.Length));
                searchPos = found + 1;
            }
        }

        if (intervals is null || intervals.Count == 0)
        {
            return input;
        }

        intervals.Sort(static (a, b) =>
        {
            var cmp = a.Start.CompareTo(b.Start);
            return cmp != 0 ? cmp : b.End.CompareTo(a.End);
        });

        var sb = new StringBuilder(input.Length);
        var cursor = 0;
        var mergedStart = intervals[0].Start;
        var mergedEnd = intervals[0].End;

        for (var i = 1; i < intervals.Count; i++)
        {
            var next = intervals[i];
            if (next.Start <= mergedEnd)
            {
                if (next.End > mergedEnd)
                {
                    mergedEnd = next.End;
                }
            }
            else
            {
                sb.Append(input, cursor, mergedStart - cursor);
                sb.Append(RedactedPlaceholder);
                cursor = mergedEnd;
                mergedStart = next.Start;
                mergedEnd = next.End;
            }
        }

        sb.Append(input, cursor, mergedStart - cursor);
        sb.Append(RedactedPlaceholder);
        if (mergedEnd < input.Length)
        {
            sb.Append(input, mergedEnd, input.Length - mergedEnd);
        }

        return sb.ToString();
    }
}
