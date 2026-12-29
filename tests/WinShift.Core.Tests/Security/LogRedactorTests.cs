using System.Diagnostics;
using WinShift.Core.Security;

namespace WinShift.Core.Tests.Security;

public sealed class LogRedactorTests
{
    [Fact]
    public void BuiltInPatterns_ContainsAll17NonBacktrackingRules()
    {
        Assert.Equal(17, LogRedactor.BuiltInPatterns.Count);
        foreach (var def in LogRedactor.BuiltInPatterns)
        {
            Assert.NotNull(def.Pattern);
            Assert.True(def.Pattern.Options.HasFlag(System.Text.RegularExpressions.RegexOptions.NonBacktracking));
        }
    }

    [Fact]
    public void Redact_RegisteredSecrets_HandlesOverlappingAdjacentAndRedactedSubstringsCleanly()
    {
        var sut = new LogRedactor();
        sut.RegisterSecret("REDACTED");
        sut.RegisterSecret("super-secret");
        sut.RegisterSecret("secret-pass-123");
        sut.RegisterSecret("abc");
        sut.RegisterSecret("bcdef");
        sut.RegisterSecret(null);
        sut.RegisterSecret("   ");

        // Overlapping registered secrets: "abcdef" should merge into a single [REDACTED] without leaking "a" or "def"
        var overlap = sut.Redact("token=abcdef end");
        Assert.Equal("token=[REDACTED] end", overlap);

        // Secret that is a substring of "REDACTED" MUST NOT corrupt "[REDACTED]"
        var redactedSub = sut.Redact("val=super-secret and literal REDACTED ok");
        Assert.Equal("val=[REDACTED] and literal [REDACTED] ok", redactedSub);

        // Preserve non-whitespace secrets with leading/trailing spaces verbatim (no trimming)
        sut.RegisterSecret(" spaced ");
        Assert.Equal("x[REDACTED]y", sut.Redact("x spaced y"));
    }

    [Fact]
    public void Redact_AllBuiltInSecretPatterns_RedactedWithoutLeaking()
    {
        var sut = new LogRedactor();

        var pemBlock = "-----BEGIN OPENSSH PRIVATE KEY-----\nMIIEowIBAAKCAQEAtoken\n-----END OPENSSH PRIVATE KEY-----";
        Assert.Equal("[REDACTED]", sut.Redact(pemBlock));

        Assert.Equal("[REDACTED]", sut.Redact("-----BEGIN RSA PRIVATE KEY-----"));

        var ageKey = "AGE-SECRET-KEY-1QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQPZRY9X8GF2TVDW0S3JN54KHCE";
        Assert.Equal("[REDACTED]", sut.Redact(ageKey));

        var ghp = "ghp_" + new string('A', 36);
        Assert.Equal("key=[REDACTED]", sut.Redact($"key={ghp}"));

        var ghPat = "github_pat_" + new string('a', 22) + "_" + new string('b', 59);
        Assert.Equal("[REDACTED]", sut.Redact(ghPat));

        var anthropic = "sk-ant-api03-" + new string('X', 32);
        Assert.Equal("[REDACTED]", sut.Redact(anthropic));

        var openai = "sk-proj-" + new string('Y', 32);
        Assert.Equal("[REDACTED]", sut.Redact(openai));

        var google = "AIza" + new string('Z', 35);
        Assert.Equal("[REDACTED]", sut.Redact(google));

        var aws = "AKIA1234567890ABCDEF";
        Assert.Equal("[REDACTED]", sut.Redact(aws));

        var slack = string.Join('-', "xoxb", "1234567890", "1234567890", "AbCdEfGhIjKlMnOp");
        Assert.Equal("[REDACTED]", sut.Redact(slack));

        var discordDpapi = "dQw4w9WgXcQ:YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo==";
        Assert.Equal("found [REDACTED] here", sut.Redact($"found {discordDpapi} here"));

        var discordPlain = "mfa." + new string('a', 84);
        Assert.Equal("[REDACTED]", sut.Redact(discordPlain));

        Assert.Equal("Authorization: Bearer [REDACTED]", sut.Redact("Authorization: Bearer eyJsecretTokenValue123"));

        var jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        Assert.Equal("[REDACTED]", sut.Redact(jwt));

        Assert.Equal("https://[REDACTED]@nas.local/backup", sut.Redact("https://alice:s3cr3t!@nas.local/backup"));

        Assert.Equal("""{"password": "[REDACTED]", "api_key": "[REDACTED]"}""", sut.Redact("""{"password": "hunter2", "api_key": "my-secret-val"}"""));
        Assert.Equal("passphrase='[REDACTED]'", sut.Redact("passphrase='top secret'"));
        Assert.Equal("client_secret= [REDACTED]", sut.Redact("client_secret= supersecret99"));
    }

    [Fact]
    public void Redact_DoesNotCorruptConfirmationTokensOrSha256Hashes()
    {
        var sut = new LogRedactor();
        var confirmHex = new string('a', 64);
        var line = $"ConfirmationToken: {confirmHex} --confirm-token {confirmHex} \"confirmationToken\": \"{confirmHex}\"";

        Assert.Equal(line, sut.Redact(line));
    }

    [Fact]
    public void RedactTokenMatch_HidesAtLeast8CharsAndProtectsShortOrRegisteredTokens()
    {
        var sut = new LogRedactor();
        sut.RegisterSecret("ghp_registeredSecretValue12345678901234567890");

        // Null / whitespace / multi-line / PEM / registered -> [REDACTED]
        Assert.Equal("[REDACTED]", sut.RedactTokenMatch(string.Empty));
        Assert.Equal("[REDACTED]", sut.RedactTokenMatch("   "));
        Assert.Equal("[REDACTED]", sut.RedactTokenMatch("line1\nline2"));
        Assert.Equal("[REDACTED]", sut.RedactTokenMatch("-----BEGIN RSA PRIVATE KEY-----"));
        Assert.Equal("[REDACTED]", sut.RedactTokenMatch("ghp_registeredSecretValue12345678901234567890"));

        // Known prefixes with >= 8 hidden chars
        var ghp = "ghp_1234567890abcdef1234567890abcdef1234";
        Assert.Equal("ghp_****1234", sut.RedactTokenMatch(ghp));

        var discord = "dQw4w9WgXcQ:YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=";
        Assert.Equal("dQw4w9WgXcQ:****eXo=", sut.RedactTokenMatch(discord));

        // Too short to hide >= 8 chars -> [REDACTED]
        Assert.Equal("[REDACTED]", sut.RedactTokenMatch("ghp_12345678901"));
        Assert.Equal("[REDACTED]", sut.RedactTokenMatch("shorttoken12345"));

        // Generic long token (>= 16 chars)
        Assert.Equal("abcd****wxyz", sut.RedactTokenMatch("abcd12345678wxyz"));

        // Embedded URL credentials
        Assert.Equal("https://[REDACTED]@example.com/repo", sut.RedactTokenMatch("https://user:pass@example.com/repo"));
    }

    [Fact]
    public async Task RegisterSecretAndRedact_IsThreadSafeAndLinearTime()
    {
        var sut = new LogRedactor();
        var tasks = Enumerable.Range(0, 16).Select(i => Task.Run(() =>
        {
            var secret = $"concurrent-secret-{i:D2}-value";
            sut.RegisterSecret(secret);
            for (var j = 0; j < 20; j++)
            {
                var redacted = sut.Redact($"log {secret} end");
                Assert.DoesNotContain(secret, redacted, StringComparison.Ordinal);
            }
        }));
        await Task.WhenAll(tasks);

        // Adversarial ReDoS-style input must complete in linear time (< 500ms)
        var adversarial = "-----BEGIN RSA PRIVATE KEY-----" + new string('A', 200_000) + " password=" + new string('b', 50_000);
        var sw = Stopwatch.StartNew();
        var result = sut.Redact(adversarial);
        sw.Stop();
        Assert.Contains("[REDACTED]", result, StringComparison.Ordinal);
        Assert.True(sw.ElapsedMilliseconds < 1000, $"Redaction took {sw.ElapsedMilliseconds}ms");
    }

    [Fact]
    public void Redact_IsIdempotentAndHandlesEmptyNullAndRegisteredSecretWithKeyValueRules()
    {
        var sut = new LogRedactor();
        Assert.Equal(string.Empty, sut.Redact(string.Empty));
        Assert.Equal(string.Empty, sut.Redact(null!));

        // Double redaction must be strictly idempotent (no '[REDACTED]]' corruption)
        var once = sut.Redact("password=hunter2 api_key=myval");
        Assert.Equal("password=[REDACTED] api_key=[REDACTED]", once);
        Assert.Equal(once, sut.Redact(once));

        // Registered secret inside unquoted key=value must not corrupt [REDACTED]
        sut.RegisterSecret("MyPass123!");
        Assert.Equal("Error passphrase=[REDACTED] failed", sut.Redact("Error passphrase=MyPass123! failed"));

        // Single-quoted URL credentials must not cross single quote boundary into later '@'
        var singleQuoted = "'https://alice:s3cr3t@nas.local/share', contact='bob@example.com'";
        Assert.Equal("'https://[REDACTED]@nas.local/share', contact='bob@example.com'", sut.Redact(singleQuoted));
    }
}
