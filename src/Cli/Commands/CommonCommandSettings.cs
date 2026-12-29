using System.ComponentModel;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Spectre.Console.Cli;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Execution;

namespace WinShift.Cli.Commands;

public abstract class CommonCommandSettings : CommandSettings
{
    [CommandOption("--manifests-dir <HOST_DIR>")]
    [Description("Host directory containing declarative YAML/JSON manifests.")]
    public string? ManifestsDir { get; init; }

    [CommandOption("--sandbox-root <HOST_DIR>")]
    [Description("Host directory for isolated FileBackedSandboxPlatform execution (zero host OS mutation).")]
    public string? SandboxRoot { get; init; }

    [CommandOption("--json")]
    [Description("Emit a single valid camelCase JSON object on stdout with zero ANSI output.")]
    public bool Json { get; init; }

    [CommandOption("--verbose")]
    [Description("Enable verbose redacted diagnostic logging on stderr.")]
    public bool Verbose { get; init; }
}

internal static class CliHelpers
{
    private static readonly JsonSerializerOptions PolicyFileJsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() }
    };

    public static WinShiftEngine CreateEngine(CommonCommandSettings settings)
    {
        return WinShiftEngine.Create(settings.SandboxRoot);
    }

    public static string? ResolveManifestsDirectory(string? explicitDir)
    {
        if (!string.IsNullOrWhiteSpace(explicitDir))
        {
            return explicitDir;
        }

        var cwdCandidate = Path.Combine(Environment.CurrentDirectory, "manifests");
        if (Directory.Exists(cwdCandidate))
        {
            return cwdCandidate;
        }

        var baseCandidate = Path.Combine(AppContext.BaseDirectory, "manifests");
        if (Directory.Exists(baseCandidate))
        {
            return baseCandidate;
        }

        return null;
    }

    public static byte[] ResolvePassphraseUtf8(
        string? passphraseEnv,
        string? passphraseFile,
        ILogRedactor redactor,
        bool required)
    {
        if (!string.IsNullOrWhiteSpace(passphraseEnv) && !string.IsNullOrWhiteSpace(passphraseFile))
        {
            throw new WinShiftException(
                "Specify either --passphrase-env or --passphrase-file, not both.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "CONFLICTING_PASSPHRASE_OPTIONS");
        }

        string? raw = null;

        if (!string.IsNullOrWhiteSpace(passphraseEnv))
        {
            raw = Environment.GetEnvironmentVariable(passphraseEnv);
            if (string.IsNullOrWhiteSpace(raw))
            {
                throw new WinShiftException(
                    $"Environment variable '{passphraseEnv}' is not set or empty.",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "PASSPHRASE_ENV_EMPTY");
            }
        }
        else if (!string.IsNullOrWhiteSpace(passphraseFile))
        {
            if (!File.Exists(passphraseFile))
            {
                throw new WinShiftException(
                    $"Passphrase file '{passphraseFile}' does not exist.",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "PASSPHRASE_FILE_NOT_FOUND");
            }

            raw = File.ReadAllText(passphraseFile, Encoding.UTF8);
            // Strip at most ONE trailing CRLF or LF (preserving intentional spaces inside passphrase).
            if (raw.EndsWith("\r\n", StringComparison.Ordinal))
            {
                raw = raw[..^2];
            }
            else if (raw.EndsWith('\n'))
            {
                raw = raw[..^1];
            }

            if (string.IsNullOrWhiteSpace(raw))
            {
                throw new WinShiftException(
                    "Passphrase file is empty or whitespace-only.",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "PASSPHRASE_EMPTY");
            }
        }
        else if (required)
        {
            if (Console.IsInputRedirected)
            {
                raw = Console.In.ReadLine();
            }

            if (string.IsNullOrWhiteSpace(raw))
            {
                throw new WinShiftException(
                    "A non-empty passphrase is required via --passphrase-env, --passphrase-file, or stdin.",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "PASSPHRASE_REQUIRED");
            }
        }

        if (string.IsNullOrEmpty(raw))
        {
            return [];
        }

        redactor.RegisterSecret(raw);
        return Encoding.UTF8.GetBytes(raw);
    }

    public static void ZeroSecretBytes(byte[]? secret)
    {
        if (secret is { Length: > 0 })
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    public static IReadOnlyList<string> ParseCsvComponents(string? csv)
    {
        if (string.IsNullOrWhiteSpace(csv))
        {
            return [];
        }

        return csv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(static s => !string.IsNullOrWhiteSpace(s))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public static BackupKind ParseBackupMode(string? mode)
    {
        return (mode ?? "full").Trim().ToLowerInvariant() switch
        {
            "snapshot" => BackupKind.FullSnapshot,
            "clone" => BackupKind.PersonalClone,
            "full" => BackupKind.CombinedSnapshotAndClone,
            _ => throw new WinShiftException(
                $"Invalid --mode '{mode}'. Expected 'snapshot', 'clone', or 'full'.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_BACKUP_MODE")
        };
    }

    public static SystemImageHookSpec? ParseTier2Hook(string? hook, string? target)
    {
        var normalized = (hook ?? "none").Trim().ToLowerInvariant();
        if (normalized == "none")
        {
            return null;
        }

        var kind = normalized switch
        {
            "wbadmin" => SystemImageHookKind.Wbadmin,
            "dism" => SystemImageHookKind.DismWim,
            _ => throw new WinShiftException(
                $"Invalid --tier2-hook '{hook}'. Expected 'none', 'wbadmin', or 'dism'.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_TIER2_HOOK")
        };

        if (string.IsNullOrWhiteSpace(target))
        {
            throw new WinShiftException(
                $"--tier2-target is required when --tier2-hook '{hook}' is specified.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "TIER2_TARGET_REQUIRED");
        }

        return new SystemImageHookSpec(kind, target);
    }

    public static IReadOnlyList<ResaleAppDecision> ParseResaleAppDecisions(
        string[]? policyArgs,
        string? policiesFile,
        string[]? confirmKeepIntactIds)
    {
        var confirmedSet = new HashSet<string>(
            (confirmKeepIntactIds ?? []).Where(static s => !string.IsNullOrWhiteSpace(s)).Select(static s => s.Trim()),
            StringComparer.OrdinalIgnoreCase);

        var map = new Dictionary<string, ResaleAppDecision>(StringComparer.OrdinalIgnoreCase);

        if (!string.IsNullOrWhiteSpace(policiesFile))
        {
            if (!File.Exists(policiesFile))
            {
                throw new WinShiftException(
                    $"App policies file '{policiesFile}' does not exist.",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "APP_POLICIES_FILE_NOT_FOUND");
            }

            try
            {
                var json = File.ReadAllText(policiesFile, Encoding.UTF8);
                var parsed = JsonSerializer.Deserialize<List<ResaleAppDecision>>(json, PolicyFileJsonOptions) ?? [];
                foreach (var item in parsed)
                {
                    if (string.IsNullOrWhiteSpace(item.AppId))
                    {
                        throw new WinShiftException(
                            "Every entry in --app-policies-file must declare a non-empty appId.",
                            WinShiftExitCode.InvalidArgumentsOrSchema,
                            "INVALID_APP_POLICIES_FILE");
                    }

                    var confirmed = item.ConfirmedNoPersonalData || confirmedSet.Contains(item.AppId);
                    map[item.AppId] = item with
                    {
                        AppName = string.IsNullOrWhiteSpace(item.AppName) ? item.AppId : item.AppName,
                        ConfirmedNoPersonalData = confirmed
                    };
                }
            }
            catch (JsonException ex)
            {
                throw new WinShiftException(
                    $"Failed to parse --app-policies-file JSON: {ex.Message}",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "INVALID_APP_POLICIES_FILE",
                    ex);
            }
        }

        if (policyArgs is not null)
        {
            foreach (var raw in policyArgs)
            {
                if (string.IsNullOrWhiteSpace(raw))
                {
                    continue;
                }

                var eqIdx = raw.IndexOf('=');
                if (eqIdx <= 0 || eqIdx == raw.Length - 1)
                {
                    throw new WinShiftException(
                        $"Invalid --app-policy '{raw}'. Expected format '<appId>=KeepClean|UninstallCompletely|KeepIntact'.",
                        WinShiftExitCode.InvalidArgumentsOrSchema,
                        "INVALID_APP_POLICY");
                }

                var appId = raw[..eqIdx].Trim();
                var policyText = raw[(eqIdx + 1)..].Trim();
                if (!Enum.TryParse<ResalePolicyChoice>(policyText, ignoreCase: true, out var policy) || !Enum.IsDefined(policy))
                {
                    throw new WinShiftException(
                        $"Invalid app policy '{policyText}' for '{appId}'. Expected KeepClean, UninstallCompletely, or KeepIntact.",
                        WinShiftExitCode.InvalidArgumentsOrSchema,
                        "INVALID_APP_POLICY");
                }

                var confirmed = confirmedSet.Contains(appId);
                map[appId] = new ResaleAppDecision(appId, appId, policy, confirmed);
            }
        }

        // Apply --confirm-keep-intact flags to any already-present decision.
        foreach (var confirmedId in confirmedSet)
        {
            if (map.TryGetValue(confirmedId, out var existing))
            {
                map[confirmedId] = existing with { ConfirmedNoPersonalData = true };
            }
        }

        return map.Values.OrderBy(static d => d.AppId, StringComparer.OrdinalIgnoreCase).ToArray();
    }
}
