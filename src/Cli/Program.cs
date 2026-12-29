using Spectre.Console.Cli;
using WinShift.Cli.Commands;
using WinShift.Cli.Formatting;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Security;

namespace WinShift.Cli;

internal static class Program
{
    public static async Task<int> Main(string[] args)
    {
        try
        {
            Console.OutputEncoding = new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        }
        catch (IOException)
        {
            // Ignore when stdout handle is unavailable in non-interactive hosts.
        }

        var jsonMode = args.Any(static a => string.Equals(a, "--json", StringComparison.OrdinalIgnoreCase));
        var fallbackRedactor = new LogRedactor();

        // Security & Safety Gate CLI guardrails: reject raw --passphrase and any gate-bypass flag with Exit 2.
        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (string.Equals(arg, "--passphrase", StringComparison.OrdinalIgnoreCase)
                || arg.StartsWith("--passphrase=", StringComparison.OrdinalIgnoreCase))
            {
                // Register adjacent secret value so it cannot leak in diagnostics.
                if (arg.Contains('=', StringComparison.Ordinal))
                {
                    fallbackRedactor.RegisterSecret(arg[(arg.IndexOf('=') + 1)..]);
                }
                else if (i + 1 < args.Length)
                {
                    fallbackRedactor.RegisterSecret(args[i + 1]);
                }

                return CliOutput.EmitError(
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "RAW_PASSPHRASE_FORBIDDEN",
                    "Passing raw secrets via --passphrase on the command line is forbidden. Use --passphrase-env <VAR> or --passphrase-file <path>.",
                    jsonMode,
                    fallbackRedactor);
            }

            if (string.Equals(arg, "--force", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg, "--skip-gate", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg, "--skip-safety-gate", StringComparison.OrdinalIgnoreCase))
            {
                return CliOutput.EmitError(
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "BYPASS_FLAG_FORBIDDEN",
                    $"Unknown or forbidden flag '{arg}'. WinShift's Hard Safety Gate and Dry-Run Confirmation cannot be bypassed.",
                    jsonMode,
                    fallbackRedactor);
            }
        }

        var app = new CommandApp();
        app.Configure(config =>
        {
            config.SetApplicationName("winshift");
            config.PropagateExceptions();

            config.AddCommand<ScanCommand>("scan")
                .WithDescription("Discover ecosystems, 4-source apps, 3-way DPAPI classifications, and notices (read-only).");
            config.AddCommand<BackupCommand>("backup")
                .WithDescription("Create encrypted .wshift full snapshot and/or personal clone (dry-run by default).");
            config.AddCommand<VerifyCommand>("verify")
                .WithDescription("Verify SHA256SUMS.txt, .wshift header, optional deep AEAD decryption, and Resale Safety Gate status.");
            config.AddCommand<PlanMigrateCommand>("plan-migrate")
                .WithDescription("Compute dry-run cross-PC migration plan with explicit DPAPI exclusions and guided re-login notices.");
            config.AddCommand<ApplyMigrateCommand>("apply-migrate")
                .WithDescription("Apply a confirmed cross-PC personal clone migration.");
            config.AddCommand<PlanResaleCommand>("plan-resale")
                .WithDescription("Evaluate Hard Safety Gate and compute dry-run Resale / Sanitized Handover plan.");
            config.AddCommand<ApplyResaleCommand>("apply-resale")
                .WithDescription("Execute confirmed, elevated Clean-Profile Inheritance Resale and automatic Post-Sanitize Privacy Audit.");
            config.AddCommand<AuditCommand>("audit")
                .WithDescription("Run standalone Post-Sanitize Forensic Privacy Auditor and write audit-report.json/html.");
            config.AddCommand<RevertCommand>("revert")
                .WithDescription("Roll back Tier 1 snapshot state (dry-run by default) with Tier 2 VSS/System Image guidance.");
        });

        try
        {
            if (args.Length == 0)
            {
                Console.WriteLine("WinShift CLI — Windows Lifecycle, Backup/Revert, Migration & Resale Engine");
            }

            return await app.RunAsync(args).ConfigureAwait(false);
        }
        catch (CommandParseException ex)
        {
            return CliOutput.EmitError(
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_ARGUMENTS",
                ex.Message,
                jsonMode,
                fallbackRedactor);
        }
        catch (CommandRuntimeException ex)
        {
            return CliOutput.EmitError(
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_ARGUMENTS",
                ex.Message,
                jsonMode,
                fallbackRedactor);
        }
        catch (WinShiftException ex)
        {
            return CliOutput.EmitError(
                ex.ExitCode,
                ex.ErrorCode ?? ex.ExitCode.ToString().ToUpperInvariant(),
                ex.Message,
                jsonMode,
                fallbackRedactor);
        }
        catch (Exception ex)
        {
            return CliOutput.EmitError(
                WinShiftExitCode.UnhandledError,
                "UNHANDLED_ERROR",
                ex.Message,
                jsonMode,
                fallbackRedactor);
        }
    }
}
