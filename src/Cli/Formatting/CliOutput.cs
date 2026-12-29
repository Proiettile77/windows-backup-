using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using Spectre.Console;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Backup;

namespace WinShift.Cli.Formatting;

internal sealed record CliErrorEnvelope(
    int ExitCode,
    string ErrorCode,
    string Message);

internal sealed record AuditCommandJsonOutput(
    AuditReport Report,
    AuditReportOutput? Output);

internal static class CliOutput
{
    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters =
        {
            new JsonStringEnumConverter(),
            new ReadOnlyMemoryByteJsonConverter()
        }
    };

    public static void WriteJson<T>(T payload, ILogRedactor? redactor = null)
    {
        var json = JsonSerializer.Serialize(payload, JsonOptions);
        if (redactor is not null)
        {
            json = redactor.Redact(json);
        }

        Console.Out.WriteLine(json);
    }

    public static int EmitError(
        WinShiftExitCode exitCode,
        string errorCode,
        string message,
        bool jsonMode,
        ILogRedactor? redactor = null)
    {
        var safeMessage = redactor is not null ? redactor.Redact(message) : message;

        if (jsonMode)
        {
            WriteJson(new CliErrorEnvelope((int)exitCode, errorCode, safeMessage), redactor);
        }
        else
        {
            Console.Error.WriteLine($"[{errorCode}] (exit {(int)exitCode}) {safeMessage}");
        }

        return (int)exitCode;
    }

    public static void WriteDiagnostic(string message, bool verbose, ILogRedactor? redactor = null)
    {
        if (!verbose)
        {
            return;
        }

        var safe = redactor is not null ? redactor.Redact(message) : message;
        Console.Error.WriteLine($"[winshift] {safe}");
    }

    public static void RenderScanSummary(ScanResult result)
    {
        var table = new Table().Border(TableBorder.Rounded);
        table.AddColumn("Metric");
        table.AddColumn("Value");
        table.AddRow("Machine", Markup.Escape(result.MachineName));
        table.AddRow("Current User", Markup.Escape(result.CurrentUser));
        table.AddRow("Elevated (UAC)", result.IsElevated ? "Yes" : "No (asInvoker)");
        table.AddRow("Detected Manifests", Markup.Escape(string.Join(", ", result.DetectedManifestIds)));
        table.AddRow("Detected Apps", result.DetectedApps.Count.ToString(System.Globalization.CultureInfo.InvariantCulture));
        table.AddRow("Portable Items", $"{result.Summary.PortableCount} ({result.Summary.PortableBytes:N0} B)");
        table.AddRow("DPAPI (Machine-Bound) Items", $"{result.Summary.DpapiCount} ({result.Summary.DpapiBytes:N0} B)");
        table.AddRow("Personal-Sensitive Items", $"{result.Summary.PersonalCount} ({result.Summary.PersonalBytes:N0} B)");
        AnsiConsole.Write(table);
    }

    public static void RenderDryRunPlan(DryRunPlan plan, string title)
    {
        var table = new Table().Border(TableBorder.Rounded).Title(Markup.Escape(title));
        table.AddColumn("Field");
        table.AddColumn("Value");
        table.AddRow("Plan ID", Markup.Escape(plan.PlanId));
        table.AddRow("Mode", plan.Mode.ToString());
        table.AddRow("Operations", plan.Operations.Count.ToString(System.Globalization.CultureInfo.InvariantCulture));
        table.AddRow("Estimated Bytes", plan.TotalEstimatedBytes.ToString("N0", System.Globalization.CultureInfo.InvariantCulture));
        table.AddRow("Requires Elevation", plan.RequiresElevation ? "Yes" : "No");
        table.AddRow("Confirmation Token", Markup.Escape(plan.ConfirmationToken));
        AnsiConsole.Write(table);

        foreach (var warning in plan.Warnings)
        {
            Console.Error.WriteLine($"WARNING: {warning}");
        }
    }
}
