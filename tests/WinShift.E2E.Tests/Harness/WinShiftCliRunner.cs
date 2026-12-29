using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using WinShift.Core.Abstractions.Models;

namespace WinShift.E2E.Tests.Harness;

/// <summary>
/// Result of executing the compiled <c>winshift</c> CLI binary (or a raw child process)
/// with opaque-box assertion helpers for exit codes, JSON parsing, and secret-leak checks.
/// </summary>
public sealed record CliInvocationResult(
    int ExitCode,
    string StandardOutput,
    string StandardError,
    bool TimedOut,
    string ExecutablePath,
    IReadOnlyList<string> Arguments)
{
    public bool TryParseJson(out JsonDocument? document, out string? error)
    {
        document = null;
        error = null;

        if (string.IsNullOrWhiteSpace(StandardOutput))
        {
            error = "CLI produced empty standard output instead of a single JSON object.";
            return false;
        }

        try
        {
            var parsed = JsonDocument.Parse(StandardOutput);
            if (parsed.RootElement.ValueKind != JsonValueKind.Object)
            {
                var actualKind = parsed.RootElement.ValueKind;
                parsed.Dispose();
                error = $"CLI stdout JSON root must be an Object, but was '{actualKind}'.";
                return false;
            }

            document = parsed;
            return true;
        }
        catch (JsonException ex)
        {
            error = $"CLI stdout is not valid single-document JSON ({ex.Message}).";
            return false;
        }
    }

    /// <summary>
    /// Parses stdout as a single camelCase JSON object, failing cleanly via <see cref="Assert.Fail(string)"/>
    /// (never throwing an unhandled <see cref="JsonException"/>) if stdout is not valid JSON.
    /// </summary>
    public JsonDocument RequireJsonDocument(string commandContext)
    {
        if (TryParseJson(out var doc, out var error) && doc is not null)
        {
            return doc;
        }

        Assert.Fail(
            $"[{commandContext}] Expected valid single JSON object on stdout, but parsing failed: {error}\n"
            + $"ExitCode: {ExitCode}, TimedOut: {TimedOut}\n"
            + $"StdOut: {Truncate(StandardOutput, 600)}\n"
            + $"StdErr: {Truncate(StandardError, 600)}");

        throw new InvalidOperationException("Unreachable after Assert.Fail.");
    }

    public void AssertExitCode(WinShiftExitCode expected, string commandContext)
    {
        var expectedCode = (int)expected;
        if (ExitCode != expectedCode || TimedOut)
        {
            Assert.Fail(
                $"[{commandContext}] Expected exit code {expectedCode} ({expected}), but got {ExitCode} (TimedOut={TimedOut}).\n"
                + $"StdOut: {Truncate(StandardOutput, 600)}\n"
                + $"StdErr: {Truncate(StandardError, 600)}");
        }
    }

    public void AssertNoSecretLeakage(params string[] forbiddenSecrets)
    {
        ArgumentNullException.ThrowIfNull(forbiddenSecrets);

        foreach (var secret in forbiddenSecrets)
        {
            if (string.IsNullOrEmpty(secret))
            {
                continue;
            }

            Assert.DoesNotContain(secret, StandardOutput, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(secret, StandardError, StringComparison.OrdinalIgnoreCase);
        }
    }

    public static bool TryGetProperty(JsonElement element, string camelCaseName, out JsonElement value)
    {
        if (element.ValueKind == JsonValueKind.Object && element.TryGetProperty(camelCaseName, out value))
        {
            return true;
        }

        value = default;
        return false;
    }

    public static JsonElement RequireProperty(JsonElement element, string camelCaseName, string context)
    {
        if (TryGetProperty(element, camelCaseName, out var value))
        {
            return value;
        }

        Assert.Fail($"[{context}] Expected JSON property '{camelCaseName}' on element kind '{element.ValueKind}'.");
        throw new InvalidOperationException("Unreachable after Assert.Fail.");
    }

    public static string RequireNonEmptyStringProperty(JsonElement element, string camelCaseName, string context)
    {
        var prop = RequireProperty(element, camelCaseName, context);
        if (prop.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(prop.GetString()))
        {
            Assert.Fail($"[{context}] Expected non-empty string property '{camelCaseName}', got '{prop.ValueKind}'.");
        }

        return prop.GetString()!;
    }

    private static string Truncate(string text, int maxLength)
    {
        if (string.IsNullOrEmpty(text) || text.Length <= maxLength)
        {
            return text;
        }

        return string.Create(
            CultureInfo.InvariantCulture,
            $"{text[..maxLength]}... [truncated {text.Length - maxLength} chars]");
    }
}

/// <summary>
/// Opaque-box process runner that locates the compiled <c>src/Cli/bin/&lt;Config&gt;/&lt;TFM&gt;/winshift.dll</c>
/// (never the orphan apphost copied into the test output folder) and executes it via <c>dotnet</c>.
/// </summary>
public static class WinShiftCliRunner
{
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(45);

    public static string ResolveCliDllPath()
    {
        var baseDir = new DirectoryInfo(Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory));
        var tfm = baseDir.Name;
        var configuration = baseDir.Parent?.Name;
        if (string.IsNullOrWhiteSpace(configuration)
            || (!string.Equals(configuration, "Debug", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(configuration, "Release", StringComparison.OrdinalIgnoreCase)))
        {
#if DEBUG
            configuration = "Debug";
#else
            configuration = "Release";
#endif
        }

        var repoRoot = RepoArtifactInspector.ResolveRepoRoot();
        var cliDllPath = Path.Combine(repoRoot, "src", "Cli", "bin", configuration, tfm, "winshift.dll");

        if (!File.Exists(cliDllPath))
        {
            Assert.Fail(
                $"Compiled WinShift CLI assembly was not found at '{cliDllPath}'. "
                + $"Ensure src/Cli/WinShift.Cli.csproj is built in '{configuration}' configuration.");
        }

        return Path.GetFullPath(cliDllPath);
    }

    public static string ResolveDotnetHostPath()
    {
        var processPath = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(processPath)
            && string.Equals(
                Path.GetFileNameWithoutExtension(processPath),
                "dotnet",
                StringComparison.OrdinalIgnoreCase)
            && File.Exists(processPath))
        {
            return processPath;
        }

        return "dotnet";
    }

    public static Task<CliInvocationResult> RunAsync(
        IReadOnlyList<string> args,
        string workingDirectory,
        IReadOnlyDictionary<string, string?>? environmentVariables = null,
        string? standardInput = null,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentException.ThrowIfNullOrWhiteSpace(workingDirectory);

        var cliDllPath = ResolveCliDllPath();
        var dotnetHost = ResolveDotnetHostPath();

        var fullArgs = new List<string>(args.Count + 1) { cliDllPath };
        fullArgs.AddRange(args);

        return RunRawProcessAsync(
            dotnetHost,
            fullArgs,
            workingDirectory,
            environmentVariables,
            standardInput,
            timeout ?? DefaultTimeout,
            cancellationToken);
    }

    public static async Task<CliInvocationResult> RunRawProcessAsync(
        string fileName,
        IReadOnlyList<string> args,
        string workingDirectory,
        IReadOnlyDictionary<string, string?>? environmentVariables = null,
        string? standardInput = null,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fileName);
        ArgumentNullException.ThrowIfNull(args);
        ArgumentException.ThrowIfNullOrWhiteSpace(workingDirectory);

        var startInfo = new ProcessStartInfo
        {
            FileName = fileName,
            WorkingDirectory = workingDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)
        };

        foreach (var arg in args)
        {
            startInfo.ArgumentList.Add(arg);
        }

        startInfo.Environment["NO_COLOR"] = "1";
        startInfo.Environment["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1";
        startInfo.Environment["DOTNET_NOLOGO"] = "1";

        if (environmentVariables is not null)
        {
            foreach (var kvp in environmentVariables)
            {
                if (kvp.Value is null)
                {
                    startInfo.Environment.Remove(kvp.Key);
                }
                else
                {
                    startInfo.Environment[kvp.Key] = kvp.Value;
                }
            }
        }

        using var process = new Process { StartInfo = startInfo };
        if (!process.Start())
        {
            throw new InvalidOperationException($"Failed to start child process '{fileName}'.");
        }

        var effectiveTimeout = timeout ?? DefaultTimeout;
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(effectiveTimeout);

        // Start async stdout/stderr drains immediately before writing stdin to prevent pipe deadlocks.
        var stdoutTask = process.StandardOutput.ReadToEndAsync(CancellationToken.None);
        var stderrTask = process.StandardError.ReadToEndAsync(CancellationToken.None);

        var timedOut = false;
        try
        {
            try
            {
                if (standardInput is not null)
                {
                    await process.StandardInput.WriteAsync(standardInput.AsMemory(), timeoutCts.Token).ConfigureAwait(false);
                    await process.StandardInput.FlushAsync(timeoutCts.Token).ConfigureAwait(false);
                }
            }
            catch (IOException)
            {
                // Child process exited before consuming all standard input.
            }
            finally
            {
                try
                {
                    process.StandardInput.Close();
                }
                catch (IOException)
                {
                    // Pipe already closed.
                }
            }

            await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            timedOut = true;
            TryKillProcessTree(process);
            try
            {
                using var killWaitCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                await process.WaitForExitAsync(killWaitCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Bounded wait after Kill(entireProcessTree: true).
            }
            catch (InvalidOperationException)
            {
                // Process already exited.
            }
        }

        string stdout;
        string stderr;
        if (timedOut)
        {
            var drainTask = Task.WhenAll(stdoutTask, stderrTask);
            var completed = await Task.WhenAny(drainTask, Task.Delay(TimeSpan.FromSeconds(5), CancellationToken.None)).ConfigureAwait(false);
            stdout = completed == drainTask && stdoutTask.IsCompletedSuccessfully ? await stdoutTask.ConfigureAwait(false) : string.Empty;
            stderr = completed == drainTask && stderrTask.IsCompletedSuccessfully ? await stderrTask.ConfigureAwait(false) : string.Empty;
        }
        else
        {
            stdout = await stdoutTask.ConfigureAwait(false);
            stderr = await stderrTask.ConfigureAwait(false);
        }

        var exitCode = timedOut ? -1 : process.ExitCode;

        return new CliInvocationResult(exitCode, stdout, stderr, timedOut, fileName, args);
    }

    private static void TryKillProcessTree(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch (InvalidOperationException)
        {
            // Already exited.
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // Process exited concurrently.
        }
    }
}
