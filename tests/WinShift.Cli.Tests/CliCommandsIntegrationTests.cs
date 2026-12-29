using System.Text.Json;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Platform.Sandbox;
using Xunit;

namespace WinShift.Cli.Tests;

public sealed class CliCommandsIntegrationTests
{
    [Fact]
    public async Task Cli_RejectsRawPassphraseAndBypassFlagsWithExit2AndZeroSecretLeak()
    {
        var canary = "SuperSecret-Raw-Passphrase-98765!";
        var (exitRaw, stdoutRaw, stderrRaw) = await InvokeCliAsync(["backup", "--output", @"E:\Snap", "--passphrase", canary, "--json"]);
        Assert.Equal((int)WinShiftExitCode.InvalidArgumentsOrSchema, exitRaw);
        Assert.DoesNotContain(canary, stdoutRaw, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(canary, stderrRaw, StringComparison.OrdinalIgnoreCase);
        using var doc = JsonDocument.Parse(stdoutRaw);
        Assert.Equal(2, doc.RootElement.GetProperty("exitCode").GetInt32());

        var (exitForce, stdoutForce, _) = await InvokeCliAsync(["apply-resale", "--backup-dir", @"E:\Snap", "--force", "--json"]);
        Assert.Equal((int)WinShiftExitCode.InvalidArgumentsOrSchema, exitForce);
        using var forceDoc = JsonDocument.Parse(stdoutForce);
        Assert.Equal("BYPASS_FLAG_FORBIDDEN", forceDoc.RootElement.GetProperty("errorCode").GetString());
    }

    [Fact]
    public async Task Cli_ScanBackupVerifyAudit_RoundtripInIsolatedSandbox()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"winshift-cli-test-{Guid.NewGuid():N}");
        var sandboxRoot = Path.Combine(tempRoot, "sandbox");
        var passFile = Path.Combine(tempRoot, "pass.txt");
        Directory.CreateDirectory(tempRoot);

        try
        {
            await File.WriteAllTextAsync(passFile, "Cli-Test-Passphrase-2026!\n");
            var manifestsDir = FindRepoManifestsDir();

            using (var sbx = new FileBackedSandboxPlatform(sandboxRoot))
            {
                sbx.PrivilegeChecker.SetElevated(false);
                sbx.FileSystem.CreateDirectory(@"C:\ProgramData\Windhawk");
                await sbx.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\engine.ini", "Portable=0");
                sbx.FileSystem.CreateDirectory(@"C:\Users\Seller\.gemini\config\skills\demo");
                await sbx.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\.gemini\config\skills\demo\SKILL.md", "# Demo Skill");
            }

            // 1. scan
            var (scanExit, scanOut, _) = await InvokeCliAsync(["scan", "--manifests-dir", manifestsDir, "--sandbox-root", sandboxRoot, "--json"]);
            Assert.Equal(0, scanExit);
            using (var scanDoc = JsonDocument.Parse(scanOut))
            {
                Assert.True(scanDoc.RootElement.GetProperty("detectedManifestIds").GetArrayLength() >= 2);
            }

            // 2. backup dry-run
            var (dryExit, dryOut, _) = await InvokeCliAsync(["backup", "--output", @"E:\WinShift\CliSnap", "--mode", "full", "--manifests-dir", manifestsDir, "--sandbox-root", sandboxRoot, "--json"]);
            Assert.Equal(0, dryExit);
            string token;
            using (var dryDoc = JsonDocument.Parse(dryOut))
            {
                Assert.True(dryDoc.RootElement.GetProperty("wasDryRun").GetBoolean());
                token = dryDoc.RootElement.GetProperty("plan").GetProperty("confirmationToken").GetString()!;
            }

            // 3. backup apply
            var (applyExit, applyOut, _) = await InvokeCliAsync(["backup", "--output", @"E:\WinShift\CliSnap", "--mode", "full", "--passphrase-file", passFile, "--apply", "--confirm-token", token, "--manifests-dir", manifestsDir, "--sandbox-root", sandboxRoot, "--json"]);
            Assert.Equal(0, applyExit);
            using (var applyDoc = JsonDocument.Parse(applyOut))
            {
                Assert.True(applyDoc.RootElement.GetProperty("succeeded").GetBoolean());
            }

            // 4. verify --deep
            var (verifyExit, verifyOut, _) = await InvokeCliAsync(["verify", @"E:\WinShift\CliSnap", "--deep", "--passphrase-file", passFile, "--sandbox-root", sandboxRoot, "--json"]);
            Assert.Equal(0, verifyExit);
            using (var verifyDoc = JsonDocument.Parse(verifyOut))
            {
                Assert.True(verifyDoc.RootElement.GetProperty("isValid").GetBoolean());
                Assert.True(verifyDoc.RootElement.GetProperty("resaleGateStatus").GetProperty("passed").GetBoolean());
            }

            // 5. audit on dirty sandbox -> Exit 7
            var (auditExit, auditOut, _) = await InvokeCliAsync(["audit", "--seller-user", "Seller", "--output-dir", @"C:\Users\Public\WinShift\Audit", "--manifests-dir", manifestsDir, "--sandbox-root", sandboxRoot, "--json"]);
            Assert.Equal((int)WinShiftExitCode.AuditFailed, auditExit);
            using (var auditDoc = JsonDocument.Parse(auditOut))
            {
                Assert.Equal("Fail", auditDoc.RootElement.GetProperty("report").GetProperty("verdict").GetString());
            }
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    private static async Task<(int ExitCode, string StdOut, string StdErr)> InvokeCliAsync(string[] args)
    {
        var originalOut = Console.Out;
        var originalErr = Console.Error;
        using var outWriter = new StringWriter();
        using var errWriter = new StringWriter();

        try
        {
            Console.SetOut(outWriter);
            Console.SetError(errWriter);
            var exitCode = await Program.Main(args).ConfigureAwait(false);
            return (exitCode, outWriter.ToString(), errWriter.ToString());
        }
        finally
        {
            Console.SetOut(originalOut);
            Console.SetError(originalErr);
        }
    }

    private static string FindRepoManifestsDir()
    {
        var current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current is not null)
        {
            var candidate = Path.Combine(current.FullName, "manifests");
            if (Directory.Exists(candidate) && File.Exists(Path.Combine(candidate, "windhawk.yaml")))
            {
                return candidate;
            }

            current = current.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate repository manifests/ directory.");
    }
}
