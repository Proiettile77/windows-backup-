using WinShift.Core.Abstractions.Models;
using WinShift.Core.Platform.Windows;
using WinShift.Core.Platform.Windows.Native;

namespace WinShift.Core.Tests.Platform;

public sealed class WindowsPrivilegeAndEnvironmentTests
{
    [Fact]
    public void SystemClock_ReturnsCurrentUtcTimeWithinBounds()
    {
        var before = DateTimeOffset.UtcNow.AddSeconds(-1);
        var clock = new SystemClock();
        var now = clock.UtcNow;
        var after = DateTimeOffset.UtcNow.AddSeconds(1);

        Assert.Equal(TimeSpan.Zero, now.Offset);
        Assert.InRange(now, before, after);
    }

    [Fact]
    public void WindowsEnvironmentProvider_ResolvesPropertiesAndExpandsVariablesDeterministically()
    {
        var fake = new FakeEnvironmentBackend
        {
            MachineName = "GAMING-PC",
            OsVersion = "Microsoft Windows NT 10.0.26100.0",
            CurrentUserName = "Marco",
            CurrentUserSid = "S-1-5-21-111-222-333-1001"
        };
        fake.Variables["SYSTEMDRIVE"] = "C:";
        fake.Variables["SYSTEMROOT"] = @"C:\Windows";
        fake.Variables["USERPROFILE"] = @"C:\Users\Marco";
        fake.Variables["APPDATA"] = @"C:\Users\Marco\AppData\Roaming";
        fake.Variables["LOCALAPPDATA"] = @"C:\Users\Marco\AppData\Local";
        fake.Variables["PROGRAMDATA"] = @"C:\ProgramData";
        fake.Variables["PROGRAMFILES"] = @"C:\Program Files";
        fake.Variables["PROGRAMFILES(X86)"] = @"C:\Program Files (x86)";
        fake.Variables["CUSTOM_DIR"] = @"D:\Projects";

        var env = new WindowsEnvironmentProvider(fake);

        Assert.Equal("GAMING-PC", env.MachineName);
        Assert.Equal("Microsoft Windows NT 10.0.26100.0", env.OsVersion);
        Assert.Equal("Marco", env.CurrentUserName);
        Assert.Equal("S-1-5-21-111-222-333-1001", env.CurrentUserSid);
        Assert.Equal("C:", env.SystemDrive);
        Assert.Equal(@"C:\Windows", env.SystemRootPath);
        Assert.Equal(@"C:\Users\Marco", env.UserProfilePath);
        Assert.Equal(@"C:\Users\Marco\AppData\Roaming", env.AppDataPath);
        Assert.Equal(@"C:\Users\Marco\AppData\Local", env.LocalAppDataPath);
        Assert.Equal(@"C:\ProgramData", env.ProgramDataPath);
        Assert.Equal(@"C:\Program Files", env.ProgramFilesPath);
        Assert.Equal(@"C:\Program Files (x86)", env.ProgramFilesX86Path);
        Assert.Equal(@"D:\Projects", env.GetEnvironmentVariable("CUSTOM_DIR"));
        Assert.Null(env.GetEnvironmentVariable("DOES_NOT_EXIST"));

        Assert.Equal(
            @"C:\Users\Marco\.gemini\skills",
            env.ExpandEnvironmentVariables(@"%USERPROFILE%\.gemini\skills"));
        Assert.Equal(
            @"C:\ProgramData\Windhawk\%UNKNOWN_VAR%",
            env.ExpandEnvironmentVariables(@"%PROGRAMDATA%\Windhawk\%UNKNOWN_VAR%"));
        Assert.Equal(string.Empty, env.ExpandEnvironmentVariables(string.Empty));
        Assert.Equal("plain-text", env.ExpandEnvironmentVariables("plain-text"));
    }

    [Fact]
    public void WindowsEnvironmentProvider_FallsBackToSpecialFoldersAndThrowsPlatformNotSupportedOnLinux()
    {
        var fake = new FakeEnvironmentBackend
        {
            MachineName = "FALLBACK-PC",
            OsVersion = "Windows 11",
            CurrentUserName = "User1",
            CurrentUserSid = "S-1-5-21-1-2-3-1001"
        };
        fake.Folders[Environment.SpecialFolder.UserProfile] = @"C:\Users\User1";
        fake.Folders[Environment.SpecialFolder.ApplicationData] = @"C:\Users\User1\AppData\Roaming";
        fake.Folders[Environment.SpecialFolder.LocalApplicationData] = @"C:\Users\User1\AppData\Local";
        fake.Folders[Environment.SpecialFolder.CommonApplicationData] = @"C:\ProgramData";
        fake.Folders[Environment.SpecialFolder.ProgramFiles] = @"C:\Program Files";
        fake.Folders[Environment.SpecialFolder.ProgramFilesX86] = @"C:\Program Files (x86)";
        fake.Folders[Environment.SpecialFolder.Windows] = @"C:\Windows";

        var env = new WindowsEnvironmentProvider(fake);
        Assert.Equal(@"C:\Users\User1", env.UserProfilePath);
        Assert.Equal(@"C:\Windows", env.SystemRootPath);
        Assert.Equal("C:", env.SystemDrive);
        Assert.Equal("FALLBACK-PC", env.ExpandEnvironmentVariables("%COMPUTERNAME%"));
        Assert.Equal("User1", env.ExpandEnvironmentVariables("%USERNAME%"));

        if (!OperatingSystem.IsWindows())
        {
            var live = new WindowsEnvironmentProvider();
            Assert.Throws<PlatformNotSupportedException>(() => _ = live.MachineName);
            Assert.Throws<PlatformNotSupportedException>(() => _ = live.GetEnvironmentVariable("PATH"));
        }
    }

    [Fact]
    public void WindowsPrivilegeChecker_EnsureElevatedAndErrorNotAllAssignedHandledExplicitly()
    {
        var fake = new FakePrivilegeBackend
        {
            Elevated = false
        };
        var checker = new WindowsPrivilegeChecker(fake);

        Assert.False(checker.IsElevated());
        Assert.False(checker.HasBackupAndRestorePrivileges());

        var ex = Assert.Throws<WinShiftException>(() => checker.EnsureElevated("apply-resale"));
        Assert.Equal(WinShiftExitCode.ElevationRequired, ex.ExitCode);
        Assert.Equal("ELEVATION_REQUIRED", ex.ErrorCode);
        Assert.Contains("apply-resale", ex.Message, StringComparison.Ordinal);

        // Simulate AdjustTokenPrivileges returning true with GetLastError = ERROR_NOT_ALL_ASSIGNED (1300)
        fake.EnableResults[Win32Constants.SeBackupPrivilegeName] = (false, Win32Constants.ERROR_NOT_ALL_ASSIGNED);
        fake.EnableResults[Win32Constants.SeRestorePrivilegeName] = (true, Win32Constants.ERROR_SUCCESS);
        Assert.False(checker.TryEnableBackupAndRestorePrivileges(out var err1300));
        Assert.NotNull(err1300);
        Assert.Contains("ERROR_NOT_ALL_ASSIGNED", err1300, StringComparison.Ordinal);
        Assert.Contains("1300", err1300, StringComparison.Ordinal);

        // Simulate SeBackupPrivilege succeeding and SeRestorePrivilege failing with ERROR_ACCESS_DENIED (5)
        fake.EnableResults[Win32Constants.SeBackupPrivilegeName] = (true, Win32Constants.ERROR_SUCCESS);
        fake.EnableResults[Win32Constants.SeRestorePrivilegeName] = (false, Win32Constants.ERROR_ACCESS_DENIED);
        Assert.False(checker.TryEnableBackupAndRestorePrivileges(out var err5));
        Assert.NotNull(err5);
        Assert.Contains("SeRestorePrivilege", err5, StringComparison.Ordinal);
        Assert.Contains("5", err5, StringComparison.Ordinal);

        // Both succeed with LastError == 0 and elevated token
        fake.Elevated = true;
        fake.Privileges.Add(Win32Constants.SeBackupPrivilegeName);
        fake.Privileges.Add(Win32Constants.SeRestorePrivilegeName);
        fake.EnableResults[Win32Constants.SeRestorePrivilegeName] = (true, Win32Constants.ERROR_SUCCESS);

        checker.EnsureElevated("apply-resale");
        Assert.True(checker.HasBackupAndRestorePrivileges());
        Assert.True(checker.TryEnableBackupAndRestorePrivileges(out var okErr));
        Assert.Null(okErr);

        if (!OperatingSystem.IsWindows())
        {
            var live = new WindowsPrivilegeChecker();
            Assert.Throws<PlatformNotSupportedException>(() => live.IsElevated());
        }
    }

    [Fact]
    public async Task WindowsProcessRunner_ValidatesWmicElevationAndForwardsValidatedRequests()
    {
        var recorded = new List<ProcessRequest>();
        var fakeBackend = new FakeProcessBackend(req =>
        {
            recorded.Add(req);
            return new ProcessResult(0, "OK", string.Empty);
        });
        var fakePriv = new FakePrivilegeBackend { Elevated = false };
        var runner = new WindowsProcessRunner(fakeBackend, new WindowsPrivilegeChecker(fakePriv));

        // Rejects wmic.exe BEFORE invoking backend or elevation check
        var wmicEx = await Assert.ThrowsAsync<WinShiftException>(() =>
            runner.RunAsync(new ProcessRequest(@"C:\Windows\System32\wbem\wmic.exe", ["os", "get", "caption"])));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, wmicEx.ExitCode);
        Assert.Equal("WMIC_FORBIDDEN", wmicEx.ErrorCode);
        Assert.Empty(recorded);

        // Rejects null byte / newline in executable or env keys
        await Assert.ThrowsAsync<ArgumentException>(() =>
            runner.RunAsync(new ProcessRequest("cmd\n.exe")));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            runner.RunAsync(new ProcessRequest("dism.exe", ["arg\0bad"])));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            runner.RunAsync(new ProcessRequest(
                "dism.exe",
                ["/Online"],
                environmentVariables: new Dictionary<string, string> { ["BAD=KEY"] = "val" })));

        // Enforces elevation when RequireElevation == true
        var elevEx = await Assert.ThrowsAsync<WinShiftException>(() =>
            runner.RunAsync(new ProcessRequest(@"C:\Windows\System32\dism.exe", ["/Online"], requireElevation: true)));
        Assert.Equal(WinShiftExitCode.ElevationRequired, elevEx.ExitCode);
        Assert.Empty(recorded);

        // Executes cleanly once elevated
        fakePriv.Elevated = true;
        var res = await runner.RunAsync(new ProcessRequest(
            @"C:\Windows\System32\dism.exe",
            ["/Online", "/Export-DefaultAppAssociations:C:\\temp\\assoc.xml"],
            requireElevation: true));
        Assert.Equal(0, res.ExitCode);
        Assert.Equal("OK", res.StandardOutput);
        Assert.Single(recorded);

        if (!OperatingSystem.IsWindows())
        {
            var live = new WindowsProcessRunner();
            await Assert.ThrowsAsync<PlatformNotSupportedException>(() =>
                live.RunAsync(new ProcessRequest(@"C:\Windows\System32\dism.exe", ["/Online"])));
        }
    }

    [Fact]
    public void WindowsProcessRunner_BuildProcessStartInfo_EnforcesUseShellExecuteFalseAndArgumentList()
    {
        var req = new ProcessRequest(
            @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            ["-NoProfile", "-Command", "Write-Output $env:WINSHIFT_VAR"],
            workingDirectory: @"C:\Temp",
            environmentVariables: new Dictionary<string, string> { ["WINSHIFT_VAR"] = "safe-value" });

        var psi = WindowsProcessRunner.BuildProcessStartInfo(req);
        Assert.False(psi.UseShellExecute);
        Assert.True(psi.CreateNoWindow);
        Assert.True(psi.RedirectStandardOutput);
        Assert.True(psi.RedirectStandardError);
        Assert.Equal(@"C:\Temp", psi.WorkingDirectory);
        Assert.Equal(["-NoProfile", "-Command", "Write-Output $env:WINSHIFT_VAR"], psi.ArgumentList);
        Assert.Equal("safe-value", psi.Environment["WINSHIFT_VAR"]);
    }

    [Fact]
    public void WindowsEnvironmentProvider_ResolvesDefaultFallbacksAndAllDerivedVariables()
    {
        var emptyBackend = new FakeEnvironmentBackend
        {
            MachineName = "MIN-PC",
            OsVersion = "Windows 11",
            CurrentUserName = "Buyer",
            CurrentUserSid = "S-1-5-21-1-1-1-1002"
        };
        emptyBackend.Variables["WINDIR"] = @"D:\Windows\";

        var env = new WindowsEnvironmentProvider(emptyBackend);
        Assert.Equal("C:", env.SystemDrive);
        Assert.Equal(@"D:\Windows", env.SystemRootPath);
        Assert.Equal(@"C:\Users\Buyer", env.ExpandEnvironmentVariables("%USERPROFILE%"));
        Assert.Equal(@"C:\Users\Buyer\AppData\Roaming", env.ExpandEnvironmentVariables("%APPDATA%"));
        Assert.Equal(@"C:\Users\Buyer\AppData\Local", env.ExpandEnvironmentVariables("%LOCALAPPDATA%"));
        Assert.Equal(@"C:\ProgramData", env.ExpandEnvironmentVariables("%PROGRAMDATA%"));
        Assert.Equal(@"C:\Program Files", env.ExpandEnvironmentVariables("%PROGRAMFILES%"));
        Assert.Equal(@"C:\Program Files (x86)", env.ExpandEnvironmentVariables("%PROGRAMFILES(X86)%"));
        Assert.Equal(@"D:\Windows", env.ExpandEnvironmentVariables("%SYSTEMROOT%"));
        Assert.Equal("C:", env.ExpandEnvironmentVariables("%SYSTEMDRIVE%"));
    }

    private sealed class FakeEnvironmentBackend : IEnvironmentNativeBackend
    {
        public string MachineName { get; set; } = "TEST-PC";

        public string OsVersion { get; set; } = "Windows 11";

        public string CurrentUserName { get; set; } = "Tester";

        public string CurrentUserSid { get; set; } = "S-1-5-21-1-2-3-1001";

        public Dictionary<string, string> Variables { get; } = new(StringComparer.OrdinalIgnoreCase);

        public Dictionary<Environment.SpecialFolder, string> Folders { get; } = [];

        public string? GetEnvironmentVariable(string name) =>
            Variables.TryGetValue(name, out var value) ? value : null;

        public string GetFolderPath(Environment.SpecialFolder folder) =>
            Folders.TryGetValue(folder, out var value) ? value : string.Empty;
    }

    private sealed class FakePrivilegeBackend : IPrivilegeNativeBackend
    {
        public bool Elevated { get; set; }

        public HashSet<string> Privileges { get; } = new(StringComparer.OrdinalIgnoreCase);

        public Dictionary<string, (bool Succeeded, int LastError)> EnableResults { get; } =
            new(StringComparer.OrdinalIgnoreCase);

        public bool IsProcessElevated() => Elevated;

        public bool HasTokenPrivilege(string privilegeName) => Privileges.Contains(privilegeName);

        public (bool Succeeded, int LastError) TryEnableTokenPrivilege(string privilegeName) =>
            EnableResults.TryGetValue(privilegeName, out var res)
                ? res
                : (false, Win32Constants.ERROR_NOT_ALL_ASSIGNED);
    }

    private sealed class FakeProcessBackend(Func<ProcessRequest, ProcessResult> handler) : IProcessNativeBackend
    {
        public Task<ProcessResult> ExecuteAsync(ProcessRequest validatedRequest, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(handler(validatedRequest));
        }
    }
}
