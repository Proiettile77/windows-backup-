using WinShift.Core.Abstractions.Models;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Platform.Windows;
using WinShift.Core.Platform.Windows.Native;

namespace WinShift.Core.Tests.Platform;

public sealed class WindowsUserProfileAndAppInventoryTests
{
    [Fact]
    public async Task WindowsUserProfileManager_LocalizedAdminsCreateRollbackDeleteAndGuardsWork()
    {
        var fs = new InMemoryFileSystem();
        var reg = new InMemoryRegistryService(fs);
        var priv = new InMemoryPrivilegeChecker(isElevated: false);
        var proc = new InMemoryProcessRunner();
        var env = new InMemoryEnvironmentProvider(
            machineName: "ITALIAN-PC",
            currentUser: "Marco",
            currentUserSid: "S-1-5-21-100-200-300-1001");

        var backend = new FakeUserProfileBackend
        {
            LocalizedAdminsGroup = "Amministratori" // Non-English localized S-1-5-32-544 group name!
        };
        backend.Profiles.AddRange([
            new NativeUserProfileRecord("S-1-5-18", @"C:\Windows\system32\config\systemprofile", true, true, "SYSTEM"),
            new NativeUserProfileRecord("S-1-5-21-100-200-300-500", @"C:\Users\Administrator", false, false, "Administrator"),
            new NativeUserProfileRecord("S-1-5-21-100-200-300-1001", @"C:\Users\Marco", true, false, "Marco"),
            new NativeUserProfileRecord("S-1-5-21-100-200-300-1002", @"C:\Users\OldSeller", false, false, "OldSeller")
        ]);
        backend.AdminMembers.Add("Marco");

        reg.CreateKey(RegistryHive.Hkcu, $@"{WindowsUserProfileManager.IdentityCrlExtendedKey}\marco@example.com");
        reg.CreateKey(RegistryHive.Hkcu, $@"{WindowsUserProfileManager.OneDriveAccountsKey}\Personal");
        reg.CreateKey(RegistryHive.Hklm, $@"{WindowsUserProfileManager.ProfileListKey}\S-1-5-21-100-200-300-1002");
        fs.CreateDirectory(@"C:\Users\OldSeller");

        var mgr = new WindowsUserProfileManager(backend, fs, reg, priv, proc, env);

        // ListProfilesAsync resolves localized admin membership, MSA email, and OneDrive link
        var profiles = await mgr.ListProfilesAsync();
        var marco = profiles.Single(p => p.Username == "Marco");
        Assert.True(marco.IsAdministrator);
        Assert.True(marco.IsMicrosoftAccountLinked);
        Assert.True(marco.IsOneDriveLinked);
        Assert.Equal("marco@example.com", marco.LinkedEmail);
        Assert.True(await mgr.IsProfileLoadedAsync("Marco"));
        Assert.False(await mgr.IsProfileLoadedAsync("OldSeller"));

        // Elevation enforced for CreateLocalAdminAsync and DeleteUserProfileAsync
        await Assert.ThrowsAsync<WinShiftException>(() => mgr.CreateLocalAdminAsync("Owner", "StrongP@ss123!".AsMemory()));
        await Assert.ThrowsAsync<WinShiftException>(() => mgr.DeleteUserProfileAsync("OldSeller"));

        priv.SetElevated(true);

        // Reserved username rejected
        await Assert.ThrowsAsync<ArgumentException>(() => mgr.CreateLocalAdminAsync("Administrator", "StrongP@ss123!".AsMemory()));

        // NetUserAdd error handling (2224 UserExists, 2245 PasswordTooShort)
        backend.NextCreateUserResult = Win32Constants.NERR_UserExists;
        await Assert.ThrowsAsync<InvalidOperationException>(() => mgr.CreateLocalAdminAsync("Owner", "StrongP@ss123!".AsMemory()));
        backend.NextCreateUserResult = Win32Constants.NERR_PasswordTooShort;
        await Assert.ThrowsAsync<ArgumentException>(() => mgr.CreateLocalAdminAsync("Owner", "123".AsMemory()));

        // Rollback via NetUserDel if NetLocalGroupAddMembers fails
        backend.NextCreateUserResult = Win32Constants.NERR_Success;
        backend.NextAddGroupResult = 1387;
        await Assert.ThrowsAsync<InvalidOperationException>(() => mgr.CreateLocalAdminAsync("Owner", "StrongP@ss123!".AsMemory()));
        Assert.Contains("Owner", backend.DeletedUsers);

        // Successful local admin creation uses localized group "Amministratori"
        backend.NextAddGroupResult = Win32Constants.NERR_Success;
        var created = await mgr.CreateLocalAdminAsync("Owner", "StrongP@ss123!".AsMemory());
        Assert.Equal("Owner", created.Username);
        Assert.True(created.IsAdministrator);
        Assert.Equal("Amministratori", backend.LastGroupAddedTo);
        Assert.Equal(@"C:\Users\Owner", created.ProfilePath);

        // Protected & loaded profile guards on DeleteUserProfileAsync
        await Assert.ThrowsAsync<KeyNotFoundException>(() => mgr.DeleteUserProfileAsync("NonExistentUser"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => mgr.DeleteUserProfileAsync("SYSTEM"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => mgr.DeleteUserProfileAsync("Administrator"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => mgr.DeleteUserProfileAsync("Marco"));

        // Unloaded seller profile deleted cleanly via WMI/DeleteProfileW + NetUserDel + residual cleanup
        await mgr.DeleteUserProfileAsync("OldSeller");
        Assert.Contains("S-1-5-21-100-200-300-1002", backend.DeletedProfileSids);
        Assert.Contains("OldSeller", backend.DeletedUsers);
        Assert.False(fs.DirectoryExists(@"C:\Users\OldSeller"));
        Assert.False(reg.KeyExists(RegistryHive.Hklm, $@"{WindowsUserProfileManager.ProfileListKey}\S-1-5-21-100-200-300-1002"));

        // Registry fallback when WMI returns empty
        backend.Profiles.Clear();
        reg.SetValue(
            RegistryHive.Hklm,
            $@"{WindowsUserProfileManager.ProfileListKey}\S-1-5-21-9-9-9-1005",
            new RegistryValueData("ProfileImagePath", RegistryValueKind.ExpandString, StringValue: @"C:\Users\FallbackUser"));
        reg.CreateKey(RegistryHive.Hku, "S-1-5-21-9-9-9-1005");
        var fallback = await mgr.ListProfilesAsync();
        Assert.Single(fallback);
        Assert.Equal("FallbackUser", fallback[0].Username);
        Assert.True(await mgr.IsProfileLoadedAsync("S-1-5-21-9-9-9-1005"));
    }

    [Fact]
    public async Task WindowsUserProfileManager_EnforcesStrictOneDriveOrderingAndAclHardenedHandovers()
    {
        var fs = new InMemoryFileSystem();
        var reg = new InMemoryRegistryService(fs);
        var priv = new InMemoryPrivilegeChecker(isElevated: true);
        var proc = new InMemoryProcessRunner();
        var env = new InMemoryEnvironmentProvider(currentUser: "Seller");

        var events = new List<string>();
        var backend = new FakeUserProfileBackend
        {
            OnStopProcesses = () => events.Add("1:STOP_ONEDRIVE"),
            OnCheckProcesses = () =>
            {
                events.Add("1b:VERIFY_ONEDRIVE_STOPPED");
                return false;
            }
        };

        reg.CreateKey(RegistryHive.Hkcu, $@"{WindowsUserProfileManager.OneDriveAccountsKey}\Personal");
        reg.SetValue(RegistryHive.Hkcu, WindowsUserProfileManager.CurrentUserRunKey, new RegistryValueData("OneDrive", RegistryValueKind.String, StringValue: "OneDrive.exe"));
        var odSettings = $@"{env.LocalAppDataPath}\Microsoft\OneDrive\settings";
        var idCache = $@"{env.LocalAppDataPath}\Microsoft\IdentityCache";
        fs.CreateDirectory(odSettings);
        fs.CreateDirectory(idCache);

        var mgr = new WindowsUserProfileManager(backend, fs, reg, priv, proc, env);

        // Case 1: OneDrive refuses to terminate -> MUST ABORT before unlinking registry or deleting local folders!
        backend.OneDriveStillRunning = true;
        var abortEx = await Assert.ThrowsAsync<InvalidOperationException>(() => mgr.UnlinkMicrosoftAccountAndOneDriveAsync("Seller"));
        Assert.Contains("cloud deletion", abortEx.Message, StringComparison.OrdinalIgnoreCase);
        Assert.True(reg.KeyExists(RegistryHive.Hkcu, $@"{WindowsUserProfileManager.OneDriveAccountsKey}\Personal"));
        Assert.True(fs.DirectoryExists(odSettings));
        Assert.True(fs.DirectoryExists(idCache));

        // Case 2: OneDrive exits cleanly -> Step 1 stop -> Step 2 unlink HKCU -> Step 3 delete local dirs
        backend.OneDriveStillRunning = false;
        events.Clear();
        await mgr.UnlinkMicrosoftAccountAndOneDriveAsync("Seller");
        Assert.Equal(["1:STOP_ONEDRIVE", "1b:VERIFY_ONEDRIVE_STOPPED"], events);
        Assert.False(reg.KeyExists(RegistryHive.Hkcu, WindowsUserProfileManager.OneDriveAccountsKey));
        Assert.Null(reg.GetValue(RegistryHive.Hkcu, WindowsUserProfileManager.CurrentUserRunKey, "OneDrive"));
        Assert.False(fs.DirectoryExists(odSettings));
        Assert.False(fs.DirectoryExists(idCache));

        // Deferred Handover: ACL-hardened directory + file + SYSTEM ONSTART scheduled task
        ProcessRequest? capturedSchtasks = null;
        proc.RegisterHandler("schtasks.exe", req =>
        {
            capturedSchtasks = req;
            return new ProcessResult(0, "SUCCESS", string.Empty);
        });

        var spec = new DeferredHandoverSpec(
            sellerUsername: "Seller",
            sellerSid: "S-1-5-21-1-2-3-1001",
            sellerProfilePath: @"C:\Users\Seller",
            newAdminUsername: "Owner",
            auditOutputDirectory: @"E:\Audit",
            scheduledAtUtc: new DateTimeOffset(2026, 12, 26, 10, 0, 0, TimeSpan.Zero));

        Assert.Empty(await mgr.GetScheduledHandoversAsync());
        await mgr.ScheduleDeferredHandoverAsync(spec);

        var handoverDir = $@"{env.ProgramDataPath}\WinShift\handovers";
        Assert.Equal(WindowsUserProfileManager.HandoverDirectorySddl, await fs.CaptureAclSddlAsync(handoverDir));
        Assert.NotNull(capturedSchtasks);
        Assert.Contains("/RU", capturedSchtasks.Arguments);
        Assert.Contains("SYSTEM", capturedSchtasks.Arguments);
        Assert.Contains("ONSTART", capturedSchtasks.Arguments);

        var loadedSpecs = await mgr.GetScheduledHandoversAsync();
        Assert.Single(loadedSpecs);
        Assert.Equal("Seller", loadedSpecs[0].SellerUsername);
        Assert.Equal("Owner", loadedSpecs[0].NewAdminUsername);

        if (!OperatingSystem.IsWindows())
        {
            var live = new WindowsUserProfileManager();
            await Assert.ThrowsAsync<PlatformNotSupportedException>(() => live.ListProfilesAsync());
        }
    }

    [Fact]
    public async Task WindowsAppInventoryProvider_DetectsAllFourSourcesAndEnforcesSafeUninstallAndAppxEnvPassing()
    {
        var fs = new InMemoryFileSystem();
        var reg = new InMemoryRegistryService(fs);
        var proc = new InMemoryProcessRunner();
        var env = new InMemoryEnvironmentProvider();
        var priv = new InMemoryPrivilegeChecker(isElevated: true);

        // Source 1: Registry64 HKLM + HKCU (including filtered SystemComponent=1 entry)
        reg.SetValue(RegistryHive.Hklm, $@"{WindowsAppInventoryProvider.UninstallSubKey}\Windhawk",
            new RegistryValueData("DisplayName", RegistryValueKind.String, StringValue: "Windhawk"), RegistryViewMode.Registry64);
        reg.SetValue(RegistryHive.Hklm, $@"{WindowsAppInventoryProvider.UninstallSubKey}\Windhawk",
            new RegistryValueData("DisplayVersion", RegistryValueKind.String, StringValue: "1.5.1"), RegistryViewMode.Registry64);
        reg.SetValue(RegistryHive.Hklm, $@"{WindowsAppInventoryProvider.UninstallSubKey}\Windhawk",
            new RegistryValueData("QuietUninstallString", RegistryValueKind.String, StringValue: "\"C:\\Program Files\\Windhawk\\uninstall.exe\" /S"), RegistryViewMode.Registry64);

        reg.SetValue(RegistryHive.Hklm, $@"{WindowsAppInventoryProvider.UninstallSubKey}\HiddenSys",
            new RegistryValueData("DisplayName", RegistryValueKind.String, StringValue: "Hidden System"), RegistryViewMode.Registry64);
        reg.SetValue(RegistryHive.Hklm, $@"{WindowsAppInventoryProvider.UninstallSubKey}\HiddenSys",
            new RegistryValueData("SystemComponent", RegistryValueKind.DWord, NumericValue: 1), RegistryViewMode.Registry64);

        reg.SetValue(RegistryHive.Hkcu, $@"{WindowsAppInventoryProvider.UninstallSubKey}\Discord",
            new RegistryValueData("DisplayName", RegistryValueKind.String, StringValue: "Discord"));

        // Source 2: Registry32 (WOW6432Node)
        reg.SetValue(RegistryHive.Hklm, $@"{WindowsAppInventoryProvider.UninstallSubKey}\Steam",
            new RegistryValueData("DisplayName", RegistryValueKind.String, StringValue: "Steam"), RegistryViewMode.Registry32);

        // Source 3: WinGet export writes JSON file to requested -o path
        proc.RegisterHandler("winget.exe", req =>
        {
            if (req.Arguments.Count >= 3 && req.Arguments[0] == "export")
            {
                var outPath = req.Arguments[2];
                const string wingetJson =
                    """
                    {
                      "Sources": [
                        {
                          "Packages": [
                            { "PackageIdentifier": "Brave.Brave", "Version": "1.73.89" }
                          ]
                        }
                      ]
                    }
                    """;
                fs.WriteAllTextAsync(outPath, wingetJson).GetAwaiter().GetResult();
                return new ProcessResult(0, "Exported", string.Empty);
            }

            return new ProcessResult(0, "WinGet OK", string.Empty);
        });

        // Source 4: PowerShell Get-AppxPackage returning a SINGLE JSON object {} (classic PS quirk!)
        ProcessRequest? capturedAppxRemove = null;
        proc.RegisterHandler("powershell.exe", req =>
        {
            if (req.EnvironmentVariables is not null && req.EnvironmentVariables.ContainsKey("WINSHIFT_APPX_PATTERN"))
            {
                capturedAppxRemove = req;
                return new ProcessResult(0, "WhirlwindFX.SignalRgb_12345\r\n", string.Empty);
            }

            const string singleAppxJson =
                """{"Name":"Microsoft.WindowsTerminal","PackageFamilyName":"Microsoft.WindowsTerminal_8wekyb3d8bbwe","Version":"1.21.0.0","Publisher":"CN=Microsoft","InstallLocation":"C:\\Program Files\\WindowsApps\\WT"}""";
            return new ProcessResult(0, singleAppxJson, string.Empty);
        });

        var provider = new WindowsAppInventoryProvider(reg, proc, fs, env, priv);
        var apps = await provider.DetectAllAsync();

        Assert.Contains(apps, a => a.Name == "Windhawk" && a.Source == AppInstallSource.RegistryUninstall64);
        Assert.Contains(apps, a => a.Name == "Discord" && a.Source == AppInstallSource.RegistryUninstall64);
        Assert.Contains(apps, a => a.Name == "Steam" && a.Source == AppInstallSource.RegistryUninstall32);
        Assert.Contains(apps, a => a.WingetId == "Brave.Brave" && a.Source == AppInstallSource.WinGet);
        Assert.Contains(apps, a => a.PackageFamilyName == "Microsoft.WindowsTerminal_8wekyb3d8bbwe" && a.Source == AppInstallSource.MicrosoftStore);
        Assert.DoesNotContain(apps, a => a.Name == "Hidden System");

        // Also verify ParseAppxPackagesJson handles JSON arrays [] cleanly
        const string multiAppxJson =
            """[{"Name":"AppOne","PackageFamilyName":"AppOne_1"},{"Name":"AppTwo","PackageFamilyName":"AppTwo_2"}]""";
        Assert.Equal(2, WindowsAppInventoryProvider.ParseAppxPackagesJson(multiAppxJson).Count);

        // InstallViaWingetAsync validates input and passes exact ArgumentList
        await Assert.ThrowsAsync<ArgumentException>(() => provider.InstallViaWingetAsync("bad;whoami"));
        var installRes = await provider.InstallViaWingetAsync("RamenSoftware.Windhawk", "1.5.1");
        Assert.Equal(0, installRes.ExitCode);

        // RemoveAppxPackagesMatchingAsync validates pattern and passes $env:WINSHIFT_APPX_PATTERN
        await Assert.ThrowsAsync<ArgumentException>(() => provider.RemoveAppxPackagesMatchingAsync("*;calc.exe"));
        var removedAppx = await provider.RemoveAppxPackagesMatchingAsync("*SignalRgb*");
        Assert.Equal(["WhirlwindFX.SignalRgb_12345"], removedAppx);
        Assert.NotNull(capturedAppxRemove);
        Assert.Equal("*SignalRgb*", capturedAppxRemove.EnvironmentVariables!["WINSHIFT_APPX_PATTERN"]);
        Assert.Contains("$env:WINSHIFT_APPX_PATTERN", string.Join(' ', capturedAppxRemove.Arguments), StringComparison.Ordinal);

        // UninstallAppAsync covers Store, WinGet, Safe Registry command, Injection rejection, and missing command
        var storeRes = await provider.UninstallAppAsync(apps.First(a => a.Source == AppInstallSource.MicrosoftStore));
        Assert.Equal(0, storeRes.ExitCode);

        var wingetRes = await provider.UninstallAppAsync(apps.First(a => a.Source == AppInstallSource.WinGet));
        Assert.Equal(0, wingetRes.ExitCode);

        proc.RegisterHandler("uninstall.exe", _ => new ProcessResult(0, "Uninstalled", string.Empty));
        var regRes = await provider.UninstallAppAsync(apps.First(a => a.Name == "Windhawk"));
        Assert.Equal(0, regRes.ExitCode);

        await Assert.ThrowsAsync<ArgumentException>(() => provider.UninstallAppAsync(new DetectedApp(
            "evil", "Evil", null, null, AppInstallSource.RegistryUninstall64, UninstallCommand: "cmd.exe /c del C:\\*")));
        await Assert.ThrowsAsync<InvalidOperationException>(() => provider.UninstallAppAsync(new DetectedApp(
            "nocmd", "NoCmd", null, null, AppInstallSource.Portable)));
    }

    private sealed class FakeUserProfileBackend : IUserProfileNativeBackend
    {
        public string LocalizedAdminsGroup { get; set; } = "Administrators";

        public List<NativeUserProfileRecord> Profiles { get; } = [];

        public HashSet<string> AdminMembers { get; } = new(StringComparer.OrdinalIgnoreCase);

        public uint NextCreateUserResult { get; set; } = Win32Constants.NERR_Success;

        public uint NextAddGroupResult { get; set; } = Win32Constants.NERR_Success;

        public string? LastGroupAddedTo { get; private set; }

        public List<string> DeletedUsers { get; } = [];

        public List<string> DeletedProfileSids { get; } = [];

        public bool OneDriveStillRunning { get; set; }

        public Action? OnStopProcesses { get; set; }

        public Func<bool>? OnCheckProcesses { get; set; }

        public string LookupLocalizedAdministratorsGroupName() => LocalizedAdminsGroup;

        public uint CreateLocalUser(string username, ReadOnlySpan<char> password) => NextCreateUserResult;

        public uint AddUserToLocalGroup(string groupName, string username)
        {
            LastGroupAddedTo = groupName;
            if (NextAddGroupResult == Win32Constants.NERR_Success)
            {
                AdminMembers.Add(username);
            }

            return NextAddGroupResult;
        }

        public uint DeleteLocalUser(string username)
        {
            DeletedUsers.Add(username);
            return Win32Constants.NERR_Success;
        }

        public string? LookupSidForAccount(string username) => $"S-1-5-21-100-200-300-{1050 + username.Length}";

        public IReadOnlyList<NativeUserProfileRecord> EnumerateProfiles() => Profiles.ToArray();

        public bool DeleteProfile(string sid, string? profilePath)
        {
            DeletedProfileSids.Add(sid);
            Profiles.RemoveAll(p => string.Equals(p.Sid, sid, StringComparison.OrdinalIgnoreCase));
            return true;
        }

        public bool IsUserInLocalGroup(string groupName, string username) => AdminMembers.Contains(username);

        public void StopProcessesAndWait(IReadOnlyList<string> processNames, TimeSpan timeout) => OnStopProcesses?.Invoke();

        public bool AreAnyProcessesRunning(IReadOnlyList<string> processNames) =>
            OneDriveStillRunning || (OnCheckProcesses?.Invoke() ?? false);
    }
}
