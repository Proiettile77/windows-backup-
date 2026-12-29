using WinShift.Core.Abstractions.Models;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Core.Tests.SandboxTests;

public sealed class InMemoryPlatformFakesTests
{
    [Fact]
    public async Task InMemoryRegistryService_SupportsWow64RedirectionAndSubtreeExportImport()
    {
        var platform = new InMemoryPlatform();

        // Registry32 writes under SOFTWARE\WOW6432Node automatically
        platform.RegistryService.SetValue(
            RegistryHive.Hklm,
            @"SOFTWARE\Valve\Steam",
            new RegistryValueData("InstallPath", RegistryValueKind.String, StringValue: @"C:\Program Files (x86)\Steam"),
            RegistryViewMode.Registry32);

        var viaExplicitWow64 = platform.RegistryService.GetValue(
            RegistryHive.Hklm,
            @"SOFTWARE\WOW6432Node\Valve\Steam",
            "InstallPath");
        Assert.Equal(@"C:\Program Files (x86)\Steam", viaExplicitWow64?.StringValue);

        // Export & re-import subtree
        var snapshot = await platform.RegistryService.ExportSubtreeAsync(RegistryHive.Hklm, @"SOFTWARE\WOW6432Node\Valve");
        Assert.NotNull(snapshot);

        Assert.True(platform.RegistryService.DeleteSubKeyTree(RegistryHive.Hklm, @"SOFTWARE\WOW6432Node\Valve"));
        Assert.False(platform.RegistryService.KeyExists(RegistryHive.Hklm, @"SOFTWARE\WOW6432Node\Valve\Steam"));

        await platform.RegistryService.ImportSubtreeAsync(snapshot);
        Assert.Equal(
            @"C:\Program Files (x86)\Steam",
            platform.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath")?.StringValue);

        // Binary hive save & restore
        await platform.RegistryService.SaveBinaryHiveAsync(RegistryHive.Hklm, @"SOFTWARE\WOW6432Node\Valve", @"E:\Snap\valve.hiv");
        await Assert.ThrowsAsync<IOException>(() =>
            platform.RegistryService.SaveBinaryHiveAsync(RegistryHive.Hklm, @"SOFTWARE\WOW6432Node\Valve", @"E:\Snap\valve.hiv"));

        platform.RegistryService.DeleteSubKeyTree(RegistryHive.Hklm, @"SOFTWARE\WOW6432Node\Valve");
        await platform.RegistryService.RestoreBinaryHiveAsync(RegistryHive.Hklm, @"SOFTWARE\WOW6432Node\Valve", @"E:\Snap\valve.hiv");
        Assert.Equal(
            @"C:\Program Files (x86)\Steam",
            platform.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath")?.StringValue);
    }

    [Fact]
    public async Task InMemoryUserProfileManager_EnforcesLoadedProfileGuardAndDefaultNtuserInheritance()
    {
        var platform = new InMemoryPlatform(currentUser: "Alice");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Default\NTUSER.DAT", "{\"subKey\":\"\"}");
        platform.RegistryService.SetValue(
            RegistryHive.Hkcu,
            @"Software\Microsoft\OneDrive\Accounts\Personal",
            new RegistryValueData("UserEmail", RegistryValueKind.String, StringValue: "alice@example.com"));

        // Creating new admin inherits C:\Users\Default\NTUSER.DAT and registers ProfileList\<SID>
        var owner = await platform.UserProfileManager.CreateLocalAdminAsync("Owner", "StrongPass!1".AsMemory());
        Assert.True(owner.IsAdministrator);
        Assert.True(platform.FileSystem.FileExists(@"C:\Users\Owner\NTUSER.DAT"));
        Assert.Equal(
            @"C:\Users\Owner",
            platform.RegistryService.GetValue(
                RegistryHive.Hklm,
                $@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{owner.Sid}",
                "ProfileImagePath")?.StringValue);

        // Loaded seller profile cannot be deleted directly (requires 2-phase handover)
        Assert.True(await platform.UserProfileManager.IsProfileLoadedAsync("Alice"));
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            platform.UserProfileManager.DeleteUserProfileAsync("Alice"));

        // Unlink OneDrive & MSA
        await platform.UserProfileManager.UnlinkMicrosoftAccountAndOneDriveAsync("Alice");
        Assert.False(platform.RegistryService.KeyExists(RegistryHive.Hkcu, @"Software\Microsoft\OneDrive\Accounts"));

        // Schedule deferred handover
        var spec = new DeferredHandoverSpec("Alice", "S-1-5-21-1000-2000-3000-1001", @"C:\Users\Alice", "Owner");
        await platform.UserProfileManager.ScheduleDeferredHandoverAsync(spec);
        Assert.Single(await platform.UserProfileManager.GetScheduledHandoversAsync());

        // Once unloaded, deletion removes folder, ProfileList entry, and profile record
        platform.UserProfileManager.SetProfileLoaded("Alice", false);
        await platform.UserProfileManager.DeleteUserProfileAsync("Alice");
        Assert.False(platform.FileSystem.DirectoryExists(@"C:\Users\Alice"));
        Assert.DoesNotContain(await platform.UserProfileManager.ListProfilesAsync(), p => p.Username == "Alice");
    }

    [Fact]
    public async Task InMemoryAppInventoryProvider_CoversAllFourSourcesAndWildcardAppxCleanup()
    {
        var platform = new InMemoryPlatform();

        platform.AppInventoryProvider.SeedApp(new DetectedApp("windhawk", "Windhawk", "1.5", "Ramen Software", AppInstallSource.WinGet, WingetId: "RamenSoftware.Windhawk"));
        platform.AppInventoryProvider.SeedApp(new DetectedApp("steam", "Steam", "2.1", "Valve", AppInstallSource.RegistryUninstall32, WingetId: "Valve.Steam"));
        platform.AppInventoryProvider.SeedApp(new DetectedApp("signalrgb-store", "SignalRGB Companion", "1.0", "WhirlwindFX", AppInstallSource.MicrosoftStore, PackageFamilyName: "WhirlwindFX.SignalRgb_abc123"));
        platform.AppInventoryProvider.SeedApp(new DetectedApp("lhm", "LibreHardwareMonitor", "0.9", "LHM", AppInstallSource.Portable));

        var all = await platform.AppInventoryProvider.DetectAllAsync();
        Assert.Equal(4, all.Count);

        var wingetJson = await platform.AppInventoryProvider.ExportWingetInventoryJsonAsync();
        Assert.Contains("RamenSoftware.Windhawk", wingetJson, StringComparison.Ordinal);

        var removedAppx = await platform.AppInventoryProvider.RemoveAppxPackagesMatchingAsync("*SignalRgb*");
        Assert.Equal(["WhirlwindFX.SignalRgb_abc123"], removedAppx);
        Assert.Equal(3, (await platform.AppInventoryProvider.DetectAllAsync()).Count);
    }

    [Fact]
    public async Task InMemorySystemStateProvider_ResetsWin10AndWin11SearchIndexHandlesProtectedLogsAndPurgesIdentity()
    {
        var platform = new InMemoryPlatform();

        // Seed Win10 Windows.edb AND Win11 SQLite Windows.db*
        const string searchDir = @"C:\ProgramData\Microsoft\Search\Data\Applications\Windows";
        await platform.FileSystem.WriteAllTextAsync($@"{searchDir}\Windows.edb", "win10");
        await platform.FileSystem.WriteAllTextAsync($@"{searchDir}\Windows.db", "win11");
        await platform.FileSystem.WriteAllTextAsync($@"{searchDir}\Windows.db-wal", "wal");
        await platform.FileSystem.WriteAllTextAsync($@"{searchDir}\Windows-gather.db", "gather");
        await platform.FileSystem.WriteAllTextAsync($@"{searchDir}\Windows-usn.db", "usn");

        await platform.SystemStateProvider.ResetWindowsSearchIndexAsync();
        Assert.Empty(platform.FileSystem.EnumerateFiles(searchDir));
        Assert.True((await platform.SystemStateProvider.GetServiceAsync("WSearch"))?.IsRunning);
        Assert.NotNull(platform.SystemStateProvider.SearchIndexResetAtUtc);

        // Protected service cannot be disabled or deleted
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            platform.SystemStateProvider.SetServiceStartupTypeAsync("WinDefend", ServiceStartupType.Disabled));
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            platform.SystemStateProvider.DeleteServiceAsync("WinDefend"));

        // EventLogs clear non-protected channels and warn gracefully on protected ETW channels
        var clearResult = await platform.SystemStateProvider.ClearEventLogsAsync();
        Assert.Equal(3, clearResult.ClearedChannels);
        Assert.Single(clearResult.ProtectedOrSkippedChannels);
        Assert.Single(clearResult.Warnings);

        // Identity purges (CredMan, OpenSSH Agent\Keys, Wi-Fi, Bluetooth)
        platform.SystemStateProvider.SeedCredential(new StoredCredentialInfo("target", "Generic", "user"));
        platform.SystemStateProvider.SeedOpenSshAgentKey("SHA256:abc123");
        platform.SystemStateProvider.SeedWifiProfile("CorpWifi");
        platform.SystemStateProvider.SeedBluetoothDevice("Mouse");

        Assert.Equal(1, await platform.SystemStateProvider.PurgeCredentialManagerAndVaultAsync());
        Assert.Equal(0, await platform.SystemStateProvider.CountStoredCredentialsAsync());
        Assert.True(await platform.SystemStateProvider.PurgeOpenSshAgentKeysAsync() >= 1);
        Assert.False(platform.RegistryService.KeyExists(RegistryHive.Hkcu, @"Software\OpenSSH\Agent\Keys"));
        Assert.Equal(1, await platform.SystemStateProvider.PurgeWifiProfilesAsync());
        Assert.Equal(1, await platform.SystemStateProvider.PurgeBluetoothPairingsAsync());

        // Power plan export/import roundtrip
        await platform.SystemStateProvider.ExportPowerPlanAsync("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c", @"E:\Snap\highperf.pow");
        await platform.SystemStateProvider.ImportAndActivatePowerPlanAsync(@"E:\Snap\highperf.pow", setActive: true);
        var activePlan = (await platform.SystemStateProvider.ListPowerPlansAsync()).Single(p => p.IsActive);
        Assert.Equal("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c", activePlan.Guid);
    }

    [Fact]
    public async Task InMemoryVssPrivilegeProcessAndClockFakes_BehaveDeterministically()
    {
        var platform = new InMemoryPlatform(isElevated: false);

        // Privilege checker enforces exit code 6
        var ex = Assert.Throws<WinShiftException>(() => platform.PrivilegeChecker.EnsureElevated("apply-resale"));
        Assert.Equal(WinShiftExitCode.ElevationRequired, ex.ExitCode);
        Assert.False(platform.PrivilegeChecker.TryEnableBackupAndRestorePrivileges(out var privError));
        Assert.Contains("ERROR_NOT_ALL_ASSIGNED", privError, StringComparison.Ordinal);

        platform.PrivilegeChecker.SetElevated(true);
        Assert.True(platform.PrivilegeChecker.TryEnableBackupAndRestorePrivileges(out var okError));
        Assert.Null(okError);

        // Clock deterministic advance
        var t0 = platform.Clock.UtcNow;
        platform.Clock.Advance(TimeSpan.FromMinutes(15));
        Assert.Equal(t0.AddMinutes(15), platform.Clock.UtcNow);

        // VSS restore points, shadow count/purge, image hooks, recovery guide
        var rp = await platform.VssIntegrationService.CreateRestorePointAsync("Pre-Migration");
        Assert.True(rp.Created);
        Assert.Equal(1, await platform.VssIntegrationService.CountLocalShadowCopiesAsync("C:"));

        var dryHook = await platform.VssIntegrationService.InvokeSystemImageHookAsync(
            new SystemImageHookSpec(SystemImageHookKind.Wbadmin, "E:"),
            dryRun: true);
        Assert.Contains("wbadmin start backup", dryHook.CommandExecuted, StringComparison.Ordinal);
        Assert.Null(dryHook.OutputPath);

        var appliedHook = await platform.VssIntegrationService.InvokeSystemImageHookAsync(
            new SystemImageHookSpec(SystemImageHookKind.DismWim, @"E:\WinShift\pre-resale.wim"),
            dryRun: false);
        Assert.True(appliedHook.Succeeded);
        Assert.True(platform.FileSystem.FileExists(appliedHook.OutputPath!));

        var guidePath = await platform.VssIntegrationService.WriteRecoveryGuideAsync(@"E:\WinShift");
        Assert.True(platform.FileSystem.FileExists(guidePath));

        await platform.VssIntegrationService.PurgeLocalShadowCopiesAsync("C:");
        Assert.Equal(0, await platform.VssIntegrationService.CountLocalShadowCopiesAsync("C:"));

        // Process runner records without ever starting real host processes
        platform.ProcessRunner.RegisterHandler("dism.exe", req => new ProcessResult(0, $"MOCK:{string.Join(' ', req.Arguments)}", string.Empty));
        var procRes = await platform.ProcessRunner.RunAsync(new ProcessRequest("DISM", ["/Online", "/Export-DefaultAppAssociations:out.xml"]));
        Assert.Equal(0, procRes.ExitCode);
        Assert.Contains("MOCK:/Online", procRes.StandardOutput, StringComparison.Ordinal);
        Assert.Single(platform.ProcessRunner.RecordedInvocations);
    }

    [Fact]
    public void InMemoryRegistryService_Wow64PrefixCollision_HkcuSharedSoftwareAndClasses_AndMultiStringNullRejection()
    {
        var platform = new InMemoryPlatform();

        // D-15: SOFTWARE\WOW6432NodeCustom must NOT collide with WOW6432Node double-redirection guard
        platform.RegistryService.SetValue(
            RegistryHive.Hklm,
            @"SOFTWARE\WOW6432NodeCustom\MyApp",
            new RegistryValueData("Flag", RegistryValueKind.String, StringValue: "32BIT"),
            RegistryViewMode.Registry32);

        Assert.Equal(
            "32BIT",
            platform.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\WOW6432Node\WOW6432NodeCustom\MyApp", "Flag")?.StringValue);
        Assert.Null(platform.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\WOW6432NodeCustom\MyApp", "Flag"));

        // Exact WOW6432Node and its children must NOT double-redirect
        platform.RegistryService.SetValue(
            RegistryHive.Hklm,
            @"SOFTWARE\WOW6432Node\AlreadyHere",
            new RegistryValueData("Ok", RegistryValueKind.DWord, NumericValue: 1),
            RegistryViewMode.Registry32);
        Assert.Equal(1L, platform.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\WOW6432Node\AlreadyHere", "Ok")?.NumericValue);
        Assert.False(platform.RegistryService.KeyExists(RegistryHive.Hklm, @"SOFTWARE\WOW6432Node\WOW6432Node"));

        // D-16: Real Windows 10/11 HKCU\Software is SHARED across Default/Registry64/Registry32
        platform.RegistryService.SetValue(
            RegistryHive.Hkcu,
            @"Software\Microsoft\Windows\CurrentVersion\Uninstall\PerUserApp",
            new RegistryValueData("DisplayName", RegistryValueKind.String, StringValue: "PerUserApp"),
            RegistryViewMode.Default);

        Assert.Equal(
            "PerUserApp",
            platform.RegistryService.GetValue(
                RegistryHive.Hkcu,
                @"Software\Microsoft\Windows\CurrentVersion\Uninstall\PerUserApp",
                "DisplayName",
                RegistryViewMode.Registry32)?.StringValue);
        Assert.Equal(
            "PerUserApp",
            platform.RegistryService.GetValue(
                RegistryHive.Hkcu,
                @"Software\Microsoft\Windows\CurrentVersion\Uninstall\PerUserApp",
                "DisplayName",
                RegistryViewMode.Registry64)?.StringValue);

        // D-16: HKCU\Software\Classes DOES redirect under Registry32 to HKCU\Software\Classes\WOW6432Node (without prefix collision)
        platform.RegistryService.SetValue(
            RegistryHive.Hkcu,
            @"Software\Classes\CLSID\{11111111-1111-1111-1111-111111111111}",
            new RegistryValueData(string.Empty, RegistryValueKind.String, StringValue: "Com32"),
            RegistryViewMode.Registry32);
        Assert.Equal(
            "Com32",
            platform.RegistryService.GetValue(
                RegistryHive.Hkcu,
                @"Software\Classes\WOW6432Node\CLSID\{11111111-1111-1111-1111-111111111111}",
                string.Empty)?.StringValue);

        platform.RegistryService.SetValue(
            RegistryHive.Hkcu,
            @"Software\Classes\WOW6432NodeCustom\Sub",
            new RegistryValueData("V", RegistryValueKind.String, StringValue: "X"),
            RegistryViewMode.Registry32);
        Assert.Equal(
            "X",
            platform.RegistryService.GetValue(
                RegistryHive.Hkcu,
                @"Software\Classes\WOW6432Node\WOW6432NodeCustom\Sub",
                "V")?.StringValue);

        // D-16: MultiString must reject null elements (REG_MULTI_SZ parity)
        Assert.Throws<ArgumentException>(() =>
            platform.RegistryService.SetValue(
                RegistryHive.Hkcu,
                @"Software\Test",
                new RegistryValueData("BadMulti", RegistryValueKind.MultiString, MultiStringValue: ["a", null!, "b"])));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData(" Owner")]
    [InlineData("Owner ")]
    [InlineData("Owner.")]
    [InlineData("Ow\0ner")]
    [InlineData("Ow\nner")]
    [InlineData(@"a\b")]
    [InlineData("a/b")]
    [InlineData("CON")]
    [InlineData("NUL")]
    [InlineData("CON .txt")]
    [InlineData("COM\u00B9")]
    [InlineData("Default")]
    [InlineData("default")]
    [InlineData("Public")]
    [InlineData("Administrator")]
    [InlineData("Guest")]
    [InlineData("All Users")]
    [InlineData("Default User")]
    [InlineData("DefaultAccount")]
    [InlineData("WDAGUtilityAccount")]
    [InlineData("SYSTEM")]
    [InlineData("LocalService")]
    [InlineData("NetworkService")]
    public async Task InMemoryUserProfileManager_CreateLocalAdmin_RejectsTraversalReservedAndInvalidUsernames(string badUsername)
    {
        var platform = new InMemoryPlatform();
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Default\NTUSER.DAT", "{\"subKey\":\"\"}");

        await Assert.ThrowsAsync<ArgumentException>(() =>
            platform.UserProfileManager.CreateLocalAdminAsync(badUsername, "StrongPass!1".AsMemory()));

        Assert.False(platform.FileSystem.DirectoryExists(@"C:\AppData\Roaming"));
        Assert.False(platform.FileSystem.FileExists(@"C:\NTUSER.DAT"));
    }

    [Theory]
    [InlineData("Default", "S-1-5-21-1000-2000-3000-1099", @"C:\Users\Default")]
    [InlineData("Public", "S-1-5-21-1000-2000-3000-1098", @"C:\Users\Public")]
    [InlineData("Administrator", "S-1-5-21-1000-2000-3000-500", @"C:\Users\Administrator")]
    [InlineData("Guest", "S-1-5-21-1000-2000-3000-501", @"C:\Users\Guest")]
    [InlineData("DefaultAccount", "S-1-5-21-1000-2000-3000-503", @"C:\Users\DefaultAccount")]
    [InlineData("WDAGUtilityAccount", "S-1-5-21-1000-2000-3000-504", @"C:\Users\WDAGUtilityAccount")]
    [InlineData("All Users", "S-1-5-21-1000-2000-3000-1097", @"C:\Users\All Users")]
    [InlineData("Default User", "S-1-5-21-1000-2000-3000-1096", @"C:\Users\Default User")]
    [InlineData("RenamedAdmin", "S-1-5-21-1000-2000-3000-500", @"C:\Users\RenamedAdmin")]
    [InlineData("SvcAcct1", "S-1-5-18", @"C:\Windows\System32\config\systemprofile")]
    [InlineData("SvcAcct2", "S-1-5-19", @"C:\Windows\ServiceProfiles\LocalService")]
    [InlineData("SvcAcct3", "S-1-5-20", @"C:\Windows\ServiceProfiles\NetworkService")]
    public async Task InMemoryUserProfileManager_DeleteProfile_RefusesBuiltInProfilesAndWellKnownSidsEvenWhenIsSpecialFalse(
        string username,
        string sid,
        string profilePath)
    {
        var platform = new InMemoryPlatform();
        platform.FileSystem.CreateDirectory(profilePath);
        platform.UserProfileManager.SeedProfile(new UserProfileInfo(
            username,
            sid,
            profilePath,
            IsLoaded: false,
            IsSpecial: false,
            IsAdministrator: true,
            IsMicrosoftAccountLinked: false));

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            platform.UserProfileManager.DeleteUserProfileAsync(username));

        Assert.True(platform.FileSystem.DirectoryExists(profilePath));
    }

    [Fact]
    public async Task InMemoryUserProfileManager_ComputeNextRid_NeverOverflowsIntoNegativeRid()
    {
        var platform = new InMemoryPlatform();
        platform.UserProfileManager.SeedProfile(new UserProfileInfo(
            "MaxIntUser",
            $"S-1-5-21-1000-2000-3000-{int.MaxValue}",
            @"C:\Users\MaxIntUser",
            IsLoaded: false,
            IsSpecial: false,
            IsAdministrator: false,
            IsMicrosoftAccountLinked: false));

        var created1 = await platform.UserProfileManager.CreateLocalAdminAsync("BuyerOne", "Pass123!".AsMemory());
        Assert.DoesNotContain("--", created1.Sid, StringComparison.Ordinal);
        var rid1Text = created1.Sid[(created1.Sid.LastIndexOf('-') + 1)..];
        Assert.True(uint.TryParse(rid1Text, out var rid1) && rid1 >= 1001);

        // Even with uint.MaxValue present, fallback scan finds an unused positive RID >= 1001
        platform.UserProfileManager.SeedProfile(new UserProfileInfo(
            "MaxUintUser",
            $"S-1-5-21-1000-2000-3000-{uint.MaxValue}",
            @"C:\Users\MaxUintUser",
            IsLoaded: false,
            IsSpecial: false,
            IsAdministrator: false,
            IsMicrosoftAccountLinked: false));

        var created2 = await platform.UserProfileManager.CreateLocalAdminAsync("BuyerTwo", "Pass123!".AsMemory());
        Assert.DoesNotContain("--", created2.Sid, StringComparison.Ordinal);
        var rid2Text = created2.Sid[(created2.Sid.LastIndexOf('-') + 1)..];
        Assert.True(uint.TryParse(rid2Text, out var rid2) && rid2 >= 1001);
        Assert.NotEqual(rid1, rid2);
    }

    [Fact]
    public async Task InMemorySystemStateProvider_GuardsProtectedServiceStop_PurgesBluetoothRegistry_AndRestartsWSearchOnFailure()
    {
        var platform = new InMemoryPlatform();

        // D-20: StopServiceAsync rejects IsProtected services
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            platform.SystemStateProvider.StopServiceAsync("RpcSs"));
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            platform.SystemStateProvider.StopServiceAsync("WinDefend"));
        Assert.True((await platform.SystemStateProvider.GetServiceAsync("RpcSs"))?.IsRunning);
        Assert.True((await platform.SystemStateProvider.GetServiceAsync("WinDefend"))?.IsRunning);

        // D-21: PurgeBluetoothPairingsAsync removes both BTHPORT\Parameters\Keys and Devices from HKLM
        platform.SystemStateProvider.SeedBluetoothDevice("Headphones");
        platform.RegistryService.SetValue(
            RegistryHive.Hklm,
            @"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Keys\aabbccddeeff",
            new RegistryValueData("112233445566", RegistryValueKind.Binary, BinaryValue: new byte[] { 1, 2, 3, 4 }));
        platform.RegistryService.SetValue(
            RegistryHive.Hklm,
            @"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices\112233445566",
            new RegistryValueData("Name", RegistryValueKind.String, StringValue: "Headphones"));

        var purgedCount = await platform.SystemStateProvider.PurgeBluetoothPairingsAsync();
        Assert.True(purgedCount >= 1);
        Assert.Empty(await platform.SystemStateProvider.ListBluetoothPairingsAsync());
        Assert.False(platform.RegistryService.KeyExists(RegistryHive.Hklm, @"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Keys"));
        Assert.False(platform.RegistryService.KeyExists(RegistryHive.Hklm, @"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices"));

        // D-22: ResetWindowsSearchIndexAsync restarts WSearch in try/finally when enumeration fails
        var tempRoot = Path.Combine(Path.GetTempPath(), "winshift-m1-wsearch-test", Guid.NewGuid().ToString("N"));
        try
        {
            var sbxDir = Path.Combine(tempRoot, "sandbox");
            var outsideFile = Path.Combine(tempRoot, "outside.txt");
            Directory.CreateDirectory(sbxDir);
            await File.WriteAllTextAsync(outsideFile, "do-not-touch");

            using var sbx = new FileBackedSandboxPlatform(sbxDir);
            sbx.FileSystem.CreateDirectory(@"C:\ProgramData\Microsoft\Search\Data\Applications\Windows");
            var searchHostDir = Path.Combine(sbxDir, "drives", "C", "ProgramData", "Microsoft", "Search", "Data", "Applications", "Windows");
            File.CreateSymbolicLink(Path.Combine(searchHostDir, "Windows.edb"), outsideFile);

            Assert.True((await sbx.SystemStateProvider.GetServiceAsync("WSearch"))?.IsRunning);
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
                sbx.SystemStateProvider.ResetWindowsSearchIndexAsync());

            // WSearch MUST be restarted cleanly despite exception
            Assert.True((await sbx.SystemStateProvider.GetServiceAsync("WSearch"))?.IsRunning);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task InMemoryAppInventoryProvider_UninstallAppAsync_RemovesOnlyExactIdNotSameDisplayName()
    {
        var platform = new InMemoryPlatform();
        var storeApp = new DetectedApp("app-store-1", "SharedName", "1.0", "VendorA", AppInstallSource.MicrosoftStore);
        var portableApp = new DetectedApp("app-portable-2", "SharedName", "2.0", "VendorB", AppInstallSource.Portable);

        platform.AppInventoryProvider.SeedApp(storeApp);
        platform.AppInventoryProvider.SeedApp(portableApp);

        await platform.AppInventoryProvider.UninstallAppAsync(storeApp);

        var remaining = await platform.AppInventoryProvider.DetectAllAsync();
        Assert.Single(remaining);
        Assert.Equal("app-portable-2", remaining[0].Id);
        Assert.Equal(AppInstallSource.Portable, remaining[0].Source);
    }

    [Fact]
    public async Task InMemoryVssIntegrationService_ResolveHookReceiptPath_TreatsExistingDottedDirectoryAsDirectory()
    {
        var platform = new InMemoryPlatform();
        platform.FileSystem.CreateDirectory(@"E:\Backups\v1.0");

        var result = await platform.VssIntegrationService.InvokeSystemImageHookAsync(
            new SystemImageHookSpec(SystemImageHookKind.Wbadmin, @"E:\Backups\v1.0"),
            dryRun: false);

        Assert.True(result.Succeeded);
        Assert.Equal(@"E:\Backups\v1.0\winshift-tier2-hook-receipt.json", result.OutputPath);
        Assert.True(platform.FileSystem.FileExists(result.OutputPath!));
    }
}
