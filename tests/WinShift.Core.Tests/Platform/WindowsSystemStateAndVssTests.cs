using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Platform.Windows;
using WinShift.Core.Platform.Windows.Native;

namespace WinShift.Core.Tests.Platform;

public sealed class WindowsSystemStateAndVssTests
{
    [Fact]
    public async Task WindowsSystemStateProvider_ServicesProcessesPowerPlansTasksStartupAndDismWork()
    {
        var fs = new InMemoryFileSystem();
        var reg = new InMemoryRegistryService(fs);
        var proc = new InMemoryProcessRunner();
        var priv = new InMemoryPrivilegeChecker(isElevated: true);
        var env = new InMemoryEnvironmentProvider(machineName: "WIN11-RIG");
        var vol = new InMemoryVolumeProvider();
        var backend = new FakeSystemStateBackend();

        backend.Services.AddRange([
            new ServiceStateInfo("RpcSs", "Remote Procedure Call", ServiceStartupType.Automatic, true, false),
            new ServiceStateInfo("SignalRgb.Service", "SignalRGB Service", ServiceStartupType.Automatic, true, false),
            new ServiceStateInfo("WSearch", "Windows Search", ServiceStartupType.AutomaticDelayed, true, false),
            new ServiceStateInfo("DoSvc", "Delivery Optimization", ServiceStartupType.AutomaticDelayed, true, false)
        ]);

        var state = new WindowsSystemStateProvider(backend, fs, reg, proc, priv, env, vol);

        // Protected OS services guardrail
        var listed = await state.ListServicesAsync();
        Assert.True(listed.Single(s => s.ServiceName == "RpcSs").IsProtected);
        Assert.False(listed.Single(s => s.ServiceName == "SignalRgb.Service").IsProtected);
        Assert.True((await state.GetServiceAsync("RpcSs"))!.IsProtected);

        await Assert.ThrowsAsync<InvalidOperationException>(() => state.SetServiceStartupTypeAsync("RpcSs", ServiceStartupType.Disabled));
        await Assert.ThrowsAsync<InvalidOperationException>(() => state.StopServiceAsync("RpcSs"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => state.DeleteServiceAsync("RpcSs"));
        await Assert.ThrowsAsync<KeyNotFoundException>(() => state.SetServiceStartupTypeAsync("MissingSvc", ServiceStartupType.Manual));

        // Allowed third-party service mutations including AutomaticDelayed
        await state.SetServiceStartupTypeAsync("SignalRgb.Service", ServiceStartupType.AutomaticDelayed);
        Assert.Equal(ServiceStartupType.AutomaticDelayed, (await state.GetServiceAsync("SignalRgb.Service"))!.StartupType);
        await state.StopServiceAsync("SignalRgb.Service");
        Assert.False((await state.GetServiceAsync("SignalRgb.Service"))!.IsRunning);
        await state.StartServiceAsync("SignalRgb.Service");
        Assert.True((await state.GetServiceAsync("SignalRgb.Service"))!.IsRunning);
        await state.DeleteServiceAsync("SignalRgb.Service");
        Assert.Null(await state.GetServiceAsync("SignalRgb.Service"));

        // StopProcessesByNameAsync strips .exe suffix & deduplicates
        Assert.Equal(0, await state.StopProcessesByNameAsync([]));
        Assert.Equal(2, await state.StopProcessesByNameAsync(["OneDrive.exe", "discord.exe", "ONEDRIVE"]));
        Assert.Equal(["OneDrive", "discord"], backend.LastStoppedProcessNames);

        // Power Plans (locale-independent Italian + English output)
        proc.RegisterHandler("powercfg.exe", req =>
        {
            if (req.Arguments[0] == "/list")
            {
                return new ProcessResult(
                    0,
                    """
                    Combinazioni di risparmio energia esistenti (* Attiva)
                    -----------------------------------
                    GUID combinazione risparmio energia: 381b4222-f694-41f0-9685-ff5bb260df2e  (Bilanciato)
                    GUID combinazione risparmio energia: 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c  (Prestazioni elevate) *
                    """,
                    string.Empty);
            }

            if (req.Arguments[0] == "/import")
            {
                return new ProcessResult(0, "Imported Power Scheme Successfully. GUID: e9a42b02-d5df-448d-aa00-03f14749eb61", string.Empty);
            }

            return new ProcessResult(0, "OK", string.Empty);
        });

        var plans = await state.ListPowerPlansAsync();
        Assert.Equal(2, plans.Count);
        Assert.True(plans.Single(p => p.Guid == "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c").IsActive);

        var exportedPow = await state.ExportPowerPlanAsync("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c", @"E:\Plans\high.pow");
        Assert.Equal(@"E:\Plans\high.pow", exportedPow);
        await fs.WriteAllBytesAsync(@"E:\Plans\high.pow", new byte[] { 1, 2, 3 });
        var importedGuid = await state.ImportAndActivatePowerPlanAsync(@"E:\Plans\high.pow", setActive: true);
        Assert.Equal("e9a42b02-d5df-448d-aa00-03f14749eb61", importedGuid);

        // Scheduled Tasks
        proc.RegisterHandler("schtasks.exe", req =>
        {
            if (req.Arguments[0] == "/Query")
            {
                return new ProcessResult(
                    0,
                    """
                    "HostName","TaskName","Next Run Time","Status","Author","Run As User","Scheduled Task State"
                    "WIN11-RIG","\WinShift\Handover","N/A","Ready","WinShift","SYSTEM","Enabled"
                    "WIN11-RIG","\Vendor\Updater","N/A","Disabled","Vendor, Inc.","User1","Disabled"
                    """,
                    string.Empty);
            }

            return new ProcessResult(0, "SUCCESS", string.Empty);
        });

        var tasks = await state.ListScheduledTasksAsync();
        Assert.Equal(2, tasks.Count);
        Assert.True(tasks[0].IsEnabled);
        Assert.False(tasks[1].IsEnabled);
        Assert.Equal("Vendor, Inc.", tasks[1].Author);

        await state.DeleteScheduledTaskAsync(@"\Vendor\Updater");
        await state.ImportScheduledTaskAsync(new ScheduledTaskInfo(
            @"\WinShift\TestTask",
            "TestTask",
            "WinShift",
            "SYSTEM",
            true,
            "<Task version=\"1.2\"></Task>"));
        await Assert.ThrowsAsync<InvalidDataException>(() => state.ImportScheduledTaskAsync(new ScheduledTaskInfo(
            @"\WinShift\BadTask", "BadTask", null, null, true, "<!DOCTYPE x><Task />")));

        // Startup entries (HKLM64, HKLM32, HKCU, User + Common Startup folders)
        reg.SetValue(RegistryHive.Hklm, WindowsSystemStateProvider.RunRegistrySubKey,
            new RegistryValueData("Windhawk", RegistryValueKind.String, StringValue: "windhawk.exe"), RegistryViewMode.Registry64);
        reg.SetValue(RegistryHive.Hkcu, WindowsSystemStateProvider.RunRegistrySubKey,
            new RegistryValueData("Discord", RegistryValueKind.String, StringValue: "Update.exe"));
        await fs.WriteAllTextAsync($@"{env.AppDataPath}\Microsoft\Windows\Start Menu\Programs\Startup\App.lnk", "shortcut");
        await fs.WriteAllTextAsync($@"{env.AppDataPath}\Microsoft\Windows\Start Menu\Programs\Startup\desktop.ini", "ignore");

        var startup = await state.ListStartupEntriesAsync();
        Assert.Equal(3, startup.Count);
        await state.RemoveStartupEntryAsync("hkcu-run:Discord");
        await state.RemoveStartupEntryAsync("hklm-run:Windhawk");
        await state.RemoveStartupEntryAsync($"startup-file:{env.AppDataPath}\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\App.lnk");
        Assert.Empty(await state.ListStartupEntriesAsync());
        await Assert.ThrowsAsync<ArgumentException>(() => state.RemoveStartupEntryAsync("invalid-prefix:foo"));

        // DISM OEM Default App Associations (handling UCPD.sys + XXE protection)
        const string validAssocXml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><DefaultAssociations><Association Identifier=\".html\" ProgId=\"BraveHTML\" /></DefaultAssociations>";
        proc.RegisterHandler("dism.exe", req =>
        {
            var exportArg = req.Arguments.FirstOrDefault(a => a.StartsWith("/Export-DefaultAppAssociations:", StringComparison.OrdinalIgnoreCase));
            if (exportArg is not null)
            {
                var path = exportArg["/Export-DefaultAppAssociations:".Length..];
                fs.WriteAllTextAsync(path, validAssocXml).GetAwaiter().GetResult();
            }

            return new ProcessResult(0, "DISM OK", string.Empty);
        });

        var exportedXml = await state.ExportDismDefaultAssociationsXmlAsync();
        Assert.Contains("BraveHTML", exportedXml, StringComparison.Ordinal);
        await state.ImportDismDefaultAssociationsXmlAsync(validAssocXml);
        await Assert.ThrowsAsync<InvalidDataException>(() => state.ImportDismDefaultAssociationsXmlAsync("<!DOCTYPE x><DefaultAssociations />"));
    }

    [Fact]
    public async Task WindowsSystemStateProvider_CredManOpenSshWifiBluetoothEventLogsSearchIndexAndCipherWGateWork()
    {
        var fs = new InMemoryFileSystem();
        var reg = new InMemoryRegistryService(fs);
        var proc = new InMemoryProcessRunner();
        var priv = new InMemoryPrivilegeChecker(isElevated: true);
        var env = new InMemoryEnvironmentProvider(machineName: "WIN11-RIG");
        var vol = new InMemoryVolumeProvider();
        var vss = new InMemoryVssIntegrationService(fs, new InMemoryClock());
        vss.SetLocalShadowCopyCount(3);
        var backend = new FakeSystemStateBackend();

        backend.Services.Add(new ServiceStateInfo("WSearch", "Windows Search", ServiceStartupType.AutomaticDelayed, true, false));
        backend.Services.Add(new ServiceStateInfo("DoSvc", "Delivery Optimization", ServiceStartupType.AutomaticDelayed, true, false));
        backend.Credentials.AddRange([
            new NativeCredentialRecord("git:https://github.com", Win32Constants.CRED_TYPE_GENERIC, "Proiettile77"),
            new NativeCredentialRecord("TERMSRV/nas", Win32Constants.CRED_TYPE_DOMAIN_PASSWORD, "admin")
        ]);
        backend.BluetoothDevices.Add(new NativeBluetoothDeviceRecord(0xAABBCCDDEEFFUL, "Sony WH-1000XM5"));
        backend.EventLogs.AddRange([
            new EventLogChannelInfo("Application", 50, IsProtected: false),
            new EventLogChannelInfo("Microsoft-Windows-LiveId/Operational", 10, IsProtected: true),
            new EventLogChannelInfo("Security-Restricted", 5, IsProtected: false)
        ]);
        backend.AccessDeniedEventLogs.Add("Security-Restricted");

        var state = new WindowsSystemStateProvider(backend, fs, reg, proc, priv, env, vol, vss);

        // CredMan & Vault (zero CredentialBlob exposure)
        Assert.Equal(2, await state.CountStoredCredentialsAsync());
        var creds = await state.ListStoredCredentialsAsync();
        Assert.Equal("Generic", creds[0].CredentialType);
        Assert.Equal("DomainPassword", creds[1].CredentialType);
        Assert.Equal(2, await state.PurgeCredentialManagerAndVaultAsync());
        Assert.Equal(0, await state.CountStoredCredentialsAsync());

        // OpenSSH Agent\Keys
        reg.CreateKey(RegistryHive.Hkcu, $@"{WindowsSystemStateProvider.OpenSshAgentKeysSubKey}\SHA256-Key1");
        reg.CreateKey(RegistryHive.Hkcu, $@"{WindowsSystemStateProvider.OpenSshAgentKeysSubKey}\SHA256-Key2");
        Assert.Equal(2, await state.PurgeOpenSshAgentKeysAsync());
        Assert.Equal(0, await state.PurgeOpenSshAgentKeysAsync());

        // Wi-Fi (locale-independent Italian netsh output)
        var wifiDeleted = false;
        proc.RegisterHandler("netsh.exe", req =>
        {
            if (req.Arguments.Contains("show"))
            {
                return new ProcessResult(
                    0,
                    """
                    Profili sull'interfaccia Wi-Fi:

                    Profili criteri di gruppo (sola lettura)
                    ---------------------------------
                        <Nessuno>

                    Profili utente
                    -------------
                        Tutti i profili utente    : HomeFiber_5G
                        Tutti i profili utente    : OfficeCorp_WiFi
                    """,
                    string.Empty);
            }

            wifiDeleted = true;
            return new ProcessResult(0, "Deleted", string.Empty);
        });

        Assert.Equal(["HomeFiber_5G", "OfficeCorp_WiFi"], await state.ListWifiProfilesAsync());
        Assert.Equal(2, await state.PurgeWifiProfilesAsync());
        Assert.True(wifiDeleted);

        // Bluetooth including BTHPORT registry + graceful handling
        reg.SetValue(RegistryHive.Hklm, $@"{WindowsSystemStateProvider.BluetoothDevicesSubKey}\001122334455",
            new RegistryValueData("Name", RegistryValueKind.String, StringValue: "Keychron K2"));
        var bt = await state.ListBluetoothPairingsAsync();
        Assert.Contains("Sony WH-1000XM5", bt);
        Assert.Contains("Keychron K2", bt);
        Assert.True(await state.PurgeBluetoothPairingsAsync() >= 1);
        Assert.Empty(backend.BluetoothDevices);

        // EventLogs skipping protected & ACCESS_DENIED channels without aborting
        Assert.Equal(3, (await state.ListEventLogsAsync()).Count);
        var clearRes = await state.ClearEventLogsAsync();
        Assert.Equal(1, clearRes.ClearedChannels);
        Assert.Equal(2, clearRes.ProtectedOrSkippedChannels.Count);
        Assert.Equal(2, clearRes.Warnings.Count);

        // WSearch Reset: deletes BOTH Win10 Windows.edb AND Win11 Windows.db* + logs + restarts WSearch in finally!
        var searchDir = $@"{env.ProgramDataPath}\Microsoft\Search\Data\Applications\Windows";
        foreach (var file in new[] { "Windows.edb", "Windows.db", "Windows.db-wal", "Windows-gather.db", "Windows-usn.db", "edb00001.log", "edb.chk", "Tmp.edb", "keep.txt" })
        {
            await fs.WriteAllTextAsync($@"{searchDir}\{file}", "data");
        }

        await state.ResetWindowsSearchIndexAsync();
        Assert.Equal([$@"{searchDir}\keep.txt"], fs.EnumerateFiles(searchDir));
        Assert.True((await state.GetServiceAsync("WSearch"))!.IsRunning);
        Assert.Contains("STOP:WSearch", backend.ServiceTransitions);
        Assert.Contains("START:WSearch", backend.ServiceTransitions);

        // Delivery Optimization + System Temp / Prefetch / WER / Minidump / MEMORY.DMP
        await fs.WriteAllTextAsync($@"{env.SystemRootPath}\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache\chunk.bin", "x");
        await state.ClearDeliveryOptimizationCacheAsync();
        Assert.Empty(fs.EnumerateFiles($@"{env.SystemRootPath}\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache"));
        Assert.True((await state.GetServiceAsync("DoSvc"))!.IsRunning);

        await fs.WriteAllTextAsync($@"{env.SystemRootPath}\Temp\a.tmp", "x");
        await fs.WriteAllTextAsync($@"{env.SystemRootPath}\Prefetch\APP.pf", "x");
        await fs.WriteAllTextAsync($@"{env.ProgramDataPath}\Microsoft\Windows\WER\crash.wer", "x");
        await fs.WriteAllTextAsync($@"{env.SystemRootPath}\Minidump\mini.dmp", "x");
        await fs.WriteAllTextAsync($@"{env.SystemRootPath}\MEMORY.DMP", "x");
        await state.ClearSystemTempPrefetchAndWerAsync();
        Assert.False(fs.FileExists($@"{env.SystemRootPath}\MEMORY.DMP"));
        Assert.Empty(fs.EnumerateFiles($@"{env.SystemRootPath}\Prefetch"));

        // DEFENSE-IN-DEPTH cipher /w SSD wear warning gate!
        var cipherCalls = 0;
        proc.RegisterHandler("cipher.exe", req =>
        {
            cipherCalls++;
            return new ProcessResult(0, $"Wiped {req.Arguments[0]}", string.Empty);
        });

        var wearEx1 = await Assert.ThrowsAsync<WinShiftException>(() => state.RunFreeSpaceWipeAsync("C:"));
        Assert.Equal(WinShiftExitCode.ConfirmationRequired, wearEx1.ExitCode);
        Assert.Equal("SSD_WEAR_WARNING_ACK_REQUIRED", wearEx1.ErrorCode);
        Assert.Equal(0, cipherCalls);

        var wearEx2 = await Assert.ThrowsAsync<WinShiftException>(() => state.RunFreeSpaceWipeAsync("C:", acknowledgeSsdWearWarning: false));
        Assert.Equal(WinShiftExitCode.ConfirmationRequired, wearEx2.ExitCode);
        Assert.Equal(0, cipherCalls);

        var wipeRes = await state.RunFreeSpaceWipeAsync("c:", acknowledgeSsdWearWarning: true);
        Assert.Equal(0, wipeRes.ExitCode);
        Assert.Equal(1, cipherCalls);

        state.CipherWSsdWearWarningAcknowledged = true;
        var wipeRes2 = await state.RunFreeSpaceWipeAsync("C:");
        Assert.Equal(0, wipeRes2.ExitCode);
        Assert.Equal(2, cipherCalls);

        // GetSystemHostInfoAsync
        reg.SetValue(RegistryHive.Hklm, WindowsSystemStateProvider.CurrentVersionSubKey, new RegistryValueData("CurrentBuildNumber", RegistryValueKind.String, StringValue: "26100"));
        reg.SetValue(RegistryHive.Hklm, WindowsSystemStateProvider.CurrentVersionSubKey, new RegistryValueData("UBR", RegistryValueKind.DWord, NumericValue: 2894));
        proc.RegisterHandler("dsregcmd.exe", _ => new ProcessResult(0, "AzureAdJoined : YES\r\n", string.Empty));
        var hostInfo = await state.GetSystemHostInfoAsync();
        Assert.Equal("26100.2894", hostInfo.OsBuild);
        Assert.Equal(3, hostInfo.LocalVssShadowCount);
        Assert.True(hostInfo.IsEntraIdJoined);

        if (!OperatingSystem.IsWindows())
        {
            var live = new WindowsSystemStateProvider();
            await Assert.ThrowsAsync<PlatformNotSupportedException>(() => live.ListServicesAsync());
        }
    }

    [Fact]
    public async Task WindowsVssIntegrationService_AndWindowsPlatform_EnforceAllTier2AndDisposalInvariants()
    {
        var fs = new InMemoryFileSystem();
        var reg = new InMemoryRegistryService(fs);
        var vol = new InMemoryVolumeProvider();
        var proc = new InMemoryProcessRunner();
        var priv = new InMemoryPrivilegeChecker(isElevated: true);
        var env = new InMemoryEnvironmentProvider();
        var clock = new InMemoryClock();
        var vssBackend = new FakeVssBackend();

        var vss = new WindowsVssIntegrationService(vssBackend, reg, fs, vol, proc, priv, env, clock);

        // 1. CreateRestorePointAsync sets SystemRestorePointCreationFrequency=0 during call and DELETES it when absent before
        long? observedFreqDuringCall = null;
        vssBackend.OnSetRestorePoint = (eventType, _, _, _) =>
        {
            if (eventType == Win32Constants.BEGIN_SYSTEM_CHANGE)
            {
                observedFreqDuringCall = reg.GetValue(RegistryHive.Hklm, WindowsVssIntegrationService.SystemRestoreSubKey, WindowsVssIntegrationService.CreationFrequencyValueName)?.NumericValue;
            }

            return (true, Win32Constants.ERROR_SUCCESS, 77L);
        };

        var rp1 = await vss.CreateRestorePointAsync("WinShift Pre-Resale");
        Assert.True(rp1.Created);
        Assert.Equal(77, rp1.SequenceNumber);
        Assert.Equal(0L, observedFreqDuringCall);
        Assert.Null(reg.GetValue(RegistryHive.Hklm, WindowsVssIntegrationService.SystemRestoreSubKey, WindowsVssIntegrationService.CreationFrequencyValueName));

        // 2. When SystemRestorePointCreationFrequency existed beforehand (e.g. 1440), restores original value in finally even on ERROR_SERVICE_DISABLED (1058)!
        reg.SetValue(RegistryHive.Hklm, WindowsVssIntegrationService.SystemRestoreSubKey,
            new RegistryValueData(WindowsVssIntegrationService.CreationFrequencyValueName, RegistryValueKind.DWord, NumericValue: 1440));
        vssBackend.OnSetRestorePoint = (_, _, _, _) => (false, Win32Constants.ERROR_SERVICE_DISABLED, 0L);

        var rpDisabled = await vss.CreateRestorePointAsync("Disabled SR");
        Assert.False(rpDisabled.Created);
        Assert.Contains("1058", rpDisabled.Warning!, StringComparison.Ordinal);
        Assert.Equal(1440L, reg.GetValue(RegistryHive.Hklm, WindowsVssIntegrationService.SystemRestoreSubKey, WindowsVssIntegrationService.CreationFrequencyValueName)?.NumericValue);

        // 3. Locale-independent vssadmin shadow counting + purge
        proc.RegisterHandler("vssadmin.exe", req =>
        {
            if (req.Arguments[0] == "list")
            {
                return new ProcessResult(
                    0,
                    """
                    Volume copia shadow: \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1
                    Volume copia shadow: \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy2
                    Ripetizione: \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy2
                    """,
                    string.Empty);
            }

            return new ProcessResult(0, "Deleted 2 shadow copies", string.Empty);
        });

        Assert.Equal(2, await vss.CountLocalShadowCopiesAsync("C:"));
        var purgeRes = await vss.PurgeLocalShadowCopiesAsync("C:");
        Assert.Equal(0, purgeRes.ExitCode);

        // 4. InvokeSystemImageHookAsync enforces non-system volume gate & supports dryRun + wbadmin + DISM + CustomCommand
        var gateEx = await Assert.ThrowsAsync<WinShiftException>(() =>
            vss.InvokeSystemImageHookAsync(new SystemImageHookSpec(SystemImageHookKind.Wbadmin, @"C:\Image")));
        Assert.Equal(WinShiftExitCode.SafetyGateBlocked, gateEx.ExitCode);
        Assert.Equal("SYSTEM_IMAGE_TARGET_FORBIDDEN", gateEx.ErrorCode);

        var wbadminCalled = false;
        proc.RegisterHandler("wbadmin.exe", _ =>
        {
            wbadminCalled = true;
            return new ProcessResult(0, "Image complete", string.Empty);
        });
        proc.RegisterHandler("dism.exe", _ => new ProcessResult(0, "WIM captured", string.Empty));

        var dryWb = await vss.InvokeSystemImageHookAsync(new SystemImageHookSpec(SystemImageHookKind.Wbadmin, "E:"), dryRun: true);
        Assert.True(dryWb.Succeeded);
        Assert.False(wbadminCalled);
        Assert.Contains("-backupTarget:E:", dryWb.CommandExecuted, StringComparison.Ordinal);

        var realWb = await vss.InvokeSystemImageHookAsync(new SystemImageHookSpec(SystemImageHookKind.Wbadmin, "E:"), dryRun: false);
        Assert.True(realWb.Succeeded);
        Assert.True(wbadminCalled);

        var dismRes = await vss.InvokeSystemImageHookAsync(new SystemImageHookSpec(SystemImageHookKind.DismWim, @"E:\Images"), dryRun: false);
        Assert.True(dismRes.Succeeded);
        Assert.Equal(@"E:\Images\winshift-system.wim", dismRes.OutputPath);

        await Assert.ThrowsAsync<WinShiftException>(() => vss.InvokeSystemImageHookAsync(
            new SystemImageHookSpec(SystemImageHookKind.CustomCommand, @"E:\Images", "wmic.exe", ["os"]), dryRun: true));

        // 5. WriteRecoveryGuideAsync
        var guidePath = await vss.WriteRecoveryGuideAsync(@"E:\WinShiftBackup");
        Assert.Equal(@"E:\WinShiftBackup\RECOVERY_GUIDE.md", guidePath);
        var guideText = await fs.ReadAllTextAsync(guidePath);
        Assert.Contains("wbadmin", guideText, StringComparison.Ordinal);
        Assert.Contains("bcdboot", guideText, StringComparison.Ordinal);

        // 6. WindowsPlatform composition, IPlatformServices facade & deterministic Dispose()
        using var livePlatform = new WindowsPlatform();
        Assert.False(livePlatform.IsSandbox);
        IPlatformServices iface = livePlatform;
        Assert.Same(livePlatform.FileSystem, iface.FileSystem);
        Assert.Same(livePlatform.VolumeProvider, iface.VolumeProvider);
        Assert.Same(livePlatform.RegistryService, iface.RegistryService);
        Assert.Same(livePlatform.RegistryHiveManager, iface.RegistryHiveManager);
        Assert.Same(livePlatform.UserProfileManager, iface.UserProfileManager);
        Assert.Same(livePlatform.AppInventoryProvider, iface.AppInventoryProvider);
        Assert.Same(livePlatform.SystemStateProvider, iface.SystemStateProvider);
        Assert.Same(livePlatform.VssIntegrationService, iface.VssIntegrationService);
        Assert.Same(livePlatform.PrivilegeChecker, iface.PrivilegeChecker);
        Assert.Same(livePlatform.ProcessRunner, iface.ProcessRunner);
        Assert.Same(livePlatform.EnvironmentProvider, iface.EnvironmentProvider);
        Assert.Same(livePlatform.Clock, iface.Clock);
        livePlatform.Dispose(); // Explicit + using verifies idempotent disposal

        if (!OperatingSystem.IsWindows())
        {
            var liveVss = new WindowsVssIntegrationService();
            await Assert.ThrowsAsync<PlatformNotSupportedException>(() => liveVss.CreateRestorePointAsync("Test"));
        }
    }

    [Fact]
    public async Task WindowsPlatform_DisposeUnloadsActiveHives_AndSystemStateAndVssEdgeCasesWork()
    {
        // Startup type mapping round-trips (OS-neutral helpers backing LiveWindowsSystemStateBackend)
        Assert.Equal(Win32Constants.SERVICE_BOOT_START, WindowsSystemStateProvider.MapStartupTypeToWin32(ServiceStartupType.Boot));
        Assert.Equal(Win32Constants.SERVICE_SYSTEM_START, WindowsSystemStateProvider.MapStartupTypeToWin32(ServiceStartupType.System));
        Assert.Equal(Win32Constants.SERVICE_AUTO_START, WindowsSystemStateProvider.MapStartupTypeToWin32(ServiceStartupType.Automatic));
        Assert.Equal(Win32Constants.SERVICE_AUTO_START, WindowsSystemStateProvider.MapStartupTypeToWin32(ServiceStartupType.AutomaticDelayed));
        Assert.Equal(Win32Constants.SERVICE_DEMAND_START, WindowsSystemStateProvider.MapStartupTypeToWin32(ServiceStartupType.Manual));
        Assert.Equal(Win32Constants.SERVICE_DISABLED, WindowsSystemStateProvider.MapStartupTypeToWin32(ServiceStartupType.Disabled));
        Assert.Throws<ArgumentOutOfRangeException>(() => WindowsSystemStateProvider.MapStartupTypeToWin32((ServiceStartupType)99));

        Assert.Equal(ServiceStartupType.Boot, WindowsSystemStateProvider.MapWin32ToStartupType(Win32Constants.SERVICE_BOOT_START, false));
        Assert.Equal(ServiceStartupType.System, WindowsSystemStateProvider.MapWin32ToStartupType(Win32Constants.SERVICE_SYSTEM_START, false));
        Assert.Equal(ServiceStartupType.Automatic, WindowsSystemStateProvider.MapWin32ToStartupType(Win32Constants.SERVICE_AUTO_START, false));
        Assert.Equal(ServiceStartupType.AutomaticDelayed, WindowsSystemStateProvider.MapWin32ToStartupType(Win32Constants.SERVICE_AUTO_START, true));
        Assert.Equal(ServiceStartupType.Disabled, WindowsSystemStateProvider.MapWin32ToStartupType(Win32Constants.SERVICE_DISABLED, false));
        Assert.Equal(ServiceStartupType.Manual, WindowsSystemStateProvider.MapWin32ToStartupType(Win32Constants.SERVICE_DEMAND_START, false));

        // WindowsPlatform internal wiring + deterministic Dispose() unloading an active mounted hive!
        var fs = new InMemoryFileSystem();
        await fs.WriteAllBytesAsync(@"C:\Users\Default\NTUSER.DAT", new byte[] { 0x72, 0x65, 0x67, 0x66 });
        var reg = new InMemoryRegistryService(fs);
        var priv = new InMemoryPrivilegeChecker(isElevated: true);
        var proc = new InMemoryProcessRunner();
        var env = new InMemoryEnvironmentProvider();
        var vol = new InMemoryVolumeProvider();
        var clock = new SystemClock();

        var unloadCalls = 0;
        var hiveBackend = new TrackingHiveBackend(reg, () => unloadCalls++);
        var hiveMgr = new WindowsRegistryHiveManager(hiveBackend, fs, reg, priv);

        var winFs = new WindowsFileSystem();
        var winVol = new WindowsVolumeProvider();
        var winReg = new WindowsRegistryService();
        var winProf = new WindowsUserProfileManager();
        var winApp = new WindowsAppInventoryProvider(reg, proc, fs, env, priv);
        var winVss = new WindowsVssIntegrationService(new FakeVssBackend(), reg, fs, vol, proc, priv, env, clock);
        var winState = new WindowsSystemStateProvider(new FakeSystemStateBackend(), fs, reg, proc, priv, env, vol, winVss);
        var winPriv = new WindowsPrivilegeChecker();
        var winProc = new WindowsProcessRunner();
        var winEnv = new WindowsEnvironmentProvider();

        var platform = new WindowsPlatform(winFs, winVol, winReg, hiveMgr, winProf, winApp, winState, winVss, winPriv, winProc, winEnv, clock);
        var mounted = platform.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "WinShiftDisposeTest");
        Assert.True(platform.RegistryHiveManager.IsHiveMounted("WinShiftDisposeTest"));

        platform.Dispose();
        Assert.True(mounted.IsUnloaded);
        Assert.Equal(1, unloadCalls);
        Assert.Empty(platform.RegistryHiveManager.GetActiveMountKeys());

        // Additional VSS & SystemState edge cases
        var vssBackend = new FakeVssBackend { OnSetRestorePoint = (_, _, _, _) => (false, 87u, 0L) };
        var vss2 = new WindowsVssIntegrationService(vssBackend, reg, fs, vol, proc, priv, env, clock);
        var genericFail = await vss2.CreateRestorePointAsync("Generic error");
        Assert.False(genericFail.Created);
        Assert.Contains("87", genericFail.Warning!, StringComparison.Ordinal);

        proc.RegisterHandler("vssadmin.exe", _ => new ProcessResult(1, string.Empty, "error"));
        Assert.Equal(0, await vss2.CountLocalShadowCopiesAsync("C:"));

        proc.RegisterHandler("my-imager.exe", _ => new ProcessResult(1, string.Empty, "disk full"));
        var customFail = await vss2.InvokeSystemImageHookAsync(
            new SystemImageHookSpec(SystemImageHookKind.CustomCommand, @"E:\Img", "my-imager.exe", ["--dest", @"E:\Img"]),
            dryRun: false);
        Assert.False(customFail.Succeeded);
        Assert.Contains("disk full", customFail.ErrorMessage!, StringComparison.Ordinal);

        await Assert.ThrowsAsync<ArgumentException>(() => vss2.InvokeSystemImageHookAsync(
            new SystemImageHookSpec(SystemImageHookKind.CustomCommand, @"E:\Img", customCommand: " "), dryRun: true));

        // All CredentialType mappings + non-access-denied EventLog warning + empty Wi-Fi purge
        var stateBackend = new FakeSystemStateBackend();
        stateBackend.Credentials.AddRange([
            new NativeCredentialRecord("c1", Win32Constants.CRED_TYPE_DOMAIN_CERTIFICATE, null),
            new NativeCredentialRecord("c2", Win32Constants.CRED_TYPE_DOMAIN_VISIBLE_PASSWORD, null),
            new NativeCredentialRecord("c3", Win32Constants.CRED_TYPE_GENERIC_CERTIFICATE, null),
            new NativeCredentialRecord("c4", Win32Constants.CRED_TYPE_DOMAIN_EXTENDED, null),
            new NativeCredentialRecord("c5", 99u, null)
        ]);
        stateBackend.EventLogs.Add(new EventLogChannelInfo("CorruptChannel", 1, false));
        stateBackend.FailingEventLogs.Add("CorruptChannel");

        var state2 = new WindowsSystemStateProvider(stateBackend, fs, reg, proc, priv, env, vol, vss2);
        var mappedCreds = await state2.ListStoredCredentialsAsync();
        Assert.Equal(["DomainCertificate", "DomainVisiblePassword", "GenericCertificate", "DomainExtended", "Type99"],
            mappedCreds.Select(static c => c.CredentialType).ToArray());

        var evtRes = await state2.ClearEventLogsAsync();
        Assert.Equal(0, evtRes.ClearedChannels);
        Assert.Single(evtRes.ProtectedOrSkippedChannels);

        proc.RegisterHandler("netsh.exe", _ => new ProcessResult(1, string.Empty, "no wlan"));
        Assert.Equal(0, await state2.PurgeWifiProfilesAsync());
    }

    private sealed class TrackingHiveBackend(InMemoryRegistryService reg, Action onUnload) : IRegistryHiveNativeBackend
    {
        public int LoadKey(nint rootKey, string mountKeyName, string hiveFilePath)
        {
            reg.CreateKey(RegistryHive.Hklm, mountKeyName);
            return Win32Constants.ERROR_SUCCESS;
        }

        public int FlushKey(nint rootKey, string mountKeyName) => Win32Constants.ERROR_SUCCESS;

        public int UnloadKey(nint rootKey, string mountKeyName)
        {
            onUnload();
            _ = reg.DeleteSubKeyTree(RegistryHive.Hklm, mountKeyName);
            return Win32Constants.ERROR_SUCCESS;
        }

        public void CollectAndWaitForFinalizers()
        {
        }

        public void SleepRetryDelay(int milliseconds)
        {
        }
    }

    private sealed class FakeSystemStateBackend : ISystemStateNativeBackend
    {
        public List<ServiceStateInfo> Services { get; } = [];

        public List<string> ServiceTransitions { get; } = [];

        public IReadOnlyList<string> LastStoppedProcessNames { get; private set; } = [];

        public List<NativeCredentialRecord> Credentials { get; } = [];

        public List<NativeBluetoothDeviceRecord> BluetoothDevices { get; } = [];

        public List<EventLogChannelInfo> EventLogs { get; } = [];

        public HashSet<string> AccessDeniedEventLogs { get; } = new(StringComparer.OrdinalIgnoreCase);

        public HashSet<string> FailingEventLogs { get; } = new(StringComparer.OrdinalIgnoreCase);

        public IReadOnlyList<ServiceStateInfo> ListServices() => Services.ToArray();

        public ServiceStateInfo? GetService(string serviceName) =>
            Services.FirstOrDefault(s => string.Equals(s.ServiceName, serviceName, StringComparison.OrdinalIgnoreCase));

        public void SetServiceStartupType(string serviceName, ServiceStartupType startupType)
        {
            var idx = Services.FindIndex(s => string.Equals(s.ServiceName, serviceName, StringComparison.OrdinalIgnoreCase));
            Services[idx] = Services[idx] with { StartupType = startupType };
        }

        public void StopService(string serviceName)
        {
            var idx = Services.FindIndex(s => string.Equals(s.ServiceName, serviceName, StringComparison.OrdinalIgnoreCase));
            Services[idx] = Services[idx] with { IsRunning = false };
            ServiceTransitions.Add($"STOP:{serviceName}");
        }

        public void StartService(string serviceName)
        {
            var idx = Services.FindIndex(s => string.Equals(s.ServiceName, serviceName, StringComparison.OrdinalIgnoreCase));
            Services[idx] = Services[idx] with { IsRunning = true };
            ServiceTransitions.Add($"START:{serviceName}");
        }

        public void DeleteService(string serviceName) =>
            Services.RemoveAll(s => string.Equals(s.ServiceName, serviceName, StringComparison.OrdinalIgnoreCase));

        public int StopProcessesByName(IReadOnlyList<string> processNames)
        {
            LastStoppedProcessNames = processNames.ToArray();
            return processNames.Count;
        }

        public IReadOnlyList<NativeCredentialRecord> EnumerateCredentials() => Credentials.ToArray();

        public int DeleteAllCredentialsAndVaultItems()
        {
            var count = Credentials.Count;
            Credentials.Clear();
            return count;
        }

        public IReadOnlyList<NativeBluetoothDeviceRecord> EnumerateBluetoothDevices() => BluetoothDevices.ToArray();

        public bool RemoveBluetoothDevice(ulong address) =>
            BluetoothDevices.RemoveAll(d => d.Address == address) > 0;

        public IReadOnlyList<EventLogChannelInfo> ListEventLogs() => EventLogs.ToArray();

        public (bool Cleared, bool AccessDenied, string? Warning) ClearEventLogChannel(string channelName) =>
            AccessDeniedEventLogs.Contains(channelName)
                ? (false, true, "Access is denied.")
                : FailingEventLogs.Contains(channelName)
                    ? (false, false, "Channel corrupted.")
                    : (true, false, null);
    }

    private sealed class FakeVssBackend : IVssNativeBackend
    {
        public Func<uint, uint, long, string, (bool Succeeded, uint Status, long SequenceNumber)>? OnSetRestorePoint { get; set; }

        public (bool Succeeded, uint Status, long SequenceNumber) SetRestorePoint(
            uint eventType,
            uint restorePointType,
            long sequenceNumber,
            string description) =>
            OnSetRestorePoint?.Invoke(eventType, restorePointType, sequenceNumber, description)
            ?? (true, Win32Constants.ERROR_SUCCESS, 1L);
    }
}
