using WinShift.Core.Abstractions.Models;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Core.Tests.SandboxTests;

public sealed class RegistryHiveLifecycleTests : IDisposable
{
    private readonly string _testRoot;

    public RegistryHiveLifecycleTests()
    {
        _testRoot = Path.Combine(Path.GetTempPath(), "winshift-m1-hive-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_testRoot);
    }

    public void Dispose()
    {
        if (Directory.Exists(_testRoot))
        {
            Directory.Delete(_testRoot, recursive: true);
        }
    }

    [Fact]
    public async Task InMemoryHive_LoadWriteUnloadReload_PersistsKeysViaBothMountedHiveAndRegistryService()
    {
        var platform = new InMemoryPlatform();
        const string hivePath = @"C:\Users\Default\NTUSER.DAT";
        await platform.FileSystem.WriteAllTextAsync(hivePath, string.Empty);

        using (var mounted = platform.RegistryHiveManager.LoadHive(hivePath, "WINSHIFT_DEFAULT_TEMP", RegistryHive.Hklm))
        {
            Assert.False(mounted.IsUnloaded);
            Assert.True(platform.RegistryHiveManager.IsHiveMounted("WINSHIFT_DEFAULT_TEMP", RegistryHive.Hklm));
            Assert.Contains(@"HKLM\WINSHIFT_DEFAULT_TEMP", platform.RegistryHiveManager.GetActiveMountKeys());

            // Write via IMountedHive directly
            mounted.SetValue(
                @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                new RegistryValueData("HideFileExt", RegistryValueKind.DWord, NumericValue: 0));

            // Read & write the SAME live hive through IRegistryService
            var viaService = platform.RegistryService.GetValue(
                RegistryHive.Hklm,
                @"WINSHIFT_DEFAULT_TEMP\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                "HideFileExt");
            Assert.Equal(0L, viaService?.NumericValue);

            platform.RegistryService.SetValue(
                RegistryHive.Hklm,
                @"WINSHIFT_DEFAULT_TEMP\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                new RegistryValueData("AppsUseLightTheme", RegistryValueKind.DWord, NumericValue: 0));

            Assert.Contains("WINSHIFT_DEFAULT_TEMP", platform.RegistryService.EnumerateSubKeys(RegistryHive.Hklm, string.Empty));
        }

        // After Dispose: mount detached cleanly
        Assert.False(platform.RegistryHiveManager.IsHiveMounted("WINSHIFT_DEFAULT_TEMP", RegistryHive.Hklm));
        Assert.Empty(platform.RegistryHiveManager.GetActiveMountKeys());
        Assert.False(platform.RegistryService.KeyExists(RegistryHive.Hklm, @"WINSHIFT_DEFAULT_TEMP\Software"));

        // Remount under HKU and verify both writes persisted
        using var verifyMount = platform.RegistryHiveManager.LoadHive(hivePath, "WINSHIFT_VERIFY", RegistryHive.Hku);
        var hideExt = verifyMount.GetValue(@"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt");
        var darkTheme = verifyMount.GetValue(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme");
        Assert.Equal(0L, hideExt?.NumericValue);
        Assert.Equal(0L, darkTheme?.NumericValue);
    }

    [Fact]
    public async Task InMemoryHive_DuplicateMountKeyOrSameFile_Rejected()
    {
        var platform = new InMemoryPlatform();
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Default\NTUSER.DAT", string.Empty);
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Other\NTUSER.DAT", string.Empty);

        using var first = platform.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "TEMP_HIVE", RegistryHive.Hklm);

        // Duplicate mount key (case-insensitive)
        Assert.Throws<InvalidOperationException>(() =>
            platform.RegistryHiveManager.LoadHive(@"C:\Users\Other\NTUSER.DAT", "temp_hive", RegistryHive.Hklm));

        // Duplicate hive file under a different key
        Assert.Throws<InvalidOperationException>(() =>
            platform.RegistryHiveManager.LoadHive("c:/users/default/ntuser.dat", "SECOND_KEY", RegistryHive.Hku));
    }

    [Fact]
    public async Task InMemoryHive_InvalidMountRootOrNestedMountName_Rejected()
    {
        var platform = new InMemoryPlatform();
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Default\NTUSER.DAT", string.Empty);

        Assert.Throws<ArgumentException>(() =>
            platform.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "TEMP", RegistryHive.Hkcu));

        Assert.Throws<ArgumentException>(() =>
            platform.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", @"Nested\Key", RegistryHive.Hklm));

        Assert.Throws<FileNotFoundException>(() =>
            platform.RegistryHiveManager.LoadHive(@"C:\Users\Missing\NTUSER.DAT", "TEMP", RegistryHive.Hklm));
    }

    [Fact]
    public async Task InMemoryHive_OperationsAfterDispose_ThrowObjectDisposedException()
    {
        var platform = new InMemoryPlatform();
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Default\NTUSER.DAT", string.Empty);

        var mounted = platform.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "TEMP_HIVE");
        mounted.Dispose();

        Assert.True(mounted.IsUnloaded);
        Assert.Throws<ObjectDisposedException>(() => mounted.KeyExists("Software"));
        Assert.Throws<ObjectDisposedException>(() => mounted.CreateKey("Software"));
        Assert.Throws<ObjectDisposedException>(() => mounted.GetValue("Software", "A"));
        Assert.Throws<ObjectDisposedException>(() => mounted.SetValue("Software", new RegistryValueData("A", RegistryValueKind.String, StringValue: "x")));
        Assert.Throws<ObjectDisposedException>(() => mounted.DeleteValue("Software", "A"));
        Assert.Throws<ObjectDisposedException>(() => mounted.DeleteSubKeyTree("Software"));
        Assert.Throws<ObjectDisposedException>(() => mounted.EnumerateSubKeys("Software"));
        Assert.Throws<ObjectDisposedException>(() => mounted.EnumerateValues("Software"));
    }

    [Fact]
    public async Task InMemoryHive_RepeatedDisposeAndUnload_IsIdempotent()
    {
        var platform = new InMemoryPlatform();
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Default\NTUSER.DAT", string.Empty);

        var mounted = platform.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "IDEMPOTENT_HIVE");
        mounted.SetValue(@"Software\Test", new RegistryValueData("K", RegistryValueKind.DWord, NumericValue: 7));

        mounted.Unload();
        mounted.Dispose();
        mounted.Dispose();

        Assert.True(mounted.IsUnloaded);
        Assert.Empty(platform.RegistryHiveManager.GetActiveMountKeys());
    }

    [Fact]
    public void FileBackedSandbox_DefaultNtuserHive_PersistsToDefaultNtuserJsonAcrossFreshInstances()
    {
        var sandboxDir = Path.Combine(_testRoot, "sandbox-hive");

        using (var first = new FileBackedSandboxPlatform(sandboxDir))
        {
            using var hive = first.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "WINSHIFT_DEFAULT", RegistryHive.Hku);
            hive.SetValue(
                @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                new RegistryValueData("HideFileExt", RegistryValueKind.DWord, NumericValue: 0));
            hive.SetValue(
                @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                new RegistryValueData("TaskbarAl", RegistryValueKind.DWord, NumericValue: 0));
        }

        // Verify registry/default-ntuser.json on disk contains HideFileExt and hklm.json does NOT contain WINSHIFT_DEFAULT
        var defaultNtuserJson = File.ReadAllText(Path.Combine(sandboxDir, "registry", "default-ntuser.json"));
        var hklmJson = File.ReadAllText(Path.Combine(sandboxDir, "registry", "hklm.json"));
        Assert.Contains("HideFileExt", defaultNtuserJson, StringComparison.Ordinal);
        Assert.DoesNotContain("WINSHIFT_DEFAULT", hklmJson, StringComparison.Ordinal);

        // Reload brand-new sandbox instance and verify remount sees exact DWord values
        using var reloaded = new FileBackedSandboxPlatform(sandboxDir);
        using var verify = reloaded.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "VERIFY_DEFAULT", RegistryHive.Hklm);
        var hideExt = verify.GetValue(@"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt");
        Assert.NotNull(hideExt);
        Assert.Equal(RegistryValueKind.DWord, hideExt.Kind);
        Assert.Equal(0L, hideExt.NumericValue);
    }

    [Fact]
    public async Task FileBackedSandbox_DefaultNtuser_RestoreBackupEqualTickWriteAndDeleteSemantics()
    {
        var sandboxDir = Path.Combine(_testRoot, "sandbox-ntuser-restore");
        using var platform = new FileBackedSandboxPlatform(sandboxDir);

        // Seed ORIGINAL state and back up to .winshift.bak
        using (var initial = platform.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "MNT_INIT", RegistryHive.Hku))
        {
            initial.SetValue(@"Software\WinShift", new RegistryValueData("State", RegistryValueKind.String, StringValue: "ORIGINAL"));
        }

        platform.FileSystem.CopyFile(@"C:\Users\Default\NTUSER.DAT", @"C:\Users\Default\NTUSER.DAT.winshift.bak", overwrite: true);

        // Wait briefly so modified default-ntuser.json has a strictly newer mtime than the .bak file
        await Task.Delay(50);

        // Modify hive to MODIFIED
        using (var mod = platform.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "MNT_MOD", RegistryHive.Hku))
        {
            mod.SetValue(@"Software\WinShift", new RegistryValueData("State", RegistryValueKind.String, StringValue: "MODIFIED"));
        }

        // Restore .bak over NTUSER.DAT via CopyFile (older mtime preserved on Linux!)
        platform.FileSystem.CopyFile(@"C:\Users\Default\NTUSER.DAT.winshift.bak", @"C:\Users\Default\NTUSER.DAT", overwrite: true);

        using (var restored = platform.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "MNT_RESTORED", RegistryHive.Hku))
        {
            Assert.Equal("ORIGINAL", restored.GetValue(@"Software\WinShift", "State")?.StringValue);
        }

        // Direct overwrite on equal mtime tick must be honored
        const string directJson =
            """{"subKey":"","values":[{"name":"DirectWrite","kind":"String","stringValue":"UPDATED_DIRECTLY"}],"subKeys":[]}""";
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Default\NTUSER.DAT", directJson);
        var hostNtuser = Path.Combine(sandboxDir, "drives", "C", "Users", "Default", "NTUSER.DAT");
        var hostDefaultJson = Path.Combine(sandboxDir, "registry", "default-ntuser.json");
        var sharedTick = DateTime.UtcNow;
        File.SetLastWriteTimeUtc(hostNtuser, sharedTick);
        File.SetLastWriteTimeUtc(hostDefaultJson, sharedTick);

        using (var direct = platform.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "MNT_DIRECT", RegistryHive.Hku))
        {
            Assert.Equal("UPDATED_DIRECTLY", direct.GetValue(string.Empty, "DirectWrite")?.StringValue);
        }

        // Deleting NTUSER.DAT must throw FileNotFoundException on LoadHive (no resurrection from default-ntuser.json)
        platform.FileSystem.DeleteFile(@"C:\Users\Default\NTUSER.DAT");
        Assert.False(platform.FileSystem.FileExists(@"C:\Users\Default\NTUSER.DAT"));
        Assert.Throws<FileNotFoundException>(() =>
            platform.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "MNT_MISSING", RegistryHive.Hku));
    }

    [Fact]
    public async Task InMemoryHive_FailedFlushAndDetach_StillDetachesCleanlyAndAllowsRemount()
    {
        var platform = new InMemoryPlatform();
        const string hivePath = @"C:\Users\Default\NTUSER.DAT";
        await platform.FileSystem.WriteAllTextAsync(hivePath, string.Empty);

        var mounted = platform.RegistryHiveManager.LoadHive(hivePath, "WEDGE_TEST", RegistryHive.Hku);
        mounted.SetValue(@"Software\Test", new RegistryValueData("K", RegistryValueKind.String, StringValue: "V"));

        // Replace hive file with a directory to force IOException during flush
        platform.FileSystem.DeleteFile(hivePath);
        platform.FileSystem.CreateDirectory(hivePath);

        Assert.Throws<IOException>(() => mounted.Unload());

        // Even after flush failure, mount MUST be cleanly detached and marked unloaded (never permanently wedged)
        Assert.True(mounted.IsUnloaded);
        Assert.False(platform.RegistryHiveManager.IsHiveMounted("WEDGE_TEST", RegistryHive.Hku));
        Assert.Empty(platform.RegistryHiveManager.GetActiveMountKeys());
        Assert.False(platform.RegistryService.KeyExists(RegistryHive.Hku, "WEDGE_TEST"));

        // Repeated Dispose is a safe no-op
        mounted.Dispose();

        // After fixing the underlying I/O obstacle, remounting with same or different key succeeds cleanly
        platform.FileSystem.DeleteDirectory(hivePath, recursive: true);
        await platform.FileSystem.WriteAllTextAsync(hivePath, string.Empty);

        using var remounted = platform.RegistryHiveManager.LoadHive(hivePath, "WEDGE_TEST", RegistryHive.Hku);
        Assert.True(platform.RegistryHiveManager.IsHiveMounted("WEDGE_TEST", RegistryHive.Hku));
    }

    [Theory]
    [InlineData("SOFTWARE", RegistryHive.Hklm)]
    [InlineData("software", RegistryHive.Hklm)]
    [InlineData("SYSTEM", RegistryHive.Hklm)]
    [InlineData("SAM", RegistryHive.Hklm)]
    [InlineData("SECURITY", RegistryHive.Hklm)]
    [InlineData("HARDWARE", RegistryHive.Hklm)]
    [InlineData("BCD00000000", RegistryHive.Hklm)]
    [InlineData("COMPONENTS", RegistryHive.Hklm)]
    [InlineData("DRIVERS", RegistryHive.Hklm)]
    [InlineData(".DEFAULT", RegistryHive.Hku)]
    [InlineData(".default", RegistryHive.Hku)]
    [InlineData(".", RegistryHive.Hku)]
    [InlineData("..", RegistryHive.Hku)]
    [InlineData("  TEMP_WS  ", RegistryHive.Hku)]
    [InlineData("TEMP\tKEY", RegistryHive.Hku)]
    [InlineData("TEMP\0KEY", RegistryHive.Hku)]
    public async Task InMemoryHive_LoadHive_RejectsReservedSystemHivesAndInvalidMountNames(
        string badMountKeyName,
        RegistryHive targetRoot)
    {
        var platform = new InMemoryPlatform();
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Default\NTUSER.DAT", string.Empty);
        platform.RegistryService.SetValue(
            RegistryHive.Hklm,
            @"SOFTWARE\Windhawk",
            new RegistryValueData("EnginePath", RegistryValueKind.String, StringValue: @"C:\ProgramData\Windhawk"));

        Assert.Throws<ArgumentException>(() =>
            platform.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", badMountKeyName, targetRoot));

        Assert.Empty(platform.RegistryHiveManager.GetActiveMountKeys());
        Assert.Equal(
            @"C:\ProgramData\Windhawk",
            platform.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\Windhawk", "EnginePath")?.StringValue);
    }

    [Fact]
    public async Task InMemoryHive_LoadHive_RejectsMountingOverAlreadyExistingSubkey()
    {
        var platform = new InMemoryPlatform();
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Default\NTUSER.DAT", string.Empty);
        platform.RegistryService.SetValue(
            RegistryHive.Hklm,
            @"CustomVendorKey\Sub",
            new RegistryValueData("Keep", RegistryValueKind.String, StringValue: "INTACT"));

        Assert.Throws<InvalidOperationException>(() =>
            platform.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "CustomVendorKey", RegistryHive.Hklm));

        Assert.Equal(
            "INTACT",
            platform.RegistryService.GetValue(RegistryHive.Hklm, @"CustomVendorKey\Sub", "Keep")?.StringValue);
    }

    [Fact]
    public async Task InMemoryPlatform_ConcurrentHiveLoadUnloadAndSystemStateRegistryPurges_CompletesWithoutDeadlock()
    {
        var platform = new InMemoryPlatform();
        const string hivePath = @"C:\Users\Default\NTUSER.DAT";
        await platform.FileSystem.WriteAllTextAsync(hivePath, string.Empty);

        using var barrier = new Barrier(3);
        const int iterations = 400;

        var hiveWorker = Task.Run(() =>
        {
            barrier.SignalAndWait();
            for (var i = 0; i < iterations; i++)
            {
                using var mounted = platform.RegistryHiveManager.LoadHive(hivePath, "CONCURRENT_DEFAULT", RegistryHive.Hku);
                mounted.SetValue(
                    @"Software\WinShift\Stress",
                    new RegistryValueData("Iteration", RegistryValueKind.DWord, NumericValue: i));
                mounted.Unload();
            }
        });

        var sshWorker = Task.Run(async () =>
        {
            barrier.SignalAndWait();
            for (var i = 0; i < iterations; i++)
            {
                platform.SystemStateProvider.SeedOpenSshAgentKey($"SHA256:stress-key-{i % 16}");
                await platform.SystemStateProvider.PurgeOpenSshAgentKeysAsync();
            }
        });

        var bluetoothWorker = Task.Run(async () =>
        {
            barrier.SignalAndWait();
            for (var i = 0; i < iterations; i++)
            {
                platform.SystemStateProvider.SeedBluetoothDevice($"BT-Device-{i % 16}");
                platform.RegistryService.SetValue(
                    RegistryHive.Hklm,
                    $@"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Keys\aa{i % 8:x2}",
                    new RegistryValueData("LinkKey", RegistryValueKind.Binary, BinaryValue: new byte[] { 1, 2, 3, 4 }));
                await platform.SystemStateProvider.PurgeBluetoothPairingsAsync();
            }
        });

        var allWork = Task.WhenAll(hiveWorker, sshWorker, bluetoothWorker);
        var completed = await Task.WhenAny(allWork, Task.Delay(TimeSpan.FromSeconds(5)));

        Assert.True(
            ReferenceEquals(completed, allWork),
            "Detected deadlock cycle across RegistryService._sync -> InMemoryFileSystem._sync -> stateSync -> RegistryService._sync.");
        await allWork;

        // Post-stress state consistency checks
        Assert.Empty(platform.RegistryHiveManager.GetActiveMountKeys());

        await platform.SystemStateProvider.PurgeOpenSshAgentKeysAsync();
        await platform.SystemStateProvider.PurgeBluetoothPairingsAsync();

        Assert.Empty(await platform.SystemStateProvider.ListBluetoothPairingsAsync());
        Assert.False(platform.RegistryService.KeyExists(RegistryHive.Hkcu, @"Software\OpenSSH\Agent\Keys"));
        Assert.False(platform.RegistryService.KeyExists(RegistryHive.Hklm, @"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Keys"));
        Assert.False(platform.RegistryService.KeyExists(RegistryHive.Hklm, @"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices"));

        using var verifyMount = platform.RegistryHiveManager.LoadHive(hivePath, "VERIFY_AFTER_STRESS", RegistryHive.Hku);
        Assert.Equal(
            iterations - 1L,
            verifyMount.GetValue(@"Software\WinShift\Stress", "Iteration")?.NumericValue);
    }

    [Fact]
    public async Task PersistedRegistryHive_WithNullMultiStringElement_RejectedByLoadHiveAndRestoreBinaryHive()
    {
        var platform = new InMemoryPlatform();
        const string corruptHivePath = @"C:\Users\Default\CORRUPT_NTUSER.DAT";
        const string corruptHiveJson =
            """{"subKey":"","values":[{"name":"CorruptMulti","kind":"MultiString","multiStringValue":["ok",null]}],"subKeys":[]}""";

        await platform.FileSystem.WriteAllTextAsync(corruptHivePath, corruptHiveJson);

        // LoadHive must reject null MultiString elements with ArgumentException and leave zero leaked mounts
        Assert.Throws<ArgumentException>(() =>
            platform.RegistryHiveManager.LoadHive(corruptHivePath, "CORRUPT_MOUNT", RegistryHive.Hku));
        Assert.False(platform.RegistryHiveManager.IsHiveMounted("CORRUPT_MOUNT", RegistryHive.Hku));
        Assert.Empty(platform.RegistryHiveManager.GetActiveMountKeys());

        // RestoreBinaryHiveAsync must also reject null MultiString elements with ArgumentException
        await Assert.ThrowsAsync<ArgumentException>(() =>
            platform.RegistryService.RestoreBinaryHiveAsync(RegistryHive.Hkcu, @"Software\CorruptRestore", corruptHivePath));
        Assert.False(platform.RegistryService.KeyExists(RegistryHive.Hkcu, @"Software\CorruptRestore"));
    }
}
