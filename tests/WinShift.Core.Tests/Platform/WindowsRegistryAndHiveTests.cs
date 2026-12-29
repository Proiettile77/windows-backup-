using WinShift.Core.Abstractions.Models;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Platform.Windows;
using WinShift.Core.Platform.Windows.Native;

namespace WinShift.Core.Tests.Platform;

public sealed class WindowsRegistryAndHiveTests
{
    [Fact]
    public async Task WindowsRegistryService_CrudWow64SubtreeAndBinaryHiveOperationsWorkCleanly()
    {
        var fakeBackend = new FakeRegistryBackend();
        var priv = new InMemoryPrivilegeChecker(isElevated: false);
        var fs = new InMemoryFileSystem();
        var reg = new WindowsRegistryService(fakeBackend, priv, fs);

        Assert.False(reg.KeyExists(RegistryHive.Hklm, @"SOFTWARE\Windhawk", RegistryViewMode.Registry64));
        reg.CreateKey(RegistryHive.Hklm, @"SOFTWARE\Windhawk\Engine", RegistryViewMode.Registry64);
        Assert.True(reg.KeyExists(RegistryHive.Hklm, @"SOFTWARE\Windhawk\Engine", RegistryViewMode.Registry64));

        // WOW64 32-bit view isolation verified via recorded flags
        reg.SetValue(
            RegistryHive.Hklm,
            @"SOFTWARE\LegacyApp",
            new RegistryValueData("DisplayName", RegistryValueKind.String, StringValue: "Legacy32"),
            RegistryViewMode.Registry32);
        Assert.Equal(Win32Constants.KEY_WOW64_32KEY, fakeBackend.LastWow64Flags);
        Assert.Equal("Legacy32", reg.GetValue(RegistryHive.Hklm, @"SOFTWARE\LegacyApp", "DisplayName", RegistryViewMode.Registry32)?.StringValue);
        Assert.Null(reg.GetValue(RegistryHive.Hklm, @"SOFTWARE\LegacyApp", "DisplayName", RegistryViewMode.Registry64));

        // All seven RegistryValueKinds round-trip cleanly
        reg.SetValue(RegistryHive.Hkcu, @"Software\WinShiftTest", new RegistryValueData("Str", RegistryValueKind.String, StringValue: "Hello"));
        reg.SetValue(RegistryHive.Hkcu, @"Software\WinShiftTest", new RegistryValueData("Exp", RegistryValueKind.ExpandString, StringValue: @"%USERPROFILE%\Test"));
        reg.SetValue(RegistryHive.Hkcu, @"Software\WinShiftTest", new RegistryValueData("Dw", RegistryValueKind.DWord, NumericValue: 42));
        reg.SetValue(RegistryHive.Hkcu, @"Software\WinShiftTest", new RegistryValueData("Qw", RegistryValueKind.QWord, NumericValue: 9_000_000_000L));
        reg.SetValue(RegistryHive.Hkcu, @"Software\WinShiftTest", new RegistryValueData("Multi", RegistryValueKind.MultiString, MultiStringValue: ["one", "two"]));
        reg.SetValue(RegistryHive.Hkcu, @"Software\WinShiftTest", new RegistryValueData("Bin", RegistryValueKind.Binary, BinaryValue: new byte[] { 1, 2, 3 }));
        reg.SetValue(RegistryHive.Hkcu, @"Software\WinShiftTest", new RegistryValueData("Empty", RegistryValueKind.None));
        reg.SetValue(RegistryHive.Hkcu, @"Software\WinShiftTest\ChildB", new RegistryValueData("Flag", RegistryValueKind.DWord, NumericValue: 1));
        reg.SetValue(RegistryHive.Hkcu, @"Software\WinShiftTest\ChildA", new RegistryValueData("Name", RegistryValueKind.String, StringValue: "A"));

        Assert.Equal(["ChildA", "ChildB"], reg.EnumerateSubKeys(RegistryHive.Hkcu, @"Software\WinShiftTest"));
        Assert.Equal(7, reg.EnumerateValues(RegistryHive.Hkcu, @"Software\WinShiftTest").Count);
        Assert.Equal(42, reg.GetValue(RegistryHive.Hkcu, @"Software\WinShiftTest", "Dw")?.NumericValue);

        // Export & Import Subtree
        Assert.Null(await reg.ExportSubtreeAsync(RegistryHive.Hkcu, @"Software\DoesNotExist"));
        var snapshot = await reg.ExportSubtreeAsync(RegistryHive.Hkcu, @"Software\WinShiftTest");
        Assert.NotNull(snapshot);
        Assert.Equal(7, snapshot.Values.Count);
        Assert.Equal(2, snapshot.SubKeys.Count);

        var reimported = snapshot with { SubKey = @"Software\WinShiftImported" };
        await reg.ImportSubtreeAsync(reimported);
        Assert.Equal("A", reg.GetValue(RegistryHive.Hkcu, @"Software\WinShiftImported\ChildA", "Name")?.StringValue);
        Assert.Equal(["one", "two"], reg.GetValue(RegistryHive.Hkcu, @"Software\WinShiftImported", "Multi")?.MultiStringValue);

        // DeleteValue & DeleteSubKeyTree & root protection
        Assert.True(reg.DeleteValue(RegistryHive.Hkcu, @"Software\WinShiftTest", "Empty"));
        Assert.False(reg.DeleteValue(RegistryHive.Hkcu, @"Software\WinShiftTest", "Empty"));
        Assert.Throws<ArgumentException>(() => reg.DeleteSubKeyTree(RegistryHive.Hkcu, string.Empty));
        Assert.True(reg.DeleteSubKeyTree(RegistryHive.Hkcu, @"Software\WinShiftImported"));
        Assert.False(reg.KeyExists(RegistryHive.Hkcu, @"Software\WinShiftImported"));

        // SaveBinaryHive / RestoreBinaryHive privilege & file guards
        await fs.WriteAllBytesAsync(@"E:\existing.hiv", new byte[] { 1, 2, 3 });
        await Assert.ThrowsAsync<IOException>(() =>
            reg.SaveBinaryHiveAsync(RegistryHive.Hkcu, @"Software\WinShiftTest", @"E:\existing.hiv"));

        var privEx = await Assert.ThrowsAsync<WinShiftException>(() =>
            reg.SaveBinaryHiveAsync(RegistryHive.Hkcu, @"Software\WinShiftTest", @"E:\Out\snap.hiv"));
        Assert.Equal(WinShiftExitCode.ElevationRequired, privEx.ExitCode);
        Assert.Equal("BACKUP_RESTORE_PRIVILEGE_REQUIRED", privEx.ErrorCode);

        priv.SetElevated(true);
        await Assert.ThrowsAsync<KeyNotFoundException>(() =>
            reg.SaveBinaryHiveAsync(RegistryHive.Hkcu, @"Software\Missing", @"E:\Out\snap.hiv"));

        await reg.SaveBinaryHiveAsync(RegistryHive.Hkcu, @"Software\WinShiftTest", @"E:\Out\snap.hiv");
        Assert.Contains(@"E:\Out\snap.hiv", fakeBackend.SavedHives);

        await Assert.ThrowsAsync<FileNotFoundException>(() =>
            reg.RestoreBinaryHiveAsync(RegistryHive.Hkcu, @"Software\WinShiftTest", @"E:\Out\missing.hiv"));

        await fs.WriteAllBytesAsync(@"E:\Out\source.hiv", new byte[] { 9, 8, 7 });
        await reg.RestoreBinaryHiveAsync(RegistryHive.Hkcu, @"Software\WinShiftTest", @"E:\Out\source.hiv");
        Assert.Contains(@"E:\Out\source.hiv", fakeBackend.RestoredHives);

        if (!OperatingSystem.IsWindows())
        {
            var live = new WindowsRegistryService();
            Assert.Throws<PlatformNotSupportedException>(() => live.KeyExists(RegistryHive.Hklm, "SOFTWARE"));
        }
    }

    [Fact]
    public async Task WindowsRegistryHiveManager_EnforcesGuardsRetriesUnloadAndThrowsAfterDispose()
    {
        var fs = new InMemoryFileSystem();
        await fs.WriteAllBytesAsync(@"C:\Users\Default\NTUSER.DAT", new byte[] { 0x72, 0x65, 0x67, 0x66 });
        await fs.WriteAllBytesAsync(@"C:\Users\Other\NTUSER.DAT", new byte[] { 0x72, 0x65, 0x67, 0x66 });

        var reg = new InMemoryRegistryService(fs);
        var priv = new InMemoryPrivilegeChecker(isElevated: false);
        var hiveBackend = new FakeRegistryHiveBackend(reg);
        var manager = new WindowsRegistryHiveManager(hiveBackend, fs, reg, priv);

        // Rejects HKCU / HKCR roots, reserved names, missing files, and missing privileges
        Assert.Throws<ArgumentException>(() => manager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "WinShiftDefault", RegistryHive.Hkcu));
        Assert.Throws<ArgumentException>(() => manager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "SOFTWARE", RegistryHive.Hklm));
        Assert.Throws<FileNotFoundException>(() => manager.LoadHive(@"C:\Users\Missing\NTUSER.DAT", "WinShiftDefault"));

        var privEx = Assert.Throws<WinShiftException>(() => manager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "WinShiftDefault"));
        Assert.Equal(WinShiftExitCode.ElevationRequired, privEx.ExitCode);
        Assert.False(manager.IsHiveMounted(" "));

        priv.SetElevated(true);

        // Existing registry subkey conflict
        reg.CreateKey(RegistryHive.Hklm, "AlreadyExists");
        Assert.Throws<InvalidOperationException>(() => manager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "AlreadyExists"));

        // RegLoadKeyW error mappings
        hiveBackend.NextLoadError = Win32Constants.ERROR_ACCESS_DENIED;
        Assert.Throws<UnauthorizedAccessException>(() => manager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "WinShiftDefault"));
        hiveBackend.NextLoadError = Win32Constants.ERROR_SHARING_VIOLATION;
        Assert.Throws<IOException>(() => manager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "WinShiftDefault"));
        hiveBackend.NextLoadError = 87;
        Assert.Throws<IOException>(() => manager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "WinShiftDefault"));
        hiveBackend.NextLoadError = Win32Constants.ERROR_SUCCESS;

        // Transient ERROR_ACCESS_DENIED (5) then ERROR_SHARING_VIOLATION (32) then SUCCESS during unload
        hiveBackend.QueuedUnloadErrors.Enqueue(Win32Constants.ERROR_ACCESS_DENIED);
        hiveBackend.QueuedUnloadErrors.Enqueue(Win32Constants.ERROR_SHARING_VIOLATION);
        hiveBackend.QueuedUnloadErrors.Enqueue(Win32Constants.ERROR_SUCCESS);

        var mounted = manager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "WinShiftDefault", RegistryHive.Hklm);
        Assert.True(manager.IsHiveMounted("WinShiftDefault", RegistryHive.Hklm));
        Assert.Equal([@"HKLM\WinShiftDefault"], manager.GetActiveMountKeys());
        Assert.Equal(@"C:\Users\Default\NTUSER.DAT", mounted.HiveFilePath);
        Assert.Equal("WinShiftDefault", mounted.MountKeyName);
        Assert.Equal(RegistryHive.Hklm, mounted.MountRoot);
        Assert.False(mounted.IsUnloaded);

        // Duplicate key / file guards while mounted
        Assert.Throws<InvalidOperationException>(() => manager.LoadHive(@"C:\Users\Other\NTUSER.DAT", "WinShiftDefault"));
        Assert.Throws<InvalidOperationException>(() => manager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "WinShiftDefault2"));

        // All 8 IMountedHive operations work scoped under HKLM\WinShiftDefault
        mounted.CreateKey(@"Software\Microsoft\Windows\CurrentVersion\Themes");
        Assert.True(mounted.KeyExists(@"Software\Microsoft\Windows\CurrentVersion\Themes"));
        mounted.SetValue(
            @"Software\Microsoft\Windows\CurrentVersion\Themes",
            new RegistryValueData("AppsUseLightTheme", RegistryValueKind.DWord, NumericValue: 0));
        Assert.Equal(0, mounted.GetValue(@"Software\Microsoft\Windows\CurrentVersion\Themes", "AppsUseLightTheme")?.NumericValue);
        Assert.Equal(["Themes"], mounted.EnumerateSubKeys(@"Software\Microsoft\Windows\CurrentVersion"));
        Assert.Single(mounted.EnumerateValues(@"Software\Microsoft\Windows\CurrentVersion\Themes"));
        Assert.True(mounted.DeleteValue(@"Software\Microsoft\Windows\CurrentVersion\Themes", "AppsUseLightTheme"));
        Assert.Throws<ArgumentException>(() => mounted.DeleteSubKeyTree(string.Empty));
        Assert.True(mounted.DeleteSubKeyTree(@"Software\Microsoft\Windows\CurrentVersion\Themes"));

        // Unload flushes, invokes GC finalizers, retries transient 5 & 32, and detaches cleanly
        mounted.Unload();
        mounted.Dispose(); // Idempotent second unload/dispose
        Assert.True(mounted.IsUnloaded);
        Assert.False(manager.IsHiveMounted("WinShiftDefault", RegistryHive.Hklm));
        Assert.Empty(manager.GetActiveMountKeys());
        Assert.Equal(1, hiveBackend.FlushCount);
        Assert.Equal(3, hiveBackend.GcCollectCount);
        Assert.Equal(2, hiveBackend.SleepCount);

        // ObjectDisposedException enforced after unload
        Assert.Throws<ObjectDisposedException>(() => mounted.KeyExists("Software"));
        Assert.Throws<ObjectDisposedException>(() => mounted.CreateKey("Software"));
        Assert.Throws<ObjectDisposedException>(() => mounted.GetValue("Software", "Val"));
        Assert.Throws<ObjectDisposedException>(() => mounted.SetValue("Software", new RegistryValueData("Val", RegistryValueKind.DWord, NumericValue: 1)));
        Assert.Throws<ObjectDisposedException>(() => mounted.DeleteValue("Software", "Val"));
        Assert.Throws<ObjectDisposedException>(() => mounted.DeleteSubKeyTree("Software"));
        Assert.Throws<ObjectDisposedException>(() => mounted.EnumerateSubKeys("Software"));
        Assert.Throws<ObjectDisposedException>(() => mounted.EnumerateValues("Software"));

        // Persistent ERROR_SHARING_VIOLATION after MaxUnloadAttempts throws IOException and still cleans up tracking
        for (var i = 0; i < WindowsRegistryHiveManager.MaxUnloadAttempts; i++)
        {
            hiveBackend.QueuedUnloadErrors.Enqueue(Win32Constants.ERROR_SHARING_VIOLATION);
        }

        var stuck = manager.LoadHive(@"C:\Users\Other\NTUSER.DAT", "WinShiftStuck", RegistryHive.Hku);
        var unloadEx = Assert.Throws<IOException>(() => stuck.Unload());
        Assert.Contains("32", unloadEx.Message, StringComparison.Ordinal);
        Assert.True(stuck.IsUnloaded);
        Assert.False(manager.IsHiveMounted("WinShiftStuck", RegistryHive.Hku));

        if (!OperatingSystem.IsWindows())
        {
            var live = new WindowsRegistryHiveManager();
            Assert.Throws<PlatformNotSupportedException>(() => live.LoadHive(@"C:\Users\Default\NTUSER.DAT", "WinShiftLive"));
        }
    }

    private sealed class FakeRegistryBackend : IRegistryNativeBackend
    {
        private readonly Dictionary<(nint Root, uint Wow64, string SubKey), Dictionary<string, (uint RegType, byte[] RawBytes)>> _store =
            new(new KeyComparer());

        public uint LastWow64Flags { get; private set; }

        public List<string> SavedHives { get; } = [];

        public List<string> RestoredHives { get; } = [];

        public bool KeyExists(nint rootKey, string subKey, uint wow64Flags)
        {
            LastWow64Flags = wow64Flags;
            return _store.ContainsKey((rootKey, wow64Flags, subKey));
        }

        public void CreateKey(nint rootKey, string subKey, uint wow64Flags)
        {
            LastWow64Flags = wow64Flags;
            EnsureKeyHierarchy(rootKey, subKey, wow64Flags);
        }

        public bool TryGetRawValue(nint rootKey, string subKey, string valueName, uint wow64Flags, out uint regType, out byte[] rawBytes)
        {
            LastWow64Flags = wow64Flags;
            if (_store.TryGetValue((rootKey, wow64Flags, subKey), out var vals)
                && vals.TryGetValue(valueName, out var entry))
            {
                regType = entry.RegType;
                rawBytes = entry.RawBytes.ToArray();
                return true;
            }

            regType = 0;
            rawBytes = [];
            return false;
        }

        public void SetRawValue(nint rootKey, string subKey, string valueName, uint regType, ReadOnlySpan<byte> rawBytes, uint wow64Flags)
        {
            LastWow64Flags = wow64Flags;
            EnsureKeyHierarchy(rootKey, subKey, wow64Flags);
            _store[(rootKey, wow64Flags, subKey)][valueName] = (regType, rawBytes.ToArray());
        }

        public bool DeleteValue(nint rootKey, string subKey, string valueName, uint wow64Flags)
        {
            LastWow64Flags = wow64Flags;
            return _store.TryGetValue((rootKey, wow64Flags, subKey), out var vals) && vals.Remove(valueName);
        }

        public bool DeleteSubKeyTree(nint rootKey, string subKey, uint wow64Flags)
        {
            LastWow64Flags = wow64Flags;
            var prefix = subKey + "\\";
            var matching = _store.Keys
                .Where(k => k.Root == rootKey && k.Wow64 == wow64Flags
                    && (string.Equals(k.SubKey, subKey, StringComparison.OrdinalIgnoreCase)
                        || k.SubKey.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)))
                .ToArray();
            foreach (var k in matching)
            {
                _store.Remove(k);
            }

            return matching.Length > 0;
        }

        public IReadOnlyList<string> EnumerateSubKeys(nint rootKey, string subKey, uint wow64Flags)
        {
            LastWow64Flags = wow64Flags;
            var prefix = string.IsNullOrEmpty(subKey) ? string.Empty : subKey + "\\";
            var children = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var k in _store.Keys)
            {
                if (k.Root != rootKey || k.Wow64 != wow64Flags || string.IsNullOrEmpty(k.SubKey))
                {
                    continue;
                }

                if (string.IsNullOrEmpty(prefix))
                {
                    var slash = k.SubKey.IndexOf('\\');
                    children.Add(slash >= 0 ? k.SubKey[..slash] : k.SubKey);
                }
                else if (k.SubKey.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    var rest = k.SubKey[prefix.Length..];
                    var slash = rest.IndexOf('\\');
                    children.Add(slash >= 0 ? rest[..slash] : rest);
                }
            }

            return children.ToArray();
        }

        public IReadOnlyList<(string Name, uint RegType, byte[] RawBytes)> EnumerateRawValues(nint rootKey, string subKey, uint wow64Flags)
        {
            LastWow64Flags = wow64Flags;
            if (!_store.TryGetValue((rootKey, wow64Flags, subKey), out var vals))
            {
                return [];
            }

            return vals.Select(static kvp => (kvp.Key, kvp.Value.RegType, kvp.Value.RawBytes.ToArray())).ToArray();
        }

        public void SaveKeyEx(nint rootKey, string subKey, string destinationFilePath) => SavedHives.Add(destinationFilePath);

        public void RestoreKey(nint rootKey, string subKey, string sourceFilePath) => RestoredHives.Add(sourceFilePath);

        private void EnsureKeyHierarchy(nint rootKey, string subKey, uint wow64Flags)
        {
            if (!_store.ContainsKey((rootKey, wow64Flags, string.Empty)))
            {
                _store[(rootKey, wow64Flags, string.Empty)] = new(StringComparer.OrdinalIgnoreCase);
            }

            if (string.IsNullOrEmpty(subKey))
            {
                return;
            }

            var parts = subKey.Split('\\');
            var acc = string.Empty;
            foreach (var part in parts)
            {
                acc = string.IsNullOrEmpty(acc) ? part : $@"{acc}\{part}";
                if (!_store.ContainsKey((rootKey, wow64Flags, acc)))
                {
                    _store[(rootKey, wow64Flags, acc)] = new(StringComparer.OrdinalIgnoreCase);
                }
            }
        }

        private sealed class KeyComparer : IEqualityComparer<(nint Root, uint Wow64, string SubKey)>
        {
            public bool Equals((nint Root, uint Wow64, string SubKey) x, (nint Root, uint Wow64, string SubKey) y) =>
                x.Root == y.Root && x.Wow64 == y.Wow64 && string.Equals(x.SubKey, y.SubKey, StringComparison.OrdinalIgnoreCase);

            public int GetHashCode((nint Root, uint Wow64, string SubKey) obj) =>
                HashCode.Combine(obj.Root, obj.Wow64, StringComparer.OrdinalIgnoreCase.GetHashCode(obj.SubKey));
        }
    }

    private sealed class FakeRegistryHiveBackend(InMemoryRegistryService reg) : IRegistryHiveNativeBackend
    {
        public int NextLoadError { get; set; } = Win32Constants.ERROR_SUCCESS;

        public Queue<int> QueuedUnloadErrors { get; } = new();

        public int FlushCount { get; private set; }

        public int GcCollectCount { get; private set; }

        public int SleepCount { get; private set; }

        public int LoadKey(nint rootKey, string mountKeyName, string hiveFilePath)
        {
            if (NextLoadError != Win32Constants.ERROR_SUCCESS)
            {
                return NextLoadError;
            }

            var hive = rootKey == Win32Constants.HKEY_USERS ? RegistryHive.Hku : RegistryHive.Hklm;
            reg.CreateKey(hive, mountKeyName);
            return Win32Constants.ERROR_SUCCESS;
        }

        public int FlushKey(nint rootKey, string mountKeyName)
        {
            FlushCount++;
            return Win32Constants.ERROR_SUCCESS;
        }

        public int UnloadKey(nint rootKey, string mountKeyName)
        {
            var err = QueuedUnloadErrors.Count > 0 ? QueuedUnloadErrors.Dequeue() : Win32Constants.ERROR_SUCCESS;
            if (err == Win32Constants.ERROR_SUCCESS)
            {
                var hive = rootKey == Win32Constants.HKEY_USERS ? RegistryHive.Hku : RegistryHive.Hklm;
                _ = reg.DeleteSubKeyTree(hive, mountKeyName);
            }

            return err;
        }

        public void CollectAndWaitForFinalizers() => GcCollectCount++;

        public void SleepRetryDelay(int milliseconds) => SleepCount++;
    }
}
