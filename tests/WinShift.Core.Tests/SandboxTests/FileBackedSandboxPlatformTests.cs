using WinShift.Core.Abstractions.Models;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Core.Tests.SandboxTests;

public sealed class FileBackedSandboxPlatformTests : IDisposable
{
    private readonly string _testRoot;
    private readonly string _sandboxRoot;
    private readonly string _outsideDir;

    public FileBackedSandboxPlatformTests()
    {
        _testRoot = Path.Combine(Path.GetTempPath(), "winshift-m1-tests", Guid.NewGuid().ToString("N"));
        _sandboxRoot = Path.Combine(_testRoot, "sandbox");
        _outsideDir = Path.Combine(_testRoot, "outside");
        Directory.CreateDirectory(_sandboxRoot);
        Directory.CreateDirectory(_outsideDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_testRoot))
        {
            Directory.Delete(_testRoot, recursive: true);
        }
    }

    [Fact]
    public void Initialization_CreatesExactProjectSpecLayoutInsideSandboxRoot()
    {
        using var platform = new FileBackedSandboxPlatform(_sandboxRoot);

        Assert.True(platform.IsSandbox);
        Assert.True(Directory.Exists(Path.Combine(_sandboxRoot, "drives", "C")));
        Assert.True(Directory.Exists(Path.Combine(_sandboxRoot, "drives", "D")));
        Assert.True(Directory.Exists(Path.Combine(_sandboxRoot, "drives", "E_External")));
        Assert.True(Directory.Exists(Path.Combine(_sandboxRoot, "drives", "NAS")));
        Assert.True(File.Exists(Path.Combine(_sandboxRoot, "registry", "hklm.json")));
        Assert.True(File.Exists(Path.Combine(_sandboxRoot, "registry", "hkcu.json")));
        Assert.True(File.Exists(Path.Combine(_sandboxRoot, "registry", "default-ntuser.json")));
        Assert.True(File.Exists(Path.Combine(_sandboxRoot, "system", "profiles.json")));
        Assert.True(File.Exists(Path.Combine(_sandboxRoot, "system", "apps.json")));
        Assert.True(File.Exists(Path.Combine(_sandboxRoot, "system", "state.json")));
    }

    [Fact]
    public async Task Persistence_SurvivesReloadAcrossFreshPlatformInstances()
    {
        using (var first = new FileBackedSandboxPlatform(_sandboxRoot))
        {
            // Files across all 4 default volumes
            await first.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\engine.ini", "Portable=0");
            await first.FileSystem.WriteAllTextAsync(@"D:\Projects\notes.txt", "my-project");
            await first.FileSystem.WriteAllTextAsync(@"E:\WinShift\bundle-meta.json", "{}");
            await first.FileSystem.WriteAllTextAsync(@"\\NAS\backup\SHA256SUMS.txt", "abc  bundle.wshift");
            await first.FileSystem.RestoreAclSddlAsync(@"C:\ProgramData\Windhawk\engine.ini", "D:P(A;;FA;;;BA)");

            // All 6 typed registry values in HKLM & HKCU
            first.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Windhawk", new RegistryValueData("InstallPath", RegistryValueKind.String, StringValue: @"C:\ProgramData\Windhawk"));
            first.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Windhawk", new RegistryValueData("ExpandPath", RegistryValueKind.ExpandString, StringValue: @"%PROGRAMDATA%\Windhawk"));
            first.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Windhawk", new RegistryValueData("SafeMode", RegistryValueKind.DWord, NumericValue: 0));
            first.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Windhawk", new RegistryValueData("InstallTime", RegistryValueKind.QWord, NumericValue: 133794000000000000L));
            first.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Windhawk", new RegistryValueData("Flags", RegistryValueKind.Binary, BinaryValue: new byte[] { 0xDE, 0xAD, 0xBE, 0xEF }));
            first.RegistryService.SetValue(RegistryHive.Hkcu, @"Software\WinShiftTest", new RegistryValueData("Exclusions", RegistryValueKind.MultiString, MultiStringValue: ["one", "two"]));

            // Profiles, Apps, System State, VSS, Privileges, Environment, BitLocker
            first.PrivilegeChecker.SetElevated(true);
            first.EnvironmentProvider.SetCurrentUser("Marco", "S-1-5-21-1000-2000-3000-1005");
            first.VolumeProvider.SetBitLockerStatus(isEncrypted: true, hasMicrosoftAccountProtector: true);
            await first.UserProfileManager.CreateLocalAdminAsync("Owner", "CleanPass123!".AsMemory());
            await first.AppInventoryProvider.InstallViaWingetAsync("RamenSoftware.Windhawk", "1.5.1");
            first.SystemStateProvider.SeedWifiProfile("HomeWifi-5G");
            first.SystemStateProvider.SeedBluetoothDevice("WH-1000XM5");
            first.SystemStateProvider.SeedCredential(new StoredCredentialInfo("git:https://github.com", "Generic", "marco"));
            await first.VssIntegrationService.CreateRestorePointAsync("Pre-Resale Snapshot");
            await first.VolumeProvider.RunSsdTrimAsync("C:");
        }

        // Reload in brand-new instance from the same sandbox root
        using var reloaded = new FileBackedSandboxPlatform(_sandboxRoot);

        // Case-insensitive reads work on Linux across reloaded instance
        Assert.Equal("Portable=0", await reloaded.FileSystem.ReadAllTextAsync("c:/programdata/windhawk/ENGINE.INI"));
        Assert.Equal("my-project", await reloaded.FileSystem.ReadAllTextAsync(@"D:\Projects\notes.txt"));
        Assert.Equal("{}", await reloaded.FileSystem.ReadAllTextAsync(@"E:\WinShift\bundle-meta.json"));
        Assert.Equal("abc  bundle.wshift", await reloaded.FileSystem.ReadAllTextAsync("//nas/backup/SHA256SUMS.txt"));
        Assert.Equal("D:P(A;;FA;;;BA)", await reloaded.FileSystem.CaptureAclSddlAsync(@"C:\ProgramData\Windhawk\engine.ini"));

        // Exact typed registry values preserved
        var strVal = reloaded.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\Windhawk", "InstallPath");
        Assert.Equal(RegistryValueKind.String, strVal?.Kind);
        Assert.Equal(@"C:\ProgramData\Windhawk", strVal?.StringValue);

        var expVal = reloaded.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\Windhawk", "ExpandPath");
        Assert.Equal(RegistryValueKind.ExpandString, expVal?.Kind);

        var dwordVal = reloaded.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\Windhawk", "SafeMode");
        Assert.Equal(RegistryValueKind.DWord, dwordVal?.Kind);
        Assert.Equal(0L, dwordVal?.NumericValue);

        var qwordVal = reloaded.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\Windhawk", "InstallTime");
        Assert.Equal(RegistryValueKind.QWord, qwordVal?.Kind);
        Assert.Equal(133794000000000000L, qwordVal?.NumericValue);

        var binVal = reloaded.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\Windhawk", "Flags");
        Assert.Equal(RegistryValueKind.Binary, binVal?.Kind);
        Assert.Equal(new byte[] { 0xDE, 0xAD, 0xBE, 0xEF }, binVal?.BinaryValue.ToArray());

        var multiVal = reloaded.RegistryService.GetValue(RegistryHive.Hkcu, @"Software\WinShiftTest", "Exclusions");
        Assert.Equal(RegistryValueKind.MultiString, multiVal?.Kind);
        Assert.Equal(["one", "two"], multiVal?.MultiStringValue);

        // System state & profiles preserved
        Assert.True(reloaded.PrivilegeChecker.IsElevated());
        Assert.Equal("Marco", reloaded.EnvironmentProvider.CurrentUserName);
        var blStatus = await reloaded.VolumeProvider.GetBitLockerStatusAsync("C:");
        Assert.True(blStatus.IsEncrypted);
        Assert.True(blStatus.HasMicrosoftAccountProtector);

        var profiles = await reloaded.UserProfileManager.ListProfilesAsync();
        Assert.Contains(profiles, p => p.Username == "Owner" && p.IsAdministrator);
        var apps = await reloaded.AppInventoryProvider.DetectAllAsync();
        Assert.Contains(apps, a => a.WingetId == "RamenSoftware.Windhawk");
        Assert.Contains("HomeWifi-5G", await reloaded.SystemStateProvider.ListWifiProfilesAsync());
        Assert.Contains("WH-1000XM5", await reloaded.SystemStateProvider.ListBluetoothPairingsAsync());
        Assert.Equal(1, await reloaded.SystemStateProvider.CountStoredCredentialsAsync());
        Assert.Equal(1, await reloaded.VssIntegrationService.CountLocalShadowCopiesAsync("C:"));
        Assert.Single(reloaded.VolumeProvider.TrimHistory);
    }

    [Fact]
    public void VolumeProvider_DetectsAllFourVolumeKindsAndBackupEligibility()
    {
        using var platform = new FileBackedSandboxPlatform(_sandboxRoot);

        var c = platform.VolumeProvider.GetVolumeInfo(@"C:\Users\Seller\Backup");
        Assert.Equal(VolumeKind.SystemDrive, c.Kind);
        Assert.False(c.IsApprovedResaleBackupTarget);

        var d = platform.VolumeProvider.GetVolumeInfo(@"D:\Backups");
        Assert.Equal(VolumeKind.SecondaryFixed, d.Kind);
        Assert.True(d.IsApprovedResaleBackupTarget);

        var e = platform.VolumeProvider.GetVolumeInfo(@"E:\WinShift");
        Assert.Equal(VolumeKind.ExternalRemovable, e.Kind);
        Assert.True(e.IsApprovedResaleBackupTarget);

        var nas = platform.VolumeProvider.GetVolumeInfo(@"\\NAS\backup\2026");
        Assert.Equal(VolumeKind.NetworkNas, nas.Kind);
        Assert.True(nas.IsApprovedResaleBackupTarget);

        var f = platform.VolumeProvider.GetVolumeInfo(@"F:\ExternalDisk");
        Assert.Equal(VolumeKind.ExternalRemovable, f.Kind);
        Assert.True(f.IsApprovedResaleBackupTarget);

        var invalid = platform.VolumeProvider.GetVolumeInfo("/etc/passwd");
        Assert.Equal(VolumeKind.Unknown, invalid.Kind);
        Assert.False(invalid.IsApprovedResaleBackupTarget);
    }

    [Theory]
    [InlineData(@"C:\..\..\etc\passwd")]
    [InlineData(@"\\NAS\backup\..\..\escape.txt")]
    [InlineData(@"\\?\C:\Windows\win.ini")]
    [InlineData("C:relative.txt")]
    [InlineData(@"C:\foo.")]
    public async Task Containment_RejectsPathTraversalAndMalformedPaths(string badPath)
    {
        using var platform = new FileBackedSandboxPlatform(_sandboxRoot);

        await Assert.ThrowsAsync<ArgumentException>(() => platform.FileSystem.WriteAllTextAsync(badPath, "evil"));
        await Assert.ThrowsAsync<ArgumentException>(() => platform.FileSystem.ReadAllTextAsync(badPath));
        Assert.Throws<ArgumentException>(() => platform.FileSystem.OpenWrite(badPath));
        Assert.Empty(Directory.EnumerateFileSystemEntries(_outsideDir));
    }

    [Fact]
    public async Task Containment_BlocksLiveFileDirAndDanglingHostSymlinkEscapes()
    {
        using var platform = new FileBackedSandboxPlatform(_sandboxRoot);

        var outsideCanary = Path.Combine(_outsideDir, "canary.txt");
        await File.WriteAllTextAsync(outsideCanary, "DO-NOT-TOUCH");

        var outsideSubDir = Path.Combine(_outsideDir, "secret-dir");
        Directory.CreateDirectory(outsideSubDir);
        await File.WriteAllTextAsync(Path.Combine(outsideSubDir, "inside.txt"), "SENSITIVE");

        var outsideDanglingTarget = Path.Combine(_outsideDir, "must-never-be-created.txt");

        var cDriveHost = Path.Combine(_sandboxRoot, "drives", "C");
        var liveFileLink = Path.Combine(cDriveHost, "live-link.txt");
        var liveDirLink = Path.Combine(cDriveHost, "dir-link");
        var danglingLink = Path.Combine(cDriveHost, "dangling-link.txt");

        File.CreateSymbolicLink(liveFileLink, outsideCanary);
        Directory.CreateSymbolicLink(liveDirLink, outsideSubDir);
        File.CreateSymbolicLink(danglingLink, outsideDanglingTarget);

        // Live file symlink blocked across read, write, open, delete
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => platform.FileSystem.ReadAllTextAsync(@"C:\live-link.txt"));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => platform.FileSystem.WriteAllTextAsync(@"C:\live-link.txt", "overwrite"));
        Assert.Throws<UnauthorizedAccessException>(() => platform.FileSystem.OpenWrite(@"C:\live-link.txt"));
        Assert.Throws<UnauthorizedAccessException>(() => platform.FileSystem.DeleteFile(@"C:\live-link.txt"));

        // Live directory symlink blocked across read, enumerate, recursive delete
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => platform.FileSystem.ReadAllTextAsync(@"C:\dir-link\inside.txt"));
        Assert.Throws<UnauthorizedAccessException>(() => platform.FileSystem.EnumerateFiles(@"C:\dir-link", "*", recursive: true));
        Assert.Throws<UnauthorizedAccessException>(() => platform.FileSystem.DeleteDirectory(@"C:\dir-link", recursive: true));

        // Dangling symlink blocked BEFORE any external file can be created
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => platform.FileSystem.WriteAllTextAsync(@"C:\dangling-link.txt", "created-outside!"));
        Assert.Throws<UnauthorizedAccessException>(() => platform.FileSystem.OpenWrite(@"C:\dangling-link.txt"));
        Assert.Throws<UnauthorizedAccessException>(() => platform.FileSystem.DeleteFile(@"C:\dangling-link.txt"));

        // Enumerating parent directory containing symlinks also rejects symlink escape
        Assert.Throws<UnauthorizedAccessException>(() => platform.FileSystem.EnumerateFiles(@"C:\", "*", recursive: false));

        // Assert external canary untouched and dangling target NEVER created
        Assert.Equal("DO-NOT-TOUCH", await File.ReadAllTextAsync(outsideCanary));
        Assert.True(File.Exists(Path.Combine(outsideSubDir, "inside.txt")));
        Assert.False(File.Exists(outsideDanglingTarget));
    }

    [Fact]
    public void EnvironmentProvider_IsolatesFromHostOsVariables()
    {
        using var platform = new FileBackedSandboxPlatform(_sandboxRoot);

        Assert.Equal(@"C:\Users\Seller\.gemini\config", platform.EnvironmentProvider.ExpandEnvironmentVariables(@"%USERPROFILE%\.gemini\config"));
        Assert.Equal(@"C:\ProgramData\Windhawk", platform.EnvironmentProvider.ExpandEnvironmentVariables(@"%PROGRAMDATA%\Windhawk"));
        Assert.Null(platform.EnvironmentProvider.GetEnvironmentVariable("HOME"));
        Assert.Null(platform.EnvironmentProvider.GetEnvironmentVariable("PATH"));
        Assert.Equal("%HOME%", platform.EnvironmentProvider.ExpandEnvironmentVariables("%HOME%"));
    }

    [Fact]
    public async Task SandboxFileSystem_CopyMoveSecureDeleteSizeAndNestedSymlink_BehaveSafely()
    {
        using var platform = new FileBackedSandboxPlatform(_sandboxRoot);

        await platform.FileSystem.WriteAllTextAsync(@"C:\Work\Sub\a.txt", "hello");
        platform.FileSystem.CopyFile(@"C:\Work\Sub\a.txt", @"C:\Work\Sub\b.txt", overwrite: false);
        Assert.Throws<IOException>(() => platform.FileSystem.CopyFile(@"C:\Work\Sub\a.txt", @"C:\Work\Sub\b.txt", overwrite: false));

        platform.FileSystem.MoveFile(@"C:\Work\Sub\b.txt", @"C:\Work\Sub\c.txt", overwrite: true);
        Assert.False(platform.FileSystem.FileExists(@"C:\Work\Sub\b.txt"));
        Assert.True(platform.FileSystem.FileExists(@"C:\Work\Sub\c.txt"));

        Assert.Equal(10, platform.FileSystem.GetDirectorySizeBytes(@"C:\Work"));
        Assert.Equal([@"C:\Work\Sub"], platform.FileSystem.EnumerateDirectories(@"C:\Work"));
        Assert.NotNull(platform.FileSystem.GetEntryInfo(@"C:\Work\Sub\c.txt"));

        using (var writer = platform.FileSystem.OpenWrite(@"C:\Work\Sub\stream.bin", overwrite: false))
        {
            await writer.WriteAsync(new byte[] { 1, 2, 3 });
        }

        Assert.Throws<IOException>(() => platform.FileSystem.OpenWrite(@"C:\Work\Sub\stream.bin", overwrite: false));

        await platform.FileSystem.SecureDeleteFileAsync(@"C:\Work\Sub\stream.bin");
        Assert.False(platform.FileSystem.FileExists(@"C:\Work\Sub\stream.bin"));

        // Non-empty directory delete requires recursive=true; drive root delete forbidden
        Assert.Throws<IOException>(() => platform.FileSystem.DeleteDirectory(@"C:\Work", recursive: false));
        Assert.Throws<UnauthorizedAccessException>(() => platform.FileSystem.DeleteDirectory(@"C:\", recursive: true));

        // Plant a deep nested symlink inside C:\Work\Sub and confirm recursive delete and size check reject it
        var outsideCanary = Path.Combine(_outsideDir, "deep-canary.txt");
        await File.WriteAllTextAsync(outsideCanary, "KEEP-SAFE");
        var nestedLinkHostPath = Path.Combine(_sandboxRoot, "drives", "C", "Work", "Sub", "nested-link.txt");
        File.CreateSymbolicLink(nestedLinkHostPath, outsideCanary);

        Assert.Throws<UnauthorizedAccessException>(() => platform.FileSystem.GetDirectorySizeBytes(@"C:\Work"));
        Assert.Throws<UnauthorizedAccessException>(() => platform.FileSystem.DeleteDirectory(@"C:\Work", recursive: true));
        Assert.Equal("KEEP-SAFE", await File.ReadAllTextAsync(outsideCanary));
    }

    [Fact]
    public async Task DynamicUncShares_AreCaseInsensitiveOnLinux()
    {
        using var platform = new FileBackedSandboxPlatform(_sandboxRoot);

        await platform.FileSystem.WriteAllTextAsync(@"\\FILESERVER\MyShare\test.txt", "unc-hello");

        Assert.True(platform.FileSystem.FileExists(@"\\fileserver\myshare\test.txt"));
        Assert.Equal("unc-hello", await platform.FileSystem.ReadAllTextAsync(@"\\fileserver\MYSHARE\TEST.TXT"));
        var files = platform.FileSystem.EnumerateFiles(@"\\fileserver\myshare");
        Assert.Single(files);
    }

    [Fact]
    public void VolumeProvider_RejectsLoopbackAndLocalMachineAdminSharesForResaleGate()
    {
        using var platform = new FileBackedSandboxPlatform(_sandboxRoot);

        var localhostC = platform.VolumeProvider.GetVolumeInfo(@"\\localhost\C$\WinShiftBackup");
        Assert.Equal(VolumeKind.SystemDrive, localhostC.Kind);
        Assert.False(localhostC.IsApprovedResaleBackupTarget);

        var loopbackC = platform.VolumeProvider.GetVolumeInfo(@"\\127.0.0.1\C$\WinShiftBackup");
        Assert.Equal(VolumeKind.SystemDrive, loopbackC.Kind);
        Assert.False(loopbackC.IsApprovedResaleBackupTarget);

        var loopbackAdmin = platform.VolumeProvider.GetVolumeInfo(@"\\127.0.0.1\ADMIN$\WinShiftBackup");
        Assert.Equal(VolumeKind.SystemDrive, loopbackAdmin.Kind);
        Assert.False(loopbackAdmin.IsApprovedResaleBackupTarget);

        var machineC = platform.VolumeProvider.GetVolumeInfo(@"\\WINSHIFT-SANDBOX\C$\WinShiftBackup");
        Assert.Equal(VolumeKind.SystemDrive, machineC.Kind);
        Assert.False(machineC.IsApprovedResaleBackupTarget);
    }

    [Fact]
    public async Task SandboxRoot_WithNestedAncestorSymlinks_ResolvesCanonicalPathSafely()
    {
        var realOuter = Path.Combine(_testRoot, "real-outer");
        var realInner = Path.Combine(_testRoot, "real-inner");
        var realSandbox = Path.Combine(realInner, "sandbox-target");
        Directory.CreateDirectory(realOuter);
        Directory.CreateDirectory(realSandbox);

        var linkOuter = Path.Combine(_testRoot, "link-outer");
        var linkInner = Path.Combine(realOuter, "link-inner");
        Directory.CreateSymbolicLink(linkOuter, realOuter);
        Directory.CreateSymbolicLink(linkInner, realInner);

        var nestedSymlinkSandboxPath = Path.Combine(linkOuter, "link-inner", "sandbox-target");
        using var platform = new FileBackedSandboxPlatform(nestedSymlinkSandboxPath);

        Assert.Equal(Path.GetFullPath(realSandbox), platform.SandboxRoot);
        await platform.FileSystem.WriteAllTextAsync(@"C:\Nested\ok.txt", "nested-ok");
        Assert.Equal("nested-ok", await platform.FileSystem.ReadAllTextAsync(@"C:\Nested\ok.txt"));
    }

    [Fact]
    public async Task Containment_BlocksPlantedSymlinkOnDefaultNtuserJson_ImmediatelyOnLoadHiveAndCtor()
    {
        var outsideSecretHive = Path.Combine(_outsideDir, "outside-secret.json");
        const string secretHiveJson =
            """{"subKey":"","values":[{"name":"LeakedHostSecret","kind":"String","stringValue":"HOST_SECRET_12345"}],"subKeys":[]}""";
        await File.WriteAllTextAsync(outsideSecretHive, secretHiveJson);

        using (var platform = new FileBackedSandboxPlatform(_sandboxRoot))
        {
            var defaultNtuserJson = Path.Combine(_sandboxRoot, "registry", "default-ntuser.json");
            File.Delete(defaultNtuserJson);
            File.CreateSymbolicLink(defaultNtuserJson, outsideSecretHive);
            File.SetLastWriteTimeUtc(outsideSecretHive, DateTime.UtcNow.AddSeconds(10));

            // LoadHive MUST throw UnauthorizedAccessException immediately without reading outside target
            Assert.Throws<UnauthorizedAccessException>(() =>
                platform.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "SYM_PROBE", RegistryHive.Hku));
            Assert.False(platform.RegistryHiveManager.IsHiveMounted("SYM_PROBE", RegistryHive.Hku));
            Assert.Empty(platform.RegistryHiveManager.GetActiveMountKeys());
        }

        // Constructing a new instance with symlinked default-ntuser.json MUST also fail closed immediately
        Assert.Throws<UnauthorizedAccessException>(() => new FileBackedSandboxPlatform(_sandboxRoot));
        Assert.Equal(secretHiveJson, await File.ReadAllTextAsync(outsideSecretHive));
    }

    [Fact]
    public async Task ReloadedInstance_PreservesOrdinalIgnoreCaseOnAclSddlMapAndEnvironmentVariables()
    {
        using (var first = new FileBackedSandboxPlatform(_sandboxRoot))
        {
            await first.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\Doc.TXT", "doc-content");
            await first.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\MoveMe.TXT", "move-content");
            await first.FileSystem.RestoreAclSddlAsync(@"C:\Users\Seller\Doc.TXT", "O:BAG:BAD:PAI");
            await first.FileSystem.RestoreAclSddlAsync(@"C:\Users\Seller\MoveMe.TXT", "D:P(A;;FA;;;BA)");
            first.EnvironmentProvider.SetEnvironmentVariable("WINSHIFT_CUSTOM_VAR", "SecretVal");
            first.EnvironmentProvider.SetEnvironmentVariable("WINSHIFT_PASS", "old");
        }

        using (var second = new FileBackedSandboxPlatform(_sandboxRoot))
        {
            // Case-insensitive reads across fresh reloaded instance
            Assert.Equal("O:BAG:BAD:PAI", await second.FileSystem.CaptureAclSddlAsync(@"c:\users\seller\doc.txt"));
            Assert.Equal("SecretVal", second.EnvironmentProvider.GetEnvironmentVariable("winshift_custom_var"));

            // Case-insensitive env var update overwrites without creating duplicate case-variant keys
            second.EnvironmentProvider.SetEnvironmentVariable("winshift_pass", "new");
            Assert.Equal("new", second.EnvironmentProvider.GetEnvironmentVariable("WINSHIFT_PASS"));
            Assert.Equal("new", second.EnvironmentProvider.GetEnvironmentVariable("winshift_pass"));

            // Case-insensitive MoveFile transfers ACL without leaving stale source entry
            second.FileSystem.MoveFile(@"c:\users\seller\moveme.txt", @"C:\Users\Seller\Moved.TXT");
            Assert.Null(await second.FileSystem.CaptureAclSddlAsync(@"C:\Users\Seller\MoveMe.TXT"));
            Assert.Equal("D:P(A;;FA;;;BA)", await second.FileSystem.CaptureAclSddlAsync(@"c:\users\seller\moved.txt"));

            // Case-insensitive DeleteFile removes ACL without leaving orphaned metadata
            second.FileSystem.DeleteFile(@"c:\users\seller\doc.txt");
            Assert.False(second.FileSystem.FileExists(@"C:\Users\Seller\Doc.TXT"));
            Assert.Null(await second.FileSystem.CaptureAclSddlAsync(@"C:\Users\Seller\Doc.TXT"));
        }

        // Verify state persisted cleanly to third reload
        using var third = new FileBackedSandboxPlatform(_sandboxRoot);
        Assert.Null(await third.FileSystem.CaptureAclSddlAsync(@"C:\Users\Seller\Doc.TXT"));
        Assert.Equal("D:P(A;;FA;;;BA)", await third.FileSystem.CaptureAclSddlAsync(@"c:\users\seller\moved.txt"));
        Assert.Equal("new", third.EnvironmentProvider.GetEnvironmentVariable("WINSHIFT_PASS"));
    }

    [Fact]
    public async Task PreSeededDefaultNtuserDat_WithoutDefaultNtuserJson_IsPreservedOnFirstInit()
    {
        var freshRoot = Path.Combine(_testRoot, "preseeded-ntuser");
        var defaultUserDir = Path.Combine(freshRoot, "drives", "C", "Users", "Default");
        Directory.CreateDirectory(defaultUserDir);

        const string preSeededHiveJson =
            """{"subKey":"","values":[],"subKeys":[{"subKey":"Software","values":[],"subKeys":[{"subKey":"Software\\PreSeeded","values":[{"name":"Marker","kind":"String","stringValue":"PRE_SEEDED_OK"}],"subKeys":[]}]}]}""";
        var ntuserPath = Path.Combine(defaultUserDir, "NTUSER.DAT");
        await File.WriteAllTextAsync(ntuserPath, preSeededHiveJson);
        File.SetLastWriteTimeUtc(ntuserPath, DateTime.UtcNow.AddMinutes(-5));

        using var platform = new FileBackedSandboxPlatform(freshRoot);
        using var hive = platform.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "PRESEED_MNT", RegistryHive.Hku);
        Assert.Equal("PRE_SEEDED_OK", hive.GetValue(@"Software\PreSeeded", "Marker")?.StringValue);

        var syncedJson = await File.ReadAllTextAsync(Path.Combine(freshRoot, "registry", "default-ntuser.json"));
        Assert.Contains("PRE_SEEDED_OK", syncedJson, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ExternalDefaultNtuserJsonUpdate_SyncsToNtuserDatOnReloadForLoadHiveAndNewAdmin()
    {
        using (var first = new FileBackedSandboxPlatform(_sandboxRoot))
        {
            Assert.True(first.FileSystem.FileExists(@"C:\Users\Default\NTUSER.DAT"));
        }

        var defaultNtuserJsonPath = Path.Combine(_sandboxRoot, "registry", "default-ntuser.json");
        const string updatedJson =
            """{"subKey":"","values":[],"subKeys":[{"subKey":"Software","values":[],"subKeys":[{"subKey":"Software\\ExternalSeed","values":[{"name":"Theme","kind":"String","stringValue":"DARK_EXTERNAL"}],"subKeys":[]}]}]}""";
        await File.WriteAllTextAsync(defaultNtuserJsonPath, updatedJson);
        File.SetLastWriteTimeUtc(defaultNtuserJsonPath, DateTime.UtcNow.AddSeconds(10));

        using var reloaded = new FileBackedSandboxPlatform(_sandboxRoot);
        using (var hive = reloaded.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "EXT_MNT", RegistryHive.Hku))
        {
            Assert.Equal("DARK_EXTERNAL", hive.GetValue(@"Software\ExternalSeed", "Theme")?.StringValue);
        }

        // New local admin created via UserProfileManager inherits the synced NTUSER.DAT
        var owner = await reloaded.UserProfileManager.CreateLocalAdminAsync("Owner", "CleanPass123!".AsMemory());
        using var ownerHive = reloaded.RegistryHiveManager.LoadHive($@"{owner.ProfilePath}\NTUSER.DAT", "OWNER_MNT", RegistryHive.Hku);
        Assert.Equal("DARK_EXTERNAL", ownerHive.GetValue(@"Software\ExternalSeed", "Theme")?.StringValue);
    }

    [Fact]
    public async Task ConcurrentSystemStateMutations_DoNotThrowCollectionModifiedDuringPersistence()
    {
        using var platform = new FileBackedSandboxPlatform(_sandboxRoot);
        await platform.FileSystem.WriteAllTextAsync(@"C:\Work\concurrent.txt", "data");

        var tasks = Enumerable.Range(0, 16).Select(i => Task.Run(async () =>
        {
            platform.EnvironmentProvider.SetEnvironmentVariable($"VAR_{i}", $"VAL_{i}");
            platform.SystemStateProvider.SeedWifiProfile($"SSID_{i}");
            platform.SystemStateProvider.SeedBluetoothDevice($"BT_{i}");
            platform.PrivilegeChecker.SetElevated(i % 2 == 0);
            await platform.FileSystem.RestoreAclSddlAsync(@"C:\Work\concurrent.txt", $"D:P(A;;FA;;;S-1-5-21-{i})");
            await platform.VssIntegrationService.CreateRestorePointAsync($"RP-{i}");
            await platform.VolumeProvider.RunSsdTrimAsync("C:");
        })).ToArray();

        await Task.WhenAll(tasks);

        Assert.Equal(16, (await platform.SystemStateProvider.ListWifiProfilesAsync()).Count);
        Assert.Equal(16, (await platform.SystemStateProvider.ListBluetoothPairingsAsync()).Count);
        Assert.Equal(16, (await platform.VssIntegrationService.CountLocalShadowCopiesAsync("C:")));
    }

    [Fact]
    public void VolumeProvider_RejectsIpv4MappedIpv6LoopbackAdminSharesWhileAllowingRemoteMappedNas()
    {
        using var platform = new FileBackedSandboxPlatform(_sandboxRoot);

        var mappedLoopbackC = platform.VolumeProvider.GetVolumeInfo(@"\\--ffff-127.0.0.1.ipv6-literal.net\C$\WinShiftBackup");
        Assert.Equal(VolumeKind.SystemDrive, mappedLoopbackC.Kind);
        Assert.False(mappedLoopbackC.IsApprovedResaleBackupTarget);

        var mappedLoopbackAltC = platform.VolumeProvider.GetVolumeInfo(@"\\--ffff-127.0.0.2.ipv6-literal.net\C$\WinShiftBackup");
        Assert.Equal(VolumeKind.SystemDrive, mappedLoopbackAltC.Kind);
        Assert.False(mappedLoopbackAltC.IsApprovedResaleBackupTarget);

        var mappedHexLoopbackAdmin = platform.VolumeProvider.GetVolumeInfo(@"\\--ffff-7f00-1.ipv6-literal.net\ADMIN$\WinShiftBackup");
        Assert.Equal(VolumeKind.SystemDrive, mappedHexLoopbackAdmin.Kind);
        Assert.False(mappedHexLoopbackAdmin.IsApprovedResaleBackupTarget);

        var mappedHexLoopbackAltAdmin = platform.VolumeProvider.GetVolumeInfo(@"\\--ffff-7f00-2.ipv6-literal.net\ADMIN$\WinShiftBackup");
        Assert.Equal(VolumeKind.SystemDrive, mappedHexLoopbackAltAdmin.Kind);
        Assert.False(mappedHexLoopbackAltAdmin.IsApprovedResaleBackupTarget);

        var remoteMappedNas = platform.VolumeProvider.GetVolumeInfo(@"\\--ffff-192.168.1.50.ipv6-literal.net\C$\WinShiftBackup");
        Assert.Equal(VolumeKind.NetworkNas, remoteMappedNas.Kind);
        Assert.True(remoteMappedNas.IsApprovedResaleBackupTarget);
    }

    [Fact]
    public async Task FileBackedSandbox_ConcurrentRegistryPersistenceHiveUnloadAndSystemStatePurges_CompletesWithoutDeadlock()
    {
        using var platform = new FileBackedSandboxPlatform(_sandboxRoot);
        using var barrier = new Barrier(3);
        const int iterations = 40;

        var hiveWorker = Task.Run(() =>
        {
            barrier.SignalAndWait();
            for (var i = 0; i < iterations; i++)
            {
                using var mounted = platform.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "SBX_STRESS", RegistryHive.Hku);
                mounted.SetValue(
                    @"Software\WinShift\Stress",
                    new RegistryValueData("Iter", RegistryValueKind.DWord, NumericValue: i));
                mounted.Unload();
            }
        });

        var registryWorker = Task.Run(() =>
        {
            barrier.SignalAndWait();
            for (var i = 0; i < iterations; i++)
            {
                platform.RegistryService.SetValue(
                    RegistryHive.Hklm,
                    @"SOFTWARE\WinShift\Concurrent",
                    new RegistryValueData("Counter", RegistryValueKind.DWord, NumericValue: i));
                platform.SystemStateProvider.SeedOpenSshAgentKey($"SHA256:sbx-{i % 4}");
            }
        });

        var purgeWorker = Task.Run(async () =>
        {
            barrier.SignalAndWait();
            for (var i = 0; i < iterations; i++)
            {
                platform.SystemStateProvider.SeedBluetoothDevice($"SBX-BT-{i % 4}");
                await platform.SystemStateProvider.PurgeOpenSshAgentKeysAsync();
                await platform.SystemStateProvider.PurgeBluetoothPairingsAsync();
            }
        });

        var allWork = Task.WhenAll(hiveWorker, registryWorker, purgeWorker);
        var completed = await Task.WhenAny(allWork, Task.Delay(TimeSpan.FromSeconds(15)));

        Assert.True(
            ReferenceEquals(completed, allWork),
            "Detected deadlock or hang under concurrent FileBackedSandboxPlatform registry/hive/state persistence.");
        await allWork;

        Assert.Empty(platform.RegistryHiveManager.GetActiveMountKeys());
        Assert.Equal(
            iterations - 1L,
            platform.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\WinShift\Concurrent", "Counter")?.NumericValue);
    }

    [Fact]
    public async Task SandboxRoot_WithDepth2RelativeSymlinkUnderAncestorSymlink_ResolvesCanonicallyWithoutStrayDirectories()
    {
        var baseDir = Path.Combine(_testRoot, "repro-depth2");
        var dirA = Path.Combine(baseDir, "dirA");
        var dirB = Path.Combine(baseDir, "dirB");
        var dirC = Path.Combine(baseDir, "dirC");
        var realSandbox = Path.Combine(dirC, "sandbox");
        var preSeededC = Path.Combine(realSandbox, "drives", "C");

        Directory.CreateDirectory(dirA);
        Directory.CreateDirectory(dirB);
        Directory.CreateDirectory(preSeededC);
        await File.WriteAllTextAsync(Path.Combine(preSeededC, "hello.txt"), "PRE_SEEDED_IN_DIRC");

        // dirA/link1 -> dirB (absolute), dirB/link2 -> ../dirC (relative)
        Directory.CreateSymbolicLink(Path.Combine(dirA, "link1"), dirB);
        Directory.CreateSymbolicLink(Path.Combine(dirB, "link2"), Path.Combine("..", "dirC"));

        var symlinkedSandboxRoot = Path.Combine(dirA, "link1", "link2", "sandbox");
        using var platform = new FileBackedSandboxPlatform(symlinkedSandboxRoot);

        Assert.Equal(Path.TrimEndingDirectorySeparator(Path.GetFullPath(realSandbox)), platform.SandboxRoot);
        Assert.True(platform.FileSystem.FileExists(@"C:\hello.txt"));
        Assert.Equal("PRE_SEEDED_IN_DIRC", await platform.FileSystem.ReadAllTextAsync(@"C:\hello.txt"));

        // Must NOT create any stray dirA/dirC directory outside the real sandbox
        Assert.False(Directory.Exists(Path.Combine(dirA, "dirC")));
    }

    [Fact]
    public async Task SandboxRoot_WithDepth4RelativeSymlinkChain_ResolvesIdenticallyToRealPath()
    {
        var baseDir = Path.Combine(_testRoot, "repro-rel4");
        var d0 = Path.Combine(baseDir, "d0");
        var d1 = Path.Combine(baseDir, "d1");
        var d2 = Path.Combine(baseDir, "d2");
        var d3 = Path.Combine(baseDir, "d3");
        var d4 = Path.Combine(baseDir, "d4");
        var realSandbox = Path.Combine(d4, "sbx");
        var preSeededC = Path.Combine(realSandbox, "drives", "C");

        Directory.CreateDirectory(d0);
        Directory.CreateDirectory(d1);
        Directory.CreateDirectory(d2);
        Directory.CreateDirectory(d3);
        Directory.CreateDirectory(preSeededC);
        await File.WriteAllTextAsync(Path.Combine(preSeededC, "depth4.txt"), "DEPTH_4_OK");

        Directory.CreateSymbolicLink(Path.Combine(d0, "l1"), Path.Combine("..", "d1"));
        Directory.CreateSymbolicLink(Path.Combine(d1, "l2"), Path.Combine("..", "d2"));
        Directory.CreateSymbolicLink(Path.Combine(d2, "l3"), Path.Combine("..", "d3"));
        Directory.CreateSymbolicLink(Path.Combine(d3, "l4"), Path.Combine("..", "d4"));

        var chainedPath = Path.Combine(d0, "l1", "l2", "l3", "l4", "sbx");
        using var platform = new FileBackedSandboxPlatform(chainedPath);

        Assert.Equal(Path.TrimEndingDirectorySeparator(Path.GetFullPath(realSandbox)), platform.SandboxRoot);
        Assert.Equal("DEPTH_4_OK", await platform.FileSystem.ReadAllTextAsync(@"C:\depth4.txt"));
        Assert.False(Directory.Exists(Path.Combine(d0, "d2")));
    }

    [Fact]
    public async Task SandboxRoot_WithTrailingSeparator_RegularAndSymlinked_NormalizesAndEnforcesContainment()
    {
        var sep = Path.DirectorySeparatorChar;
        var regularDir = Path.Combine(_testRoot, "trailing-regular");
        Directory.CreateDirectory(regularDir);

        var volumeMap = new SandboxVolumeMap();
        var guard = new SandboxPathGuard(regularDir + sep, volumeMap);
        var expectedRegular = Path.TrimEndingDirectorySeparator(Path.GetFullPath(regularDir));
        Assert.Equal(expectedRegular, guard.CanonicalSandboxRoot);

        // Both trimmed root and trailing-separator root MUST pass containment
        guard.EnsureHostPathContainedAndNotSymlink(expectedRegular);
        guard.EnsureHostPathContainedAndNotSymlink(expectedRegular + sep);

        // A planted symlink checked with a trailing separator MUST still be rejected as a symlink
        var outsideTarget = Path.Combine(_outsideDir, "trailing-link-target");
        Directory.CreateDirectory(outsideTarget);
        var plantedLink = Path.Combine(expectedRegular, "drives", "C", "planted-dir-link");
        Directory.CreateDirectory(Path.Combine(expectedRegular, "drives", "C"));
        Directory.CreateSymbolicLink(plantedLink, outsideTarget);
        Assert.Throws<UnauthorizedAccessException>(() => guard.EnsureHostPathContainedAndNotSymlink(plantedLink + sep));

        // Symlinked sandboxRoot with trailing separator MUST resolve to real target canonical path
        var symReal = Path.Combine(_testRoot, "trailing-sym-real");
        var symLink = Path.Combine(_testRoot, "trailing-sym-link");
        Directory.CreateDirectory(symReal);
        Directory.CreateSymbolicLink(symLink, symReal);

        using var symPlatform = new FileBackedSandboxPlatform(symLink + sep);
        Assert.Equal(Path.TrimEndingDirectorySeparator(Path.GetFullPath(symReal)), symPlatform.SandboxRoot);
        await symPlatform.FileSystem.WriteAllTextAsync(@"C:\trailing.txt", "ok");
        Assert.Equal("ok", await symPlatform.FileSystem.ReadAllTextAsync(@"C:\trailing.txt"));
    }

    [Fact]
    public void SandboxRoot_CircularSymlinkAndOver40LinkChain_ThrowIOExceptionWithoutHanging()
    {
        var loopBase = Path.Combine(_testRoot, "symlink-loops");
        Directory.CreateDirectory(loopBase);

        // 2-node circular loop: loopA -> loopB, loopB -> loopA
        var loopA = Path.Combine(loopBase, "loopA");
        var loopB = Path.Combine(loopBase, "loopB");
        Directory.CreateSymbolicLink(loopA, loopB);
        Directory.CreateSymbolicLink(loopB, loopA);

        Assert.Throws<IOException>(() => new FileBackedSandboxPlatform(Path.Combine(loopA, "sandbox")));

        // 45-link chain exceeding max 40 symlink hops
        var chainBase = Path.Combine(_testRoot, "symlink-chain45");
        var finalTarget = Path.Combine(chainBase, "target");
        Directory.CreateDirectory(finalTarget);

        var nextTarget = finalTarget;
        for (var i = 45; i >= 1; i--)
        {
            var linkPath = Path.Combine(chainBase, $"link_{i}");
            Directory.CreateSymbolicLink(linkPath, nextTarget);
            nextTarget = linkPath;
        }

        Assert.Throws<IOException>(() => new FileBackedSandboxPlatform(Path.Combine(nextTarget, "sandbox")));
    }

    [Fact]
    public void VolumeProvider_RejectsSubdomainLocalhostAndUnspecifiedAdminShares_WhileAllowingRemoteHosts()
    {
        using var platform = new FileBackedSandboxPlatform(_sandboxRoot);

        var blockedPaths = new[]
        {
            @"\\sub.localhost\C$\Backup",
            @"\\backup.localhost\ADMIN$\Backup",
            @"\\a.b.localhost\c$\Backup",
            @"\\0.0.0.0\C$\Backup",
            @"\\--.ipv6-literal.net\C$\Backup",
            @"\\--ffff-0.0.0.0.ipv6-literal.net\C$\Backup"
        };

        foreach (var path in blockedPaths)
        {
            var info = platform.VolumeProvider.GetVolumeInfo(path);
            Assert.Equal(VolumeKind.SystemDrive, info.Kind);
            Assert.False(info.IsApprovedResaleBackupTarget);
        }

        var approvedPaths = new[]
        {
            @"\\notlocalhost\C$\Backup",
            @"\\localhost.example.com\C$\Backup",
            @"\\192.168.1.50\C$\Backup",
            @"\\10.0.0.5\C$\Backup",
            @"\\--ffff-192.168.1.50.ipv6-literal.net\C$\Backup",
            @"\\NAS\backup\snap"
        };

        foreach (var path in approvedPaths)
        {
            var info = platform.VolumeProvider.GetVolumeInfo(path);
            Assert.Equal(VolumeKind.NetworkNas, info.Kind);
            Assert.True(info.IsApprovedResaleBackupTarget);
        }
    }

    [Fact]
    public async Task OpenWrite_DefaultNtuserDat_ImmediatelySyncsDefaultNtuserJsonOnDisposeAndDisposeAsync()
    {
        const string syncHiveJson =
            """{"subKey":"","values":[],"subKeys":[{"subKey":"Software","values":[],"subKeys":[{"subKey":"Software\\OpenWriteSync","values":[{"name":"Source","kind":"String","stringValue":"FROM_OPENWRITE_SYNC"}],"subKeys":[]}]}]}""";
        const string asyncHiveJson =
            """{"subKey":"","values":[],"subKeys":[{"subKey":"Software","values":[],"subKeys":[{"subKey":"Software\\OpenWriteAsync","values":[{"name":"Source","kind":"String","stringValue":"FROM_OPENWRITE_ASYNC"}],"subKeys":[]}]}]}""";

        var defaultNtuserJsonPath = Path.Combine(_sandboxRoot, "registry", "default-ntuser.json");

        using (var platform = new FileBackedSandboxPlatform(_sandboxRoot))
        {
            // Synchronous Dispose path
            using (var stream = platform.FileSystem.OpenWrite(@"C:\Users\Default\NTUSER.DAT", overwrite: true))
            {
                var bytes = System.Text.Encoding.UTF8.GetBytes(syncHiveJson);
                stream.Write(bytes, 0, bytes.Length);
            }

            var diskJsonAfterSync = await File.ReadAllTextAsync(defaultNtuserJsonPath);
            Assert.Contains("FROM_OPENWRITE_SYNC", diskJsonAfterSync, StringComparison.Ordinal);

            // Asynchronous DisposeAsync path
            await using (var asyncStream = platform.FileSystem.OpenWrite(@"C:\Users\Default\NTUSER.DAT", overwrite: true))
            {
                var bytes = System.Text.Encoding.UTF8.GetBytes(asyncHiveJson);
                await asyncStream.WriteAsync(bytes);
            }

            var diskJsonAfterAsync = await File.ReadAllTextAsync(defaultNtuserJsonPath);
            Assert.Contains("FROM_OPENWRITE_ASYNC", diskJsonAfterAsync, StringComparison.Ordinal);
        }

        // Fresh reload sees synced hive cleanly without any Unload or WriteAllTextAsync
        using var reloaded = new FileBackedSandboxPlatform(_sandboxRoot);
        using var hive = reloaded.RegistryHiveManager.LoadHive(@"C:\Users\Default\NTUSER.DAT", "VERIFY_OPENWRITE", RegistryHive.Hku);
        Assert.Equal("FROM_OPENWRITE_ASYNC", hive.GetValue(@"Software\OpenWriteAsync", "Source")?.StringValue);
    }
}
