using System.Text;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Core.Tests.SandboxTests;

public sealed class InMemoryFileSystemTests
{
    [Fact]
    public async Task WindowsBackslashPaths_WorkIdenticallyOnLinuxAndWindows()
    {
        var fs = new InMemoryFileSystem();
        const string path = @"C:\ProgramData\Windhawk\engine.ini";

        await fs.WriteAllTextAsync(path, "StoragePath=C:\\ProgramData\\Windhawk\n");

        Assert.True(fs.FileExists(path));
        Assert.True(fs.DirectoryExists(@"C:\ProgramData\Windhawk"));
        Assert.True(fs.DirectoryExists(@"C:\ProgramData"));
        Assert.True(fs.DirectoryExists(@"C:\"));
        Assert.Equal("StoragePath=C:\\ProgramData\\Windhawk\n", await fs.ReadAllTextAsync(path));
    }

    [Fact]
    public async Task CaseInsensitiveLookup_WithCasePreservingEnumeration()
    {
        var fs = new InMemoryFileSystem();
        await fs.WriteAllTextAsync(@"C:\ProgramData\Windhawk\engine.ini", "ok");

        Assert.True(fs.FileExists("c:/programdata/windhawk/ENGINE.INI"));
        Assert.Equal("ok", await fs.ReadAllTextAsync("c:/programdata/windhawk/ENGINE.INI"));

        var files = fs.EnumerateFiles("c:/programdata/windhawk");
        Assert.Single(files);
        Assert.Equal(@"C:\ProgramData\Windhawk\engine.ini", files[0]);
    }

    [Fact]
    public async Task UncPaths_ReadWriteAndEnumerateCleanly()
    {
        var fs = new InMemoryFileSystem();
        await fs.WriteAllBytesAsync(@"\\NAS\backup\snap1\bundle.wshift", new byte[] { 1, 2, 3, 4 });

        Assert.True(fs.FileExists("//nas/backup/snap1/bundle.wshift"));
        var bytes = await fs.ReadAllBytesAsync("//nas/backup/snap1/BUNDLE.WSHIFT");
        Assert.Equal(new byte[] { 1, 2, 3, 4 }, bytes);

        var files = fs.EnumerateFiles(@"\\NAS\backup", "*.wshift", recursive: true);
        Assert.Equal([@"\\NAS\backup\snap1\bundle.wshift"], files);
    }

    [Fact]
    public async Task EnumerateFilesAndDirectories_SupportsGlobbingAndRecursion()
    {
        var fs = new InMemoryFileSystem();
        await fs.WriteAllTextAsync(@"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb", "old-win10");
        await fs.WriteAllTextAsync(@"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.db", "win11-main");
        await fs.WriteAllTextAsync(@"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.db-wal", "win11-wal");
        await fs.WriteAllTextAsync(@"C:\Users\Seller\AppData\Roaming\PhoneBox\config.json", "{}");
        await fs.WriteAllTextAsync(@"C:\Users\Seller\AppData\Roaming\PhoneBox\config.json.bak", "{old-secret}");

        var searchDbFiles = fs.EnumerateFiles(
            @"C:\ProgramData\Microsoft\Search\Data\Applications\Windows",
            "Windows.db*",
            recursive: false);
        Assert.Equal(2, searchDbFiles.Count);

        var phoneBoxConfigs = fs.EnumerateFiles(@"C:\Users\Seller", "config.json*", recursive: true);
        Assert.Equal(2, phoneBoxConfigs.Count);

        var expectedSize = Encoding.UTF8.GetByteCount("{}") + Encoding.UTF8.GetByteCount("{old-secret}");
        Assert.Equal(expectedSize, fs.GetDirectorySizeBytes(@"C:\Users\Seller\AppData\Roaming\PhoneBox"));
    }

    [Fact]
    public async Task CopyMoveDeleteAndSecureDelete_EnforceExpectedSemantics()
    {
        var fs = new InMemoryFileSystem();
        await fs.WriteAllBytesAsync(@"C:\Temp\secret.key", Encoding.UTF8.GetBytes("TOP-SECRET-KEY-MATERIAL"));

        fs.CopyFile(@"C:\Temp\secret.key", @"C:\Temp\copy.key", overwrite: false);
        Assert.Throws<IOException>(() => fs.CopyFile(@"C:\Temp\secret.key", @"C:\Temp\copy.key", overwrite: false));

        fs.MoveFile(@"C:\Temp\copy.key", @"C:\Temp\moved.key", overwrite: true);
        Assert.False(fs.FileExists(@"C:\Temp\copy.key"));
        Assert.True(fs.FileExists(@"C:\Temp\moved.key"));

        // Non-empty directory requires recursive=true
        Assert.Throws<IOException>(() => fs.DeleteDirectory(@"C:\Temp", recursive: false));

        // Volume root deletion forbidden
        Assert.Throws<UnauthorizedAccessException>(() => fs.DeleteDirectory(@"C:\", recursive: true));

        // SecureDeleteFileAsync zeroes internal buffer before removing entry
        var internalBuf = fs.PeekInternalBufferForTesting(@"C:\Temp\secret.key");
        Assert.NotNull(internalBuf);
        await fs.SecureDeleteFileAsync(@"C:\Temp\secret.key");
        Assert.False(fs.FileExists(@"C:\Temp\secret.key"));
        Assert.All(internalBuf!, b => Assert.Equal(0, b));

        fs.DeleteDirectory(@"C:\Temp", recursive: true);
        Assert.False(fs.DirectoryExists(@"C:\Temp"));
    }

    [Fact]
    public async Task OpenWriteAndOpenRead_CommitOnFlushAndIsolateBuffers()
    {
        var fs = new InMemoryFileSystem();
        var original = new byte[] { 10, 20, 30, 40 };

        using (var writer = fs.OpenWrite(@"E:\Backups\data.bin", overwrite: true))
        {
            await writer.WriteAsync(original);
            await writer.FlushAsync();

            // D-24: FlushAsync must commit immediately before stream disposal
            Assert.True(fs.FileExists(@"E:\Backups\data.bin"));
            var midStreamRead = await fs.ReadAllBytesAsync(@"E:\Backups\data.bin");
            Assert.Equal(new byte[] { 10, 20, 30, 40 }, midStreamRead);
        }

        // Mutating caller buffer must not mutate stored file
        original[0] = 99;
        var readBack = await fs.ReadAllBytesAsync(@"E:\Backups\data.bin");
        Assert.Equal(new byte[] { 10, 20, 30, 40 }, readBack);

        readBack[1] = 88;
        using var reader = fs.OpenRead(@"E:\Backups\data.bin");
        var streamBytes = new byte[4];
        var count = await reader.ReadAsync(streamBytes);
        Assert.Equal(4, count);
        Assert.Equal(new byte[] { 10, 20, 30, 40 }, streamBytes);
    }

    [Fact]
    public async Task AccessControlSddl_RoundTripsPerPath()
    {
        var fs = new InMemoryFileSystem();
        await fs.WriteAllTextAsync(@"C:\Users\Seller\.ssh\id_ed25519", "dummy");
        const string sddl = "O:S-1-5-21-1001G:S-1-5-21-513D:PAI(A;;FA;;;S-1-5-21-1001)";

        await fs.RestoreAclSddlAsync(@"C:\Users\Seller\.ssh\id_ed25519", sddl);
        Assert.Equal(sddl, await fs.CaptureAclSddlAsync("c:/users/seller/.ssh/ID_ED25519"));
    }
}
