using System.Text;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Platform.Windows;
using WinShift.Core.Platform.Windows.Native;

namespace WinShift.Core.Tests.Platform;

public sealed class WindowsFileSystemAndVolumeTests
{
    [Fact]
    public async Task WindowsFileSystem_CrudNormalizationSecureDeleteAndAclParityWorkCleanly()
    {
        var fake = new FakeFileSystemBackend();
        var fs = new WindowsFileSystem(fake);

        Assert.Equal(@"C:\Users\Seller\file.txt", fs.NormalizePath("c:/Users/Seller/file.txt"));
        Assert.False(fs.FileExists("not-a-valid-path"));
        Assert.False(fs.DirectoryExists(@"\\?\C:\Windows"));

        fs.CreateDirectory(@"C:\Data\Sub");
        Assert.True(fs.DirectoryExists(@"C:\Data\Sub"));

        await fs.WriteAllTextAsync(@"C:\Data\Sub\hello.txt", "WinShift-Secret");
        Assert.True(fs.FileExists(@"C:\Data\Sub\hello.txt"));
        Assert.Equal("WinShift-Secret", await fs.ReadAllTextAsync(@"C:\Data\Sub\hello.txt"));

        var info = fs.GetEntryInfo(@"C:\Data\Sub\hello.txt");
        Assert.NotNull(info);
        Assert.False(info.IsDirectory);
        Assert.Equal(Encoding.UTF8.GetByteCount("WinShift-Secret"), info.SizeBytes);

        // OpenWrite overwrite=false rejects existing file
        Assert.Throws<IOException>(() => fs.OpenWrite(@"C:\Data\Sub\hello.txt", overwrite: false));
        Assert.Throws<IOException>(() => fs.OpenWrite(@"C:\Data\Sub", overwrite: true));

        // Copy & Move
        fs.CopyFile(@"C:\Data\Sub\hello.txt", @"C:\Data\Sub\copy.txt", overwrite: false);
        Assert.Throws<IOException>(() => fs.CopyFile(@"C:\Data\Sub\hello.txt", @"C:\Data\Sub\copy.txt", overwrite: false));
        fs.MoveFile(@"C:\Data\Sub\copy.txt", @"C:\Data\Sub\moved.txt", overwrite: true);
        Assert.False(fs.FileExists(@"C:\Data\Sub\copy.txt"));
        Assert.True(fs.FileExists(@"C:\Data\Sub\moved.txt"));

        // Enumeration & Directory size
        var files = fs.EnumerateFiles(@"C:\Data", "*.txt", recursive: true);
        Assert.Equal([@"C:\Data\Sub\hello.txt", @"C:\Data\Sub\moved.txt"], files);
        var dirs = fs.EnumerateDirectories(@"C:\Data", "*", recursive: false);
        Assert.Equal([@"C:\Data\Sub"], dirs);
        Assert.Equal(Encoding.UTF8.GetByteCount("WinShift-Secret") * 2L, fs.GetDirectorySizeBytes(@"C:\Data"));

        // ACL capture / restore
        await fs.RestoreAclSddlAsync(@"C:\Data\Sub", "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        Assert.Equal("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", await fs.CaptureAclSddlAsync(@"C:\Data\Sub"));
        Assert.Null(await fs.CaptureAclSddlAsync(@"C:\Missing\Path"));
        await Assert.ThrowsAsync<FileNotFoundException>(() => fs.RestoreAclSddlAsync(@"C:\Missing\Path", "D:P(A;;FA;;;BA)"));

        // SecureDeleteFile overwrites payload before deleting and never deletes directories
        await fs.SecureDeleteFileAsync(@"C:\Data\Sub\hello.txt");
        Assert.False(fs.FileExists(@"C:\Data\Sub\hello.txt"));
        Assert.True(fake.WasOverwrittenBeforeDelete(@"C:\Data\Sub\hello.txt"));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => fs.SecureDeleteFileAsync(@"C:\Data\Sub"));

        // DeleteDirectory root guard & non-empty guard
        Assert.Throws<UnauthorizedAccessException>(() => fs.DeleteDirectory(@"C:\", recursive: true));
        Assert.Throws<IOException>(() => fs.DeleteDirectory(@"C:\Data\Sub", recursive: false));
        fs.DeleteDirectory(@"C:\Data\Sub", recursive: true);
        Assert.False(fs.DirectoryExists(@"C:\Data\Sub"));
    }

    [Fact]
    public async Task WindowsFileSystem_SecureDeleteDoesNotFollowSymlinksAndNonWindowsThrows()
    {
        var fake = new FakeFileSystemBackend();
        fake.SeedSymlink(@"C:\Link\ptr.txt", @"C:\Important\target.txt");
        await fake.WriteRawAsync(@"C:\Important\target.txt", "DO_NOT_WIPE"u8.ToArray());

        var fs = new WindowsFileSystem(fake);
        await fs.SecureDeleteFileAsync(@"C:\Link\ptr.txt");

        Assert.False(fs.FileExists(@"C:\Link\ptr.txt"));
        Assert.False(fake.WasOverwrittenBeforeDelete(@"C:\Link\ptr.txt"));
        Assert.Equal("DO_NOT_WIPE", await fs.ReadAllTextAsync(@"C:\Important\target.txt"));

        if (!OperatingSystem.IsWindows())
        {
            var live = new WindowsFileSystem();
            Assert.Throws<PlatformNotSupportedException>(() => live.FileExists(@"C:\Windows\win.ini"));
        }
    }

    [Fact]
    public void WindowsVolumeProvider_FailClosedClassificationAndNtfsMountPointReResolution()
    {
        var env = new InMemoryEnvironmentProvider(machineName: "MY-DESKTOP");
        var proc = new InMemoryProcessRunner();
        var fake = new FakeVolumeBackend();
        fake.DriveTypes[@"C:\"] = Win32Constants.DRIVE_FIXED;
        fake.DriveTypes[@"D:\"] = Win32Constants.DRIVE_FIXED;
        fake.DriveTypes[@"E:\"] = Win32Constants.DRIVE_REMOVABLE;
        fake.DriveTypes[@"F:\"] = Win32Constants.DRIVE_CDROM;
        fake.DriveTypes[@"R:\"] = Win32Constants.DRIVE_RAMDISK;
        fake.DriveTypes[@"Z:\"] = Win32Constants.DRIVE_REMOTE;
        fake.LogicalRoots.AddRange([@"C:\", @"D:\", @"E:\", @"F:\", @"R:\", @"Z:\"]);

        // NTFS mount point on E:\tricky\mount resolves back to system volume C:\!
        fake.MountPointOverrides[@"E:\tricky\mount\backup"] = @"C:\";

        var provider = new WindowsVolumeProvider(fake, env, proc);

        // Invalid path -> fail-closed Unknown, never throws
        var invalid = provider.GetVolumeInfo("relative/bad/path");
        Assert.Equal(VolumeKind.Unknown, invalid.Kind);
        Assert.False(invalid.IsApprovedResaleBackupTarget);

        // System drive C: -> rejected
        var sys = provider.GetVolumeInfo(@"C:\Backups");
        Assert.Equal(VolumeKind.SystemDrive, sys.Kind);
        Assert.False(sys.IsApprovedResaleBackupTarget);

        // NTFS mount point masquerading as E: but resolving to C:\ -> rejected!
        var sneakyMount = provider.GetVolumeInfo(@"E:\tricky\mount\backup");
        Assert.Equal(VolumeKind.SystemDrive, sneakyMount.Kind);
        Assert.False(sneakyMount.IsApprovedResaleBackupTarget);

        // Approved volumes: SecondaryFixed, ExternalRemovable, Mapped Network, Remote NAS
        Assert.True(provider.GetVolumeInfo(@"D:\Backups").IsApprovedResaleBackupTarget);
        Assert.Equal(VolumeKind.SecondaryFixed, provider.GetVolumeInfo(@"D:\Backups").Kind);

        Assert.True(provider.GetVolumeInfo(@"E:\Backups").IsApprovedResaleBackupTarget);
        Assert.Equal(VolumeKind.ExternalRemovable, provider.GetVolumeInfo(@"E:\Backups").Kind);

        Assert.True(provider.GetVolumeInfo(@"Z:\Backups").IsApprovedResaleBackupTarget);
        Assert.Equal(VolumeKind.NetworkNas, provider.GetVolumeInfo(@"Z:\Backups").Kind);

        Assert.True(provider.GetVolumeInfo(@"\\NAS-SERVER\Backups\WinShift").IsApprovedResaleBackupTarget);
        Assert.Equal(VolumeKind.NetworkNas, provider.GetVolumeInfo(@"\\NAS-SERVER\Backups\WinShift").Kind);

        // Rejected optical / RAM / unknown drives
        Assert.False(provider.GetVolumeInfo(@"F:\iso").IsApprovedResaleBackupTarget);
        Assert.Equal(VolumeKind.Unknown, provider.GetVolumeInfo(@"F:\iso").Kind);
        Assert.False(provider.GetVolumeInfo(@"R:\temp").IsApprovedResaleBackupTarget);
        Assert.Equal(VolumeKind.Unknown, provider.GetVolumeInfo(@"R:\temp").Kind);
        Assert.False(provider.GetVolumeInfo(@"Q:\missing").IsApprovedResaleBackupTarget);

        // ListVolumes returns all logical volumes
        Assert.Equal(6, provider.ListVolumes().Count);
    }

    [Theory]
    [InlineData(@"\\localhost\C$\Backups")]
    [InlineData(@"\\sub.localhost\share\Backups")]
    [InlineData(@"\\127.0.0.1\C$\Backups")]
    [InlineData(@"\\127.42.1.9\backup\snap")]
    [InlineData(@"\\0.0.0.0\share\snap")]
    [InlineData(@"\\[::1]\C$\snap")]
    [InlineData(@"\\[::1%2512]\share\snap")]
    [InlineData(@"\\--1.ipv6-literal.net\C$\snap")]
    [InlineData(@"\\--ffff-127.0.0.1.ipv6-literal.net\share\snap")]
    [InlineData(@"\\MY-DESKTOP\C$\Backups")]
    [InlineData(@"\\MY-DESKTOP\ADMIN$\Backups")]
    [InlineData(@"\\MY-DESKTOP\IPC$\Backups")]
    [InlineData(@"\\NAS-SERVER\IPC$\Backups")]
    public void WindowsVolumeProvider_RejectsAllLoopbackAdminShareAndIpcBypassVectors(string bypassPath)
    {
        var env = new InMemoryEnvironmentProvider(machineName: "MY-DESKTOP");
        var proc = new InMemoryProcessRunner();
        var fake = new FakeVolumeBackend();
        var provider = new WindowsVolumeProvider(fake, env, proc);

        var info = provider.GetVolumeInfo(bypassPath);
        Assert.False(info.IsApprovedResaleBackupTarget);
    }

    [Fact]
    public async Task WindowsVolumeProvider_RunSsdTrimUsesEnvVarAndBitLockerParsesManageBde()
    {
        var env = new InMemoryEnvironmentProvider(machineName: "MY-DESKTOP");
        var proc = new InMemoryProcessRunner();
        var fake = new FakeVolumeBackend();
        var provider = new WindowsVolumeProvider(fake, env, proc);

        ProcessRequest? capturedTrim = null;
        proc.RegisterHandler("powershell.exe", req =>
        {
            capturedTrim = req;
            return new ProcessResult(0, "TRIM OK", string.Empty);
        });

        var trimRes = await provider.RunSsdTrimAsync("c:");
        Assert.Equal(0, trimRes.ExitCode);
        Assert.NotNull(capturedTrim);
        Assert.True(capturedTrim.RequireElevation);
        Assert.Equal("C", capturedTrim.EnvironmentVariables!["WINSHIFT_DRIVE_LETTER"]);
        Assert.Contains("$env:WINSHIFT_DRIVE_LETTER", string.Join(' ', capturedTrim.Arguments), StringComparison.Ordinal);

        proc.RegisterHandler("manage-bde.exe", _ => new ProcessResult(
            0,
            """
            Volume C: [Windows]
                Conversion Status:    Fully Encrypted
                Percentage Encrypted: 100.0%
                Protection Status:    Protection On
                Key Protectors:
                    TPM
                    Numerical Password (Backed up to Microsoft Account)
            """,
            string.Empty));

        var bl = await provider.GetBitLockerStatusAsync("C:");
        Assert.Equal("C:", bl.DriveLetter);
        Assert.True(bl.IsEncrypted);
        Assert.True(bl.HasMicrosoftAccountProtector);
        Assert.Equal("Protection On", bl.ProtectionStatus);

        proc.RegisterHandler("manage-bde.exe", _ => new ProcessResult(1, string.Empty, "Access denied"));
        var blErr = await provider.GetBitLockerStatusAsync("C:");
        Assert.False(blErr.IsEncrypted);
        Assert.Equal("Unknown", blErr.ProtectionStatus);

        proc.RegisterHandler("manage-bde.exe", _ => new ProcessResult(
            0,
            "Conversion Status:    Fully Decrypted\r\nPercentage Encrypted: 0.0%\r\nProtection Status:    Protection Off\r\n",
            string.Empty));
        var blOff = await provider.GetBitLockerStatusAsync("C:");
        Assert.False(blOff.IsEncrypted);
        Assert.False(blOff.HasMicrosoftAccountProtector);

        proc.RegisterHandler("manage-bde.exe", _ => new ProcessResult(0, "Percentage Encrypted: 25.5%\r\nEntra ID protector\r\n", string.Empty));
        var blPartial = await provider.GetBitLockerStatusAsync("C:");
        Assert.True(blPartial.IsEncrypted);
        Assert.True(blPartial.HasMicrosoftAccountProtector);

        if (!OperatingSystem.IsWindows())
        {
            var liveVol = new WindowsVolumeProvider();
            Assert.Throws<PlatformNotSupportedException>(() => liveVol.GetVolumeInfo(@"C:\"));
        }
    }

    [Fact]
    public async Task WindowsFileSystem_EnforcesAllErrorAndEdgeContracts()
    {
        var fake = new FakeFileSystemBackend();
        var fs = new WindowsFileSystem(fake);

        await fs.WriteAllBytesAsync(@"C:\Root\f.bin", new byte[] { 1, 2, 3 });
        Assert.Equal(new byte[] { 1, 2, 3 }, await fs.ReadAllBytesAsync(@"C:\Root\f.bin"));

        Assert.Throws<IOException>(() => fs.CreateDirectory(@"C:\Root\f.bin"));
        Assert.Throws<FileNotFoundException>(() => fs.OpenRead(@"C:\Root\missing.bin"));
        Assert.Throws<DirectoryNotFoundException>(() => fs.EnumerateFiles(@"C:\NoSuchDir"));
        Assert.Throws<DirectoryNotFoundException>(() => fs.EnumerateDirectories(@"C:\NoSuchDir"));
        Assert.Throws<ArgumentException>(() => fs.EnumerateFiles(@"C:\Root", "bad\0pat"));
        Assert.Throws<DirectoryNotFoundException>(() => fs.GetDirectorySizeBytes(@"C:\NoSuchDir"));

        Assert.Throws<FileNotFoundException>(() => fs.CopyFile(@"C:\Root\missing.bin", @"C:\Root\out.bin"));
        Assert.Throws<IOException>(() => fs.CopyFile(@"C:\Root\f.bin", @"C:\Root"));
        Assert.Throws<FileNotFoundException>(() => fs.MoveFile(@"C:\Root\missing.bin", @"C:\Root\out.bin"));
        Assert.Throws<IOException>(() => fs.MoveFile(@"C:\Root\f.bin", @"C:\Root"));
        fs.MoveFile(@"C:\Root\f.bin", @"C:\Root\f.bin"); // Same path is a safe no-op
        fs.CopyFile(@"C:\Root\f.bin", @"C:\Root\other.bin");
        Assert.Throws<IOException>(() => fs.MoveFile(@"C:\Root\f.bin", @"C:\Root\other.bin", overwrite: false));

        Assert.Throws<UnauthorizedAccessException>(() => fs.DeleteFile(@"C:\Root"));
        fs.DeleteFile(@"C:\Root\does-not-exist.bin"); // Missing file delete is a no-op
        fs.DeleteFile(@"C:\Root\other.bin");
        Assert.False(fs.FileExists(@"C:\Root\other.bin"));

        Assert.Throws<DirectoryNotFoundException>(() => fs.DeleteDirectory(@"C:\NoSuchDir"));
        await fs.SecureDeleteFileAsync(@"C:\Root\does-not-exist.bin"); // Missing file secure delete is a no-op
    }

    private sealed class FakeFileSystemBackend : IFileSystemNativeBackend
    {
        private readonly Dictionary<string, byte[]> _files = new(WindowsPathNormalizer.PathComparer);
        private readonly HashSet<string> _dirs = new(WindowsPathNormalizer.PathComparer) { @"C:\", @"D:\", @"E:\" };
        private readonly Dictionary<string, string> _symlinks = new(WindowsPathNormalizer.PathComparer);
        private readonly Dictionary<string, string> _acls = new(WindowsPathNormalizer.PathComparer);
        private readonly HashSet<string> _overwritten = new(WindowsPathNormalizer.PathComparer);

        public void SeedSymlink(string path, string target)
        {
            var norm = WindowsPathNormalizer.Normalize(path);
            _files[norm] = [];
            _symlinks[norm] = target;
            CreateDirectory(WindowsPathNormalizer.GetParent(norm)!);
        }

        public Task WriteRawAsync(string path, byte[] bytes)
        {
            var norm = WindowsPathNormalizer.Normalize(path);
            CreateDirectory(WindowsPathNormalizer.GetParent(norm)!);
            _files[norm] = bytes;
            return Task.CompletedTask;
        }

        public bool WasOverwrittenBeforeDelete(string path) =>
            _overwritten.Contains(WindowsPathNormalizer.Normalize(path));

        public bool FileExists(string canonicalPath) => _files.ContainsKey(canonicalPath);

        public bool DirectoryExists(string canonicalPath) => _dirs.Contains(canonicalPath);

        public FileEntryInfo? GetEntryInfo(string canonicalPath)
        {
            if (_files.TryGetValue(canonicalPath, out var bytes))
            {
                var isSym = _symlinks.TryGetValue(canonicalPath, out var target);
                return new FileEntryInfo(canonicalPath, false, bytes.Length, DateTimeOffset.UtcNow, isSym, target);
            }

            if (_dirs.Contains(canonicalPath))
            {
                return new FileEntryInfo(canonicalPath, true, 0, DateTimeOffset.UtcNow);
            }

            return null;
        }

        public IReadOnlyList<string> EnumerateFiles(string canonicalDir, string searchPattern, bool recursive)
        {
            var list = new List<string>();
            foreach (var f in _files.Keys)
            {
                if (!WindowsPathNormalizer.IsUnderDirectory(f, canonicalDir))
                {
                    continue;
                }

                if (!recursive && !WindowsPathNormalizer.AreEqual(WindowsPathNormalizer.GetParent(f)!, canonicalDir))
                {
                    continue;
                }

                if (WindowsPathNormalizer.MatchesSimpleWildcard(WindowsPathNormalizer.GetFileName(f), searchPattern))
                {
                    list.Add(f);
                }
            }

            return list;
        }

        public IReadOnlyList<string> EnumerateDirectories(string canonicalDir, string searchPattern, bool recursive)
        {
            var list = new List<string>();
            foreach (var d in _dirs)
            {
                if (WindowsPathNormalizer.AreEqual(d, canonicalDir) || !WindowsPathNormalizer.IsUnderDirectory(d, canonicalDir))
                {
                    continue;
                }

                if (!recursive && !WindowsPathNormalizer.AreEqual(WindowsPathNormalizer.GetParent(d)!, canonicalDir))
                {
                    continue;
                }

                if (WindowsPathNormalizer.MatchesSimpleWildcard(WindowsPathNormalizer.GetFileName(d), searchPattern))
                {
                    list.Add(d);
                }
            }

            return list;
        }

        public Stream OpenRead(string canonicalPath) => new MemoryStream(_files[canonicalPath], writable: false);

        public Stream OpenWrite(string canonicalPath, bool overwrite)
        {
            var existed = _files.ContainsKey(canonicalPath);
            return new CallbackMemoryStream(bytes =>
            {
                if (existed && bytes.Length == 0)
                {
                    _overwritten.Add(canonicalPath);
                }
                else if (existed && bytes.All(static b => b == 0))
                {
                    _overwritten.Add(canonicalPath);
                }

                _files[canonicalPath] = bytes;
            });
        }

        public void CreateDirectory(string canonicalPath)
        {
            var cur = canonicalPath;
            while (cur is not null)
            {
                _dirs.Add(cur);
                cur = WindowsPathNormalizer.GetParent(cur);
            }
        }

        public void CopyFile(string sourceCanonical, string destinationCanonical, bool overwrite) =>
            _files[destinationCanonical] = _files[sourceCanonical].ToArray();

        public void MoveFile(string sourceCanonical, string destinationCanonical, bool overwrite)
        {
            _files[destinationCanonical] = _files[sourceCanonical];
            _files.Remove(sourceCanonical);
        }

        public void DeleteFile(string canonicalPath)
        {
            _files.Remove(canonicalPath);
            _symlinks.Remove(canonicalPath);
        }

        public void DeleteDirectory(string canonicalPath, bool recursive)
        {
            foreach (var f in _files.Keys.Where(k => WindowsPathNormalizer.IsUnderDirectory(k, canonicalPath)).ToArray())
            {
                _files.Remove(f);
            }

            foreach (var d in _dirs.Where(k => WindowsPathNormalizer.IsUnderDirectory(k, canonicalPath)).ToArray())
            {
                _dirs.Remove(d);
            }

            _dirs.Remove(canonicalPath);
        }

        public string? CaptureAclSddl(string canonicalPath) =>
            _acls.TryGetValue(canonicalPath, out var sddl) ? sddl : null;

        public void RestoreAclSddl(string canonicalPath, string sddl) =>
            _acls[canonicalPath] = sddl;

        private sealed class CallbackMemoryStream(Action<byte[]> onCommit) : MemoryStream
        {
            private bool _committed;

            public override void Flush()
            {
                base.Flush();
                onCommit(ToArray());
            }

            protected override void Dispose(bool disposing)
            {
                if (disposing && !_committed)
                {
                    onCommit(ToArray());
                    _committed = true;
                }

                base.Dispose(disposing);
            }
        }
    }

    private sealed class FakeVolumeBackend : IVolumeNativeBackend
    {
        public Dictionary<string, string> MountPointOverrides { get; } = new(WindowsPathNormalizer.PathComparer);

        public Dictionary<string, uint> DriveTypes { get; } = new(WindowsPathNormalizer.PathComparer);

        public List<string> LogicalRoots { get; } = [];

        public bool TryGetVolumePathName(string path, out string volumeRoot)
        {
            if (MountPointOverrides.TryGetValue(path, out var overridden))
            {
                volumeRoot = overridden;
                return true;
            }

            if (WindowsPathNormalizer.TryParse(path, out var parsed, out _))
            {
                volumeRoot = parsed.Root;
                return true;
            }

            volumeRoot = string.Empty;
            return false;
        }

        public uint GetDriveType(string rootPath) =>
            DriveTypes.TryGetValue(rootPath, out var dt) ? dt : Win32Constants.DRIVE_NO_ROOT_DIR;

        public NativeVolumeMetadata? GetVolumeMetadata(string rootPath) =>
            new("NTFS", 100_000_000L, 500_000_000L, rootPath.StartsWith("C:", StringComparison.OrdinalIgnoreCase));

        public IReadOnlyList<string> ListLogicalDriveRoots() => LogicalRoots.ToArray();
    }
}
