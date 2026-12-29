using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Management;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Platform.Windows.Native;

/// <summary>
/// Thin, leak-safe Windows 10/11 live native backends backing the M4 platform adapters.
/// Every class is annotated with <see cref="SupportedOSPlatformAttribute"/> and only instantiated
/// inside explicit <see cref="OperatingSystem.IsWindows"/> guards. All pure parsing, validation,
/// error mapping, and policy logic lives in OS-neutral adapter/codec/validator classes.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class LiveWindowsEnvironmentBackend : IEnvironmentNativeBackend
{
    public string MachineName => Environment.MachineName;

    public string OsVersion => Environment.OSVersion.VersionString;

    public string CurrentUserName => Environment.UserName;

    public string CurrentUserSid
    {
        get
        {
            using var identity = WindowsIdentity.GetCurrent();
            return identity.User?.Value ?? string.Empty;
        }
    }

    public string? GetEnvironmentVariable(string name) => Environment.GetEnvironmentVariable(name);

    public string GetFolderPath(Environment.SpecialFolder folder) => Environment.GetFolderPath(folder);
}

[SupportedOSPlatform("windows")]
internal sealed unsafe class LiveWindowsPrivilegeBackend : IPrivilegeNativeBackend
{
    public bool IsProcessElevated() =>
        WithProcessToken(Win32Constants.TOKEN_QUERY, static token =>
        {
            TOKEN_ELEVATION elevation = default;
            return NativeMethods.GetTokenInformation(token, Win32Constants.TokenElevation, &elevation, (uint)sizeof(TOKEN_ELEVATION), out _)
                && elevation.TokenIsElevated != 0;
        }, static _ => false);

    public bool HasTokenPrivilege(string privilegeName)
    {
        if (!NativeMethods.LookupPrivilegeValueW(null, privilegeName, out var targetLuid))
        {
            return false;
        }

        return WithProcessToken(Win32Constants.TOKEN_QUERY, token =>
        {
            _ = NativeMethods.GetTokenInformation(token, Win32Constants.TokenPrivileges, null, 0, out var requiredBytes);
            if (requiredBytes < sizeof(uint))
            {
                return false;
            }

            var buffer = new byte[requiredBytes];
            fixed (byte* ptr = buffer)
            {
                if (!NativeMethods.GetTokenInformation(token, Win32Constants.TokenPrivileges, ptr, requiredBytes, out _))
                {
                    return false;
                }

                var count = *(uint*)ptr;
                var entries = (LUID_AND_ATTRIBUTES*)(ptr + sizeof(uint));
                for (uint i = 0; i < count; i++)
                {
                    if (entries[i].Luid.LowPart == targetLuid.LowPart && entries[i].Luid.HighPart == targetLuid.HighPart)
                    {
                        return true;
                    }
                }
            }

            return false;
        }, static _ => false);
    }

    public (bool Succeeded, int LastError) TryEnableTokenPrivilege(string privilegeName)
    {
        if (!NativeMethods.LookupPrivilegeValueW(null, privilegeName, out var luid))
        {
            return (false, Marshal.GetLastPInvokeError());
        }

        return WithProcessToken(Win32Constants.TOKEN_ADJUST_PRIVILEGES | Win32Constants.TOKEN_QUERY, token =>
        {
            var tp = new TOKEN_PRIVILEGES
            {
                PrivilegeCount = 1,
                Privileges = new LUID_AND_ATTRIBUTES { Luid = luid, Attributes = Win32Constants.SE_PRIVILEGE_ENABLED }
            };

            var adjusted = NativeMethods.AdjustTokenPrivileges(token, false, ref tp, (uint)sizeof(TOKEN_PRIVILEGES), nint.Zero, nint.Zero);
            var lastError = Marshal.GetLastPInvokeError();
            return (adjusted && lastError == Win32Constants.ERROR_SUCCESS, lastError);
        }, static openErr => (false, openErr));
    }

    private static T WithProcessToken<T>(uint desiredAccess, Func<nint, T> action, Func<int, T> onOpenFailed)
    {
        if (!NativeMethods.OpenProcessToken(NativeMethods.GetCurrentProcess(), desiredAccess, out var tokenHandle))
        {
            return onOpenFailed(Marshal.GetLastPInvokeError());
        }

        try
        {
            return action(tokenHandle);
        }
        finally
        {
            _ = NativeMethods.CloseHandle(tokenHandle);
        }
    }
}

[SupportedOSPlatform("windows")]
internal sealed class LiveWindowsProcessBackend : IProcessNativeBackend
{
    public async Task<ProcessResult> ExecuteAsync(ProcessRequest validatedRequest, CancellationToken cancellationToken)
    {
        using var process = new Process { StartInfo = WindowsProcessRunner.BuildProcessStartInfo(validatedRequest) };
        if (!process.Start())
        {
            throw new InvalidOperationException($"Failed to start process '{validatedRequest.FileName}'.");
        }

        var stdoutTask = process.StandardOutput.ReadToEndAsync(CancellationToken.None);
        var stderrTask = process.StandardError.ReadToEndAsync(CancellationToken.None);
        using var timeoutCts = validatedRequest.Timeout.HasValue ? new CancellationTokenSource(validatedRequest.Timeout.Value) : null;
        using var linkedCts = timeoutCts is not null ? CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token) : null;

        var timedOut = false;
        try
        {
            await process.WaitForExitAsync(linkedCts?.Token ?? cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (timeoutCts is not null && timeoutCts.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            timedOut = true;
            TryKillTree(process);
        }
        catch (OperationCanceledException)
        {
            TryKillTree(process);
            throw;
        }

        return new ProcessResult(timedOut ? -1 : process.ExitCode, await stdoutTask.ConfigureAwait(false), await stderrTask.ConfigureAwait(false), timedOut);
    }

    internal static int StopMatchingProcesses(IReadOnlyList<string> processNames, int waitTimeoutMs)
    {
        var stopped = 0;
        foreach (var name in processNames)
        {
            foreach (var proc in Process.GetProcessesByName(name))
            {
                using (proc)
                {
                    try
                    {
                        if (!proc.HasExited)
                        {
                            proc.Kill(entireProcessTree: true);
                            _ = proc.WaitForExit(waitTimeoutMs);
                            stopped++;
                        }
                    }
                    catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
                    {
                    }
                }
            }
        }

        return stopped;
    }

    private static void TryKillTree(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch (InvalidOperationException)
        {
        }
    }
}

[SupportedOSPlatform("windows")]
internal sealed class LiveWindowsFileSystemBackend : IFileSystemNativeBackend
{
    public bool FileExists(string canonicalPath) => File.Exists(canonicalPath);

    public bool DirectoryExists(string canonicalPath) => Directory.Exists(canonicalPath);

    public FileEntryInfo? GetEntryInfo(string canonicalPath)
    {
        var attrs = NativeMethods.GetFileAttributesW(canonicalPath);
        if (attrs == Win32Constants.INVALID_FILE_ATTRIBUTES)
        {
            return null;
        }

        var isDir = (attrs & Win32Constants.FILE_ATTRIBUTE_DIRECTORY) != 0;
        var isReparse = (attrs & Win32Constants.FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        FileSystemInfo info = isDir ? new DirectoryInfo(canonicalPath) : new FileInfo(canonicalPath);
        return new FileEntryInfo(canonicalPath, isDir, isDir ? 0L : ((FileInfo)info).Length, new DateTimeOffset(info.LastWriteTimeUtc, TimeSpan.Zero), isReparse, info.LinkTarget);
    }

    public IReadOnlyList<string> EnumerateFiles(string canonicalDir, string searchPattern, bool recursive) =>
        Directory.EnumerateFiles(canonicalDir, searchPattern, CreateEnumOptions(recursive)).ToArray();

    public IReadOnlyList<string> EnumerateDirectories(string canonicalDir, string searchPattern, bool recursive) =>
        Directory.EnumerateDirectories(canonicalDir, searchPattern, CreateEnumOptions(recursive)).ToArray();

    public Stream OpenRead(string canonicalPath) => new FileStream(canonicalPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);

    public Stream OpenWrite(string canonicalPath, bool overwrite) => new FileStream(canonicalPath, overwrite ? FileMode.Create : FileMode.CreateNew, FileAccess.Write, FileShare.None);

    public void CreateDirectory(string canonicalPath) => Directory.CreateDirectory(canonicalPath);

    public void CopyFile(string sourceCanonical, string destinationCanonical, bool overwrite) => File.Copy(sourceCanonical, destinationCanonical, overwrite);

    public void MoveFile(string sourceCanonical, string destinationCanonical, bool overwrite) => File.Move(sourceCanonical, destinationCanonical, overwrite);

    public void DeleteFile(string canonicalPath)
    {
        var attrs = File.GetAttributes(canonicalPath);
        if ((attrs & FileAttributes.ReadOnly) != 0 && (attrs & FileAttributes.ReparsePoint) == 0)
        {
            File.SetAttributes(canonicalPath, attrs & ~FileAttributes.ReadOnly);
        }

        File.Delete(canonicalPath);
    }

    public void DeleteDirectory(string canonicalPath, bool recursive) => Directory.Delete(canonicalPath, recursive);

    public string? CaptureAclSddl(string canonicalPath)
    {
        const AccessControlSections sections = AccessControlSections.Access | AccessControlSections.Owner | AccessControlSections.Group;
        return Directory.Exists(canonicalPath)
            ? new DirectoryInfo(canonicalPath).GetAccessControl(sections).GetSecurityDescriptorSddlForm(sections)
            : File.Exists(canonicalPath)
                ? new FileInfo(canonicalPath).GetAccessControl(sections).GetSecurityDescriptorSddlForm(sections)
                : null;
    }

    public void RestoreAclSddl(string canonicalPath, string sddl)
    {
        if (Directory.Exists(canonicalPath))
        {
            var security = new DirectorySecurity();
            security.SetSecurityDescriptorSddlForm(sddl, AccessControlSections.Access);
            new DirectoryInfo(canonicalPath).SetAccessControl(security);
            return;
        }

        var fileSecurity = new FileSecurity();
        fileSecurity.SetSecurityDescriptorSddlForm(sddl, AccessControlSections.Access);
        new FileInfo(canonicalPath).SetAccessControl(fileSecurity);
    }

    private static System.IO.EnumerationOptions CreateEnumOptions(bool recursive) =>
        new() { RecurseSubdirectories = recursive, AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = true };
}

[SupportedOSPlatform("windows")]
internal sealed unsafe class LiveWindowsVolumeBackend : IVolumeNativeBackend
{
    public bool TryGetVolumePathName(string path, out string volumeRoot)
    {
        Span<char> buffer = stackalloc char[1024];
        fixed (char* ptr = buffer)
        {
            if (NativeMethods.GetVolumePathNameW(path, ptr, (uint)buffer.Length))
            {
                volumeRoot = new string(ptr);
                return !string.IsNullOrEmpty(volumeRoot);
            }
        }

        volumeRoot = string.Empty;
        return false;
    }

    public uint GetDriveType(string rootPath) => NativeMethods.GetDriveTypeW(rootPath);

    public NativeVolumeMetadata? GetVolumeMetadata(string rootPath)
    {
        string? fsFormat = null;
        Span<char> volName = stackalloc char[261];
        Span<char> fsName = stackalloc char[261];
        fixed (char* volPtr = volName)
        fixed (char* fsPtr = fsName)
        {
            if (NativeMethods.GetVolumeInformationW(rootPath, volPtr, (uint)volName.Length, out _, out _, out _, fsPtr, (uint)fsName.Length))
            {
                fsFormat = new string(fsPtr);
            }
        }

        var hasSpace = NativeMethods.GetDiskFreeSpaceExW(rootPath, out var freeAvail, out var total, out _);
        var freeBytes = hasSpace ? (long)Math.Min(freeAvail, (ulong)long.MaxValue) : 0L;
        var totalBytes = hasSpace ? (long)Math.Min(total, (ulong)long.MaxValue) : 0L;
        var isSsd = rootPath.Length >= 2 && char.IsAsciiLetter(rootPath[0]) && rootPath[1] == ':'
            && TryDetectSsdViaWmi(char.ToUpperInvariant(rootPath[0]));
        return new NativeVolumeMetadata(fsFormat, freeBytes, totalBytes, isSsd);
    }

    public IReadOnlyList<string> ListLogicalDriveRoots() => DriveInfo.GetDrives().Select(static d => d.Name).ToArray();

    private static bool TryDetectSsdViaWmi(char driveLetter)
    {
        try
        {
            using var parts = new ManagementObjectSearcher(@"root\Microsoft\Windows\Storage", $"SELECT DiskNumber FROM MSFT_Partition WHERE DriveLetter = '{driveLetter}'").Get();
            foreach (var part in parts)
            {
                using (part)
                {
                    if (part["DiskNumber"] is null)
                    {
                        continue;
                    }

                    var diskNum = Convert.ToUInt32(part["DiskNumber"], CultureInfo.InvariantCulture);
                    using var disks = new ManagementObjectSearcher(@"root\Microsoft\Windows\Storage", $"SELECT MediaType FROM MSFT_PhysicalDisk WHERE DeviceId = '{diskNum}'").Get();
                    foreach (var disk in disks)
                    {
                        using (disk)
                        {
                            if (disk["MediaType"] is not null && Convert.ToUInt16(disk["MediaType"], CultureInfo.InvariantCulture) == 4)
                            {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        catch (ManagementException)
        {
        }

        return false;
    }
}

[SupportedOSPlatform("windows")]
internal sealed unsafe class LiveWindowsRegistryBackend : IRegistryNativeBackend
{
    public bool KeyExists(nint rootKey, string subKey, uint wow64Flags) =>
        WithOpenedKey(rootKey, subKey, Win32Constants.KEY_READ | wow64Flags, static _ => true, fallback: false);

    public void CreateKey(nint rootKey, string subKey, uint wow64Flags)
    {
        if (!string.IsNullOrEmpty(subKey))
        {
            WithCreatedKey(rootKey, subKey, Win32Constants.KEY_WRITE | wow64Flags, static _ => 0);
        }
    }

    public bool TryGetRawValue(nint rootKey, string subKey, string valueName, uint wow64Flags, out uint regType, out byte[] rawBytes)
    {
        uint foundType = 0;
        byte[] foundBytes = [];
        var ok = WithOpenedKey(rootKey, subKey, Win32Constants.KEY_QUERY_VALUE | wow64Flags, handle =>
        {
            uint size = 0;
            var err = NativeMethods.RegQueryValueExW(handle, valueName, nint.Zero, out foundType, null, ref size);
            if (err is Win32Constants.ERROR_FILE_NOT_FOUND or Win32Constants.ERROR_PATH_NOT_FOUND)
            {
                return false;
            }

            if (err is not Win32Constants.ERROR_SUCCESS and not Win32Constants.ERROR_MORE_DATA)
            {
                throw RegistryValueBinaryCodec.CreateRegistryException(err, $"RegQueryValueExW({subKey}\\{valueName})");
            }

            foundBytes = size > 0 ? new byte[size] : [];
            fixed (byte* ptr = foundBytes)
            {
                err = NativeMethods.RegQueryValueExW(handle, valueName, nint.Zero, out foundType, ptr, ref size);
                if (err != Win32Constants.ERROR_SUCCESS)
                {
                    throw RegistryValueBinaryCodec.CreateRegistryException(err, $"RegQueryValueExW({subKey}\\{valueName})");
                }
            }

            return true;
        }, fallback: false);

        regType = foundType;
        rawBytes = foundBytes;
        return ok;
    }

    public void SetRawValue(nint rootKey, string subKey, string valueName, uint regType, ReadOnlySpan<byte> rawBytes, uint wow64Flags)
    {
        var copy = rawBytes.ToArray();
        WithCreatedKey(rootKey, subKey, Win32Constants.KEY_SET_VALUE | wow64Flags, handle =>
        {
            fixed (byte* ptr = copy)
            {
                var err = NativeMethods.RegSetValueExW(handle, valueName, 0, regType, ptr, (uint)copy.Length);
                if (err != Win32Constants.ERROR_SUCCESS)
                {
                    throw RegistryValueBinaryCodec.CreateRegistryException(err, $"RegSetValueExW({subKey}\\{valueName})");
                }
            }

            return 0;
        });
    }

    public bool DeleteValue(nint rootKey, string subKey, string valueName, uint wow64Flags) =>
        WithOpenedKey(rootKey, subKey, Win32Constants.KEY_SET_VALUE | wow64Flags, handle =>
        {
            var err = NativeMethods.RegDeleteValueW(handle, valueName);
            return err == Win32Constants.ERROR_SUCCESS || (err is Win32Constants.ERROR_FILE_NOT_FOUND or Win32Constants.ERROR_PATH_NOT_FOUND ? false : throw RegistryValueBinaryCodec.CreateRegistryException(err, $"RegDeleteValueW({subKey}\\{valueName})"));
        }, fallback: false);

    public bool DeleteSubKeyTree(nint rootKey, string subKey, uint wow64Flags)
    {
        var (parentSubKey, leafName) = WindowsInputValidators.SplitRegistryParentAndLeaf(subKey);
        return WithOpenedKey(rootKey, parentSubKey ?? string.Empty, Win32Constants.KEY_ALL_ACCESS | wow64Flags, parentHandle =>
        {
            var err = NativeMethods.RegDeleteTreeW(parentHandle, leafName);
            return err == Win32Constants.ERROR_SUCCESS || (err is Win32Constants.ERROR_FILE_NOT_FOUND or Win32Constants.ERROR_PATH_NOT_FOUND ? false : throw RegistryValueBinaryCodec.CreateRegistryException(err, $"RegDeleteTreeW({subKey})"));
        }, fallback: false);
    }

    public IReadOnlyList<string> EnumerateSubKeys(nint rootKey, string subKey, uint wow64Flags) =>
        WithOpenedKey<IReadOnlyList<string>>(rootKey, subKey, Win32Constants.KEY_ENUMERATE_SUB_KEYS | wow64Flags, handle =>
        {
            var results = new List<string>();
            var buffer = new char[260];
            for (uint index = 0; ; index++)
            {
                var nameLen = (uint)buffer.Length;
                int err;
                fixed (char* ptr = buffer)
                {
                    err = NativeMethods.RegEnumKeyExW(handle, index, ptr, ref nameLen, nint.Zero, nint.Zero, nint.Zero, nint.Zero);
                }

                if (err != Win32Constants.ERROR_SUCCESS)
                {
                    break;
                }

                results.Add(new string(buffer, 0, (int)nameLen));
            }

            return results;
        }, fallback: []);

    public IReadOnlyList<(string Name, uint RegType, byte[] RawBytes)> EnumerateRawValues(nint rootKey, string subKey, uint wow64Flags) =>
        WithOpenedKey<IReadOnlyList<(string, uint, byte[])>>(rootKey, subKey, Win32Constants.KEY_QUERY_VALUE | wow64Flags, handle =>
        {
            var results = new List<(string, uint, byte[])>();
            var nameBuffer = new char[16384];
            for (uint index = 0; ; index++)
            {
                var nameLen = (uint)nameBuffer.Length;
                uint dataLen = 0;
                uint type;
                int err;
                fixed (char* namePtr = nameBuffer)
                {
                    err = NativeMethods.RegEnumValueW(handle, index, namePtr, ref nameLen, nint.Zero, out type, null, ref dataLen);
                }

                if (err != Win32Constants.ERROR_SUCCESS && err != Win32Constants.ERROR_MORE_DATA)
                {
                    break;
                }

                var data = dataLen > 0 ? new byte[dataLen] : [];
                nameLen = (uint)nameBuffer.Length;
                fixed (char* namePtr = nameBuffer)
                fixed (byte* dataPtr = data)
                {
                    err = NativeMethods.RegEnumValueW(handle, index, namePtr, ref nameLen, nint.Zero, out type, dataPtr, ref dataLen);
                }

                if (err == Win32Constants.ERROR_SUCCESS)
                {
                    results.Add((new string(nameBuffer, 0, (int)nameLen), type, data));
                }
            }

            return results;
        }, fallback: []);

    public void SaveKeyEx(nint rootKey, string subKey, string destinationFilePath)
    {
        var err = NativeMethods.RegOpenKeyExW(rootKey, string.IsNullOrEmpty(subKey) ? null : subKey, 0, Win32Constants.KEY_READ, out var handle);
        if (err != Win32Constants.ERROR_SUCCESS)
        {
            throw RegistryValueBinaryCodec.CreateRegistryException(err, $"RegOpenKeyExW({subKey})");
        }

        try
        {
            err = NativeMethods.RegSaveKeyExW(handle, destinationFilePath, nint.Zero, Win32Constants.REG_LATEST_FORMAT);
            if (err != Win32Constants.ERROR_SUCCESS)
            {
                throw RegistryValueBinaryCodec.CreateRegistryException(err, $"RegSaveKeyExW({subKey})");
            }
        }
        finally
        {
            _ = NativeMethods.RegCloseKey(handle);
        }
    }

    public void RestoreKey(nint rootKey, string subKey, string sourceFilePath) =>
        WithCreatedKey(rootKey, subKey, Win32Constants.KEY_WRITE, handle =>
        {
            var err = NativeMethods.RegRestoreKeyW(handle, sourceFilePath, Win32Constants.REG_FORCE_RESTORE | Win32Constants.REG_NO_LAZY_FLUSH);
            return err == Win32Constants.ERROR_SUCCESS ? 0 : throw RegistryValueBinaryCodec.CreateRegistryException(err, $"RegRestoreKeyW({subKey})");
        });

    private static T WithOpenedKey<T>(nint rootKey, string subKey, uint access, Func<nint, T> action, T fallback)
    {
        var err = NativeMethods.RegOpenKeyExW(rootKey, string.IsNullOrEmpty(subKey) ? null : subKey, 0, access, out var handle);
        if (err != Win32Constants.ERROR_SUCCESS)
        {
            return fallback;
        }

        try
        {
            return action(handle);
        }
        finally
        {
            _ = NativeMethods.RegCloseKey(handle);
        }
    }

    private static T WithCreatedKey<T>(nint rootKey, string subKey, uint access, Func<nint, T> action)
    {
        var err = string.IsNullOrEmpty(subKey)
            ? NativeMethods.RegOpenKeyExW(rootKey, null, 0, access, out var handle)
            : NativeMethods.RegCreateKeyExW(rootKey, subKey, 0, null, 0, access, nint.Zero, out handle, out _);
        if (err != Win32Constants.ERROR_SUCCESS)
        {
            throw RegistryValueBinaryCodec.CreateRegistryException(err, $"RegCreateKeyExW({subKey})");
        }

        try
        {
            return action(handle);
        }
        finally
        {
            _ = NativeMethods.RegCloseKey(handle);
        }
    }
}

[SupportedOSPlatform("windows")]
internal sealed class LiveWindowsRegistryHiveBackend : IRegistryHiveNativeBackend
{
    public int LoadKey(nint rootKey, string mountKeyName, string hiveFilePath) => NativeMethods.RegLoadKeyW(rootKey, mountKeyName, hiveFilePath);

    public int FlushKey(nint rootKey, string mountKeyName)
    {
        var err = NativeMethods.RegOpenKeyExW(rootKey, mountKeyName, 0, Win32Constants.KEY_READ, out var handle);
        if (err != Win32Constants.ERROR_SUCCESS)
        {
            return err;
        }

        try
        {
            return NativeMethods.RegFlushKey(handle);
        }
        finally
        {
            _ = NativeMethods.RegCloseKey(handle);
        }
    }

    public int UnloadKey(nint rootKey, string mountKeyName) => NativeMethods.RegUnLoadKeyW(rootKey, mountKeyName);

    public void CollectAndWaitForFinalizers()
    {
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
    }

    public void SleepRetryDelay(int milliseconds) => Thread.Sleep(milliseconds);
}

[SupportedOSPlatform("windows")]
internal sealed unsafe class LiveWindowsUserProfileBackend : IUserProfileNativeBackend
{
    public string LookupLocalizedAdministratorsGroupName() =>
        TryLookupAccountNameBySid(Win32Constants.BuiltInAdministratorsSid)
        ?? throw new Win32Exception(Marshal.GetLastPInvokeError(), "LookupAccountSidW failed for S-1-5-32-544.");

    public uint CreateLocalUser(string username, ReadOnlySpan<char> password)
    {
        var pwdChars = new char[password.Length + 1];
        try
        {
            password.CopyTo(pwdChars);
            pwdChars[password.Length] = '\0';
            fixed (char* namePtr = username)
            fixed (char* pwdPtr = pwdChars)
            {
                var info = new USER_INFO_1 { usri1_name = namePtr, usri1_password = pwdPtr, usri1_priv = Win32Constants.USER_PRIV_USER, usri1_flags = Win32Constants.UF_SCRIPT | Win32Constants.UF_NORMAL_ACCOUNT };
                return NativeMethods.NetUserAdd(null, 1, ref info, out _);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(pwdChars.AsSpan()));
        }
    }

    public uint AddUserToLocalGroup(string groupName, string username)
    {
        fixed (char* userPtr = username)
        {
            var member = new LOCALGROUP_MEMBERS_INFO_3 { lgrmi3_domainandname = userPtr };
            return NativeMethods.NetLocalGroupAddMembers(null, groupName, 3, ref member, 1);
        }
    }

    public uint DeleteLocalUser(string username) => NativeMethods.NetUserDel(null, username);

    public string? LookupSidForAccount(string username)
    {
        uint sidSize = 68;
        uint domainLen = 256;
        Span<byte> sidBuf = stackalloc byte[(int)sidSize];
        Span<char> domainBuf = stackalloc char[(int)domainLen];
        fixed (byte* sidPtr = sidBuf)
        fixed (char* domainPtr = domainBuf)
        {
            if (!NativeMethods.LookupAccountNameW(null, username, sidPtr, ref sidSize, domainPtr, ref domainLen, out _)
                || !NativeMethods.ConvertSidToStringSidW((nint)sidPtr, out var strSidPtr))
            {
                return null;
            }

            try
            {
                return Marshal.PtrToStringUni(strSidPtr);
            }
            finally
            {
                _ = NativeMethods.LocalFree(strSidPtr);
            }
        }
    }

    public IReadOnlyList<NativeUserProfileRecord> EnumerateProfiles()
    {
        var list = new List<NativeUserProfileRecord>();
        try
        {
            using var results = new ManagementObjectSearcher("SELECT SID, LocalPath, Loaded, Special FROM Win32_UserProfile").Get();
            foreach (var obj in results)
            {
                using (obj)
                {
                    var sid = obj["SID"]?.ToString();
                    var localPath = obj["LocalPath"]?.ToString();
                    if (!string.IsNullOrWhiteSpace(sid) && !string.IsNullOrWhiteSpace(localPath))
                    {
                        list.Add(new NativeUserProfileRecord(sid, localPath, obj["Loaded"] is true, obj["Special"] is true, TryLookupAccountNameBySid(sid)));
                    }
                }
            }
        }
        catch (ManagementException)
        {
        }

        return list;
    }

    public bool DeleteProfile(string sid, string? profilePath)
    {
        if (WindowsInputValidators.IsSafeSidFormat(sid))
        {
            try
            {
                using var results = new ManagementObjectSearcher($"SELECT * FROM Win32_UserProfile WHERE SID = '{sid}'").Get();
                foreach (ManagementObject mo in results)
                {
                    using (mo)
                    {
                        _ = mo.InvokeMethod("Delete", null);
                        return true;
                    }
                }
            }
            catch (ManagementException)
            {
            }
        }

        return NativeMethods.DeleteProfileW(sid, profilePath, null);
    }

    public bool IsUserInLocalGroup(string groupName, string username)
    {
        try
        {
            var escapedGroup = groupName.Replace("'", "''", StringComparison.Ordinal);
            var escapedUser = username.Replace("'", "''", StringComparison.Ordinal);
            using var results = new ManagementObjectSearcher($"SELECT PartComponent FROM Win32_GroupUser WHERE GroupComponent = \"Win32_Group.Domain='{Environment.MachineName}',Name='{escapedGroup}'\"").Get();
            foreach (var obj in results)
            {
                using (obj)
                {
                    if ((obj["PartComponent"]?.ToString() ?? string.Empty).Contains($"Name=\"{escapedUser}\"", StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }
        }
        catch (ManagementException)
        {
        }

        return false;
    }

    public void StopProcessesAndWait(IReadOnlyList<string> processNames, TimeSpan timeout) =>
        _ = LiveWindowsProcessBackend.StopMatchingProcesses(processNames, (int)Math.Clamp(timeout.TotalMilliseconds, 100, int.MaxValue));

    public bool AreAnyProcessesRunning(IReadOnlyList<string> processNames)
    {
        foreach (var name in processNames)
        {
            foreach (var proc in Process.GetProcessesByName(name))
            {
                using (proc)
                {
                    try
                    {
                        if (!proc.HasExited)
                        {
                            return true;
                        }
                    }
                    catch (InvalidOperationException)
                    {
                    }
                }
            }
        }

        return false;
    }

    private static string? TryLookupAccountNameBySid(string sid)
    {
        if (!NativeMethods.ConvertStringSidToSidW(sid, out var sidPtr))
        {
            return null;
        }

        try
        {
            uint nameLen = 256;
            uint domainLen = 256;
            Span<char> nameBuf = stackalloc char[(int)nameLen];
            Span<char> domainBuf = stackalloc char[(int)domainLen];
            fixed (char* namePtr = nameBuf)
            fixed (char* domainPtr = domainBuf)
            {
                return NativeMethods.LookupAccountSidW(null, sidPtr, namePtr, ref nameLen, domainPtr, ref domainLen, out _)
                    ? new string(namePtr, 0, (int)nameLen)
                    : null;
            }
        }
        finally
        {
            _ = NativeMethods.LocalFree(sidPtr);
        }
    }
}

[SupportedOSPlatform("windows")]
internal sealed unsafe class LiveWindowsSystemStateBackend : ISystemStateNativeBackend
{
    public IReadOnlyList<ServiceStateInfo> ListServices() =>
        WithScm<IReadOnlyList<ServiceStateInfo>>(Win32Constants.SC_MANAGER_CONNECT | Win32Constants.SC_MANAGER_ENUMERATE_SERVICE, scm =>
        {
            uint resume = 0;
            _ = NativeMethods.EnumServicesStatusExW(scm, Win32Constants.SC_ENUM_PROCESS_INFO, Win32Constants.SERVICE_WIN32, Win32Constants.SERVICE_STATE_ALL, null, 0, out var needed, out _, ref resume, nint.Zero);
            if (needed == 0)
            {
                return [];
            }

            var buf = new byte[needed];
            var list = new List<ServiceStateInfo>();
            fixed (byte* ptr = buf)
            {
                resume = 0;
                if (!NativeMethods.EnumServicesStatusExW(scm, Win32Constants.SC_ENUM_PROCESS_INFO, Win32Constants.SERVICE_WIN32, Win32Constants.SERVICE_STATE_ALL, ptr, needed, out _, out var count, ref resume, nint.Zero))
                {
                    throw new Win32Exception(Marshal.GetLastPInvokeError(), "EnumServicesStatusExW failed.");
                }

                var entries = (ENUM_SERVICE_STATUS_PROCESSW*)ptr;
                for (uint i = 0; i < count; i++)
                {
                    var svcName = Marshal.PtrToStringUni((nint)entries[i].lpServiceName) ?? string.Empty;
                    var displayName = Marshal.PtrToStringUni((nint)entries[i].lpDisplayName) ?? svcName;
                    var running = entries[i].ServiceStatusProcess.dwCurrentState == Win32Constants.SERVICE_RUNNING;
                    var startup = QueryServiceStartupType(scm, svcName);
                    list.Add(new ServiceStateInfo(svcName, displayName, startup, running, IsProtected: false));
                }
            }

            return list;
        });

    public ServiceStateInfo? GetService(string serviceName) =>
        WithScm<ServiceStateInfo?>(Win32Constants.SC_MANAGER_CONNECT, scm =>
        {
            var svc = NativeMethods.OpenServiceW(scm, serviceName, Win32Constants.SERVICE_QUERY_CONFIG | Win32Constants.SERVICE_QUERY_STATUS);
            if (svc == nint.Zero)
            {
                var err = Marshal.GetLastPInvokeError();
                return err == Win32Constants.ERROR_SERVICE_DOES_NOT_EXIST ? null : throw new Win32Exception(err, $"OpenServiceW({serviceName}) failed.");
            }

            try
            {
                SERVICE_STATUS_PROCESS status = default;
                var running = NativeMethods.QueryServiceStatusEx(svc, Win32Constants.SC_STATUS_PROCESS_INFO, (byte*)&status, (uint)sizeof(SERVICE_STATUS_PROCESS), out _)
                    && status.dwCurrentState == Win32Constants.SERVICE_RUNNING;
                var (displayName, startup) = ReadServiceConfig(svc, serviceName);
                return new ServiceStateInfo(serviceName, displayName, startup, running, IsProtected: false);
            }
            finally
            {
                _ = NativeMethods.CloseServiceHandle(svc);
            }
        });

    public void SetServiceStartupType(string serviceName, ServiceStartupType startupType) =>
        WithServiceHandle(serviceName, Win32Constants.SERVICE_CHANGE_CONFIG, svc =>
        {
            var win32StartType = WindowsSystemStateProvider.MapStartupTypeToWin32(startupType);
            if (!NativeMethods.ChangeServiceConfigW(svc, Win32Constants.SERVICE_NO_CHANGE, win32StartType, Win32Constants.SERVICE_NO_CHANGE, null, null, nint.Zero, null, null, null, null))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), $"ChangeServiceConfigW({serviceName}) failed.");
            }

            if (startupType is ServiceStartupType.Automatic or ServiceStartupType.AutomaticDelayed)
            {
                var delayed = new SERVICE_DELAYED_AUTO_START_INFO { fDelayedAutostart = startupType == ServiceStartupType.AutomaticDelayed ? 1 : 0 };
                if (!NativeMethods.ChangeServiceConfig2W(svc, Win32Constants.SERVICE_CONFIG_DELAYED_AUTO_START_INFO, &delayed))
                {
                    throw new Win32Exception(Marshal.GetLastPInvokeError(), $"ChangeServiceConfig2W({serviceName}) failed.");
                }
            }
        });

    public void StopService(string serviceName) =>
        WithServiceHandle(serviceName, Win32Constants.SERVICE_STOP | Win32Constants.SERVICE_QUERY_STATUS, svc =>
        {
            if (!NativeMethods.ControlService(svc, Win32Constants.SERVICE_CONTROL_STOP, out _)
                && Marshal.GetLastPInvokeError() is var err && err != Win32Constants.ERROR_SERVICE_NOT_ACTIVE)
            {
                throw new Win32Exception(err, $"ControlService(STOP, {serviceName}) failed.");
            }
        });

    public void StartService(string serviceName) =>
        WithServiceHandle(serviceName, Win32Constants.SERVICE_START, svc =>
        {
            if (!NativeMethods.StartServiceW(svc, 0, nint.Zero)
                && Marshal.GetLastPInvokeError() is var err && err != Win32Constants.ERROR_SERVICE_ALREADY_RUNNING)
            {
                throw new Win32Exception(err, $"StartServiceW({serviceName}) failed.");
            }
        });

    public void DeleteService(string serviceName) =>
        WithServiceHandle(serviceName, Win32Constants.DELETE, svc =>
        {
            if (!NativeMethods.DeleteService(svc))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), $"DeleteService({serviceName}) failed.");
            }
        });

    public int StopProcessesByName(IReadOnlyList<string> processNames) =>
        LiveWindowsProcessBackend.StopMatchingProcesses(processNames, waitTimeoutMs: 10_000);

    public IReadOnlyList<NativeCredentialRecord> EnumerateCredentials()
    {
        if (!NativeMethods.CredEnumerateW(null, Win32Constants.CRED_ENUMERATE_ALL_CREDENTIALS, out var count, out var creds))
        {
            var err = Marshal.GetLastPInvokeError();
            return err == Win32Constants.ERROR_NOT_FOUND ? [] : throw new Win32Exception(err, "CredEnumerateW failed.");
        }

        try
        {
            var results = new List<NativeCredentialRecord>((int)count);
            for (uint i = 0; i < count; i++)
            {
                var c = creds[i];
                // SECURITY INVARIANT: c->CredentialBlob is NEVER read, copied, or logged.
                results.Add(new NativeCredentialRecord(Marshal.PtrToStringUni((nint)c->TargetName) ?? string.Empty, c->Type, c->UserName != null ? Marshal.PtrToStringUni((nint)c->UserName) : null));
            }

            return results;
        }
        finally
        {
            NativeMethods.CredFree(creds);
        }
    }

    public int DeleteAllCredentialsAndVaultItems()
    {
        var deleted = EnumerateCredentials().Count(static cred => NativeMethods.CredDeleteW(cred.TargetName, cred.Type, 0));
        if (NativeMethods.VaultEnumerateVaults(0, out var vaultCount, out var vaultGuids) != Win32Constants.ERROR_SUCCESS || vaultGuids == null)
        {
            return deleted;
        }

        try
        {
            for (uint i = 0; i < vaultCount; i++)
            {
                var guid = vaultGuids[i];
                if (NativeMethods.VaultOpenVault(ref guid, 0, out var vaultHandle) != Win32Constants.ERROR_SUCCESS)
                {
                    continue;
                }

                try
                {
                    if (NativeMethods.VaultEnumerateItems(vaultHandle, Win32Constants.VAULT_ENUMERATE_ALL_ITEMS, out var itemCount, out var itemsPtr) == Win32Constants.ERROR_SUCCESS && itemsPtr != nint.Zero)
                    {
                        try
                        {
                            var items = (VAULT_ITEM_WIN8*)itemsPtr;
                            for (uint j = 0; j < itemCount; j++)
                            {
                                var schemaId = items[j].SchemaId;
                                // SECURITY INVARIANT: items[j].Authenticator is NEVER read, copied, or logged.
                                if (NativeMethods.VaultRemoveItem(vaultHandle, ref schemaId, items[j].Resource, items[j].Identity, items[j].PackageSid, 0) == Win32Constants.ERROR_SUCCESS)
                                {
                                    deleted++;
                                }
                            }
                        }
                        finally
                        {
                            _ = NativeMethods.VaultFree((void*)itemsPtr);
                        }
                    }
                }
                finally
                {
                    _ = NativeMethods.VaultCloseVault(ref vaultHandle);
                }
            }
        }
        finally
        {
            _ = NativeMethods.VaultFree(vaultGuids);
        }

        return deleted;
    }

    public IReadOnlyList<NativeBluetoothDeviceRecord> EnumerateBluetoothDevices()
    {
        var search = Win32StructHelpers.CreateBluetoothSearchParams();
        var info = Win32StructHelpers.CreateBluetoothDeviceInfo();
        var handle = NativeMethods.BluetoothFindFirstDevice(ref search, ref info);
        if (handle == nint.Zero)
        {
            return [];
        }

        try
        {
            var results = new List<NativeBluetoothDeviceRecord>();
            do
            {
                var name = Win32StructHelpers.ReadBluetoothDeviceName(info);
                results.Add(new NativeBluetoothDeviceRecord(info.Address, string.IsNullOrWhiteSpace(name) ? info.Address.ToString("X12", CultureInfo.InvariantCulture) : name));
                info = Win32StructHelpers.CreateBluetoothDeviceInfo();
            }
            while (NativeMethods.BluetoothFindNextDevice(handle, ref info));
            return results;
        }
        finally
        {
            _ = NativeMethods.BluetoothFindDeviceClose(handle);
        }
    }

    public bool RemoveBluetoothDevice(ulong address) => NativeMethods.BluetoothRemoveDevice(ref address) == Win32Constants.ERROR_SUCCESS;

    public IReadOnlyList<EventLogChannelInfo> ListEventLogs()
    {
        var results = new List<EventLogChannelInfo>();
        foreach (var logName in EventLogSession.GlobalSession.GetLogNames())
        {
            try
            {
                using var cfg = new EventLogConfiguration(logName);
                var info = EventLogSession.GlobalSession.GetLogInformation(logName, PathType.LogName);
                var count = (int)Math.Min(info?.RecordCount ?? 0L, int.MaxValue);
                results.Add(new EventLogChannelInfo(logName, count, cfg.LogType is EventLogType.Analytical or EventLogType.Debug));
            }
            catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException)
            {
                results.Add(new EventLogChannelInfo(logName, 0, IsProtected: true));
            }
        }

        return results;
    }

    public (bool Cleared, bool AccessDenied, string? Warning) ClearEventLogChannel(string channelName)
    {
        try
        {
            EventLogSession.GlobalSession.ClearLog(channelName);
            return (true, false, null);
        }
        catch (UnauthorizedAccessException ex)
        {
            return (false, true, ex.Message);
        }
        catch (EventLogException ex)
        {
            return (false, false, ex.Message);
        }
    }

    private static T WithScm<T>(uint access, Func<nint, T> action)
    {
        var scm = NativeMethods.OpenSCManagerW(null, null, access);
        if (scm == nint.Zero)
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "OpenSCManagerW failed.");
        }

        try
        {
            return action(scm);
        }
        finally
        {
            _ = NativeMethods.CloseServiceHandle(scm);
        }
    }

    private static void WithServiceHandle(string serviceName, uint access, Action<nint> action) =>
        _ = WithScm(Win32Constants.SC_MANAGER_CONNECT, scm =>
        {
            var svc = NativeMethods.OpenServiceW(scm, serviceName, access);
            if (svc == nint.Zero)
            {
                var err = Marshal.GetLastPInvokeError();
                throw err == Win32Constants.ERROR_SERVICE_DOES_NOT_EXIST
                    ? new KeyNotFoundException($"Windows service '{serviceName}' not found.")
                    : new Win32Exception(err, $"OpenServiceW({serviceName}) failed.");
            }

            try
            {
                action(svc);
                return 0;
            }
            finally
            {
                _ = NativeMethods.CloseServiceHandle(svc);
            }
        });

    private static ServiceStartupType QueryServiceStartupType(nint scm, string serviceName)
    {
        var svc = NativeMethods.OpenServiceW(scm, serviceName, Win32Constants.SERVICE_QUERY_CONFIG);
        if (svc == nint.Zero)
        {
            return ServiceStartupType.Manual;
        }

        try
        {
            return ReadServiceConfig(svc, serviceName).StartupType;
        }
        finally
        {
            _ = NativeMethods.CloseServiceHandle(svc);
        }
    }

    private static (string DisplayName, ServiceStartupType StartupType) ReadServiceConfig(nint svc, string fallbackName)
    {
        _ = NativeMethods.QueryServiceConfigW(svc, null, 0, out var needed);
        if (needed == 0)
        {
            return (fallbackName, ServiceStartupType.Manual);
        }

        var buf = new byte[needed];
        fixed (byte* ptr = buf)
        {
            if (!NativeMethods.QueryServiceConfigW(svc, ptr, needed, out _))
            {
                return (fallbackName, ServiceStartupType.Manual);
            }

            var cfg = (QUERY_SERVICE_CONFIGW*)ptr;
            var displayName = cfg->lpDisplayName != null ? Marshal.PtrToStringUni((nint)cfg->lpDisplayName) ?? fallbackName : fallbackName;
            SERVICE_DELAYED_AUTO_START_INFO delayed = default;
            var isDelayed = NativeMethods.QueryServiceConfig2W(svc, Win32Constants.SERVICE_CONFIG_DELAYED_AUTO_START_INFO, (byte*)&delayed, (uint)sizeof(SERVICE_DELAYED_AUTO_START_INFO), out _)
                && delayed.fDelayedAutostart != 0;
            return (displayName, WindowsSystemStateProvider.MapWin32ToStartupType(cfg->dwStartType, isDelayed));
        }
    }
}

[SupportedOSPlatform("windows")]
internal sealed class LiveWindowsVssBackend : IVssNativeBackend
{
    public (bool Succeeded, uint Status, long SequenceNumber) SetRestorePoint(uint eventType, uint restorePointType, long sequenceNumber, string description)
    {
        var info = Win32StructHelpers.CreateRestorePointInfo(eventType, restorePointType, sequenceNumber, description);
        var ok = NativeMethods.SRSetRestorePointW(ref info, out var status);
        return (ok, status.nStatus, status.llSequenceNumber);
    }
}
