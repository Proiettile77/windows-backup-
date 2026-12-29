using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Platform.Windows.Native;

/// <summary>
/// Internal native-OS seam interfaces for Milestone 4 Windows platform adapters.
/// Strictly placed in <c>WinShift.Core.Platform.Windows.Native</c> (never <c>WinShift.Core.Abstractions.*</c>)
/// to preserve frozen M1 reflection contract tests while enabling host-safe cross-platform unit testing.
/// </summary>
internal interface IEnvironmentNativeBackend
{
    string MachineName { get; }

    string OsVersion { get; }

    string CurrentUserName { get; }

    string CurrentUserSid { get; }

    string? GetEnvironmentVariable(string name);

    string GetFolderPath(Environment.SpecialFolder folder);
}

internal interface IPrivilegeNativeBackend
{
    bool IsProcessElevated();

    bool HasTokenPrivilege(string privilegeName);

    (bool Succeeded, int LastError) TryEnableTokenPrivilege(string privilegeName);
}

internal interface IProcessNativeBackend
{
    Task<ProcessResult> ExecuteAsync(ProcessRequest validatedRequest, CancellationToken cancellationToken);
}

internal interface IFileSystemNativeBackend
{
    bool FileExists(string canonicalPath);

    bool DirectoryExists(string canonicalPath);

    FileEntryInfo? GetEntryInfo(string canonicalPath);

    IReadOnlyList<string> EnumerateFiles(string canonicalDir, string searchPattern, bool recursive);

    IReadOnlyList<string> EnumerateDirectories(string canonicalDir, string searchPattern, bool recursive);

    Stream OpenRead(string canonicalPath);

    Stream OpenWrite(string canonicalPath, bool overwrite);

    void CreateDirectory(string canonicalPath);

    void CopyFile(string sourceCanonical, string destinationCanonical, bool overwrite);

    void MoveFile(string sourceCanonical, string destinationCanonical, bool overwrite);

    void DeleteFile(string canonicalPath);

    void DeleteDirectory(string canonicalPath, bool recursive);

    string? CaptureAclSddl(string canonicalPath);

    void RestoreAclSddl(string canonicalPath, string sddl);
}

internal sealed record NativeVolumeMetadata(
    string? FileSystemFormat,
    long FreeBytes,
    long TotalBytes,
    bool IsSsd);

internal interface IVolumeNativeBackend
{
    bool TryGetVolumePathName(string path, out string volumeRoot);

    uint GetDriveType(string rootPath);

    NativeVolumeMetadata? GetVolumeMetadata(string rootPath);

    IReadOnlyList<string> ListLogicalDriveRoots();
}

internal interface IRegistryNativeBackend
{
    bool KeyExists(nint rootKey, string subKey, uint wow64Flags);

    void CreateKey(nint rootKey, string subKey, uint wow64Flags);

    bool TryGetRawValue(
        nint rootKey,
        string subKey,
        string valueName,
        uint wow64Flags,
        out uint regType,
        out byte[] rawBytes);

    void SetRawValue(
        nint rootKey,
        string subKey,
        string valueName,
        uint regType,
        ReadOnlySpan<byte> rawBytes,
        uint wow64Flags);

    bool DeleteValue(nint rootKey, string subKey, string valueName, uint wow64Flags);

    bool DeleteSubKeyTree(nint rootKey, string subKey, uint wow64Flags);

    IReadOnlyList<string> EnumerateSubKeys(nint rootKey, string subKey, uint wow64Flags);

    IReadOnlyList<(string Name, uint RegType, byte[] RawBytes)> EnumerateRawValues(
        nint rootKey,
        string subKey,
        uint wow64Flags);

    void SaveKeyEx(nint rootKey, string subKey, string destinationFilePath);

    void RestoreKey(nint rootKey, string subKey, string sourceFilePath);
}

internal interface IRegistryHiveNativeBackend
{
    int LoadKey(nint rootKey, string mountKeyName, string hiveFilePath);

    int FlushKey(nint rootKey, string mountKeyName);

    int UnloadKey(nint rootKey, string mountKeyName);

    void CollectAndWaitForFinalizers();

    void SleepRetryDelay(int milliseconds);
}

internal sealed record NativeUserProfileRecord(
    string Sid,
    string ProfilePath,
    bool IsLoaded,
    bool IsSpecial,
    string? ResolvedAccountName = null);

internal interface IUserProfileNativeBackend
{
    string LookupLocalizedAdministratorsGroupName();

    uint CreateLocalUser(string username, ReadOnlySpan<char> password);

    uint AddUserToLocalGroup(string groupName, string username);

    uint DeleteLocalUser(string username);

    string? LookupSidForAccount(string username);

    IReadOnlyList<NativeUserProfileRecord> EnumerateProfiles();

    bool DeleteProfile(string sid, string? profilePath);

    bool IsUserInLocalGroup(string groupName, string username);

    void StopProcessesAndWait(IReadOnlyList<string> processNames, TimeSpan timeout);

    bool AreAnyProcessesRunning(IReadOnlyList<string> processNames);
}

internal sealed record NativeCredentialRecord(
    string TargetName,
    uint Type,
    string? UserName);

internal sealed record NativeBluetoothDeviceRecord(
    ulong Address,
    string Name);

internal interface ISystemStateNativeBackend
{
    IReadOnlyList<ServiceStateInfo> ListServices();

    ServiceStateInfo? GetService(string serviceName);

    void SetServiceStartupType(string serviceName, ServiceStartupType startupType);

    void StopService(string serviceName);

    void StartService(string serviceName);

    void DeleteService(string serviceName);

    int StopProcessesByName(IReadOnlyList<string> processNames);

    IReadOnlyList<NativeCredentialRecord> EnumerateCredentials();

    int DeleteAllCredentialsAndVaultItems();

    IReadOnlyList<NativeBluetoothDeviceRecord> EnumerateBluetoothDevices();

    bool RemoveBluetoothDevice(ulong address);

    IReadOnlyList<EventLogChannelInfo> ListEventLogs();

    (bool Cleared, bool AccessDenied, string? Warning) ClearEventLogChannel(string channelName);
}

internal interface IVssNativeBackend
{
    (bool Succeeded, uint Status, long SequenceNumber) SetRestorePoint(
        uint eventType,
        uint restorePointType,
        long sequenceNumber,
        string description);
}

