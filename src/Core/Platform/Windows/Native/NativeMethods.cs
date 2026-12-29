using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace WinShift.Core.Platform.Windows.Native;

/// <summary>
/// Source-generated .NET 8 <see cref="LibraryImportAttribute"/> Win32 P/Invoke declarations.
/// Every native entry point is restricted to System32 via <see cref="DefaultDllImportSearchPathsAttribute"/>.
/// </summary>
[SupportedOSPlatform("windows")]
internal static unsafe partial class NativeMethods
{
    // --- kernel32.dll ---

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("kernel32.dll")]
    internal static partial nint GetCurrentProcess();

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CloseHandle(nint hObject);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("kernel32.dll")]
    internal static partial nint LocalFree(nint hMem);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint GetDriveTypeW(string lpRootPathName);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetVolumePathNameW(
        string lpszFileName,
        char* lpszVolumePathName,
        uint cchBufferLength);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetVolumeInformationW(
        string lpRootPathName,
        char* lpVolumeNameBuffer,
        uint nVolumeNameSize,
        out uint lpVolumeSerialNumber,
        out uint lpMaximumComponentLength,
        out uint lpFileSystemFlags,
        char* lpFileSystemNameBuffer,
        uint nFileSystemNameSize);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetDiskFreeSpaceExW(
        string lpDirectoryName,
        out ulong lpFreeBytesAvailableToCaller,
        out ulong lpTotalNumberOfBytes,
        out ulong lpTotalNumberOfFreeBytes);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint GetFileAttributesW(string lpFileName);

    // --- advapi32.dll: Token, Privileges & SID ---

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool OpenProcessToken(
        nint processHandle,
        uint desiredAccess,
        out nint tokenHandle);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetTokenInformation(
        nint tokenHandle,
        int tokenInformationClass,
        void* tokenInformation,
        uint tokenInformationLength,
        out uint returnLength);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool LookupPrivilegeValueW(
        string? lpSystemName,
        string lpName,
        out LUID lpLuid);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool AdjustTokenPrivileges(
        nint tokenHandle,
        [MarshalAs(UnmanagedType.Bool)] bool disableAllPrivileges,
        ref TOKEN_PRIVILEGES newState,
        uint bufferLength,
        nint previousState,
        nint returnLength);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool ConvertStringSidToSidW(
        string stringSid,
        out nint sid);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool ConvertSidToStringSidW(
        nint sid,
        out nint stringSid);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool LookupAccountSidW(
        string? lpSystemName,
        nint sid,
        char* name,
        ref uint cchName,
        char* referencedDomainName,
        ref uint cchReferencedDomainName,
        out int peUse);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool LookupAccountNameW(
        string? lpSystemName,
        string lpAccountName,
        byte* sid,
        ref uint cbSid,
        char* referencedDomainName,
        ref uint cchReferencedDomainName,
        out int peUse);

    // --- advapi32.dll: Registry & Offline Hives ---

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial int RegOpenKeyExW(
        nint hKey,
        string? lpSubKey,
        uint ulOptions,
        uint samDesired,
        out nint phkResult);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial int RegCreateKeyExW(
        nint hKey,
        string lpSubKey,
        uint reserved,
        string? lpClass,
        uint dwOptions,
        uint samDesired,
        nint lpSecurityAttributes,
        out nint phkResult,
        out uint lpdwDisposition);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial int RegQueryValueExW(
        nint hKey,
        string? lpValueName,
        nint lpReserved,
        out uint lpType,
        byte* lpData,
        ref uint lpcbData);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial int RegSetValueExW(
        nint hKey,
        string? lpValueName,
        uint reserved,
        uint dwType,
        byte* lpData,
        uint cbData);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial int RegDeleteValueW(
        nint hKey,
        string? lpValueName);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial int RegDeleteTreeW(
        nint hKey,
        string? lpSubKey);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial int RegEnumKeyExW(
        nint hKey,
        uint dwIndex,
        char* lpName,
        ref uint lpcchName,
        nint lpReserved,
        nint lpClass,
        nint lpcchClass,
        nint lpftLastWriteTime);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial int RegEnumValueW(
        nint hKey,
        uint dwIndex,
        char* lpValueName,
        ref uint lpcchValueName,
        nint lpReserved,
        out uint lpType,
        byte* lpData,
        ref uint lpcbData);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll")]
    internal static partial int RegFlushKey(nint hKey);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll")]
    internal static partial int RegCloseKey(nint hKey);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial int RegLoadKeyW(
        nint hKey,
        string lpSubKey,
        string lpFile);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial int RegUnLoadKeyW(
        nint hKey,
        string lpSubKey);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial int RegSaveKeyExW(
        nint hKey,
        string lpFile,
        nint lpSecurityAttributes,
        uint flags);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial int RegRestoreKeyW(
        nint hKey,
        string lpFile,
        uint dwFlags);

    // --- advapi32.dll: Credential Manager ---

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CredEnumerateW(
        string? filter,
        uint flags,
        out uint count,
        out CREDENTIALW** credentials);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CredDeleteW(
        string targetName,
        uint type,
        uint flags);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll")]
    internal static partial void CredFree(void* buffer);

    // --- advapi32.dll: Service Control Manager ---

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    internal static partial nint OpenSCManagerW(
        string? lpMachineName,
        string? lpDatabaseName,
        uint dwDesiredAccess);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    internal static partial nint OpenServiceW(
        nint hSCManager,
        string lpServiceName,
        uint dwDesiredAccess);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool EnumServicesStatusExW(
        nint hSCManager,
        uint infoLevel,
        uint dwServiceType,
        uint dwServiceState,
        byte* lpServices,
        uint cbBufSize,
        out uint pcbBytesNeeded,
        out uint lpServicesReturned,
        ref uint lpResumeHandle,
        nint pszGroupName);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool QueryServiceStatusEx(
        nint hService,
        uint infoLevel,
        byte* lpBuffer,
        uint cbBufSize,
        out uint pcbBytesNeeded);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool QueryServiceConfigW(
        nint hService,
        byte* lpServiceConfig,
        uint cbBufSize,
        out uint pcbBytesNeeded);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool QueryServiceConfig2W(
        nint hService,
        uint dwInfoLevel,
        byte* lpBuffer,
        uint cbBufSize,
        out uint pcbBytesNeeded);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool ChangeServiceConfigW(
        nint hService,
        uint dwServiceType,
        uint dwStartType,
        uint dwErrorControl,
        string? lpBinaryPathName,
        string? lpLoadOrderGroup,
        nint lpdwTagId,
        string? lpDependencies,
        string? lpServiceStartName,
        string? lpPassword,
        string? lpDisplayName);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool ChangeServiceConfig2W(
        nint hService,
        uint dwInfoLevel,
        void* lpInfo);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool ControlService(
        nint hService,
        uint dwControl,
        out SERVICE_STATUS lpServiceStatus);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool StartServiceW(
        nint hService,
        uint dwNumServiceArgs,
        nint lpServiceArgVectors);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool DeleteService(nint hService);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CloseServiceHandle(nint hSCObject);

    // --- netapi32.dll ---

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint NetUserAdd(
        string? servername,
        uint level,
        ref USER_INFO_1 buf,
        out uint parm_err);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint NetLocalGroupAddMembers(
        string? servername,
        string groupname,
        uint level,
        ref LOCALGROUP_MEMBERS_INFO_3 buf,
        uint totalentries);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint NetUserDel(
        string? servername,
        string username);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("netapi32.dll")]
    internal static partial uint NetApiBufferFree(nint buffer);

    // --- userenv.dll ---

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("userenv.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool DeleteProfileW(
        string lpSidString,
        string? lpProfilePath,
        string? lpComputerName);

    // --- srclient.dll ---

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("srclient.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool SRSetRestorePointW(
        ref RESTOREPOINTINFOW pRestorePtSpec,
        out STATEMGRSTATUS pSMgrStatus);

    // --- bthprops.cpl ---

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("bthprops.cpl", SetLastError = true)]
    internal static partial nint BluetoothFindFirstDevice(
        ref BLUETOOTH_DEVICE_SEARCH_PARAMS pbtsp,
        ref BLUETOOTH_DEVICE_INFO pbtdi);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("bthprops.cpl", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool BluetoothFindNextDevice(
        nint hFind,
        ref BLUETOOTH_DEVICE_INFO pbtdi);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("bthprops.cpl", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool BluetoothFindDeviceClose(nint hFind);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("bthprops.cpl")]
    internal static partial uint BluetoothRemoveDevice(ref ulong pAddress);

    // --- vaultcli.dll ---

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("vaultcli.dll")]
    internal static partial uint VaultEnumerateVaults(
        uint flags,
        out uint vaultsCount,
        out Guid* vaults);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("vaultcli.dll")]
    internal static partial uint VaultOpenVault(
        ref Guid vaultGuid,
        uint offset,
        out nint vaultHandle);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("vaultcli.dll")]
    internal static partial uint VaultEnumerateItems(
        nint vaultHandle,
        uint flags,
        out uint itemsCount,
        out nint items);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("vaultcli.dll")]
    internal static partial uint VaultRemoveItem(
        nint vaultHandle,
        ref Guid schemaId,
        nint resource,
        nint identity,
        nint packageSid,
        uint flags);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("vaultcli.dll")]
    internal static partial uint VaultFree(void* memory);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("vaultcli.dll")]
    internal static partial uint VaultCloseVault(ref nint vaultHandle);
}
