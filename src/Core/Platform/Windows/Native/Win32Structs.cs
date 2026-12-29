using System.Runtime.InteropServices;

namespace WinShift.Core.Platform.Windows.Native;

[StructLayout(LayoutKind.Sequential)]
internal struct LUID
{
    public uint LowPart;
    public int HighPart;
}

[StructLayout(LayoutKind.Sequential)]
internal struct LUID_AND_ATTRIBUTES
{
    public LUID Luid;
    public uint Attributes;
}

[StructLayout(LayoutKind.Sequential)]
internal struct TOKEN_PRIVILEGES
{
    public uint PrivilegeCount;
    public LUID_AND_ATTRIBUTES Privileges;
}

[StructLayout(LayoutKind.Sequential)]
internal struct TOKEN_ELEVATION
{
    public uint TokenIsElevated;
}

[StructLayout(LayoutKind.Sequential)]
internal struct SID_AND_ATTRIBUTES
{
    public nint Sid;
    public uint Attributes;
}

[StructLayout(LayoutKind.Sequential)]
internal struct TOKEN_USER
{
    public SID_AND_ATTRIBUTES User;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct USER_INFO_1
{
    public char* usri1_name;
    public char* usri1_password;
    public uint usri1_password_age;
    public uint usri1_priv;
    public char* usri1_home_dir;
    public char* usri1_comment;
    public uint usri1_flags;
    public char* usri1_script_path;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct LOCALGROUP_MEMBERS_INFO_3
{
    public char* lgrmi3_domainandname;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FILETIME
{
    public uint dwLowDateTime;
    public uint dwHighDateTime;
}

/// <summary>
/// Blittable Win32 CREDENTIALW structure.
/// SECURITY INVARIANT: <see cref="CredentialBlob"/> must NEVER be dereferenced, copied, or logged.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct CREDENTIALW
{
    public uint Flags;
    public uint Type;
    public char* TargetName;
    public char* Comment;
    public FILETIME LastWritten;
    public uint CredentialBlobSize;
    public nint CredentialBlob;
    public uint Persist;
    public uint AttributeCount;
    public nint Attributes;
    public char* TargetAlias;
    public char* UserName;
}

[StructLayout(LayoutKind.Sequential)]
internal struct SERVICE_STATUS
{
    public uint dwServiceType;
    public uint dwCurrentState;
    public uint dwControlsAccepted;
    public uint dwWin32ExitCode;
    public uint dwServiceSpecificExitCode;
    public uint dwCheckPoint;
    public uint dwWaitHint;
}

[StructLayout(LayoutKind.Sequential)]
internal struct SERVICE_STATUS_PROCESS
{
    public uint dwServiceType;
    public uint dwCurrentState;
    public uint dwControlsAccepted;
    public uint dwWin32ExitCode;
    public uint dwServiceSpecificExitCode;
    public uint dwCheckPoint;
    public uint dwWaitHint;
    public uint dwProcessId;
    public uint dwServiceFlags;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct ENUM_SERVICE_STATUS_PROCESSW
{
    public char* lpServiceName;
    public char* lpDisplayName;
    public SERVICE_STATUS_PROCESS ServiceStatusProcess;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct QUERY_SERVICE_CONFIGW
{
    public uint dwServiceType;
    public uint dwStartType;
    public uint dwErrorControl;
    public char* lpBinaryPathName;
    public char* lpLoadOrderGroup;
    public uint dwTagId;
    public char* lpDependencies;
    public char* lpServiceStartName;
    public char* lpDisplayName;
}

[StructLayout(LayoutKind.Sequential)]
internal struct SERVICE_DELAYED_AUTO_START_INFO
{
    public int fDelayedAutostart;
}

/// <summary>
/// Win32 RESTOREPOINTINFOW (srrestoreptapi.h uses #pragma pack(1)).
/// Exact ABI size: 4 + 4 + 8 + (256 * 2) = 528 bytes.
/// </summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal unsafe struct RESTOREPOINTINFOW
{
    public uint dwEventType;
    public uint dwRestorePtType;
    public long llSequenceNumber;
    public fixed char szDescription[Win32Constants.MAX_DESC_W];
}

/// <summary>
/// Win32 STATEMGRSTATUS (srrestoreptapi.h uses #pragma pack(1)).
/// Exact ABI size: 4 + 8 = 12 bytes with llSequenceNumber at byte offset 4.
/// </summary>
[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct STATEMGRSTATUS
{
    public uint nStatus;
    public long llSequenceNumber;
}

[StructLayout(LayoutKind.Sequential)]
internal struct SYSTEMTIME
{
    public ushort wYear;
    public ushort wMonth;
    public ushort wDayOfWeek;
    public ushort wDay;
    public ushort wHour;
    public ushort wMinute;
    public ushort wSecond;
    public ushort wMilliseconds;
}

[StructLayout(LayoutKind.Sequential)]
internal struct BLUETOOTH_DEVICE_SEARCH_PARAMS
{
    public uint dwSize;
    public int fReturnAuthenticated;
    public int fReturnRemembered;
    public int fReturnUnknown;
    public int fReturnConnected;
    public int fIssueInquiry;
    public byte cTimeoutMultiplier;
    public nint hRadio;
}

/// <summary>
/// Win32 BLUETOOTH_DEVICE_INFO (bluetoothapis.h).
/// Exact x64 ABI size: 560 bytes with Address at byte offset 8 and fixed char szName[248].
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct BLUETOOTH_DEVICE_INFO
{
    public uint dwSize;
    public ulong Address;
    public uint ulClassofDevice;
    public int fConnected;
    public int fRemembered;
    public int fAuthenticated;
    public SYSTEMTIME stLastSeen;
    public SYSTEMTIME stLastUsed;
    public fixed char szName[248];
}

/// <summary>
/// Win32 VAULT_ITEM_WIN8 (vaultcli.dll on Windows 8/10/11).
/// SECURITY INVARIANT: <see cref="Authenticator"/> must NEVER be dereferenced, copied, or logged.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal struct VAULT_ITEM_WIN8
{
    public Guid SchemaId;
    public nint FriendlyName;
    public nint Resource;
    public nint Identity;
    public nint Authenticator;
    public nint PackageSid;
    public ulong LastModified;
    public uint Flags;
    public uint PropertiesCount;
    public nint Properties;
}

/// <summary>
/// Safe managed helpers for constructing, reading, and measuring blittable Win32 ABI structures.
/// </summary>
internal static unsafe class Win32StructHelpers
{
    public static int SizeOfRestorePointInfo => sizeof(RESTOREPOINTINFOW);

    public static int SizeOfStateMgrStatus => sizeof(STATEMGRSTATUS);

    public static int SizeOfSystemTime => sizeof(SYSTEMTIME);

    public static int SizeOfBluetoothDeviceInfo => sizeof(BLUETOOTH_DEVICE_INFO);

    public static int SizeOfBluetoothSearchParams => sizeof(BLUETOOTH_DEVICE_SEARCH_PARAMS);

    public static RESTOREPOINTINFOW CreateRestorePointInfo(
        uint eventType,
        uint restorePointType,
        long sequenceNumber,
        string description)
    {
        ArgumentNullException.ThrowIfNull(description);
        var info = new RESTOREPOINTINFOW
        {
            dwEventType = eventType,
            dwRestorePtType = restorePointType,
            llSequenceNumber = sequenceNumber
        };

        var maxChars = Win32Constants.MAX_DESC_W - 1;
        var length = Math.Min(description.Length, maxChars);
        for (var i = 0; i < length; i++)
        {
            info.szDescription[i] = description[i];
        }

        info.szDescription[length] = '\0';
        return info;
    }

    public static string ReadRestorePointDescription(in RESTOREPOINTINFOW info)
    {
        fixed (char* ptr = info.szDescription)
        {
            return ReadNullTerminated(ptr, Win32Constants.MAX_DESC_W);
        }
    }

    public static BLUETOOTH_DEVICE_SEARCH_PARAMS CreateBluetoothSearchParams()
    {
        return new BLUETOOTH_DEVICE_SEARCH_PARAMS
        {
            dwSize = (uint)sizeof(BLUETOOTH_DEVICE_SEARCH_PARAMS),
            fReturnAuthenticated = 1,
            fReturnRemembered = 1,
            fReturnUnknown = 0,
            fReturnConnected = 1,
            fIssueInquiry = 0,
            cTimeoutMultiplier = 0,
            hRadio = nint.Zero
        };
    }

    public static BLUETOOTH_DEVICE_INFO CreateBluetoothDeviceInfo(ulong address = 0, string? name = null)
    {
        var info = new BLUETOOTH_DEVICE_INFO
        {
            dwSize = (uint)sizeof(BLUETOOTH_DEVICE_INFO),
            Address = address
        };

        if (!string.IsNullOrEmpty(name))
        {
            var length = Math.Min(name.Length, 247);
            for (var i = 0; i < length; i++)
            {
                info.szName[i] = name[i];
            }

            info.szName[length] = '\0';
        }

        return info;
    }

    public static string ReadBluetoothDeviceName(in BLUETOOTH_DEVICE_INFO info)
    {
        fixed (char* ptr = info.szName)
        {
            return ReadNullTerminated(ptr, 248);
        }
    }

    private static string ReadNullTerminated(char* buffer, int maxLength)
    {
        var len = 0;
        while (len < maxLength && buffer[len] != '\0')
        {
            len++;
        }

        return new string(buffer, 0, len);
    }
}
