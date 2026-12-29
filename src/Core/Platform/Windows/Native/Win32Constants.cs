namespace WinShift.Core.Platform.Windows.Native;

/// <summary>
/// Authoritative Win32 error codes, predefined 64-bit sign-extended HKEY handles,
/// registry/token/SCM/volume/VSS/Bluetooth/Vault constants.
/// </summary>
internal static class Win32Constants
{
    // Win32 / NetApi32 error codes
    public const int ERROR_SUCCESS = 0;
    public const int ERROR_FILE_NOT_FOUND = 2;
    public const int ERROR_PATH_NOT_FOUND = 3;
    public const int ERROR_ACCESS_DENIED = 5;
    public const int ERROR_SHARING_VIOLATION = 32;
    public const int ERROR_INSUFFICIENT_BUFFER = 122;
    public const int ERROR_ALREADY_EXISTS = 183;
    public const int ERROR_MORE_DATA = 234;
    public const int ERROR_NO_MORE_ITEMS = 259;
    public const int ERROR_SERVICE_ALREADY_RUNNING = 1056;
    public const int ERROR_SERVICE_DISABLED = 1058;
    public const int ERROR_SERVICE_DOES_NOT_EXIST = 1060;
    public const int ERROR_SERVICE_NOT_ACTIVE = 1062;
    public const int ERROR_NOT_FOUND = 1168;
    public const int ERROR_NOT_ALL_ASSIGNED = 1300;
    public const int ERROR_MEMBER_IN_ALIAS = 1378;

    public const uint NERR_Success = 0;
    public const uint NERR_UserNotFound = 2221;
    public const uint NERR_UserExists = 2224;
    public const uint NERR_PasswordTooShort = 2245;

    // 64-bit sign-extended predefined HKEY pseudo-handles (critical on x64 Windows)
    public static readonly nint HKEY_CLASSES_ROOT = new(unchecked((int)0x80000000));
    public static readonly nint HKEY_CURRENT_USER = new(unchecked((int)0x80000001));
    public static readonly nint HKEY_LOCAL_MACHINE = new(unchecked((int)0x80000002));
    public static readonly nint HKEY_USERS = new(unchecked((int)0x80000003));

    // Win32 Registry value types
    public const uint REG_NONE = 0;
    public const uint REG_SZ = 1;
    public const uint REG_EXPAND_SZ = 2;
    public const uint REG_BINARY = 3;
    public const uint REG_DWORD = 4;
    public const uint REG_MULTI_SZ = 7;
    public const uint REG_QWORD = 11;

    // Registry access rights and WOW64 redirection flags
    public const uint KEY_QUERY_VALUE = 0x0001;
    public const uint KEY_SET_VALUE = 0x0002;
    public const uint KEY_CREATE_SUB_KEY = 0x0004;
    public const uint KEY_ENUMERATE_SUB_KEYS = 0x0008;
    public const uint KEY_READ = 0x20019;
    public const uint KEY_WRITE = 0x20006;
    public const uint KEY_ALL_ACCESS = 0xF003F;
    public const uint DELETE = 0x00010000;
    public const uint KEY_WOW64_64KEY = 0x0100;
    public const uint KEY_WOW64_32KEY = 0x0200;

    // Registry hive save / restore flags
    public const uint REG_LATEST_FORMAT = 2;
    public const uint REG_NO_LAZY_FLUSH = 4;
    public const uint REG_FORCE_RESTORE = 8;

    // Process token & privilege constants
    public const uint TOKEN_QUERY = 0x0008;
    public const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
    public const int TokenUser = 1;
    public const int TokenPrivileges = 3;
    public const int TokenElevation = 20;
    public const uint SE_PRIVILEGE_ENABLED = 0x00000002;
    public const string SeBackupPrivilegeName = "SeBackupPrivilege";
    public const string SeRestorePrivilegeName = "SeRestorePrivilege";
    public const string BuiltInAdministratorsSid = "S-1-5-32-544";

    // Drive types (GetDriveTypeW)
    public const uint DRIVE_UNKNOWN = 0;
    public const uint DRIVE_NO_ROOT_DIR = 1;
    public const uint DRIVE_REMOVABLE = 2;
    public const uint DRIVE_FIXED = 3;
    public const uint DRIVE_REMOTE = 4;
    public const uint DRIVE_CDROM = 5;
    public const uint DRIVE_RAMDISK = 6;

    // File attributes (GetFileAttributesW)
    public const uint INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF;
    public const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010;
    public const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;

    // NetApi32 user account constants
    public const uint USER_PRIV_USER = 1;
    public const uint UF_SCRIPT = 0x0001;
    public const uint UF_NORMAL_ACCOUNT = 0x0200;

    // Credential Manager constants
    public const uint CRED_ENUMERATE_ALL_CREDENTIALS = 1;
    public const uint CRED_TYPE_GENERIC = 1;
    public const uint CRED_TYPE_DOMAIN_PASSWORD = 2;
    public const uint CRED_TYPE_DOMAIN_CERTIFICATE = 3;
    public const uint CRED_TYPE_DOMAIN_VISIBLE_PASSWORD = 4;
    public const uint CRED_TYPE_GENERIC_CERTIFICATE = 5;
    public const uint CRED_TYPE_DOMAIN_EXTENDED = 6;

    // Service Control Manager constants
    public const uint SC_MANAGER_CONNECT = 0x0001;
    public const uint SC_MANAGER_ENUMERATE_SERVICE = 0x0004;
    public const uint SERVICE_WIN32 = 0x00000030;
    public const uint SERVICE_STATE_ALL = 0x00000003;
    public const uint SC_ENUM_PROCESS_INFO = 0;
    public const uint SC_STATUS_PROCESS_INFO = 0;
    public const uint SERVICE_QUERY_CONFIG = 0x0001;
    public const uint SERVICE_CHANGE_CONFIG = 0x0002;
    public const uint SERVICE_QUERY_STATUS = 0x0004;
    public const uint SERVICE_START = 0x0010;
    public const uint SERVICE_STOP = 0x0020;
    public const uint SERVICE_CONTROL_STOP = 0x00000001;
    public const uint SERVICE_STOPPED = 1;
    public const uint SERVICE_RUNNING = 4;
    public const uint SERVICE_BOOT_START = 0;
    public const uint SERVICE_SYSTEM_START = 1;
    public const uint SERVICE_AUTO_START = 2;
    public const uint SERVICE_DEMAND_START = 3;
    public const uint SERVICE_DISABLED = 4;
    public const uint SERVICE_NO_CHANGE = 0xFFFFFFFF;
    public const uint SERVICE_CONFIG_DELAYED_AUTO_START_INFO = 3;

    // System Restore (srclient.dll) constants
    public const uint BEGIN_SYSTEM_CHANGE = 100;
    public const uint END_SYSTEM_CHANGE = 101;
    public const uint APPLICATION_INSTALL = 0;
    public const uint MODIFY_SETTINGS = 12;
    public const int MAX_DESC_W = 256;

    // Windows Web Vault (vaultcli.dll)
    public const uint VAULT_ENUMERATE_ALL_ITEMS = 512;
}
