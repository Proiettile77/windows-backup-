using System.Globalization;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Platform.Windows.Native;

namespace WinShift.Core.Platform.Windows;

/// <summary>
/// Production Windows 10/11 implementation of <see cref="IRegistryHiveManager"/> wrapping
/// <c>RegLoadKeyW</c> and <c>RegUnLoadKeyW</c> with deterministic handle flushing, GC finalizer sweep,
/// and bounded retry on <c>ERROR_ACCESS_DENIED (5)</c> / <c>ERROR_SHARING_VIOLATION (32)</c>.
/// </summary>
public sealed class WindowsRegistryHiveManager : IRegistryHiveManager
{
    internal const int MaxUnloadAttempts = 5;

    private readonly object _sync = new();
    private readonly IRegistryHiveNativeBackend? _hiveBackend;
    private readonly IFileSystem _fileSystem;
    private readonly IRegistryService _registryService;
    private readonly IPrivilegeChecker _privilegeChecker;

    private readonly Dictionary<string, WindowsMountedHive> _activeMountsByKey =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, WindowsMountedHive> _activeMountsByFile =
        new(WindowsPathNormalizer.PathComparer);

    public WindowsRegistryHiveManager(
        IFileSystem? fileSystem = null,
        IRegistryService? registryService = null,
        IPrivilegeChecker? privilegeChecker = null)
        : this(
            OperatingSystem.IsWindows() ? new LiveWindowsRegistryHiveBackend() : null,
            fileSystem ?? new WindowsFileSystem(),
            registryService ?? new WindowsRegistryService(),
            privilegeChecker ?? new WindowsPrivilegeChecker())
    {
    }

    internal WindowsRegistryHiveManager(
        IRegistryHiveNativeBackend? hiveBackend,
        IFileSystem fileSystem,
        IRegistryService registryService,
        IPrivilegeChecker privilegeChecker)
    {
        _hiveBackend = hiveBackend;
        _fileSystem = fileSystem ?? throw new ArgumentNullException(nameof(fileSystem));
        _registryService = registryService ?? throw new ArgumentNullException(nameof(registryService));
        _privilegeChecker = privilegeChecker ?? throw new ArgumentNullException(nameof(privilegeChecker));
    }

    public IMountedHive LoadHive(
        string hiveFilePath,
        string mountKeyName,
        RegistryHive mountRoot = RegistryHive.Hklm)
    {
        var canonicalFilePath = WindowsPathNormalizer.Normalize(hiveFilePath);

        if (mountRoot is not (RegistryHive.Hklm or RegistryHive.Hku))
        {
            throw new ArgumentException(
                $"Win32 RegLoadKeyW only permits mounting under HKLM or HKU (received '{mountRoot}').",
                nameof(mountRoot));
        }

        WindowsInputValidators.ValidateMountKeyName(mountKeyName);
        var backend = RequireBackend();

        if (!_fileSystem.FileExists(canonicalFilePath))
        {
            throw new FileNotFoundException($"Registry hive file not found: '{canonicalFilePath}'.", canonicalFilePath);
        }

        if (!_privilegeChecker.TryEnableBackupAndRestorePrivileges(out var privError))
        {
            throw new WinShiftException(
                privError ?? "RegLoadKeyW requires SeBackupPrivilege and SeRestorePrivilege.",
                WinShiftExitCode.ElevationRequired,
                "BACKUP_RESTORE_PRIVILEGE_REQUIRED");
        }

        var compositeKey = FormatMountKey(mountRoot, mountKeyName);
        var rootHandle = RegistryValueBinaryCodec.MapHiveToPredefinedHandle(mountRoot);

        lock (_sync)
        {
            if (_activeMountsByKey.ContainsKey(compositeKey))
            {
                throw new InvalidOperationException($"Mount key '{compositeKey}' is already in use.");
            }

            if (_activeMountsByFile.ContainsKey(canonicalFilePath))
            {
                throw new InvalidOperationException($"Hive file '{canonicalFilePath}' is already mounted.");
            }

            if (_registryService.KeyExists(mountRoot, mountKeyName))
            {
                throw new InvalidOperationException(
                    $"Target mount key '{compositeKey}' already exists in the registry; RegLoadKeyW cannot mount over an existing subkey.");
            }

            var err = backend.LoadKey(rootHandle, mountKeyName, canonicalFilePath);
            if (err != Win32Constants.ERROR_SUCCESS)
            {
                throw CreateHiveLoadException(err, compositeKey, canonicalFilePath);
            }

            var mounted = new WindowsMountedHive(
                this,
                _registryService,
                _sync,
                canonicalFilePath,
                mountKeyName,
                mountRoot);

            _activeMountsByKey[compositeKey] = mounted;
            _activeMountsByFile[canonicalFilePath] = mounted;
            return mounted;
        }
    }

    public bool IsHiveMounted(string mountKeyName, RegistryHive mountRoot = RegistryHive.Hklm)
    {
        if (string.IsNullOrWhiteSpace(mountKeyName))
        {
            return false;
        }

        var compositeKey = FormatMountKey(mountRoot, mountKeyName);
        lock (_sync)
        {
            return _activeMountsByKey.ContainsKey(compositeKey);
        }
    }

    public IReadOnlyList<string> GetActiveMountKeys()
    {
        lock (_sync)
        {
            return _activeMountsByKey.Keys
                .OrderBy(static k => k, StringComparer.OrdinalIgnoreCase)
                .ToArray();
        }
    }

    internal void UnloadAllActiveHives()
    {
        WindowsMountedHive[] active;
        lock (_sync)
        {
            active = _activeMountsByKey.Values.ToArray();
        }

        foreach (var hive in active)
        {
            hive.Unload();
        }
    }

    internal void FlushAndUnloadLocked(WindowsMountedHive mounted)
    {
        var backend = RequireBackend();
        var rootHandle = RegistryValueBinaryCodec.MapHiveToPredefinedHandle(mounted.MountRoot);
        var compositeKey = FormatMountKey(mounted.MountRoot, mounted.MountKeyName);

        try
        {
            _ = backend.FlushKey(rootHandle, mounted.MountKeyName);

            var lastError = Win32Constants.ERROR_SUCCESS;
            for (var attempt = 0; attempt < MaxUnloadAttempts; attempt++)
            {
                backend.CollectAndWaitForFinalizers();
                lastError = backend.UnloadKey(rootHandle, mounted.MountKeyName);

                if (lastError == Win32Constants.ERROR_SUCCESS || lastError == Win32Constants.ERROR_FILE_NOT_FOUND)
                {
                    return;
                }

                var isTransientLock = lastError is Win32Constants.ERROR_ACCESS_DENIED or Win32Constants.ERROR_SHARING_VIOLATION;
                if (isTransientLock && attempt < MaxUnloadAttempts - 1)
                {
                    backend.SleepRetryDelay(50 * (attempt + 1));
                    continue;
                }

                break;
            }

            throw new IOException(string.Format(
                CultureInfo.InvariantCulture,
                "Failed to unload offline registry hive '{0}' ('{1}') after {2} attempt(s): Win32 error {3}. Ensure no open registry handles remain.",
                compositeKey,
                mounted.HiveFilePath,
                MaxUnloadAttempts,
                lastError));
        }
        finally
        {
            _activeMountsByKey.Remove(compositeKey);
            _activeMountsByFile.Remove(mounted.HiveFilePath);
        }
    }

    private static string FormatMountKey(RegistryHive mountRoot, string mountKeyName) =>
        $@"{mountRoot.ToString().ToUpperInvariant()}\{mountKeyName}";

    private static Exception CreateHiveLoadException(int win32Error, string compositeKey, string filePath) => win32Error switch
    {
        Win32Constants.ERROR_ACCESS_DENIED => new UnauthorizedAccessException(
            $"RegLoadKeyW('{compositeKey}', '{filePath}') failed with ERROR_ACCESS_DENIED (5)."),
        Win32Constants.ERROR_SHARING_VIOLATION => new IOException(
            $"RegLoadKeyW('{compositeKey}', '{filePath}') failed with ERROR_SHARING_VIOLATION (32); the hive file is locked by another process."),
        _ => new IOException(string.Format(
            CultureInfo.InvariantCulture,
            "RegLoadKeyW('{0}', '{1}') failed with Win32 error {2}.",
            compositeKey,
            filePath,
            win32Error))
    };

    private IRegistryHiveNativeBackend RequireBackend() =>
        _hiveBackend ?? throw new PlatformNotSupportedException("WindowsRegistryHiveManager requires Windows 10 or Windows 11.");
}

/// <summary>
/// Live handle to an offline Windows registry hive mounted via <c>RegLoadKeyW</c>.
/// </summary>
public sealed class WindowsMountedHive : IMountedHive
{
    private readonly WindowsRegistryHiveManager _manager;
    private readonly IRegistryService _registryService;
    private readonly object _sync;
    private bool _unloaded;

    internal WindowsMountedHive(
        WindowsRegistryHiveManager manager,
        IRegistryService registryService,
        object sync,
        string hiveFilePath,
        string mountKeyName,
        RegistryHive mountRoot)
    {
        _manager = manager;
        _registryService = registryService;
        _sync = sync;
        HiveFilePath = hiveFilePath;
        MountKeyName = mountKeyName;
        MountRoot = mountRoot;
    }

    public string HiveFilePath { get; }

    public string MountKeyName { get; }

    public RegistryHive MountRoot { get; }

    public bool IsUnloaded
    {
        get
        {
            lock (_sync)
            {
                return _unloaded;
            }
        }
    }

    public bool KeyExists(string subKey)
    {
        var fullSubKey = ComposeSubKey(subKey);
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_unloaded, this);
            return _registryService.KeyExists(MountRoot, fullSubKey);
        }
    }

    public void CreateKey(string subKey)
    {
        var fullSubKey = ComposeSubKey(subKey);
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_unloaded, this);
            _registryService.CreateKey(MountRoot, fullSubKey);
        }
    }

    public RegistryValueData? GetValue(string subKey, string valueName)
    {
        ArgumentNullException.ThrowIfNull(valueName);
        var fullSubKey = ComposeSubKey(subKey);
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_unloaded, this);
            return _registryService.GetValue(MountRoot, fullSubKey, valueName);
        }
    }

    public void SetValue(string subKey, RegistryValueData value)
    {
        var validated = RegistryValueBinaryCodec.ValidateAndClone(value);
        var fullSubKey = ComposeSubKey(subKey);
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_unloaded, this);
            _registryService.SetValue(MountRoot, fullSubKey, validated);
        }
    }

    public bool DeleteValue(string subKey, string valueName)
    {
        ArgumentNullException.ThrowIfNull(valueName);
        var fullSubKey = ComposeSubKey(subKey);
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_unloaded, this);
            return _registryService.DeleteValue(MountRoot, fullSubKey, valueName);
        }
    }

    public bool DeleteSubKeyTree(string subKey)
    {
        var normalized = WindowsInputValidators.NormalizeRelativeSubKey(subKey);
        if (string.IsNullOrEmpty(normalized))
        {
            throw new ArgumentException("Cannot delete the mounted hive root itself.", nameof(subKey));
        }

        var fullSubKey = $@"{MountKeyName}\{normalized}";
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_unloaded, this);
            return _registryService.DeleteSubKeyTree(MountRoot, fullSubKey);
        }
    }

    public IReadOnlyList<string> EnumerateSubKeys(string subKey)
    {
        var fullSubKey = ComposeSubKey(subKey);
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_unloaded, this);
            return _registryService.EnumerateSubKeys(MountRoot, fullSubKey);
        }
    }

    public IReadOnlyList<RegistryValueData> EnumerateValues(string subKey)
    {
        var fullSubKey = ComposeSubKey(subKey);
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_unloaded, this);
            return _registryService.EnumerateValues(MountRoot, fullSubKey);
        }
    }

    public void Unload() => UnloadCore();

    public void Dispose() => UnloadCore();

    private void UnloadCore()
    {
        lock (_sync)
        {
            if (_unloaded)
            {
                return;
            }

            try
            {
                _manager.FlushAndUnloadLocked(this);
            }
            finally
            {
                _unloaded = true;
            }
        }
    }

    private string ComposeSubKey(string subKey)
    {
        var normalized = WindowsInputValidators.NormalizeRelativeSubKey(subKey);
        return string.IsNullOrEmpty(normalized) ? MountKeyName : $@"{MountKeyName}\{normalized}";
    }
}
