using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Platform.Windows.Native;

namespace WinShift.Core.Platform.Windows;

/// <summary>
/// Production Windows 10/11 implementation of <see cref="IRegistryService"/> supporting
/// WOW64 64-bit/32-bit registry views, strict REG_* value validation, subtree export/import,
/// and privileged binary hive save/restore (<c>RegSaveKeyExW</c>/<c>RegRestoreKeyW</c>).
/// </summary>
public sealed class WindowsRegistryService : IRegistryService
{
    private readonly IRegistryNativeBackend? _backend;
    private readonly IPrivilegeChecker _privilegeChecker;
    private readonly IFileSystem _fileSystem;

    public WindowsRegistryService(
        IPrivilegeChecker? privilegeChecker = null,
        IFileSystem? fileSystem = null)
        : this(
            OperatingSystem.IsWindows() ? new LiveWindowsRegistryBackend() : null,
            privilegeChecker ?? new WindowsPrivilegeChecker(),
            fileSystem ?? new WindowsFileSystem())
    {
    }

    internal WindowsRegistryService(
        IRegistryNativeBackend? backend,
        IPrivilegeChecker privilegeChecker,
        IFileSystem fileSystem)
    {
        _backend = backend;
        _privilegeChecker = privilegeChecker ?? throw new ArgumentNullException(nameof(privilegeChecker));
        _fileSystem = fileSystem ?? throw new ArgumentNullException(nameof(fileSystem));
    }

    public bool KeyExists(RegistryHive hive, string subKey, RegistryViewMode view = RegistryViewMode.Default)
    {
        var root = RegistryValueBinaryCodec.MapHiveToPredefinedHandle(hive);
        var normalized = WindowsInputValidators.NormalizeRelativeSubKey(subKey);
        var wow64 = RegistryValueBinaryCodec.MapViewToWow64Flags(view);
        return RequireBackend().KeyExists(root, normalized, wow64);
    }

    public void CreateKey(RegistryHive hive, string subKey, RegistryViewMode view = RegistryViewMode.Default)
    {
        var root = RegistryValueBinaryCodec.MapHiveToPredefinedHandle(hive);
        var normalized = WindowsInputValidators.NormalizeRelativeSubKey(subKey);
        var wow64 = RegistryValueBinaryCodec.MapViewToWow64Flags(view);
        RequireBackend().CreateKey(root, normalized, wow64);
    }

    public RegistryValueData? GetValue(
        RegistryHive hive,
        string subKey,
        string valueName,
        RegistryViewMode view = RegistryViewMode.Default)
    {
        ArgumentNullException.ThrowIfNull(valueName);
        var root = RegistryValueBinaryCodec.MapHiveToPredefinedHandle(hive);
        var normalized = WindowsInputValidators.NormalizeRelativeSubKey(subKey);
        var wow64 = RegistryValueBinaryCodec.MapViewToWow64Flags(view);

        if (!RequireBackend().TryGetRawValue(root, normalized, valueName, wow64, out var regType, out var rawBytes))
        {
            return null;
        }

        return RegistryValueBinaryCodec.Decode(valueName, regType, rawBytes);
    }

    public void SetValue(
        RegistryHive hive,
        string subKey,
        RegistryValueData value,
        RegistryViewMode view = RegistryViewMode.Default)
    {
        var root = RegistryValueBinaryCodec.MapHiveToPredefinedHandle(hive);
        var normalized = WindowsInputValidators.NormalizeRelativeSubKey(subKey);
        var wow64 = RegistryValueBinaryCodec.MapViewToWow64Flags(view);
        var (regType, rawBytes) = RegistryValueBinaryCodec.Encode(value);
        RequireBackend().SetRawValue(root, normalized, value.Name, regType, rawBytes, wow64);
    }

    public bool DeleteValue(
        RegistryHive hive,
        string subKey,
        string valueName,
        RegistryViewMode view = RegistryViewMode.Default)
    {
        ArgumentNullException.ThrowIfNull(valueName);
        var root = RegistryValueBinaryCodec.MapHiveToPredefinedHandle(hive);
        var normalized = WindowsInputValidators.NormalizeRelativeSubKey(subKey);
        var wow64 = RegistryValueBinaryCodec.MapViewToWow64Flags(view);
        return RequireBackend().DeleteValue(root, normalized, valueName, wow64);
    }

    public bool DeleteSubKeyTree(
        RegistryHive hive,
        string subKey,
        RegistryViewMode view = RegistryViewMode.Default)
    {
        var root = RegistryValueBinaryCodec.MapHiveToPredefinedHandle(hive);
        var normalized = WindowsInputValidators.NormalizeRelativeSubKey(subKey);
        if (string.IsNullOrEmpty(normalized))
        {
            throw new ArgumentException("Cannot delete an entire root registry hive.", nameof(subKey));
        }

        var wow64 = RegistryValueBinaryCodec.MapViewToWow64Flags(view);
        return RequireBackend().DeleteSubKeyTree(root, normalized, wow64);
    }

    public IReadOnlyList<string> EnumerateSubKeys(
        RegistryHive hive,
        string subKey,
        RegistryViewMode view = RegistryViewMode.Default)
    {
        var root = RegistryValueBinaryCodec.MapHiveToPredefinedHandle(hive);
        var normalized = WindowsInputValidators.NormalizeRelativeSubKey(subKey);
        var wow64 = RegistryValueBinaryCodec.MapViewToWow64Flags(view);
        return RequireBackend()
            .EnumerateSubKeys(root, normalized, wow64)
            .OrderBy(static n => n, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public IReadOnlyList<RegistryValueData> EnumerateValues(
        RegistryHive hive,
        string subKey,
        RegistryViewMode view = RegistryViewMode.Default)
    {
        var root = RegistryValueBinaryCodec.MapHiveToPredefinedHandle(hive);
        var normalized = WindowsInputValidators.NormalizeRelativeSubKey(subKey);
        var wow64 = RegistryValueBinaryCodec.MapViewToWow64Flags(view);
        return RequireBackend()
            .EnumerateRawValues(root, normalized, wow64)
            .Select(static raw => RegistryValueBinaryCodec.Decode(raw.Name, raw.RegType, raw.RawBytes))
            .OrderBy(static v => v.Name, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public Task<RegistryKeySnapshot?> ExportSubtreeAsync(
        RegistryHive hive,
        string subKey,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var root = RegistryValueBinaryCodec.MapHiveToPredefinedHandle(hive);
        var normalized = WindowsInputValidators.NormalizeRelativeSubKey(subKey);
        var backend = RequireBackend();

        if (!backend.KeyExists(root, normalized, 0u))
        {
            return Task.FromResult<RegistryKeySnapshot?>(null);
        }

        var snapshot = ExportNodeRecursive(backend, hive, root, normalized, cancellationToken);
        return Task.FromResult<RegistryKeySnapshot?>(snapshot);
    }

    public Task ImportSubtreeAsync(
        RegistryKeySnapshot snapshot,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        cancellationToken.ThrowIfCancellationRequested();

        var root = RegistryValueBinaryCodec.MapHiveToPredefinedHandle(snapshot.Hive);
        var normalizedRootSubKey = WindowsInputValidators.NormalizeRelativeSubKey(snapshot.SubKey);
        var backend = RequireBackend();

        ImportNodeRecursive(backend, root, normalizedRootSubKey, snapshot, cancellationToken);
        return Task.CompletedTask;
    }

    public Task SaveBinaryHiveAsync(
        RegistryHive hive,
        string subKey,
        string destinationFilePath,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var root = RegistryValueBinaryCodec.MapHiveToPredefinedHandle(hive);
        var normalizedSubKey = WindowsInputValidators.NormalizeRelativeSubKey(subKey);
        var canonicalDest = WindowsPathNormalizer.Normalize(destinationFilePath);

        if (_fileSystem.FileExists(canonicalDest))
        {
            throw new IOException($"Target hive snapshot file already exists: '{canonicalDest}'.");
        }

        EnsureBackupAndRestorePrivileges("SaveBinaryHive");

        var backend = RequireBackend();
        if (!backend.KeyExists(root, normalizedSubKey, 0u))
        {
            throw new KeyNotFoundException($"Registry key '{hive}\\{normalizedSubKey}' does not exist.");
        }

        var parent = WindowsPathNormalizer.GetParent(canonicalDest);
        if (parent is not null && !_fileSystem.DirectoryExists(parent))
        {
            _fileSystem.CreateDirectory(parent);
        }

        backend.SaveKeyEx(root, normalizedSubKey, canonicalDest);
        return Task.CompletedTask;
    }

    public Task RestoreBinaryHiveAsync(
        RegistryHive hive,
        string subKey,
        string sourceFilePath,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var root = RegistryValueBinaryCodec.MapHiveToPredefinedHandle(hive);
        var normalizedSubKey = WindowsInputValidators.NormalizeRelativeSubKey(subKey);
        var canonicalSrc = WindowsPathNormalizer.Normalize(sourceFilePath);

        if (!_fileSystem.FileExists(canonicalSrc))
        {
            throw new FileNotFoundException($"Registry hive file not found: '{canonicalSrc}'.", canonicalSrc);
        }

        EnsureBackupAndRestorePrivileges("RestoreBinaryHive");

        RequireBackend().RestoreKey(root, normalizedSubKey, canonicalSrc);
        return Task.CompletedTask;
    }

    private static RegistryKeySnapshot ExportNodeRecursive(
        IRegistryNativeBackend backend,
        RegistryHive hive,
        nint root,
        string normalizedSubKey,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var values = backend
            .EnumerateRawValues(root, normalizedSubKey, 0u)
            .Select(static raw => RegistryValueBinaryCodec.Decode(raw.Name, raw.RegType, raw.RawBytes))
            .OrderBy(static v => v.Name, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var childNames = backend
            .EnumerateSubKeys(root, normalizedSubKey, 0u)
            .OrderBy(static n => n, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var subKeys = new List<RegistryKeySnapshot>(childNames.Length);
        foreach (var childName in childNames)
        {
            var childPath = string.IsNullOrEmpty(normalizedSubKey)
                ? childName
                : $@"{normalizedSubKey}\{childName}";
            subKeys.Add(ExportNodeRecursive(backend, hive, root, childPath, cancellationToken));
        }

        return new RegistryKeySnapshot(hive, normalizedSubKey, values, subKeys);
    }

    private static void ImportNodeRecursive(
        IRegistryNativeBackend backend,
        nint root,
        string targetSubKey,
        RegistryKeySnapshot snapshot,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        backend.CreateKey(root, targetSubKey, 0u);

        foreach (var value in snapshot.Values)
        {
            var (regType, rawBytes) = RegistryValueBinaryCodec.Encode(value);
            backend.SetRawValue(root, targetSubKey, value.Name, regType, rawBytes, 0u);
        }

        foreach (var child in snapshot.SubKeys)
        {
            var normalizedChild = WindowsInputValidators.NormalizeRelativeSubKey(child.SubKey);
            var leafIdx = normalizedChild.LastIndexOf('\\');
            var leafName = leafIdx >= 0 ? normalizedChild[(leafIdx + 1)..] : normalizedChild;
            if (string.IsNullOrEmpty(leafName))
            {
                continue;
            }

            var childTarget = string.IsNullOrEmpty(targetSubKey)
                ? leafName
                : $@"{targetSubKey}\{leafName}";
            ImportNodeRecursive(backend, root, childTarget, child, cancellationToken);
        }
    }

    private void EnsureBackupAndRestorePrivileges(string operationName)
    {
        if (!_privilegeChecker.TryEnableBackupAndRestorePrivileges(out var errorMessage))
        {
            throw new WinShiftException(
                errorMessage ?? $"Operation '{operationName}' requires SeBackupPrivilege and SeRestorePrivilege.",
                WinShiftExitCode.ElevationRequired,
                "BACKUP_RESTORE_PRIVILEGE_REQUIRED");
        }
    }

    private IRegistryNativeBackend RequireBackend() =>
        _backend ?? throw new PlatformNotSupportedException("WindowsRegistryService requires Windows 10 or Windows 11.");
}
