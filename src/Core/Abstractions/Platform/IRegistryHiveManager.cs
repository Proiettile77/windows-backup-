using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Platform;

/// <summary>
/// Represents an offline registry hive (such as <c>C:\Users\Default\NTUSER.DAT</c>) mounted under <c>HKLM</c> or <c>HKU</c>.
/// Disposing or calling <see cref="Unload"/> flushes changes and detaches the hive deterministically.
/// </summary>
public interface IMountedHive : IDisposable
{
    string HiveFilePath { get; }

    string MountKeyName { get; }

    RegistryHive MountRoot { get; }

    bool IsUnloaded { get; }

    bool KeyExists(string subKey);

    void CreateKey(string subKey);

    RegistryValueData? GetValue(string subKey, string valueName);

    void SetValue(string subKey, RegistryValueData value);

    bool DeleteValue(string subKey, string valueName);

    bool DeleteSubKeyTree(string subKey);

    IReadOnlyList<string> EnumerateSubKeys(string subKey);

    IReadOnlyList<RegistryValueData> EnumerateValues(string subKey);

    void Unload();
}

public interface IRegistryHiveManager
{
    IMountedHive LoadHive(
        string hiveFilePath,
        string mountKeyName,
        RegistryHive mountRoot = RegistryHive.Hklm);

    bool IsHiveMounted(
        string mountKeyName,
        RegistryHive mountRoot = RegistryHive.Hklm);

    IReadOnlyList<string> GetActiveMountKeys();
}
