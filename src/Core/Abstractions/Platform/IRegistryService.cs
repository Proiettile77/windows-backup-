using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Platform;

public interface IRegistryService
{
    bool KeyExists(RegistryHive hive, string subKey, RegistryViewMode view = RegistryViewMode.Default);

    void CreateKey(RegistryHive hive, string subKey, RegistryViewMode view = RegistryViewMode.Default);

    RegistryValueData? GetValue(RegistryHive hive, string subKey, string valueName, RegistryViewMode view = RegistryViewMode.Default);

    void SetValue(RegistryHive hive, string subKey, RegistryValueData value, RegistryViewMode view = RegistryViewMode.Default);

    bool DeleteValue(RegistryHive hive, string subKey, string valueName, RegistryViewMode view = RegistryViewMode.Default);

    bool DeleteSubKeyTree(RegistryHive hive, string subKey, RegistryViewMode view = RegistryViewMode.Default);

    IReadOnlyList<string> EnumerateSubKeys(RegistryHive hive, string subKey, RegistryViewMode view = RegistryViewMode.Default);

    IReadOnlyList<RegistryValueData> EnumerateValues(RegistryHive hive, string subKey, RegistryViewMode view = RegistryViewMode.Default);

    Task<RegistryKeySnapshot?> ExportSubtreeAsync(
        RegistryHive hive,
        string subKey,
        CancellationToken cancellationToken = default);

    Task ImportSubtreeAsync(
        RegistryKeySnapshot snapshot,
        CancellationToken cancellationToken = default);

    Task SaveBinaryHiveAsync(
        RegistryHive hive,
        string subKey,
        string destinationFilePath,
        CancellationToken cancellationToken = default);

    Task RestoreBinaryHiveAsync(
        RegistryHive hive,
        string subKey,
        string sourceFilePath,
        CancellationToken cancellationToken = default);
}
