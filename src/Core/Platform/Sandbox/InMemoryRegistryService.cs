using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;

namespace WinShift.Core.Platform.Sandbox;

internal sealed class RegistryNode
{
    public RegistryNode(string name)
    {
        Name = name;
    }

    public string Name { get; }

    public Dictionary<string, RegistryValueData> Values { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Dictionary<string, RegistryNode> SubKeys { get; } = new(StringComparer.OrdinalIgnoreCase);

    public PersistedRegistryKeySnapshot ToPersistedSnapshot(string subKeyPath)
    {
        var values = Values.Values
            .OrderBy(v => v.Name, StringComparer.OrdinalIgnoreCase)
            .Select(PersistedRegistryValue.FromData)
            .ToList();

        var subKeys = SubKeys.Values
            .OrderBy(k => k.Name, StringComparer.OrdinalIgnoreCase)
            .Select(child =>
            {
                var childPath = string.IsNullOrEmpty(subKeyPath) ? child.Name : $@"{subKeyPath}\{child.Name}";
                return child.ToPersistedSnapshot(childPath);
            })
            .ToList();

        return new PersistedRegistryKeySnapshot
        {
            SubKey = subKeyPath,
            Values = values,
            SubKeys = subKeys
        };
    }

    public RegistryKeySnapshot ToPublicSnapshot(RegistryHive hive, string subKeyPath)
    {
        var values = Values.Values
            .OrderBy(v => v.Name, StringComparer.OrdinalIgnoreCase)
            .Select(CloneValue)
            .ToArray();

        var subKeys = SubKeys.Values
            .OrderBy(k => k.Name, StringComparer.OrdinalIgnoreCase)
            .Select(child =>
            {
                var childPath = string.IsNullOrEmpty(subKeyPath) ? child.Name : $@"{subKeyPath}\{child.Name}";
                return child.ToPublicSnapshot(hive, childPath);
            })
            .ToArray();

        return new RegistryKeySnapshot(hive, subKeyPath, values, subKeys);
    }

    public static RegistryNode FromPersistedSnapshot(PersistedRegistryKeySnapshot snapshot, string name = "")
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var node = new RegistryNode(name);
        foreach (var value in snapshot.Values)
        {
            ArgumentNullException.ThrowIfNull(value);
            var data = value.ToData();
            node.Values[data.Name] = ValidateAndCloneValue(data);
        }

        foreach (var child in snapshot.SubKeys)
        {
            ArgumentNullException.ThrowIfNull(child);
            var leafName = ExtractLeafName(child.SubKey);
            if (!string.IsNullOrEmpty(leafName))
            {
                node.SubKeys[leafName] = FromPersistedSnapshot(child, leafName);
            }
        }

        return node;
    }

    public static RegistryValueData ValidateAndCloneValue(RegistryValueData value)
    {
        ArgumentNullException.ThrowIfNull(value);
        ArgumentNullException.ThrowIfNull(value.Name);

        return value.Kind switch
        {
            RegistryValueKind.String => new RegistryValueData(
                value.Name,
                RegistryValueKind.String,
                StringValue: value.StringValue ?? throw new ArgumentException("String registry value requires StringValue.", nameof(value))),
            RegistryValueKind.ExpandString => new RegistryValueData(
                value.Name,
                RegistryValueKind.ExpandString,
                StringValue: value.StringValue ?? throw new ArgumentException("ExpandString registry value requires StringValue.", nameof(value))),
            RegistryValueKind.DWord => value.NumericValue.HasValue && value.NumericValue.Value >= int.MinValue && value.NumericValue.Value <= uint.MaxValue
                ? new RegistryValueData(value.Name, RegistryValueKind.DWord, NumericValue: unchecked((int)value.NumericValue.Value))
                : throw new ArgumentException("DWord registry value requires NumericValue within 32-bit range.", nameof(value)),
            RegistryValueKind.QWord => value.NumericValue.HasValue
                ? new RegistryValueData(value.Name, RegistryValueKind.QWord, NumericValue: value.NumericValue.Value)
                : throw new ArgumentException("QWord registry value requires NumericValue.", nameof(value)),
            RegistryValueKind.MultiString => ValidateAndCloneMultiString(value),
            RegistryValueKind.Binary => new RegistryValueData(
                value.Name,
                RegistryValueKind.Binary,
                BinaryValue: value.BinaryValue.ToArray()),
            RegistryValueKind.None => new RegistryValueData(value.Name, RegistryValueKind.None),
            _ => throw new ArgumentOutOfRangeException(nameof(value), value.Kind, "Unsupported registry value kind.")
        };
    }

    private static RegistryValueData ValidateAndCloneMultiString(RegistryValueData value)
    {
        if (value.MultiStringValue is null)
        {
            throw new ArgumentException("MultiString registry value requires MultiStringValue.", nameof(value));
        }

        var copy = new string[value.MultiStringValue.Count];
        for (var i = 0; i < value.MultiStringValue.Count; i++)
        {
            var element = value.MultiStringValue[i];
            if (element is null)
            {
                throw new ArgumentException(
                    "MultiString registry value cannot contain null elements (REG_MULTI_SZ).",
                    nameof(value));
            }

            copy[i] = element;
        }

        return new RegistryValueData(value.Name, RegistryValueKind.MultiString, MultiStringValue: copy);
    }

    public static RegistryValueData CloneValue(RegistryValueData value)
    {
        return value.Kind switch
        {
            RegistryValueKind.Binary => value with { BinaryValue = value.BinaryValue.ToArray() },
            RegistryValueKind.MultiString => value with { MultiStringValue = value.MultiStringValue?.ToArray() ?? [] },
            _ => value
        };
    }

    private static string ExtractLeafName(string subKeyPath)
    {
        var trimmed = subKeyPath.Replace('/', '\\').Trim('\\');
        var idx = trimmed.LastIndexOf('\\');
        return idx >= 0 ? trimmed[(idx + 1)..] : trimmed;
    }
}

public sealed class InMemoryRegistryService : IRegistryService
{
    private readonly object _sync = new();
    private readonly IFileSystem _fileSystem;
    private readonly Action<RegistryHive>? _onHiveMutated;
    private readonly Dictionary<RegistryHive, RegistryNode> _roots;
    private readonly Dictionary<(RegistryHive Root, string MountKey), RegistryNode> _mounts =
        new(new MountKeyComparer());

    public InMemoryRegistryService(IFileSystem? fileSystem = null)
        : this(fileSystem ?? new InMemoryFileSystem(), null)
    {
    }

    internal InMemoryRegistryService(IFileSystem fileSystem, Action<RegistryHive>? onHiveMutated)
    {
        _fileSystem = fileSystem;
        _onHiveMutated = onHiveMutated;
        _roots = new Dictionary<RegistryHive, RegistryNode>
        {
            [RegistryHive.Hklm] = new RegistryNode("HKLM"),
            [RegistryHive.Hkcu] = new RegistryNode("HKCU"),
            [RegistryHive.Hku] = new RegistryNode("HKU"),
            [RegistryHive.Hkcr] = new RegistryNode("HKCR")
        };
    }

    internal object SyncRoot => _sync;

    public bool KeyExists(RegistryHive hive, string subKey, RegistryViewMode view = RegistryViewMode.Default)
    {
        var normalized = NormalizeSubKey(hive, subKey, view);
        lock (_sync)
        {
            return FindNodeLocked(hive, normalized, out _) is not null;
        }
    }

    public void CreateKey(RegistryHive hive, string subKey, RegistryViewMode view = RegistryViewMode.Default)
    {
        var normalized = NormalizeSubKey(hive, subKey, view);
        lock (_sync)
        {
            GetOrCreateNodeLocked(hive, normalized, out var isMounted);
            if (!isMounted)
            {
                NotifyMutated(hive);
            }
        }
    }

    public RegistryValueData? GetValue(
        RegistryHive hive,
        string subKey,
        string valueName,
        RegistryViewMode view = RegistryViewMode.Default)
    {
        ArgumentNullException.ThrowIfNull(valueName);
        var normalized = NormalizeSubKey(hive, subKey, view);
        lock (_sync)
        {
            var node = FindNodeLocked(hive, normalized, out _);
            if (node is null || !node.Values.TryGetValue(valueName, out var found))
            {
                return null;
            }

            return RegistryNode.CloneValue(found);
        }
    }

    public void SetValue(
        RegistryHive hive,
        string subKey,
        RegistryValueData value,
        RegistryViewMode view = RegistryViewMode.Default)
    {
        var validated = RegistryNode.ValidateAndCloneValue(value);
        var normalized = NormalizeSubKey(hive, subKey, view);
        lock (_sync)
        {
            var node = GetOrCreateNodeLocked(hive, normalized, out var isMounted);
            node.Values[validated.Name] = validated;
            if (!isMounted)
            {
                NotifyMutated(hive);
            }
        }
    }

    public bool DeleteValue(
        RegistryHive hive,
        string subKey,
        string valueName,
        RegistryViewMode view = RegistryViewMode.Default)
    {
        ArgumentNullException.ThrowIfNull(valueName);
        var normalized = NormalizeSubKey(hive, subKey, view);
        lock (_sync)
        {
            var node = FindNodeLocked(hive, normalized, out var isMounted);
            if (node is null || !node.Values.Remove(valueName))
            {
                return false;
            }

            if (!isMounted)
            {
                NotifyMutated(hive);
            }

            return true;
        }
    }

    public bool DeleteSubKeyTree(
        RegistryHive hive,
        string subKey,
        RegistryViewMode view = RegistryViewMode.Default)
    {
        var normalized = NormalizeSubKey(hive, subKey, view);
        if (string.IsNullOrEmpty(normalized))
        {
            throw new ArgumentException("Cannot delete an entire root registry hive.", nameof(subKey));
        }

        lock (_sync)
        {
            var segments = normalized.Split('\\');
            if ((hive is RegistryHive.Hklm or RegistryHive.Hku)
                && _mounts.TryGetValue((hive, segments[0]), out var mountedRoot))
            {
                if (segments.Length == 1)
                {
                    throw new InvalidOperationException(
                        $"Cannot delete mounted hive root '{hive}\\{segments[0]}' directly; unload the hive instead.");
                }

                return DeleteChildBySegments(mountedRoot, segments.AsSpan(1));
            }

            var deleted = DeleteChildBySegments(_roots[hive], segments);
            if (deleted)
            {
                NotifyMutated(hive);
            }

            return deleted;
        }
    }

    public IReadOnlyList<string> EnumerateSubKeys(
        RegistryHive hive,
        string subKey,
        RegistryViewMode view = RegistryViewMode.Default)
    {
        var normalized = NormalizeSubKey(hive, subKey, view);
        lock (_sync)
        {
            var node = FindNodeLocked(hive, normalized, out var isMounted);
            if (node is null)
            {
                return [];
            }

            var names = new HashSet<string>(node.SubKeys.Values.Select(k => k.Name), StringComparer.OrdinalIgnoreCase);

            if (!isMounted && string.IsNullOrEmpty(normalized) && hive is RegistryHive.Hklm or RegistryHive.Hku)
            {
                foreach (var mount in _mounts.Keys)
                {
                    if (mount.Root == hive)
                    {
                        names.Add(mount.MountKey);
                    }
                }
            }

            return names.OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToArray();
        }
    }

    public IReadOnlyList<RegistryValueData> EnumerateValues(
        RegistryHive hive,
        string subKey,
        RegistryViewMode view = RegistryViewMode.Default)
    {
        var normalized = NormalizeSubKey(hive, subKey, view);
        lock (_sync)
        {
            var node = FindNodeLocked(hive, normalized, out _);
            if (node is null)
            {
                return [];
            }

            return node.Values.Values
                .OrderBy(v => v.Name, StringComparer.OrdinalIgnoreCase)
                .Select(RegistryNode.CloneValue)
                .ToArray();
        }
    }

    public Task<RegistryKeySnapshot?> ExportSubtreeAsync(
        RegistryHive hive,
        string subKey,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var normalized = NormalizeSubKey(hive, subKey, RegistryViewMode.Default);
        lock (_sync)
        {
            var node = FindNodeLocked(hive, normalized, out _);
            return Task.FromResult(node?.ToPublicSnapshot(hive, normalized));
        }
    }

    public Task ImportSubtreeAsync(
        RegistryKeySnapshot snapshot,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        cancellationToken.ThrowIfCancellationRequested();

        var normalized = NormalizeSubKey(snapshot.Hive, snapshot.SubKey, RegistryViewMode.Default);
        lock (_sync)
        {
            var target = GetOrCreateNodeLocked(snapshot.Hive, normalized, out var isMounted);
            ApplyPublicSnapshotLocked(target, snapshot);
            if (!isMounted)
            {
                NotifyMutated(snapshot.Hive);
            }
        }

        return Task.CompletedTask;
    }

    public async Task SaveBinaryHiveAsync(
        RegistryHive hive,
        string subKey,
        string destinationFilePath,
        CancellationToken cancellationToken = default)
    {
        var normalizedDest = WindowsPathNormalizer.Normalize(destinationFilePath);
        if (_fileSystem.FileExists(normalizedDest))
        {
            throw new IOException($"Target hive snapshot file already exists: '{normalizedDest}'.");
        }

        var normalizedSubKey = NormalizeSubKey(hive, subKey, RegistryViewMode.Default);
        PersistedRegistryKeySnapshot persisted;
        lock (_sync)
        {
            var node = FindNodeLocked(hive, normalizedSubKey, out _)
                ?? throw new KeyNotFoundException($"Registry key '{hive}\\{normalizedSubKey}' does not exist.");
            persisted = node.ToPersistedSnapshot(string.Empty);
        }

        var json = SandboxJsonStore.Serialize(persisted);
        await _fileSystem.WriteAllTextAsync(normalizedDest, json, cancellationToken).ConfigureAwait(false);
    }

    public async Task RestoreBinaryHiveAsync(
        RegistryHive hive,
        string subKey,
        string sourceFilePath,
        CancellationToken cancellationToken = default)
    {
        var normalizedSrc = WindowsPathNormalizer.Normalize(sourceFilePath);
        var json = await _fileSystem.ReadAllTextAsync(normalizedSrc, cancellationToken).ConfigureAwait(false);
        var persisted = SandboxJsonStore.Deserialize<PersistedRegistryKeySnapshot>(json);
        var restoredTree = RegistryNode.FromPersistedSnapshot(persisted, ExtractLeafNameOrRoot(subKey));

        var normalizedSubKey = NormalizeSubKey(hive, subKey, RegistryViewMode.Default);
        lock (_sync)
        {
            var target = GetOrCreateNodeLocked(hive, normalizedSubKey, out var isMounted);
            target.Values.Clear();
            target.SubKeys.Clear();
            foreach (var kvp in restoredTree.Values)
            {
                target.Values[kvp.Key] = RegistryNode.CloneValue(kvp.Value);
            }

            foreach (var kvp in restoredTree.SubKeys)
            {
                target.SubKeys[kvp.Key] = kvp.Value;
            }

            if (!isMounted)
            {
                NotifyMutated(hive);
            }
        }
    }

    internal PersistedRegistryKeySnapshot ExportRootForPersistence(RegistryHive hive)
    {
        lock (_sync)
        {
            return _roots[hive].ToPersistedSnapshot(string.Empty);
        }
    }

    internal void LoadRootFromPersistence(RegistryHive hive, PersistedRegistryKeySnapshot snapshot)
    {
        lock (_sync)
        {
            _roots[hive] = RegistryNode.FromPersistedSnapshot(snapshot, hive.ToString().ToUpperInvariant());
        }
    }

    internal bool HasDirectSubKeyLocked(RegistryHive hive, string subKeyName)
    {
        return _roots[hive].SubKeys.ContainsKey(subKeyName);
    }

    internal void RegisterMountLocked(RegistryHive mountRoot, string mountKeyName, RegistryNode rootNode)
    {
        _mounts[(mountRoot, mountKeyName)] = rootNode;
    }

    internal void UnregisterMountLocked(RegistryHive mountRoot, string mountKeyName)
    {
        _mounts.Remove((mountRoot, mountKeyName));
    }

    internal static string NormalizeRelativeSubKey(string subKey)
    {
        ArgumentNullException.ThrowIfNull(subKey);
        for (var i = 0; i < subKey.Length; i++)
        {
            var c = subKey[i];
            if (c == '\0' || c < 0x20 || c == 0x7F)
            {
                throw new ArgumentException("Registry subkey contains invalid control or null character.", nameof(subKey));
            }
        }

        var parts = subKey.Replace('/', '\\').Split('\\', StringSplitOptions.RemoveEmptyEntries);
        return string.Join('\\', parts);
    }

    private static string NormalizeSubKey(RegistryHive hive, string subKey, RegistryViewMode view)
    {
        const string hklmSoftware = "SOFTWARE";
        const string hklmSoftwarePrefix = @"SOFTWARE\";
        const string hklmWow64Node = @"SOFTWARE\WOW6432Node";
        const string hklmWow64NodePrefix = @"SOFTWARE\WOW6432Node\";
        const string hkcuClasses = @"Software\Classes";
        const string hkcuClassesPrefix = @"Software\Classes\";
        const string hkcuClassesWow64 = @"Software\Classes\WOW6432Node";
        const string hkcuClassesWow64Prefix = @"Software\Classes\WOW6432Node\";

        var normalized = NormalizeRelativeSubKey(subKey);
        if (view != RegistryViewMode.Registry32)
        {
            return normalized;
        }

        if (hive == RegistryHive.Hklm)
        {
            if (string.Equals(normalized, hklmSoftware, StringComparison.OrdinalIgnoreCase))
            {
                return hklmWow64Node;
            }

            if (normalized.StartsWith(hklmSoftwarePrefix, StringComparison.OrdinalIgnoreCase)
                && !string.Equals(normalized, hklmWow64Node, StringComparison.OrdinalIgnoreCase)
                && !normalized.StartsWith(hklmWow64NodePrefix, StringComparison.OrdinalIgnoreCase))
            {
                return $@"{hklmWow64NodePrefix}{normalized[hklmSoftwarePrefix.Length..]}";
            }
        }
        else if (hive == RegistryHive.Hkcu)
        {
            // Windows 10/11 x64 Registry Redirector: HKCU\Software is shared; only HKCU\Software\Classes redirects under Registry32.
            if (string.Equals(normalized, hkcuClasses, StringComparison.OrdinalIgnoreCase))
            {
                return hkcuClassesWow64;
            }

            if (normalized.StartsWith(hkcuClassesPrefix, StringComparison.OrdinalIgnoreCase)
                && !string.Equals(normalized, hkcuClassesWow64, StringComparison.OrdinalIgnoreCase)
                && !normalized.StartsWith(hkcuClassesWow64Prefix, StringComparison.OrdinalIgnoreCase))
            {
                return $@"{hkcuClassesWow64Prefix}{normalized[hkcuClassesPrefix.Length..]}";
            }
        }

        return normalized;
    }

    private RegistryNode? FindNodeLocked(RegistryHive hive, string normalizedSubKey, out bool isMounted)
    {
        isMounted = false;
        if (string.IsNullOrEmpty(normalizedSubKey))
        {
            return _roots[hive];
        }

        var segments = normalizedSubKey.Split('\\');
        RegistryNode current;
        var startIndex = 0;

        if ((hive is RegistryHive.Hklm or RegistryHive.Hku)
            && _mounts.TryGetValue((hive, segments[0]), out var mountedRoot))
        {
            isMounted = true;
            current = mountedRoot;
            startIndex = 1;
        }
        else
        {
            current = _roots[hive];
        }

        for (var i = startIndex; i < segments.Length; i++)
        {
            if (!current.SubKeys.TryGetValue(segments[i], out var next))
            {
                return null;
            }

            current = next;
        }

        return current;
    }

    private RegistryNode GetOrCreateNodeLocked(RegistryHive hive, string normalizedSubKey, out bool isMounted)
    {
        isMounted = false;
        if (string.IsNullOrEmpty(normalizedSubKey))
        {
            return _roots[hive];
        }

        var segments = normalizedSubKey.Split('\\');
        RegistryNode current;
        var startIndex = 0;

        if ((hive is RegistryHive.Hklm or RegistryHive.Hku)
            && _mounts.TryGetValue((hive, segments[0]), out var mountedRoot))
        {
            isMounted = true;
            current = mountedRoot;
            startIndex = 1;
        }
        else
        {
            current = _roots[hive];
        }

        for (var i = startIndex; i < segments.Length; i++)
        {
            if (!current.SubKeys.TryGetValue(segments[i], out var next))
            {
                next = new RegistryNode(segments[i]);
                current.SubKeys[segments[i]] = next;
            }

            current = next;
        }

        return current;
    }

    private static bool DeleteChildBySegments(RegistryNode root, ReadOnlySpan<string> segments)
    {
        var current = root;
        for (var i = 0; i < segments.Length - 1; i++)
        {
            if (!current.SubKeys.TryGetValue(segments[i], out var next))
            {
                return false;
            }

            current = next;
        }

        return current.SubKeys.Remove(segments[^1]);
    }

    private static void ApplyPublicSnapshotLocked(RegistryNode target, RegistryKeySnapshot snapshot)
    {
        foreach (var value in snapshot.Values)
        {
            var validated = RegistryNode.ValidateAndCloneValue(value);
            target.Values[validated.Name] = validated;
        }

        foreach (var childSnap in snapshot.SubKeys)
        {
            var leaf = ExtractLeafNameOrRoot(childSnap.SubKey);
            if (string.IsNullOrEmpty(leaf))
            {
                continue;
            }

            if (!target.SubKeys.TryGetValue(leaf, out var childNode))
            {
                childNode = new RegistryNode(leaf);
                target.SubKeys[leaf] = childNode;
            }

            ApplyPublicSnapshotLocked(childNode, childSnap);
        }
    }

    private void NotifyMutated(RegistryHive hive)
    {
        if (hive is RegistryHive.Hklm or RegistryHive.Hkcu)
        {
            _onHiveMutated?.Invoke(hive);
        }
    }

    private static string ExtractLeafNameOrRoot(string subKey)
    {
        var normalized = NormalizeRelativeSubKey(subKey);
        var idx = normalized.LastIndexOf('\\');
        return idx >= 0 ? normalized[(idx + 1)..] : normalized;
    }

    private sealed class MountKeyComparer : IEqualityComparer<(RegistryHive Root, string MountKey)>
    {
        public bool Equals((RegistryHive Root, string MountKey) x, (RegistryHive Root, string MountKey) y)
        {
            return x.Root == y.Root && string.Equals(x.MountKey, y.MountKey, StringComparison.OrdinalIgnoreCase);
        }

        public int GetHashCode((RegistryHive Root, string MountKey) obj)
        {
            return HashCode.Combine(obj.Root, StringComparer.OrdinalIgnoreCase.GetHashCode(obj.MountKey));
        }
    }
}
