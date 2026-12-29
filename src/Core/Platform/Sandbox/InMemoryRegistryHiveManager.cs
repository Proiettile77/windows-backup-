using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;

namespace WinShift.Core.Platform.Sandbox;

public sealed class InMemoryRegistryHiveManager : IRegistryHiveManager
{
    private static readonly HashSet<string> ReservedSystemHiveNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "SOFTWARE",
        "SYSTEM",
        "SAM",
        "SECURITY",
        "HARDWARE",
        "BCD00000000",
        "COMPONENTS",
        "DRIVERS",
        ".DEFAULT"
    };

    private readonly IFileSystem _fileSystem;
    private readonly InMemoryRegistryService _registryService;
    private readonly Func<string, PersistedRegistryKeySnapshot?>? _onHiveLoadOverride;
    private readonly Action<string, PersistedRegistryKeySnapshot>? _onHiveFlushed;

    private readonly Dictionary<string, InMemoryMountedHive> _activeMountsByKey =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, InMemoryMountedHive> _activeMountsByFile =
        new(WindowsPathNormalizer.PathComparer);

    public InMemoryRegistryHiveManager(
        IFileSystem fileSystem,
        InMemoryRegistryService registryService)
        : this(fileSystem, registryService, null, null)
    {
    }

    internal InMemoryRegistryHiveManager(
        IFileSystem fileSystem,
        InMemoryRegistryService registryService,
        Func<string, PersistedRegistryKeySnapshot?>? onHiveLoadOverride,
        Action<string, PersistedRegistryKeySnapshot>? onHiveFlushed)
    {
        _fileSystem = fileSystem ?? throw new ArgumentNullException(nameof(fileSystem));
        _registryService = registryService ?? throw new ArgumentNullException(nameof(registryService));
        _onHiveLoadOverride = onHiveLoadOverride;
        _onHiveFlushed = onHiveFlushed;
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

        ValidateMountKeyName(mountKeyName);
        var compositeKey = FormatMountKey(mountRoot, mountKeyName);

        lock (_registryService.SyncRoot)
        {
            if (_activeMountsByKey.ContainsKey(compositeKey))
            {
                throw new InvalidOperationException($"Mount key '{compositeKey}' is already in use.");
            }

            if (_registryService.HasDirectSubKeyLocked(mountRoot, mountKeyName))
            {
                throw new InvalidOperationException(
                    $"Target mount key '{compositeKey}' already exists in the registry; RegLoadKeyW cannot mount over an existing subkey.");
            }

            if (_activeMountsByFile.ContainsKey(canonicalFilePath))
            {
                throw new InvalidOperationException($"Hive file '{canonicalFilePath}' is already mounted.");
            }

            var rootNode = LoadHiveNode(canonicalFilePath, mountKeyName);
            var mounted = new InMemoryMountedHive(
                this,
                _registryService.SyncRoot,
                canonicalFilePath,
                mountKeyName,
                mountRoot,
                rootNode);

            _registryService.RegisterMountLocked(mountRoot, mountKeyName, rootNode);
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
        lock (_registryService.SyncRoot)
        {
            return _activeMountsByKey.ContainsKey(compositeKey);
        }
    }

    public IReadOnlyList<string> GetActiveMountKeys()
    {
        lock (_registryService.SyncRoot)
        {
            return _activeMountsByKey.Keys
                .OrderBy(k => k, StringComparer.OrdinalIgnoreCase)
                .ToArray();
        }
    }

    internal void UnloadAllActiveHives()
    {
        InMemoryMountedHive[] active;
        lock (_registryService.SyncRoot)
        {
            active = _activeMountsByKey.Values.ToArray();
        }

        foreach (var hive in active)
        {
            hive.Unload();
        }
    }

    internal void FlushAndDetach(InMemoryMountedHive mounted, RegistryNode rootNode)
    {
        var compositeKey = FormatMountKey(mounted.MountRoot, mounted.MountKeyName);
        try
        {
            var snapshot = rootNode.ToPersistedSnapshot(string.Empty);
            var json = SandboxJsonStore.Serialize(snapshot);
            _fileSystem.WriteAllTextAsync(mounted.HiveFilePath, json).GetAwaiter().GetResult();
            _onHiveFlushed?.Invoke(mounted.HiveFilePath, snapshot);
        }
        finally
        {
            _registryService.UnregisterMountLocked(mounted.MountRoot, mounted.MountKeyName);
            _activeMountsByKey.Remove(compositeKey);
            _activeMountsByFile.Remove(mounted.HiveFilePath);
        }
    }

    private RegistryNode LoadHiveNode(string canonicalFilePath, string mountKeyName)
    {
        var overrideSnapshot = _onHiveLoadOverride?.Invoke(canonicalFilePath);
        if (overrideSnapshot is not null)
        {
            return RegistryNode.FromPersistedSnapshot(overrideSnapshot, mountKeyName);
        }

        if (!_fileSystem.FileExists(canonicalFilePath))
        {
            throw new FileNotFoundException($"Registry hive file not found: '{canonicalFilePath}'.", canonicalFilePath);
        }

        var content = _fileSystem.ReadAllTextAsync(canonicalFilePath).GetAwaiter().GetResult();
        if (string.IsNullOrWhiteSpace(content))
        {
            return new RegistryNode(mountKeyName);
        }

        var persisted = SandboxJsonStore.Deserialize<PersistedRegistryKeySnapshot>(content);
        return RegistryNode.FromPersistedSnapshot(persisted, mountKeyName);
    }

    private static string FormatMountKey(RegistryHive mountRoot, string mountKeyName) =>
        $@"{mountRoot.ToString().ToUpperInvariant()}\{mountKeyName}";

    private static void ValidateMountKeyName(string mountKeyName)
    {
        if (string.IsNullOrWhiteSpace(mountKeyName))
        {
            throw new ArgumentException("Mount key name cannot be empty or whitespace.", nameof(mountKeyName));
        }

        if (mountKeyName.Trim() != mountKeyName)
        {
            throw new ArgumentException(
                $"Mount key name '{mountKeyName}' cannot contain leading or trailing whitespace.",
                nameof(mountKeyName));
        }

        if (mountKeyName is "." or "..")
        {
            throw new ArgumentException(
                $"Mount key name '{mountKeyName}' cannot be '.' or '..'.",
                nameof(mountKeyName));
        }

        foreach (var c in mountKeyName)
        {
            if (c is '\\' or '/' or '\0' || c < 0x20 || c == 0x7F)
            {
                throw new ArgumentException(
                    $"Mount key name '{mountKeyName}' must be a single valid registry subkey segment.",
                    nameof(mountKeyName));
            }
        }

        if (ReservedSystemHiveNames.Contains(mountKeyName))
        {
            throw new ArgumentException(
                $"Mount key name '{mountKeyName}' is a reserved Windows system hive name.",
                nameof(mountKeyName));
        }
    }
}

public sealed class InMemoryMountedHive : IMountedHive
{
    private readonly InMemoryRegistryHiveManager _manager;
    private readonly object _sync;
    private readonly RegistryNode _rootNode;
    private bool _unloaded;

    internal InMemoryMountedHive(
        InMemoryRegistryHiveManager manager,
        object sync,
        string hiveFilePath,
        string mountKeyName,
        RegistryHive mountRoot,
        RegistryNode rootNode)
    {
        _manager = manager;
        _sync = sync;
        HiveFilePath = hiveFilePath;
        MountKeyName = mountKeyName;
        MountRoot = mountRoot;
        _rootNode = rootNode;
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
        var normalized = InMemoryRegistryService.NormalizeRelativeSubKey(subKey);
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_unloaded, this);
            return FindNodeLocked(normalized) is not null;
        }
    }

    public void CreateKey(string subKey)
    {
        var normalized = InMemoryRegistryService.NormalizeRelativeSubKey(subKey);
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_unloaded, this);
            GetOrCreateNodeLocked(normalized);
        }
    }

    public RegistryValueData? GetValue(string subKey, string valueName)
    {
        ArgumentNullException.ThrowIfNull(valueName);
        var normalized = InMemoryRegistryService.NormalizeRelativeSubKey(subKey);
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_unloaded, this);
            var node = FindNodeLocked(normalized);
            if (node is null || !node.Values.TryGetValue(valueName, out var found))
            {
                return null;
            }

            return RegistryNode.CloneValue(found);
        }
    }

    public void SetValue(string subKey, RegistryValueData value)
    {
        var validated = RegistryNode.ValidateAndCloneValue(value);
        var normalized = InMemoryRegistryService.NormalizeRelativeSubKey(subKey);
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_unloaded, this);
            var node = GetOrCreateNodeLocked(normalized);
            node.Values[validated.Name] = validated;
        }
    }

    public bool DeleteValue(string subKey, string valueName)
    {
        ArgumentNullException.ThrowIfNull(valueName);
        var normalized = InMemoryRegistryService.NormalizeRelativeSubKey(subKey);
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_unloaded, this);
            var node = FindNodeLocked(normalized);
            return node is not null && node.Values.Remove(valueName);
        }
    }

    public bool DeleteSubKeyTree(string subKey)
    {
        var normalized = InMemoryRegistryService.NormalizeRelativeSubKey(subKey);
        if (string.IsNullOrEmpty(normalized))
        {
            throw new ArgumentException("Cannot delete the mounted hive root itself.", nameof(subKey));
        }

        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_unloaded, this);
            var segments = normalized.Split('\\');
            var current = _rootNode;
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
    }

    public IReadOnlyList<string> EnumerateSubKeys(string subKey)
    {
        var normalized = InMemoryRegistryService.NormalizeRelativeSubKey(subKey);
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_unloaded, this);
            var node = FindNodeLocked(normalized);
            if (node is null)
            {
                return [];
            }

            return node.SubKeys.Values
                .Select(k => k.Name)
                .OrderBy(n => n, StringComparer.OrdinalIgnoreCase)
                .ToArray();
        }
    }

    public IReadOnlyList<RegistryValueData> EnumerateValues(string subKey)
    {
        var normalized = InMemoryRegistryService.NormalizeRelativeSubKey(subKey);
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_unloaded, this);
            var node = FindNodeLocked(normalized);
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
                _manager.FlushAndDetach(this, _rootNode);
            }
            finally
            {
                _unloaded = true;
            }
        }
    }

    private RegistryNode? FindNodeLocked(string normalizedSubKey)
    {
        if (string.IsNullOrEmpty(normalizedSubKey))
        {
            return _rootNode;
        }

        var current = _rootNode;
        foreach (var segment in normalizedSubKey.Split('\\'))
        {
            if (!current.SubKeys.TryGetValue(segment, out var next))
            {
                return null;
            }

            current = next;
        }

        return current;
    }

    private RegistryNode GetOrCreateNodeLocked(string normalizedSubKey)
    {
        if (string.IsNullOrEmpty(normalizedSubKey))
        {
            return _rootNode;
        }

        var current = _rootNode;
        foreach (var segment in normalizedSubKey.Split('\\'))
        {
            if (!current.SubKeys.TryGetValue(segment, out var next))
            {
                next = new RegistryNode(segment);
                current.SubKeys[segment] = next;
            }

            current = next;
        }

        return current;
    }
}
