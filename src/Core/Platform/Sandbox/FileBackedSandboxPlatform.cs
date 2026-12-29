using System.Text.Json;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;

namespace WinShift.Core.Platform.Sandbox;

/// <summary>
/// Disk-persisted host-safe sandbox platform (<c>--sandbox-root &lt;dir&gt;</c>).
/// Implements the exact <c>PROJECT.md</c> directory layout strictly inside <c>&lt;sandbox-root&gt;</c>
/// with zero host OS mutation and full state persistence across fresh instances.
/// </summary>
public sealed class FileBackedSandboxPlatform : IPlatformServices, IDisposable
{
    private const string DefaultNtuserWindowsPath = @"C:\Users\Default\NTUSER.DAT";

    private readonly object _stateSync = new();
    private readonly object _persistSync = new();
    private readonly SandboxPathGuard _guard;
    private readonly string _hklmJsonPath;
    private readonly string _hkcuJsonPath;
    private readonly string _defaultNtuserJsonPath;
    private readonly string _profilesJsonPath;
    private readonly string _appsJsonPath;
    private readonly string _stateJsonPath;

    private readonly PersistedProfilesDocument _profilesDocument;
    private readonly PersistedAppsDocument _appsDocument;
    private readonly PersistedSystemState _systemState;
    private readonly bool _initialized;
    private bool _disposed;

    public FileBackedSandboxPlatform(
        string sandboxRoot,
        IReadOnlyList<SandboxVolumeDefinition>? customVolumes = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxRoot);

        var volumeMap = new SandboxVolumeMap(customVolumes);
        _guard = new SandboxPathGuard(sandboxRoot, volumeMap);

        foreach (var vol in volumeMap.RegisteredVolumes)
        {
            var volDir = _guard.ResolveInternalHostPath("drives", vol.HostFolderName);
            Directory.CreateDirectory(volDir);
        }

        var registryDir = _guard.ResolveInternalHostPath("registry");
        var systemDir = _guard.ResolveInternalHostPath("system");
        Directory.CreateDirectory(registryDir);
        Directory.CreateDirectory(systemDir);

        _hklmJsonPath = _guard.ResolveInternalHostPath("registry", "hklm.json");
        _hkcuJsonPath = _guard.ResolveInternalHostPath("registry", "hkcu.json");
        _defaultNtuserJsonPath = _guard.ResolveInternalHostPath("registry", "default-ntuser.json");
        _profilesJsonPath = _guard.ResolveInternalHostPath("system", "profiles.json");
        _appsJsonPath = _guard.ResolveInternalHostPath("system", "apps.json");
        _stateJsonPath = _guard.ResolveInternalHostPath("system", "state.json");

        _systemState = SandboxJsonStore.LoadOrCreate(_guard, _stateJsonPath, PersistedSystemState.CreateDefault);
        _systemState.EnsureCaseInsensitiveDictionaries();
        _profilesDocument = SandboxJsonStore.LoadOrCreate(_guard, _profilesJsonPath, () => new PersistedProfilesDocument
        {
            Profiles =
            [
                new UserProfileInfo(
                    _systemState.CurrentUser,
                    _systemState.SellerSid,
                    $@"C:\Users\{_systemState.CurrentUser}",
                    IsLoaded: true,
                    IsSpecial: false,
                    IsAdministrator: true,
                    IsMicrosoftAccountLinked: false)
            ]
        });
        _appsDocument = SandboxJsonStore.LoadOrCreate(_guard, _appsJsonPath, static () => new PersistedAppsDocument());

        var hklmSnapshot = SandboxJsonStore.LoadOrCreate(_guard, _hklmJsonPath, static () => new PersistedRegistryKeySnapshot());
        var hkcuSnapshot = SandboxJsonStore.LoadOrCreate(_guard, _hkcuJsonPath, static () => new PersistedRegistryKeySnapshot());

        Clock = new InMemoryClock(_systemState, SaveSystemState, _stateSync);
        FileSystem = new SandboxFileSystem(_guard, _systemState, SaveSystemState, _stateSync, OnSandboxFileWritten);
        VolumeProvider = new InMemoryVolumeProvider(volumeMap, _systemState, Clock, SaveSystemState, _stateSync);
        RegistryService = new InMemoryRegistryService(FileSystem, SaveRegistryHive);
        RegistryService.LoadRootFromPersistence(RegistryHive.Hklm, hklmSnapshot);
        RegistryService.LoadRootFromPersistence(RegistryHive.Hkcu, hkcuSnapshot);

        // Enforce containment and synchronize Default\NTUSER.DAT <-> registry/default-ntuser.json on startup.
        SynchronizeDefaultNtuserOnStartup();

        RegistryHiveManager = new InMemoryRegistryHiveManager(
            FileSystem,
            RegistryService,
            LoadHiveOverride,
            OnHiveFlushed);

        UserProfileManager = new InMemoryUserProfileManager(FileSystem, RegistryService, _profilesDocument, SaveProfiles);
        AppInventoryProvider = new InMemoryAppInventoryProvider(_appsDocument, SaveApps);
        SystemStateProvider = new InMemorySystemStateProvider(FileSystem, RegistryService, Clock, _systemState, SaveSystemState, _stateSync);
        VssIntegrationService = new InMemoryVssIntegrationService(FileSystem, Clock, _systemState, SaveSystemState, _stateSync);
        PrivilegeChecker = new InMemoryPrivilegeChecker(_systemState, SaveSystemState, _stateSync);
        ProcessRunner = new InMemoryProcessRunner();
        EnvironmentProvider = new InMemoryEnvironmentProvider(_systemState, SaveSystemState, _stateSync);
        _initialized = true;
    }

    public string SandboxRoot => _guard.CanonicalSandboxRoot;

    public bool IsSandbox => true;

    public SandboxFileSystem FileSystem { get; }

    public InMemoryVolumeProvider VolumeProvider { get; }

    public InMemoryRegistryService RegistryService { get; }

    public InMemoryRegistryHiveManager RegistryHiveManager { get; }

    public InMemoryUserProfileManager UserProfileManager { get; }

    public InMemoryAppInventoryProvider AppInventoryProvider { get; }

    public InMemorySystemStateProvider SystemStateProvider { get; }

    public InMemoryVssIntegrationService VssIntegrationService { get; }

    public InMemoryPrivilegeChecker PrivilegeChecker { get; }

    public InMemoryProcessRunner ProcessRunner { get; }

    public InMemoryEnvironmentProvider EnvironmentProvider { get; }

    public InMemoryClock Clock { get; }

    IFileSystem IPlatformServices.FileSystem => FileSystem;

    IVolumeProvider IPlatformServices.VolumeProvider => VolumeProvider;

    IRegistryService IPlatformServices.RegistryService => RegistryService;

    IRegistryHiveManager IPlatformServices.RegistryHiveManager => RegistryHiveManager;

    IUserProfileManager IPlatformServices.UserProfileManager => UserProfileManager;

    IAppInventoryProvider IPlatformServices.AppInventoryProvider => AppInventoryProvider;

    ISystemStateProvider IPlatformServices.SystemStateProvider => SystemStateProvider;

    IVssIntegrationService IPlatformServices.VssIntegrationService => VssIntegrationService;

    IPrivilegeChecker IPlatformServices.PrivilegeChecker => PrivilegeChecker;

    IProcessRunner IPlatformServices.ProcessRunner => ProcessRunner;

    IEnvironmentProvider IPlatformServices.EnvironmentProvider => EnvironmentProvider;

    IClock IPlatformServices.Clock => Clock;

    /// <summary>
    /// Unloads any active mounted hives cleanly without deleting <see cref="SandboxRoot"/>.
    /// </summary>
    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        RegistryHiveManager.UnloadAllActiveHives();
    }

    private void SynchronizeDefaultNtuserOnStartup()
    {
        _guard.EnsureHostPathContainedAndNotSymlink(_defaultNtuserJsonPath);
        var ntuserEntry = FileSystem.GetEntryInfo(DefaultNtuserWindowsPath);
        var hasDefaultJson = File.Exists(_defaultNtuserJsonPath);

        if (!hasDefaultJson && ntuserEntry is { IsDirectory: false, SizeBytes: > 0 })
        {
            var ntuserText = FileSystem.ReadAllTextAsync(DefaultNtuserWindowsPath).GetAwaiter().GetResult();
            if (!string.IsNullOrWhiteSpace(ntuserText))
            {
                var preSeededSnapshot = SandboxJsonStore.Deserialize<PersistedRegistryKeySnapshot>(ntuserText);
                SandboxJsonStore.SaveAtomic(_guard, _defaultNtuserJsonPath, preSeededSnapshot);
                return;
            }
        }

        if (hasDefaultJson)
        {
            var jsonInfo = new FileInfo(_defaultNtuserJsonPath);
            var jsonTimeUtc = new DateTimeOffset(jsonInfo.LastWriteTimeUtc, TimeSpan.Zero);
            var jsonText = File.ReadAllText(_defaultNtuserJsonPath);
            var snapshot = string.IsNullOrWhiteSpace(jsonText)
                ? new PersistedRegistryKeySnapshot()
                : SandboxJsonStore.Deserialize<PersistedRegistryKeySnapshot>(jsonText);

            if (string.IsNullOrWhiteSpace(jsonText))
            {
                SandboxJsonStore.SaveAtomic(_guard, _defaultNtuserJsonPath, snapshot);
            }

            if (ntuserEntry is null
                || (!ntuserEntry.IsDirectory && (ntuserEntry.SizeBytes == 0 || jsonTimeUtc > ntuserEntry.LastWriteTimeUtc)))
            {
                FileSystem.WriteAllTextAsync(
                    DefaultNtuserWindowsPath,
                    SandboxJsonStore.Serialize(snapshot)).GetAwaiter().GetResult();
            }

            return;
        }

        var emptySnapshot = new PersistedRegistryKeySnapshot();
        SandboxJsonStore.SaveAtomic(_guard, _defaultNtuserJsonPath, emptySnapshot);
        if (ntuserEntry is not { IsDirectory: true })
        {
            FileSystem.WriteAllTextAsync(
                DefaultNtuserWindowsPath,
                SandboxJsonStore.Serialize(emptySnapshot)).GetAwaiter().GetResult();
        }
    }

    private void OnSandboxFileWritten(string canonicalPath)
    {
        if (!_initialized || !WindowsPathNormalizer.AreEqual(canonicalPath, DefaultNtuserWindowsPath))
        {
            return;
        }

        lock (_persistSync)
        {
            _guard.EnsureHostPathContainedAndNotSymlink(_defaultNtuserJsonPath);
            var entry = FileSystem.GetEntryInfo(DefaultNtuserWindowsPath);
            if (entry is not { IsDirectory: false, SizeBytes: > 0 })
            {
                return;
            }

            try
            {
                var text = FileSystem.ReadAllTextAsync(DefaultNtuserWindowsPath).GetAwaiter().GetResult();
                if (!string.IsNullOrWhiteSpace(text))
                {
                    var snapshot = SandboxJsonStore.Deserialize<PersistedRegistryKeySnapshot>(text);
                    SandboxJsonStore.SaveAtomic(_guard, _defaultNtuserJsonPath, snapshot);
                }
            }
            catch (JsonException)
            {
                // Intentionally malformed hive files remain unsynced so LoadHive rejects them directly.
            }
            catch (InvalidDataException)
            {
                // Intentionally invalid hive snapshots remain unsynced so LoadHive rejects them directly.
            }
        }
    }

    private PersistedRegistryKeySnapshot? LoadHiveOverride(string canonicalHiveFilePath)
    {
        if (!WindowsPathNormalizer.AreEqual(canonicalHiveFilePath, DefaultNtuserWindowsPath))
        {
            return null;
        }

        lock (_persistSync)
        {
            // Enforce strict symlink containment on registry/default-ntuser.json before loading Default\NTUSER.DAT.
            _guard.EnsureHostPathContainedAndNotSymlink(_defaultNtuserJsonPath);
            // Leave C:\Users\Default\NTUSER.DAT authoritative so CopyFile restores, equal-tick writes, and deletions behave faithfully.
            return null;
        }
    }

    private void OnHiveFlushed(string canonicalHiveFilePath, PersistedRegistryKeySnapshot snapshot)
    {
        if (!WindowsPathNormalizer.AreEqual(canonicalHiveFilePath, DefaultNtuserWindowsPath))
        {
            return;
        }

        lock (_persistSync)
        {
            SandboxJsonStore.SaveAtomic(_guard, _defaultNtuserJsonPath, snapshot);
        }
    }

    private void SaveRegistryHive(RegistryHive hive)
    {
        if (hive == RegistryHive.Hklm)
        {
            var snap = RegistryService.ExportRootForPersistence(RegistryHive.Hklm);
            lock (_persistSync)
            {
                SandboxJsonStore.SaveAtomic(_guard, _hklmJsonPath, snap);
            }
        }
        else if (hive == RegistryHive.Hkcu)
        {
            var snap = RegistryService.ExportRootForPersistence(RegistryHive.Hkcu);
            lock (_persistSync)
            {
                SandboxJsonStore.SaveAtomic(_guard, _hkcuJsonPath, snap);
            }
        }
    }

    private void SaveProfiles()
    {
        lock (_persistSync)
        {
            SandboxJsonStore.SaveAtomic(_guard, _profilesJsonPath, _profilesDocument);
        }
    }

    private void SaveApps()
    {
        lock (_persistSync)
        {
            SandboxJsonStore.SaveAtomic(_guard, _appsJsonPath, _appsDocument);
        }
    }

    private void SaveSystemState()
    {
        lock (_stateSync)
        {
            lock (_persistSync)
            {
                SandboxJsonStore.SaveAtomic(_guard, _stateJsonPath, _systemState);
            }
        }
    }
}
