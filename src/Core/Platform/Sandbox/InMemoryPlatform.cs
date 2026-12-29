using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;

namespace WinShift.Core.Platform.Sandbox;

/// <summary>
/// Composite in-memory PAL facade for fast, deterministic, zero-host-mutation unit and contract tests.
/// </summary>
public sealed class InMemoryPlatform : IPlatformServices
{
    public InMemoryPlatform(
        DateTimeOffset? initialUtcNow = null,
        string currentUser = "Seller",
        string currentUserSid = "S-1-5-21-1000-2000-3000-1001",
        string machineName = "WINSHIFT-SANDBOX",
        bool isElevated = false,
        IReadOnlyList<SandboxVolumeDefinition>? customVolumes = null)
    {
        var state = PersistedSystemState.CreateDefault();
        state.CurrentUser = currentUser;
        state.SellerSid = currentUserSid;
        state.MachineName = machineName;
        state.IsElevated = isElevated;
        state.FixedUtcNow = initialUtcNow ?? InMemoryClock.DefaultInitialTime;

        var profilesDoc = new PersistedProfilesDocument
        {
            Profiles =
            [
                new UserProfileInfo(
                    currentUser,
                    currentUserSid,
                    $@"C:\Users\{currentUser}",
                    IsLoaded: true,
                    IsSpecial: false,
                    IsAdministrator: true,
                    IsMicrosoftAccountLinked: false)
            ]
        };

        var appsDoc = new PersistedAppsDocument();
        var volumeMap = new SandboxVolumeMap(customVolumes);
        var stateSync = new object();

        Clock = new InMemoryClock(state, () => { }, stateSync);
        FileSystem = new InMemoryFileSystem(Clock);
        VolumeProvider = new InMemoryVolumeProvider(volumeMap, state, Clock, null, stateSync);
        RegistryService = new InMemoryRegistryService(FileSystem, null);
        RegistryHiveManager = new InMemoryRegistryHiveManager(FileSystem, RegistryService, null, null);
        UserProfileManager = new InMemoryUserProfileManager(FileSystem, RegistryService, profilesDoc, null);
        AppInventoryProvider = new InMemoryAppInventoryProvider(appsDoc, null);
        SystemStateProvider = new InMemorySystemStateProvider(FileSystem, RegistryService, Clock, state, null, stateSync);
        VssIntegrationService = new InMemoryVssIntegrationService(FileSystem, Clock, state, null, stateSync);
        PrivilegeChecker = new InMemoryPrivilegeChecker(state, null, stateSync);
        ProcessRunner = new InMemoryProcessRunner();
        EnvironmentProvider = new InMemoryEnvironmentProvider(state, null, stateSync);

        FileSystem.CreateDirectory($@"C:\Users\{currentUser}");
        FileSystem.CreateDirectory(@"C:\Users\Default");
    }

    public bool IsSandbox => true;

    public InMemoryFileSystem FileSystem { get; }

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
}
