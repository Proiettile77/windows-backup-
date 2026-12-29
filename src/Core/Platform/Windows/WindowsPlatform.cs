using WinShift.Core.Abstractions.Platform;

namespace WinShift.Core.Platform.Windows;

/// <summary>
/// Composite production Windows 10/11 platform facade implementing <see cref="IPlatformServices"/>
/// and deterministic <see cref="IDisposable"/> cleanup for any active mounted offline registry hives.
/// </summary>
public sealed class WindowsPlatform : IPlatformServices, IDisposable
{
    private bool _disposed;

    public WindowsPlatform()
    {
        Clock = new SystemClock();
        EnvironmentProvider = new WindowsEnvironmentProvider();
        PrivilegeChecker = new WindowsPrivilegeChecker();
        ProcessRunner = new WindowsProcessRunner(PrivilegeChecker);
        FileSystem = new WindowsFileSystem();
        VolumeProvider = new WindowsVolumeProvider(EnvironmentProvider, ProcessRunner);
        RegistryService = new WindowsRegistryService(PrivilegeChecker, FileSystem);
        RegistryHiveManager = new WindowsRegistryHiveManager(FileSystem, RegistryService, PrivilegeChecker);
        UserProfileManager = new WindowsUserProfileManager(FileSystem, RegistryService, PrivilegeChecker, ProcessRunner, EnvironmentProvider);
        AppInventoryProvider = new WindowsAppInventoryProvider(RegistryService, ProcessRunner, FileSystem, EnvironmentProvider, PrivilegeChecker);
        VssIntegrationService = new WindowsVssIntegrationService(RegistryService, FileSystem, VolumeProvider, ProcessRunner, PrivilegeChecker, EnvironmentProvider, Clock);
        SystemStateProvider = new WindowsSystemStateProvider(FileSystem, RegistryService, ProcessRunner, PrivilegeChecker, EnvironmentProvider, VolumeProvider, VssIntegrationService);
    }

    internal WindowsPlatform(
        WindowsFileSystem fileSystem,
        WindowsVolumeProvider volumeProvider,
        WindowsRegistryService registryService,
        WindowsRegistryHiveManager registryHiveManager,
        WindowsUserProfileManager userProfileManager,
        WindowsAppInventoryProvider appInventoryProvider,
        WindowsSystemStateProvider systemStateProvider,
        WindowsVssIntegrationService vssIntegrationService,
        WindowsPrivilegeChecker privilegeChecker,
        WindowsProcessRunner processRunner,
        WindowsEnvironmentProvider environmentProvider,
        SystemClock clock)
    {
        FileSystem = fileSystem ?? throw new ArgumentNullException(nameof(fileSystem));
        VolumeProvider = volumeProvider ?? throw new ArgumentNullException(nameof(volumeProvider));
        RegistryService = registryService ?? throw new ArgumentNullException(nameof(registryService));
        RegistryHiveManager = registryHiveManager ?? throw new ArgumentNullException(nameof(registryHiveManager));
        UserProfileManager = userProfileManager ?? throw new ArgumentNullException(nameof(userProfileManager));
        AppInventoryProvider = appInventoryProvider ?? throw new ArgumentNullException(nameof(appInventoryProvider));
        SystemStateProvider = systemStateProvider ?? throw new ArgumentNullException(nameof(systemStateProvider));
        VssIntegrationService = vssIntegrationService ?? throw new ArgumentNullException(nameof(vssIntegrationService));
        PrivilegeChecker = privilegeChecker ?? throw new ArgumentNullException(nameof(privilegeChecker));
        ProcessRunner = processRunner ?? throw new ArgumentNullException(nameof(processRunner));
        EnvironmentProvider = environmentProvider ?? throw new ArgumentNullException(nameof(environmentProvider));
        Clock = clock ?? throw new ArgumentNullException(nameof(clock));
    }

    public bool IsSandbox => false;

    public WindowsFileSystem FileSystem { get; }

    public WindowsVolumeProvider VolumeProvider { get; }

    public WindowsRegistryService RegistryService { get; }

    public WindowsRegistryHiveManager RegistryHiveManager { get; }

    public WindowsUserProfileManager UserProfileManager { get; }

    public WindowsAppInventoryProvider AppInventoryProvider { get; }

    public WindowsSystemStateProvider SystemStateProvider { get; }

    public WindowsVssIntegrationService VssIntegrationService { get; }

    public WindowsPrivilegeChecker PrivilegeChecker { get; }

    public WindowsProcessRunner ProcessRunner { get; }

    public WindowsEnvironmentProvider EnvironmentProvider { get; }

    public SystemClock Clock { get; }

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

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        RegistryHiveManager.UnloadAllActiveHives();
    }
}
