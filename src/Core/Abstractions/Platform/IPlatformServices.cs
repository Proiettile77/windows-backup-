namespace WinShift.Core.Abstractions.Platform;

/// <summary>
/// Composite read-only facade exposing all 12 PAL interfaces for DI and platform wiring.
/// </summary>
public interface IPlatformServices
{
    bool IsSandbox { get; }

    IFileSystem FileSystem { get; }

    IVolumeProvider VolumeProvider { get; }

    IRegistryService RegistryService { get; }

    IRegistryHiveManager RegistryHiveManager { get; }

    IUserProfileManager UserProfileManager { get; }

    IAppInventoryProvider AppInventoryProvider { get; }

    ISystemStateProvider SystemStateProvider { get; }

    IVssIntegrationService VssIntegrationService { get; }

    IPrivilegeChecker PrivilegeChecker { get; }

    IProcessRunner ProcessRunner { get; }

    IEnvironmentProvider EnvironmentProvider { get; }

    IClock Clock { get; }
}
