using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Platform;

public interface IVolumeProvider
{
    VolumeInfo GetVolumeInfo(string path);

    IReadOnlyList<VolumeInfo> ListVolumes();

    Task<ProcessResult> RunSsdTrimAsync(string driveLetter, CancellationToken cancellationToken = default);

    Task<BitLockerVolumeStatus> GetBitLockerStatusAsync(string driveLetter, CancellationToken cancellationToken = default);
}
