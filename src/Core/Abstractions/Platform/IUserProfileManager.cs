using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Platform;

public interface IUserProfileManager
{
    Task<IReadOnlyList<UserProfileInfo>> ListProfilesAsync(CancellationToken cancellationToken = default);

    Task<UserProfileInfo> CreateLocalAdminAsync(
        string username,
        ReadOnlyMemory<char> password,
        CancellationToken cancellationToken = default);

    Task DeleteUserProfileAsync(string usernameOrSid, CancellationToken cancellationToken = default);

    Task UnlinkMicrosoftAccountAndOneDriveAsync(string username, CancellationToken cancellationToken = default);

    Task ScheduleDeferredHandoverAsync(DeferredHandoverSpec spec, CancellationToken cancellationToken = default);

    Task<IReadOnlyList<DeferredHandoverSpec>> GetScheduledHandoversAsync(CancellationToken cancellationToken = default);

    Task<bool> IsProfileLoadedAsync(string usernameOrSid, CancellationToken cancellationToken = default);
}
