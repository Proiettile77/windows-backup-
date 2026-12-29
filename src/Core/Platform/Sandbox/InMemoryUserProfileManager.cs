using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;

namespace WinShift.Core.Platform.Sandbox;

public sealed class InMemoryUserProfileManager : IUserProfileManager
{
    private const string ProfileListKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    private const string DefaultNtuserPath = @"C:\Users\Default\NTUSER.DAT";

    private static readonly HashSet<string> ReservedProfileUsernames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Default",
        "Public",
        "Administrator",
        "Guest",
        "All Users",
        "Default User",
        "DefaultAccount",
        "WDAGUtilityAccount",
        "SYSTEM",
        "LocalService",
        "NetworkService"
    };

    private static readonly HashSet<string> WellKnownSystemSids = new(StringComparer.OrdinalIgnoreCase)
    {
        "S-1-5-18",
        "S-1-5-19",
        "S-1-5-20"
    };

    private static readonly HashSet<uint> BuiltInProtectedRids = [500, 501, 503, 504];

    private readonly object _sync = new();
    private readonly IFileSystem _fileSystem;
    private readonly IRegistryService _registryService;
    private readonly PersistedProfilesDocument _document;
    private readonly Action? _onMutated;

    public InMemoryUserProfileManager(
        IFileSystem fileSystem,
        IRegistryService registryService)
        : this(fileSystem, registryService, new PersistedProfilesDocument(), null)
    {
    }

    internal InMemoryUserProfileManager(
        IFileSystem fileSystem,
        IRegistryService registryService,
        PersistedProfilesDocument document,
        Action? onMutated)
    {
        _fileSystem = fileSystem ?? throw new ArgumentNullException(nameof(fileSystem));
        _registryService = registryService ?? throw new ArgumentNullException(nameof(registryService));
        _document = document;
        _onMutated = onMutated;
    }

    public void SeedProfile(UserProfileInfo profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        lock (_sync)
        {
            _document.Profiles.RemoveAll(p =>
                string.Equals(p.Username, profile.Username, StringComparison.OrdinalIgnoreCase)
                || string.Equals(p.Sid, profile.Sid, StringComparison.OrdinalIgnoreCase));
            _document.Profiles.Add(profile);
            _onMutated?.Invoke();
        }
    }

    public void SetProfileLoaded(string usernameOrSid, bool isLoaded)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(usernameOrSid);
        lock (_sync)
        {
            var idx = FindProfileIndexLocked(usernameOrSid);
            if (idx < 0)
            {
                throw new KeyNotFoundException($"User profile '{usernameOrSid}' not found.");
            }

            _document.Profiles[idx] = _document.Profiles[idx] with { IsLoaded = isLoaded };
            _onMutated?.Invoke();
        }
    }

    public Task<IReadOnlyList<UserProfileInfo>> ListProfilesAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            return Task.FromResult<IReadOnlyList<UserProfileInfo>>(_document.Profiles.ToArray());
        }
    }

    public Task<UserProfileInfo> CreateLocalAdminAsync(
        string username,
        ReadOnlyMemory<char> password,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var profilePath = ValidateAndBuildProfilePath(username);

        UserProfileInfo created;
        lock (_sync)
        {
            if (_document.Profiles.Any(p => string.Equals(p.Username, username, StringComparison.OrdinalIgnoreCase)))
            {
                throw new InvalidOperationException($"User account '{username}' already exists.");
            }

            var nextRid = ComputeNextRidLocked();
            var sid = $"S-1-5-21-1000-2000-3000-{nextRid}";

            _fileSystem.CreateDirectory($@"{profilePath}\AppData\Roaming");
            _fileSystem.CreateDirectory($@"{profilePath}\AppData\Local");
            _fileSystem.CreateDirectory($@"{profilePath}\Documents");

            // Simulate Clean-Profile Inheritance: inherit C:\Users\Default\NTUSER.DAT into new local admin profile!
            if (_fileSystem.FileExists(DefaultNtuserPath))
            {
                _fileSystem.CopyFile(DefaultNtuserPath, $@"{profilePath}\NTUSER.DAT", overwrite: true);
            }

            _registryService.SetValue(
                RegistryHive.Hklm,
                $@"{ProfileListKey}\{sid}",
                new RegistryValueData("ProfileImagePath", RegistryValueKind.ExpandString, StringValue: profilePath));

            created = new UserProfileInfo(
                username,
                sid,
                profilePath,
                IsLoaded: false,
                IsSpecial: false,
                IsAdministrator: true,
                IsMicrosoftAccountLinked: false,
                IsOneDriveLinked: false,
                LinkedEmail: null);

            _document.Profiles.Add(created);
            _onMutated?.Invoke();
        }

        return Task.FromResult(created);
    }

    public Task DeleteUserProfileAsync(string usernameOrSid, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(usernameOrSid);
        cancellationToken.ThrowIfCancellationRequested();

        lock (_sync)
        {
            var idx = FindProfileIndexLocked(usernameOrSid);
            if (idx < 0)
            {
                throw new KeyNotFoundException($"User profile '{usernameOrSid}' not found.");
            }

            var target = _document.Profiles[idx];
            if (IsBuiltInOrProtectedProfile(target))
            {
                throw new InvalidOperationException($"Cannot delete built-in or special Windows system profile '{target.Username}' ({target.Sid}).");
            }

            if (target.IsLoaded)
            {
                throw new InvalidOperationException(
                    $"Cannot delete currently loaded user profile '{target.Username}'; use 2-phase deferred handover.");
            }

            if (_fileSystem.DirectoryExists(target.ProfilePath))
            {
                _fileSystem.DeleteDirectory(target.ProfilePath, recursive: true);
            }

            _registryService.DeleteSubKeyTree(RegistryHive.Hklm, $@"{ProfileListKey}\{target.Sid}");
            _document.Profiles.RemoveAt(idx);
            _onMutated?.Invoke();
        }

        return Task.CompletedTask;
    }

    public Task UnlinkMicrosoftAccountAndOneDriveAsync(string username, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(username);
        cancellationToken.ThrowIfCancellationRequested();

        lock (_sync)
        {
            var idx = FindProfileIndexLocked(username);
            if (idx >= 0)
            {
                _document.Profiles[idx] = _document.Profiles[idx] with
                {
                    IsMicrosoftAccountLinked = false,
                    IsOneDriveLinked = false,
                    LinkedEmail = null
                };
            }

            _registryService.DeleteSubKeyTree(RegistryHive.Hkcu, @"Software\Microsoft\OneDrive\Accounts");
            _onMutated?.Invoke();
        }

        return Task.CompletedTask;
    }

    public Task ScheduleDeferredHandoverAsync(DeferredHandoverSpec spec, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(spec);
        cancellationToken.ThrowIfCancellationRequested();

        lock (_sync)
        {
            _document.ScheduledHandovers.Add(spec);
            _onMutated?.Invoke();
        }

        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<DeferredHandoverSpec>> GetScheduledHandoversAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            return Task.FromResult<IReadOnlyList<DeferredHandoverSpec>>(_document.ScheduledHandovers.ToArray());
        }
    }

    public Task<bool> IsProfileLoadedAsync(string usernameOrSid, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(usernameOrSid);
        cancellationToken.ThrowIfCancellationRequested();

        lock (_sync)
        {
            var idx = FindProfileIndexLocked(usernameOrSid);
            return Task.FromResult(idx >= 0 && _document.Profiles[idx].IsLoaded);
        }
    }

    private int FindProfileIndexLocked(string usernameOrSid)
    {
        return _document.Profiles.FindIndex(p =>
            string.Equals(p.Username, usernameOrSid, StringComparison.OrdinalIgnoreCase)
            || string.Equals(p.Sid, usernameOrSid, StringComparison.OrdinalIgnoreCase));
    }

    private static string ValidateAndBuildProfilePath(string username)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(username);

        if (username.Trim() != username || username.EndsWith('.'))
        {
            throw new ArgumentException($"Invalid Windows username: '{username}'.", nameof(username));
        }

        if (username is "." or "..")
        {
            throw new ArgumentException($"Invalid Windows username: '{username}'.", nameof(username));
        }

        for (var i = 0; i < username.Length; i++)
        {
            var c = username[i];
            if (c == '\0' || c < 0x20 || c == 0x7F)
            {
                throw new ArgumentException($"Invalid Windows username: '{username}'.", nameof(username));
            }
        }

        if (username.IndexOfAny(['\\', '/', ':', '*', '?', '"', '<', '>', '|']) >= 0)
        {
            throw new ArgumentException($"Invalid Windows username: '{username}'.", nameof(username));
        }

        if (ReservedProfileUsernames.Contains(username))
        {
            throw new ArgumentException(
                $"Cannot create local account using reserved Windows profile/account name '{username}'.",
                nameof(username));
        }

        string profilePath;
        try
        {
            profilePath = WindowsPathNormalizer.CombineContained(@"C:\Users", username);
        }
        catch (ArgumentException ex)
        {
            throw new ArgumentException($"Invalid Windows username: '{username}'. {ex.Message}", nameof(username), ex);
        }

        var parsed = WindowsPathNormalizer.Parse(profilePath);
        if (parsed.Segments.Count != 2
            || !string.Equals(parsed.Segments[0], "Users", StringComparison.OrdinalIgnoreCase)
            || !string.Equals(parsed.Segments[1], username, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException($"Username '{username}' must resolve directly under 'C:\\Users'.", nameof(username));
        }

        return profilePath;
    }

    private static bool IsBuiltInOrProtectedProfile(UserProfileInfo profile)
    {
        if (profile.IsSpecial)
        {
            return true;
        }

        if (ReservedProfileUsernames.Contains(profile.Username))
        {
            return true;
        }

        if (WellKnownSystemSids.Contains(profile.Sid))
        {
            return true;
        }

        if (profile.Sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase))
        {
            var lastDash = profile.Sid.LastIndexOf('-');
            if (lastDash >= 0
                && uint.TryParse(profile.Sid[(lastDash + 1)..], out var rid)
                && BuiltInProtectedRids.Contains(rid))
            {
                return true;
            }
        }

        if (WindowsPathNormalizer.TryParse(profile.ProfilePath, out var parsedPath, out _)
            && parsedPath.Kind == WindowsPathKind.Drive
            && parsedPath.DriveLetter == 'C'
            && parsedPath.Segments.Count == 2
            && string.Equals(parsedPath.Segments[0], "Users", StringComparison.OrdinalIgnoreCase)
            && ReservedProfileUsernames.Contains(parsedPath.Segments[1]))
        {
            return true;
        }

        return false;
    }

    private uint ComputeNextRidLocked()
    {
        var usedRids = new HashSet<uint>();
        uint maxRid = 1000;

        foreach (var profile in _document.Profiles)
        {
            var lastDash = profile.Sid.LastIndexOf('-');
            if (lastDash >= 0 && uint.TryParse(profile.Sid[(lastDash + 1)..], out var rid))
            {
                usedRids.Add(rid);
                if (rid > maxRid)
                {
                    maxRid = rid;
                }
            }
        }

        if (maxRid < uint.MaxValue)
        {
            var candidate = maxRid + 1;
            if (candidate >= 1001 && !usedRids.Contains(candidate))
            {
                return candidate;
            }
        }

        for (uint rid = 1001; rid < uint.MaxValue; rid++)
        {
            if (!usedRids.Contains(rid))
            {
                return rid;
            }
        }

        if (!usedRids.Contains(uint.MaxValue))
        {
            return uint.MaxValue;
        }

        throw new InvalidOperationException("No unused Windows relative identifiers (RIDs) are available.");
    }
}
