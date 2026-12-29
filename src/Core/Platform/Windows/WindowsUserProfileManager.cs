using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Platform.Windows.Native;

namespace WinShift.Core.Platform.Windows;

/// <summary>
/// Production Windows 10/11 implementation of <see cref="IUserProfileManager"/> enforcing:
/// localized Administrators group resolution via <c>S-1-5-32-544</c>, <c>NetUserDel</c> rollback and password zeroing,
/// WMI <c>Win32_UserProfile.Delete()</c>/<c>DeleteProfileW</c> (zero <c>wmic.exe</c>),
/// strict 3-step OneDrive termination-before-unlink-before-delete ordering, and ACL-hardened deferred handovers.
/// </summary>
public sealed class WindowsUserProfileManager : IUserProfileManager
{
    internal const string HandoverDirectorySddl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    internal const string ProfileListKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    internal const string OneDriveAccountsKey = @"Software\Microsoft\OneDrive\Accounts";
    internal const string OneDriveUserFolderKey = @"Software\Microsoft\OneDrive\UserFolder";
    internal const string IdentityCrlExtendedKey = @"Software\Microsoft\IdentityCRL\UserExtendedProperties";
    internal const string IdentityCrlStoredKey = @"Software\Microsoft\IdentityCRL\StoredIdentities";
    internal const string CurrentUserRunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    internal const string IdentityStoreCacheKey = @"SOFTWARE\Microsoft\IdentityStore\Cache";

    private static readonly JsonSerializerOptions HandoverJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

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

    private readonly IUserProfileNativeBackend? _backend;
    private readonly IFileSystem _fileSystem;
    private readonly IRegistryService _registryService;
    private readonly IPrivilegeChecker _privilegeChecker;
    private readonly IProcessRunner _processRunner;
    private readonly IEnvironmentProvider _environment;

    public WindowsUserProfileManager(
        IFileSystem? fileSystem = null,
        IRegistryService? registryService = null,
        IPrivilegeChecker? privilegeChecker = null,
        IProcessRunner? processRunner = null,
        IEnvironmentProvider? environmentProvider = null)
        : this(
            OperatingSystem.IsWindows() ? new LiveWindowsUserProfileBackend() : null,
            fileSystem ?? new WindowsFileSystem(),
            registryService ?? new WindowsRegistryService(),
            privilegeChecker ?? new WindowsPrivilegeChecker(),
            processRunner ?? new WindowsProcessRunner(),
            environmentProvider ?? new WindowsEnvironmentProvider())
    {
    }

    internal WindowsUserProfileManager(
        IUserProfileNativeBackend? backend,
        IFileSystem fileSystem,
        IRegistryService registryService,
        IPrivilegeChecker privilegeChecker,
        IProcessRunner processRunner,
        IEnvironmentProvider environmentProvider)
    {
        _backend = backend;
        _fileSystem = fileSystem ?? throw new ArgumentNullException(nameof(fileSystem));
        _registryService = registryService ?? throw new ArgumentNullException(nameof(registryService));
        _privilegeChecker = privilegeChecker ?? throw new ArgumentNullException(nameof(privilegeChecker));
        _processRunner = processRunner ?? throw new ArgumentNullException(nameof(processRunner));
        _environment = environmentProvider ?? throw new ArgumentNullException(nameof(environmentProvider));
    }

    public Task<IReadOnlyList<UserProfileInfo>> ListProfilesAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var backend = RequireBackend();

        var rawProfiles = backend.EnumerateProfiles();
        if (rawProfiles.Count == 0)
        {
            rawProfiles = EnumerateProfilesFromRegistryFallback();
        }

        string? adminsGroup = null;
        try
        {
            adminsGroup = backend.LookupLocalizedAdministratorsGroupName();
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            adminsGroup = null;
        }

        var currentUserSid = _environment.CurrentUserSid;
        var results = new List<UserProfileInfo>(rawProfiles.Count);
        foreach (var raw in rawProfiles)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var username = !string.IsNullOrWhiteSpace(raw.ResolvedAccountName)
                ? raw.ResolvedAccountName
                : ExtractLeafFolderName(raw.ProfilePath);
            var isCurrentUser = string.Equals(raw.Sid, currentUserSid, StringComparison.OrdinalIgnoreCase);
            var isAdmin = !raw.IsSpecial
                && !string.IsNullOrWhiteSpace(adminsGroup)
                && backend.IsUserInLocalGroup(adminsGroup, username);
            var (isMsa, linkedEmail) = DetectMicrosoftAccountMetadata(raw.Sid, isCurrentUser);
            var isOneDrive = isCurrentUser && HasOneDriveLinkedAccounts();

            results.Add(new UserProfileInfo(
                username,
                raw.Sid,
                raw.ProfilePath,
                raw.IsLoaded,
                raw.IsSpecial,
                isAdmin,
                isMsa,
                isOneDrive,
                linkedEmail));
        }

        return Task.FromResult<IReadOnlyList<UserProfileInfo>>(results);
    }

    public Task<UserProfileInfo> CreateLocalAdminAsync(
        string username,
        ReadOnlyMemory<char> password,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var validUsername = WindowsInputValidators.ValidateUsername(username);
        _privilegeChecker.EnsureElevated("CreateLocalAdmin");

        var backend = RequireBackend();
        var localizedAdminsGroup = backend.LookupLocalizedAdministratorsGroupName();
        if (string.IsNullOrWhiteSpace(localizedAdminsGroup))
        {
            throw new InvalidOperationException("Unable to resolve the localized Built-in Administrators group name from SID S-1-5-32-544.");
        }

        var pwdBuffer = new char[password.Length];
        uint addResult;
        try
        {
            password.Span.CopyTo(pwdBuffer);
            addResult = backend.CreateLocalUser(validUsername, pwdBuffer);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(pwdBuffer.AsSpan()));
        }

        if (addResult == Win32Constants.NERR_UserExists)
        {
            throw new InvalidOperationException($"Local user account '{validUsername}' already exists (NERR_UserExists = 2224).");
        }

        if (addResult == Win32Constants.NERR_PasswordTooShort)
        {
            throw new ArgumentException("Password does not meet Windows local password complexity or length policy (NERR_PasswordTooShort = 2245).", nameof(password));
        }

        if (addResult != Win32Constants.NERR_Success)
        {
            throw new InvalidOperationException(string.Format(
                CultureInfo.InvariantCulture,
                "NetUserAdd failed for '{0}' with NetApi error {1}.",
                validUsername,
                addResult));
        }

        var groupResult = backend.AddUserToLocalGroup(localizedAdminsGroup, validUsername);
        if (groupResult != Win32Constants.NERR_Success && groupResult != Win32Constants.ERROR_MEMBER_IN_ALIAS)
        {
            // Mandatory rollback: never leave an orphaned non-admin account behind on group-add failure.
            _ = backend.DeleteLocalUser(validUsername);
            throw new InvalidOperationException(string.Format(
                CultureInfo.InvariantCulture,
                "NetLocalGroupAddMembers('{0}', '{1}') failed with error {2}; rolled back user creation via NetUserDel.",
                localizedAdminsGroup,
                validUsername,
                groupResult));
        }

        var sid = backend.LookupSidForAccount(validUsername) ?? string.Empty;
        var profilePath = $@"{_environment.SystemDrive}\Users\{validUsername}";

        return Task.FromResult(new UserProfileInfo(
            validUsername,
            sid,
            profilePath,
            IsLoaded: false,
            IsSpecial: false,
            IsAdministrator: true,
            IsMicrosoftAccountLinked: false,
            IsOneDriveLinked: false,
            LinkedEmail: null));
    }

    public async Task DeleteUserProfileAsync(string usernameOrSid, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(usernameOrSid);
        cancellationToken.ThrowIfCancellationRequested();
        _privilegeChecker.EnsureElevated("DeleteUserProfile");

        var backend = RequireBackend();
        var profiles = await ListProfilesAsync(cancellationToken).ConfigureAwait(false);
        var target = profiles.FirstOrDefault(p =>
            string.Equals(p.Username, usernameOrSid, StringComparison.OrdinalIgnoreCase)
            || string.Equals(p.Sid, usernameOrSid, StringComparison.OrdinalIgnoreCase))
            ?? throw new KeyNotFoundException($"User profile '{usernameOrSid}' not found.");

        if (IsBuiltInOrProtectedProfile(target))
        {
            throw new InvalidOperationException(
                $"Cannot delete built-in or special Windows system profile '{target.Username}' ({target.Sid}).");
        }

        if (target.IsLoaded)
        {
            throw new InvalidOperationException(
                $"Cannot delete currently loaded user profile '{target.Username}'; use 2-phase deferred handover.");
        }

        if (!backend.DeleteProfile(target.Sid, target.ProfilePath))
        {
            throw new IOException($"Failed to delete Windows user profile '{target.Username}' ({target.Sid}).");
        }

        var delUserErr = backend.DeleteLocalUser(target.Username);
        if (delUserErr != Win32Constants.NERR_Success && delUserErr != Win32Constants.NERR_UserNotFound)
        {
            throw new InvalidOperationException(string.Format(
                CultureInfo.InvariantCulture,
                "Profile removed, but NetUserDel('{0}') failed with NetApi error {1}.",
                target.Username,
                delUserErr));
        }

        if (_fileSystem.DirectoryExists(target.ProfilePath))
        {
            _fileSystem.DeleteDirectory(target.ProfilePath, recursive: true);
        }

        _ = _registryService.DeleteSubKeyTree(RegistryHive.Hklm, $@"{ProfileListKey}\{target.Sid}");
    }

    public Task UnlinkMicrosoftAccountAndOneDriveAsync(string username, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(username);
        cancellationToken.ThrowIfCancellationRequested();

        var backend = RequireBackend();

        // STEP 1 (MANDATORY SAFETY INVARIANT): Kill OneDrive.exe and verify full exit BEFORE any unlink or file deletion.
        var oneDriveProcesses = new[] { "OneDrive", "OneDriveStandaloneUpdater" };
        backend.StopProcessesAndWait(oneDriveProcesses, TimeSpan.FromSeconds(15));
        if (backend.AreAnyProcessesRunning(["OneDrive"]))
        {
            throw new InvalidOperationException(
                "OneDrive.exe is still running after termination attempt. Aborting unlink and local directory deletion to prevent OneDrive cloud deletion sync.");
        }

        // STEP 2: Unlink OneDrive & Microsoft Account registry bindings BEFORE touching local directories.
        _ = _registryService.DeleteSubKeyTree(RegistryHive.Hkcu, OneDriveAccountsKey);
        _ = _registryService.DeleteSubKeyTree(RegistryHive.Hkcu, OneDriveUserFolderKey);
        _ = _registryService.DeleteSubKeyTree(RegistryHive.Hkcu, IdentityCrlExtendedKey);
        _ = _registryService.DeleteSubKeyTree(RegistryHive.Hkcu, IdentityCrlStoredKey);
        _ = _registryService.DeleteValue(RegistryHive.Hkcu, CurrentUserRunKey, "OneDrive");

        // STEP 3: ONLY AFTER OneDrive exit is verified AND accounts are unlinked, delete local caches/settings.
        var localAppData = _environment.LocalAppDataPath;
        var localDirsToRemove = new[]
        {
            $@"{localAppData}\Microsoft\OneDrive\settings",
            $@"{localAppData}\Microsoft\IdentityCache",
            $@"{localAppData}\Microsoft\OneAuth",
            $@"{localAppData}\Packages\Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy\AC\TokenBroker\Accounts"
        };

        foreach (var dir in localDirsToRemove)
        {
            if (_fileSystem.DirectoryExists(dir))
            {
                _fileSystem.DeleteDirectory(dir, recursive: true);
            }
        }

        return Task.CompletedTask;
    }

    public async Task ScheduleDeferredHandoverAsync(DeferredHandoverSpec spec, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(spec);
        cancellationToken.ThrowIfCancellationRequested();
        _ = WindowsInputValidators.ValidateUsername(spec.SellerUsername);
        _ = WindowsInputValidators.ValidateUsername(spec.NewAdminUsername);
        _privilegeChecker.EnsureElevated("ScheduleDeferredHandover");

        var handoverDir = GetHandoversDirectoryPath();
        _fileSystem.CreateDirectory(handoverDir);
        await _fileSystem.RestoreAclSddlAsync(handoverDir, HandoverDirectorySddl, cancellationToken).ConfigureAwait(false);

        var fileName = $"handover-{spec.ScheduledAtUtc.UtcDateTime:yyyyMMddHHmmss}-{spec.SellerUsername}.json";
        var specPath = WindowsPathNormalizer.CombineContained(handoverDir, fileName);
        var json = JsonSerializer.Serialize(PersistedDeferredHandoverDto.FromModel(spec), HandoverJsonOptions);
        await _fileSystem.WriteAllTextAsync(specPath, json, cancellationToken).ConfigureAwait(false);
        await _fileSystem.RestoreAclSddlAsync(specPath, HandoverDirectorySddl, cancellationToken).ConfigureAwait(false);

        var schtasksPath = $@"{_environment.SystemRootPath}\System32\schtasks.exe";
        var commandToRun = $"winshift apply-resale --deferred-spec \"{specPath}\"";
        var taskResult = await _processRunner.RunAsync(
            new ProcessRequest(
                schtasksPath,
                [
                    "/Create",
                    "/F",
                    "/TN",
                    @"\WinShift\DeferredHandover",
                    "/SC",
                    "ONSTART",
                    "/RU",
                    "SYSTEM",
                    "/RL",
                    "HIGHEST",
                    "/TR",
                    commandToRun
                ],
                timeout: TimeSpan.FromSeconds(30),
                requireElevation: true),
            cancellationToken).ConfigureAwait(false);

        if (taskResult.ExitCode != 0)
        {
            throw new InvalidOperationException(
                $"Failed to register deferred handover SYSTEM scheduled task (exit code {taskResult.ExitCode}): {taskResult.StandardError}");
        }
    }

    public async Task<IReadOnlyList<DeferredHandoverSpec>> GetScheduledHandoversAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var handoverDir = GetHandoversDirectoryPath();
        if (!_fileSystem.DirectoryExists(handoverDir))
        {
            return [];
        }

        var specs = new List<DeferredHandoverSpec>();
        foreach (var file in _fileSystem.EnumerateFiles(handoverDir, "*.json", recursive: false))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var content = await _fileSystem.ReadAllTextAsync(file, cancellationToken).ConfigureAwait(false);
            var dto = JsonSerializer.Deserialize<PersistedDeferredHandoverDto>(content, HandoverJsonOptions);
            if (dto is not null)
            {
                specs.Add(dto.ToModel());
            }
        }

        return specs;
    }

    public async Task<bool> IsProfileLoadedAsync(string usernameOrSid, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(usernameOrSid);
        cancellationToken.ThrowIfCancellationRequested();

        var profiles = await ListProfilesAsync(cancellationToken).ConfigureAwait(false);
        var match = profiles.FirstOrDefault(p =>
            string.Equals(p.Username, usernameOrSid, StringComparison.OrdinalIgnoreCase)
            || string.Equals(p.Sid, usernameOrSid, StringComparison.OrdinalIgnoreCase));

        if (match is not null)
        {
            return match.IsLoaded || _registryService.KeyExists(RegistryHive.Hku, match.Sid);
        }

        if (usernameOrSid.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
        {
            return _registryService.KeyExists(RegistryHive.Hku, usernameOrSid);
        }

        return false;
    }

    internal static bool IsBuiltInOrProtectedProfile(UserProfileInfo profile)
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
                && uint.TryParse(profile.Sid[(lastDash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var rid)
                && BuiltInProtectedRids.Contains(rid))
            {
                return true;
            }
        }

        if (WindowsPathNormalizer.TryParse(profile.ProfilePath, out var parsedPath, out _)
            && parsedPath.Kind == WindowsPathKind.Drive
            && parsedPath.Segments.Count == 2
            && string.Equals(parsedPath.Segments[0], "Users", StringComparison.OrdinalIgnoreCase)
            && ReservedProfileUsernames.Contains(parsedPath.Segments[1]))
        {
            return true;
        }

        return false;
    }

    private IReadOnlyList<NativeUserProfileRecord> EnumerateProfilesFromRegistryFallback()
    {
        var list = new List<NativeUserProfileRecord>();
        foreach (var sid in _registryService.EnumerateSubKeys(RegistryHive.Hklm, ProfileListKey))
        {
            var img = _registryService.GetValue(RegistryHive.Hklm, $@"{ProfileListKey}\{sid}", "ProfileImagePath")?.StringValue;
            if (string.IsNullOrWhiteSpace(img))
            {
                continue;
            }

            var isLoaded = _registryService.KeyExists(RegistryHive.Hku, sid);
            var isSpecial = WellKnownSystemSids.Contains(sid);
            list.Add(new NativeUserProfileRecord(sid, img, isLoaded, isSpecial));
        }

        return list;
    }

    private (bool IsMsaLinked, string? LinkedEmail) DetectMicrosoftAccountMetadata(string sid, bool isCurrentUser)
    {
        if (_registryService.KeyExists(RegistryHive.Hklm, $@"{IdentityStoreCacheKey}\{sid}"))
        {
            return (true, null);
        }

        if (isCurrentUser)
        {
            var emails = _registryService.EnumerateSubKeys(RegistryHive.Hkcu, IdentityCrlExtendedKey);
            if (emails.Count > 0)
            {
                return (true, emails[0]);
            }
        }

        return (false, null);
    }

    private bool HasOneDriveLinkedAccounts() =>
        _registryService.EnumerateSubKeys(RegistryHive.Hkcu, OneDriveAccountsKey).Count > 0;

    private string GetHandoversDirectoryPath() =>
        WindowsPathNormalizer.Combine(_environment.ProgramDataPath, @"WinShift\handovers");

    private static string ExtractLeafFolderName(string path)
    {
        var trimmed = path.Replace('/', '\\').TrimEnd('\\');
        var idx = trimmed.LastIndexOf('\\');
        return idx >= 0 ? trimmed[(idx + 1)..] : trimmed;
    }

    private IUserProfileNativeBackend RequireBackend() =>
        _backend ?? throw new PlatformNotSupportedException("WindowsUserProfileManager requires Windows 10 or Windows 11.");

    private sealed class PersistedDeferredHandoverDto
    {
        public string SellerUsername { get; set; } = string.Empty;

        public string SellerSid { get; set; } = string.Empty;

        public string SellerProfilePath { get; set; } = string.Empty;

        public string NewAdminUsername { get; set; } = string.Empty;

        public string? AuditOutputDirectory { get; set; }

        public List<string> SellerEmails { get; set; } = [];

        public List<string> CustomIdentifiers { get; set; } = [];

        public List<string> CustomForbiddenPaths { get; set; } = [];

        public bool EnableSsdTrim { get; set; }

        public bool EnableFreeSpaceWipeCipherW { get; set; }

        public bool PurgeLocalVssShadows { get; set; }

        public DateTimeOffset ScheduledAtUtc { get; set; }

        public static PersistedDeferredHandoverDto FromModel(DeferredHandoverSpec spec) => new()
        {
            SellerUsername = spec.SellerUsername,
            SellerSid = spec.SellerSid,
            SellerProfilePath = spec.SellerProfilePath,
            NewAdminUsername = spec.NewAdminUsername,
            AuditOutputDirectory = spec.AuditOutputDirectory,
            SellerEmails = [.. spec.SellerEmails],
            CustomIdentifiers = [.. spec.CustomIdentifiers],
            CustomForbiddenPaths = [.. spec.CustomForbiddenPaths],
            EnableSsdTrim = spec.EnableSsdTrim,
            EnableFreeSpaceWipeCipherW = spec.EnableFreeSpaceWipeCipherW,
            PurgeLocalVssShadows = spec.PurgeLocalVssShadows,
            ScheduledAtUtc = spec.ScheduledAtUtc
        };

        public DeferredHandoverSpec ToModel() => new(
            SellerUsername,
            SellerSid,
            SellerProfilePath,
            NewAdminUsername,
            AuditOutputDirectory,
            SellerEmails,
            CustomIdentifiers,
            CustomForbiddenPaths,
            EnableSsdTrim,
            EnableFreeSpaceWipeCipherW,
            PurgeLocalVssShadows,
            ScheduledAtUtc);
    }
}
