namespace WinShift.Core.Abstractions.Models;

public enum VolumeKind
{
    SystemDrive,
    SecondaryFixed,
    ExternalRemovable,
    NetworkNas,
    Unknown
}

public sealed record VolumeInfo(
    string RootPath,
    string NormalizedPath,
    VolumeKind Kind,
    bool IsApprovedResaleBackupTarget,
    string? FileSystemFormat,
    long FreeBytes,
    long TotalBytes,
    bool IsSsd);

public enum RegistryHive
{
    Hklm,
    Hkcu,
    Hku,
    Hkcr
}

public enum RegistryViewMode
{
    Default,
    Registry64,
    Registry32
}

public enum RegistryValueKind
{
    String,
    ExpandString,
    Binary,
    DWord,
    MultiString,
    QWord,
    None
}

public sealed record RegistryValueData(
    string Name,
    RegistryValueKind Kind,
    string? StringValue = null,
    long? NumericValue = null,
    IReadOnlyList<string>? MultiStringValue = null,
    ReadOnlyMemory<byte> BinaryValue = default);

public sealed record RegistryKeySnapshot(
    RegistryHive Hive,
    string SubKey,
    IReadOnlyList<RegistryValueData> Values,
    IReadOnlyList<RegistryKeySnapshot> SubKeys);

public sealed record FileEntryInfo(
    string FullPath,
    bool IsDirectory,
    long SizeBytes,
    DateTimeOffset LastWriteTimeUtc,
    bool IsSymlinkOrReparsePoint = false,
    string? LinkTarget = null);

public sealed record UserProfileInfo(
    string Username,
    string Sid,
    string ProfilePath,
    bool IsLoaded,
    bool IsSpecial,
    bool IsAdministrator,
    bool IsMicrosoftAccountLinked,
    bool IsOneDriveLinked = false,
    string? LinkedEmail = null);

public enum ServiceStartupType
{
    Boot = 0,
    System = 1,
    Automatic = 2,
    Manual = 3,
    Disabled = 4,
    AutomaticDelayed = 5
}

public sealed record ServiceStateInfo(
    string ServiceName,
    string DisplayName,
    ServiceStartupType StartupType,
    bool IsRunning,
    bool IsProtected);

public sealed record PowerPlanInfo(
    string Guid,
    string Name,
    bool IsActive,
    string? ExportedPowBase64 = null);

public sealed record ScheduledTaskInfo(
    string TaskPath,
    string TaskName,
    string? Author,
    string? UserId,
    bool IsEnabled,
    string? XmlDefinition = null);

public sealed record StartupEntryInfo(
    string Id,
    string Source,
    string Name,
    string CommandOrTarget,
    bool IsEnabled);

public sealed record RestorePointInfo(
    bool Created,
    int SequenceNumber,
    string Description,
    DateTimeOffset CreatedAtUtc,
    string? Warning = null);

public enum SystemImageHookKind
{
    Wbadmin,
    DismWim,
    CustomCommand
}

public sealed record SystemImageHookSpec
{
    public SystemImageHookSpec(
        SystemImageHookKind kind,
        string targetVolumeOrPath,
        string? customCommand = null,
        IReadOnlyList<string>? arguments = null)
    {
        Kind = kind;
        TargetVolumeOrPath = targetVolumeOrPath;
        CustomCommand = customCommand;
        Arguments = arguments ?? [];
    }

    public SystemImageHookKind Kind { get; init; }
    public string TargetVolumeOrPath { get; init; }
    public string? CustomCommand { get; init; }
    public IReadOnlyList<string> Arguments { get; init; }
}

public sealed record SystemImageHookResult(
    bool Succeeded,
    SystemImageHookKind Kind,
    string CommandExecuted,
    string? OutputPath = null,
    string? ErrorMessage = null);

public sealed record BitLockerVolumeStatus(
    string DriveLetter,
    bool IsEncrypted,
    bool HasMicrosoftAccountProtector,
    string? ProtectionStatus = null);

public sealed record ProcessRequest
{
    public ProcessRequest(
        string fileName,
        IReadOnlyList<string>? arguments = null,
        string? workingDirectory = null,
        IReadOnlyDictionary<string, string>? environmentVariables = null,
        TimeSpan? timeout = null,
        bool requireElevation = false)
    {
        FileName = fileName;
        Arguments = arguments ?? [];
        WorkingDirectory = workingDirectory;
        EnvironmentVariables = environmentVariables;
        Timeout = timeout;
        RequireElevation = requireElevation;
    }

    public string FileName { get; init; }
    public IReadOnlyList<string> Arguments { get; init; }
    public string? WorkingDirectory { get; init; }
    public IReadOnlyDictionary<string, string>? EnvironmentVariables { get; init; }
    public TimeSpan? Timeout { get; init; }
    public bool RequireElevation { get; init; }
}

public sealed record ProcessResult(
    int ExitCode,
    string StandardOutput,
    string StandardError,
    bool TimedOut = false);

/// <summary>
/// Non-sensitive metadata describing a stored Windows Credential Manager entry (zero plaintext secrets).
/// </summary>
public sealed record StoredCredentialInfo(
    string TargetName,
    string CredentialType,
    string? UserName = null);

public sealed record EventLogChannelInfo(
    string ChannelName,
    int EntryCount,
    bool IsProtected);

public sealed record EventLogClearResult(
    int ClearedChannels,
    IReadOnlyList<string> ProtectedOrSkippedChannels,
    IReadOnlyList<string> Warnings);

public sealed record SystemHostInfo(
    string MachineName,
    string OsVersion,
    string OsBuild,
    bool BitLockerEnabled,
    int LocalVssShadowCount,
    bool IsEntraIdJoined);
