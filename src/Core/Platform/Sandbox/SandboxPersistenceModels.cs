using System.Text.Json;
using System.Text.Json.Serialization;
using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Platform.Sandbox;

internal sealed class PersistedRegistryValue
{
    public string Name { get; set; } = string.Empty;

    public RegistryValueKind Kind { get; set; } = RegistryValueKind.String;

    public string? StringValue { get; set; }

    public long? NumericValue { get; set; }

    public List<string>? MultiStringValue { get; set; }

    public string? BinaryBase64 { get; set; }

    public static PersistedRegistryValue FromData(RegistryValueData data)
    {
        return new PersistedRegistryValue
        {
            Name = data.Name,
            Kind = data.Kind,
            StringValue = data.Kind is RegistryValueKind.String or RegistryValueKind.ExpandString ? data.StringValue : null,
            NumericValue = data.Kind is RegistryValueKind.DWord or RegistryValueKind.QWord ? data.NumericValue : null,
            MultiStringValue = data.Kind == RegistryValueKind.MultiString
                ? (data.MultiStringValue is not null ? [.. data.MultiStringValue] : [])
                : null,
            BinaryBase64 = data.Kind == RegistryValueKind.Binary
                ? Convert.ToBase64String(data.BinaryValue.Span)
                : null
        };
    }

    public RegistryValueData ToData()
    {
        return Kind switch
        {
            RegistryValueKind.String => new RegistryValueData(Name, RegistryValueKind.String, StringValue: StringValue ?? string.Empty),
            RegistryValueKind.ExpandString => new RegistryValueData(Name, RegistryValueKind.ExpandString, StringValue: StringValue ?? string.Empty),
            RegistryValueKind.DWord => new RegistryValueData(Name, RegistryValueKind.DWord, NumericValue: unchecked((int)(NumericValue ?? 0L))),
            RegistryValueKind.QWord => new RegistryValueData(Name, RegistryValueKind.QWord, NumericValue: NumericValue ?? 0L),
            RegistryValueKind.MultiString => new RegistryValueData(Name, RegistryValueKind.MultiString, MultiStringValue: MultiStringValue?.ToArray() ?? []),
            RegistryValueKind.Binary => new RegistryValueData(
                Name,
                RegistryValueKind.Binary,
                BinaryValue: string.IsNullOrEmpty(BinaryBase64) ? ReadOnlyMemory<byte>.Empty : Convert.FromBase64String(BinaryBase64)),
            _ => new RegistryValueData(Name, RegistryValueKind.None)
        };
    }
}

internal sealed class PersistedRegistryKeySnapshot
{
    public string SubKey { get; set; } = string.Empty;

    public List<PersistedRegistryValue> Values { get; set; } = [];

    public List<PersistedRegistryKeySnapshot> SubKeys { get; set; } = [];
}

internal sealed class PersistedProfilesDocument
{
    public List<UserProfileInfo> Profiles { get; set; } = [];

    public List<DeferredHandoverSpec> ScheduledHandovers { get; set; } = [];
}

internal sealed class PersistedAppsDocument
{
    public List<DetectedApp> InstalledApps { get; set; } = [];

    public List<string> InstallHistory { get; set; } = [];

    public List<string> UninstallHistory { get; set; } = [];
}

internal sealed class PersistedTrimRun
{
    public string DriveLetter { get; set; } = string.Empty;

    public DateTimeOffset ExecutedAtUtc { get; set; }
}

internal sealed class PersistedSystemState
{
    public List<ServiceStateInfo> Services { get; set; } = [];

    public List<PowerPlanInfo> PowerPlans { get; set; } = [];

    public List<ScheduledTaskInfo> ScheduledTasks { get; set; } = [];

    public List<StartupEntryInfo> StartupEntries { get; set; } = [];

    public List<StoredCredentialInfo> Credentials { get; set; } = [];

    public List<string> WifiProfiles { get; set; } = [];

    public List<string> BluetoothDevices { get; set; } = [];

    public List<string> OpenSshAgentKeys { get; set; } = [];

    public List<EventLogChannelInfo> EventLogs { get; set; } = [];

    public List<RestorePointInfo> RestorePoints { get; set; } = [];

    public int LocalVssShadowCount { get; set; }

    public bool IsElevated { get; set; }

    public List<string> RevokedPrivileges { get; set; } = [];

    public string CurrentUser { get; set; } = "Seller";

    public string SellerSid { get; set; } = "S-1-5-21-1000-2000-3000-1001";

    public string MachineName { get; set; } = "WINSHIFT-SANDBOX";

    public string OsVersion { get; set; } = "Windows 11 Pro 24H2";

    public string OsBuild { get; set; } = "26100.2894";

    public bool BitLockerEnabled { get; set; }

    public bool BitLockerHasMsaProtector { get; set; }

    public bool IsEntraIdJoined { get; set; }

    public string DefaultAppAssociationsXml { get; set; } =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><DefaultAssociations></DefaultAssociations>";

    public DateTimeOffset? SearchIndexResetAtUtc { get; set; }

    public DateTimeOffset? DeliveryOptClearedAtUtc { get; set; }

    public DateTimeOffset? TempPrefetchWerClearedAtUtc { get; set; }

    public List<PersistedTrimRun> TrimRuns { get; set; } = [];

    public List<PersistedTrimRun> FreeSpaceWipeRuns { get; set; } = [];

    public List<SystemImageHookResult> ImageHooksInvoked { get; set; } = [];

    public List<string> StoppedProcesses { get; set; } = [];

    private Dictionary<string, string> _environmentVariables = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, string> _aclSddlMap = new(StringComparer.OrdinalIgnoreCase);

    public Dictionary<string, string> EnvironmentVariables
    {
        get => _environmentVariables;
        set => _environmentVariables = NormalizeCaseInsensitiveDictionary(value);
    }

    public DateTimeOffset? FixedUtcNow { get; set; }

    public Dictionary<string, string> AclSddlMap
    {
        get => _aclSddlMap;
        set => _aclSddlMap = NormalizeCaseInsensitiveDictionary(value);
    }

    public void EnsureCaseInsensitiveDictionaries()
    {
        _environmentVariables = NormalizeCaseInsensitiveDictionary(_environmentVariables);
        _aclSddlMap = NormalizeCaseInsensitiveDictionary(_aclSddlMap);
    }

    private static Dictionary<string, string> NormalizeCaseInsensitiveDictionary(Dictionary<string, string>? source)
    {
        if (source is null)
        {
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }

        if (ReferenceEquals(source.Comparer, StringComparer.OrdinalIgnoreCase))
        {
            return source;
        }

        var normalized = new Dictionary<string, string>(source.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var kvp in source.OrderBy(static k => k.Key, StringComparer.Ordinal))
        {
            normalized[kvp.Key] = kvp.Value;
        }

        return normalized;
    }

    public static PersistedSystemState CreateDefault()
    {
        return new PersistedSystemState
        {
            Services =
            [
                new ServiceStateInfo("WSearch", "Windows Search", ServiceStartupType.AutomaticDelayed, true, false),
                new ServiceStateInfo("WinDefend", "Microsoft Defender Antivirus Service", ServiceStartupType.Automatic, true, true),
                new ServiceStateInfo("VSS", "Volume Shadow Copy", ServiceStartupType.Manual, false, true),
                new ServiceStateInfo("RpcSs", "Remote Procedure Call (RPC)", ServiceStartupType.Automatic, true, true)
            ],
            PowerPlans =
            [
                new PowerPlanInfo("381b4222-f694-41f0-9685-ff5bb260df2e", "Balanced", true),
                new PowerPlanInfo("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c", "High performance", false)
            ],
            EventLogs =
            [
                new EventLogChannelInfo("Application", 42, false),
                new EventLogChannelInfo("System", 38, false),
                new EventLogChannelInfo("Security", 15, false),
                new EventLogChannelInfo("Microsoft-Windows-LiveId/Operational", 5, true)
            ]
        };
    }
}

internal static class SandboxJsonStore
{
    public static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter() }
    };

    public static string Serialize<T>(T value) => JsonSerializer.Serialize(value, SerializerOptions);

    public static T Deserialize<T>(string json)
    {
        var parsed = JsonSerializer.Deserialize<T>(json, SerializerOptions);
        return parsed ?? throw new InvalidDataException($"Failed to deserialize '{typeof(T).Name}' from JSON.");
    }

    public static T LoadOrCreate<T>(SandboxPathGuard guard, string hostFilePath, Func<T> factory)
    {
        guard.EnsureHostPathContainedAndNotSymlink(hostFilePath);

        if (File.Exists(hostFilePath))
        {
            var text = File.ReadAllText(hostFilePath);
            if (!string.IsNullOrWhiteSpace(text))
            {
                return Deserialize<T>(text);
            }
        }

        var initial = factory();
        SaveAtomic(guard, hostFilePath, initial);
        return initial;
    }

    public static void SaveAtomic<T>(SandboxPathGuard guard, string hostFilePath, T value)
    {
        guard.EnsureHostPathContainedAndNotSymlink(hostFilePath);

        var parentDir = Path.GetDirectoryName(hostFilePath);
        if (!string.IsNullOrWhiteSpace(parentDir))
        {
            guard.EnsureHostPathContainedAndNotSymlink(parentDir);
            Directory.CreateDirectory(parentDir);
        }

        var tempFile = $"{hostFilePath}.tmp.{Guid.NewGuid():N}";
        guard.EnsureHostPathContainedAndNotSymlink(tempFile);

        var json = Serialize(value);
        File.WriteAllText(tempFile, json);
        File.Move(tempFile, hostFilePath, overwrite: true);
    }
}
