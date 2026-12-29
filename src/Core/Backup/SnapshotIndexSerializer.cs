using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Security;

namespace WinShift.Core.Backup;

/// <summary>
/// Strict Base64 JSON converter for <see cref="ReadOnlyMemory{T}"/> of <see cref="byte"/>
/// (required by <see cref="RegistryValueData.BinaryValue"/> in .NET 8 <see cref="System.Text.Json"/>).
/// </summary>
public sealed class ReadOnlyMemoryByteJsonConverter : JsonConverter<ReadOnlyMemory<byte>>
{
    public override ReadOnlyMemory<byte> Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null)
        {
            return ReadOnlyMemory<byte>.Empty;
        }

        if (reader.TokenType != JsonTokenType.String)
        {
            throw new JsonException($"Expected Base64 string or null for binary value, got {reader.TokenType}.");
        }

        var raw = reader.GetString();
        if (string.IsNullOrEmpty(raw))
        {
            return ReadOnlyMemory<byte>.Empty;
        }

        for (var i = 0; i < raw.Length; i++)
        {
            if (char.IsWhiteSpace(raw[i]))
            {
                throw new JsonException("Base64 binary value cannot contain whitespace characters.");
            }
        }

        try
        {
            return Convert.FromBase64String(raw);
        }
        catch (FormatException ex)
        {
            throw new JsonException("Invalid Base64 encoding for binary value.", ex);
        }
    }

    public override void Write(Utf8JsonWriter writer, ReadOnlyMemory<byte> value, JsonSerializerOptions options)
    {
        ArgumentNullException.ThrowIfNull(writer);
        if (value.IsEmpty)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStringValue(Convert.ToBase64String(value.Span));
    }
}

/// <summary>
/// Strict serializer, deserializer, and structural/security validator for the encrypted
/// <c>snapshot-index.json</c> manifest stored inside <c>bundle.wshift</c>.
/// </summary>
public static class SnapshotIndexSerializer
{
    public const string CurrentSchemaVersion = "1.0";
    public const string ArchiveEntryName = "snapshot-index.json";
    public const long MaxIndexSizeBytes = 64L * 1024 * 1024;

    private const int MaxRegistryDepth = 64;

    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 64,
        Converters =
        {
            new JsonStringEnumConverter(namingPolicy: null, allowIntegerValues: false),
            new ReadOnlyMemoryByteJsonConverter()
        }
    };

    public static string Serialize(SnapshotIndex index)
    {
        Validate(index);
        return JsonSerializer.Serialize(index, SerializerOptions);
    }

    public static byte[] SerializeToUtf8Bytes(SnapshotIndex index)
    {
        Validate(index);
        return JsonSerializer.SerializeToUtf8Bytes(index, SerializerOptions);
    }

    public static SnapshotIndex Deserialize(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            throw new WinShiftException(
                "Snapshot index JSON cannot be null or empty.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_SNAPSHOT_INDEX");
        }

        var utf8ByteCount = Encoding.UTF8.GetByteCount(json);
        if (utf8ByteCount > MaxIndexSizeBytes)
        {
            throw new WinShiftException(
                $"Snapshot index exceeds maximum allowed size of {MaxIndexSizeBytes} bytes.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "SNAPSHOT_INDEX_TOO_LARGE");
        }

        SnapshotIndex? parsed;
        try
        {
            parsed = JsonSerializer.Deserialize<SnapshotIndex>(json, SerializerOptions);
        }
        catch (JsonException ex)
        {
            throw new WinShiftException(
                $"Snapshot index JSON failed strict deserialization: {ex.Message}",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_SNAPSHOT_INDEX",
                ex);
        }
        catch (NotSupportedException ex)
        {
            throw new WinShiftException(
                $"Snapshot index JSON contains unsupported structure: {ex.Message}",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_SNAPSHOT_INDEX",
                ex);
        }

        if (parsed is null)
        {
            throw new WinShiftException(
                "Snapshot index deserialized to null.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_SNAPSHOT_INDEX");
        }

        Validate(parsed);
        return parsed;
    }

    public static async Task<SnapshotIndex> DeserializeAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanRead)
        {
            throw new ArgumentException("Stream must be readable.", nameof(stream));
        }

        cancellationToken.ThrowIfCancellationRequested();

        using var ms = new MemoryStream();
        var buffer = new byte[16384];
        long totalRead = 0;

        try
        {
            while (true)
            {
                var read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                totalRead += read;
                if (totalRead > MaxIndexSizeBytes)
                {
                    throw new WinShiftException(
                        $"Snapshot index stream exceeds maximum allowed size of {MaxIndexSizeBytes} bytes.",
                        WinShiftExitCode.InvalidArgumentsOrSchema,
                        "SNAPSHOT_INDEX_TOO_LARGE");
                }

                ms.Write(buffer, 0, read);
            }

            if (totalRead == 0)
            {
                throw new WinShiftException(
                    "Snapshot index stream is empty.",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "INVALID_SNAPSHOT_INDEX");
            }

            string json;
            try
            {
                json = DecodeStrictUtf8FromMemoryStream(ms, (int)totalRead);
            }
            catch (DecoderFallbackException ex)
            {
                throw new WinShiftException(
                    "Snapshot index stream contains invalid UTF-8 byte sequences.",
                    WinShiftExitCode.InvalidArgumentsOrSchema,
                    "INVALID_SNAPSHOT_INDEX_UTF8",
                    ex);
            }

            return Deserialize(json);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(buffer);
            if (ms.TryGetBuffer(out var seg) && seg.Array is not null)
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(seg.Array);
            }
        }
    }

    private static string DecodeStrictUtf8FromMemoryStream(MemoryStream ms, int byteLength)
    {
        var span = ms.TryGetBuffer(out var seg)
            ? seg.AsSpan(0, byteLength)
            : ms.ToArray().AsSpan(0, byteLength);
        return SecurityUtilities.StrictUtf8NoBom.GetString(span);
    }

    public static void Validate(SnapshotIndex index)
    {
        if (index is null)
        {
            throw new WinShiftException(
                "Snapshot index cannot be null.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_SNAPSHOT_INDEX");
        }

        if (!string.Equals(index.SchemaVersion, CurrentSchemaVersion, StringComparison.Ordinal))
        {
            throw new WinShiftException(
                $"Unsupported snapshot index schemaVersion '{index.SchemaVersion}'; expected '{CurrentSchemaVersion}'.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_SNAPSHOT_INDEX");
        }

        if (!SecurityUtilities.IsValidBundleId(index.BundleId))
        {
            throw new WinShiftException(
                "Snapshot index bundleId is missing, too long, or contains control characters.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_SNAPSHOT_INDEX");
        }

        if (index.CreatedAtUtc == default)
        {
            throw new WinShiftException(
                "Snapshot index createdAtUtc cannot be default.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_SNAPSHOT_INDEX");
        }

        if (!Enum.IsDefined(index.Mode))
        {
            throw new WinShiftException(
                $"Snapshot index contains undefined BackupKind '{index.Mode}'.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_SNAPSHOT_INDEX");
        }

        if (string.IsNullOrWhiteSpace(index.SourceMachineName)
            || string.IsNullOrWhiteSpace(index.SourceOsVersion)
            || string.IsNullOrWhiteSpace(index.SourceUserName)
            || string.IsNullOrWhiteSpace(index.SourceUserProfilePath))
        {
            throw new WinShiftException(
                "Snapshot index source metadata fields (machine, OS, user, profile path) are required.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_SNAPSHOT_INDEX");
        }

        ValidateEntries(index.Entries);
        ValidateRegistrySnapshots(index.RegistrySnapshots);
        ValidateInstalledApps(index.InstalledApps);
        ValidateServices(index.Services);
        ValidatePowerPlans(index.PowerPlans);
        ValidateScheduledTasks(index.ScheduledTasks);
        ValidateStartupEntries(index.StartupEntries);
        ValidateDpapiItems(index.DpapiItems);
    }

    public static bool IsSafeArchiveRelativePath(string? relativePath)
    {
        if (string.IsNullOrWhiteSpace(relativePath))
        {
            return false;
        }

        if (char.IsWhiteSpace(relativePath[0]) || char.IsWhiteSpace(relativePath[^1]))
        {
            return false;
        }

        if (relativePath.StartsWith('/') || relativePath.EndsWith('/'))
        {
            return false;
        }

        if (relativePath.Contains('\\', StringComparison.Ordinal)
            || relativePath.Contains(':', StringComparison.Ordinal)
            || relativePath.Contains("//", StringComparison.Ordinal))
        {
            return false;
        }

        for (var i = 0; i < relativePath.Length; i++)
        {
            var c = relativePath[i];
            if (c < 0x20 || c == 0x7F)
            {
                return false;
            }
        }

        var segments = relativePath.Split('/');
        if (segments.Length == 0)
        {
            return false;
        }

        for (var i = 0; i < segments.Length; i++)
        {
            var segment = segments[i];
            if (string.IsNullOrEmpty(segment)
                || segment is "." or ".."
                || char.IsWhiteSpace(segment[0])
                || char.IsWhiteSpace(segment[^1]))
            {
                return false;
            }

            if (!WindowsPathNormalizer.TryParse($@"C:\{segment}", out var parsed, out _)
                || parsed.Segments.Count != 1
                || !string.Equals(parsed.Segments[0], segment, StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    private static void ValidateEntries(IReadOnlyList<SnapshotIndexEntry>? entries)
    {
        if (entries is null)
        {
            throw Invalid("Snapshot index entries collection cannot be null.");
        }

        var seenIds = new HashSet<string>(StringComparer.Ordinal);
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (var i = 0; i < entries.Count; i++)
        {
            var entry = entries[i] ?? throw Invalid($"Snapshot index entry at index {i} is null.");

            if (string.IsNullOrWhiteSpace(entry.EntryId)
                || string.IsNullOrWhiteSpace(entry.ManifestId)
                || string.IsNullOrWhiteSpace(entry.RuleId)
                || string.IsNullOrWhiteSpace(entry.LogicalPath))
            {
                throw Invalid($"Snapshot index entry '{entry.EntryId}' has missing required identifiers or path.");
            }

            if (!seenIds.Add(entry.EntryId))
            {
                throw Invalid($"Duplicate snapshot index entryId '{entry.EntryId}'.");
            }

            if (!Enum.IsDefined(entry.Kind) || !Enum.IsDefined(entry.Classification))
            {
                throw Invalid($"Snapshot index entry '{entry.EntryId}' contains an undefined enum value.");
            }

            if (entry.SizeBytes < 0)
            {
                throw Invalid($"Snapshot index entry '{entry.EntryId}' has negative SizeBytes.");
            }

            if (!SecurityUtilities.IsLowercaseSha256Hex(entry.Sha256Hex))
            {
                throw Invalid($"Snapshot index entry '{entry.EntryId}' must have a lowercase 64-char SHA-256 hex digest.");
            }

            if (!IsSafeArchiveRelativePath(entry.ArchiveRelativePath))
            {
                throw Invalid($"Snapshot index entry '{entry.EntryId}' has unsafe ArchiveRelativePath '{entry.ArchiveRelativePath}'.");
            }

            if (string.Equals(entry.ArchiveRelativePath, ArchiveEntryName, StringComparison.OrdinalIgnoreCase))
            {
                throw Invalid($"Snapshot index entry '{entry.EntryId}' cannot use reserved archive path '{ArchiveEntryName}'.");
            }

            if (!seenPaths.Add(entry.ArchiveRelativePath))
            {
                throw Invalid($"Duplicate ArchiveRelativePath '{entry.ArchiveRelativePath}' (case-insensitive).");
            }
        }
    }

    private static void ValidateRegistrySnapshots(IReadOnlyList<RegistryKeySnapshot>? snapshots)
    {
        if (snapshots is null)
        {
            throw Invalid("Snapshot index registrySnapshots collection cannot be null.");
        }

        for (var i = 0; i < snapshots.Count; i++)
        {
            ValidateRegistryKeyRecursive(snapshots[i], 0);
        }
    }

    private static void ValidateRegistryKeyRecursive(RegistryKeySnapshot? snapshot, int depth)
    {
        if (snapshot is null)
        {
            throw Invalid("Registry snapshot element cannot be null.");
        }

        if (depth > MaxRegistryDepth)
        {
            throw Invalid($"Registry snapshot depth exceeds maximum permitted limit ({MaxRegistryDepth}).");
        }

        if (!Enum.IsDefined(snapshot.Hive))
        {
            throw Invalid($"Undefined RegistryHive '{snapshot.Hive}' in registry snapshot.");
        }

        if (snapshot.SubKey is null)
        {
            throw Invalid("Registry snapshot SubKey cannot be null.");
        }

        if (snapshot.Values is null || snapshot.SubKeys is null)
        {
            throw Invalid($"Registry snapshot '{snapshot.SubKey}' has null Values or SubKeys collection.");
        }

        for (var i = 0; i < snapshot.Values.Count; i++)
        {
            var val = snapshot.Values[i] ?? throw Invalid($"Null RegistryValueData in key '{snapshot.SubKey}'.");
            if (val.Name is null || !Enum.IsDefined(val.Kind))
            {
                throw Invalid($"Invalid RegistryValueData in key '{snapshot.SubKey}'.");
            }
        }

        for (var i = 0; i < snapshot.SubKeys.Count; i++)
        {
            ValidateRegistryKeyRecursive(snapshot.SubKeys[i], depth + 1);
        }
    }

    private static void ValidateInstalledApps(IReadOnlyList<DetectedApp>? apps)
    {
        if (apps is null)
        {
            throw Invalid("Snapshot index installedApps collection cannot be null.");
        }

        for (var i = 0; i < apps.Count; i++)
        {
            var app = apps[i] ?? throw Invalid($"Null DetectedApp at index {i}.");
            if (string.IsNullOrWhiteSpace(app.Id) || string.IsNullOrWhiteSpace(app.Name))
            {
                throw Invalid($"Installed app at index {i} is missing Id or Name.");
            }

            if (!Enum.IsDefined(app.Source) || !Enum.IsDefined(app.RecommendedResaleAction))
            {
                throw Invalid($"Installed app '{app.Id}' contains an undefined enum value.");
            }
        }
    }

    private static void ValidateServices(IReadOnlyList<ServiceStateInfo>? services)
    {
        if (services is null)
        {
            throw Invalid("Snapshot index services collection cannot be null.");
        }

        for (var i = 0; i < services.Count; i++)
        {
            var svc = services[i] ?? throw Invalid($"Null ServiceStateInfo at index {i}.");
            if (string.IsNullOrWhiteSpace(svc.ServiceName) || !Enum.IsDefined(svc.StartupType))
            {
                throw Invalid($"Invalid ServiceStateInfo at index {i}.");
            }
        }
    }

    private static void ValidatePowerPlans(IReadOnlyList<PowerPlanInfo>? plans)
    {
        if (plans is null)
        {
            throw Invalid("Snapshot index powerPlans collection cannot be null.");
        }

        for (var i = 0; i < plans.Count; i++)
        {
            var plan = plans[i] ?? throw Invalid($"Null PowerPlanInfo at index {i}.");
            if (string.IsNullOrWhiteSpace(plan.Guid) || string.IsNullOrWhiteSpace(plan.Name))
            {
                throw Invalid($"Invalid PowerPlanInfo at index {i}.");
            }
        }
    }

    private static void ValidateScheduledTasks(IReadOnlyList<ScheduledTaskInfo>? tasks)
    {
        if (tasks is null)
        {
            throw Invalid("Snapshot index scheduledTasks collection cannot be null.");
        }

        for (var i = 0; i < tasks.Count; i++)
        {
            var task = tasks[i] ?? throw Invalid($"Null ScheduledTaskInfo at index {i}.");
            if (string.IsNullOrWhiteSpace(task.TaskPath) || string.IsNullOrWhiteSpace(task.TaskName))
            {
                throw Invalid($"Invalid ScheduledTaskInfo at index {i}.");
            }
        }
    }

    private static void ValidateStartupEntries(IReadOnlyList<StartupEntryInfo>? entries)
    {
        if (entries is null)
        {
            throw Invalid("Snapshot index startupEntries collection cannot be null.");
        }

        for (var i = 0; i < entries.Count; i++)
        {
            var entry = entries[i] ?? throw Invalid($"Null StartupEntryInfo at index {i}.");
            if (string.IsNullOrWhiteSpace(entry.Id) || string.IsNullOrWhiteSpace(entry.Source) || string.IsNullOrWhiteSpace(entry.Name))
            {
                throw Invalid($"Invalid StartupEntryInfo at index {i}.");
            }
        }
    }

    private static void ValidateDpapiItems(IReadOnlyList<DpapiGuidanceItem>? items)
    {
        if (items is null)
        {
            throw Invalid("Snapshot index dpapiItems collection cannot be null.");
        }

        for (var i = 0; i < items.Count; i++)
        {
            var item = items[i] ?? throw Invalid($"Null DpapiGuidanceItem at index {i}.");
            if (string.IsNullOrWhiteSpace(item.ManifestId)
                || string.IsNullOrWhiteSpace(item.ItemId)
                || string.IsNullOrWhiteSpace(item.TargetPath)
                || string.IsNullOrWhiteSpace(item.Reason)
                || string.IsNullOrWhiteSpace(item.RecommendedAction))
            {
                throw Invalid($"Invalid DpapiGuidanceItem at index {i}.");
            }
        }
    }

    private static WinShiftException Invalid(string message) =>
        new(message, WinShiftExitCode.InvalidArgumentsOrSchema, "INVALID_SNAPSHOT_INDEX");
}
