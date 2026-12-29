using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Core.Security;

internal sealed record PublicBundleMetadata(
    int FormatVersion,
    string BundleId,
    DateTimeOffset CreatedAtUtc,
    BackupKind Mode,
    BundleCapabilities Capabilities);

internal static class SecurityUtilities
{
    public const string CipherName = "AES-256-GCM-Chunked";
    public const string KdfName = "Argon2id";

    private const string LowerHexAlphabet = "0123456789abcdef";

    public static readonly UTF8Encoding StrictUtf8NoBom = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private static readonly string[] ForbiddenPiiPropertyTokens =
    [
        "User", "Email", "Passphrase", "Password", "Token", "Secret", "Key", "Path", "Sid", "Machine"
    ];

    private static readonly string[] ForbiddenSecretPrefixes =
    [
        "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
        "sk-proj-", "sk-ant-", "sk-svcacct-", "sk-admin-",
        "AIza", "AKIA", "ASIA", "ABIA", "ACCA",
        "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "xapp-",
        "dQw4w9WgXcQ:", "AGE-SECRET-KEY-1", "-----BEGIN "
    ];

    private static readonly Regex WindowsSidRegex = new(
        @"S-1-5-21-\d+-\d+-\d+-\d+",
        RegexOptions.NonBacktracking | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
        TimeSpan.FromSeconds(2));

    private static readonly Regex EmailRegex = new(
        @"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        RegexOptions.NonBacktracking | RegexOptions.CultureInvariant,
        TimeSpan.FromSeconds(2));

    private static readonly Regex DrivePathRegex = new(
        @"[A-Za-z]:\\",
        RegexOptions.NonBacktracking | RegexOptions.CultureInvariant,
        TimeSpan.FromSeconds(2));

    private static readonly JsonDocumentOptions StrictJsonDocumentOptions = new()
    {
        CommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false,
        MaxDepth = 16
    };

    private static readonly JsonSerializerOptions MetadataSerializeOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter(namingPolicy: null, allowIntegerValues: false) }
    };

    private static readonly JsonSerializerOptions CompactPublicMetadataOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false,
        Converters = { new JsonStringEnumConverter(namingPolicy: null, allowIntegerValues: false) }
    };

    public static string ToLowerHex(ReadOnlySpan<byte> bytes)
    {
        var charLen = bytes.Length * 2;
        Span<char> chars = charLen <= 128 ? stackalloc char[charLen] : new char[charLen];
        for (var i = 0; i < bytes.Length; i++)
        {
            var b = bytes[i];
            chars[i * 2] = LowerHexAlphabet[b >> 4];
            chars[(i * 2) + 1] = LowerHexAlphabet[b & 0x0F];
        }

        return new string(chars);
    }

    public static string FinalizeHashToLowerHex(IncrementalHash hasher)
    {
        Span<byte> digest = stackalloc byte[32];
        hasher.GetHashAndReset(digest);
        return ToLowerHex(digest);
    }

    public static string DecodeStrictUtf8StripBom(byte[] rawBytes)
    {
        var span = rawBytes.AsSpan();
        if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF)
        {
            span = span[3..];
        }

        return StrictUtf8NoBom.GetString(span);
    }

    public static string NormalizeHexToLowercase(string hex)
    {
        Span<char> chars = hex.Length <= 64 ? stackalloc char[hex.Length] : new char[hex.Length];
        for (var i = 0; i < hex.Length; i++)
        {
            var c = hex[i];
            chars[i] = c is >= 'A' and <= 'F' ? (char)(c + 32) : c;
        }

        return new string(chars);
    }

    public static bool IsLowercaseSha256Hex(string? value)
    {
        if (value is null || value.Length != 64)
        {
            return false;
        }

        for (var i = 0; i < 64; i++)
        {
            var c = value[i];
            if (c is not ((>= '0' and <= '9') or (>= 'a' and <= 'f')))
            {
                return false;
            }
        }

        return true;
    }

    public static bool IsHexSha256(string? value)
    {
        if (value is null || value.Length != 64)
        {
            return false;
        }

        for (var i = 0; i < 64; i++)
        {
            var c = value[i];
            if (c is not ((>= '0' and <= '9') or (>= 'a' and <= 'f') or (>= 'A' and <= 'F')))
            {
                return false;
            }
        }

        return true;
    }

    public static bool TryDecodeHexConstantTime(string hex, Span<byte> destination)
    {
        if (hex.Length != destination.Length * 2)
        {
            destination.Clear();
            return false;
        }

        var allValidMask = -1;
        for (var i = 0; i < destination.Length; i++)
        {
            var hi = DecodeNibbleBranchless(hex[i * 2], out var hiValid);
            var lo = DecodeNibbleBranchless(hex[(i * 2) + 1], out var loValid);
            allValidMask &= hiValid & loValid;
            destination[i] = (byte)((hi << 4) | lo);
        }

        return allValidMask != 0;
    }

    public static bool FixedTimeSha256HexEquals(string expectedHex, string providedHex)
    {
        if (expectedHex.Length != 64 || providedHex.Length != 64)
        {
            return false;
        }

        Span<byte> expectedBytes = stackalloc byte[32];
        Span<byte> providedBytes = stackalloc byte[32];
        var validExpected = TryDecodeHexConstantTime(expectedHex, expectedBytes);
        var validProvided = TryDecodeHexConstantTime(providedHex, providedBytes);
        var equal = CryptographicOperations.FixedTimeEquals(expectedBytes, providedBytes);
        return validExpected & validProvided & equal;
    }

    public static bool IsLoopbackOrAdminUncPath(string path, IEnvironmentProvider? environmentProvider)
    {
        if (!WindowsPathNormalizer.TryParse(path, out var parsed, out _) || parsed.Kind != WindowsPathKind.Unc)
        {
            return false;
        }

        var share = parsed.UncShare ?? string.Empty;
        if (share.EndsWith('$'))
        {
            return true;
        }

        return SandboxVolumeMap.IsLoopbackOrLocalMachineHost(parsed.UncServer, environmentProvider?.MachineName);
    }

    public static bool IsValidZeroPiiJsonObject(
        string json,
        ILogRedactor? logRedactor,
        IEnvironmentProvider? environmentProvider,
        out string? error,
        string? forbiddenPassphraseText = null)
    {
        try
        {
            using var doc = JsonDocument.Parse(json, StrictJsonDocumentOptions);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                error = "Public metadata JSON must be a JSON object.";
                return false;
            }

            return ValidateZeroPiiJsonElement(doc.RootElement, 0, logRedactor, environmentProvider, forbiddenPassphraseText, out error);
        }
        catch (JsonException ex)
        {
            error = $"Invalid JSON syntax: {ex.Message}";
            return false;
        }
    }

    public static bool ValidateZeroPiiJsonElement(
        JsonElement element,
        int depth,
        ILogRedactor? logRedactor,
        IEnvironmentProvider? environmentProvider,
        string? forbiddenPassphraseText,
        out string? error)
    {
        if (depth > 16)
        {
            error = "JSON nesting depth exceeds maximum permitted limit (16).";
            return false;
        }

        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                var seenKeys = new HashSet<string>(StringComparer.Ordinal);
                foreach (var prop in element.EnumerateObject())
                {
                    if (!seenKeys.Add(prop.Name))
                    {
                        error = $"Duplicate JSON property '{prop.Name}' is not permitted.";
                        return false;
                    }

                    foreach (var forbiddenToken in ForbiddenPiiPropertyTokens)
                    {
                        if (prop.Name.Contains(forbiddenToken, StringComparison.OrdinalIgnoreCase))
                        {
                            error = $"Public metadata property '{prop.Name}' violates zero-PII policy (forbidden token '{forbiddenToken}').";
                            return false;
                        }
                    }

                    if (!ValidateZeroPiiJsonElement(prop.Value, depth + 1, logRedactor, environmentProvider, forbiddenPassphraseText, out error))
                    {
                        return false;
                    }
                }

                error = null;
                return true;

            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    if (!ValidateZeroPiiJsonElement(item, depth + 1, logRedactor, environmentProvider, forbiddenPassphraseText, out error))
                    {
                        return false;
                    }
                }

                error = null;
                return true;

            case JsonValueKind.String:
                var str = element.GetString() ?? string.Empty;
                return !ContainsForbiddenPiiOrSecret(str, logRedactor, environmentProvider, forbiddenPassphraseText, out error);

            default:
                error = null;
                return true;
        }
    }

    public static bool ContainsForbiddenPiiOrSecret(
        string value,
        ILogRedactor? logRedactor,
        IEnvironmentProvider? environmentProvider,
        string? forbiddenPassphraseText,
        out string? error)
    {
        if (string.IsNullOrEmpty(value))
        {
            error = null;
            return false;
        }

        if (!string.IsNullOrEmpty(forbiddenPassphraseText)
            && forbiddenPassphraseText.Length >= 4
            && value.Contains(forbiddenPassphraseText, StringComparison.Ordinal))
        {
            error = "Public metadata must never contain the encryption passphrase.";
            return true;
        }

        if (value.Contains(@":\Users\", StringComparison.OrdinalIgnoreCase)
            || value.Contains(@"\Users\", StringComparison.OrdinalIgnoreCase)
            || value.Contains("/Users/", StringComparison.OrdinalIgnoreCase)
            || value.Contains("/home/", StringComparison.OrdinalIgnoreCase)
            || value.Contains(@"\\", StringComparison.Ordinal)
            || value.Contains("%USERPROFILE%", StringComparison.OrdinalIgnoreCase)
            || value.Contains("%APPDATA%", StringComparison.OrdinalIgnoreCase)
            || value.Contains("%LOCALAPPDATA%", StringComparison.OrdinalIgnoreCase)
            || DrivePathRegex.IsMatch(value))
        {
            error = "Public metadata contains a filesystem or user profile path, which violates zero-PII policy.";
            return true;
        }

        if (WindowsSidRegex.IsMatch(value))
        {
            error = "Public metadata contains a Windows SID, which violates zero-PII policy.";
            return true;
        }

        if (EmailRegex.IsMatch(value))
        {
            error = "Public metadata contains an email address, which violates zero-PII policy.";
            return true;
        }

        foreach (var prefix in ForbiddenSecretPrefixes)
        {
            if (value.Contains(prefix, StringComparison.Ordinal))
            {
                error = "Public metadata contains secret-like material, which violates zero-secrets policy.";
                return true;
            }
        }

        if (environmentProvider is not null)
        {
            if (!string.IsNullOrWhiteSpace(environmentProvider.UserProfilePath)
                && value.Contains(environmentProvider.UserProfilePath, StringComparison.OrdinalIgnoreCase))
            {
                error = "Public metadata contains the local user profile path.";
                return true;
            }

            if (!string.IsNullOrWhiteSpace(environmentProvider.CurrentUserSid)
                && value.Contains(environmentProvider.CurrentUserSid, StringComparison.OrdinalIgnoreCase))
            {
                error = "Public metadata contains the local user SID.";
                return true;
            }
        }

        if (logRedactor is not null)
        {
            if (!string.Equals(logRedactor.Redact(value), value, StringComparison.Ordinal))
            {
                error = "Public metadata matched a registered secret or built-in credential pattern.";
                return true;
            }
        }
        else
        {
            var builtIn = LogRedactor.BuiltInPatterns;
            for (var i = 0; i < builtIn.Count; i++)
            {
                if (builtIn[i].Pattern.IsMatch(value))
                {
                    error = "Public metadata matched a built-in credential pattern.";
                    return true;
                }
            }
        }

        error = null;
        return false;
    }

    public static BundleCapabilities GetExpectedCapabilities(BackupKind mode) => mode switch
    {
        BackupKind.FullSnapshot => new BundleCapabilities(RevertSnapshot: true, PersonalClone: false),
        BackupKind.PersonalClone => new BundleCapabilities(RevertSnapshot: false, PersonalClone: true),
        BackupKind.CombinedSnapshotAndClone => new BundleCapabilities(RevertSnapshot: true, PersonalClone: true),
        _ => throw new ArgumentOutOfRangeException(nameof(mode), mode, "Unknown backup mode.")
    };

    public static string SerializeBundleMetadata(BundleMetadata metadata)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        return JsonSerializer.Serialize(metadata, MetadataSerializeOptions);
    }

    public static string SerializePublicMetadata(
        int formatVersion,
        string bundleId,
        DateTimeOffset createdAtUtc,
        BackupKind mode,
        BundleCapabilities capabilities)
    {
        var payload = new PublicBundleMetadata(formatVersion, bundleId, createdAtUtc, mode, capabilities);
        return JsonSerializer.Serialize(payload, CompactPublicMetadataOptions);
    }

    public static bool TryParseBundleMetadataStrict(
        ReadOnlySpan<byte> utf8Bytes,
        ILogRedactor? logRedactor,
        IEnvironmentProvider? environmentProvider,
        out BundleMetadata? metadata,
        out string? error)
    {
        metadata = null;

        string json;
        try
        {
            json = StrictUtf8NoBom.GetString(utf8Bytes);
        }
        catch (DecoderFallbackException)
        {
            error = "bundle-meta.json contains invalid UTF-8 byte sequences.";
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(json, StrictJsonDocumentOptions);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                error = "bundle-meta.json root must be a JSON object.";
                return false;
            }

            if (!ValidateZeroPiiJsonElement(root, 0, logRedactor, environmentProvider, forbiddenPassphraseText: null, out error))
            {
                return false;
            }

            var props = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (var p in root.EnumerateObject())
            {
                if (!props.TryAdd(p.Name, p.Value))
                {
                    error = $"Duplicate property '{p.Name}' in bundle-meta.json.";
                    return false;
                }
            }

            foreach (var key in props.Keys)
            {
                if (key is not (
                    "formatVersion" or "bundleId" or "createdAtUtc" or "mode" or "capabilities"
                    or "archiveFileName" or "archiveSha256" or "archiveSizeBytes"
                    or "cipher" or "kdf" or "kdfMemoryKiB" or "kdfIterations" or "kdfParallelism"
                    or "classificationCounts" or "includesTier2RestorePoint" or "tier2HookLabel"))
                {
                    error = $"Unexpected property '{key}' in bundle-meta.json.";
                    return false;
                }
            }

            if (!TryGetRequiredInt32(props, "formatVersion", out var formatVersion, out error)
                || !TryGetRequiredString(props, "bundleId", out var bundleId, out error)
                || !TryGetRequiredDateTimeOffset(props, "createdAtUtc", out var createdAtUtc, out error)
                || !TryGetRequiredBackupKind(props, "mode", out var mode, out error)
                || !TryGetRequiredCapabilities(props, "capabilities", out var capabilities, out error)
                || !TryGetRequiredString(props, "archiveFileName", out var archiveFileName, out error)
                || !TryGetRequiredString(props, "archiveSha256", out var archiveSha256, out error)
                || !TryGetRequiredInt64(props, "archiveSizeBytes", out var archiveSizeBytes, out error)
                || !TryGetRequiredString(props, "cipher", out var cipher, out error)
                || !TryGetRequiredString(props, "kdf", out var kdf, out error)
                || !TryGetRequiredUInt32(props, "kdfMemoryKiB", out var kdfMemoryKiB, out error)
                || !TryGetRequiredUInt32(props, "kdfIterations", out var kdfIterations, out error)
                || !TryGetRequiredUInt32(props, "kdfParallelism", out var kdfParallelism, out error)
                || !TryGetRequiredClassificationSummary(props, "classificationCounts", out var counts, out error))
            {
                return false;
            }

            var includesTier2RestorePoint = false;
            if (props.TryGetValue("includesTier2RestorePoint", out var rpElem))
            {
                if (rpElem.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                {
                    error = "Property 'includesTier2RestorePoint' must be a boolean.";
                    return false;
                }

                includesTier2RestorePoint = rpElem.GetBoolean();
            }

            string? tier2HookLabel = null;
            if (props.TryGetValue("tier2HookLabel", out var hookElem) && hookElem.ValueKind != JsonValueKind.Null)
            {
                if (hookElem.ValueKind != JsonValueKind.String)
                {
                    error = "Property 'tier2HookLabel' must be a string or null.";
                    return false;
                }

                tier2HookLabel = hookElem.GetString();
                if (tier2HookLabel is not ("wbadmin" or "dism-wim" or "custom-hook"))
                {
                    error = $"Invalid tier2HookLabel '{tier2HookLabel}'; only 'wbadmin', 'dism-wim', 'custom-hook', or null are allowed.";
                    return false;
                }
            }

            if (formatVersion != WshiftFormatConstants.FormatVersion)
            {
                error = $"Unsupported bundle formatVersion '{formatVersion}'.";
                return false;
            }

            if (!IsValidBundleId(bundleId))
            {
                error = "Invalid or empty bundleId in bundle-meta.json.";
                return false;
            }

            if (createdAtUtc == default)
            {
                error = "bundle-meta.json createdAtUtc cannot be default.";
                return false;
            }

            if (!string.Equals(archiveFileName, WshiftFormatConstants.DefaultBundleFileName, StringComparison.Ordinal))
            {
                error = $"archiveFileName must be '{WshiftFormatConstants.DefaultBundleFileName}'.";
                return false;
            }

            if (!IsLowercaseSha256Hex(archiveSha256))
            {
                error = "archiveSha256 must be a lowercase 64-character SHA-256 hex digest.";
                return false;
            }

            if (archiveSizeBytes < WshiftFormatConstants.FixedHeaderSizeBytes)
            {
                error = "archiveSizeBytes is smaller than the minimum .wshift header size.";
                return false;
            }

            if (!string.Equals(cipher, CipherName, StringComparison.Ordinal))
            {
                error = $"Unsupported cipher '{cipher}'.";
                return false;
            }

            if (!string.Equals(kdf, KdfName, StringComparison.Ordinal))
            {
                error = $"Unsupported KDF '{kdf}'.";
                return false;
            }

            var argon2 = new Argon2Parameters(kdfMemoryKiB, kdfIterations, kdfParallelism);
            if (!argon2.IsWithinSafeBounds())
            {
                error = "KDF parameters in bundle-meta.json are outside safe DoS/RFC 9106 bounds.";
                return false;
            }

            var expectedCapabilities = GetExpectedCapabilities(mode);
            if (capabilities != expectedCapabilities)
            {
                error = $"Bundle capabilities ({capabilities.RevertSnapshot}, {capabilities.PersonalClone}) do not match mode '{mode}'.";
                return false;
            }

            metadata = new BundleMetadata(
                formatVersion,
                bundleId,
                createdAtUtc,
                mode,
                capabilities,
                archiveFileName,
                archiveSha256,
                archiveSizeBytes,
                cipher,
                kdf,
                kdfMemoryKiB,
                kdfIterations,
                kdfParallelism,
                counts,
                includesTier2RestorePoint,
                tier2HookLabel);
            error = null;
            return true;
        }
        catch (JsonException ex)
        {
            error = $"Invalid bundle-meta.json syntax: {ex.Message}";
            return false;
        }
    }

    public static bool TryParsePublicMetadataStrict(
        string json,
        ILogRedactor? logRedactor,
        IEnvironmentProvider? environmentProvider,
        out PublicBundleMetadata? parsed,
        out string? error)
    {
        parsed = null;
        try
        {
            using var doc = JsonDocument.Parse(json, StrictJsonDocumentOptions);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                error = "Header publicMetadataJson must be a JSON object.";
                return false;
            }

            if (!ValidateZeroPiiJsonElement(root, 0, logRedactor, environmentProvider, forbiddenPassphraseText: null, out error))
            {
                return false;
            }

            var props = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (var p in root.EnumerateObject())
            {
                if (!props.TryAdd(p.Name, p.Value))
                {
                    error = $"Duplicate property '{p.Name}' in header publicMetadataJson.";
                    return false;
                }
            }

            foreach (var key in props.Keys)
            {
                if (key is not ("formatVersion" or "bundleId" or "createdAtUtc" or "mode" or "capabilities"))
                {
                    error = $"Unexpected property '{key}' in header publicMetadataJson.";
                    return false;
                }
            }

            if (!TryGetRequiredInt32(props, "formatVersion", out var formatVersion, out error)
                || !TryGetRequiredString(props, "bundleId", out var bundleId, out error)
                || !TryGetRequiredDateTimeOffset(props, "createdAtUtc", out var createdAtUtc, out error)
                || !TryGetRequiredBackupKind(props, "mode", out var mode, out error)
                || !TryGetRequiredCapabilities(props, "capabilities", out var capabilities, out error))
            {
                return false;
            }

            if (formatVersion != WshiftFormatConstants.FormatVersion
                || !IsValidBundleId(bundleId)
                || createdAtUtc == default
                || capabilities != GetExpectedCapabilities(mode))
            {
                error = "Header publicMetadataJson fields failed structural or capability consistency validation.";
                return false;
            }

            parsed = new PublicBundleMetadata(formatVersion, bundleId, createdAtUtc, mode, capabilities);
            error = null;
            return true;
        }
        catch (JsonException ex)
        {
            error = $"Invalid header publicMetadataJson syntax: {ex.Message}";
            return false;
        }
    }

    public static bool VerifyHeaderMatchesMetadata(
        WshiftHeader header,
        PublicBundleMetadata publicMetadata,
        BundleMetadata metadata,
        out string? error)
    {
        if (header.FormatVersion != metadata.FormatVersion
            || publicMetadata.FormatVersion != metadata.FormatVersion)
        {
            error = "Header formatVersion does not match bundle-meta.json.";
            return false;
        }

        if (header.Argon2MemoryKiB != metadata.KdfMemoryKiB
            || header.Argon2Iterations != metadata.KdfIterations
            || header.Argon2Parallelism != metadata.KdfParallelism)
        {
            error = "Header Argon2id parameters do not match bundle-meta.json (possible sidecar swap).";
            return false;
        }

        if (!string.Equals(publicMetadata.BundleId, metadata.BundleId, StringComparison.Ordinal))
        {
            error = "Header bundleId does not match bundle-meta.json (possible sidecar swap).";
            return false;
        }

        if (publicMetadata.CreatedAtUtc != metadata.CreatedAtUtc)
        {
            error = "Header createdAtUtc does not match bundle-meta.json (possible sidecar swap).";
            return false;
        }

        if (publicMetadata.Mode != metadata.Mode || publicMetadata.Capabilities != metadata.Capabilities)
        {
            error = "Header mode or capabilities do not match bundle-meta.json (sidecar swap detected).";
            return false;
        }

        error = null;
        return true;
    }

    public static async Task<(bool IsValid, string? Error)> ValidateFirstChunkFramingAsync(
        Stream streamPositionedAfterHeader,
        WshiftHeader header,
        long totalFileSizeBytes,
        CancellationToken cancellationToken)
    {
        var minTotalBytes = header.RawHeaderBytes.Length + 4L + WshiftFormatConstants.GcmTagLengthBytes;
        if (totalFileSizeBytes < minTotalBytes)
        {
            return (false, "Encrypted bundle.wshift contains no authenticated ciphertext payload after its header.");
        }

        var lenBuf = new byte[4];
        var totalRead = 0;
        while (totalRead < 4)
        {
            var n = await streamPositionedAfterHeader.ReadAsync(lenBuf.AsMemory(totalRead, 4 - totalRead), cancellationToken).ConfigureAwait(false);
            if (n == 0)
            {
                break;
            }

            totalRead += n;
        }

        if (totalRead < 4)
        {
            return (false, "Encrypted bundle.wshift is truncated inside the first chunk length prefix.");
        }

        var firstChunkLen = BinaryPrimitives.ReadUInt32LittleEndian(lenBuf);
        if (firstChunkLen > header.ChunkSizeBytes)
        {
            return (false, $"First chunk length ({firstChunkLen} bytes) exceeds declared header chunk size ({header.ChunkSizeBytes} bytes).");
        }

        var requiredBytesForFirstChunk = header.RawHeaderBytes.Length + 4L + firstChunkLen + WshiftFormatConstants.GcmTagLengthBytes;
        if (totalFileSizeBytes < requiredBytesForFirstChunk)
        {
            return (false, "Encrypted bundle.wshift is truncated inside the first ciphertext chunk or authentication tag.");
        }

        return (true, null);
    }

    public static bool IsValidBundleId(string? bundleId)
    {
        if (string.IsNullOrWhiteSpace(bundleId) || bundleId.Length > 128)
        {
            return false;
        }

        for (var i = 0; i < bundleId.Length; i++)
        {
            var c = bundleId[i];
            if (c < 0x20 || c == 0x7F)
            {
                return false;
            }
        }

        return true;
    }

    private static int DecodeNibbleBranchless(int c, out int validMask)
    {
        var isDigit = ~(((c - '0') | ('9' - c)) >> 31);
        var isLower = ~(((c - 'a') | ('f' - c)) >> 31);
        var isUpper = ~(((c - 'A') | ('F' - c)) >> 31);
        validMask = isDigit | isLower | isUpper;
        return (isDigit & (c - '0'))
            | (isLower & (c - 'a' + 10))
            | (isUpper & (c - 'A' + 10));
    }

    private static bool TryGetRequiredInt32(Dictionary<string, JsonElement> props, string name, out int value, out string? error)
    {
        value = 0;
        if (!props.TryGetValue(name, out var elem) || elem.ValueKind != JsonValueKind.Number || !elem.TryGetInt32(out value))
        {
            error = $"Missing or invalid integer property '{name}'.";
            return false;
        }

        error = null;
        return true;
    }

    private static bool TryGetRequiredInt64(Dictionary<string, JsonElement> props, string name, out long value, out string? error)
    {
        value = 0;
        if (!props.TryGetValue(name, out var elem) || elem.ValueKind != JsonValueKind.Number || !elem.TryGetInt64(out value))
        {
            error = $"Missing or invalid int64 property '{name}'.";
            return false;
        }

        error = null;
        return true;
    }

    private static bool TryGetRequiredUInt32(Dictionary<string, JsonElement> props, string name, out uint value, out string? error)
    {
        value = 0;
        if (!props.TryGetValue(name, out var elem) || elem.ValueKind != JsonValueKind.Number || !elem.TryGetUInt32(out value))
        {
            error = $"Missing or invalid uint32 property '{name}'.";
            return false;
        }

        error = null;
        return true;
    }

    private static bool TryGetRequiredString(Dictionary<string, JsonElement> props, string name, out string value, out string? error)
    {
        value = string.Empty;
        if (!props.TryGetValue(name, out var elem) || elem.ValueKind != JsonValueKind.String)
        {
            error = $"Missing or invalid string property '{name}'.";
            return false;
        }

        value = elem.GetString() ?? string.Empty;
        error = null;
        return true;
    }

    private static bool TryGetRequiredDateTimeOffset(Dictionary<string, JsonElement> props, string name, out DateTimeOffset value, out string? error)
    {
        value = default;
        if (!props.TryGetValue(name, out var elem) || elem.ValueKind != JsonValueKind.String)
        {
            error = $"Missing or invalid timestamp property '{name}'.";
            return false;
        }

        var raw = elem.GetString();
        if (string.IsNullOrWhiteSpace(raw)
            || !DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out value))
        {
            error = $"Invalid ISO-8601 timestamp property '{name}'.";
            return false;
        }

        error = null;
        return true;
    }

    private static bool TryGetRequiredBackupKind(Dictionary<string, JsonElement> props, string name, out BackupKind value, out string? error)
    {
        value = default;
        if (!props.TryGetValue(name, out var elem) || elem.ValueKind != JsonValueKind.String)
        {
            error = $"Missing or non-string enum property '{name}' (numeric enum values are forbidden).";
            return false;
        }

        var raw = elem.GetString();
        if (raw is null || !Enum.TryParse<BackupKind>(raw, ignoreCase: false, out value) || !Enum.IsDefined(value))
        {
            error = $"Invalid BackupKind value '{raw}' for property '{name}'.";
            return false;
        }

        error = null;
        return true;
    }

    private static bool TryGetRequiredCapabilities(Dictionary<string, JsonElement> props, string name, out BundleCapabilities value, out string? error)
    {
        value = new BundleCapabilities(false, false);
        if (!props.TryGetValue(name, out var elem) || elem.ValueKind != JsonValueKind.Object)
        {
            error = $"Missing or invalid object property '{name}'.";
            return false;
        }

        var capProps = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var p in elem.EnumerateObject())
        {
            if (!capProps.TryAdd(p.Name, p.Value))
            {
                error = $"Duplicate property '{p.Name}' inside '{name}'.";
                return false;
            }
        }

        if (capProps.Count != 2
            || !capProps.TryGetValue("revertSnapshot", out var rev)
            || !capProps.TryGetValue("personalClone", out var clone)
            || rev.ValueKind is not (JsonValueKind.True or JsonValueKind.False)
            || clone.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            error = $"Property '{name}' must contain strictly boolean 'revertSnapshot' and 'personalClone' fields.";
            return false;
        }

        value = new BundleCapabilities(rev.GetBoolean(), clone.GetBoolean());
        error = null;
        return true;
    }

    private static bool TryGetRequiredClassificationSummary(Dictionary<string, JsonElement> props, string name, out ClassificationSummary value, out string? error)
    {
        value = new ClassificationSummary(0, 0, 0, 0, 0, 0);
        if (!props.TryGetValue(name, out var elem) || elem.ValueKind != JsonValueKind.Object)
        {
            error = $"Missing or invalid object property '{name}'.";
            return false;
        }

        var cProps = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var p in elem.EnumerateObject())
        {
            if (!cProps.TryAdd(p.Name, p.Value))
            {
                error = $"Duplicate property '{p.Name}' inside '{name}'.";
                return false;
            }
        }

        error = null;
        if (cProps.Count != 6
            || !TryGetRequiredInt32(cProps, "portableCount", out var portableCount, out error)
            || !TryGetRequiredInt64(cProps, "portableBytes", out var portableBytes, out error)
            || !TryGetRequiredInt32(cProps, "dpapiCount", out var dpapiCount, out error)
            || !TryGetRequiredInt64(cProps, "dpapiBytes", out var dpapiBytes, out error)
            || !TryGetRequiredInt32(cProps, "personalCount", out var personalCount, out error)
            || !TryGetRequiredInt64(cProps, "personalBytes", out var personalBytes, out error))
        {
            error ??= $"Property '{name}' contains unexpected or missing fields.";
            return false;
        }

        if (portableCount < 0 || portableBytes < 0 || dpapiCount < 0 || dpapiBytes < 0 || personalCount < 0 || personalBytes < 0)
        {
            error = $"Property '{name}' cannot contain negative counts or byte sizes.";
            return false;
        }

        value = new ClassificationSummary(portableCount, portableBytes, dpapiCount, dpapiBytes, personalCount, personalBytes);
        error = null;
        return true;
    }
}
