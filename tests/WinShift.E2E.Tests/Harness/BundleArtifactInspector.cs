using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using WinShift.Core.Abstractions.Models;

namespace WinShift.E2E.Tests.Harness;

/// <summary>
/// Opaque-box binary and metadata inspector for persisted <c>.wshift</c> v1 bundle directories
/// (<c>bundle.wshift</c>, <c>bundle-meta.json</c>, <c>SHA256SUMS.txt</c>).
/// </summary>
public static class BundleArtifactInspector
{
    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter() }
    };

    public static WshiftHeader ParseHeaderFromFile(string bundleFilePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(bundleFilePath);
        Assert.True(File.Exists(bundleFilePath), $"Expected .wshift archive file at '{bundleFilePath}'.");
        var bytes = File.ReadAllBytes(bundleFilePath);
        return ParseHeader(bytes);
    }

    public static WshiftHeader ParseHeader(byte[] archiveBytes)
    {
        ArgumentNullException.ThrowIfNull(archiveBytes);
        Assert.True(
            archiveBytes.Length >= WshiftFormatConstants.FixedHeaderSizeBytes,
            $".wshift file length ({archiveBytes.Length} B) is smaller than the 68-byte fixed v1 header.");

        var span = archiveBytes.AsSpan();
        Assert.True(
            span[..8].SequenceEqual(WshiftFormatConstants.MagicBytes),
            "Invalid .wshift v1 magic header bytes.");

        var formatVersion = BinaryPrimitives.ReadUInt16LittleEndian(span.Slice(8, 2));
        Assert.Equal(WshiftFormatConstants.FormatVersion, formatVersion);

        var kdfId = span[10];
        Assert.Equal(WshiftFormatConstants.KdfArgon2id, kdfId);

        var cipherId = span[11];
        Assert.Equal(WshiftFormatConstants.CipherAes256GcmChunked, cipherId);

        var memKiB = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(12, 4));
        var iterations = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(16, 4));
        var parallelism = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(20, 4));
        var chunkSize = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(24, 4));

        var argon2 = new Argon2Parameters(memKiB, iterations, parallelism);
        Assert.True(
            argon2.IsWithinSafeBounds(),
            $"Argon2id header parameters ({memKiB} KiB, t={iterations}, p={parallelism}) violate DoS safety bounds.");

        Assert.InRange(
            chunkSize,
            WshiftFormatConstants.MinChunkSizeBytes,
            WshiftFormatConstants.MaxChunkSizeBytes);

        var salt = span.Slice(28, WshiftFormatConstants.SaltLengthBytes).ToArray();
        Assert.Contains(salt, b => b != 0);

        var noncePrefix = span.Slice(60, WshiftFormatConstants.NoncePrefixLengthBytes).ToArray();
        var publicMetaLen = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(64, 4));

        Assert.True(
            publicMetaLen <= WshiftFormatConstants.MaxPublicMetadataBytes,
            $"Public metadata length ({publicMetaLen}) exceeds max ({WshiftFormatConstants.MaxPublicMetadataBytes}).");

        var totalHeaderLen = checked(WshiftFormatConstants.FixedHeaderSizeBytes + (int)publicMetaLen);
        Assert.True(
            archiveBytes.Length >= totalHeaderLen,
            $"Archive truncated inside public metadata header (expected >= {totalHeaderLen} B, got {archiveBytes.Length} B).");

        var publicMetaJson = Encoding.UTF8.GetString(span.Slice(WshiftFormatConstants.FixedHeaderSizeBytes, (int)publicMetaLen));
        if (publicMetaLen > 0)
        {
            try
            {
                using var parsedPublicMeta = JsonDocument.Parse(publicMetaJson);
                Assert.Equal(JsonValueKind.Object, parsedPublicMeta.RootElement.ValueKind);
            }
            catch (JsonException ex)
            {
                Assert.Fail($".wshift v1 header PublicMetadataJson is not valid JSON: {ex.Message}");
            }
        }

        var rawHeaderBytes = span[..totalHeaderLen].ToArray();

        return new WshiftHeader(
            formatVersion,
            kdfId,
            cipherId,
            memKiB,
            iterations,
            parallelism,
            chunkSize,
            salt,
            noncePrefix,
            publicMetaJson,
            rawHeaderBytes);
    }

    public static BundleMetadata ReadBundleMetadata(string bundleDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(bundleDirectory);
        var metaPath = Path.Combine(bundleDirectory, WshiftFormatConstants.DefaultMetadataFileName);
        Assert.True(File.Exists(metaPath), $"Expected bundle metadata file at '{metaPath}'.");

        var json = File.ReadAllText(metaPath, Encoding.UTF8);
        BundleMetadata? metadata = null;
        try
        {
            metadata = JsonSerializer.Deserialize<BundleMetadata>(json, JsonOptions);
        }
        catch (JsonException ex)
        {
            Assert.Fail($"bundle-meta.json at '{metaPath}' is malformed JSON: {ex.Message}");
        }

        Assert.NotNull(metadata);
        return metadata;
    }

    public static IReadOnlyList<ChecksumEntry> ParseAndVerifyChecksums(string bundleDirectory)
    {
        var ok = TryVerifyChecksums(bundleDirectory, out var entries, out var errors);
        Assert.True(ok, $"SHA256SUMS.txt verification failed:\n{string.Join('\n', errors)}");
        return entries;
    }

    public static bool TryVerifyChecksums(
        string bundleDirectory,
        out IReadOnlyList<ChecksumEntry> entries,
        out IReadOnlyList<string> errors)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(bundleDirectory);

        var parsedEntries = new List<ChecksumEntry>();
        var errorList = new List<string>();
        var sumsPath = Path.Combine(bundleDirectory, WshiftFormatConstants.DefaultChecksumsFileName);

        if (!File.Exists(sumsPath))
        {
            errorList.Add($"Missing checksums file '{sumsPath}'.");
            entries = parsedEntries;
            errors = errorList;
            return false;
        }

        var seenFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var lines = File.ReadAllLines(sumsPath, Encoding.UTF8);
        foreach (var rawLine in lines)
        {
            if (string.IsNullOrWhiteSpace(rawLine))
            {
                continue;
            }

            var separatorIdx = rawLine.IndexOf("  ", StringComparison.Ordinal);
            if (separatorIdx != 64)
            {
                errorList.Add($"Malformed SHA256SUMS.txt line: '{rawLine}'.");
                continue;
            }

            var expectedHex = rawLine[..64];
            var fileName = rawLine[(separatorIdx + 2)..].Trim();
            if (!IsLowercaseHexSha256(expectedHex) || string.IsNullOrWhiteSpace(fileName))
            {
                errorList.Add($"Invalid lowercase SHA-256 hex or filename in line: '{rawLine}'.");
                continue;
            }

            if (fileName.Contains('/', StringComparison.Ordinal)
                || fileName.Contains('\\', StringComparison.Ordinal)
                || fileName.Contains("..", StringComparison.Ordinal)
                || Path.IsPathRooted(fileName))
            {
                errorList.Add($"Illegal path traversal filename in SHA256SUMS.txt: '{fileName}'.");
                continue;
            }

            if (!seenFiles.Add(fileName))
            {
                errorList.Add($"Duplicate SHA256SUMS.txt entry for '{fileName}'.");
                continue;
            }

            parsedEntries.Add(new ChecksumEntry(fileName, expectedHex));

            var targetPath = Path.Combine(bundleDirectory, fileName);
            if (!File.Exists(targetPath))
            {
                errorList.Add($"Checksummed file '{fileName}' does not exist in '{bundleDirectory}'.");
                continue;
            }

            var actualHex = ComputeSha256Hex(targetPath);
            if (!string.Equals(expectedHex, actualHex, StringComparison.Ordinal))
            {
                errorList.Add($"SHA-256 mismatch for '{fileName}': expected '{expectedHex}', actual '{actualHex}'.");
            }
        }

        if (!parsedEntries.Any(e => string.Equals(e.FileName, WshiftFormatConstants.DefaultBundleFileName, StringComparison.Ordinal)))
        {
            errorList.Add($"SHA256SUMS.txt missing required entry for '{WshiftFormatConstants.DefaultBundleFileName}'.");
        }

        if (!parsedEntries.Any(e => string.Equals(e.FileName, WshiftFormatConstants.DefaultMetadataFileName, StringComparison.Ordinal)))
        {
            errorList.Add($"SHA256SUMS.txt missing required entry for '{WshiftFormatConstants.DefaultMetadataFileName}'.");
        }

        entries = parsedEntries;
        errors = errorList;
        return errorList.Count == 0;
    }

    public static void AssertZeroPiiInMetadataAndHeader(string bundleDirectory, params string[] forbiddenPiiTokens)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(bundleDirectory);
        ArgumentNullException.ThrowIfNull(forbiddenPiiTokens);

        var metaPath = Path.Combine(bundleDirectory, WshiftFormatConstants.DefaultMetadataFileName);
        var bundlePath = Path.Combine(bundleDirectory, WshiftFormatConstants.DefaultBundleFileName);

        Assert.True(File.Exists(metaPath), $"Missing metadata file '{metaPath}'.");
        Assert.True(File.Exists(bundlePath), $"Missing bundle archive '{bundlePath}'.");

        var metaText = File.ReadAllText(metaPath, Encoding.UTF8);
        var header = ParseHeaderFromFile(bundlePath);

        var baselineForbidden = new List<string> { @"C:\Users\", "C:/Users/" };
        baselineForbidden.AddRange(forbiddenPiiTokens.Where(t => !string.IsNullOrWhiteSpace(t)));

        foreach (var token in baselineForbidden)
        {
            Assert.DoesNotContain(token, metaText, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(token, header.PublicMetadataJson, StringComparison.OrdinalIgnoreCase);
        }
    }

    public static void AssertNoPlaintextSecretBytes(string bundleDirectory, params string[] forbiddenSecrets)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(bundleDirectory);
        ArgumentNullException.ThrowIfNull(forbiddenSecrets);

        var filesToScan = new[]
        {
            Path.Combine(bundleDirectory, WshiftFormatConstants.DefaultBundleFileName),
            Path.Combine(bundleDirectory, WshiftFormatConstants.DefaultMetadataFileName),
            Path.Combine(bundleDirectory, WshiftFormatConstants.DefaultChecksumsFileName)
        };

        foreach (var file in filesToScan)
        {
            Assert.True(File.Exists(file), $"Expected bundle artifact '{file}' for plaintext secret scan.");
            var bytes = File.ReadAllBytes(file);
            foreach (var secret in forbiddenSecrets)
            {
                if (string.IsNullOrEmpty(secret))
                {
                    continue;
                }

                Assert.False(
                    ContainsPlaintextSecretBytes(bytes, secret),
                    $"Plaintext secret token leaked inside '{Path.GetFileName(file)}'!");
            }
        }
    }

    public static bool ContainsPlaintextSecretBytes(byte[] haystack, string secret)
    {
        ArgumentNullException.ThrowIfNull(haystack);
        if (string.IsNullOrEmpty(secret))
        {
            return false;
        }

        var utf8Needle = Encoding.UTF8.GetBytes(secret);
        if (haystack.AsSpan().IndexOf(utf8Needle) >= 0)
        {
            return true;
        }

        var utf16LeNeedle = Encoding.Unicode.GetBytes(secret);
        return haystack.AsSpan().IndexOf(utf16LeNeedle) >= 0;
    }

    public static string ComputeSha256Hex(string filePath)
    {
        using var stream = File.OpenRead(filePath);
        var hash = SHA256.HashData(stream);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static bool IsLowercaseHexSha256(string value)
    {
        if (value.Length != 64)
        {
            return false;
        }

        foreach (var ch in value)
        {
            var isLowerHex = (ch is >= '0' and <= '9') || (ch is >= 'a' and <= 'f');
            if (!isLowerHex)
            {
                return false;
            }
        }

        return true;
    }
}
