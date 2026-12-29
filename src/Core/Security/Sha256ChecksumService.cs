using System.Security.Cryptography;
using System.Text;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Core.Security;

/// <summary>
/// PAL-backed SHA-256 hashing and <c>SHA256SUMS.txt</c> manifest read/write/verify service.
/// Uses strictly <see cref="IFileSystem"/> and <see cref="WindowsPathNormalizer"/> with atomic writes.
/// </summary>
public sealed class Sha256ChecksumService : ISha256ChecksumService
{
    private const int MaxChecksumManifestBytes = 1024 * 1024;
    private readonly IFileSystem _fileSystem;

    public Sha256ChecksumService(IFileSystem fileSystem)
    {
        _fileSystem = fileSystem ?? throw new ArgumentNullException(nameof(fileSystem));
    }

    public string ComputeBytesSha256(ReadOnlySpan<byte> data)
    {
        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(data, digest);
        return SecurityUtilities.ToLowerHex(digest);
    }

    public async Task<string> ComputeStreamSha256Async(Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanRead)
        {
            throw new ArgumentException("Stream must be readable.", nameof(stream));
        }

        var digest = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
        return SecurityUtilities.ToLowerHex(digest);
    }

    public async Task<string> ComputeFileSha256Async(string filePath, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        cancellationToken.ThrowIfCancellationRequested();

        var normalized = _fileSystem.NormalizePath(filePath);
        await using var stream = _fileSystem.OpenRead(normalized);
        return await ComputeStreamSha256Async(stream, cancellationToken).ConfigureAwait(false);
    }

    public async Task WriteChecksumManifestAsync(
        string checksumsFilePath,
        IReadOnlyList<ChecksumEntry> entries,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(checksumsFilePath);
        ArgumentNullException.ThrowIfNull(entries);
        cancellationToken.ThrowIfCancellationRequested();

        if (entries.Count == 0)
        {
            throw new ArgumentException("Checksum manifest must contain at least one entry.", nameof(entries));
        }

        var normalizedPath = _fileSystem.NormalizePath(checksumsFilePath);
        var manifestFileName = WindowsPathNormalizer.GetFileName(normalizedPath);
        var parentDir = WindowsPathNormalizer.GetParent(normalizedPath);
        if (string.IsNullOrEmpty(manifestFileName) || string.IsNullOrEmpty(parentDir))
        {
            throw new ArgumentException("Checksums file path must point to a file inside a directory.", nameof(checksumsFilePath));
        }

        var seenFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var sb = new StringBuilder(entries.Count * 96);

        foreach (var entry in entries)
        {
            if (entry is null)
            {
                throw new ArgumentException("Checksum entry cannot be null.", nameof(entries));
            }

            if (!IsSafeEntryFileName(entry.FileName, out var nameError))
            {
                throw new ArgumentException($"Unsafe checksum filename '{entry.FileName}': {nameError}", nameof(entries));
            }

            if (string.Equals(entry.FileName, manifestFileName, StringComparison.OrdinalIgnoreCase))
            {
                throw new ArgumentException(
                    $"Checksum manifest '{manifestFileName}' cannot reference itself.",
                    nameof(entries));
            }

            if (!seenFiles.Add(entry.FileName))
            {
                throw new ArgumentException(
                    $"Duplicate checksum entry filename '{entry.FileName}' (case-insensitive).",
                    nameof(entries));
            }

            if (!SecurityUtilities.IsHexSha256(entry.Sha256Hex))
            {
                throw new ArgumentException(
                    $"Invalid SHA-256 hex digest for '{entry.FileName}'.",
                    nameof(entries));
            }

            var lowerHex = SecurityUtilities.NormalizeHexToLowercase(entry.Sha256Hex);
            sb.Append(lowerHex);
            sb.Append("  ");
            sb.Append(entry.FileName);
            sb.Append('\n');
        }

        _fileSystem.CreateDirectory(parentDir);

        var tempFileName = $"{manifestFileName}.{Guid.NewGuid():N}.tmp";
        var tempPath = WindowsPathNormalizer.CombineContained(parentDir, tempFileName);
        var contentBytes = SecurityUtilities.StrictUtf8NoBom.GetBytes(sb.ToString());

        try
        {
            await _fileSystem.WriteAllBytesAsync(tempPath, contentBytes, cancellationToken).ConfigureAwait(false);
            _fileSystem.MoveFile(tempPath, normalizedPath, overwrite: true);
        }
        catch
        {
            TryDeleteTempFile(tempPath);
            throw;
        }
    }

    public async Task<IReadOnlyList<ChecksumEntry>> ParseChecksumManifestAsync(
        string checksumsFilePath,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(checksumsFilePath);
        cancellationToken.ThrowIfCancellationRequested();

        var normalizedPath = _fileSystem.NormalizePath(checksumsFilePath);
        var manifestFileName = WindowsPathNormalizer.GetFileName(normalizedPath);
        if (string.IsNullOrEmpty(manifestFileName))
        {
            throw new WinShiftException(
                "Checksum manifest path must reference a file.",
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "INVALID_CHECKSUM_PATH");
        }

        var info = _fileSystem.GetEntryInfo(normalizedPath);
        if (info is null || info.IsDirectory || info.IsSymlinkOrReparsePoint)
        {
            throw new WinShiftException(
                $"Checksum manifest '{manifestFileName}' is missing or not a regular file.",
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "MISSING_CHECKSUM_MANIFEST");
        }

        if (info.SizeBytes > MaxChecksumManifestBytes)
        {
            throw new WinShiftException(
                "Checksum manifest exceeds maximum permitted size.",
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "OVERSIZED_CHECKSUM_MANIFEST");
        }

        var rawBytes = await _fileSystem.ReadAllBytesAsync(normalizedPath, cancellationToken).ConfigureAwait(false);
        string text;
        try
        {
            text = SecurityUtilities.DecodeStrictUtf8StripBom(rawBytes);
        }
        catch (DecoderFallbackException ex)
        {
            throw new WinShiftException(
                "Checksum manifest contains invalid UTF-8 sequences.",
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "INVALID_CHECKSUM_UTF8",
                ex);
        }

        if (text.EndsWith("\r\n", StringComparison.Ordinal))
        {
            text = text[..^2];
        }
        else if (text.EndsWith('\n'))
        {
            text = text[..^1];
        }

        if (string.IsNullOrEmpty(text))
        {
            throw new WinShiftException(
                "Checksum manifest is empty.",
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "EMPTY_CHECKSUM_MANIFEST");
        }

        var rawLines = text.Split('\n');
        var entries = new List<ChecksumEntry>(rawLines.Length);
        var seenFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (var i = 0; i < rawLines.Length; i++)
        {
            var line = rawLines[i];
            if (line.EndsWith('\r'))
            {
                line = line[..^1];
            }

            if (line.Length < 67 || line[64] != ' ' || line[65] != ' ')
            {
                throw new WinShiftException(
                    $"Malformed checksum manifest syntax at line {i + 1}; expected '<64-hex>  <filename>'.",
                    WinShiftExitCode.CryptoOrIntegrityFailure,
                    "MALFORMED_CHECKSUM_LINE");
            }

            var hex = line[..64];
            if (!SecurityUtilities.IsHexSha256(hex))
            {
                throw new WinShiftException(
                    $"Invalid SHA-256 hex digest at line {i + 1}.",
                    WinShiftExitCode.CryptoOrIntegrityFailure,
                    "INVALID_CHECKSUM_HEX");
            }

            var fileName = line[66..];
            if (!IsSafeEntryFileName(fileName, out var nameError))
            {
                throw new WinShiftException(
                    $"Unsafe filename in checksum manifest at line {i + 1}: {nameError}",
                    WinShiftExitCode.CryptoOrIntegrityFailure,
                    "UNSAFE_CHECKSUM_FILENAME");
            }

            if (string.Equals(fileName, manifestFileName, StringComparison.OrdinalIgnoreCase))
            {
                throw new WinShiftException(
                    $"Checksum manifest cannot reference itself at line {i + 1}.",
                    WinShiftExitCode.CryptoOrIntegrityFailure,
                    "SELF_REFERENCING_CHECKSUM");
            }

            if (!seenFiles.Add(fileName))
            {
                throw new WinShiftException(
                    $"Duplicate checksum filename '{fileName}' at line {i + 1}.",
                    WinShiftExitCode.CryptoOrIntegrityFailure,
                    "DUPLICATE_CHECKSUM_ENTRY");
            }

            entries.Add(new ChecksumEntry(fileName, SecurityUtilities.NormalizeHexToLowercase(hex)));
        }

        return entries;
    }

    public async Task<(bool AllValid, IReadOnlyList<string> Errors)> VerifyChecksumManifestAsync(
        string directoryPath,
        string checksumsFileName = WshiftFormatConstants.DefaultChecksumsFileName,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var errors = new List<string>();

        if (string.IsNullOrWhiteSpace(directoryPath) || !WindowsPathNormalizer.TryNormalize(directoryPath, out var normalizedDir, out _))
        {
            errors.Add("Checksum verification directory path is invalid.");
            return (false, errors);
        }

        if (!IsSafeEntryFileName(checksumsFileName, out var nameError))
        {
            errors.Add($"Invalid checksum manifest filename '{checksumsFileName}': {nameError}");
            return (false, errors);
        }

        var dirInfo = _fileSystem.GetEntryInfo(normalizedDir);
        if (dirInfo is null || !dirInfo.IsDirectory || dirInfo.IsSymlinkOrReparsePoint)
        {
            errors.Add("Target directory for checksum verification does not exist or is not a regular directory.");
            return (false, errors);
        }

        var checksumsPath = WindowsPathNormalizer.CombineContained(normalizedDir, checksumsFileName);
        if (!_fileSystem.FileExists(checksumsPath))
        {
            errors.Add($"Checksum manifest '{checksumsFileName}' is missing.");
            return (false, errors);
        }

        IReadOnlyList<ChecksumEntry> entries;
        try
        {
            entries = await ParseChecksumManifestAsync(checksumsPath, cancellationToken).ConfigureAwait(false);
        }
        catch (WinShiftException ex)
        {
            errors.Add(ex.Message);
            return (false, errors);
        }
        catch (IOException ex)
        {
            errors.Add($"Unable to read checksum manifest: {ex.Message}");
            return (false, errors);
        }
        catch (UnauthorizedAccessException ex)
        {
            errors.Add($"Access denied reading checksum manifest: {ex.Message}");
            return (false, errors);
        }

        foreach (var entry in entries)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var targetPath = WindowsPathNormalizer.CombineContained(normalizedDir, entry.FileName);
            FileEntryInfo? info;
            try
            {
                info = _fileSystem.GetEntryInfo(targetPath);
            }
            catch (IOException ex)
            {
                errors.Add($"Unable to inspect '{entry.FileName}': {ex.Message}");
                continue;
            }
            catch (UnauthorizedAccessException ex)
            {
                errors.Add($"Access denied inspecting '{entry.FileName}': {ex.Message}");
                continue;
            }

            if (info is null || info.IsDirectory || info.IsSymlinkOrReparsePoint)
            {
                errors.Add($"Checksummed file '{entry.FileName}' is missing or not a regular file.");
                continue;
            }

            string actualHex;
            try
            {
                actualHex = await ComputeFileSha256Async(targetPath, cancellationToken).ConfigureAwait(false);
            }
            catch (IOException ex)
            {
                errors.Add($"Failed reading '{entry.FileName}' for SHA-256 verification: {ex.Message}");
                continue;
            }
            catch (UnauthorizedAccessException ex)
            {
                errors.Add($"Access denied reading '{entry.FileName}' for SHA-256 verification: {ex.Message}");
                continue;
            }

            if (!SecurityUtilities.FixedTimeSha256HexEquals(entry.Sha256Hex, actualHex))
            {
                errors.Add($"SHA-256 checksum mismatch for '{entry.FileName}'.");
            }
        }

        return (errors.Count == 0, errors);
    }

    internal static bool IsSafeEntryFileName(string? fileName, out string? error)
    {
        error = null;
        if (string.IsNullOrEmpty(fileName))
        {
            error = "Filename cannot be null or empty.";
            return false;
        }

        if (char.IsWhiteSpace(fileName[0]) || char.IsWhiteSpace(fileName[^1]))
        {
            error = "Filename cannot have leading or trailing whitespace.";
            return false;
        }

        if (fileName is "." or "..")
        {
            error = "Filename cannot be '.' or '..'.";
            return false;
        }

        if (fileName.Contains('/', StringComparison.Ordinal)
            || fileName.Contains('\\', StringComparison.Ordinal)
            || fileName.Contains(':', StringComparison.Ordinal))
        {
            error = "Filename cannot contain path separators or colons.";
            return false;
        }

        if (!WindowsPathNormalizer.TryParse($@"C:\{fileName}", out var parsed, out error))
        {
            return false;
        }

        if (parsed.Segments.Count != 1 || !string.Equals(parsed.Segments[0], fileName, StringComparison.Ordinal))
        {
            error = "Filename must resolve to a single exact path segment.";
            return false;
        }

        return true;
    }

    private void TryDeleteTempFile(string tempPath)
    {
        try
        {
            if (_fileSystem.FileExists(tempPath))
            {
                _fileSystem.DeleteFile(tempPath);
            }
        }
        catch (IOException)
        {
            // Best-effort cleanup of sibling temp file.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort cleanup of sibling temp file.
        }
    }
}
