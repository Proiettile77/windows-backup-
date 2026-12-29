using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Services;

public interface ISha256ChecksumService
{
    Task<string> ComputeFileSha256Async(string filePath, CancellationToken cancellationToken = default);

    Task<string> ComputeStreamSha256Async(Stream stream, CancellationToken cancellationToken = default);

    string ComputeBytesSha256(ReadOnlySpan<byte> data);

    Task WriteChecksumManifestAsync(
        string checksumsFilePath,
        IReadOnlyList<ChecksumEntry> entries,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<ChecksumEntry>> ParseChecksumManifestAsync(
        string checksumsFilePath,
        CancellationToken cancellationToken = default);

    Task<(bool AllValid, IReadOnlyList<string> Errors)> VerifyChecksumManifestAsync(
        string directoryPath,
        string checksumsFileName = WshiftFormatConstants.DefaultChecksumsFileName,
        CancellationToken cancellationToken = default);
}
