using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Services;

public interface ICryptoProvider
{
    Task<WshiftHeader> EncryptStreamAsync(
        Stream plaintextInput,
        Stream ciphertextOutput,
        ReadOnlyMemory<byte> passphraseUtf8,
        string publicMetadataJson,
        Argon2Parameters kdfParameters,
        uint chunkSizeBytes = WshiftFormatConstants.DefaultChunkSizeBytes,
        CancellationToken cancellationToken = default);

    Task<WshiftHeader> DecryptStreamAsync(
        Stream ciphertextInput,
        Stream plaintextOutput,
        ReadOnlyMemory<byte> passphraseUtf8,
        CancellationToken cancellationToken = default);

    Task<WshiftHeader> ReadAndValidateHeaderAsync(
        Stream ciphertextInput,
        CancellationToken cancellationToken = default);
}
