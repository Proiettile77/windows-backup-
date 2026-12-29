using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Generators;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Services;
using BcArgon2Parameters = Org.BouncyCastle.Crypto.Parameters.Argon2Parameters;

namespace WinShift.Core.Security;

/// <summary>
/// Stateless, thread-safe streaming authenticated encryption engine for the <c>.wshift</c> v1 container
/// using RFC 9106 Argon2id + HKDF-SHA256 + chunked AES-256-GCM.
/// </summary>
public sealed class CryptoProvider : ICryptoProvider
{
    private const int KeyLengthBytes = 32;
    private const int AadLengthBytes = 41; // 32B SHA256(rawHeader) + 8B chunkIndex BE + 1B isFinal

    private static readonly byte[] HkdfInfoBytes = Encoding.UTF8.GetBytes(WshiftFormatConstants.HkdfAeadKeyInfo);

    public async Task<WshiftHeader> EncryptStreamAsync(
        Stream plaintextInput,
        Stream ciphertextOutput,
        ReadOnlyMemory<byte> passphraseUtf8,
        string publicMetadataJson,
        Argon2Parameters kdfParameters,
        uint chunkSizeBytes = WshiftFormatConstants.DefaultChunkSizeBytes,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plaintextInput);
        ArgumentNullException.ThrowIfNull(ciphertextOutput);
        ArgumentNullException.ThrowIfNull(publicMetadataJson);

        if (!plaintextInput.CanRead)
        {
            throw new ArgumentException("Plaintext input stream must be readable.", nameof(plaintextInput));
        }

        if (!ciphertextOutput.CanWrite)
        {
            throw new ArgumentException("Ciphertext output stream must be writable.", nameof(ciphertextOutput));
        }

        cancellationToken.ThrowIfCancellationRequested();

        if (passphraseUtf8.IsEmpty)
        {
            throw new WinShiftException(
                "Passphrase cannot be empty.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "EMPTY_PASSPHRASE");
        }

        if (!kdfParameters.IsWithinSafeBounds())
        {
            throw new WinShiftException(
                "Argon2id KDF parameters violate RFC 9106 or DoS safety bounds.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_KDF_PARAMETERS");
        }

        if (chunkSizeBytes < WshiftFormatConstants.MinChunkSizeBytes || chunkSizeBytes > WshiftFormatConstants.MaxChunkSizeBytes)
        {
            throw new WinShiftException(
                $"Chunk size {chunkSizeBytes} is outside allowed bounds [{WshiftFormatConstants.MinChunkSizeBytes}..{WshiftFormatConstants.MaxChunkSizeBytes}].",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_CHUNK_SIZE");
        }

        var metadataBytes = ValidateAndEncodePublicMetadata(publicMetadataJson, passphraseUtf8.Span);

        var salt = new byte[WshiftFormatConstants.SaltLengthBytes];
        var noncePrefix = new byte[WshiftFormatConstants.NoncePrefixLengthBytes];
        RandomNumberGenerator.Fill(salt);
        RandomNumberGenerator.Fill(noncePrefix);

        var rawHeaderBytes = BuildRawHeaderBytes(kdfParameters, chunkSizeBytes, salt, noncePrefix, metadataBytes);
        var headerHash = SHA256.HashData(rawHeaderBytes);

        var chunkSize = (int)chunkSizeBytes;
        var plaintextBuf = new byte[chunkSize];
        var ciphertextBuf = new byte[chunkSize];
        var tagBuf = new byte[WshiftFormatConstants.GcmTagLengthBytes];
        var lenBuf = new byte[4];
        var lookaheadBuf = new byte[1];
        var nonce = new byte[WshiftFormatConstants.NonceLengthBytes];
        var aad = new byte[AadLengthBytes];
        byte[]? cek = null;

        try
        {
            cek = await DeriveContentEncryptionKeyAsync(passphraseUtf8, salt, kdfParameters, cancellationToken).ConfigureAwait(false);
            await ciphertextOutput.WriteAsync(rawHeaderBytes, cancellationToken).ConfigureAwait(false);

            noncePrefix.CopyTo(nonce, 0);
            headerHash.CopyTo(aad, 0);

            using var aesGcm = new AesGcm(cek, WshiftFormatConstants.GcmTagLengthBytes);

            var hasLookahead = false;
            ulong chunkIndex = 0;

            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var offset = 0;
                if (hasLookahead)
                {
                    plaintextBuf[0] = lookaheadBuf[0];
                    offset = 1;
                    hasLookahead = false;
                }

                var readCount = await ReadUpToAsync(
                    plaintextInput,
                    plaintextBuf.AsMemory(offset, chunkSize - offset),
                    cancellationToken).ConfigureAwait(false);

                var chunkLen = offset + readCount;
                bool isFinal;

                if (chunkLen < chunkSize)
                {
                    isFinal = true;
                }
                else
                {
                    var probeCount = await ReadUpToAsync(plaintextInput, lookaheadBuf.AsMemory(0, 1), cancellationToken).ConfigureAwait(false);
                    if (probeCount == 0)
                    {
                        isFinal = true;
                    }
                    else
                    {
                        hasLookahead = true;
                        isFinal = false;
                    }
                }

                WriteChunkNonceAndAad(nonce, aad, chunkIndex, isFinal);
                aesGcm.Encrypt(
                    nonce,
                    plaintextBuf.AsSpan(0, chunkLen),
                    ciphertextBuf.AsSpan(0, chunkLen),
                    tagBuf,
                    aad);

                BinaryPrimitives.WriteUInt32LittleEndian(lenBuf, (uint)chunkLen);
                await ciphertextOutput.WriteAsync(lenBuf, cancellationToken).ConfigureAwait(false);
                if (chunkLen > 0)
                {
                    await ciphertextOutput.WriteAsync(ciphertextBuf.AsMemory(0, chunkLen), cancellationToken).ConfigureAwait(false);
                }

                await ciphertextOutput.WriteAsync(tagBuf, cancellationToken).ConfigureAwait(false);

                if (isFinal)
                {
                    break;
                }

                checked
                {
                    chunkIndex++;
                }
            }

            return new WshiftHeader(
                WshiftFormatConstants.FormatVersion,
                WshiftFormatConstants.KdfArgon2id,
                WshiftFormatConstants.CipherAes256GcmChunked,
                kdfParameters.MemoryKiB,
                kdfParameters.Iterations,
                kdfParameters.Parallelism,
                chunkSizeBytes,
                salt,
                noncePrefix,
                publicMetadataJson,
                rawHeaderBytes);
        }
        finally
        {
            if (cek is not null)
            {
                CryptographicOperations.ZeroMemory(cek);
            }

            CryptographicOperations.ZeroMemory(plaintextBuf);
            CryptographicOperations.ZeroMemory(lookaheadBuf);
            CryptographicOperations.ZeroMemory(tagBuf);
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    public async Task<WshiftHeader> ReadAndValidateHeaderAsync(
        Stream ciphertextInput,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(ciphertextInput);
        if (!ciphertextInput.CanRead)
        {
            throw new ArgumentException("Ciphertext input stream must be readable.", nameof(ciphertextInput));
        }

        cancellationToken.ThrowIfCancellationRequested();

        var fixedHeader = new byte[WshiftFormatConstants.FixedHeaderSizeBytes];
        var fixedRead = await ReadUpToAsync(ciphertextInput, fixedHeader, cancellationToken).ConfigureAwait(false);
        if (fixedRead < WshiftFormatConstants.FixedHeaderSizeBytes)
        {
            throw new WinShiftException(
                "Encrypted stream is truncated before the end of the 68-byte .wshift fixed header.",
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "TRUNCATED_HEADER");
        }

        if (!fixedHeader.AsSpan(0, 8).SequenceEqual(WshiftFormatConstants.MagicBytes))
        {
            throw new WinShiftException(
                "Invalid .wshift container magic bytes.",
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "INVALID_MAGIC");
        }

        var formatVersion = BinaryPrimitives.ReadUInt16LittleEndian(fixedHeader.AsSpan(8, 2));
        if (formatVersion != WshiftFormatConstants.FormatVersion)
        {
            throw new WinShiftException(
                $"Unsupported .wshift format version {formatVersion}.",
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "UNSUPPORTED_FORMAT_VERSION");
        }

        var kdfId = fixedHeader[10];
        if (kdfId != WshiftFormatConstants.KdfArgon2id)
        {
            throw new WinShiftException(
                $"Unsupported .wshift KDF identifier 0x{kdfId:X2}.",
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "UNSUPPORTED_KDF");
        }

        var cipherId = fixedHeader[11];
        if (cipherId != WshiftFormatConstants.CipherAes256GcmChunked)
        {
            throw new WinShiftException(
                $"Unsupported .wshift cipher identifier 0x{cipherId:X2}.",
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "UNSUPPORTED_CIPHER");
        }

        var memoryKiB = BinaryPrimitives.ReadUInt32LittleEndian(fixedHeader.AsSpan(12, 4));
        var iterations = BinaryPrimitives.ReadUInt32LittleEndian(fixedHeader.AsSpan(16, 4));
        var parallelism = BinaryPrimitives.ReadUInt32LittleEndian(fixedHeader.AsSpan(20, 4));
        var kdfParams = new Argon2Parameters(memoryKiB, iterations, parallelism);
        if (!kdfParams.IsWithinSafeBounds())
        {
            throw new WinShiftException(
                "Header Argon2id parameters exceed safe RFC 9106 / DoS limits and were rejected before KDF allocation.",
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "KDF_BOUNDS_EXCEEDED");
        }

        var chunkSizeBytes = BinaryPrimitives.ReadUInt32LittleEndian(fixedHeader.AsSpan(24, 4));
        if (chunkSizeBytes < WshiftFormatConstants.MinChunkSizeBytes || chunkSizeBytes > WshiftFormatConstants.MaxChunkSizeBytes)
        {
            throw new WinShiftException(
                $"Header chunk size {chunkSizeBytes} is outside allowed bounds.",
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "INVALID_CHUNK_SIZE");
        }

        var metadataLength = BinaryPrimitives.ReadUInt32LittleEndian(fixedHeader.AsSpan(64, 4));
        if (metadataLength == 0 || metadataLength > WshiftFormatConstants.MaxPublicMetadataBytes)
        {
            throw new WinShiftException(
                $"Header public metadata length {metadataLength} is outside allowed bounds [1..{WshiftFormatConstants.MaxPublicMetadataBytes}].",
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "INVALID_METADATA_LENGTH");
        }

        var rawHeaderBytes = new byte[WshiftFormatConstants.FixedHeaderSizeBytes + (int)metadataLength];
        Buffer.BlockCopy(fixedHeader, 0, rawHeaderBytes, 0, WshiftFormatConstants.FixedHeaderSizeBytes);

        var metaRead = await ReadUpToAsync(
            ciphertextInput,
            rawHeaderBytes.AsMemory(WshiftFormatConstants.FixedHeaderSizeBytes, (int)metadataLength),
            cancellationToken).ConfigureAwait(false);
        if (metaRead < (int)metadataLength)
        {
            throw new WinShiftException(
                "Encrypted stream is truncated inside header public metadata.",
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "TRUNCATED_HEADER_METADATA");
        }

        string metadataJson;
        try
        {
            metadataJson = SecurityUtilities.StrictUtf8NoBom.GetString(
                rawHeaderBytes,
                WshiftFormatConstants.FixedHeaderSizeBytes,
                (int)metadataLength);
        }
        catch (DecoderFallbackException ex)
        {
            throw new WinShiftException(
                "Header public metadata contains invalid UTF-8 bytes.",
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "INVALID_HEADER_METADATA_UTF8",
                ex);
        }

        if (!SecurityUtilities.IsValidZeroPiiJsonObject(metadataJson, logRedactor: null, environmentProvider: null, out var metaError))
        {
            throw new WinShiftException(
                $"Header public metadata validation failed: {metaError}",
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "INVALID_HEADER_METADATA");
        }

        var salt = new byte[WshiftFormatConstants.SaltLengthBytes];
        Buffer.BlockCopy(fixedHeader, 28, salt, 0, WshiftFormatConstants.SaltLengthBytes);
        var noncePrefix = new byte[WshiftFormatConstants.NoncePrefixLengthBytes];
        Buffer.BlockCopy(fixedHeader, 60, noncePrefix, 0, WshiftFormatConstants.NoncePrefixLengthBytes);

        return new WshiftHeader(
            formatVersion,
            kdfId,
            cipherId,
            memoryKiB,
            iterations,
            parallelism,
            chunkSizeBytes,
            salt,
            noncePrefix,
            metadataJson,
            rawHeaderBytes);
    }

    public async Task<WshiftHeader> DecryptStreamAsync(
        Stream ciphertextInput,
        Stream plaintextOutput,
        ReadOnlyMemory<byte> passphraseUtf8,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(ciphertextInput);
        ArgumentNullException.ThrowIfNull(plaintextOutput);

        if (!ciphertextInput.CanRead)
        {
            throw new ArgumentException("Ciphertext input stream must be readable.", nameof(ciphertextInput));
        }

        if (!plaintextOutput.CanWrite)
        {
            throw new ArgumentException("Plaintext output stream must be writable.", nameof(plaintextOutput));
        }

        cancellationToken.ThrowIfCancellationRequested();

        if (passphraseUtf8.IsEmpty)
        {
            throw new WinShiftException(
                "Passphrase cannot be empty.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "EMPTY_PASSPHRASE");
        }

        var header = await ReadAndValidateHeaderAsync(ciphertextInput, cancellationToken).ConfigureAwait(false);

        // Read and validate the first chunk frame length BEFORE invoking Argon2id (fast-fail on 0-chunk truncation or corrupt length).
        var currentLenBuf = new byte[4];
        var firstLenRead = await ReadUpToAsync(ciphertextInput, currentLenBuf, cancellationToken).ConfigureAwait(false);
        if (firstLenRead == 0)
        {
            throw new WinShiftException(
                "Encrypted stream contains no ciphertext chunks after the header.",
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "TRUNCATED_PAYLOAD");
        }

        if (firstLenRead < 4)
        {
            throw new WinShiftException(
                "Encrypted stream is truncated inside the first chunk length prefix.",
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "TRUNCATED_CHUNK_HEADER");
        }

        var plaintextLen = BinaryPrimitives.ReadUInt32LittleEndian(currentLenBuf);
        if (plaintextLen > header.ChunkSizeBytes)
        {
            throw new WinShiftException(
                $"Chunk length {plaintextLen} exceeds declared header chunk size {header.ChunkSizeBytes}.",
                WinShiftExitCode.CryptoOrIntegrityFailure,
                "CHUNK_SIZE_EXCEEDED");
        }

        var kdfParams = new Argon2Parameters(header.Argon2MemoryKiB, header.Argon2Iterations, header.Argon2Parallelism);
        var chunkSize = (int)header.ChunkSizeBytes;
        var ciphertextBuf = new byte[chunkSize];
        var plaintextBuf = new byte[chunkSize];
        var tagBuf = new byte[WshiftFormatConstants.GcmTagLengthBytes];
        var nextLenBuf = new byte[4];
        var nonce = new byte[WshiftFormatConstants.NonceLengthBytes];
        var aad = new byte[AadLengthBytes];
        byte[]? cek = null;

        try
        {
            cek = await DeriveContentEncryptionKeyAsync(passphraseUtf8, header.Salt.ToArray(), kdfParams, cancellationToken).ConfigureAwait(false);
            header.NoncePrefix.Span.CopyTo(nonce);
            SHA256.HashData(header.RawHeaderBytes.Span, aad.AsSpan(0, 32));

            using var aesGcm = new AesGcm(cek, WshiftFormatConstants.GcmTagLengthBytes);
            ulong chunkIndex = 0;

            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (plaintextLen > header.ChunkSizeBytes)
                {
                    throw new WinShiftException(
                        $"Chunk {chunkIndex} length {plaintextLen} exceeds header chunk size {header.ChunkSizeBytes}.",
                        WinShiftExitCode.CryptoOrIntegrityFailure,
                        "CHUNK_SIZE_EXCEEDED");
                }

                var len = (int)plaintextLen;
                if (len > 0)
                {
                    var ctRead = await ReadUpToAsync(ciphertextInput, ciphertextBuf.AsMemory(0, len), cancellationToken).ConfigureAwait(false);
                    if (ctRead < len)
                    {
                        throw new WinShiftException(
                            $"Encrypted stream is truncated inside chunk {chunkIndex} ciphertext.",
                            WinShiftExitCode.CryptoOrIntegrityFailure,
                            "TRUNCATED_CHUNK_CIPHERTEXT");
                    }
                }

                var tagRead = await ReadUpToAsync(ciphertextInput, tagBuf, cancellationToken).ConfigureAwait(false);
                if (tagRead < WshiftFormatConstants.GcmTagLengthBytes)
                {
                    throw new WinShiftException(
                        $"Encrypted stream is truncated inside chunk {chunkIndex} authentication tag.",
                        WinShiftExitCode.CryptoOrIntegrityFailure,
                        "TRUNCATED_CHUNK_TAG");
                }

                // 4-byte lookahead BEFORE Decrypt:
                // - 1..3 trailing bytes fail immediately before writing final chunk plaintext.
                // - >= 4 trailing bytes force isFinal = false (0x00) vs true (0x01), failing GCM tag verification BEFORE writing plaintext!
                var nextRead = await ReadUpToAsync(ciphertextInput, nextLenBuf, cancellationToken).ConfigureAwait(false);
                if (nextRead > 0 && nextRead < 4)
                {
                    throw new WinShiftException(
                        "Encrypted stream contains unauthenticated trailing bytes after chunk tag.",
                        WinShiftExitCode.CryptoOrIntegrityFailure,
                        "TRAILING_GARBAGE");
                }

                var isFinal = nextRead == 0;
                if (len == 0 && (!isFinal || chunkIndex > 0))
                {
                    throw new WinShiftException(
                        "Unexpected empty chunk in non-empty .wshift stream.",
                        WinShiftExitCode.CryptoOrIntegrityFailure,
                        "INVALID_EMPTY_CHUNK");
                }

                WriteChunkNonceAndAad(nonce, aad, chunkIndex, isFinal);

                try
                {
                    aesGcm.Decrypt(
                        nonce,
                        ciphertextBuf.AsSpan(0, len),
                        tagBuf,
                        plaintextBuf.AsSpan(0, len),
                        aad);
                }
                catch (CryptographicException ex)
                {
                    throw new WinShiftException(
                        "Cryptographic authentication failed: wrong passphrase, tampered container, or trailing garbage detected.",
                        WinShiftExitCode.CryptoOrIntegrityFailure,
                        "AEAD_AUTH_FAILED",
                        ex);
                }

                if (len > 0)
                {
                    await plaintextOutput.WriteAsync(plaintextBuf.AsMemory(0, len), cancellationToken).ConfigureAwait(false);
                }

                if (isFinal)
                {
                    break;
                }

                plaintextLen = BinaryPrimitives.ReadUInt32LittleEndian(nextLenBuf);
                checked
                {
                    chunkIndex++;
                }
            }

            return header;
        }
        finally
        {
            if (cek is not null)
            {
                CryptographicOperations.ZeroMemory(cek);
            }

            CryptographicOperations.ZeroMemory(plaintextBuf);
            CryptographicOperations.ZeroMemory(tagBuf);
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    private static byte[] ValidateAndEncodePublicMetadata(string publicMetadataJson, ReadOnlySpan<byte> passphraseUtf8)
    {
        byte[] metadataBytes;
        try
        {
            metadataBytes = SecurityUtilities.StrictUtf8NoBom.GetBytes(publicMetadataJson);
        }
        catch (EncoderFallbackException ex)
        {
            throw new WinShiftException(
                "Public metadata contains invalid Unicode characters.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_METADATA_UTF8",
                ex);
        }

        if (metadataBytes.Length == 0 || metadataBytes.Length > WshiftFormatConstants.MaxPublicMetadataBytes)
        {
            throw new WinShiftException(
                $"Public metadata UTF-8 byte length ({metadataBytes.Length}) exceeds allowed bounds [1..{WshiftFormatConstants.MaxPublicMetadataBytes}].",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_METADATA_LENGTH");
        }

        string? passphraseText = null;
        if (passphraseUtf8.Length >= 4)
        {
            try
            {
                passphraseText = SecurityUtilities.StrictUtf8NoBom.GetString(passphraseUtf8);
            }
            catch (DecoderFallbackException)
            {
                passphraseText = null;
            }
        }

        if (!SecurityUtilities.IsValidZeroPiiJsonObject(publicMetadataJson, logRedactor: null, environmentProvider: null, out var error, passphraseText))
        {
            throw new WinShiftException(
                $"Public metadata rejected: {error}",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "INVALID_PUBLIC_METADATA");
        }

        if (passphraseUtf8.Length >= 4 && metadataBytes.AsSpan().IndexOf(passphraseUtf8) >= 0)
        {
            throw new WinShiftException(
                "Public metadata must never contain the encryption passphrase.",
                WinShiftExitCode.InvalidArgumentsOrSchema,
                "PASSPHRASE_IN_PUBLIC_METADATA");
        }

        return metadataBytes;
    }

    private static byte[] BuildRawHeaderBytes(
        Argon2Parameters kdfParameters,
        uint chunkSizeBytes,
        byte[] salt,
        byte[] noncePrefix,
        byte[] metadataBytes)
    {
        var raw = new byte[WshiftFormatConstants.FixedHeaderSizeBytes + metadataBytes.Length];
        WshiftFormatConstants.MagicBytes.CopyTo(raw.AsSpan(0, 8));
        BinaryPrimitives.WriteUInt16LittleEndian(raw.AsSpan(8, 2), WshiftFormatConstants.FormatVersion);
        raw[10] = WshiftFormatConstants.KdfArgon2id;
        raw[11] = WshiftFormatConstants.CipherAes256GcmChunked;
        BinaryPrimitives.WriteUInt32LittleEndian(raw.AsSpan(12, 4), kdfParameters.MemoryKiB);
        BinaryPrimitives.WriteUInt32LittleEndian(raw.AsSpan(16, 4), kdfParameters.Iterations);
        BinaryPrimitives.WriteUInt32LittleEndian(raw.AsSpan(20, 4), kdfParameters.Parallelism);
        BinaryPrimitives.WriteUInt32LittleEndian(raw.AsSpan(24, 4), chunkSizeBytes);
        Buffer.BlockCopy(salt, 0, raw, 28, WshiftFormatConstants.SaltLengthBytes);
        Buffer.BlockCopy(noncePrefix, 0, raw, 60, WshiftFormatConstants.NoncePrefixLengthBytes);
        BinaryPrimitives.WriteUInt32LittleEndian(raw.AsSpan(64, 4), (uint)metadataBytes.Length);
        Buffer.BlockCopy(metadataBytes, 0, raw, WshiftFormatConstants.FixedHeaderSizeBytes, metadataBytes.Length);
        return raw;
    }

    private static void WriteChunkNonceAndAad(byte[] nonce, byte[] aad, ulong chunkIndex, bool isFinal)
    {
        BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4, 8), chunkIndex);
        BinaryPrimitives.WriteUInt64BigEndian(aad.AsSpan(32, 8), chunkIndex);
        aad[40] = isFinal ? (byte)0x01 : (byte)0x00;
    }

    private static Task<byte[]> DeriveContentEncryptionKeyAsync(
        ReadOnlyMemory<byte> passphraseUtf8,
        byte[] salt,
        Argon2Parameters kdfParameters,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var passphraseCopy = passphraseUtf8.ToArray();
        return Task.Run(() =>
        {
            var masterKey = new byte[KeyLengthBytes];
            try
            {
                cancellationToken.ThrowIfCancellationRequested();

                var bcParams = new BcArgon2Parameters.Builder(BcArgon2Parameters.Argon2id)
                    .WithVersion(BcArgon2Parameters.Version13)
                    .WithMemoryAsKB((int)kdfParameters.MemoryKiB)
                    .WithIterations((int)kdfParameters.Iterations)
                    .WithParallelism((int)kdfParameters.Parallelism)
                    .WithSalt(salt)
                    .Build();

                var generator = new Argon2BytesGenerator();
                generator.Init(bcParams);
                generator.GenerateBytes(passphraseCopy, masterKey, 0, masterKey.Length);

                cancellationToken.ThrowIfCancellationRequested();

                var cek = new byte[KeyLengthBytes];
                HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, cek, salt, HkdfInfoBytes);
                return cek;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passphraseCopy);
                CryptographicOperations.ZeroMemory(masterKey);
            }
        }, CancellationToken.None);
    }

    private static async Task<int> ReadUpToAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        var totalRead = 0;
        while (totalRead < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer[totalRead..], cancellationToken).ConfigureAwait(false);
            if (n == 0)
            {
                break;
            }

            totalRead += n;
        }

        return totalRead;
    }
}
