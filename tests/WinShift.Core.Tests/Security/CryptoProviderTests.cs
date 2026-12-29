using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Security;

namespace WinShift.Core.Tests.Security;

[CollectionDefinition("Argon2CpuBound")]
public sealed class Argon2CpuBoundCollection;

[Collection("Argon2CpuBound")]
public sealed class CryptoProviderTests
{
    private const string ValidPublicMetadata =
        """{"formatVersion":1,"bundleId":"ws-20261225-001","createdAtUtc":"2026-12-25T12:00:00Z","mode":"CombinedSnapshotAndClone","capabilities":{"revertSnapshot":true,"personalClone":true}}""";

    private static readonly byte[] Passphrase = Encoding.UTF8.GetBytes("Correct-Horse-Battery-Staple-2026!");
    private static readonly byte[] WrongPassphrase = Encoding.UTF8.GetBytes("Wrong-Horse-Battery-Staple-2026!");

    private readonly CryptoProvider _sut = new();

    [Fact]
    public async Task EncryptDecrypt_StandardPreset_RoundTripsByteForByte()
    {
        var plaintext = CreateDeterministicBytes(100_000);
        using var input = new MemoryStream(plaintext);
        using var cipher = new MemoryStream();

        var encHeader = await _sut.EncryptStreamAsync(
            input,
            cipher,
            Passphrase,
            ValidPublicMetadata,
            Argon2Parameters.Standard);

        Assert.Equal(WshiftFormatConstants.FormatVersion, encHeader.FormatVersion);
        Assert.Equal(WshiftFormatConstants.KdfArgon2id, encHeader.KdfId);
        Assert.Equal(WshiftFormatConstants.CipherAes256GcmChunked, encHeader.CipherId);
        Assert.Equal(Argon2Parameters.Standard.MemoryKiB, encHeader.Argon2MemoryKiB);
        Assert.Equal(Argon2Parameters.Standard.Iterations, encHeader.Argon2Iterations);
        Assert.Equal(Argon2Parameters.Standard.Parallelism, encHeader.Argon2Parallelism);
        Assert.Equal(WshiftFormatConstants.DefaultChunkSizeBytes, encHeader.ChunkSizeBytes);
        Assert.Equal(WshiftFormatConstants.SaltLengthBytes, encHeader.Salt.Length);
        Assert.Equal(WshiftFormatConstants.NoncePrefixLengthBytes, encHeader.NoncePrefix.Length);
        Assert.Equal(ValidPublicMetadata, encHeader.PublicMetadataJson);

        cipher.Position = 0;
        using var output = new MemoryStream();
        var decHeader = await _sut.DecryptStreamAsync(cipher, output, Passphrase);

        Assert.Equal(plaintext, output.ToArray());
        Assert.Equal(encHeader.RawHeaderBytes.ToArray(), decHeader.RawHeaderBytes.ToArray());
        Assert.Equal(encHeader.PublicMetadataJson, decHeader.PublicMetadataJson);
    }

    [Theory]
    [InlineData(0, 4096u)]
    [InlineData(1, 4096u)]
    [InlineData(4095, 4096u)]
    [InlineData(4096, 4096u)]
    [InlineData(4097, 4096u)]
    [InlineData(8192, 4096u)]
    [InlineData(12288, 4096u)]
    [InlineData(12289, 4096u)]
    public async Task EncryptDecrypt_ChunkBoundariesAndExactMultiples_RoundTripAndNoSpuriousEmptyChunk(int length, uint chunkSize)
    {
        var plaintext = CreateDeterministicBytes(length);
        using var input = new MemoryStream(plaintext);
        using var cipher = new MemoryStream();

        var header = await _sut.EncryptStreamAsync(
            input,
            cipher,
            Passphrase,
            ValidPublicMetadata,
            Argon2Parameters.MinimumCompliant,
            chunkSize);

        // Verify exact chunk count (no spurious empty trailing chunk on exact multiples)
        var expectedChunks = length == 0 ? 1 : (int)((length + chunkSize - 1) / chunkSize);
        var expectedCipherPayloadBytes = length + (expectedChunks * (4 + WshiftFormatConstants.GcmTagLengthBytes));
        Assert.Equal(header.RawHeaderBytes.Length + expectedCipherPayloadBytes, cipher.Length);

        cipher.Position = 0;
        using var output = new MemoryStream();
        await _sut.DecryptStreamAsync(cipher, output, Passphrase);

        Assert.Equal(plaintext, output.ToArray());
    }

    [Fact]
    public async Task EncryptDecrypt_NonSeekableAndTrickleStreams_RoundTripIdentically()
    {
        var plaintext = CreateDeterministicBytes(10_500);
        using var nonSeekableInput = new TrickleNonSeekableStream(plaintext, maxReadBytes: 17);
        using var backingCipher = new MemoryStream();
        using var nonSeekableOutput = new NonSeekableWriteStream(backingCipher);

        await _sut.EncryptStreamAsync(
            nonSeekableInput,
            nonSeekableOutput,
            Passphrase,
            ValidPublicMetadata,
            Argon2Parameters.MinimumCompliant,
            chunkSizeBytes: 4096);

        var cipherBytes = backingCipher.ToArray();
        using var trickleCipher = new TrickleNonSeekableStream(cipherBytes, maxReadBytes: 13);
        using var backingPlain = new MemoryStream();
        using var nonSeekablePlain = new NonSeekableWriteStream(backingPlain);

        await _sut.DecryptStreamAsync(trickleCipher, nonSeekablePlain, Passphrase);
        Assert.Equal(plaintext, backingPlain.ToArray());
    }

    [Fact]
    public async Task Encrypt_ProducesUniqueSaltAndNoncePrefixEveryCall()
    {
        var plaintext = CreateDeterministicBytes(256);

        using var cipher1 = new MemoryStream();
        var h1 = await _sut.EncryptStreamAsync(new MemoryStream(plaintext), cipher1, Passphrase, ValidPublicMetadata, Argon2Parameters.MinimumCompliant, 4096);

        using var cipher2 = new MemoryStream();
        var h2 = await _sut.EncryptStreamAsync(new MemoryStream(plaintext), cipher2, Passphrase, ValidPublicMetadata, Argon2Parameters.MinimumCompliant, 4096);

        Assert.NotEqual(h1.Salt.ToArray(), h2.Salt.ToArray());
        Assert.NotEqual(h1.NoncePrefix.ToArray(), h2.NoncePrefix.ToArray());
        Assert.NotEqual(cipher1.ToArray(), cipher2.ToArray());
    }

    [Fact]
    public async Task Encrypt_WireFormatHeaderOffsetsMatchFrozenContract()
    {
        var plaintext = CreateDeterministicBytes(64);
        using var cipher = new MemoryStream();
        var header = await _sut.EncryptStreamAsync(
            new MemoryStream(plaintext),
            cipher,
            Passphrase,
            ValidPublicMetadata,
            Argon2Parameters.MinimumCompliant,
            4096);

        var bytes = cipher.ToArray();
        var metaBytes = Encoding.UTF8.GetBytes(ValidPublicMetadata);

        Assert.Equal(WshiftFormatConstants.MagicBytes.ToArray(), bytes[..8]);
        Assert.Equal(WshiftFormatConstants.FormatVersion, BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(8, 2)));
        Assert.Equal(WshiftFormatConstants.KdfArgon2id, bytes[10]);
        Assert.Equal(WshiftFormatConstants.CipherAes256GcmChunked, bytes[11]);
        Assert.Equal(Argon2Parameters.MinimumCompliant.MemoryKiB, BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(12, 4)));
        Assert.Equal(Argon2Parameters.MinimumCompliant.Iterations, BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(16, 4)));
        Assert.Equal(Argon2Parameters.MinimumCompliant.Parallelism, BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(20, 4)));
        Assert.Equal(4096u, BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(24, 4)));
        Assert.Equal(header.Salt.ToArray(), bytes[28..60]);
        Assert.Equal(header.NoncePrefix.ToArray(), bytes[60..64]);
        Assert.Equal((uint)metaBytes.Length, BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(64, 4)));
        Assert.Equal(metaBytes, bytes[68..(68 + metaBytes.Length)]);
        Assert.Equal(68 + metaBytes.Length, header.RawHeaderBytes.Length);
    }

    [Fact]
    public async Task ReadAndValidateHeaderAsync_PositionsStreamExactlyAtPayloadStart()
    {
        var cipherBytes = await EncryptBytesAsync(CreateDeterministicBytes(128), 4096);
        using var stream = new MemoryStream(cipherBytes);

        var header = await _sut.ReadAndValidateHeaderAsync(stream);

        Assert.Equal(header.RawHeaderBytes.Length, stream.Position);
        var lenBuf = new byte[4];
        Assert.Equal(4, stream.Read(lenBuf, 0, 4));
        Assert.Equal(128u, BinaryPrimitives.ReadUInt32LittleEndian(lenBuf));
    }

    [Fact]
    public async Task Decrypt_WrongPassphrase_ThrowsCryptoFailureAndWritesZeroPlaintext()
    {
        var cipherBytes = await EncryptBytesAsync(CreateDeterministicBytes(1024), 4096);
        using var output = new MemoryStream();

        var ex = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.DecryptStreamAsync(new MemoryStream(cipherBytes), output, WrongPassphrase));

        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, ex.ExitCode);
        Assert.Equal(0, output.Length);
    }

    [Theory]
    [InlineData("metadata")]
    [InlineData("salt")]
    [InlineData("nonce")]
    [InlineData("ciphertext")]
    [InlineData("tag")]
    public async Task Decrypt_SingleBitFlipAnywhere_FailsAuthentication(string target)
    {
        var cipherBytes = await EncryptBytesAsync(CreateDeterministicBytes(1024), 4096);
        var metaLen = (int)BinaryPrimitives.ReadUInt32LittleEndian(cipherBytes.AsSpan(64, 4));
        var payloadStart = 68 + metaLen;

        switch (target)
        {
            case "metadata":
                // Flip a valid character inside bundleId so JSON stays syntactically valid, testing AAD binding!
                var idPos = Encoding.UTF8.GetString(cipherBytes, 68, metaLen).IndexOf("001", StringComparison.Ordinal);
                Assert.True(idPos > 0);
                cipherBytes[68 + idPos] ^= 0x01;
                break;
            case "salt":
                cipherBytes[30] ^= 0x80;
                break;
            case "nonce":
                cipherBytes[61] ^= 0x04;
                break;
            case "ciphertext":
                cipherBytes[payloadStart + 4 + 10] ^= 0x01;
                break;
            case "tag":
                cipherBytes[^1] ^= 0x01;
                break;
        }

        using var output = new MemoryStream();
        var ex = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.DecryptStreamAsync(new MemoryStream(cipherBytes), output, Passphrase));

        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, ex.ExitCode);
        Assert.Equal(0, output.Length);
    }

    [Fact]
    public async Task Decrypt_ReorderedOrDuplicatedChunks_FailsAuthentication()
    {
        var cipherBytes = await EncryptBytesAsync(CreateDeterministicBytes(4096 * 2 + 500), 4096);
        var metaLen = (int)BinaryPrimitives.ReadUInt32LittleEndian(cipherBytes.AsSpan(64, 4));
        var headerLen = 68 + metaLen;
        var chunk0Len = 4 + 4096 + 16;
        var chunk1Len = 4 + 4096 + 16;
        var chunk2Start = headerLen + chunk0Len + chunk1Len;

        // Swap chunk 0 and chunk 1
        var reordered = new byte[cipherBytes.Length];
        Buffer.BlockCopy(cipherBytes, 0, reordered, 0, headerLen);
        Buffer.BlockCopy(cipherBytes, headerLen + chunk0Len, reordered, headerLen, chunk1Len);
        Buffer.BlockCopy(cipherBytes, headerLen, reordered, headerLen + chunk1Len, chunk0Len);
        Buffer.BlockCopy(cipherBytes, chunk2Start, reordered, chunk2Start, cipherBytes.Length - chunk2Start);

        var exReorder = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.DecryptStreamAsync(new MemoryStream(reordered), new MemoryStream(), Passphrase));
        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, exReorder.ExitCode);

        // Duplicate chunk 0 before chunk 1
        var duplicated = new byte[cipherBytes.Length + chunk0Len];
        Buffer.BlockCopy(cipherBytes, 0, duplicated, 0, headerLen + chunk0Len);
        Buffer.BlockCopy(cipherBytes, headerLen, duplicated, headerLen + chunk0Len, chunk0Len);
        Buffer.BlockCopy(cipherBytes, headerLen + chunk0Len, duplicated, headerLen + (2 * chunk0Len), cipherBytes.Length - (headerLen + chunk0Len));

        var exDup = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.DecryptStreamAsync(new MemoryStream(duplicated), new MemoryStream(), Passphrase));
        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, exDup.ExitCode);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(10)]
    [InlineData(67)]
    [InlineData(68)]
    [InlineData(75)]
    public async Task Decrypt_TruncatedHeader_ThrowsCryptoFailure(int truncatedLength)
    {
        var cipherBytes = await EncryptBytesAsync(CreateDeterministicBytes(100), 4096);
        var slice = cipherBytes[..truncatedLength];

        var ex = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.DecryptStreamAsync(new MemoryStream(slice), new MemoryStream(), Passphrase));
        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, ex.ExitCode);
    }

    [Fact]
    public async Task Decrypt_TruncatedAfterHeaderOrMidChunkOrMissingFinalChunk_FailsAuthentication()
    {
        var cipherBytes = await EncryptBytesAsync(CreateDeterministicBytes(5000), 4096);
        var metaLen = (int)BinaryPrimitives.ReadUInt32LittleEndian(cipherBytes.AsSpan(64, 4));
        var headerLen = 68 + metaLen;
        var chunk0End = headerLen + 4 + 4096 + 16;

        // 0 chunks after header (fast fail before Argon2id)
        var sw = Stopwatch.StartNew();
        var ex0 = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.DecryptStreamAsync(new MemoryStream(cipherBytes[..headerLen]), new MemoryStream(), Passphrase));
        sw.Stop();
        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, ex0.ExitCode);

        // Mid chunk 0 length
        await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.DecryptStreamAsync(new MemoryStream(cipherBytes[..(headerLen + 2)]), new MemoryStream(), Passphrase));

        // Mid chunk 0 ciphertext
        await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.DecryptStreamAsync(new MemoryStream(cipherBytes[..(headerLen + 100)]), new MemoryStream(), Passphrase));

        // Mid chunk 0 tag
        await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.DecryptStreamAsync(new MemoryStream(cipherBytes[..(chunk0End - 4)]), new MemoryStream(), Passphrase));

        // Exact truncation after chunk 0 (dropping final chunk 1) — must fail BEFORE writing chunk 0 plaintext!
        using var outTrunc = new MemoryStream();
        var exDropFinal = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.DecryptStreamAsync(new MemoryStream(cipherBytes[..chunk0End]), outTrunc, Passphrase));
        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, exDropFinal.ExitCode);
        Assert.Equal(0, outTrunc.Length);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(24)]
    public async Task Decrypt_TrailingGarbageBytes_FailsBeforeWritingFinalChunkPlaintext(int garbageLength)
    {
        var cipherBytes = await EncryptBytesAsync(CreateDeterministicBytes(512), 4096);
        var tampered = new byte[cipherBytes.Length + garbageLength];
        Buffer.BlockCopy(cipherBytes, 0, tampered, 0, cipherBytes.Length);
        RandomNumberGenerator.Fill(tampered.AsSpan(cipherBytes.Length));

        using var output = new MemoryStream();
        var ex = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.DecryptStreamAsync(new MemoryStream(tampered), output, Passphrase));

        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, ex.ExitCode);
        Assert.Equal(0, output.Length);
    }

    [Theory]
    [InlineData(19455u, 2u, 1u)]
    [InlineData(2_000_000u, 2u, 1u)]
    [InlineData(65536u, 1u, 1u)]
    [InlineData(65536u, 65u, 1u)]
    [InlineData(65536u, 2u, 0u)]
    [InlineData(65536u, 2u, 17u)]
    public async Task ReadAndValidateHeader_DosOutOfBoundsKdfParameters_RejectsFastBeforeArgon2(uint mem, uint iter, uint par)
    {
        var cipherBytes = await EncryptBytesAsync(CreateDeterministicBytes(64), 4096);
        BinaryPrimitives.WriteUInt32LittleEndian(cipherBytes.AsSpan(12, 4), mem);
        BinaryPrimitives.WriteUInt32LittleEndian(cipherBytes.AsSpan(16, 4), iter);
        BinaryPrimitives.WriteUInt32LittleEndian(cipherBytes.AsSpan(20, 4), par);

        var sw = Stopwatch.StartNew();
        var ex = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.DecryptStreamAsync(new MemoryStream(cipherBytes), new MemoryStream(), Passphrase));
        sw.Stop();

        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, ex.ExitCode);
        Assert.True(sw.ElapsedMilliseconds < 250, $"DoS rejection took too long: {sw.ElapsedMilliseconds}ms");
    }

    [Theory]
    [InlineData(0u)]
    [InlineData(4095u)]
    [InlineData(16777217u)]
    public async Task EncryptAndReadHeader_InvalidChunkSizeBounds_Rejected(uint badChunkSize)
    {
        var exEnc = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.EncryptStreamAsync(
                new MemoryStream(new byte[16]),
                new MemoryStream(),
                Passphrase,
                ValidPublicMetadata,
                Argon2Parameters.MinimumCompliant,
                badChunkSize));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, exEnc.ExitCode);

        var cipherBytes = await EncryptBytesAsync(CreateDeterministicBytes(64), 4096);
        BinaryPrimitives.WriteUInt32LittleEndian(cipherBytes.AsSpan(24, 4), badChunkSize);
        var exRead = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.ReadAndValidateHeaderAsync(new MemoryStream(cipherBytes)));
        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, exRead.ExitCode);
    }

    [Fact]
    public async Task ReadAndValidateHeader_BadMagicVersionKdfCipherOrOversizedMetadata_Rejected()
    {
        var valid = await EncryptBytesAsync(CreateDeterministicBytes(64), 4096);

        // Bad magic
        var badMagic = (byte[])valid.Clone();
        badMagic[0] = (byte)'X';
        await Assert.ThrowsAsync<WinShiftException>(() => _sut.ReadAndValidateHeaderAsync(new MemoryStream(badMagic)));

        // Bad version
        var badVersion = (byte[])valid.Clone();
        BinaryPrimitives.WriteUInt16LittleEndian(badVersion.AsSpan(8, 2), 2);
        await Assert.ThrowsAsync<WinShiftException>(() => _sut.ReadAndValidateHeaderAsync(new MemoryStream(badVersion)));

        // Bad KDF ID
        var badKdf = (byte[])valid.Clone();
        badKdf[10] = 0x99;
        await Assert.ThrowsAsync<WinShiftException>(() => _sut.ReadAndValidateHeaderAsync(new MemoryStream(badKdf)));

        // Bad cipher ID
        var badCipher = (byte[])valid.Clone();
        badCipher[11] = 0x99;
        await Assert.ThrowsAsync<WinShiftException>(() => _sut.ReadAndValidateHeaderAsync(new MemoryStream(badCipher)));

        // Oversized metadata length (> 65536) rejected BEFORE allocating
        var badMetaLen = (byte[])valid.Clone();
        BinaryPrimitives.WriteUInt32LittleEndian(badMetaLen.AsSpan(64, 4), WshiftFormatConstants.MaxPublicMetadataBytes + 1);
        await Assert.ThrowsAsync<WinShiftException>(() => _sut.ReadAndValidateHeaderAsync(new MemoryStream(badMetaLen)));

        // Zero metadata length
        var zeroMetaLen = (byte[])valid.Clone();
        BinaryPrimitives.WriteUInt32LittleEndian(zeroMetaLen.AsSpan(64, 4), 0);
        await Assert.ThrowsAsync<WinShiftException>(() => _sut.ReadAndValidateHeaderAsync(new MemoryStream(zeroMetaLen)));
    }

    [Theory]
    [InlineData("""{"username":"alice"}""")]
    [InlineData("""{"email":"alice@example.com"}""")]
    [InlineData("""{"nested":{"userPath":"clean"}}""")]
    [InlineData("""{"bundleId":"C:\\Users\\Alice\\backup"}""")]
    [InlineData("""{"bundleId":"\\\\NAS\\share\\file"}""")]
    [InlineData("""{"bundleId":"S-1-5-21-1000-2000-3000-1001"}""")]
    [InlineData("""{"bundleId":"contact alice@example.com"}""")]
    [InlineData("""{"bundleId":"ghp_123456789012345678901234567890123456"}""")]
    [InlineData("""{"bundleId":"-----BEGIN RSA PRIVATE KEY-----"}""")]
    [InlineData("""["not-an-object"]""")]
    [InlineData("""not valid json""")]
    public async Task Encrypt_PublicMetadataWithPiiSecretsOrInvalidJson_Rejected(string badMetadata)
    {
        var ex = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.EncryptStreamAsync(
                new MemoryStream(new byte[16]),
                new MemoryStream(),
                Passphrase,
                badMetadata,
                Argon2Parameters.MinimumCompliant,
                4096));

        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, ex.ExitCode);
    }

    [Fact]
    public async Task Encrypt_PublicMetadataContainingPassphrase_Rejected()
    {
        var metaWithPassphrase = """{"formatVersion":1,"bundleId":"Correct-Horse-Battery-Staple-2026!"}""";
        var ex = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.EncryptStreamAsync(
                new MemoryStream(new byte[16]),
                new MemoryStream(),
                Passphrase,
                metaWithPassphrase,
                Argon2Parameters.MinimumCompliant,
                4096));

        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, ex.ExitCode);
    }

    [Fact]
    public async Task EncryptAndDecrypt_EmptyPassphraseOrOversizedMetadata_Rejected()
    {
        var exEmptyEnc = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.EncryptStreamAsync(
                new MemoryStream(new byte[16]),
                new MemoryStream(),
                ReadOnlyMemory<byte>.Empty,
                ValidPublicMetadata,
                Argon2Parameters.MinimumCompliant,
                4096));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, exEmptyEnc.ExitCode);

        var oversizedMeta = "{\"bundleId\":\"" + new string('a', (int)WshiftFormatConstants.MaxPublicMetadataBytes) + "\"}";
        var exOversized = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.EncryptStreamAsync(
                new MemoryStream(new byte[16]),
                new MemoryStream(),
                Passphrase,
                oversizedMeta,
                Argon2Parameters.MinimumCompliant,
                4096));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, exOversized.ExitCode);

        var cipherBytes = await EncryptBytesAsync(CreateDeterministicBytes(32), 4096);
        var exEmptyDec = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.DecryptStreamAsync(new MemoryStream(cipherBytes), new MemoryStream(), ReadOnlyMemory<byte>.Empty));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, exEmptyDec.ExitCode);
    }

    [Fact]
    public async Task EncryptAndDecrypt_CancelledToken_ThrowsOperationCanceledException()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            _sut.EncryptStreamAsync(
                new MemoryStream(new byte[32]),
                new MemoryStream(),
                Passphrase,
                ValidPublicMetadata,
                Argon2Parameters.MinimumCompliant,
                4096,
                cts.Token));

        var cipherBytes = await EncryptBytesAsync(CreateDeterministicBytes(32), 4096);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            _sut.DecryptStreamAsync(new MemoryStream(cipherBytes), new MemoryStream(), Passphrase, cts.Token));
    }

    [Fact]
    public async Task EncryptReadDecrypt_NonReadableOrNonWritableStreams_ThrowsArgumentException()
    {
        using var writeOnly = new NonSeekableWriteStream(new MemoryStream());
        using var readOnly = new TrickleNonSeekableStream([1, 2, 3], 3);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            _sut.EncryptStreamAsync(writeOnly, new MemoryStream(), Passphrase, ValidPublicMetadata, Argon2Parameters.MinimumCompliant));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            _sut.EncryptStreamAsync(new MemoryStream([1]), readOnly, Passphrase, ValidPublicMetadata, Argon2Parameters.MinimumCompliant));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            _sut.ReadAndValidateHeaderAsync(writeOnly));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            _sut.DecryptStreamAsync(writeOnly, new MemoryStream(), Passphrase));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            _sut.DecryptStreamAsync(new MemoryStream([1]), readOnly, Passphrase));
    }

    [Fact]
    public async Task DecryptAndReadHeader_OversizedChunkLengthOrInvalidUtf8Metadata_Rejected()
    {
        // Oversized chunk length (> header.ChunkSizeBytes) rejected fast before Argon2id
        var cipherBytes = await EncryptBytesAsync(CreateDeterministicBytes(64), 4096);
        var metaLen = (int)BinaryPrimitives.ReadUInt32LittleEndian(cipherBytes.AsSpan(64, 4));
        var payloadStart = 68 + metaLen;
        BinaryPrimitives.WriteUInt32LittleEndian(cipherBytes.AsSpan(payloadStart, 4), 4097u);

        var exChunkLen = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.DecryptStreamAsync(new MemoryStream(cipherBytes), new MemoryStream(), Passphrase));
        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, exChunkLen.ExitCode);

        // Invalid UTF-8 bytes in header public metadata
        var badUtf8 = await EncryptBytesAsync(CreateDeterministicBytes(32), 4096);
        badUtf8[69] = 0xFF;
        badUtf8[70] = 0xFE;
        var exUtf8 = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.ReadAndValidateHeaderAsync(new MemoryStream(badUtf8)));
        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, exUtf8.ExitCode);

        // Invalid KDF parameters on encrypt
        var exKdf = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.EncryptStreamAsync(
                new MemoryStream([1]),
                new MemoryStream(),
                Passphrase,
                ValidPublicMetadata,
                new Argon2Parameters(100, 1, 1)));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, exKdf.ExitCode);
    }

    [Fact]
    public async Task EncryptAndReadHeader_JsonEscapedPassphraseAndBuiltInSecretsAndTamperedHeaderPii_Rejected()
    {
        // JSON Unicode-escaped passphrase smuggling ('\u0043' == 'C')
        var escapedMeta = """{"formatVersion":1,"bundleId":"\u0043orrect-Horse-Battery-Staple-2026!"}""";
        var exEscaped = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.EncryptStreamAsync(
                new MemoryStream(new byte[16]),
                new MemoryStream(),
                Passphrase,
                escapedMeta,
                Argon2Parameters.MinimumCompliant,
                4096));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, exEscaped.ExitCode);

        // Built-in secret patterns (JWT, embedded URL creds) inside public metadata rejected even with no ILogRedactor
        var jwtMeta = """{"formatVersion":1,"bundleId":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"}""";
        await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.EncryptStreamAsync(new MemoryStream([1]), new MemoryStream(), Passphrase, jwtMeta, Argon2Parameters.MinimumCompliant, 4096));

        var urlCredMeta = """{"formatVersion":1,"bundleId":"https://alice:hunter2@nas.local/share"}""";
        await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.EncryptStreamAsync(new MemoryStream([1]), new MemoryStream(), Passphrase, urlCredMeta, Argon2Parameters.MinimumCompliant, 4096));

        // Tampered header containing PII JSON (valid UTF-8, invalid zero-PII policy) rejected on ReadAndValidateHeaderAsync
        var validCipher = await EncryptBytesAsync(CreateDeterministicBytes(64), 4096);
        var piiHeaderMeta = Encoding.UTF8.GetBytes("""{"username":"alice","formatVersion":1}""");
        var forgedHeaderStream = new byte[68 + piiHeaderMeta.Length + 20];
        Buffer.BlockCopy(validCipher, 0, forgedHeaderStream, 0, 64);
        BinaryPrimitives.WriteUInt32LittleEndian(forgedHeaderStream.AsSpan(64, 4), (uint)piiHeaderMeta.Length);
        Buffer.BlockCopy(piiHeaderMeta, 0, forgedHeaderStream, 68, piiHeaderMeta.Length);
        var exHeaderPii = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.ReadAndValidateHeaderAsync(new MemoryStream(forgedHeaderStream)));
        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, exHeaderPii.ExitCode);
    }

    [Fact]
    public async Task Decrypt_SecondChunkOversizedLengthOrUnexpectedEmptyChunk_Rejected()
    {
        // Build a 2-chunk valid ciphertext (chunkSize=4096, plaintext=4500)
        var cipherBytes = await EncryptBytesAsync(CreateDeterministicBytes(4500), 4096);
        var metaLen = (int)BinaryPrimitives.ReadUInt32LittleEndian(cipherBytes.AsSpan(64, 4));
        var headerLen = 68 + metaLen;
        var chunk1Start = headerLen + 4 + 4096 + 16;

        // Tamper chunk 1 length to exceed ChunkSizeBytes (> 4096)
        var oversizedChunk1 = (byte[])cipherBytes.Clone();
        BinaryPrimitives.WriteUInt32LittleEndian(oversizedChunk1.AsSpan(chunk1Start, 4), 5000u);
        var exOver = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.DecryptStreamAsync(new MemoryStream(oversizedChunk1), new MemoryStream(), Passphrase));
        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, exOver.ExitCode);
        Assert.Equal("CHUNK_SIZE_EXCEEDED", exOver.ErrorCode);

        // Tamper chunk 1 to be a spurious trailing empty chunk (len == 0, chunkIndex == 1)
        var emptyChunk1 = new byte[chunk1Start + 4 + WshiftFormatConstants.GcmTagLengthBytes];
        Buffer.BlockCopy(cipherBytes, 0, emptyChunk1, 0, chunk1Start);
        BinaryPrimitives.WriteUInt32LittleEndian(emptyChunk1.AsSpan(chunk1Start, 4), 0u);
        var exEmpty = await Assert.ThrowsAsync<WinShiftException>(() =>
            _sut.DecryptStreamAsync(new MemoryStream(emptyChunk1), new MemoryStream(), Passphrase));
        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, exEmpty.ExitCode);
        Assert.Equal("INVALID_EMPTY_CHUNK", exEmpty.ErrorCode);
    }

    private async Task<byte[]> EncryptBytesAsync(byte[] plaintext, uint chunkSize)
    {
        using var input = new MemoryStream(plaintext);
        using var output = new MemoryStream();
        await _sut.EncryptStreamAsync(input, output, Passphrase, ValidPublicMetadata, Argon2Parameters.MinimumCompliant, chunkSize);
        return output.ToArray();
    }

    private static byte[] CreateDeterministicBytes(int length)
    {
        var data = new byte[length];
        for (var i = 0; i < length; i++)
        {
            data[i] = (byte)((i * 31 + 17) & 0xFF);
        }

        return data;
    }

    private sealed class TrickleNonSeekableStream(byte[] data, int maxReadBytes) : Stream
    {
        private int _pos;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            var remaining = data.Length - _pos;
            if (remaining <= 0)
            {
                return 0;
            }

            var toCopy = Math.Min(Math.Min(count, maxReadBytes), remaining);
            Buffer.BlockCopy(data, _pos, buffer, offset, toCopy);
            _pos += toCopy;
            return toCopy;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var remaining = data.Length - _pos;
            if (remaining <= 0)
            {
                return ValueTask.FromResult(0);
            }

            var toCopy = Math.Min(Math.Min(buffer.Length, maxReadBytes), remaining);
            data.AsSpan(_pos, toCopy).CopyTo(buffer.Span);
            _pos += toCopy;
            return ValueTask.FromResult(toCopy);
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class NonSeekableWriteStream(Stream inner) : Stream
    {
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() => inner.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => inner.WriteAsync(buffer, cancellationToken);
    }
}
