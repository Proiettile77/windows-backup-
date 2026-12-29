using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Backup;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Security;

namespace WinShift.Core.Tests.Backup;

[Collection("Argon2CpuBound")]
public sealed class VerifyServiceTests
{
    private static readonly byte[] Passphrase = Encoding.UTF8.GetBytes("VerifyService-Strong-Pass-2026!");
    private static readonly byte[] WrongPassphrase = Encoding.UTF8.GetBytes("Wrong-VerifyService-Pass-2026!");

    private static readonly JsonSerializerOptions MetaJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter(null, allowIntegerValues: false) }
    };

    [Theory]
    [InlineData(@"E:\Backups\valid")]
    [InlineData(@"\\NAS\backup\valid")]
    public async Task VerifyAsync_ShallowAndDeepValidBundle_PassesAllStages(string backupDir)
    {
        var platform = new InMemoryPlatform();
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\doc.txt", "hello verify world");
        var (backup, verify, _, _, _) = CreateServices(platform);

        var req = new BackupRequest(
            backupDir,
            BackupKind.CombinedSnapshotAndClone,
            additionalPersonalPaths: [@"C:\Users\Seller\doc.txt"],
            kdfParameters: Argon2Parameters.MinimumCompliant);
        var plan = await backup.PlanBackupAsync(req);
        var backupRes = await backup.ExecuteBackupAsync(req, Passphrase, plan.ConfirmationToken, dryRun: false);
        Assert.True(backupRes.Succeeded, backupRes.ErrorMessage);

        // Shallow verify
        var shallow = await verify.VerifyAsync(new VerifyRequest(backupDir, DeepDecryptVerify: false, CheckResaleGateEligibility: true));
        Assert.True(shallow.IsValid, string.Join("; ", shallow.Errors));
        Assert.Equal(WinShiftExitCode.Success, shallow.ExitCode);
        Assert.True(shallow.ChecksumsValid);
        Assert.True(shallow.HeaderValid);
        Assert.Null(shallow.DeepDecryptValid);
        Assert.Null(shallow.InnerFileHashesValid);
        Assert.NotNull(shallow.ResaleGateStatus);
        Assert.True(shallow.ResaleGateStatus.Passed);

        // Deep verify
        var deep = await verify.VerifyAsync(new VerifyRequest(backupDir, DeepDecryptVerify: true, CheckResaleGateEligibility: true), Passphrase);
        Assert.True(deep.IsValid, string.Join("; ", deep.Errors));
        Assert.Equal(WinShiftExitCode.Success, deep.ExitCode);
        Assert.True(deep.DeepDecryptValid);
        Assert.True(deep.InnerFileHashesValid);
        Assert.Equal(1, deep.VerifiedInnerEntryCount);
    }

    [Theory]
    [InlineData(@"C:\Backups\sys", BackupKind.CombinedSnapshotAndClone, true)]
    [InlineData(@"E:\Backups\cloneOnly", BackupKind.PersonalClone, false)]
    public async Task VerifyAsync_CryptographicallyValidButIneligibleForResaleGate_IsValidWithNonFatalWarning(
        string backupDir,
        BackupKind mode,
        bool allowSystemDrive)
    {
        var platform = new InMemoryPlatform();
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\doc.txt", "valid content");
        var (backup, verify, _, _, _) = CreateServices(platform);

        var req = new BackupRequest(
            backupDir,
            mode,
            additionalPersonalPaths: [@"C:\Users\Seller\doc.txt"],
            kdfParameters: Argon2Parameters.MinimumCompliant,
            allowSystemDriveTarget: allowSystemDrive);
        var plan = await backup.PlanBackupAsync(req);
        var backupRes = await backup.ExecuteBackupAsync(req, Passphrase, plan.ConfirmationToken, dryRun: false);
        Assert.True(backupRes.Succeeded, backupRes.ErrorMessage);

        var res = await verify.VerifyAsync(new VerifyRequest(backupDir, DeepDecryptVerify: true, CheckResaleGateEligibility: true), Passphrase);
        Assert.True(res.IsValid, string.Join("; ", res.Errors));
        Assert.Equal(WinShiftExitCode.Success, res.ExitCode);
        Assert.NotNull(res.ResaleGateStatus);
        Assert.False(res.ResaleGateStatus.Passed);
        Assert.NotEmpty(res.Warnings);
    }

    [Fact]
    public async Task VerifyAsync_DeepVerifyMissingOrWrongPassphrase_ReturnsCorrectExitCodes()
    {
        var platform = new InMemoryPlatform();
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\doc.txt", "hello");
        var (backup, verify, _, _, _) = CreateServices(platform);

        var dir = @"E:\Backups\passcheck";
        var req = new BackupRequest(dir, additionalPersonalPaths: [@"C:\Users\Seller\doc.txt"], kdfParameters: Argon2Parameters.MinimumCompliant);
        var plan = await backup.PlanBackupAsync(req);
        await backup.ExecuteBackupAsync(req, Passphrase, plan.ConfirmationToken, dryRun: false);

        var missingPass = await verify.VerifyAsync(new VerifyRequest(dir, DeepDecryptVerify: true), passphraseUtf8: null);
        Assert.False(missingPass.IsValid);
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, missingPass.ExitCode);

        var wrongPass = await verify.VerifyAsync(new VerifyRequest(dir, DeepDecryptVerify: true), WrongPassphrase);
        Assert.False(wrongPass.IsValid);
        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, wrongPass.ExitCode);
        Assert.False(wrongPass.DeepDecryptValid);
    }

    [Fact]
    public async Task VerifyAsync_DeepTamperedInnerArchiveCases_AllRejected()
    {
        var platform = new InMemoryPlatform();
        var (_, verify, crypto, checksum, _) = CreateServices(platform);

        // Case 1: Missing snapshot-index.json
        await WriteCustomZipBundleAsync(platform, crypto, checksum, @"E:\Backups\noIndex", zip =>
        {
            var e = zip.CreateEntry("files/drives/C/a.txt");
            using var s = e.Open();
            s.Write("abc"u8);
        });
        var resNoIdx = await verify.VerifyAsync(new VerifyRequest(@"E:\Backups\noIndex", DeepDecryptVerify: true, CheckResaleGateEligibility: false), Passphrase);
        Assert.False(resNoIdx.IsValid);
        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, resNoIdx.ExitCode);
        Assert.False(resNoIdx.InnerFileHashesValid);

        // Case 2: Corrupt inner file hash
        var hashAbc = checksum.ComputeBytesSha256("abc"u8);
        await WriteCustomZipBundleAsync(platform, crypto, checksum, @"E:\Backups\badHash", zip =>
        {
            WriteZipEntry(zip, "files/drives/C/a.txt", "xyz"u8);
            var idx = CreateMinimalIndex("ws-custom-01", [new SnapshotIndexEntry("e1", "m1", null, "r1", ScannedItemKind.File, @"C:\a.txt", "files/drives/C/a.txt", DataClassification.Portable, 3, hashAbc, false)]);
            WriteZipEntry(zip, "snapshot-index.json", SnapshotIndexSerializer.SerializeToUtf8Bytes(idx));
        });
        var resBadHash = await verify.VerifyAsync(new VerifyRequest(@"E:\Backups\badHash", DeepDecryptVerify: true, CheckResaleGateEligibility: false), Passphrase);
        Assert.False(resBadHash.IsValid);
        Assert.False(resBadHash.InnerFileHashesValid);

        // Case 3: Missing indexed file
        await WriteCustomZipBundleAsync(platform, crypto, checksum, @"E:\Backups\missingInner", zip =>
        {
            var idx = CreateMinimalIndex("ws-custom-01", [new SnapshotIndexEntry("e1", "m1", null, "r1", ScannedItemKind.File, @"C:\a.txt", "files/drives/C/a.txt", DataClassification.Portable, 3, hashAbc, false)]);
            WriteZipEntry(zip, "snapshot-index.json", SnapshotIndexSerializer.SerializeToUtf8Bytes(idx));
        });
        var resMissingInner = await verify.VerifyAsync(new VerifyRequest(@"E:\Backups\missingInner", DeepDecryptVerify: true, CheckResaleGateEligibility: false), Passphrase);
        Assert.False(resMissingInner.IsValid);
        Assert.False(resMissingInner.InnerFileHashesValid);

        // Case 4: Extra unindexed file in ZIP
        await WriteCustomZipBundleAsync(platform, crypto, checksum, @"E:\Backups\extraInner", zip =>
        {
            WriteZipEntry(zip, "files/drives/C/a.txt", "abc"u8);
            WriteZipEntry(zip, "files/drives/C/unindexed.txt", "sneaky"u8);
            var idx = CreateMinimalIndex("ws-custom-01", [new SnapshotIndexEntry("e1", "m1", null, "r1", ScannedItemKind.File, @"C:\a.txt", "files/drives/C/a.txt", DataClassification.Portable, 3, hashAbc, false)]);
            WriteZipEntry(zip, "snapshot-index.json", SnapshotIndexSerializer.SerializeToUtf8Bytes(idx));
        });
        var resExtraInner = await verify.VerifyAsync(new VerifyRequest(@"E:\Backups\extraInner", DeepDecryptVerify: true, CheckResaleGateEligibility: false), Passphrase);
        Assert.False(resExtraInner.IsValid);
        Assert.False(resExtraInner.InnerFileHashesValid);

        // Case 5: Zip-Slip traversal entry inside ZIP
        await WriteCustomZipBundleAsync(platform, crypto, checksum, @"E:\Backups\zipSlip", zip =>
        {
            WriteZipEntry(zip, "../../evil.txt", "pwned"u8);
            var idx = CreateMinimalIndex("ws-custom-01", []);
            WriteZipEntry(zip, "snapshot-index.json", SnapshotIndexSerializer.SerializeToUtf8Bytes(idx));
        });
        var resZipSlip = await verify.VerifyAsync(new VerifyRequest(@"E:\Backups\zipSlip", DeepDecryptVerify: true, CheckResaleGateEligibility: false), Passphrase);
        Assert.False(resZipSlip.IsValid);
        Assert.False(resZipSlip.InnerFileHashesValid);

        // Case 6: Duplicate ZIP entry name (case-insensitive)
        await WriteCustomZipBundleAsync(platform, crypto, checksum, @"E:\Backups\dupZip", zip =>
        {
            WriteZipEntry(zip, "files/drives/C/a.txt", "abc"u8);
            WriteZipEntry(zip, "FILES/DRIVES/C/A.TXT", "abc"u8);
            var idx = CreateMinimalIndex("ws-custom-01", [new SnapshotIndexEntry("e1", "m1", null, "r1", ScannedItemKind.File, @"C:\a.txt", "files/drives/C/a.txt", DataClassification.Portable, 3, hashAbc, false)]);
            WriteZipEntry(zip, "snapshot-index.json", SnapshotIndexSerializer.SerializeToUtf8Bytes(idx));
        });
        var resDupZip = await verify.VerifyAsync(new VerifyRequest(@"E:\Backups\dupZip", DeepDecryptVerify: true, CheckResaleGateEligibility: false), Passphrase);
        Assert.False(resDupZip.IsValid);
        Assert.False(resDupZip.InnerFileHashesValid);

        // Case 7: BundleId mismatch between snapshot-index.json and bundle-meta.json
        await WriteCustomZipBundleAsync(platform, crypto, checksum, @"E:\Backups\idMismatch", zip =>
        {
            WriteZipEntry(zip, "files/drives/C/a.txt", "abc"u8);
            var idx = CreateMinimalIndex("ws-DIFFERENT-ID", [new SnapshotIndexEntry("e1", "m1", null, "r1", ScannedItemKind.File, @"C:\a.txt", "files/drives/C/a.txt", DataClassification.Portable, 3, hashAbc, false)]);
            WriteZipEntry(zip, "snapshot-index.json", SnapshotIndexSerializer.SerializeToUtf8Bytes(idx));
        });
        var resIdMismatch = await verify.VerifyAsync(new VerifyRequest(@"E:\Backups\idMismatch", DeepDecryptVerify: true, CheckResaleGateEligibility: false), Passphrase);
        Assert.False(resIdMismatch.IsValid);
        Assert.False(resIdMismatch.InnerFileHashesValid);
    }

    [Fact]
    public async Task VerifyAsync_OmittedBundleFromChecksumsOrSidecarSwap_Rejected()
    {
        var platform = new InMemoryPlatform();
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\doc.txt", "hello");
        var (backup, verify, _, checksum, _) = CreateServices(platform);

        var dir = @"E:\Backups\omitBundle";
        var req = new BackupRequest(dir, additionalPersonalPaths: [@"C:\Users\Seller\doc.txt"], kdfParameters: Argon2Parameters.MinimumCompliant);
        var plan = await backup.PlanBackupAsync(req);
        await backup.ExecuteBackupAsync(req, Passphrase, plan.ConfirmationToken, dryRun: false);

        // Rewrite SHA256SUMS.txt containing ONLY bundle-meta.json (omitting bundle.wshift!)
        var metaHash = await checksum.ComputeFileSha256Async($@"{dir}\bundle-meta.json");
        await checksum.WriteChecksumManifestAsync($@"{dir}\SHA256SUMS.txt", [new ChecksumEntry("bundle-meta.json", metaHash)]);

        var res = await verify.VerifyAsync(new VerifyRequest(dir, DeepDecryptVerify: false, CheckResaleGateEligibility: false));
        Assert.False(res.IsValid);
        Assert.False(res.ChecksumsValid);
        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, res.ExitCode);
    }

    [Fact]
    public async Task VerifyAsync_CoversInvalidDirMissingFilesSidecarSwapNonZipZipBombAndMetadataMismatch()
    {
        var platform = new InMemoryPlatform();
        var (_, verify, crypto, checksum, _) = CreateServices(platform);

        // Invalid path -> InvalidArgumentsOrSchema
        var resBadPath = await verify.VerifyAsync(new VerifyRequest("not-a-path", DeepDecryptVerify: false, CheckResaleGateEligibility: false));
        Assert.False(resBadPath.IsValid);
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, resBadPath.ExitCode);

        // Missing directory -> CryptoOrIntegrityFailure
        var resMissingDir = await verify.VerifyAsync(new VerifyRequest(@"E:\MissingVerifyDir", DeepDecryptVerify: true, CheckResaleGateEligibility: false), Passphrase);
        Assert.False(resMissingDir.IsValid);
        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, resMissingDir.ExitCode);

        // Empty directory -> missing meta & bundle
        platform.FileSystem.CreateDirectory(@"E:\EmptyVerifyDir");
        var resEmpty = await verify.VerifyAsync(new VerifyRequest(@"E:\EmptyVerifyDir", DeepDecryptVerify: true, CheckResaleGateEligibility: false), Passphrase);
        Assert.False(resEmpty.IsValid);
        Assert.False(resEmpty.HeaderValid);
        Assert.False(resEmpty.DeepDecryptValid);
        Assert.False(resEmpty.InnerFileHashesValid);

        // Zip-bomb: actual decompressed bytes exceed declared indexEntry.SizeBytes!
        var hashAbc = checksum.ComputeBytesSha256("abc"u8);
        await WriteCustomZipBundleAsync(platform, crypto, checksum, @"E:\Backups\zipBomb", zip =>
        {
            WriteZipEntry(zip, "files/drives/C/bomb.txt", Encoding.UTF8.GetBytes(new string('A', 20_000)));
            var idx = CreateMinimalIndex("ws-custom-01", [new SnapshotIndexEntry("e1", "m1", null, "r1", ScannedItemKind.File, @"C:\bomb.txt", "files/drives/C/bomb.txt", DataClassification.Portable, 3, hashAbc, false)]);
            WriteZipEntry(zip, "snapshot-index.json", SnapshotIndexSerializer.SerializeToUtf8Bytes(idx));
        });
        var resBomb = await verify.VerifyAsync(new VerifyRequest(@"E:\Backups\zipBomb", DeepDecryptVerify: true, CheckResaleGateEligibility: false), Passphrase);
        Assert.False(resBomb.IsValid);
        Assert.True(resBomb.DeepDecryptValid);
        Assert.False(resBomb.InnerFileHashesValid);
        Assert.Contains(resBomb.Errors, e => e.Contains("zip-bomb", StringComparison.OrdinalIgnoreCase));

        // Under-sized decompressed entry (fewer bytes than declared)
        await WriteCustomZipBundleAsync(platform, crypto, checksum, @"E:\Backups\underSized", zip =>
        {
            WriteZipEntry(zip, "files/drives/C/short.txt", "a"u8);
            var idx = CreateMinimalIndex("ws-custom-01", [new SnapshotIndexEntry("e1", "m1", null, "r1", ScannedItemKind.File, @"C:\short.txt", "files/drives/C/short.txt", DataClassification.Portable, 10, hashAbc, false)]);
            WriteZipEntry(zip, "snapshot-index.json", SnapshotIndexSerializer.SerializeToUtf8Bytes(idx));
        });
        var resUnder = await verify.VerifyAsync(new VerifyRequest(@"E:\Backups\underSized", DeepDecryptVerify: true, CheckResaleGateEligibility: false), Passphrase);
        Assert.False(resUnder.IsValid);
        Assert.False(resUnder.InnerFileHashesValid);

        // Invalid snapshot-index.json content inside valid ZIP
        await WriteCustomZipBundleAsync(platform, crypto, checksum, @"E:\Backups\badIdxJson", zip =>
        {
            WriteZipEntry(zip, "snapshot-index.json", "{invalid-json"u8);
        });
        var resBadIdx = await verify.VerifyAsync(new VerifyRequest(@"E:\Backups\badIdxJson", DeepDecryptVerify: true, CheckResaleGateEligibility: false), Passphrase);
        Assert.False(resBadIdx.IsValid);
        Assert.True(resBadIdx.DeepDecryptValid);
        Assert.False(resBadIdx.InnerFileHashesValid);

        // Non-ZIP payload encrypted inside valid .wshift
        var nonZipDir = @"E:\Backups\nonZip";
        platform.FileSystem.CreateDirectory(nonZipDir);
        var createdAt = new DateTimeOffset(2026, 12, 25, 12, 0, 0, TimeSpan.Zero);
        var caps = new BundleCapabilities(true, true);
        var pubMeta = JsonSerializer.Serialize(new { formatVersion = 1, bundleId = "ws-nonzip", createdAtUtc = createdAt, mode = BackupKind.CombinedSnapshotAndClone, capabilities = caps }, MetaJsonOptions);
        await using (var s = platform.FileSystem.OpenWrite($@"{nonZipDir}\bundle.wshift"))
        {
            await crypto.EncryptStreamAsync(new MemoryStream("definitely-not-a-zip-file"u8.ToArray()), s, Passphrase, pubMeta, Argon2Parameters.MinimumCompliant, 4096);
        }

        var hNonZip = await checksum.ComputeFileSha256Async($@"{nonZipDir}\bundle.wshift");
        var nonZipMeta = new BundleMetadata(1, "ws-nonzip", createdAt, BackupKind.CombinedSnapshotAndClone, caps, "bundle.wshift", hNonZip, platform.FileSystem.GetEntryInfo($@"{nonZipDir}\bundle.wshift")!.SizeBytes, "AES-256-GCM-Chunked", "Argon2id", Argon2Parameters.MinimumCompliant.MemoryKiB, Argon2Parameters.MinimumCompliant.Iterations, Argon2Parameters.MinimumCompliant.Parallelism, new ClassificationSummary(0, 0, 0, 0, 0, 0));
        await platform.FileSystem.WriteAllTextAsync($@"{nonZipDir}\bundle-meta.json", JsonSerializer.Serialize(nonZipMeta, MetaJsonOptions));
        var hNonZipMeta = await checksum.ComputeFileSha256Async($@"{nonZipDir}\bundle-meta.json");
        await checksum.WriteChecksumManifestAsync($@"{nonZipDir}\SHA256SUMS.txt", [new ChecksumEntry("bundle.wshift", hNonZip), new ChecksumEntry("bundle-meta.json", hNonZipMeta)]);
        var resNonZip = await verify.VerifyAsync(new VerifyRequest(nonZipDir, DeepDecryptVerify: true, CheckResaleGateEligibility: false), Passphrase);
        Assert.False(resNonZip.IsValid);
        Assert.True(resNonZip.DeepDecryptValid);
        Assert.False(resNonZip.InnerFileHashesValid);

        // Sidecar swap with re-signed checksums caught by Stage 3
        var swapMeta = nonZipMeta with { Mode = BackupKind.FullSnapshot, Capabilities = new BundleCapabilities(true, false) };
        await platform.FileSystem.WriteAllTextAsync($@"{nonZipDir}\bundle-meta.json", JsonSerializer.Serialize(swapMeta, MetaJsonOptions));
        var hSwapMeta = await checksum.ComputeFileSha256Async($@"{nonZipDir}\bundle-meta.json");
        await checksum.WriteChecksumManifestAsync($@"{nonZipDir}\SHA256SUMS.txt", [new ChecksumEntry("bundle.wshift", hNonZip), new ChecksumEntry("bundle-meta.json", hSwapMeta)]);
        var resSwap = await verify.VerifyAsync(new VerifyRequest(nonZipDir, DeepDecryptVerify: false, CheckResaleGateEligibility: false));
        Assert.False(resSwap.IsValid);
        Assert.False(resSwap.HeaderValid);
    }

    [Fact]
    public async Task VerifyAsync_CoversMissingMetaChecksumBadFramingMetadataMismatchesAndIoFaults()
    {
        var platform = new InMemoryPlatform();
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\doc.txt", "verify-edge-cases");
        var (backup, verify, crypto, checksum, redactor) = CreateServices(platform);

        var dir = @"E:\Backups\edgeBase";
        var req = new BackupRequest(dir, additionalPersonalPaths: [@"C:\Users\Seller\doc.txt"], kdfParameters: Argon2Parameters.MinimumCompliant);
        var plan = await backup.PlanBackupAsync(req);
        var bRes = await backup.ExecuteBackupAsync(req, Passphrase, plan.ConfirmationToken, dryRun: false);
        Assert.True(bRes.Succeeded, bRes.ErrorMessage);

        // 1. SHA256SUMS.txt omits bundle-meta.json (lists only bundle.wshift)
        var dirOmitMeta = @"E:\Backups\omitMeta";
        await CopyBundleDirAsync(platform, dir, dirOmitMeta);
        var hBundle = await checksum.ComputeFileSha256Async($@"{dirOmitMeta}\bundle.wshift");
        await checksum.WriteChecksumManifestAsync($@"{dirOmitMeta}\SHA256SUMS.txt", [new ChecksumEntry("bundle.wshift", hBundle)]);
        var rOmitMeta = await verify.VerifyAsync(new VerifyRequest(dirOmitMeta, DeepDecryptVerify: false, CheckResaleGateEligibility: false));
        Assert.False(rOmitMeta.IsValid);
        Assert.False(rOmitMeta.ChecksumsValid);

        // 2. Malformed SHA256SUMS.txt syntax
        var dirBadSums = @"E:\Backups\badSums";
        await CopyBundleDirAsync(platform, dir, dirBadSums);
        await platform.FileSystem.WriteAllTextAsync($@"{dirBadSums}\SHA256SUMS.txt", "garbage-line\n");
        var rBadSums = await verify.VerifyAsync(new VerifyRequest(dirBadSums, DeepDecryptVerify: false, CheckResaleGateEligibility: false));
        Assert.False(rBadSums.IsValid);
        Assert.False(rBadSums.ChecksumsValid);

        // 3. Invalid bundle-meta.json syntax & oversized bundle-meta.json
        var dirBadMeta = @"E:\Backups\badMeta";
        await CopyBundleDirAsync(platform, dir, dirBadMeta);
        await platform.FileSystem.WriteAllTextAsync($@"{dirBadMeta}\bundle-meta.json", "{bad");
        var rBadMeta = await verify.VerifyAsync(new VerifyRequest(dirBadMeta, DeepDecryptVerify: false, CheckResaleGateEligibility: false));
        Assert.False(rBadMeta.IsValid);

        await platform.FileSystem.WriteAllBytesAsync($@"{dirBadMeta}\bundle-meta.json", new byte[WshiftFormatConstants.MaxPublicMetadataBytes + 10]);
        var rHugeMeta = await verify.VerifyAsync(new VerifyRequest(dirBadMeta, DeepDecryptVerify: false, CheckResaleGateEligibility: false));
        Assert.False(rHugeMeta.IsValid);

        // 4. archiveSizeBytes & archiveSha256 mismatch in bundle-meta.json
        var dirMetaMismatch = @"E:\Backups\metaMismatch";
        await CopyBundleDirAsync(platform, dir, dirMetaMismatch);
        var mismatchedMeta = bRes.Metadata! with { ArchiveSizeBytes = bRes.Metadata.ArchiveSizeBytes + 5, ArchiveSha256 = new string('0', 64) };
        await platform.FileSystem.WriteAllTextAsync($@"{dirMetaMismatch}\bundle-meta.json", JsonSerializer.Serialize(mismatchedMeta, MetaJsonOptions));
        var hMismatchedMeta = await checksum.ComputeFileSha256Async($@"{dirMetaMismatch}\bundle-meta.json");
        await checksum.WriteChecksumManifestAsync($@"{dirMetaMismatch}\SHA256SUMS.txt", [new ChecksumEntry("bundle.wshift", hBundle), new ChecksumEntry("bundle-meta.json", hMismatchedMeta)]);
        var rMetaMismatch = await verify.VerifyAsync(new VerifyRequest(dirMetaMismatch, DeepDecryptVerify: false, CheckResaleGateEligibility: false));
        Assert.False(rMetaMismatch.IsValid);
        Assert.False(rMetaMismatch.ChecksumsValid);

        // 5. Tiny bundle.wshift (< MinValidBundleSizeBytes) & bad magic & truncated first-chunk framing
        var dirTiny = @"E:\Backups\tinyBundle";
        await CopyBundleDirAsync(platform, dir, dirTiny);
        await platform.FileSystem.WriteAllBytesAsync($@"{dirTiny}\bundle.wshift", new byte[10]);
        var rTiny = await verify.VerifyAsync(new VerifyRequest(dirTiny, DeepDecryptVerify: false, CheckResaleGateEligibility: false));
        Assert.False(rTiny.IsValid);
        Assert.False(rTiny.HeaderValid);

        var dirBadMagic = @"E:\Backups\badMagic";
        await CopyBundleDirAsync(platform, dir, dirBadMagic);
        var badMagicBytes = await platform.FileSystem.ReadAllBytesAsync($@"{dirBadMagic}\bundle.wshift");
        badMagicBytes[0] = (byte)'X';
        await platform.FileSystem.WriteAllBytesAsync($@"{dirBadMagic}\bundle.wshift", badMagicBytes);
        var rBadMagic = await verify.VerifyAsync(new VerifyRequest(dirBadMagic, DeepDecryptVerify: false, CheckResaleGateEligibility: false));
        Assert.False(rBadMagic.IsValid);
        Assert.False(rBadMagic.HeaderValid);

        var dirBadFrame = @"E:\Backups\badFrameVerify";
        await CopyBundleDirAsync(platform, dir, dirBadFrame);
        var frameBytes = await platform.FileSystem.ReadAllBytesAsync($@"{dirBadFrame}\bundle.wshift");
        using var frameMs = new MemoryStream(frameBytes);
        var hdr = await crypto.ReadAndValidateHeaderAsync(frameMs);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(frameBytes.AsSpan(hdr.RawHeaderBytes.Length, 4), hdr.ChunkSizeBytes + 50);
        await platform.FileSystem.WriteAllBytesAsync($@"{dirBadFrame}\bundle.wshift", frameBytes);
        var rBadFrame = await verify.VerifyAsync(new VerifyRequest(dirBadFrame, DeepDecryptVerify: false, CheckResaleGateEligibility: false));
        Assert.False(rBadFrame.IsValid);
        Assert.False(rBadFrame.HeaderValid);

        // 6. snapshot-index.json mode & createdAtUtc mismatch against bundle-meta.json & header
        await WriteCustomZipBundleAsync(platform, crypto, checksum, @"E:\Backups\idxMetaMismatch", zip =>
        {
            var idx = CreateMinimalIndex("ws-custom-01", []) with
            {
                Mode = BackupKind.FullSnapshot,
                CreatedAtUtc = new DateTimeOffset(2025, 1, 1, 0, 0, 0, TimeSpan.Zero)
            };
            WriteZipEntry(zip, "snapshot-index.json", SnapshotIndexSerializer.SerializeToUtf8Bytes(idx));
        });
        var rIdxMismatch = await verify.VerifyAsync(new VerifyRequest(@"E:\Backups\idxMetaMismatch", DeepDecryptVerify: true, CheckResaleGateEligibility: false), Passphrase);
        Assert.False(rIdxMismatch.IsValid);
        Assert.True(rIdxMismatch.DeepDecryptValid);
        Assert.False(rIdxMismatch.InnerFileHashesValid);

        // 7. IOException & UnauthorizedAccessException during meta read, bundle hash, header read, and deep decrypt
        foreach (var ex in new Exception[] { new IOException("io err"), new UnauthorizedAccessException("uac err") })
        {
            var metaErrPlatform = new FsOverridePlatform(platform, new FaultyVerifyFs(platform.FileSystem, onReadBytes: p => p.EndsWith("bundle-meta.json", StringComparison.OrdinalIgnoreCase) ? throw ex : platform.FileSystem.ReadAllBytesAsync(p)));
            var vMetaErr = new VerifyService(metaErrPlatform, crypto, new Sha256ChecksumService(metaErrPlatform.FileSystem), new BackupFirstSafetyGate(metaErrPlatform.FileSystem, metaErrPlatform.VolumeProvider, new Sha256ChecksumService(metaErrPlatform.FileSystem), crypto), redactor);
            var rMetaErr = await vMetaErr.VerifyAsync(new VerifyRequest(dir, DeepDecryptVerify: false, CheckResaleGateEligibility: false));
            Assert.False(rMetaErr.IsValid);

            var openErrPlatform = new FsOverridePlatform(platform, new FaultyVerifyFs(platform.FileSystem, onOpenRead: p => p.EndsWith("bundle.wshift", StringComparison.OrdinalIgnoreCase) ? throw ex : platform.FileSystem.OpenRead(p)));
            var vOpenErr = new VerifyService(openErrPlatform, crypto, new Sha256ChecksumService(openErrPlatform.FileSystem), new BackupFirstSafetyGate(openErrPlatform.FileSystem, openErrPlatform.VolumeProvider, new Sha256ChecksumService(openErrPlatform.FileSystem), crypto), redactor);
            var rOpenErr = await vOpenErr.VerifyAsync(new VerifyRequest(dir, DeepDecryptVerify: false, CheckResaleGateEligibility: false));
            Assert.False(rOpenErr.IsValid);
            Assert.False(rOpenErr.HeaderValid);
        }

        // Deep decrypt IOException on 3rd OpenRead of bundle.wshift (after Stage 1 checksum, Stage 2 live hash, Stage 3 header succeed)
        var openCount = 0;
        var deepIoPlatform = new FsOverridePlatform(platform, new FaultyVerifyFs(platform.FileSystem, onOpenRead: p =>
        {
            if (p.EndsWith("bundle.wshift", StringComparison.OrdinalIgnoreCase))
            {
                openCount++;
                if (openCount >= 4)
                {
                    throw new IOException("stream interrupted during decrypt");
                }
            }

            return platform.FileSystem.OpenRead(p);
        }));
        var vDeepIo = new VerifyService(deepIoPlatform, crypto, new Sha256ChecksumService(deepIoPlatform.FileSystem), new BackupFirstSafetyGate(deepIoPlatform.FileSystem, deepIoPlatform.VolumeProvider, new Sha256ChecksumService(deepIoPlatform.FileSystem), crypto), redactor);
        var rDeepIo = await vDeepIo.VerifyAsync(new VerifyRequest(dir, DeepDecryptVerify: true, CheckResaleGateEligibility: false), Passphrase);
        Assert.False(rDeepIo.IsValid);
        Assert.False(rDeepIo.DeepDecryptValid);
    }

    private static async Task CopyBundleDirAsync(InMemoryPlatform platform, string srcDir, string dstDir)
    {
        platform.FileSystem.CreateDirectory(dstDir);
        foreach (var file in platform.FileSystem.EnumerateFiles(srcDir))
        {
            var name = WindowsPathNormalizer.GetFileName(file);
            var bytes = await platform.FileSystem.ReadAllBytesAsync(file);
            await platform.FileSystem.WriteAllBytesAsync(WindowsPathNormalizer.CombineContained(dstDir, name), bytes);
        }
    }

    private sealed class FsOverridePlatform(
        WinShift.Core.Abstractions.Platform.IPlatformServices inner,
        WinShift.Core.Abstractions.Platform.IFileSystem fs) : WinShift.Core.Abstractions.Platform.IPlatformServices
    {
        public bool IsSandbox => inner.IsSandbox;
        public WinShift.Core.Abstractions.Platform.IFileSystem FileSystem => fs;
        public WinShift.Core.Abstractions.Platform.IVolumeProvider VolumeProvider => inner.VolumeProvider;
        public WinShift.Core.Abstractions.Platform.IRegistryService RegistryService => inner.RegistryService;
        public WinShift.Core.Abstractions.Platform.IRegistryHiveManager RegistryHiveManager => inner.RegistryHiveManager;
        public WinShift.Core.Abstractions.Platform.IUserProfileManager UserProfileManager => inner.UserProfileManager;
        public WinShift.Core.Abstractions.Platform.IAppInventoryProvider AppInventoryProvider => inner.AppInventoryProvider;
        public WinShift.Core.Abstractions.Platform.ISystemStateProvider SystemStateProvider => inner.SystemStateProvider;
        public WinShift.Core.Abstractions.Platform.IVssIntegrationService VssIntegrationService => inner.VssIntegrationService;
        public WinShift.Core.Abstractions.Platform.IPrivilegeChecker PrivilegeChecker => inner.PrivilegeChecker;
        public WinShift.Core.Abstractions.Platform.IProcessRunner ProcessRunner => inner.ProcessRunner;
        public WinShift.Core.Abstractions.Platform.IEnvironmentProvider EnvironmentProvider => inner.EnvironmentProvider;
        public WinShift.Core.Abstractions.Platform.IClock Clock => inner.Clock;
    }

    private sealed class FaultyVerifyFs(
        WinShift.Core.Abstractions.Platform.IFileSystem inner,
        Func<string, Stream>? onOpenRead = null,
        Func<string, Task<byte[]>>? onReadBytes = null) : WinShift.Core.Abstractions.Platform.IFileSystem
    {
        public string NormalizePath(string path) => inner.NormalizePath(path);
        public bool FileExists(string path) => inner.FileExists(path);
        public bool DirectoryExists(string path) => inner.DirectoryExists(path);
        public FileEntryInfo? GetEntryInfo(string path) => inner.GetEntryInfo(path);
        public IReadOnlyList<string> EnumerateFiles(string directoryPath, string searchPattern = "*", bool recursive = false) => inner.EnumerateFiles(directoryPath, searchPattern, recursive);
        public IReadOnlyList<string> EnumerateDirectories(string directoryPath, string searchPattern = "*", bool recursive = false) => inner.EnumerateDirectories(directoryPath, searchPattern, recursive);
        public Stream OpenRead(string path) => onOpenRead is not null ? onOpenRead(path) : inner.OpenRead(path);
        public Stream OpenWrite(string path, bool overwrite = true) => inner.OpenWrite(path, overwrite);
        public Task<byte[]> ReadAllBytesAsync(string path, CancellationToken cancellationToken = default) => onReadBytes is not null ? onReadBytes(path) : inner.ReadAllBytesAsync(path, cancellationToken);
        public Task<string> ReadAllTextAsync(string path, CancellationToken cancellationToken = default) => inner.ReadAllTextAsync(path, cancellationToken);
        public Task WriteAllBytesAsync(string path, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) => inner.WriteAllBytesAsync(path, data, cancellationToken);
        public Task WriteAllTextAsync(string path, string content, CancellationToken cancellationToken = default) => inner.WriteAllTextAsync(path, content, cancellationToken);
        public void CreateDirectory(string path) => inner.CreateDirectory(path);
        public void CopyFile(string sourcePath, string destinationPath, bool overwrite = true) => inner.CopyFile(sourcePath, destinationPath, overwrite);
        public void MoveFile(string sourcePath, string destinationPath, bool overwrite = true) => inner.MoveFile(sourcePath, destinationPath, overwrite);
        public void DeleteFile(string path) => inner.DeleteFile(path);
        public void DeleteDirectory(string path, bool recursive = true) => inner.DeleteDirectory(path, recursive);
        public Task SecureDeleteFileAsync(string path, CancellationToken cancellationToken = default) => inner.SecureDeleteFileAsync(path, cancellationToken);
        public long GetDirectorySizeBytes(string path) => inner.GetDirectorySizeBytes(path);
        public Task<string?> CaptureAclSddlAsync(string path, CancellationToken cancellationToken = default) => inner.CaptureAclSddlAsync(path, cancellationToken);
        public Task RestoreAclSddlAsync(string path, string sddl, CancellationToken cancellationToken = default) => inner.RestoreAclSddlAsync(path, sddl, cancellationToken);
    }

    private static (BackupService Backup, VerifyService Verify, CryptoProvider Crypto, Sha256ChecksumService Checksum, LogRedactor Redactor) CreateServices(InMemoryPlatform platform)
    {
        var crypto = new CryptoProvider();
        var checksum = new Sha256ChecksumService(platform.FileSystem);
        var tokenService = new ConfirmationTokenService(platform.Clock);
        var redactor = new LogRedactor();
        var gate = new BackupFirstSafetyGate(platform.FileSystem, platform.VolumeProvider, checksum, crypto, redactor, platform.EnvironmentProvider);
        var backup = new BackupService(platform, crypto, checksum, tokenService, redactor, scannerService: null);
        var verify = new VerifyService(platform, crypto, checksum, gate, redactor);
        return (backup, verify, crypto, checksum, redactor);
    }

    private static void WriteZipEntry(ZipArchive zip, string name, ReadOnlySpan<byte> data)
    {
        var entry = zip.CreateEntry(name);
        using var stream = entry.Open();
        stream.Write(data);
    }

    private static SnapshotIndex CreateMinimalIndex(string bundleId, IReadOnlyList<SnapshotIndexEntry> entries)
    {
        return new SnapshotIndex(
            SnapshotIndexSerializer.CurrentSchemaVersion,
            bundleId,
            new DateTimeOffset(2026, 12, 25, 12, 0, 0, TimeSpan.Zero),
            BackupKind.CombinedSnapshotAndClone,
            "WINSHIFT-SANDBOX",
            "Windows 11",
            "Seller",
            "S-1-5-21-1000-2000-3000-1001",
            @"C:\Users\Seller",
            entries,
            [],
            [],
            [],
            [],
            [],
            [],
            null,
            []);
    }

    private static async Task WriteCustomZipBundleAsync(
        InMemoryPlatform platform,
        CryptoProvider crypto,
        Sha256ChecksumService checksum,
        string dir,
        Action<ZipArchive> populateZip)
    {
        platform.FileSystem.CreateDirectory(dir);
        using var zipMs = new MemoryStream();
        using (var zip = new ZipArchive(zipMs, ZipArchiveMode.Create, leaveOpen: true, Encoding.UTF8))
        {
            populateZip(zip);
        }

        zipMs.Position = 0;
        var createdAt = new DateTimeOffset(2026, 12, 25, 12, 0, 0, TimeSpan.Zero);
        const string bundleId = "ws-custom-01";
        var caps = new BundleCapabilities(true, true);
        var pubMeta = JsonSerializer.Serialize(
            new
            {
                formatVersion = (int)WshiftFormatConstants.FormatVersion,
                bundleId,
                createdAtUtc = createdAt,
                mode = BackupKind.CombinedSnapshotAndClone,
                capabilities = caps
            },
            MetaJsonOptions);

        var bundlePath = WindowsPathNormalizer.CombineContained(dir, "bundle.wshift");
        await using (var outStream = platform.FileSystem.OpenWrite(bundlePath))
        {
            await crypto.EncryptStreamAsync(zipMs, outStream, Passphrase, pubMeta, Argon2Parameters.MinimumCompliant, 4096);
        }

        var hBundle = await checksum.ComputeFileSha256Async(bundlePath);
        var size = platform.FileSystem.GetEntryInfo(bundlePath)!.SizeBytes;
        var meta = new BundleMetadata(
            WshiftFormatConstants.FormatVersion,
            bundleId,
            createdAt,
            BackupKind.CombinedSnapshotAndClone,
            caps,
            "bundle.wshift",
            hBundle,
            size,
            "AES-256-GCM-Chunked",
            "Argon2id",
            Argon2Parameters.MinimumCompliant.MemoryKiB,
            Argon2Parameters.MinimumCompliant.Iterations,
            Argon2Parameters.MinimumCompliant.Parallelism,
            new ClassificationSummary(0, 0, 0, 0, 0, 0));

        var metaPath = WindowsPathNormalizer.CombineContained(dir, "bundle-meta.json");
        await platform.FileSystem.WriteAllTextAsync(metaPath, JsonSerializer.Serialize(meta, MetaJsonOptions));
        var hMeta = await checksum.ComputeFileSha256Async(metaPath);

        await checksum.WriteChecksumManifestAsync(
            WindowsPathNormalizer.CombineContained(dir, "SHA256SUMS.txt"),
            [new ChecksumEntry("bundle.wshift", hBundle), new ChecksumEntry("bundle-meta.json", hMeta)]);
    }
}
