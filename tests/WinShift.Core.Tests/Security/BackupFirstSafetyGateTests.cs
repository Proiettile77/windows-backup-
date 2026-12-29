using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Security;

namespace WinShift.Core.Tests.Security;

[Collection("Argon2CpuBound")]
public sealed class BackupFirstSafetyGateTests
{
    private static readonly byte[] Passphrase = Encoding.UTF8.GetBytes("SafetyGate-Strong-Passphrase-2026!");

    private static readonly JsonSerializerOptions MetaJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter(null, allowIntegerValues: false) }
    };

    [Theory]
    [InlineData(@"D:\Backups\snap1")]
    [InlineData(@"E:\WinShiftBackups\snap1")]
    [InlineData(@"\\NAS\backup\snap1")]
    public async Task EvaluateResaleGate_ValidCombinedBundleOnApprovedVolumes_Passes(string backupDir)
    {
        var platform = new InMemoryPlatform();
        var crypto = new CryptoProvider();
        var checksum = new Sha256ChecksumService(platform.FileSystem);
        var redactor = new LogRedactor();
        var sut = new BackupFirstSafetyGate(
            platform.FileSystem,
            platform.VolumeProvider,
            checksum,
            crypto,
            redactor,
            platform.EnvironmentProvider);

        await SeedValidBundleAsync(platform.FileSystem, crypto, checksum, backupDir, BackupKind.CombinedSnapshotAndClone);

        var result = await sut.EvaluateResaleGateAsync(backupDir);

        Assert.True(result.Passed);
        Assert.Empty(result.Violations);
        Assert.NotNull(result.Metadata);
        Assert.NotNull(result.Volume);
        Assert.True(result.Volume.IsApprovedResaleBackupTarget);
    }

    [Theory]
    [InlineData(@"C:\Backups\snap1")]
    [InlineData(@"\\localhost\C$\Backups\snap1")]
    [InlineData(@"\\127.0.0.1\C$\Backups\snap1")]
    public async Task EvaluateResaleGate_SystemDriveOrLocalLoopback_BlocksWithSystemDriveTargetForbidden(string forbiddenDir)
    {
        var platform = new InMemoryPlatform();
        var crypto = new CryptoProvider();
        var checksum = new Sha256ChecksumService(platform.FileSystem);
        var sut = new BackupFirstSafetyGate(platform.FileSystem, platform.VolumeProvider, checksum, crypto);

        await SeedValidBundleAsync(platform.FileSystem, crypto, checksum, forbiddenDir, BackupKind.CombinedSnapshotAndClone);

        var result = await sut.EvaluateResaleGateAsync(forbiddenDir);

        Assert.False(result.Passed);
        Assert.Contains(result.Violations, v => v.Code == SafetyGateViolationCode.SystemDriveTargetForbidden);
    }

    [Fact]
    public async Task EvaluateResaleGate_MissingDirectoryOrMissingArtifacts_ReportsSpecificViolations()
    {
        var platform = new InMemoryPlatform();
        var crypto = new CryptoProvider();
        var checksum = new Sha256ChecksumService(platform.FileSystem);
        var sut = new BackupFirstSafetyGate(platform.FileSystem, platform.VolumeProvider, checksum, crypto);

        var missingDir = await sut.EvaluateResaleGateAsync(@"E:\DoesNotExist");
        Assert.False(missingDir.Passed);
        Assert.Contains(missingDir.Violations, v => v.Code == SafetyGateViolationCode.BackupDirectoryMissing);

        var emptyDir = @"E:\EmptyBackup";
        platform.FileSystem.CreateDirectory(emptyDir);
        var missingFiles = await sut.EvaluateResaleGateAsync(emptyDir);
        Assert.False(missingFiles.Passed);
        Assert.Contains(missingFiles.Violations, v => v.Code == SafetyGateViolationCode.MissingBundleFile);
        Assert.Contains(missingFiles.Violations, v => v.Code == SafetyGateViolationCode.MissingMetadataFile);
        Assert.Contains(missingFiles.Violations, v => v.Code == SafetyGateViolationCode.MissingChecksumsFile);
    }

    [Fact]
    public async Task EvaluateResaleGate_MissingRevertOrPersonalCapability_EmitsIndependentCapabilityViolation()
    {
        var platform = new InMemoryPlatform();
        var crypto = new CryptoProvider();
        var checksum = new Sha256ChecksumService(platform.FileSystem);
        var sut = new BackupFirstSafetyGate(platform.FileSystem, platform.VolumeProvider, checksum, crypto);

        // FullSnapshot only -> missing PersonalClone
        var snapshotOnlyDir = @"E:\SnapOnly";
        await SeedValidBundleAsync(platform.FileSystem, crypto, checksum, snapshotOnlyDir, BackupKind.FullSnapshot);
        var resSnap = await sut.EvaluateResaleGateAsync(snapshotOnlyDir);
        Assert.False(resSnap.Passed);
        Assert.Contains(resSnap.Violations, v => v.Code == SafetyGateViolationCode.MissingPersonalCloneCapability);
        Assert.DoesNotContain(resSnap.Violations, v => v.Code == SafetyGateViolationCode.MissingRevertSnapshotCapability);

        // PersonalClone only -> missing RevertSnapshot
        var cloneOnlyDir = @"E:\CloneOnly";
        await SeedValidBundleAsync(platform.FileSystem, crypto, checksum, cloneOnlyDir, BackupKind.PersonalClone);
        var resClone = await sut.EvaluateResaleGateAsync(cloneOnlyDir);
        Assert.False(resClone.Passed);
        Assert.Contains(resClone.Violations, v => v.Code == SafetyGateViolationCode.MissingRevertSnapshotCapability);
        Assert.DoesNotContain(resClone.Violations, v => v.Code == SafetyGateViolationCode.MissingPersonalCloneCapability);
    }

    [Fact]
    public async Task EvaluateResaleGate_TamperedBundleOrMetaChecksumOrExtraChecksumEntry_FailsClosed()
    {
        var platform = new InMemoryPlatform();
        var crypto = new CryptoProvider();
        var checksum = new Sha256ChecksumService(platform.FileSystem);
        var sut = new BackupFirstSafetyGate(platform.FileSystem, platform.VolumeProvider, checksum, crypto);

        // 1. Tamper bundle.wshift bytes after checksum generation
        var dir1 = @"E:\TamperBundle";
        await SeedValidBundleAsync(platform.FileSystem, crypto, checksum, dir1, BackupKind.CombinedSnapshotAndClone);
        var bytes = await platform.FileSystem.ReadAllBytesAsync($@"{dir1}\bundle.wshift");
        bytes[^1] ^= 0xFF;
        await platform.FileSystem.WriteAllBytesAsync($@"{dir1}\bundle.wshift", bytes);
        var res1 = await sut.EvaluateResaleGateAsync(dir1);
        Assert.False(res1.Passed);
        Assert.Contains(res1.Violations, v => v.Code == SafetyGateViolationCode.BundleChecksumMismatch);

        // 2. Tamper bundle-meta.json (add trailing space) without updating SHA256SUMS.txt
        var dir2 = @"E:\TamperMeta";
        await SeedValidBundleAsync(platform.FileSystem, crypto, checksum, dir2, BackupKind.CombinedSnapshotAndClone);
        var metaText = await platform.FileSystem.ReadAllTextAsync($@"{dir2}\bundle-meta.json");
        await platform.FileSystem.WriteAllTextAsync($@"{dir2}\bundle-meta.json", metaText + " ");
        var res2 = await sut.EvaluateResaleGateAsync(dir2);
        Assert.False(res2.Passed);
        Assert.Contains(res2.Violations, v => v.Code == SafetyGateViolationCode.MetadataChecksumMismatch);

        // 3. Extra untrusted file listed in SHA256SUMS.txt must be rejected by strict gate
        var dir3 = @"E:\ExtraChecksum";
        await SeedValidBundleAsync(platform.FileSystem, crypto, checksum, dir3, BackupKind.CombinedSnapshotAndClone);
        await platform.FileSystem.WriteAllTextAsync($@"{dir3}\extra.txt", "extra");
        var extraHash = await checksum.ComputeFileSha256Async($@"{dir3}\extra.txt");
        var existingSums = await platform.FileSystem.ReadAllTextAsync($@"{dir3}\SHA256SUMS.txt");
        await platform.FileSystem.WriteAllTextAsync($@"{dir3}\SHA256SUMS.txt", existingSums + $"{extraHash}  extra.txt\n");
        var res3 = await sut.EvaluateResaleGateAsync(dir3);
        Assert.False(res3.Passed);
        Assert.Contains(res3.Violations, v => v.Code == SafetyGateViolationCode.BundleChecksumMismatch);
    }

    [Fact]
    public async Task EvaluateResaleGate_SidecarSwapAttackWithResignedChecksums_DetectedByHeaderCrossCheck()
    {
        var platform = new InMemoryPlatform();
        var crypto = new CryptoProvider();
        var checksum = new Sha256ChecksumService(platform.FileSystem);
        var sut = new BackupFirstSafetyGate(platform.FileSystem, platform.VolumeProvider, checksum, crypto);

        // Create a PersonalClone-only encrypted bundle, then forge bundle-meta.json claiming CombinedSnapshotAndClone + re-sign SHA256SUMS.txt!
        var dir = @"E:\SidecarSwap";
        var origMeta = await SeedValidBundleAsync(platform.FileSystem, crypto, checksum, dir, BackupKind.PersonalClone);
        var forgedMeta = origMeta with
        {
            Mode = BackupKind.CombinedSnapshotAndClone,
            Capabilities = new BundleCapabilities(RevertSnapshot: true, PersonalClone: true)
        };
        await platform.FileSystem.WriteAllTextAsync($@"{dir}\bundle-meta.json", JsonSerializer.Serialize(forgedMeta, MetaJsonOptions));
        var hBundle = await checksum.ComputeFileSha256Async($@"{dir}\bundle.wshift");
        var hMeta = await checksum.ComputeFileSha256Async($@"{dir}\bundle-meta.json");
        await checksum.WriteChecksumManifestAsync(
            $@"{dir}\SHA256SUMS.txt",
            [new ChecksumEntry("bundle.wshift", hBundle), new ChecksumEntry("bundle-meta.json", hMeta)]);

        var res = await sut.EvaluateResaleGateAsync(dir);
        Assert.False(res.Passed);
        Assert.Contains(res.Violations, v => v.Code == SafetyGateViolationCode.HeaderTamperedOrInvalid);
    }

    [Fact]
    public async Task EvaluateResaleGate_DuplicateJsonKeysOrUnmappedPiiFieldsOrNumericEnums_Rejected()
    {
        var platform = new InMemoryPlatform();
        var crypto = new CryptoProvider();
        var checksum = new Sha256ChecksumService(platform.FileSystem);
        var redactor = new LogRedactor();
        redactor.RegisterSecret("MySecretPass");
        var sut = new BackupFirstSafetyGate(platform.FileSystem, platform.VolumeProvider, checksum, crypto, redactor, platform.EnvironmentProvider);

        // Duplicate key in bundle-meta.json
        var dirDup = @"E:\DupKey";
        var validMeta = await SeedValidBundleAsync(platform.FileSystem, crypto, checksum, dirDup, BackupKind.CombinedSnapshotAndClone);
        var validJson = JsonSerializer.Serialize(validMeta, MetaJsonOptions);
        var dupJson = validJson.Replace("\"formatVersion\": 1,", "\"formatVersion\": 1, \"formatVersion\": 1,", StringComparison.Ordinal);
        await ResignMetaAsync(platform.FileSystem, checksum, dirDup, dupJson);
        var resDup = await sut.EvaluateResaleGateAsync(dirDup);
        Assert.False(resDup.Passed);
        Assert.Contains(resDup.Violations, v => v.Code == SafetyGateViolationCode.InvalidMetadataFormat);

        // Numeric enum spoofing
        var dirNum = @"E:\NumEnum";
        await SeedValidBundleAsync(platform.FileSystem, crypto, checksum, dirNum, BackupKind.CombinedSnapshotAndClone);
        var numJson = validJson.Replace("\"CombinedSnapshotAndClone\"", "2", StringComparison.Ordinal);
        await ResignMetaAsync(platform.FileSystem, checksum, dirNum, numJson);
        var resNum = await sut.EvaluateResaleGateAsync(dirNum);
        Assert.False(resNum.Passed);
        Assert.Contains(resNum.Violations, v => v.Code == SafetyGateViolationCode.InvalidMetadataFormat);

        // Extra unmapped property / PII leak in bundleId
        var dirPii = @"E:\PiiMeta";
        await SeedValidBundleAsync(platform.FileSystem, crypto, checksum, dirPii, BackupKind.CombinedSnapshotAndClone);
        var piiJson = validJson.Replace(validMeta.BundleId, @"C:\Users\Seller\bundle", StringComparison.Ordinal);
        await ResignMetaAsync(platform.FileSystem, checksum, dirPii, piiJson);
        var resPii = await sut.EvaluateResaleGateAsync(dirPii);
        Assert.False(resPii.Passed);
        Assert.Contains(resPii.Violations, v => v.Code == SafetyGateViolationCode.InvalidMetadataFormat);
    }

    [Fact]
    public async Task EvaluateResaleGate_SymlinkArtifact_RejectedFailClosed()
    {
        var platform = new InMemoryPlatform();
        var crypto = new CryptoProvider();
        var checksum = new Sha256ChecksumService(platform.FileSystem);
        var dir = @"E:\SymlinkDir";
        await SeedValidBundleAsync(platform.FileSystem, crypto, checksum, dir, BackupKind.CombinedSnapshotAndClone);

        var symlinkFs = new SymlinkReportingFileSystem(platform.FileSystem, $@"{dir}\bundle.wshift");
        var sut = new BackupFirstSafetyGate(symlinkFs, platform.VolumeProvider, new Sha256ChecksumService(symlinkFs), crypto);

        var res = await sut.EvaluateResaleGateAsync(dir);
        Assert.False(res.Passed);
        Assert.Contains(res.Violations, v => v.Code == SafetyGateViolationCode.MissingBundleFile);
    }

    [Fact]
    public async Task EvaluateResaleGate_CoversAllFailClosedBranchesSizeBoundsBadHeaderBadMetaAndIoErrors()
    {
        var platform = new InMemoryPlatform();
        var crypto = new CryptoProvider();
        var checksum = new Sha256ChecksumService(platform.FileSystem);
        var redactor = new LogRedactor();
        redactor.RegisterSecret("TopSecretRegVal");
        var sut = new BackupFirstSafetyGate(platform.FileSystem, platform.VolumeProvider, checksum, crypto, redactor, platform.EnvironmentProvider);

        // Stage 0: invalid path
        var resInvalidPath = await sut.EvaluateResaleGateAsync("relative/path");
        Assert.False(resInvalidPath.Passed);
        Assert.Contains(resInvalidPath.Violations, v => v.Code == SafetyGateViolationCode.BackupDirectoryMissing);

        // Stage 1: local machine UNC & admin share UNC
        var resLocalUnc = await sut.EvaluateResaleGateAsync($@"\\{platform.EnvironmentProvider.MachineName}\share\snap1");
        Assert.False(resLocalUnc.Passed);
        Assert.Contains(resLocalUnc.Violations, v => v.Code == SafetyGateViolationCode.SystemDriveTargetForbidden);

        var resAdminShare = await sut.EvaluateResaleGateAsync(@"\\NAS\C$\snap1");
        Assert.False(resAdminShare.Passed);
        Assert.Contains(resAdminShare.Violations, v => v.Code == SafetyGateViolationCode.SystemDriveTargetForbidden);

        // Stage 2: tiny/oversized artifacts
        var dirSizes = @"E:\BadSizes";
        platform.FileSystem.CreateDirectory(dirSizes);
        await platform.FileSystem.WriteAllBytesAsync($@"{dirSizes}\bundle.wshift", new byte[10]);
        await platform.FileSystem.WriteAllBytesAsync($@"{dirSizes}\bundle-meta.json", new byte[1]);
        await platform.FileSystem.WriteAllBytesAsync($@"{dirSizes}\SHA256SUMS.txt", new byte[10]);
        var resSizes = await sut.EvaluateResaleGateAsync(dirSizes);
        Assert.False(resSizes.Passed);
        Assert.Contains(resSizes.Violations, v => v.Code == SafetyGateViolationCode.HeaderTamperedOrInvalid);
        Assert.Contains(resSizes.Violations, v => v.Code == SafetyGateViolationCode.InvalidMetadataFormat);
        Assert.Contains(resSizes.Violations, v => v.Code == SafetyGateViolationCode.BundleChecksumMismatch);

        // Stage 3: invalid metadata schema variations (bad UTF-8, bad archiveFileName, bad cipher, bad kdf, bad tier2HookLabel, negative counts, registered secret, SID, mode/capability mismatch)
        var dirMeta = @"E:\BadMetaVariants";
        var validMeta = await SeedValidBundleAsync(platform.FileSystem, crypto, checksum, dirMeta, BackupKind.CombinedSnapshotAndClone);
        var validJson = JsonSerializer.Serialize(validMeta, MetaJsonOptions);

        // Bad UTF-8 in bundle-meta.json
        await platform.FileSystem.WriteAllBytesAsync($@"{dirMeta}\bundle-meta.json", new byte[] { 0x7B, 0xFF, 0xFE, 0x7D });
        Assert.Contains((await sut.EvaluateResaleGateAsync(dirMeta)).Violations, v => v.Code == SafetyGateViolationCode.InvalidMetadataFormat);

        // Wrong archiveFileName, cipher, kdf, formatVersion, tier2HookLabel, negative counts, mode/cap mismatch, registered secret
        var invalidJsons = new[]
        {
            "[]",
            validJson.Replace("\"bundle.wshift\"", "\"other.wshift\"", StringComparison.Ordinal),
            validJson.Replace("\"AES-256-GCM-Chunked\"", "\"AES-128-ECB\"", StringComparison.Ordinal),
            validJson.Replace("\"Argon2id\"", "\"PBKDF2\"", StringComparison.Ordinal),
            validJson.Replace("\"formatVersion\": 1", "\"formatVersion\": 99", StringComparison.Ordinal),
            validJson.Replace("\"tier2HookLabel\": null", "\"tier2HookLabel\": \"C:\\\\evil.exe\"", StringComparison.Ordinal),
            validJson.Replace("\"portableCount\": 1", "\"portableCount\": -5", StringComparison.Ordinal),
            validJson.Replace("\"revertSnapshot\": true", "\"revertSnapshot\": false", StringComparison.Ordinal),
            validJson.Replace(validMeta.BundleId, "TopSecretRegVal", StringComparison.Ordinal),
            validJson.Replace(validMeta.BundleId, platform.EnvironmentProvider.CurrentUserSid, StringComparison.Ordinal),
            validJson.Replace("\"kdfMemoryKiB\": 19456", "\"kdfMemoryKiB\": 100", StringComparison.Ordinal),
            validJson.Replace("\"archiveSizeBytes\": " + validMeta.ArchiveSizeBytes, "\"archiveSizeBytes\": 10", StringComparison.Ordinal)
        };

        foreach (var badJson in invalidJsons)
        {
            await ResignMetaAsync(platform.FileSystem, checksum, dirMeta, badJson);
            var r = await sut.EvaluateResaleGateAsync(dirMeta);
            Assert.False(r.Passed);
            Assert.Contains(r.Violations, v => v.Code == SafetyGateViolationCode.InvalidMetadataFormat);
        }

        // Stage 4: SHA256SUMS.txt missing bundle.wshift or bundle-meta.json, and archiveSizeBytes / archiveSha256 mismatch
        var dirMissingSum = @"E:\MissingSumEntry";
        var validMeta2 = await SeedValidBundleAsync(platform.FileSystem, crypto, checksum, dirMissingSum, BackupKind.CombinedSnapshotAndClone);
        var hMetaOnly = await checksum.ComputeFileSha256Async($@"{dirMissingSum}\bundle-meta.json");
        await checksum.WriteChecksumManifestAsync($@"{dirMissingSum}\SHA256SUMS.txt", [new ChecksumEntry("bundle-meta.json", hMetaOnly)]);
        var resMissingBundleSum = await sut.EvaluateResaleGateAsync(dirMissingSum);
        Assert.Contains(resMissingBundleSum.Violations, v => v.Code == SafetyGateViolationCode.BundleChecksumMismatch);

        var hBundleOnly = await checksum.ComputeFileSha256Async($@"{dirMissingSum}\bundle.wshift");
        await checksum.WriteChecksumManifestAsync($@"{dirMissingSum}\SHA256SUMS.txt", [new ChecksumEntry("bundle.wshift", hBundleOnly)]);
        var resMissingMetaSum = await sut.EvaluateResaleGateAsync(dirMissingSum);
        Assert.Contains(resMissingMetaSum.Violations, v => v.Code == SafetyGateViolationCode.MetadataChecksumMismatch);

        // archiveSha256 & archiveSizeBytes mismatch inside bundle-meta.json while SHA256SUMS.txt matches live files
        var wrongArchiveMeta = validMeta2 with { ArchiveSha256 = new string('f', 64), ArchiveSizeBytes = validMeta2.ArchiveSizeBytes + 99 };
        await ResignMetaAsync(platform.FileSystem, checksum, dirMissingSum, JsonSerializer.Serialize(wrongArchiveMeta, MetaJsonOptions));
        var resWrongArchive = await sut.EvaluateResaleGateAsync(dirMissingSum);
        Assert.Contains(resWrongArchive.Violations, v => v.Code == SafetyGateViolationCode.BundleChecksumMismatch);

        // Stage 5: corrupt .wshift magic with valid checksums -> HeaderTamperedOrInvalid
        var dirBadHeader = @"E:\BadHeader";
        await SeedValidBundleAsync(platform.FileSystem, crypto, checksum, dirBadHeader, BackupKind.CombinedSnapshotAndClone);
        var corruptBundle = await platform.FileSystem.ReadAllBytesAsync($@"{dirBadHeader}\bundle.wshift");
        corruptBundle[0] = (byte)'Z';
        await platform.FileSystem.WriteAllBytesAsync($@"{dirBadHeader}\bundle.wshift", corruptBundle);
        var hCorrupt = await checksum.ComputeFileSha256Async($@"{dirBadHeader}\bundle.wshift");
        var updatedMeta = validMeta2 with { ArchiveSha256 = hCorrupt, ArchiveSizeBytes = corruptBundle.Length };
        await ResignMetaAsync(platform.FileSystem, checksum, dirBadHeader, JsonSerializer.Serialize(updatedMeta, MetaJsonOptions));
        var resBadHeader = await sut.EvaluateResaleGateAsync(dirBadHeader);
        Assert.Contains(resBadHeader.Violations, v => v.Code == SafetyGateViolationCode.HeaderTamperedOrInvalid);

        // Header-only bundle (no payload after header) -> HeaderTamperedOrInvalid
        var dirHeaderOnly = @"E:\HeaderOnly";
        var headerMeta = await SeedValidBundleAsync(platform.FileSystem, crypto, checksum, dirHeaderOnly, BackupKind.CombinedSnapshotAndClone);
        var fullBytes = await platform.FileSystem.ReadAllBytesAsync($@"{dirHeaderOnly}\bundle.wshift");
        using var headerMs = new MemoryStream(fullBytes);
        var parsedHeader = await crypto.ReadAndValidateHeaderAsync(headerMs);
        var headerOnlyBytes = fullBytes[..parsedHeader.RawHeaderBytes.Length];
        await platform.FileSystem.WriteAllBytesAsync($@"{dirHeaderOnly}\bundle.wshift", headerOnlyBytes);
        var hHdrOnly = await checksum.ComputeFileSha256Async($@"{dirHeaderOnly}\bundle.wshift");
        await ResignMetaAsync(platform.FileSystem, checksum, dirHeaderOnly, JsonSerializer.Serialize(headerMeta with { ArchiveSha256 = hHdrOnly, ArchiveSizeBytes = headerOnlyBytes.Length }, MetaJsonOptions));
        var resHeaderOnly = await sut.EvaluateResaleGateAsync(dirHeaderOnly);
        Assert.Contains(resHeaderOnly.Violations, v => v.Code == SafetyGateViolationCode.HeaderTamperedOrInvalid);

        // First-chunk length claiming more bytes than file contains (truncated first chunk) -> HeaderTamperedOrInvalid
        var dirBadChunkFrame = @"E:\BadChunkFrame";
        var frameMeta = await SeedValidBundleAsync(platform.FileSystem, crypto, checksum, dirBadChunkFrame, BackupKind.CombinedSnapshotAndClone);
        var frameBytes = await platform.FileSystem.ReadAllBytesAsync($@"{dirBadChunkFrame}\bundle.wshift");
        using var frameMs = new MemoryStream(frameBytes);
        var frameHeader = await crypto.ReadAndValidateHeaderAsync(frameMs);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(frameBytes.AsSpan(frameHeader.RawHeaderBytes.Length, 4), 4000u);
        await platform.FileSystem.WriteAllBytesAsync($@"{dirBadChunkFrame}\bundle.wshift", frameBytes);
        var hBadFrame = await checksum.ComputeFileSha256Async($@"{dirBadChunkFrame}\bundle.wshift");
        await ResignMetaAsync(platform.FileSystem, checksum, dirBadChunkFrame, JsonSerializer.Serialize(frameMeta with { ArchiveSha256 = hBadFrame, ArchiveSizeBytes = frameBytes.Length }, MetaJsonOptions));
        var resBadFrame = await sut.EvaluateResaleGateAsync(dirBadChunkFrame);
        Assert.False(resBadFrame.Passed);
        Assert.Contains(resBadFrame.Violations, v => v.Code == SafetyGateViolationCode.HeaderTamperedOrInvalid);

        // Malformed SHA256SUMS.txt syntax -> BundleChecksumMismatch
        var dirBadSums = @"E:\BadSumsSyntax";
        await SeedValidBundleAsync(platform.FileSystem, crypto, checksum, dirBadSums, BackupKind.CombinedSnapshotAndClone);
        await platform.FileSystem.WriteAllTextAsync($@"{dirBadSums}\SHA256SUMS.txt", new string('z', 80) + "\n");
        var resBadSums = await sut.EvaluateResaleGateAsync(dirBadSums);
        Assert.False(resBadSums.Passed);
        Assert.Contains(resBadSums.Violations, v => v.Code == SafetyGateViolationCode.BundleChecksumMismatch);
    }

    [Fact]
    public async Task EvaluateResaleGate_AncestorSymlinkAndIoAccessExceptions_AllFailClosedCleanly()
    {
        var platform = new InMemoryPlatform();
        var crypto = new CryptoProvider();
        var checksum = new Sha256ChecksumService(platform.FileSystem);
        var redactor = new LogRedactor();
        redactor.RegisterSecret("LeakSecret123");

        var dir = @"E:\ParentDir\NestedSnap";
        await SeedValidBundleAsync(platform.FileSystem, crypto, checksum, dir, BackupKind.CombinedSnapshotAndClone);

        // Ancestor symlink on E:\ParentDir rejected fail-closed
        var ancestorSymFs = new SymlinkReportingFileSystem(platform.FileSystem, @"E:\ParentDir");
        var gateAncSym = new BackupFirstSafetyGate(ancestorSymFs, platform.VolumeProvider, new Sha256ChecksumService(ancestorSymFs), crypto, redactor, platform.EnvironmentProvider);
        var resAncSym = await gateAncSym.EvaluateResaleGateAsync(dir);
        Assert.False(resAncSym.Passed);
        Assert.Contains(resAncSym.Violations, v => v.Code == SafetyGateViolationCode.BackupDirectoryMissing);

        // FileSystem.NormalizePath throwing ArgumentException -> BackupDirectoryMissing
        var normFailFs = new FaultyGateFileSystem(platform.FileSystem, onNormalize: _ => throw new ArgumentException("bad norm"));
        var resNormFail = await new BackupFirstSafetyGate(normFailFs, platform.VolumeProvider, checksum, crypto, redactor).EvaluateResaleGateAsync(dir);
        Assert.False(resNormFail.Passed);
        Assert.Contains(resNormFail.Violations, v => v.Code == SafetyGateViolationCode.BackupDirectoryMissing);

        // VolumeProvider throwing IOException / UnauthorizedAccessException -> SystemDriveTargetForbidden
        foreach (var ex in new Exception[] { new IOException("vol io"), new UnauthorizedAccessException("vol denied") })
        {
            var badVol = new ThrowingVolumeProvider(ex);
            var rVol = await new BackupFirstSafetyGate(platform.FileSystem, badVol, checksum, crypto, redactor).EvaluateResaleGateAsync(dir);
            Assert.False(rVol.Passed);
            Assert.Contains(rVol.Violations, v => v.Code == SafetyGateViolationCode.SystemDriveTargetForbidden);
        }

        // FileSystem throwing IOException / UnauthorizedAccessException on meta read, sums read, bundle open, meta open, and GetEntryInfo
        foreach (var ex in new Exception[] { new IOException("disk LeakSecret123"), new UnauthorizedAccessException("denied LeakSecret123") })
        {
            var metaReadFailFs = new FaultyGateFileSystem(platform.FileSystem, onReadBytes: p => p.EndsWith("bundle-meta.json", StringComparison.OrdinalIgnoreCase) ? throw ex : platform.FileSystem.ReadAllBytesAsync(p));
            var rMeta = await new BackupFirstSafetyGate(metaReadFailFs, platform.VolumeProvider, new Sha256ChecksumService(metaReadFailFs), crypto, redactor).EvaluateResaleGateAsync(dir);
            Assert.False(rMeta.Passed);
            Assert.Contains(rMeta.Violations, v => v.Code == SafetyGateViolationCode.InvalidMetadataFormat);
            Assert.All(rMeta.Violations, v => Assert.DoesNotContain("LeakSecret123", v.Detail ?? string.Empty, StringComparison.Ordinal));

            var sumsReadFailFs = new FaultyGateFileSystem(platform.FileSystem, onReadBytes: p => p.EndsWith("SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase) ? throw ex : platform.FileSystem.ReadAllBytesAsync(p));
            var rSums = await new BackupFirstSafetyGate(sumsReadFailFs, platform.VolumeProvider, new Sha256ChecksumService(sumsReadFailFs), crypto, redactor).EvaluateResaleGateAsync(dir);
            Assert.False(rSums.Passed);
            Assert.Contains(rSums.Violations, v => v.Code == SafetyGateViolationCode.BundleChecksumMismatch);

            var openBundleFailFs = new FaultyGateFileSystem(platform.FileSystem, onOpenRead: p => p.EndsWith("bundle.wshift", StringComparison.OrdinalIgnoreCase) ? throw ex : platform.FileSystem.OpenRead(p));
            var rBundle = await new BackupFirstSafetyGate(openBundleFailFs, platform.VolumeProvider, new Sha256ChecksumService(openBundleFailFs), crypto, redactor).EvaluateResaleGateAsync(dir);
            Assert.False(rBundle.Passed);
            Assert.Contains(rBundle.Violations, v => v.Code == SafetyGateViolationCode.BundleChecksumMismatch);
            Assert.Contains(rBundle.Violations, v => v.Code == SafetyGateViolationCode.HeaderTamperedOrInvalid);

            var openMetaFailFs = new FaultyGateFileSystem(platform.FileSystem, onOpenRead: p => p.EndsWith("bundle-meta.json", StringComparison.OrdinalIgnoreCase) ? throw ex : platform.FileSystem.OpenRead(p));
            var rMetaHash = await new BackupFirstSafetyGate(openMetaFailFs, platform.VolumeProvider, new Sha256ChecksumService(openMetaFailFs), crypto, redactor).EvaluateResaleGateAsync(dir);
            Assert.False(rMetaHash.Passed);
            Assert.Contains(rMetaHash.Violations, v => v.Code == SafetyGateViolationCode.MetadataChecksumMismatch);

            var infoFailFs = new FaultyGateFileSystem(platform.FileSystem, onGetEntryInfo: _ => throw ex);
            var rInfo = await new BackupFirstSafetyGate(infoFailFs, platform.VolumeProvider, new Sha256ChecksumService(infoFailFs), crypto, redactor).EvaluateResaleGateAsync(dir);
            Assert.False(rInfo.Passed);
            Assert.Contains(rInfo.Violations, v => v.Code == SafetyGateViolationCode.BackupDirectoryMissing);
        }
    }

    private sealed class ThrowingVolumeProvider(Exception toThrow) : IVolumeProvider
    {
        public VolumeInfo GetVolumeInfo(string path) => throw toThrow;
        public IReadOnlyList<VolumeInfo> ListVolumes() => [];
        public Task<ProcessResult> RunSsdTrimAsync(string driveLetter, CancellationToken cancellationToken = default) => throw toThrow;
        public Task<BitLockerVolumeStatus> GetBitLockerStatusAsync(string driveLetter, CancellationToken cancellationToken = default) => throw toThrow;
    }

    private sealed class FaultyGateFileSystem(
        IFileSystem inner,
        Func<string, string>? onNormalize = null,
        Func<string, FileEntryInfo?>? onGetEntryInfo = null,
        Func<string, Stream>? onOpenRead = null,
        Func<string, Task<byte[]>>? onReadBytes = null) : IFileSystem
    {
        public string NormalizePath(string path) => onNormalize is not null ? onNormalize(path) : inner.NormalizePath(path);
        public bool FileExists(string path) => inner.FileExists(path);
        public bool DirectoryExists(string path) => inner.DirectoryExists(path);
        public FileEntryInfo? GetEntryInfo(string path) => onGetEntryInfo is not null ? onGetEntryInfo(path) : inner.GetEntryInfo(path);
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

    private static async Task ResignMetaAsync(IFileSystem fs, Sha256ChecksumService checksum, string dir, string metaJson)
    {
        await fs.WriteAllTextAsync($@"{dir}\bundle-meta.json", metaJson);
        var hBundle = await checksum.ComputeFileSha256Async($@"{dir}\bundle.wshift");
        var hMeta = await checksum.ComputeFileSha256Async($@"{dir}\bundle-meta.json");
        await checksum.WriteChecksumManifestAsync(
            $@"{dir}\SHA256SUMS.txt",
            [new ChecksumEntry("bundle.wshift", hBundle), new ChecksumEntry("bundle-meta.json", hMeta)]);
    }

    private static async Task<BundleMetadata> SeedValidBundleAsync(
        IFileSystem fs,
        CryptoProvider crypto,
        Sha256ChecksumService checksum,
        string dir,
        BackupKind mode)
    {
        fs.CreateDirectory(dir);
        var createdAt = new DateTimeOffset(2026, 12, 25, 12, 0, 0, TimeSpan.Zero);
        var bundleId = "ws-20261225-gate01";
        var caps = mode switch
        {
            BackupKind.FullSnapshot => new BundleCapabilities(true, false),
            BackupKind.PersonalClone => new BundleCapabilities(false, true),
            _ => new BundleCapabilities(true, true)
        };
        var publicMeta = JsonSerializer.Serialize(
            new
            {
                formatVersion = (int)WshiftFormatConstants.FormatVersion,
                bundleId,
                createdAtUtc = createdAt,
                mode,
                capabilities = caps
            },
            MetaJsonOptions);

        var bundlePath = WindowsPathNormalizer.CombineContained(dir, "bundle.wshift");
        await using (var outStream = fs.OpenWrite(bundlePath, overwrite: true))
        {
            await crypto.EncryptStreamAsync(
                new MemoryStream("payload-bytes"u8.ToArray()),
                outStream,
                Passphrase,
                publicMeta,
                Argon2Parameters.MinimumCompliant,
                4096);
        }

        var bundleHash = await checksum.ComputeFileSha256Async(bundlePath);
        var bundleSize = fs.GetEntryInfo(bundlePath)!.SizeBytes;

        var metadata = new BundleMetadata(
            FormatVersion: WshiftFormatConstants.FormatVersion,
            BundleId: bundleId,
            CreatedAtUtc: createdAt,
            Mode: mode,
            Capabilities: caps,
            ArchiveFileName: "bundle.wshift",
            ArchiveSha256: bundleHash,
            ArchiveSizeBytes: bundleSize,
            Cipher: "AES-256-GCM-Chunked",
            Kdf: "Argon2id",
            KdfMemoryKiB: Argon2Parameters.MinimumCompliant.MemoryKiB,
            KdfIterations: Argon2Parameters.MinimumCompliant.Iterations,
            KdfParallelism: Argon2Parameters.MinimumCompliant.Parallelism,
            ClassificationCounts: new ClassificationSummary(1, 13, 0, 0, 0, 0));

        var metaPath = WindowsPathNormalizer.CombineContained(dir, "bundle-meta.json");
        await fs.WriteAllTextAsync(metaPath, JsonSerializer.Serialize(metadata, MetaJsonOptions));
        var metaHash = await checksum.ComputeFileSha256Async(metaPath);

        var checksumsPath = WindowsPathNormalizer.CombineContained(dir, "SHA256SUMS.txt");
        await checksum.WriteChecksumManifestAsync(
            checksumsPath,
            [
                new ChecksumEntry("bundle.wshift", bundleHash),
                new ChecksumEntry("bundle-meta.json", metaHash)
            ]);

        return metadata;
    }

    private sealed class SymlinkReportingFileSystem(IFileSystem inner, string symlinkPath) : IFileSystem
    {
        public string NormalizePath(string path) => inner.NormalizePath(path);
        public bool FileExists(string path) => inner.FileExists(path);
        public bool DirectoryExists(string path) => inner.DirectoryExists(path);
        public FileEntryInfo? GetEntryInfo(string path)
        {
            var info = inner.GetEntryInfo(path);
            if (info is not null && WindowsPathNormalizer.AreEqual(path, symlinkPath))
            {
                return info with { IsSymlinkOrReparsePoint = true, LinkTarget = @"C:\evil.wshift" };
            }

            return info;
        }

        public IReadOnlyList<string> EnumerateFiles(string directoryPath, string searchPattern = "*", bool recursive = false) => inner.EnumerateFiles(directoryPath, searchPattern, recursive);
        public IReadOnlyList<string> EnumerateDirectories(string directoryPath, string searchPattern = "*", bool recursive = false) => inner.EnumerateDirectories(directoryPath, searchPattern, recursive);
        public Stream OpenRead(string path) => inner.OpenRead(path);
        public Stream OpenWrite(string path, bool overwrite = true) => inner.OpenWrite(path, overwrite);
        public Task<byte[]> ReadAllBytesAsync(string path, CancellationToken cancellationToken = default) => inner.ReadAllBytesAsync(path, cancellationToken);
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
}
