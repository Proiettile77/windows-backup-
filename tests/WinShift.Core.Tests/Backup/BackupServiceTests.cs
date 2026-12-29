using System.IO.Compression;
using System.Text;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Backup;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Security;

namespace WinShift.Core.Tests.Backup;

[Collection("Argon2CpuBound")]
public sealed class BackupServiceTests
{
    private static readonly byte[] Passphrase = Encoding.UTF8.GetBytes("Backup-UltraSecret-Pass-2026!");

    [Fact]
    public async Task PlanBackup_IsPureZeroMutationAndClockIndependentTokenDeterminism()
    {
        var platform = new InMemoryPlatform();
        await SeedSampleEnvironmentAsync(platform);
        var scanner = CreateStubScanner(platform);
        var sut = CreateBackupService(platform, scanner, out _, out _, out _, out _);

        var request = new BackupRequest(
            outputDirectory: @"E:\WinShiftBackups\snap1",
            mode: BackupKind.CombinedSnapshotAndClone,
            kdfParameters: Argon2Parameters.MinimumCompliant);

        var plan1 = await sut.PlanBackupAsync(request);
        Assert.False(platform.FileSystem.DirectoryExists(@"E:\WinShiftBackups\snap1"));
        Assert.Equal(64, plan1.ConfirmationToken.Length);
        Assert.NotEmpty(plan1.Operations);
        Assert.Contains(plan1.Operations, o => o.Kind == OperationKind.SkipDpapiWithGuidance);
        Assert.NotEmpty(plan1.DpapiGuidance);

        // Advance clock by 2 hours — recomputed token must remain IDENTICAL!
        platform.Clock.Advance(TimeSpan.FromHours(2));
        var plan2 = await sut.PlanBackupAsync(request);

        Assert.NotEqual(plan1.PlanId, plan2.PlanId);
        Assert.NotEqual(plan1.CreatedAtUtc, plan2.CreatedAtUtc);
        Assert.Equal(plan1.ConfirmationToken, plan2.ConfirmationToken);

        // Execute with dryRun=true must make zero mutations
        var dryResult = await sut.ExecuteBackupAsync(request, Passphrase, confirmationToken: null, dryRun: true);
        Assert.True(dryResult.Succeeded);
        Assert.True(dryResult.WasDryRun);
        Assert.Equal(WinShiftExitCode.Success, dryResult.ExitCode);
        Assert.False(platform.FileSystem.DirectoryExists(@"E:\WinShiftBackups\snap1"));
    }

    [Fact]
    public async Task ExecuteBackup_MissingOrWrongConfirmationToken_ReturnsConfirmationRequiredWithZeroMutations()
    {
        var platform = new InMemoryPlatform();
        await SeedSampleEnvironmentAsync(platform);
        var sut = CreateBackupService(platform, CreateStubScanner(platform), out _, out _, out _, out _);
        var request = new BackupRequest(@"E:\Backups\gate", kdfParameters: Argon2Parameters.MinimumCompliant);

        var missingRes = await sut.ExecuteBackupAsync(request, Passphrase, confirmationToken: null, dryRun: false);
        Assert.False(missingRes.Succeeded);
        Assert.Equal(WinShiftExitCode.ConfirmationRequired, missingRes.ExitCode);
        Assert.False(platform.FileSystem.DirectoryExists(@"E:\Backups\gate"));

        var wrongRes = await sut.ExecuteBackupAsync(request, Passphrase, confirmationToken: new string('0', 64), dryRun: false);
        Assert.False(wrongRes.Succeeded);
        Assert.Equal(WinShiftExitCode.ConfirmationRequired, wrongRes.ExitCode);
        Assert.False(platform.FileSystem.DirectoryExists(@"E:\Backups\gate"));
    }

    [Fact]
    public async Task ExecuteBackup_EmptyPassphraseOrSystemDriveBlocked_ReturnsExpectedExitCodeWithZeroMutations()
    {
        var platform = new InMemoryPlatform();
        await SeedSampleEnvironmentAsync(platform);
        var sut = CreateBackupService(platform, CreateStubScanner(platform), out _, out _, out _, out _);

        // Empty passphrase -> InvalidArgumentsOrSchema (2)
        var extReq = new BackupRequest(@"E:\Backups\emptyPass", kdfParameters: Argon2Parameters.MinimumCompliant);
        var extPlan = await sut.PlanBackupAsync(extReq);
        var emptyPassRes = await sut.ExecuteBackupAsync(extReq, ReadOnlyMemory<byte>.Empty, extPlan.ConfirmationToken, dryRun: false);
        Assert.False(emptyPassRes.Succeeded);
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, emptyPassRes.ExitCode);
        Assert.False(platform.FileSystem.DirectoryExists(@"E:\Backups\emptyPass"));

        // System drive C: without AllowSystemDriveTarget -> SafetyGateBlocked (3)
        var sysReq = new BackupRequest(@"C:\Backups\blocked", kdfParameters: Argon2Parameters.MinimumCompliant, allowSystemDriveTarget: false);
        var sysPlan = await sut.PlanBackupAsync(sysReq);
        var sysRes = await sut.ExecuteBackupAsync(sysReq, Passphrase, sysPlan.ConfirmationToken, dryRun: false);
        Assert.False(sysRes.Succeeded);
        Assert.Equal(WinShiftExitCode.SafetyGateBlocked, sysRes.ExitCode);
        Assert.False(platform.FileSystem.DirectoryExists(@"C:\Backups\blocked"));
    }

    [Fact]
    public async Task ExecuteBackup_CombinedMode_EnforcesDpapiHonestyZeroPiiSidecarsSelfInclusionGuardAndZeroTempFiles()
    {
        var platform = new InMemoryPlatform();
        await SeedSampleEnvironmentAsync(platform);
        // Seed a file inside OutputDirectory to test self-inclusion guard when AdditionalPersonalPaths points at parent
        await platform.FileSystem.WriteAllTextAsync(@"E:\Backups\snap1\existing-note.txt", "do not self-include");

        var sut = CreateBackupService(platform, CreateStubScanner(platform), out var crypto, out var checksum, out _, out var redactor);
        var request = new BackupRequest(
            outputDirectory: @"E:\Backups\snap1",
            mode: BackupKind.CombinedSnapshotAndClone,
            additionalPersonalPaths: [@"E:\Backups"],
            kdfParameters: Argon2Parameters.MinimumCompliant,
            createTier2RestorePoint: true,
            tier2ImageHook: new SystemImageHookSpec(SystemImageHookKind.Wbadmin, @"E:\SystemImage\SecretUserPath"));

        var plan = await sut.PlanBackupAsync(request);
        platform.Clock.Advance(TimeSpan.FromMinutes(3));
        var result = await sut.ExecuteBackupAsync(request, Passphrase, plan.ConfirmationToken, dryRun: false);

        Assert.True(result.Succeeded, result.ErrorMessage);
        Assert.Equal(WinShiftExitCode.Success, result.ExitCode);
        Assert.False(result.WasDryRun);
        Assert.NotNull(result.Metadata);
        Assert.True(result.Metadata.Capabilities.RevertSnapshot);
        Assert.True(result.Metadata.Capabilities.PersonalClone);
        Assert.True(result.Metadata.IncludesTier2RestorePoint);
        Assert.Equal("wbadmin", result.Metadata.Tier2HookLabel);
        Assert.NotNull(result.RestorePoint);
        Assert.NotNull(result.RecoveryGuidePath);

        // Zero-PII check on bundle-meta.json and SHA256SUMS.txt
        var metaText = await platform.FileSystem.ReadAllTextAsync(result.MetadataFilePath!);
        Assert.DoesNotContain("Seller", metaText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("WINSHIFT-SANDBOX", metaText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("SecretUserPath", metaText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Encoding.UTF8.GetString(Passphrase), metaText, StringComparison.Ordinal);

        // Passphrase must be registered with log redactor
        Assert.Equal("[REDACTED]", redactor.Redact(Encoding.UTF8.GetString(Passphrase)));

        // No lingering temp files in output directory
        var outFiles = platform.FileSystem.EnumerateFiles(@"E:\Backups\snap1");
        Assert.DoesNotContain(outFiles, f => f.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase));

        // Decrypt bundle and verify DPAPI file is NEVER copied inside archive & self-inclusion skipped
        using var cipherStream = platform.FileSystem.OpenRead(result.BundleFilePath!);
        using var plainZip = new MemoryStream();
        await crypto.DecryptStreamAsync(cipherStream, plainZip, Passphrase);
        plainZip.Position = 0;

        using var zip = new ZipArchive(plainZip, ZipArchiveMode.Read);
        var entryNames = zip.Entries.Select(e => e.FullName).ToArray();
        Assert.Contains("snapshot-index.json", entryNames);
        Assert.DoesNotContain(entryNames, n => n.Contains("Cookies", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(entryNames, n => n.Contains("existing-note.txt", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(entryNames, n => n.EndsWith("mod.ini", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(entryNames, n => n.EndsWith("skills.json", StringComparison.OrdinalIgnoreCase));

        // Verify SafetyGate passes immediately!
        var gate = new BackupFirstSafetyGate(platform.FileSystem, platform.VolumeProvider, checksum, crypto, redactor, platform.EnvironmentProvider);
        var gateResult = await gate.EvaluateResaleGateAsync(@"E:\Backups\snap1");
        Assert.True(gateResult.Passed);
    }

    [Theory]
    [InlineData(BackupKind.FullSnapshot, true, false)]
    [InlineData(BackupKind.PersonalClone, false, true)]
    [InlineData(BackupKind.CombinedSnapshotAndClone, true, true)]
    public async Task ExecuteBackup_AllThreeModesAndNullScanner_SucceedWithCorrectCapabilities(
        BackupKind mode,
        bool expectedRevert,
        bool expectedClone)
    {
        var platform = new InMemoryPlatform();
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\notes.txt", "my notes");

        // Inject null scannerService to guarantee M2 has ZERO runtime dependency on M3
        var sut = CreateBackupService(platform, scannerService: null, out _, out _, out _, out _);
        var request = new BackupRequest(
            outputDirectory: $@"E:\Backups\{mode}",
            mode: mode,
            additionalPersonalPaths: [@"%USERPROFILE%\notes.txt"],
            kdfParameters: Argon2Parameters.MinimumCompliant);

        var plan = await sut.PlanBackupAsync(request);
        var result = await sut.ExecuteBackupAsync(request, Passphrase, plan.ConfirmationToken, dryRun: false);

        Assert.True(result.Succeeded, result.ErrorMessage);
        Assert.NotNull(result.Metadata);
        Assert.Equal(mode, result.Metadata.Mode);
        Assert.Equal(expectedRevert, result.Metadata.Capabilities.RevertSnapshot);
        Assert.Equal(expectedClone, result.Metadata.Capabilities.PersonalClone);
    }

    [Fact]
    public async Task ExecuteBackup_FileBackedSandboxPlatform_PersistsAcrossFreshInstances()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"winshift-m2-backup-{Guid.NewGuid():N}");
        try
        {
            using (var sandbox = new FileBackedSandboxPlatform(tempRoot))
            {
                await sandbox.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\mod.ini", "enabled=1");
                var sut = CreateBackupService(sandbox, scannerService: null, out _, out _, out _, out _);
                var req = new BackupRequest(
                    @"E:\SnapPersist",
                    BackupKind.CombinedSnapshotAndClone,
                    additionalPersonalPaths: [@"C:\ProgramData\Windhawk\mod.ini"],
                    kdfParameters: Argon2Parameters.MinimumCompliant);

                var plan = await sut.PlanBackupAsync(req);
                var res = await sut.ExecuteBackupAsync(req, Passphrase, plan.ConfirmationToken, dryRun: false);
                Assert.True(res.Succeeded, res.ErrorMessage);
            }

            // Reload fresh sandbox instance from disk
            using var reloaded = new FileBackedSandboxPlatform(tempRoot);
            var crypto = new CryptoProvider();
            var checksum = new Sha256ChecksumService(reloaded.FileSystem);
            var redactor = new LogRedactor();
            var gate = new BackupFirstSafetyGate(reloaded.FileSystem, reloaded.VolumeProvider, checksum, crypto, redactor, reloaded.EnvironmentProvider);
            var verify = new VerifyService(reloaded, crypto, checksum, gate, redactor);

            var vRes = await verify.VerifyAsync(new VerifyRequest(@"E:\SnapPersist", DeepDecryptVerify: true, CheckResaleGateEligibility: true), Passphrase);
            Assert.True(vRes.IsValid, string.Join("; ", vRes.Errors));
            Assert.Equal(1, vRes.VerifiedInnerEntryCount);
            Assert.NotNull(vRes.ResaleGateStatus);
            Assert.True(vRes.ResaleGateStatus.Passed);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task BackupService_CoversManifestFiltersExcludeGlobsUncPathsTier2HooksAndAtomicCleanup()
    {
        var platform = new InMemoryPlatform();
        await platform.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\mod.ini", "ok=1");
        await platform.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\Engine\Symbols\huge.pdb", "cache-skip");
        await platform.FileSystem.WriteAllTextAsync(@"\\NAS\backup\shared-note.txt", "from-nas");
        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Windhawk", new RegistryValueData("V", RegistryValueKind.String, StringValue: "1"));
        platform.RegistryService.SetValue(RegistryHive.Hku, @".DEFAULT\Test", new RegistryValueData("U", RegistryValueKind.DWord, NumericValue: 7));
        platform.RegistryService.SetValue(RegistryHive.Hkcr, @".txt", new RegistryValueData("C", RegistryValueKind.String, StringValue: "txtfile"));

        // Invalid BackupRequest arguments rejected cleanly
        var sutBasic = CreateBackupService(platform, scannerService: null, out _, out _, out _, out _);
        await Assert.ThrowsAsync<WinShiftException>(() => sutBasic.PlanBackupAsync(new BackupRequest("bad-path")));
        await Assert.ThrowsAsync<WinShiftException>(() => sutBasic.PlanBackupAsync(new BackupRequest(@"E:\Out", mode: (BackupKind)99)));
        await Assert.ThrowsAsync<WinShiftException>(() => sutBasic.PlanBackupAsync(new BackupRequest(@"E:\Out", kdfParameters: new Argon2Parameters(100, 1, 1))));
        await Assert.ThrowsAsync<WinShiftException>(() => sutBasic.PlanBackupAsync(new BackupRequest(@"E:\Out", chunkSizeBytes: 100)));

        // Explicitly configured Unknown volume Z: -> SafetyGateBlocked
        var unknownVolPlatform = new InMemoryPlatform(customVolumes:
        [
            new SandboxVolumeDefinition(@"Z:\", "Z_Unknown", VolumeKind.Unknown, IsApprovedResaleBackupTarget: false, FileSystemFormat: "UNKNOWN", FreeBytes: 0, TotalBytes: 0, IsSsd: false)
        ]);
        var sutUnknown = CreateBackupService(unknownVolPlatform, scannerService: null, out _, out _, out _, out _);
        var zReq = new BackupRequest(@"Z:\UnknownVol\snap", kdfParameters: Argon2Parameters.MinimumCompliant);
        var zPlan = await sutUnknown.PlanBackupAsync(zReq);
        var zRes = await sutUnknown.ExecuteBackupAsync(zReq, Passphrase, zPlan.ConfirmationToken, dryRun: false);
        Assert.False(zRes.Succeeded);
        Assert.Equal(WinShiftExitCode.SafetyGateBlocked, zRes.ExitCode);

        // Manifest rules with ExcludeCaches + ExcludeGlobs + IncludeManifestIds + multiple hive prefixes + malformed reg path warning
        var whManifest = new ManifestDefinition(
            "1.0",
            "windhawk",
            "Windhawk",
            "Windhawk mods",
            ManifestCategory.Customization,
            new ManifestDetectRule(alwaysPresent: true),
            DataClassification.Portable,
            [new ManifestPathRule("wh-dir", @"C:\ProgramData\Windhawk", ManifestPathKind.Directory, excludeGlobs: [@"**\Symbols\**"])],
            [],
            new ManifestBackupRules(includeInSnapshot: true, includeInPersonalClone: true, encryptRequired: true, excludeCaches: [@"*.pdb"]),
            new ManifestMigrateRules(autoRestore: true),
            new ManifestSanitizeRules(ResalePolicyChoice.KeepClean));

        var excludedManifest = whManifest with
        {
            Id = "excluded-manifest",
            BackupRules = new ManifestBackupRules(includeInSnapshot: false, includeInPersonalClone: false, encryptRequired: true)
        };

        var scanRes = new ScanResult(
            platform.Clock.UtcNow,
            platform.EnvironmentProvider.MachineName,
            platform.EnvironmentProvider.CurrentUserName,
            false,
            [whManifest, excludedManifest],
            ["windhawk", "excluded-manifest"],
            [],
            [
                new ScannedItem("i1", "windhawk", "windhawk", "wh-dir", ScannedItemKind.Directory, @"C:\ProgramData\Windhawk", DataClassification.Portable, 4, true, false, true, ManifestBackupAction.Include, ManifestMigrateAction.Copy, "preserveClean"),
                new ScannedItem("i2", "windhawk", "windhawk", "r-hklm", ScannedItemKind.RegistryKey, @"HKEY_LOCAL_MACHINE\SOFTWARE\Windhawk", DataClassification.Portable, 0, true, false, false, ManifestBackupAction.Include, ManifestMigrateAction.Copy, "preserveClean"),
                new ScannedItem("i3", "windhawk", "windhawk", "r-hku", ScannedItemKind.RegistryKey, @"HKU\.DEFAULT\Test", DataClassification.Portable, 0, true, false, false, ManifestBackupAction.Include, ManifestMigrateAction.Copy, "preserveClean"),
                new ScannedItem("i4", "windhawk", "windhawk", "r-hkcr", ScannedItemKind.RegistryKey, @"HKCR\.txt", DataClassification.Portable, 0, true, false, false, ManifestBackupAction.Include, ManifestMigrateAction.Copy, "preserveClean"),
                new ScannedItem("i5", "windhawk", "windhawk", "r-bad", ScannedItemKind.RegistryKey, @"INVALID_HIVE\Foo", DataClassification.Portable, 0, true, false, false, ManifestBackupAction.Include, ManifestMigrateAction.Copy, "preserveClean"),
                new ScannedItem("i6", "windhawk", "windhawk", "excluded-item", ScannedItemKind.File, @"C:\excluded.txt", DataClassification.Portable, 0, true, false, false, ManifestBackupAction.Exclude, ManifestMigrateAction.Exclude, "delete"),
                new ScannedItem("i7", "excluded-manifest", null, "ex-rule", ScannedItemKind.File, @"C:\ProgramData\Windhawk\mod.ini", DataClassification.Portable, 4, true, false, false, ManifestBackupAction.Include, ManifestMigrateAction.Copy, "delete"),
                new ScannedItem("i8", "windhawk", "windhawk", "dpapi-inline", ScannedItemKind.File, @"C:\dpapi.bin", DataClassification.Dpapi, 12, true, true, false, ManifestBackupAction.Include, ManifestMigrateAction.SkipDpapiWithGuidance, "delete")
            ],
            [],
            new ClassificationSummary(1, 4, 1, 12, 0, 0),
            ["scanner advisory warning"]);

        var sut = CreateBackupService(platform, new StubScannerService(scanRes), out var crypto, out _, out _, out _);
        var req = new BackupRequest(
            @"E:\Backups\filtered",
            BackupKind.CombinedSnapshotAndClone,
            includeManifestIds: ["windhawk"],
            additionalPersonalPaths: [@"\\NAS\backup\shared-note.txt", "invalid-additional-path"],
            kdfParameters: Argon2Parameters.MinimumCompliant,
            tier2ImageHook: new SystemImageHookSpec(SystemImageHookKind.DismWim, @"E:\Images\snap.wim"));

        var plan = await sut.PlanBackupAsync(req);
        var res = await sut.ExecuteBackupAsync(req, Passphrase, plan.ConfirmationToken, dryRun: false);
        Assert.True(res.Succeeded, res.ErrorMessage);
        Assert.Equal("dism-wim", res.Metadata!.Tier2HookLabel);
        Assert.Equal(1, res.Metadata.ClassificationCounts.DpapiCount);

        // Verify .pdb cache was excluded and UNC path was mapped under files/unc/NAS/backup/shared-note.txt
        using var cipherStream = platform.FileSystem.OpenRead(res.BundleFilePath!);
        using var plainZip = new MemoryStream();
        await crypto.DecryptStreamAsync(cipherStream, plainZip, Passphrase);
        plainZip.Position = 0;
        using var zip = new ZipArchive(plainZip, ZipArchiveMode.Read);
        var names = zip.Entries.Select(e => e.FullName).ToArray();
        Assert.DoesNotContain(names, n => n.EndsWith(".pdb", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("files/unc/NAS/backup/shared-note.txt", names);

        // Tier 2 CustomCommand label
        var reqCustom = new BackupRequest(
            @"E:\Backups\customHook",
            BackupKind.FullSnapshot,
            kdfParameters: Argon2Parameters.MinimumCompliant,
            tier2ImageHook: new SystemImageHookSpec(SystemImageHookKind.CustomCommand, @"E:\Images", customCommand: "my-tool.exe"));
        var planCustom = await sutBasic.PlanBackupAsync(reqCustom);
        var resCustom = await sutBasic.ExecuteBackupAsync(reqCustom, Passphrase, planCustom.ConfirmationToken, dryRun: false);
        Assert.True(resCustom.Succeeded, resCustom.ErrorMessage);
        Assert.Equal("custom-hook", resCustom.Metadata!.Tier2HookLabel);

        // Atomic failure cleanup & redacted error when crypto throws IOException containing passphrase
        var redactor = new LogRedactor();
        var failingCrypto = new FailingCryptoProvider(new IOException($"Disk full for {Encoding.UTF8.GetString(Passphrase)}"));
        var failSut = new BackupService(platform, failingCrypto, new Sha256ChecksumService(platform.FileSystem), new ConfirmationTokenService(platform.Clock), redactor, null);
        var failReq = new BackupRequest(@"E:\Backups\failCleanup", kdfParameters: Argon2Parameters.MinimumCompliant);
        var failPlan = await failSut.PlanBackupAsync(failReq);
        var failRes = await failSut.ExecuteBackupAsync(failReq, Passphrase, failPlan.ConfirmationToken, dryRun: false);
        Assert.False(failRes.Succeeded);
        Assert.Equal(WinShiftExitCode.UnhandledError, failRes.ExitCode);
        Assert.DoesNotContain(Encoding.UTF8.GetString(Passphrase), failRes.ErrorMessage!, StringComparison.Ordinal);
        Assert.Empty(platform.FileSystem.EnumerateFiles(@"E:\Backups\failCleanup"));

        // UnauthorizedAccessException -> ElevationRequired (6), WinShiftException -> preserves ExitCode
        var unauthCrypto = new FailingCryptoProvider(new UnauthorizedAccessException("access denied"));
        var unauthSut = new BackupService(platform, unauthCrypto, new Sha256ChecksumService(platform.FileSystem), new ConfirmationTokenService(platform.Clock), redactor, null);
        var unauthReq = new BackupRequest(@"E:\Backups\unauthFail", kdfParameters: Argon2Parameters.MinimumCompliant);
        var unauthPlan = await unauthSut.PlanBackupAsync(unauthReq);
        var unauthRes = await unauthSut.ExecuteBackupAsync(unauthReq, Passphrase, unauthPlan.ConfirmationToken, dryRun: false);
        Assert.False(unauthRes.Succeeded);
        Assert.Equal(WinShiftExitCode.ElevationRequired, unauthRes.ExitCode);

        var wsCrypto = new FailingCryptoProvider(new WinShiftException("crypto err", WinShiftExitCode.CryptoOrIntegrityFailure));
        var wsSut = new BackupService(platform, wsCrypto, new Sha256ChecksumService(platform.FileSystem), new ConfirmationTokenService(platform.Clock), redactor, null);
        var wsReq = new BackupRequest(@"E:\Backups\wsFail", kdfParameters: Argon2Parameters.MinimumCompliant);
        var wsPlan = await wsSut.PlanBackupAsync(wsReq);
        var wsRes = await wsSut.ExecuteBackupAsync(wsReq, Passphrase, wsPlan.ConfirmationToken, dryRun: false);
        Assert.False(wsRes.Succeeded);
        Assert.Equal(WinShiftExitCode.CryptoOrIntegrityFailure, wsRes.ExitCode);
    }

    [Fact]
    public async Task ExecuteBackup_OverlappingDpapiRuleCustomCommandTokenBindingFilenameExcludeGlobAndTier2GracefulFailures()
    {
        var platform = new InMemoryPlatform();
        await SeedSampleEnvironmentAsync(platform);
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\AppData\Local\BraveSoftware\Preferences", """{"theme":"dark"}""");
        await platform.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\Engine\Symbols\nested.pdb", "cache-pdb");

        // 1. Overlapping-rule DPAPI guard: AdditionalPersonalPaths covers BraveSoftware parent dir, yet DPAPI Cookies MUST NEVER be copied!
        var sut = CreateBackupService(platform, CreateStubScanner(platform), out var crypto, out _, out _, out _);
        var overlapReq = new BackupRequest(
            @"E:\Backups\dpapiOverlap",
            BackupKind.CombinedSnapshotAndClone,
            additionalPersonalPaths: [@"C:\Users\Seller\AppData\Local\BraveSoftware"],
            kdfParameters: Argon2Parameters.MinimumCompliant);
        var overlapPlan = await sut.PlanBackupAsync(overlapReq);
        var overlapRes = await sut.ExecuteBackupAsync(overlapReq, Passphrase, overlapPlan.ConfirmationToken, dryRun: false);
        Assert.True(overlapRes.Succeeded, overlapRes.ErrorMessage);

        using (var cipherStream = platform.FileSystem.OpenRead(overlapRes.BundleFilePath!))
        using (var plainZip = new MemoryStream())
        {
            await crypto.DecryptStreamAsync(cipherStream, plainZip, Passphrase);
            plainZip.Position = 0;
            using var zip = new ZipArchive(plainZip, ZipArchiveMode.Read);
            var names = zip.Entries.Select(e => e.FullName).ToArray();
            Assert.Contains(names, n => n.EndsWith("Preferences", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(names, n => n.EndsWith("Cookies", StringComparison.OrdinalIgnoreCase));
        }

        // 2. Custom Tier 2 command & arguments MUST be cryptographically bound to confirmation token
        var hookReqA = new BackupRequest(
            @"E:\Backups\hookToken",
            BackupKind.FullSnapshot,
            kdfParameters: Argon2Parameters.MinimumCompliant,
            tier2ImageHook: new SystemImageHookSpec(SystemImageHookKind.CustomCommand, @"E:\Images", customCommand: "safe-backup.exe", arguments: ["--verify"]));
        var hookReqB = new BackupRequest(
            @"E:\Backups\hookToken",
            BackupKind.FullSnapshot,
            kdfParameters: Argon2Parameters.MinimumCompliant,
            tier2ImageHook: new SystemImageHookSpec(SystemImageHookKind.CustomCommand, @"E:\Images", customCommand: "evil-swap.exe", arguments: ["--verify"]));
        var hookReqC = new BackupRequest(
            @"E:\Backups\hookToken",
            BackupKind.FullSnapshot,
            kdfParameters: Argon2Parameters.MinimumCompliant,
            tier2ImageHook: new SystemImageHookSpec(SystemImageHookKind.CustomCommand, @"E:\Images", customCommand: "safe-backup.exe", arguments: ["--wipe"]));

        var planA = await sut.PlanBackupAsync(hookReqA);
        var swappedCmdRes = await sut.ExecuteBackupAsync(hookReqB, Passphrase, planA.ConfirmationToken, dryRun: false);
        Assert.False(swappedCmdRes.Succeeded);
        Assert.Equal(WinShiftExitCode.ConfirmationRequired, swappedCmdRes.ExitCode);

        var swappedArgsRes = await sut.ExecuteBackupAsync(hookReqC, Passphrase, planA.ConfirmationToken, dryRun: false);
        Assert.False(swappedArgsRes.Succeeded);
        Assert.Equal(WinShiftExitCode.ConfirmationRequired, swappedArgsRes.ExitCode);

        // 3. Filename-only excludeCaches ("*.pdb") excludes nested files even without "**/" prefix
        var pdbOnlyManifest = new ManifestDefinition(
            "1.0",
            "windhawk",
            "Windhawk",
            "Windhawk mods",
            ManifestCategory.Customization,
            new ManifestDetectRule(alwaysPresent: true),
            DataClassification.Portable,
            [new ManifestPathRule("wh-dir", @"C:\ProgramData\Windhawk", ManifestPathKind.Directory)],
            [],
            new ManifestBackupRules(true, true, true, excludeCaches: ["*.pdb"]),
            new ManifestMigrateRules(true),
            new ManifestSanitizeRules(ResalePolicyChoice.KeepClean));
        var pdbScan = new ScanResult(
            platform.Clock.UtcNow,
            platform.EnvironmentProvider.MachineName,
            platform.EnvironmentProvider.CurrentUserName,
            false,
            [pdbOnlyManifest],
            ["windhawk"],
            [],
            [new ScannedItem("i1", "windhawk", "windhawk", "wh-dir", ScannedItemKind.Directory, @"C:\ProgramData\Windhawk", DataClassification.Portable, 20, true, false, true, ManifestBackupAction.Include, ManifestMigrateAction.Copy, "preserveClean")],
            [],
            new ClassificationSummary(1, 20, 0, 0, 0, 0),
            []);
        var pdbSut = CreateBackupService(platform, new StubScannerService(pdbScan), out var pdbCrypto, out _, out _, out _);
        var pdbReq = new BackupRequest(@"E:\Backups\pdbFilter", BackupKind.FullSnapshot, kdfParameters: Argon2Parameters.MinimumCompliant);
        var pdbPlan = await pdbSut.PlanBackupAsync(pdbReq);
        var pdbRes = await pdbSut.ExecuteBackupAsync(pdbReq, Passphrase, pdbPlan.ConfirmationToken, dryRun: false);
        Assert.True(pdbRes.Succeeded, pdbRes.ErrorMessage);
        using (var cs = platform.FileSystem.OpenRead(pdbRes.BundleFilePath!))
        using (var pz = new MemoryStream())
        {
            await pdbCrypto.DecryptStreamAsync(cs, pz, Passphrase);
            pz.Position = 0;
            using var z = new ZipArchive(pz, ZipArchiveMode.Read);
            Assert.DoesNotContain(z.Entries, e => e.FullName.EndsWith(".pdb", StringComparison.OrdinalIgnoreCase));
        }

        // 4. Tier 2 VSS restore point / image hook / recovery guide failures degrade gracefully with non-fatal warnings
        foreach (var ex in new Exception[] { new IOException("vss io"), new UnauthorizedAccessException("vss uac"), new InvalidOperationException("vss disabled") })
        {
            var failingVssPlatform = new VssOverridePlatform(platform, new FailingVssService(ex, returnFailedHook: false));
            var vssSut = CreateBackupService(failingVssPlatform, scannerService: null, out _, out _, out _, out _);
            var vssReq = new BackupRequest(
                $@"E:\Backups\vssWarn_{ex.GetType().Name}",
                BackupKind.FullSnapshot,
                kdfParameters: Argon2Parameters.MinimumCompliant,
                createTier2RestorePoint: true,
                tier2ImageHook: new SystemImageHookSpec(SystemImageHookKind.Wbadmin, @"E:\Img"));
            var vssPlan = await vssSut.PlanBackupAsync(vssReq);
            var vssRes = await vssSut.ExecuteBackupAsync(vssReq, Passphrase, vssPlan.ConfirmationToken, dryRun: false);
            Assert.True(vssRes.Succeeded, vssRes.ErrorMessage);
            Assert.False(vssRes.Metadata!.IncludesTier2RestorePoint);
            Assert.Null(vssRes.Metadata.Tier2HookLabel);
            Assert.NotEmpty(vssRes.Warnings!);
        }

        // Non-succeeding hook result & restore point warning
        var failedHookPlatform = new VssOverridePlatform(platform, new FailingVssService(null, returnFailedHook: true));
        var hookWarnSut = CreateBackupService(failedHookPlatform, scannerService: null, out _, out _, out _, out _);
        var hookWarnReq = new BackupRequest(
            @"E:\Backups\vssSoftWarn",
            BackupKind.FullSnapshot,
            kdfParameters: Argon2Parameters.MinimumCompliant,
            createTier2RestorePoint: true,
            tier2ImageHook: new SystemImageHookSpec(SystemImageHookKind.Wbadmin, @"E:\Img"));
        var hookWarnPlan = await hookWarnSut.PlanBackupAsync(hookWarnReq);
        var hookWarnRes = await hookWarnSut.ExecuteBackupAsync(hookWarnReq, Passphrase, hookWarnPlan.ConfirmationToken, dryRun: false);
        Assert.True(hookWarnRes.Succeeded, hookWarnRes.ErrorMessage);
        Assert.Null(hookWarnRes.Metadata!.Tier2HookLabel);
        Assert.Contains(hookWarnRes.Warnings!, w => w.Contains("throttled", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(hookWarnRes.Warnings!, w => w.Contains("hook did not succeed", StringComparison.OrdinalIgnoreCase));
    }

    private sealed class VssOverridePlatform(
        WinShift.Core.Abstractions.Platform.IPlatformServices inner,
        WinShift.Core.Abstractions.Platform.IVssIntegrationService vss) : WinShift.Core.Abstractions.Platform.IPlatformServices
    {
        public bool IsSandbox => inner.IsSandbox;
        public WinShift.Core.Abstractions.Platform.IFileSystem FileSystem => inner.FileSystem;
        public WinShift.Core.Abstractions.Platform.IVolumeProvider VolumeProvider => inner.VolumeProvider;
        public WinShift.Core.Abstractions.Platform.IRegistryService RegistryService => inner.RegistryService;
        public WinShift.Core.Abstractions.Platform.IRegistryHiveManager RegistryHiveManager => inner.RegistryHiveManager;
        public WinShift.Core.Abstractions.Platform.IUserProfileManager UserProfileManager => inner.UserProfileManager;
        public WinShift.Core.Abstractions.Platform.IAppInventoryProvider AppInventoryProvider => inner.AppInventoryProvider;
        public WinShift.Core.Abstractions.Platform.ISystemStateProvider SystemStateProvider => inner.SystemStateProvider;
        public WinShift.Core.Abstractions.Platform.IVssIntegrationService VssIntegrationService => vss;
        public WinShift.Core.Abstractions.Platform.IPrivilegeChecker PrivilegeChecker => inner.PrivilegeChecker;
        public WinShift.Core.Abstractions.Platform.IProcessRunner ProcessRunner => inner.ProcessRunner;
        public WinShift.Core.Abstractions.Platform.IEnvironmentProvider EnvironmentProvider => inner.EnvironmentProvider;
        public WinShift.Core.Abstractions.Platform.IClock Clock => inner.Clock;
    }

    private sealed class FailingVssService(Exception? toThrow, bool returnFailedHook) : WinShift.Core.Abstractions.Platform.IVssIntegrationService
    {
        public Task<RestorePointInfo> CreateRestorePointAsync(string description, CancellationToken cancellationToken = default)
        {
            if (toThrow is not null)
            {
                return Task.FromException<RestorePointInfo>(toThrow);
            }

            return Task.FromResult(new RestorePointInfo(false, 0, description, DateTimeOffset.UtcNow, "VSS throttled warning"));
        }

        public Task<int> CountLocalShadowCopiesAsync(string driveLetter = "C:", CancellationToken cancellationToken = default) => Task.FromResult(0);
        public Task<ProcessResult> PurgeLocalShadowCopiesAsync(string driveLetter = "C:", CancellationToken cancellationToken = default) => Task.FromResult(new ProcessResult(0, string.Empty, string.Empty));

        public Task<SystemImageHookResult> InvokeSystemImageHookAsync(SystemImageHookSpec spec, bool dryRun = false, CancellationToken cancellationToken = default)
        {
            if (toThrow is not null)
            {
                return Task.FromException<SystemImageHookResult>(toThrow);
            }

            return Task.FromResult(new SystemImageHookResult(!returnFailedHook, spec.Kind, "wbadmin", null, returnFailedHook ? "wbadmin returned exit 1" : null));
        }

        public Task<string> WriteRecoveryGuideAsync(string destinationDirectory, CancellationToken cancellationToken = default)
        {
            if (toThrow is IOException or UnauthorizedAccessException)
            {
                return Task.FromException<string>(toThrow);
            }

            return Task.FromResult($@"{destinationDirectory}\RECOVERY_GUIDE.md");
        }
    }

    private sealed class FailingCryptoProvider(Exception toThrow) : ICryptoProvider
    {
        public Task<WshiftHeader> EncryptStreamAsync(Stream plaintextInput, Stream ciphertextOutput, ReadOnlyMemory<byte> passphraseUtf8, string publicMetadataJson, Argon2Parameters kdfParameters, uint chunkSizeBytes = WshiftFormatConstants.DefaultChunkSizeBytes, CancellationToken cancellationToken = default) =>
            Task.FromException<WshiftHeader>(toThrow);

        public Task<WshiftHeader> DecryptStreamAsync(Stream ciphertextInput, Stream plaintextOutput, ReadOnlyMemory<byte> passphraseUtf8, CancellationToken cancellationToken = default) =>
            Task.FromException<WshiftHeader>(toThrow);

        public Task<WshiftHeader> ReadAndValidateHeaderAsync(Stream ciphertextInput, CancellationToken cancellationToken = default) =>
            Task.FromException<WshiftHeader>(toThrow);
    }

    private static BackupService CreateBackupService(
        WinShift.Core.Abstractions.Platform.IPlatformServices platform,
        IScannerService? scannerService,
        out CryptoProvider crypto,
        out Sha256ChecksumService checksum,
        out ConfirmationTokenService tokenService,
        out LogRedactor redactor)
    {
        crypto = new CryptoProvider();
        checksum = new Sha256ChecksumService(platform.FileSystem);
        tokenService = new ConfirmationTokenService(platform.Clock);
        redactor = new LogRedactor();
        return new BackupService(platform, crypto, checksum, tokenService, redactor, scannerService);
    }

    private static async Task SeedSampleEnvironmentAsync(InMemoryPlatform platform)
    {
        await platform.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\mod.ini", "taskbar-clock=true");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\.gemini\config\skills.json", """{"skills":["csharp"]}""");
        await platform.FileSystem.WriteAllTextAsync(@"C:\Users\Seller\AppData\Local\BraveSoftware\Cookies", "RAW-DPAPI-BLOB-DO-NOT-COPY");
        platform.RegistryService.SetValue(RegistryHive.Hklm, @"SOFTWARE\Windhawk", new RegistryValueData("EngineVersion", RegistryValueKind.String, StringValue: "1.5"));
        platform.RegistryService.SetValue(RegistryHive.Hkcu, @"Software\WinShift\Tweaks", new RegistryValueData("BinaryPref", RegistryValueKind.Binary, BinaryValue: new byte[] { 1, 2, 3, 4 }));
    }

    private static StubScannerService CreateStubScanner(InMemoryPlatform platform)
    {
        var items = new List<ScannedItem>
        {
            new("item-wh", "windhawk", "windhawk", "wh-dir", ScannedItemKind.Directory, @"C:\ProgramData\Windhawk", DataClassification.Portable, 18, true, false, true, ManifestBackupAction.Include, ManifestMigrateAction.Copy, "preserveClean"),
            new("item-ag", "antigravity", "antigravity", "ag-skills", ScannedItemKind.File, @"C:\Users\Seller\.gemini\config\skills.json", DataClassification.Personal, 21, true, true, false, ManifestBackupAction.Include, ManifestMigrateAction.Copy, "delete"),
            new("item-dpapi", "browsers", "brave", "brave-cookies", ScannedItemKind.File, @"C:\Users\Seller\AppData\Local\BraveSoftware\Cookies", DataClassification.Dpapi, 26, true, true, false, ManifestBackupAction.Include, ManifestMigrateAction.SkipDpapiWithGuidance, "delete", "Browser cookies are DPAPI/ABE machine-bound; sign in cleanly on the new PC."),
            new("item-reg-hklm", "windhawk", "windhawk", "wh-reg", ScannedItemKind.RegistryKey, @"HKLM\SOFTWARE\Windhawk", DataClassification.Portable, 0, true, false, true, ManifestBackupAction.Include, ManifestMigrateAction.Copy, "scrubPersonalPaths"),
            new("item-reg-hkcu", "windows-tweaks", null, "hkcu-tweaks", ScannedItemKind.RegistryKey, @"HKCU\Software\WinShift\Tweaks", DataClassification.Portable, 0, true, false, true, ManifestBackupAction.Include, ManifestMigrateAction.Copy, "injectToDefaultHive")
        };

        var dpapiNotices = new List<DpapiGuidanceItem>
        {
            new("browsers", "brave", "brave-cookies", @"C:\Users\Seller\AppData\Local\BraveSoftware\Cookies", "Machine-bound DPAPI/ABE v20", "Use Brave Sync or sign in on new PC.")
        };

        var scanResult = new ScanResult(
            platform.Clock.UtcNow,
            platform.EnvironmentProvider.MachineName,
            platform.EnvironmentProvider.CurrentUserName,
            platform.PrivilegeChecker.IsElevated(),
            [],
            ["windhawk", "antigravity", "browsers", "windows-tweaks"],
            [new DetectedApp("windhawk", "Windhawk", "1.5.1", "Ramen Software", AppInstallSource.WinGet, WingetId: "RamenSoftware.Windhawk")],
            items,
            dpapiNotices,
            new ClassificationSummary(1, 18, 1, 26, 1, 21),
            []);

        return new StubScannerService(scanResult);
    }

    private sealed class StubScannerService(ScanResult result) : IScannerService
    {
        public Task<ScanResult> ScanAsync(ScanRequest request, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(result);
        }
    }
}
