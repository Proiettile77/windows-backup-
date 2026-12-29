using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;

namespace WinShift.Core.Tests.ContractTests;

public sealed class CoreContractTests
{
    [Fact]
    public void ExitCodes_MatchDeterministicZeroThroughSevenContract()
    {
        var values = Enum.GetValues<WinShiftExitCode>();
        Assert.Equal(8, values.Length);

        Assert.Equal(0, (int)WinShiftExitCode.Success);
        Assert.Equal(1, (int)WinShiftExitCode.UnhandledError);
        Assert.Equal(2, (int)WinShiftExitCode.InvalidArgumentsOrSchema);
        Assert.Equal(3, (int)WinShiftExitCode.SafetyGateBlocked);
        Assert.Equal(4, (int)WinShiftExitCode.ConfirmationRequired);
        Assert.Equal(5, (int)WinShiftExitCode.CryptoOrIntegrityFailure);
        Assert.Equal(6, (int)WinShiftExitCode.ElevationRequired);
        Assert.Equal(7, (int)WinShiftExitCode.AuditFailed);
    }

    [Fact]
    public void DataClassification_MapsCleanlyToThreeWayTaxonomy()
    {
        var values = Enum.GetValues<DataClassification>();
        Assert.Equal(3, values.Length);

        Assert.Equal("portable", DataClassification.Portable.ToSchemaToken());
        Assert.Equal("dpapi", DataClassification.Dpapi.ToSchemaToken());
        Assert.Equal("personal", DataClassification.Personal.ToSchemaToken());

        Assert.Equal("portable", DataClassification.Portable.ToDisplayLabel());
        Assert.Equal("machine-bound-dpapi", DataClassification.Dpapi.ToDisplayLabel());
        Assert.Equal("personal-sensitive", DataClassification.Personal.ToDisplayLabel());
    }

    [Fact]
    public void ResalePolicyChoice_CoversAllThreeSelectiveStates()
    {
        var values = Enum.GetValues<ResalePolicyChoice>();
        Assert.Equal(3, values.Length);
        Assert.Contains(ResalePolicyChoice.KeepClean, values);
        Assert.Contains(ResalePolicyChoice.UninstallCompletely, values);
        Assert.Contains(ResalePolicyChoice.KeepIntact, values);
    }

    [Fact]
    public void WshiftFormatConstants_MagicBytesMatchExact8ByteContract()
    {
        var magic = WshiftFormatConstants.MagicBytes.ToArray();
        Assert.Equal(8, magic.Length);
        Assert.Equal(new byte[] { 0x57, 0x53, 0x48, 0x46, 0x54, 0x00, 0x01, 0x00 }, magic);
        Assert.Equal(68, WshiftFormatConstants.FixedHeaderSizeBytes);
        Assert.Equal((ushort)1, WshiftFormatConstants.FormatVersion);
        Assert.Equal("winshift-v1-aead-key", WshiftFormatConstants.HkdfAeadKeyInfo);
    }

    [Fact]
    public void Argon2Parameters_PresetsAreWithinSafeBounds()
    {
        Assert.True(Argon2Parameters.Standard.IsWithinSafeBounds());
        Assert.True(Argon2Parameters.Paranoid.IsWithinSafeBounds());
        Assert.True(Argon2Parameters.MinimumCompliant.IsWithinSafeBounds());
        Assert.Equal(65536u, Argon2Parameters.Standard.MemoryKiB);
        Assert.Equal(3u, Argon2Parameters.Standard.Iterations);
        Assert.Equal(4u, Argon2Parameters.Standard.Parallelism);
    }

    [Theory]
    [InlineData(19455u, 3u, 4u)]      // Below min memory
    [InlineData(1048577u, 3u, 4u)]    // Above max memory (DoS)
    [InlineData(65536u, 1u, 4u)]      // Below min iterations
    [InlineData(65536u, 65u, 4u)]     // Above max iterations (DoS)
    [InlineData(65536u, 3u, 0u)]      // Zero parallelism
    [InlineData(65536u, 3u, 17u)]     // Above max parallelism
    [InlineData(16u, 3u, 4u)]         // Violates m >= 8 * p and min memory
    public void Argon2Parameters_RejectsOutOfBoundsAndDosParameters(uint memKiB, uint iterations, uint parallelism)
    {
        var candidate = new Argon2Parameters(memKiB, iterations, parallelism);
        Assert.False(candidate.IsWithinSafeBounds());
    }

    [Fact]
    public void CoreModels_EnforceFailClosedSafetyGateAndZeroPiiBundleMetadata()
    {
        var defaultGate = new SafetyGateResult();
        Assert.False(defaultGate.Passed);

        var forbiddenPiiTokens = new[]
        {
            "User", "Email", "Passphrase", "Password", "Token", "Secret", "Key", "Path", "Sid", "Machine"
        };

        var metadataProps = typeof(BundleMetadata).GetProperties().Select(p => p.Name).ToArray();
        foreach (var prop in metadataProps)
        {
            foreach (var forbidden in forbiddenPiiTokens)
            {
                Assert.DoesNotContain(forbidden, prop, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    [Fact]
    public void PlatformAndServiceInterfaces_AllExpectedFrozenContractsExist()
    {
        var coreAssembly = typeof(IFileSystem).Assembly;

        var platformInterfaces = coreAssembly.GetTypes()
            .Where(t => t.IsInterface && t.Namespace == "WinShift.Core.Abstractions.Platform")
            .Select(t => t.Name)
            .OrderBy(n => n, StringComparer.Ordinal)
            .ToArray();

        var expectedPlatformInterfaces = new[]
        {
            nameof(IAppInventoryProvider),
            nameof(IClock),
            nameof(IEnvironmentProvider),
            nameof(IFileSystem),
            nameof(IMountedHive),
            nameof(IPlatformServices),
            nameof(IPrivilegeChecker),
            nameof(IProcessRunner),
            nameof(IRegistryHiveManager),
            nameof(IRegistryService),
            nameof(ISystemStateProvider),
            nameof(IUserProfileManager),
            nameof(IVolumeProvider),
            nameof(IVssIntegrationService)
        };

        Assert.Equal(expectedPlatformInterfaces, platformInterfaces);
        Assert.True(typeof(IDisposable).IsAssignableFrom(typeof(IMountedHive)));

        var serviceInterfaces = coreAssembly.GetTypes()
            .Where(t => t.IsInterface && t.Namespace == "WinShift.Core.Abstractions.Services")
            .Select(t => t.Name)
            .OrderBy(n => n, StringComparer.Ordinal)
            .ToArray();

        var expectedServiceInterfaces = new[]
        {
            nameof(IAuditReportRenderer),
            nameof(IBackupService),
            nameof(IConfirmationTokenService),
            nameof(ICryptoProvider),
            nameof(IDefaultHiveInjector),
            nameof(ILogRedactor),
            nameof(IManifestEngine),
            nameof(IMigrationExecutor),
            nameof(IMigrationPlanner),
            nameof(IPrivacyAuditor),
            nameof(IResaleExecutor),
            nameof(IResalePlanner),
            nameof(IRevertExecutor),
            nameof(IRevertPlanner),
            nameof(ISafetyGate),
            nameof(IScannerService),
            nameof(ISha256ChecksumService),
            nameof(IVerifyService),
            nameof(IWindhawkSanitizer)
        };

        Assert.Equal(expectedServiceInterfaces, serviceInterfaces);
    }

    [Fact]
    public void CoreAndTests_DoNotReferenceBannedTestableIoMockFileSystem()
    {
        var coreRefs = typeof(IFileSystem).Assembly.GetReferencedAssemblies().Select(a => a.Name ?? string.Empty);
        var testRefs = typeof(CoreContractTests).Assembly.GetReferencedAssemblies().Select(a => a.Name ?? string.Empty);

        Assert.DoesNotContain(coreRefs, r => r.Contains("TestableIO", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(testRefs, r => r.Contains("TestableIO", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void SafetyGateResult_EnforcesFailClosedInvariantsAcrossAllBypassVectors()
    {
        var validVolume = new VolumeInfo(
            @"E:\",
            @"E:\WinShiftBackups\snap1",
            VolumeKind.ExternalRemovable,
            IsApprovedResaleBackupTarget: true,
            FileSystemFormat: "NTFS",
            FreeBytes: 100_000_000,
            TotalBytes: 200_000_000,
            IsSsd: false);

        var systemDriveVolume = new VolumeInfo(
            @"C:\",
            @"C:\Backups",
            VolumeKind.SystemDrive,
            IsApprovedResaleBackupTarget: false,
            FileSystemFormat: "NTFS",
            FreeBytes: 100_000_000,
            TotalBytes: 200_000_000,
            IsSsd: true);

        var forgedApprovedSystemDrive = systemDriveVolume with { IsApprovedResaleBackupTarget = true };
        var forgedApprovedUnknown = validVolume with { Kind = VolumeKind.Unknown, IsApprovedResaleBackupTarget = true };

        var validMetadata = CreateValidBundleMetadata(revertSnapshot: true, personalClone: true);
        var missingCapabilitiesMetadata = CreateValidBundleMetadata(revertSnapshot: false, personalClone: false);
        var revertOnlyMetadata = CreateValidBundleMetadata(revertSnapshot: true, personalClone: false);
        var cloneOnlyMetadata = CreateValidBundleMetadata(revertSnapshot: false, personalClone: true);

        var violation = new SafetyGateViolation(SafetyGateViolationCode.SystemDriveTargetForbidden, "C: forbidden");

        // Vector 1: passed: true with empty BackupDirectory and null Volume/Metadata
        var vector1 = new SafetyGateResult(passed: true);
        Assert.False(vector1.Passed);

        // Vector 2: passed: true with non-empty Violations even if Volume & Metadata are valid
        var vector2 = new SafetyGateResult(
            passed: true,
            backupDirectory: @"E:\WinShiftBackups\snap1",
            volume: validVolume,
            metadata: validMetadata,
            violations: [violation]);
        Assert.False(vector2.Passed);

        // Vector 3: passed: true with SystemDrive / Unknown / missing capabilities
        var vector3a = new SafetyGateResult(
            passed: true,
            backupDirectory: @"C:\Backups",
            volume: systemDriveVolume,
            metadata: missingCapabilitiesMetadata);
        Assert.False(vector3a.Passed);

        var vector3b = new SafetyGateResult(
            passed: true,
            backupDirectory: @"C:\Backups",
            volume: forgedApprovedSystemDrive,
            metadata: validMetadata);
        Assert.False(vector3b.Passed);

        var vector3c = new SafetyGateResult(
            passed: true,
            backupDirectory: @"E:\WinShiftBackups\snap1",
            volume: forgedApprovedUnknown,
            metadata: validMetadata);
        Assert.False(vector3c.Passed);

        var vector3d = new SafetyGateResult(
            passed: true,
            backupDirectory: @"E:\WinShiftBackups\snap1",
            volume: validVolume,
            metadata: revertOnlyMetadata);
        Assert.False(vector3d.Passed);

        var vector3e = new SafetyGateResult(
            passed: true,
            backupDirectory: @"E:\WinShiftBackups\snap1",
            volume: validVolume,
            metadata: cloneOnlyMetadata);
        Assert.False(vector3e.Passed);

        // Vector 4: record `with { Passed = true }` forgery on a failed gate
        var failedGate = new SafetyGateResult(
            passed: false,
            backupDirectory: @"E:\WinShiftBackups\snap1",
            volume: validVolume,
            metadata: validMetadata,
            violations: [new SafetyGateViolation(SafetyGateViolationCode.BundleChecksumMismatch, "SHA-256 mismatch")]);
        var forgedWith = failedGate with { Passed = true };
        Assert.False(forgedWith.Passed);
        Assert.Single(forgedWith.Violations);

        // Vector 5: JSON deserialization forgery with Passed=true and Violations / null evidence
        const string forgedJson =
            """{"Passed":true,"BackupDirectory":"","Volume":null,"Metadata":null,"Violations":[{"Code":4,"Message":"C: forbidden"}]}""";
        var deserializedForged = System.Text.Json.JsonSerializer.Deserialize<SafetyGateResult>(forgedJson);
        Assert.NotNull(deserializedForged);
        Assert.False(deserializedForged.Passed);
        Assert.Single(deserializedForged.Violations);

        // Valid SafetyGateResult passes and stays fail-closed when mutated via `with`
        var validGate = new SafetyGateResult(
            passed: true,
            backupDirectory: @"E:\WinShiftBackups\snap1",
            volume: validVolume,
            metadata: validMetadata);
        Assert.True(validGate.Passed);
        Assert.Empty(validGate.Violations);

        Assert.False((validGate with { Violations = [violation] }).Passed);
        Assert.False((validGate with { Volume = systemDriveVolume }).Passed);
        Assert.False((validGate with { Metadata = null }).Passed);
        Assert.False((validGate with { BackupDirectory = "   " }).Passed);

        // Removing violations from a previously failed (passed: false) gate does NOT silently flip Passed to true
        Assert.False((failedGate with { Violations = [] }).Passed);

        // Removing violations from an earlier invalid constructor call (passed: true but structurally invalid) also stays fail-closed
        Assert.False((vector1 with
        {
            BackupDirectory = @"E:\WinShiftBackups\snap1",
            Volume = validVolume,
            Metadata = validMetadata
        }).Passed);

        // Valid SafetyGateResult round-trips cleanly through System.Text.Json (both default PascalCase and camelCase)
        var pascalJson = System.Text.Json.JsonSerializer.Serialize(validGate);
        var roundTrippedPascal = System.Text.Json.JsonSerializer.Deserialize<SafetyGateResult>(pascalJson);
        Assert.NotNull(roundTrippedPascal);
        Assert.True(roundTrippedPascal.Passed);
        Assert.Equal(validGate.BackupDirectory, roundTrippedPascal.BackupDirectory);

        var camelOptions = new System.Text.Json.JsonSerializerOptions
        {
            PropertyNamingPolicy = System.Text.Json.JsonNamingPolicy.CamelCase
        };
        var camelJson = System.Text.Json.JsonSerializer.Serialize(validGate, camelOptions);
        var roundTrippedCamel = System.Text.Json.JsonSerializer.Deserialize<SafetyGateResult>(camelJson, camelOptions);
        Assert.NotNull(roundTrippedCamel);
        Assert.True(roundTrippedCamel.Passed);
    }

    [Fact]
    public void SafetyGateResult_SnapshotsViolationsDefensively_PreventsCallerListMutationBypass()
    {
        var validVolume = CreateValidBackupVolume();
        var validMetadata = CreateValidBundleMetadata(revertSnapshot: true, personalClone: true);
        var violation = new SafetyGateViolation(SafetyGateViolationCode.BundleChecksumMismatch, "SHA-256 mismatch");

        // Object initializer path: clearing caller List<SafetyGateViolation> MUST NOT flip Passed to true or empty Violations
        var initializerViolations = new List<SafetyGateViolation> { violation };
        var initializerGate = new SafetyGateResult
        {
            Passed = true,
            BackupDirectory = @"E:\WinShiftBackups\snap1",
            Volume = validVolume,
            Metadata = validMetadata,
            Violations = initializerViolations
        };
        Assert.False(initializerGate.Passed);
        Assert.Single(initializerGate.Violations);

        initializerViolations.Clear();
        Assert.False(initializerGate.Passed);
        Assert.Single(initializerGate.Violations);
        Assert.Equal(violation, initializerGate.Violations[0]);

        // Constructor path: clearing caller List<SafetyGateViolation> MUST NOT mutate gate.Violations or flip Passed
        var ctorViolations = new List<SafetyGateViolation> { violation };
        var ctorGate = new SafetyGateResult(
            passed: true,
            backupDirectory: @"E:\WinShiftBackups\snap1",
            volume: validVolume,
            metadata: validMetadata,
            violations: ctorViolations);
        Assert.False(ctorGate.Passed);
        Assert.Single(ctorGate.Violations);

        ctorViolations.Clear();
        Assert.False(ctorGate.Passed);
        Assert.Single(ctorGate.Violations);
        Assert.Equal(violation, ctorGate.Violations[0]);

        // Mutating an initially empty caller List<SafetyGateViolation> MUST NOT mutate constructed gates
        var emptyCtorList = new List<SafetyGateViolation>();
        var validCtorGate = new SafetyGateResult(
            passed: true,
            backupDirectory: @"E:\WinShiftBackups\snap1",
            volume: validVolume,
            metadata: validMetadata,
            violations: emptyCtorList);
        emptyCtorList.Add(violation);
        Assert.True(validCtorGate.Passed);
        Assert.Empty(validCtorGate.Violations);

        var emptyInitList = new List<SafetyGateViolation>();
        var validInitGate = new SafetyGateResult
        {
            Passed = true,
            BackupDirectory = @"E:\WinShiftBackups\snap1",
            Volume = validVolume,
            Metadata = validMetadata,
            Violations = emptyInitList
        };
        emptyInitList.Add(violation);
        Assert.True(validInitGate.Passed);
        Assert.Empty(validInitGate.Violations);
    }

    [Fact]
    public void SafetyGateResult_ValueEqualityAndHashCode_AreConsistentAcrossConstructorsWithAndJsonRoundTrip()
    {
        var validVolume = CreateValidBackupVolume();
        var systemDriveVolume = new VolumeInfo(
            @"C:\",
            @"C:\Backups",
            VolumeKind.SystemDrive,
            IsApprovedResaleBackupTarget: false,
            FileSystemFormat: "NTFS",
            FreeBytes: 100_000_000,
            TotalBytes: 200_000_000,
            IsSsd: true);
        var validMetadata = CreateValidBundleMetadata(revertSnapshot: true, personalClone: true);
        var otherMetadata = CreateValidBundleMetadata(revertSnapshot: true, personalClone: false);
        var v1 = new SafetyGateViolation(SafetyGateViolationCode.BundleChecksumMismatch, "SHA-256 mismatch", "bundle.wshift");
        var v1Copy = new SafetyGateViolation(SafetyGateViolationCode.BundleChecksumMismatch, "SHA-256 mismatch", "bundle.wshift");
        var v2 = new SafetyGateViolation(SafetyGateViolationCode.MetadataChecksumMismatch, "Metadata mismatch", "bundle-meta.json");

        // 1. Constructor vs object initializer when effective Passed == false
        var fromCtor = new SafetyGateResult(passed: true);
        var fromInit = new SafetyGateResult { Passed = true };
        Assert.False(fromCtor.Passed);
        Assert.False(fromInit.Passed);
        Assert.Equal(fromCtor, fromInit);
        Assert.True(fromCtor == fromInit);
        Assert.Equal(fromCtor.GetHashCode(), fromInit.GetHashCode());

        // 2. Degraded `with` expression equals its JSON round-trip (both PascalCase and camelCase)
        var validGate = new SafetyGateResult(
            passed: true,
            backupDirectory: @"E:\WinShiftBackups\snap1",
            volume: validVolume,
            metadata: validMetadata);
        var degraded = validGate with { Volume = systemDriveVolume };
        Assert.False(degraded.Passed);

        var pascalRoundTrip = System.Text.Json.JsonSerializer.Deserialize<SafetyGateResult>(
            System.Text.Json.JsonSerializer.Serialize(degraded));
        Assert.NotNull(pascalRoundTrip);
        Assert.Equal(degraded, pascalRoundTrip);
        Assert.True(degraded == pascalRoundTrip);
        Assert.Equal(degraded.GetHashCode(), pascalRoundTrip.GetHashCode());

        var camelOptions = new System.Text.Json.JsonSerializerOptions
        {
            PropertyNamingPolicy = System.Text.Json.JsonNamingPolicy.CamelCase
        };
        var camelRoundTrip = System.Text.Json.JsonSerializer.Deserialize<SafetyGateResult>(
            System.Text.Json.JsonSerializer.Serialize(degraded, camelOptions),
            camelOptions);
        Assert.NotNull(camelRoundTrip);
        Assert.Equal(degraded, camelRoundTrip);
        Assert.Equal(degraded.GetHashCode(), camelRoundTrip.GetHashCode());

        // 3. `with { Violations = [v1] }` equals constructor with distinct list & value-equal violation element
        var withViolation = validGate with { Violations = new List<SafetyGateViolation> { v1 } };
        var ctorWithViolation = new SafetyGateResult(
            passed: false,
            backupDirectory: @"E:\WinShiftBackups\snap1",
            volume: validVolume,
            metadata: validMetadata,
            violations: new List<SafetyGateViolation> { v1Copy });
        Assert.Equal(withViolation, ctorWithViolation);
        Assert.True(withViolation == ctorWithViolation);
        Assert.Equal(withViolation.GetHashCode(), ctorWithViolation.GetHashCode());

        // 4. Unequal cases return false
        Assert.False(validGate.Equals(null));
        Assert.True(validGate != null);
        Assert.NotEqual(validGate, validGate with { Passed = false });
        Assert.NotEqual(validGate, validGate with { BackupDirectory = @"E:\WinShiftBackups\snap2" });
        Assert.NotEqual(validGate, validGate with { Volume = systemDriveVolume });
        Assert.NotEqual(validGate, validGate with { Metadata = otherMetadata });

        var orderA = new SafetyGateResult(
            passed: false,
            backupDirectory: @"E:\WinShiftBackups\snap1",
            volume: validVolume,
            metadata: validMetadata,
            violations: [v1, v2]);
        var orderB = new SafetyGateResult(
            passed: false,
            backupDirectory: @"E:\WinShiftBackups\snap1",
            volume: validVolume,
            metadata: validMetadata,
            violations: [v2, v1]);
        var shorter = new SafetyGateResult(
            passed: false,
            backupDirectory: @"E:\WinShiftBackups\snap1",
            volume: validVolume,
            metadata: validMetadata,
            violations: [v1]);
        var differentItem = new SafetyGateResult(
            passed: false,
            backupDirectory: @"E:\WinShiftBackups\snap1",
            volume: validVolume,
            metadata: validMetadata,
            violations: [v2]);

        Assert.NotEqual(orderA, orderB);
        Assert.NotEqual(orderA, shorter);
        Assert.NotEqual(shorter, differentItem);
    }

    [Fact]
    public void SafetyGateResult_RejectsUndefinedNumericVolumeKindValues_BothDirectAndJsonDeserialized()
    {
        var validVolume = CreateValidBackupVolume();
        var validMetadata = CreateValidBundleMetadata(revertSnapshot: true, personalClone: true);

        // Undefined numeric enum values MUST fail closed even when IsApprovedResaleBackupTarget = true
        foreach (var undefinedKind in new[] { (VolumeKind)999, (VolumeKind)(-1), (VolumeKind)5 })
        {
            var forgedVolume = validVolume with { Kind = undefinedKind, IsApprovedResaleBackupTarget = true };
            var ctorGate = new SafetyGateResult(
                passed: true,
                backupDirectory: @"E:\WinShiftBackups\snap1",
                volume: forgedVolume,
                metadata: validMetadata);
            Assert.False(ctorGate.Passed);

            var initGate = new SafetyGateResult
            {
                Passed = true,
                BackupDirectory = @"E:\WinShiftBackups\snap1",
                Volume = forgedVolume,
                Metadata = validMetadata
            };
            Assert.False(initGate.Passed);
        }

        // JSON deserialization with numeric "kind": 999 or -1 (both default and JsonStringEnumConverter) MUST fail closed
        var camelStringEnumOptions = new System.Text.Json.JsonSerializerOptions
        {
            PropertyNamingPolicy = System.Text.Json.JsonNamingPolicy.CamelCase,
            Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() }
        };

        var validGate = new SafetyGateResult(
            passed: true,
            backupDirectory: @"E:\WinShiftBackups\snap1",
            volume: validVolume,
            metadata: validMetadata);
        var validJson = System.Text.Json.JsonSerializer.Serialize(validGate, camelStringEnumOptions);

        var forged999Json = validJson.Replace("\"ExternalRemovable\"", "999", StringComparison.Ordinal);
        var deserialized999 = System.Text.Json.JsonSerializer.Deserialize<SafetyGateResult>(forged999Json, camelStringEnumOptions);
        Assert.NotNull(deserialized999);
        Assert.False(deserialized999.Passed);

        var forgedNeg1Json = validJson.Replace("\"ExternalRemovable\"", "-1", StringComparison.Ordinal);
        var deserializedNeg1 = System.Text.Json.JsonSerializer.Deserialize<SafetyGateResult>(forgedNeg1Json, camelStringEnumOptions);
        Assert.NotNull(deserializedNeg1);
        Assert.False(deserializedNeg1.Passed);

        // All 3 allowlisted VolumeKind values remain accepted
        foreach (var allowedKind in new[] { VolumeKind.SecondaryFixed, VolumeKind.ExternalRemovable, VolumeKind.NetworkNas })
        {
            var allowedGate = new SafetyGateResult(
                passed: true,
                backupDirectory: @"E:\WinShiftBackups\snap1",
                volume: validVolume with { Kind = allowedKind, IsApprovedResaleBackupTarget = true },
                metadata: validMetadata);
            Assert.True(allowedGate.Passed);
        }
    }

    private static VolumeInfo CreateValidBackupVolume() =>
        new(
            @"E:\",
            @"E:\WinShiftBackups\snap1",
            VolumeKind.ExternalRemovable,
            IsApprovedResaleBackupTarget: true,
            FileSystemFormat: "NTFS",
            FreeBytes: 100_000_000,
            TotalBytes: 200_000_000,
            IsSsd: false);

    private static BundleMetadata CreateValidBundleMetadata(bool revertSnapshot, bool personalClone) =>
        new(
            FormatVersion: 1,
            BundleId: "bundle-20261223",
            CreatedAtUtc: new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero),
            Mode: BackupKind.CombinedSnapshotAndClone,
            Capabilities: new BundleCapabilities(revertSnapshot, personalClone),
            ArchiveFileName: "bundle.wshift",
            ArchiveSha256: new string('a', 64),
            ArchiveSizeBytes: 1024,
            Cipher: "AES-256-GCM-Chunked",
            Kdf: "Argon2id",
            KdfMemoryKiB: 65536,
            KdfIterations: 3,
            KdfParallelism: 4,
            ClassificationCounts: new ClassificationSummary(1, 100, 0, 0, 1, 200));
}
