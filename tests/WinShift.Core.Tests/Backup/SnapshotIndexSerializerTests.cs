using System.Text;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Backup;

namespace WinShift.Core.Tests.Backup;

public sealed class SnapshotIndexSerializerTests
{
    private const string ValidHash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    [Fact]
    public async Task SerializeDeserialize_AllRegistryValueKindsIncludingBinaryReadOnlyMemory_RoundTripsExactly()
    {
        var binaryPayload = new byte[] { 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x42 };
        var index = CreateValidIndex(
            registrySnapshots:
            [
                new RegistryKeySnapshot(
                    RegistryHive.Hkcu,
                    @"Software\WinShift\Test",
                    [
                        new RegistryValueData("StrVal", RegistryValueKind.String, StringValue: "hello"),
                        new RegistryValueData("ExpVal", RegistryValueKind.ExpandString, StringValue: @"%USERPROFILE%\.gemini"),
                        new RegistryValueData("BinVal", RegistryValueKind.Binary, BinaryValue: binaryPayload),
                        new RegistryValueData("EmptyBin", RegistryValueKind.Binary, BinaryValue: ReadOnlyMemory<byte>.Empty),
                        new RegistryValueData("DwordVal", RegistryValueKind.DWord, NumericValue: 42),
                        new RegistryValueData("MultiVal", RegistryValueKind.MultiString, MultiStringValue: ["a", "b"]),
                        new RegistryValueData("QwordVal", RegistryValueKind.QWord, NumericValue: 9_000_000_000L),
                        new RegistryValueData("NoneVal", RegistryValueKind.None)
                    ],
                    [
                        new RegistryKeySnapshot(
                            RegistryHive.Hkcu,
                            @"Software\WinShift\Test\Child",
                            [new RegistryValueData("ChildKey", RegistryValueKind.DWord, NumericValue: 1)],
                            [])
                    ])
            ]);

        var json = SnapshotIndexSerializer.Serialize(index);
        Assert.Contains(Convert.ToBase64String(binaryPayload), json, StringComparison.Ordinal);

        var fromString = SnapshotIndexSerializer.Deserialize(json);
        Assert.Equal(index.BundleId, fromString.BundleId);
        Assert.Equal(index.Entries.Count, fromString.Entries.Count);

        var regValues = fromString.RegistrySnapshots[0].Values;
        Assert.Equal(8, regValues.Count);
        Assert.Equal(binaryPayload, regValues[2].BinaryValue.ToArray());
        Assert.True(regValues[3].BinaryValue.IsEmpty);
        Assert.Equal(["a", "b"], regValues[5].MultiStringValue);
        Assert.Equal(9_000_000_000L, regValues[6].NumericValue);
        Assert.Single(fromString.RegistrySnapshots[0].SubKeys);

        using var ms = new MemoryStream(SnapshotIndexSerializer.SerializeToUtf8Bytes(index));
        var fromStream = await SnapshotIndexSerializer.DeserializeAsync(ms);
        Assert.Equal(binaryPayload, fromStream.RegistrySnapshots[0].Values[2].BinaryValue.ToArray());
    }

    [Theory]
    [InlineData("files/drives/C/Users/Seller/config.json", true)]
    [InlineData("files/unc/NAS/backup/item.txt", true)]
    [InlineData("", false)]
    [InlineData(" ", false)]
    [InlineData("/leading/slash.txt", false)]
    [InlineData("trailing/slash/", false)]
    [InlineData("double//slash.txt", false)]
    [InlineData(@"back\slash.txt", false)]
    [InlineData("../escape.txt", false)]
    [InlineData("files/../escape.txt", false)]
    [InlineData("files/./dot.txt", false)]
    [InlineData("C:/drive/colon.txt", false)]
    [InlineData("files/CON.txt", false)]
    [InlineData("files/NUL", false)]
    [InlineData("files/trailing.", false)]
    [InlineData("files/trailing ", false)]
    [InlineData("files/bad|char.txt", false)]
    public void IsSafeArchiveRelativePath_EnforcesZipSlipAndWindowsHygiene(string path, bool expected)
    {
        Assert.Equal(expected, SnapshotIndexSerializer.IsSafeArchiveRelativePath(path));
    }

    [Fact]
    public void ValidateAndDeserialize_RejectsInvalidSchemaVersionDuplicatesUnmappedNumericEnumAndBadBase64()
    {
        // Bad schema version
        var badVersion = CreateValidIndex() with { SchemaVersion = "2.0" };
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(badVersion));

        // Duplicate archive path (case-insensitive)
        var entry1 = new SnapshotIndexEntry("e1", "m1", null, "r1", ScannedItemKind.File, @"C:\a.txt", "files/drives/C/a.txt", DataClassification.Portable, 3, ValidHash, false);
        var entry2 = entry1 with { EntryId = "e2", ArchiveRelativePath = "FILES/DRIVES/C/A.TXT" };
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex(entries: [entry1, entry2])));

        // Entry attempting to claim snapshot-index.json
        var indexCollision = entry1 with { ArchiveRelativePath = SnapshotIndexSerializer.ArchiveEntryName };
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex(entries: [indexCollision])));

        // Uppercase or invalid hash
        var badHash = entry1 with { Sha256Hex = ValidHash.ToUpperInvariant() };
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex(entries: [badHash])));

        // Unmapped property disallowed
        var validJson = SnapshotIndexSerializer.Serialize(CreateValidIndex());
        var unmapped = validJson.Replace("\"schemaVersion\": \"1.0\",", "\"schemaVersion\": \"1.0\", \"unknownField\": 123,", StringComparison.Ordinal);
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Deserialize(unmapped));

        // Numeric enum spoofing disallowed
        var numEnum = validJson.Replace("\"CombinedSnapshotAndClone\"", "2", StringComparison.Ordinal);
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Deserialize(numEnum));

        // Invalid Base64 for binaryValue disallowed
        var withBin = CreateValidIndex(registrySnapshots:
        [
            new RegistryKeySnapshot(RegistryHive.Hklm, @"Software\Test", [new RegistryValueData("B", RegistryValueKind.Binary, BinaryValue: new byte[] { 1, 2 })], [])
        ]);
        var binJson = SnapshotIndexSerializer.Serialize(withBin).Replace("\"AQI=\"", "\"!!!not-base64!!!\"", StringComparison.Ordinal);
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Deserialize(binJson));
    }

    [Fact]
    public async Task DeserializeAsync_RejectsInvalidUtf8Bytes()
    {
        var invalidUtf8 = new byte[] { 0x7B, 0xFF, 0xFE, 0x7D };
        using var ms = new MemoryStream(invalidUtf8);
        var ex = await Assert.ThrowsAsync<WinShiftException>(() => SnapshotIndexSerializer.DeserializeAsync(ms));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, ex.ExitCode);
    }

    [Fact]
    public async Task ValidateAndDeserialize_CoversAllStructuralValidationAndStreamBounds()
    {
        // Null / whitespace / null-literal / malformed JSON
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Deserialize(string.Empty));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Deserialize("null"));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Deserialize("{not json"));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(null!));

        // Empty stream & oversized (> 64 MiB) virtual stream without huge allocation
        await Assert.ThrowsAsync<WinShiftException>(() => SnapshotIndexSerializer.DeserializeAsync(new MemoryStream()));
        using var hugeStream = new RepeatingByteStream((byte)' ', SnapshotIndexSerializer.MaxIndexSizeBytes + 1);
        var exHuge = await Assert.ThrowsAsync<WinShiftException>(() => SnapshotIndexSerializer.DeserializeAsync(hugeStream));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, exHuge.ExitCode);

        // Non-string binary token & whitespace in Base64 & empty Base64 string
        var withBin = CreateValidIndex(registrySnapshots:
        [
            new RegistryKeySnapshot(RegistryHive.Hklm, @"Software\Test", [new RegistryValueData("B", RegistryValueKind.Binary, BinaryValue: new byte[] { 1, 2 })], [])
        ]);
        var binJson = SnapshotIndexSerializer.Serialize(withBin);
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Deserialize(binJson.Replace("\"AQI=\"", "12345", StringComparison.Ordinal)));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Deserialize(binJson.Replace("\"AQI=\"", "\"AQ I=\"", StringComparison.Ordinal)));
        var emptyBinParsed = SnapshotIndexSerializer.Deserialize(binJson.Replace("\"AQI=\"", "\"\"", StringComparison.Ordinal));
        Assert.True(emptyBinParsed.RegistrySnapshots[0].Values[0].BinaryValue.IsEmpty);

        // Validate field-level rejections
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex() with { BundleId = "bad\x01id" }));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex() with { CreatedAtUtc = default }));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex() with { Mode = (BackupKind)99 }));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex() with { SourceMachineName = " " }));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex() with { Entries = null! }));

        var e1 = new SnapshotIndexEntry("e1", "m1", null, "r1", ScannedItemKind.File, @"C:\a.txt", "files/drives/C/a.txt", DataClassification.Portable, 3, ValidHash, false);
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex(entries: [e1, e1 with { ArchiveRelativePath = "files/drives/C/b.txt" }])));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex(entries: [e1 with { SizeBytes = -1 }])));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex(entries: [e1 with { Kind = (ScannedItemKind)99 }])));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex(entries: [e1 with { ArchiveRelativePath = "../bad" }])));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex(entries: [e1 with { EntryId = "" }])));

        // Invalid registry / apps / services / power plans / tasks / startup / dpapi
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex(registrySnapshots: [new RegistryKeySnapshot((RegistryHive)99, "Sub", [], [])])));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex(registrySnapshots: [new RegistryKeySnapshot(RegistryHive.Hklm, "Sub", [new RegistryValueData("V", (RegistryValueKind)99)], [])])));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex() with { InstalledApps = [new DetectedApp("", "Name", null, null, AppInstallSource.WinGet)] }));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex() with { InstalledApps = [new DetectedApp("id", "Name", null, null, (AppInstallSource)99)] }));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex() with { Services = [new ServiceStateInfo("", "Disp", ServiceStartupType.Automatic, true, false)] }));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex() with { PowerPlans = [new PowerPlanInfo("", "Plan", true)] }));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex() with { ScheduledTasks = [new ScheduledTaskInfo("", "Task", null, null, true)] }));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex() with { StartupEntries = [new StartupEntryInfo("", "Reg", "Name", "cmd", true)] }));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex() with { DpapiItems = [new DpapiGuidanceItem("", null, "i", "p", "r", "a")] }));

        // Null collection guards & registry depth > 64 & control char archive path
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex() with { RegistrySnapshots = null! }));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex() with { InstalledApps = null! }));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex() with { Services = null! }));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex() with { PowerPlans = null! }));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex() with { ScheduledTasks = null! }));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex() with { StartupEntries = null! }));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex() with { DpapiItems = null! }));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex(registrySnapshots: [null!])));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex(registrySnapshots: [new RegistryKeySnapshot(RegistryHive.Hklm, null!, [], [])])));
        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex(registrySnapshots: [new RegistryKeySnapshot(RegistryHive.Hklm, "Sub", null!, [])])));

        // Deeply nested registry snapshot (> 64) rejected
        var deep = new RegistryKeySnapshot(RegistryHive.Hklm, "Leaf", [], []);
        for (var i = 0; i < 66; i++)
        {
            deep = new RegistryKeySnapshot(RegistryHive.Hklm, $"Level{i}", [], [deep]);
        }

        Assert.Throws<WinShiftException>(() => SnapshotIndexSerializer.Validate(CreateValidIndex(registrySnapshots: [deep])));
        Assert.False(SnapshotIndexSerializer.IsSafeArchiveRelativePath("files/bad\x01char.txt"));

        // Non-readable stream throws ArgumentException
        using var nonReadable = new WriteOnlyStream();
        await Assert.ThrowsAsync<ArgumentException>(() => SnapshotIndexSerializer.DeserializeAsync(nonReadable));
    }

    private sealed class WriteOnlyStream : Stream
    {
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => 0;
        public override long Position { get; set; }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) { }
    }

    private sealed class RepeatingByteStream(byte fillByte, long totalLength) : Stream
    {
        private long _position;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => totalLength;
        public override long Position { get => _position; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count)
        {
            var remaining = totalLength - _position;
            if (remaining <= 0)
            {
                return 0;
            }

            var toFill = (int)Math.Min(count, remaining);
            Array.Fill(buffer, fillByte, offset, toFill);
            _position += toFill;
            return toFill;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private static SnapshotIndex CreateValidIndex(
        IReadOnlyList<SnapshotIndexEntry>? entries = null,
        IReadOnlyList<RegistryKeySnapshot>? registrySnapshots = null)
    {
        return new SnapshotIndex(
            SchemaVersion: SnapshotIndexSerializer.CurrentSchemaVersion,
            BundleId: "ws-20261225-001",
            CreatedAtUtc: new DateTimeOffset(2026, 12, 25, 12, 0, 0, TimeSpan.Zero),
            Mode: BackupKind.CombinedSnapshotAndClone,
            SourceMachineName: "WINSHIFT-PC",
            SourceOsVersion: "Windows 11 24H2",
            SourceUserName: "Seller",
            SourceUserSid: "S-1-5-21-1000-2000-3000-1001",
            SourceUserProfilePath: @"C:\Users\Seller",
            Entries: entries ??
            [
                new SnapshotIndexEntry(
                    "e1",
                    "windhawk",
                    "windhawk",
                    "mods",
                    ScannedItemKind.File,
                    @"C:\ProgramData\Windhawk\mod.ini",
                    "files/drives/C/ProgramData/Windhawk/mod.ini",
                    DataClassification.Portable,
                    3,
                    ValidHash,
                    true)
            ],
            RegistrySnapshots: registrySnapshots ?? [],
            InstalledApps: [new DetectedApp("app-1", "Windhawk", "1.5.1", "Ramen Software", AppInstallSource.WinGet, WingetId: "RamenSoftware.Windhawk")],
            Services: [new ServiceStateInfo("Windhawk", "Windhawk Service", ServiceStartupType.Automatic, true, false)],
            PowerPlans: [new PowerPlanInfo("381b4222-f694-41f0-9685-ff5bb260df2e", "Balanced", true)],
            ScheduledTasks: [],
            StartupEntries: [],
            DismDefaultAssociationsXml: "<DefaultAssociations />",
            DpapiItems: [new DpapiGuidanceItem("browsers", "brave", "cookies", @"C:\Users\Seller\AppData\Local\BraveSoftware\Cookies", "Machine-bound DPAPI", "Sign in on new PC")]);
    }
}
