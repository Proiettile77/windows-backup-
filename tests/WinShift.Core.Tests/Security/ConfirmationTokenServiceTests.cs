using System.Text;
using System.Text.Json.Nodes;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Security;

namespace WinShift.Core.Tests.Security;

public sealed class ConfirmationTokenServiceTests
{
    private readonly InMemoryClock _clock = new(new DateTimeOffset(2026, 12, 25, 12, 0, 0, TimeSpan.Zero));
    private readonly ConfirmationTokenService _sut;

    public ConfirmationTokenServiceTests()
    {
        _sut = new ConfirmationTokenService(_clock);
    }

    [Fact]
    public void ComputeToken_IsDeterministicAcrossVolatileFieldsAndInputOrderings()
    {
        var op1 = new PlannedOperation("op-1", OperationKind.ReadFile, OperationRisk.Info, @"C:\Users\Seller\a.txt", "Read A", DataClassification.Personal, 100, false, "dev-tools", "git");
        var op2 = new PlannedOperation("op-2", OperationKind.WriteFile, OperationRisk.Low, @"E:\Backup\bundle.wshift", "Write bundle", null, 200, false, null, null);

        var planA = new DryRunPlan(
            PlanId: "plan-alpha",
            Mode: WinShiftOperationMode.Backup,
            CreatedAtUtc: new DateTimeOffset(2026, 12, 25, 10, 0, 0, TimeSpan.Zero),
            RequiresElevation: false,
            TotalEstimatedBytes: 300,
            Operations: [op1, op2],
            Warnings: ["Warning A"],
            DpapiGuidance: [new DpapiGuidanceItem("browsers", "brave", "cookies", @"C:\Cookies", "DPAPI", "Re-login")],
            DeterministicParameters: new Dictionary<string, string>
            {
                ["zKey"] = "zVal",
                ["aKey"] = "aVal"
            },
            SafetyGate: null,
            ConfirmationToken: "old-token-value");

        _clock.Advance(TimeSpan.FromMinutes(15));

        var planB = new DryRunPlan(
            PlanId: "plan-beta-different",
            Mode: WinShiftOperationMode.Backup,
            CreatedAtUtc: new DateTimeOffset(2026, 12, 25, 14, 30, 0, TimeSpan.Zero),
            RequiresElevation: false,
            TotalEstimatedBytes: 300,
            Operations: [op2, op1], // reversed operation order
            Warnings: ["Warning B", "Warning C"],
            DpapiGuidance: [],
            DeterministicParameters: new Dictionary<string, string>
            {
                ["aKey"] = "aVal",
                ["zKey"] = "zVal"
            },
            SafetyGate: new SafetyGateResult(),
            ConfirmationToken: string.Empty);

        var tokenA = _sut.ComputeToken(planA);
        var tokenB = _sut.ComputeToken(planB);

        Assert.Equal(64, tokenA.Value.Length);
        Assert.Equal(tokenA.Value, tokenA.CanonicalPayloadHash);
        Assert.Equal(tokenA.Value, tokenB.Value);
        Assert.True(_sut.ValidateToken(planB, tokenA.Value));
        Assert.True(_sut.ValidateToken(planB, tokenA.Value.ToUpperInvariant()));
    }

    [Fact]
    public void ComputeToken_ChangesWhenAnyCanonicalFieldChanges()
    {
        var op = new PlannedOperation("op-1", OperationKind.WriteFile, OperationRisk.Low, @"E:\Backup\bundle.wshift", "Desc", DataClassification.Portable, 10, false, "m1", "a1");
        var basePlan = new DryRunPlan(
            "p1",
            WinShiftOperationMode.Backup,
            _clock.UtcNow,
            false,
            10,
            [op],
            [],
            [],
            new Dictionary<string, string> { ["mode"] = "CombinedSnapshotAndClone" },
            null,
            string.Empty);

        var baseToken = _sut.ComputeToken(basePlan).Value;

        Assert.NotEqual(baseToken, _sut.ComputeToken(basePlan with { Mode = WinShiftOperationMode.Resale }).Value);
        Assert.NotEqual(baseToken, _sut.ComputeToken(basePlan with { DeterministicParameters = new Dictionary<string, string> { ["mode"] = "FullSnapshot" } }).Value);
        Assert.NotEqual(baseToken, _sut.ComputeToken(basePlan with { Operations = [op with { Target = @"D:\Backup\bundle.wshift" }] }).Value);
        Assert.NotEqual(baseToken, _sut.ComputeToken(basePlan with { Operations = [op with { Risk = OperationRisk.Destructive }] }).Value);
        Assert.NotEqual(baseToken, _sut.ComputeToken(basePlan with { Operations = [op with { RequiresElevation = true }] }).Value);
        Assert.NotEqual(baseToken, _sut.ComputeToken(basePlan with { Operations = [op with { EstimatedBytes = 11 }] }).Value);
        Assert.NotEqual(baseToken, _sut.ComputeToken(basePlan with { Operations = [op with { Classification = DataClassification.Personal }] }).Value);
        Assert.NotEqual(baseToken, _sut.ComputeToken(basePlan with { Operations = [op with { AppId = "a2" }] }).Value);
    }

    [Fact]
    public void ValidateToken_RejectsNullEmptyWrongLengthNonHexAndMismatchedTokens()
    {
        var plan = new DryRunPlan("p1", WinShiftOperationMode.Backup, _clock.UtcNow, false, 0, [], [], [], new Dictionary<string, string>(), null, string.Empty);
        var valid = _sut.ComputeToken(plan).Value;

        Assert.True(_sut.ValidateToken(plan, valid));
        Assert.False(_sut.ValidateToken(plan, null));
        Assert.False(_sut.ValidateToken(plan, string.Empty));
        Assert.False(_sut.ValidateToken(plan, valid[..63]));
        Assert.False(_sut.ValidateToken(plan, valid + "0"));
        Assert.False(_sut.ValidateToken(plan, new string('g', 64)));

        var flipped = (valid[0] == 'a' ? 'b' : 'a') + valid[1..];
        Assert.False(_sut.ValidateToken(plan, flipped));
    }

    [Fact]
    public void CanonicalizeJson_NormalizesNegativeZeroAndSortsKeysAndRejectsNaNInfinity()
    {
        var negZero = new JsonObject
        {
            ["b"] = JsonValue.Create(-0.0d),
            ["a"] = JsonValue.Create(new DateTimeOffset(2026, 12, 25, 14, 0, 0, TimeSpan.FromHours(2)))
        };
        var posZero = new JsonObject
        {
            ["a"] = JsonValue.Create(new DateTimeOffset(2026, 12, 25, 12, 0, 0, TimeSpan.Zero)),
            ["b"] = JsonValue.Create(0.0d)
        };

        var bytesNeg = ConfirmationTokenService.CanonicalizeJson(negZero);
        var bytesPos = ConfirmationTokenService.CanonicalizeJson(posZero);
        Assert.Equal(Encoding.UTF8.GetString(bytesPos), Encoding.UTF8.GetString(bytesNeg));

        var nanNode = new JsonObject { ["x"] = JsonValue.Create(double.NaN) };
        var infNode = new JsonObject { ["x"] = JsonValue.Create(double.PositiveInfinity) };
        var floatNan = new JsonObject { ["x"] = JsonValue.Create(float.NaN) };
        var floatInf = new JsonObject { ["x"] = JsonValue.Create(float.NegativeInfinity) };
        Assert.Throws<ArgumentException>(() => ConfirmationTokenService.CanonicalizeJson(nanNode));
        Assert.Throws<ArgumentException>(() => ConfirmationTokenService.CanonicalizeJson(infNode));
        Assert.Throws<ArgumentException>(() => ConfirmationTokenService.CanonicalizeJson(floatNan));
        Assert.Throws<ArgumentException>(() => ConfirmationTokenService.CanonicalizeJson(floatInf));
    }

    [Fact]
    public void CanonicalizeJson_CoversAllPrimitiveTypesNestedArraysAndParsedJsonElements()
    {
        var complex = new JsonObject
        {
            ["zBool"] = JsonValue.Create(true),
            ["yNull"] = null,
            ["xInt"] = JsonValue.Create(42),
            ["wUInt"] = JsonValue.Create(42u),
            ["vLong"] = JsonValue.Create(100L),
            ["uULong"] = JsonValue.Create(200UL),
            ["tDec"] = JsonValue.Create(-0.0m),
            ["sFloat"] = JsonValue.Create(-0.0f),
            ["rDate"] = JsonValue.Create(new DateTime(2026, 12, 25, 12, 0, 0, DateTimeKind.Unspecified)),
            ["qArr"] = new JsonArray { JsonValue.Create(1), JsonValue.Create("two") },
            ["pParsed"] = JsonNode.Parse("""{"b":false,"a":true,"c":null,"d":[1,2.5],"e":{"y":1,"x":2}}""")
        };

        var json = Encoding.UTF8.GetString(ConfirmationTokenService.CanonicalizeJson(complex));
        Assert.Contains("\"pParsed\":{\"a\":true,\"b\":false,\"c\":null,\"d\":[1,2.5],\"e\":{\"x\":2,\"y\":1}}", json, StringComparison.Ordinal);
        Assert.Contains("\"tDec\":0", json, StringComparison.Ordinal);
        Assert.Contains("\"sFloat\":0", json, StringComparison.Ordinal);

        // Undefined mode throws ArgumentOutOfRangeException
        var badPlan = new DryRunPlan("p1", (WinShiftOperationMode)999, _clock.UtcNow, false, 0, [], [], [], new Dictionary<string, string>(), null, string.Empty);
        Assert.Throws<ArgumentOutOfRangeException>(() => _sut.ComputeToken(badPlan));
    }

    [Fact]
    public void CanonicalizeJson_WrappedJsonElementValues_CanonicalizedDeterministically()
    {
        using var numDoc = System.Text.Json.JsonDocument.Parse("3.25");
        using var strDoc = System.Text.Json.JsonDocument.Parse("\"hi\"");
        var wrapped = new JsonObject
        {
            ["num"] = JsonValue.Create(numDoc.RootElement.Clone()),
            ["str"] = JsonValue.Create(strDoc.RootElement.Clone()),
            ["utcDate"] = JsonValue.Create(new DateTime(2026, 12, 25, 12, 0, 0, DateTimeKind.Utc))
        };

        var json = Encoding.UTF8.GetString(ConfirmationTokenService.CanonicalizeJson(wrapped));
        Assert.Contains("\"num\":3.25,\"str\":\"hi\",\"utcDate\":\"2026-12-25T12:00:00.0000000Z\"", json, StringComparison.Ordinal);

        // Unsupported custom object inside JsonValue throws ArgumentException
        var unsupported = new JsonObject { ["bad"] = JsonValue.Create(Guid.Empty) };
        Assert.Throws<ArgumentException>(() => ConfirmationTokenService.CanonicalizeJson(unsupported));
    }
}
