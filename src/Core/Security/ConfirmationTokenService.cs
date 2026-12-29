using System.Globalization;
using System.Security.Cryptography;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;

namespace WinShift.Core.Security;

/// <summary>
/// Computes and validates deterministic SHA-256 plan-bound confirmation tokens using
/// canonical JSON serialization and branchless constant-time comparison.
/// </summary>
public sealed class ConfirmationTokenService : IConfirmationTokenService
{
    private const int CanonicalSchemaVersion = 1;

    private static readonly JsonWriterOptions CanonicalWriterOptions = new()
    {
        Indented = false,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    private readonly IClock _clock;

    public ConfirmationTokenService(IClock clock)
    {
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
    }

    public ConfirmationToken ComputeToken(DryRunPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        var canonicalBytes = BuildCanonicalPayloadBytes(plan);
        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(canonicalBytes, digest);
        var hex = SecurityUtilities.ToLowerHex(digest);
        return new ConfirmationToken(hex, hex, _clock.UtcNow);
    }

    public bool ValidateToken(DryRunPlan plan, string? providedToken)
    {
        ArgumentNullException.ThrowIfNull(plan);
        if (string.IsNullOrEmpty(providedToken) || providedToken.Length != 64)
        {
            return false;
        }

        var canonicalBytes = BuildCanonicalPayloadBytes(plan);
        Span<byte> expectedBytes = stackalloc byte[32];
        SHA256.HashData(canonicalBytes, expectedBytes);

        Span<byte> providedBytes = stackalloc byte[32];
        var validHex = SecurityUtilities.TryDecodeHexConstantTime(providedToken, providedBytes);
        var equal = CryptographicOperations.FixedTimeEquals(expectedBytes, providedBytes);
        return validHex & equal;
    }

    internal static byte[] CanonicalizeJson(JsonNode node)
    {
        ArgumentNullException.ThrowIfNull(node);
        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms, CanonicalWriterOptions))
        {
            WriteCanonicalNode(writer, node);
        }

        return ms.ToArray();
    }

    private static byte[] BuildCanonicalPayloadBytes(DryRunPlan plan)
    {
        if (!Enum.IsDefined(plan.Mode))
        {
            throw new ArgumentOutOfRangeException(nameof(plan), plan.Mode, "Unknown operation mode in DryRunPlan.");
        }

        var paramsObj = new JsonObject();
        if (plan.DeterministicParameters is not null)
        {
            foreach (var kv in plan.DeterministicParameters.OrderBy(static p => p.Key, StringComparer.Ordinal))
            {
                paramsObj[kv.Key] = kv.Value;
            }
        }

        var sortedOps = (plan.Operations ?? [])
            .OrderBy(static o => o.Id, StringComparer.Ordinal)
            .ThenBy(static o => o.Kind.ToString(), StringComparer.Ordinal)
            .ThenBy(static o => o.Risk.ToString(), StringComparer.Ordinal)
            .ThenBy(static o => o.Target, StringComparer.Ordinal)
            .ThenBy(static o => o.Description, StringComparer.Ordinal)
            .ThenBy(static o => o.Classification?.ToString() ?? string.Empty, StringComparer.Ordinal)
            .ThenBy(static o => o.EstimatedBytes)
            .ThenBy(static o => o.RequiresElevation)
            .ThenBy(static o => o.ManifestId ?? string.Empty, StringComparer.Ordinal)
            .ThenBy(static o => o.AppId ?? string.Empty, StringComparer.Ordinal);

        var opsArray = new JsonArray();
        foreach (var op in sortedOps)
        {
            opsArray.Add(new JsonObject
            {
                ["appId"] = op.AppId,
                ["classification"] = op.Classification?.ToString(),
                ["description"] = op.Description,
                ["estimatedBytes"] = op.EstimatedBytes,
                ["id"] = op.Id,
                ["kind"] = op.Kind.ToString(),
                ["manifestId"] = op.ManifestId,
                ["requiresElevation"] = op.RequiresElevation,
                ["risk"] = op.Risk.ToString(),
                ["target"] = op.Target
            });
        }

        var root = new JsonObject
        {
            ["deterministicParameters"] = paramsObj,
            ["mode"] = plan.Mode.ToString(),
            ["operations"] = opsArray,
            ["schemaVersion"] = CanonicalSchemaVersion
        };

        return CanonicalizeJson(root);
    }

    private static void WriteCanonicalNode(Utf8JsonWriter writer, JsonNode? node)
    {
        switch (node)
        {
            case null:
                writer.WriteNullValue();
                break;

            case JsonObject obj:
                writer.WriteStartObject();
                foreach (var kv in obj.OrderBy(static p => p.Key, StringComparer.Ordinal))
                {
                    writer.WritePropertyName(kv.Key);
                    WriteCanonicalNode(writer, kv.Value);
                }

                writer.WriteEndObject();
                break;

            case JsonArray arr:
                writer.WriteStartArray();
                foreach (var item in arr)
                {
                    WriteCanonicalNode(writer, item);
                }

                writer.WriteEndArray();
                break;

            case JsonValue val:
                WriteCanonicalValue(writer, val);
                break;
        }
    }

    private static void WriteCanonicalValue(Utf8JsonWriter writer, JsonValue value)
    {
        if (value.TryGetValue<bool>(out var b))
        {
            writer.WriteBooleanValue(b);
            return;
        }

        if (value.TryGetValue<string>(out var s))
        {
            writer.WriteStringValue(s);
            return;
        }

        if (value.TryGetValue<DateTimeOffset>(out var dto))
        {
            writer.WriteStringValue(dto.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            return;
        }

        if (value.TryGetValue<DateTime>(out var dt))
        {
            var utc = dt.Kind == DateTimeKind.Unspecified
                ? DateTime.SpecifyKind(dt, DateTimeKind.Utc)
                : dt.ToUniversalTime();
            writer.WriteStringValue(utc.ToString("O", CultureInfo.InvariantCulture));
            return;
        }

        if (value.TryGetValue<long>(out var l))
        {
            writer.WriteNumberValue(l);
            return;
        }

        if (value.TryGetValue<ulong>(out var ul))
        {
            writer.WriteNumberValue(ul);
            return;
        }

        if (value.TryGetValue<int>(out var i))
        {
            writer.WriteNumberValue(i);
            return;
        }

        if (value.TryGetValue<uint>(out var ui))
        {
            writer.WriteNumberValue(ui);
            return;
        }

        if (value.TryGetValue<decimal>(out var dec))
        {
            writer.WriteNumberValue(dec == 0m ? 0m : dec);
            return;
        }

        if (value.TryGetValue<double>(out var dbl))
        {
            if (double.IsNaN(dbl) || double.IsInfinity(dbl))
            {
                throw new ArgumentException("Canonical JSON does not permit NaN or Infinity floating-point numbers.");
            }

            writer.WriteNumberValue(dbl == 0.0 ? 0.0 : dbl);
            return;
        }

        if (value.TryGetValue<float>(out var flt))
        {
            if (float.IsNaN(flt) || float.IsInfinity(flt))
            {
                throw new ArgumentException("Canonical JSON does not permit NaN or Infinity floating-point numbers.");
            }

            writer.WriteNumberValue(flt == 0.0f ? 0.0f : flt);
            return;
        }

        throw new ArgumentException($"Unsupported canonical JSON value type '{value.GetType().Name}'.");
    }
}
