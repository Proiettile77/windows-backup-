using System.Text;
using System.Text.Json;
using Json.Schema;
using YamlDotNet.Serialization;

namespace WinShift.E2E.Tests.Harness;

/// <summary>
/// Opaque-box inspector for repository deliverables (schemas, manifests, documentation,
/// build metadata, GitHub Actions workflows, and WinGet packaging manifests).
/// </summary>
public static class RepoArtifactInspector
{
    public static readonly string[] RequiredProductionManifestFiles =
    [
        "windows-tweaks.yaml",
        "windhawk.yaml",
        "antigravity.yaml",
        "browsers.yaml",
        "gaming-comms.yaml",
        "dev-tools.yaml"
    ];

    public static string ResolveRepoRoot()
    {
        var current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current is not null)
        {
            if (File.Exists(Path.Combine(current.FullName, "WinShift.sln")))
            {
                return current.FullName;
            }

            current = current.Parent;
        }

        Assert.Fail($"Unable to locate repository root containing 'WinShift.sln' from '{AppContext.BaseDirectory}'.");
        throw new InvalidOperationException("Unreachable after Assert.Fail.");
    }

    public static string GetRepoPath(params string[] relativeSegments)
    {
        ArgumentNullException.ThrowIfNull(relativeSegments);
        var parts = new string[relativeSegments.Length + 1];
        parts[0] = ResolveRepoRoot();
        for (var i = 0; i < relativeSegments.Length; i++)
        {
            parts[i + 1] = relativeSegments[i];
        }

        return Path.Combine(parts);
    }

    public static string RequireRepoFile(params string[] relativeSegments)
    {
        var fullPath = GetRepoPath(relativeSegments);
        Assert.True(
            File.Exists(fullPath),
            $"Expected required repository file '{Path.Combine(relativeSegments)}' (resolved: '{fullPath}') to exist.");
        return fullPath;
    }

    public static string ReadRepoFile(params string[] relativeSegments)
    {
        var fullPath = RequireRepoFile(relativeSegments);
        return File.ReadAllText(fullPath, Encoding.UTF8);
    }

    public static JsonSchema LoadCompiledManifestSchema()
    {
        var schemaText = ReadRepoFile("schemas", "manifest.schema.json");
        var options = new BuildOptions
        {
            Dialect = Dialect.Draft202012,
            SchemaRegistry = new SchemaRegistry()
        };

        return JsonSchema.FromText(schemaText, options);
    }

    public static EvaluationResults ValidateSchemaAgainstMetaSchema()
    {
        var schemaText = ReadRepoFile("schemas", "manifest.schema.json");
        using var doc = JsonDocument.Parse(schemaText);
        return MetaSchemas.Draft202012.Evaluate(
            doc.RootElement,
            new EvaluationOptions { OutputFormat = OutputFormat.List });
    }

    public static EvaluationResults ValidateYamlManifestText(string yamlText)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(yamlText);

        var deserializer = new DeserializerBuilder()
            .WithAttemptingUnquotedStringTypeDeserialization()
            .Build();
        var jsonSerializer = new SerializerBuilder()
            .JsonCompatible()
            .Build();

        object? parsed = null;
        try
        {
            parsed = deserializer.Deserialize(yamlText);
        }
        catch (YamlDotNet.Core.YamlException ex)
        {
            Assert.Fail($"Manifest YAML syntax error: {ex.Message}");
        }

        Assert.NotNull(parsed);

        var jsonText = jsonSerializer.Serialize(parsed);
        using var doc = JsonDocument.Parse(jsonText);

        var schema = LoadCompiledManifestSchema();
        return schema.Evaluate(
            doc.RootElement,
            new EvaluationOptions
            {
                OutputFormat = OutputFormat.List,
                RequireFormatValidation = true
            });
    }

    public static EvaluationResults ValidateYamlManifestFile(string fullOrRepoRelativePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fullOrRepoRelativePath);
        var path = Path.IsPathRooted(fullOrRepoRelativePath)
            ? fullOrRepoRelativePath
            : GetRepoPath(fullOrRepoRelativePath);

        Assert.True(File.Exists(path), $"Expected YAML manifest file at '{path}'.");
        var yamlText = File.ReadAllText(path, Encoding.UTF8);
        return ValidateYamlManifestText(yamlText);
    }

    public static object ParseYamlObject(string yamlText)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(yamlText);
        var deserializer = new DeserializerBuilder()
            .WithAttemptingUnquotedStringTypeDeserialization()
            .Build();

        object? parsed = null;
        try
        {
            parsed = deserializer.Deserialize(yamlText);
        }
        catch (YamlDotNet.Core.YamlException ex)
        {
            Assert.Fail($"Invalid YAML document: {ex.Message}");
        }

        Assert.NotNull(parsed);
        return parsed;
    }

    public static string FormatEvaluationErrors(EvaluationResults results)
    {
        ArgumentNullException.ThrowIfNull(results);
        var sb = new StringBuilder();
        CollectErrors(results, sb);
        return sb.Length > 0 ? sb.ToString() : "Schema evaluation failed with unspecified error.";
    }

    private static void CollectErrors(EvaluationResults node, StringBuilder sb)
    {
        if (node.Errors is not null)
        {
            foreach (var kvp in node.Errors)
            {
                sb.Append(node.InstanceLocation)
                    .Append(" [")
                    .Append(kvp.Key)
                    .Append("]: ")
                    .AppendLine(kvp.Value);
            }
        }

        if (node.Details is not null)
        {
            foreach (var child in node.Details)
            {
                CollectErrors(child, sb);
            }
        }
    }
}
