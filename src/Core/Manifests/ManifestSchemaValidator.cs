using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Json.Schema;
using WinShift.Core.Abstractions.Models;
using YamlDotNet.Core;
using YamlDotNet.RepresentationModel;

namespace WinShift.Core.Manifests;

/// <summary>
/// Strict Draft 2020-12 JSON Schema + YAML 1.2 Core Schema + semantic validator and mapper for WinShift manifests.
/// </summary>
public sealed partial class ManifestSchemaValidator
{
    public const int MaxYamlDepth = 64;
    public const int MaxYamlVisitedNodes = 20_000;

    private static readonly EvaluationOptions SchemaEvaluationOptions = new()
    {
        OutputFormat = OutputFormat.List,
        RequireFormatValidation = true
    };

    private static readonly JsonDocumentOptions StrictJsonDocumentOptions = new()
    {
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow,
        MaxDepth = MaxYamlDepth
    };

    private static readonly JsonReaderOptions StrictJsonReaderOptions = new()
    {
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow,
        MaxDepth = MaxYamlDepth
    };

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<(string Path, DateTime LastWriteUtc), JsonSchema> CompiledSchemaCache = new();
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<(string SchemaKey, bool IsYaml, string SourceFile, string Content), ManifestDefinition> ValidatedManifestCache = new();
    private const int MaxValidatedManifestCacheEntries = 128;

    private readonly JsonSchema _compiledSchema;
    private readonly string _schemaCacheKey;

    public ManifestSchemaValidator()
        : this(ResolveDefaultSchemaPath())
    {
    }

    public ManifestSchemaValidator(string schemaFilePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(schemaFilePath);
        if (!File.Exists(schemaFilePath))
        {
            throw new FileNotFoundException($"Manifest schema file not found: '{schemaFilePath}'.", schemaFilePath);
        }

        var fullPath = Path.GetFullPath(schemaFilePath);
        var lastWriteUtc = File.GetLastWriteTimeUtc(fullPath);
        _schemaCacheKey = $"{fullPath}|{lastWriteUtc.Ticks}";
        _compiledSchema = CompiledSchemaCache.GetOrAdd(
            (fullPath, lastWriteUtc),
            static key => CompileSchema(File.ReadAllText(key.Path)));
    }

    private ManifestSchemaValidator(JsonSchema compiledSchema, string schemaCacheKey)
    {
        _compiledSchema = compiledSchema;
        _schemaCacheKey = schemaCacheKey;
    }

    public static ManifestSchemaValidator FromSchemaText(string schemaText)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(schemaText);
        return new ManifestSchemaValidator(CompileSchema(schemaText), $"inline:{Guid.NewGuid():N}");
    }

    public ManifestValidationResult Validate(string content, bool isYaml = true, string? sourceFile = null)
    {
        ArgumentNullException.ThrowIfNull(content);

        var cacheKey = (_schemaCacheKey, isYaml, sourceFile ?? string.Empty, content);
        if (ValidatedManifestCache.TryGetValue(cacheKey, out var cachedManifest))
        {
            return new ManifestValidationResult(true, [], cachedManifest);
        }

        JsonDocument? document = null;
        try
        {
            var parseErrors = isYaml
                ? TryParseYamlToJsonDocument(content, sourceFile, out document)
                : TryParseJsonDocument(content, sourceFile, out document);

            if (parseErrors.Count > 0 || document is null)
            {
                return new ManifestValidationResult(false, parseErrors);
            }

            var evaluation = _compiledSchema.Evaluate(document.RootElement, SchemaEvaluationOptions);
            if (!evaluation.IsValid)
            {
                var schemaErrors = ExtractSchemaErrors(evaluation, sourceFile);
                return new ManifestValidationResult(false, schemaErrors);
            }

            var manifest = MapManifest(document.RootElement, sourceFile);
            var semanticErrors = ValidateSemantics(manifest, sourceFile);
            if (semanticErrors.Count > 0)
            {
                return new ManifestValidationResult(false, semanticErrors);
            }

            if (ValidatedManifestCache.Count >= MaxValidatedManifestCacheEntries)
            {
                ValidatedManifestCache.Clear();
            }

            ValidatedManifestCache[cacheKey] = manifest;
            return new ManifestValidationResult(true, [], manifest);
        }
        finally
        {
            document?.Dispose();
        }
    }

    public Task<ManifestValidationResult> ValidateAsync(
        string content,
        bool isYaml = true,
        string? sourceFile = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(Validate(content, isYaml, sourceFile));
    }

    private static JsonSchema CompileSchema(string schemaText)
    {
        var buildOptions = new BuildOptions
        {
            Dialect = Dialect.Draft202012,
            SchemaRegistry = new SchemaRegistry()
        };

        return JsonSchema.FromText(schemaText, buildOptions);
    }

    private static string ResolveDefaultSchemaPath()
    {
        var localCopy = Path.Combine(AppContext.BaseDirectory, "schemas", "manifest.schema.json");
        if (File.Exists(localCopy))
        {
            return localCopy;
        }

        var fromBase = WalkUpForSchema(AppContext.BaseDirectory);
        if (fromBase is not null)
        {
            return fromBase;
        }

        var fromCwd = WalkUpForSchema(Directory.GetCurrentDirectory());
        if (fromCwd is not null)
        {
            return fromCwd;
        }

        throw new FileNotFoundException(
            "Could not locate 'schemas/manifest.schema.json' from AppContext.BaseDirectory or current working directory.");
    }

    private static string? WalkUpForSchema(string startDirectory)
    {
        if (string.IsNullOrWhiteSpace(startDirectory))
        {
            return null;
        }

        var current = new DirectoryInfo(startDirectory);
        while (current is not null)
        {
            var candidate = Path.Combine(current.FullName, "schemas", "manifest.schema.json");
            if (File.Exists(candidate))
            {
                return candidate;
            }

            current = current.Parent;
        }

        return null;
    }

    private static List<ManifestValidationError> TryParseYamlToJsonDocument(
        string content,
        string? sourceFile,
        out JsonDocument? document)
    {
        document = null;
        var errors = new List<ManifestValidationError>();

        if (string.IsNullOrWhiteSpace(content))
        {
            errors.Add(new ManifestValidationError("/", string.Empty, "yaml-empty", "Manifest YAML content is empty.", sourceFile));
            return errors;
        }

        var yamlStream = new YamlStream();
        try
        {
            using var reader = new StringReader(content);
            yamlStream.Load(new Parser(reader));
        }
        catch (YamlException ex)
        {
            var isDuplicateKey = ex.Message.Contains("Duplicate key", StringComparison.OrdinalIgnoreCase);
            errors.Add(new ManifestValidationError(
                "/",
                string.Empty,
                isDuplicateKey ? "yaml-duplicate-key" : "yaml-syntax",
                isDuplicateKey
                    ? $"Duplicate YAML mapping key at line {ex.Start.Line}, column {ex.Start.Column}: {ex.Message}"
                    : $"YAML syntax error at line {ex.Start.Line}, column {ex.Start.Column}: {ex.Message}",
                sourceFile));
            return errors;
        }

        if (yamlStream.Documents.Count == 0 || yamlStream.Documents[0].RootNode is null)
        {
            errors.Add(new ManifestValidationError("/", string.Empty, "yaml-empty", "Manifest YAML contains no document.", sourceFile));
            return errors;
        }

        if (yamlStream.Documents.Count > 1)
        {
            errors.Add(new ManifestValidationError(
                "/",
                string.Empty,
                "yaml-multidoc",
                $"Manifest YAML must contain exactly one document, but found {yamlStream.Documents.Count}.",
                sourceFile));
            return errors;
        }

        var context = new YamlWalkContext(sourceFile, errors);
        var rootNode = ConvertYamlNode(yamlStream.Documents[0].RootNode, string.Empty, 0, context);
        if (errors.Count > 0)
        {
            return errors;
        }

        var jsonText = rootNode?.ToJsonString() ?? "null";
        try
        {
            document = JsonDocument.Parse(jsonText, StrictJsonDocumentOptions);
        }
        catch (JsonException ex)
        {
            errors.Add(new ManifestValidationError("/", string.Empty, "yaml-json-convert", $"Failed to convert YAML AST to JSON: {ex.Message}", sourceFile));
        }

        return errors;
    }

    private static JsonNode? ConvertYamlNode(YamlNode node, string pointer, int depth, YamlWalkContext context)
    {
        if (context.Errors.Count > 0 && context.AbortWalk)
        {
            return null;
        }

        var displayPointer = pointer.Length == 0 ? "/" : pointer;

        if (depth > MaxYamlDepth)
        {
            context.Errors.Add(new ManifestValidationError(
                displayPointer,
                string.Empty,
                "yaml-depth",
                $"YAML nesting depth exceeded maximum allowed limit of {MaxYamlDepth}.",
                context.SourceFile));
            context.AbortWalk = true;
            return null;
        }

        if (++context.VisitedNodes > MaxYamlVisitedNodes)
        {
            context.Errors.Add(new ManifestValidationError(
                displayPointer,
                string.Empty,
                "yaml-node-limit",
                $"YAML node count exceeded maximum allowed limit of {MaxYamlVisitedNodes} (possible alias expansion DoS).",
                context.SourceFile));
            context.AbortWalk = true;
            return null;
        }

        if (!context.ActiveAncestors.Add(node))
        {
            context.Errors.Add(new ManifestValidationError(
                displayPointer,
                string.Empty,
                "yaml-cycle",
                "Cyclic YAML anchor/alias reference detected.",
                context.SourceFile));
            context.AbortWalk = true;
            return null;
        }

        try
        {
            return node switch
            {
                YamlMappingNode mapping => ConvertYamlMapping(mapping, pointer, depth, context),
                YamlSequenceNode sequence => ConvertYamlSequence(sequence, pointer, depth, context),
                YamlScalarNode scalar => ConvertYamlScalar(scalar, displayPointer, context),
                _ => AddUnsupportedNodeError(displayPointer, node.GetType().Name, context)
            };
        }
        finally
        {
            context.ActiveAncestors.Remove(node);
        }
    }

    private static JsonObject ConvertYamlMapping(YamlMappingNode mapping, string pointer, int depth, YamlWalkContext context)
    {
        if (!mapping.Tag.IsEmpty && mapping.Tag.Value is not ("tag:yaml.org,2002:map" or "!!map"))
        {
            var displayPointer = pointer.Length == 0 ? "/" : pointer;
            context.Errors.Add(new ManifestValidationError(
                displayPointer,
                string.Empty,
                "yaml-tag",
                $"Unsupported YAML tag '{mapping.Tag.Value}' on mapping node.",
                context.SourceFile));
            return new JsonObject();
        }

        var obj = new JsonObject();
        var seenKeys = new HashSet<string>(StringComparer.Ordinal);

        foreach (var entry in mapping.Children)
        {
            if (context.AbortWalk)
            {
                break;
            }

            if (entry.Key is not YamlScalarNode keyScalar || keyScalar.Value is null)
            {
                var keyPointer = pointer.Length == 0 ? "/" : pointer;
                context.Errors.Add(new ManifestValidationError(
                    keyPointer,
                    string.Empty,
                    "yaml-key",
                    "YAML mapping keys must be non-null scalar strings.",
                    context.SourceFile));
                continue;
            }

            var key = keyScalar.Value;
            var childPointer = $"{pointer}/{EscapeJsonPointer(key)}";

            if (!seenKeys.Add(key))
            {
                context.Errors.Add(new ManifestValidationError(
                    childPointer,
                    string.Empty,
                    "yaml-duplicate-key",
                    $"Duplicate YAML mapping key '{key}'.",
                    context.SourceFile));
                continue;
            }

            obj[key] = ConvertYamlNode(entry.Value, childPointer, depth + 1, context);
        }

        return obj;
    }

    private static JsonArray ConvertYamlSequence(YamlSequenceNode sequence, string pointer, int depth, YamlWalkContext context)
    {
        if (!sequence.Tag.IsEmpty && sequence.Tag.Value is not ("tag:yaml.org,2002:seq" or "!!seq"))
        {
            var displayPointer = pointer.Length == 0 ? "/" : pointer;
            context.Errors.Add(new ManifestValidationError(
                displayPointer,
                string.Empty,
                "yaml-tag",
                $"Unsupported YAML tag '{sequence.Tag.Value}' on sequence node.",
                context.SourceFile));
            return new JsonArray();
        }

        var array = new JsonArray();
        for (var i = 0; i < sequence.Children.Count; i++)
        {
            if (context.AbortWalk)
            {
                break;
            }

            var childPointer = $"{pointer}/{i}";
            array.Add(ConvertYamlNode(sequence.Children[i], childPointer, depth + 1, context));
        }

        return array;
    }

    private static JsonNode? ConvertYamlScalar(YamlScalarNode scalar, string displayPointer, YamlWalkContext context)
    {
        var raw = scalar.Value ?? string.Empty;

        if (!scalar.Tag.IsEmpty)
        {
            var tag = scalar.Tag.Value;
            if (tag is "tag:yaml.org,2002:str" or "!!str")
            {
                return JsonValue.Create(raw);
            }

            if (tag is "tag:yaml.org,2002:null" or "!!null")
            {
                return null;
            }

            if (tag is "tag:yaml.org,2002:bool" or "!!bool")
            {
                return TryParseCoreBool(raw, out var explicitBool)
                    ? JsonValue.Create(explicitBool)
                    : AddScalarError(displayPointer, "yaml-tag", $"Invalid !!bool scalar value '{raw}'.", context);
            }

            if (tag is "tag:yaml.org,2002:int" or "!!int")
            {
                return TryParseCoreInt(raw, out var explicitInt)
                    ? JsonValue.Create(explicitInt)
                    : AddScalarError(displayPointer, "yaml-tag", $"Invalid !!int scalar value '{raw}'.", context);
            }

            if (tag is "tag:yaml.org,2002:float" or "!!float")
            {
                return TryParseCoreFloat(raw, out var explicitFloat, out var isNonFinite)
                    ? JsonValue.Create(explicitFloat)
                    : AddScalarError(
                        displayPointer,
                        isNonFinite ? "yaml-number" : "yaml-tag",
                        $"Invalid or non-finite !!float scalar value '{raw}'.",
                        context);
            }

            return AddScalarError(displayPointer, "yaml-tag", $"Unsupported YAML tag '{tag}'.", context);
        }

        // Quoted and block scalars are ALWAYS strings under YAML 1.2 Core Schema.
        if (scalar.Style is ScalarStyle.SingleQuoted or ScalarStyle.DoubleQuoted or ScalarStyle.Literal or ScalarStyle.Folded)
        {
            return JsonValue.Create(raw);
        }

        // Plain scalars: strict YAML 1.2 Core Schema (no YAML 1.1 yes/no/on/off booleans).
        if (raw is "" or "~" or "null" or "Null" or "NULL")
        {
            return null;
        }

        if (TryParseCoreBool(raw, out var boolVal))
        {
            return JsonValue.Create(boolVal);
        }

        if (IsNonFiniteYamlFloat(raw))
        {
            return AddScalarError(displayPointer, "yaml-number", $"Non-finite YAML float literal '{raw}' is not allowed in JSON Schema manifests.", context);
        }

        if (TryParseCoreInt(raw, out var intVal))
        {
            return JsonValue.Create(intVal);
        }

        if (TryParseCoreFloat(raw, out var doubleVal, out var overflowNonFinite))
        {
            return JsonValue.Create(doubleVal);
        }

        if (overflowNonFinite)
        {
            return AddScalarError(displayPointer, "yaml-number", $"Floating-point scalar '{raw}' overflows finite IEEE-754 double range.", context);
        }

        return JsonValue.Create(raw);
    }

    private static bool TryParseCoreBool(string raw, out bool value)
    {
        switch (raw)
        {
            case "true":
            case "True":
            case "TRUE":
                value = true;
                return true;
            case "false":
            case "False":
            case "FALSE":
                value = false;
                return true;
            default:
                value = false;
                return false;
        }
    }

    private static bool IsNonFiniteYamlFloat(string raw)
    {
        return raw is ".inf" or ".Inf" or ".INF"
            or "+.inf" or "+.Inf" or "+.INF"
            or "-.inf" or "-.Inf" or "-.INF"
            or ".nan" or ".NaN" or ".NAN";
    }

    private static bool TryParseCoreInt(string raw, out long value)
    {
        if (YamlDecimalIntRegex().IsMatch(raw))
        {
            return long.TryParse(raw, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out value);
        }

        if (YamlHexIntRegex().IsMatch(raw))
        {
            try
            {
                value = Convert.ToInt64(raw[2..], 16);
                return true;
            }
            catch (OverflowException)
            {
                value = 0;
                return false;
            }
        }

        if (YamlOctalIntRegex().IsMatch(raw))
        {
            try
            {
                value = Convert.ToInt64(raw[2..], 8);
                return true;
            }
            catch (OverflowException)
            {
                value = 0;
                return false;
            }
        }

        value = 0;
        return false;
    }

    private static bool TryParseCoreFloat(string raw, out double value, out bool isNonFinite)
    {
        isNonFinite = false;
        if (IsNonFiniteYamlFloat(raw))
        {
            isNonFinite = true;
            value = 0;
            return false;
        }

        if (!YamlFloatRegex().IsMatch(raw))
        {
            value = 0;
            return false;
        }

        if (double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out value))
        {
            if (double.IsFinite(value))
            {
                return true;
            }

            isNonFinite = true;
            return false;
        }

        value = 0;
        return false;
    }

    private static JsonNode? AddScalarError(string pointer, string keyword, string message, YamlWalkContext context)
    {
        context.Errors.Add(new ManifestValidationError(pointer, string.Empty, keyword, message, context.SourceFile));
        return null;
    }

    private static JsonNode? AddUnsupportedNodeError(string pointer, string nodeType, YamlWalkContext context)
    {
        context.Errors.Add(new ManifestValidationError(pointer, string.Empty, "yaml-node", $"Unsupported YAML node type '{nodeType}'.", context.SourceFile));
        return null;
    }

    private static List<ManifestValidationError> TryParseJsonDocument(
        string content,
        string? sourceFile,
        out JsonDocument? document)
    {
        document = null;
        var errors = new List<ManifestValidationError>();

        if (string.IsNullOrWhiteSpace(content))
        {
            errors.Add(new ManifestValidationError("/", string.Empty, "json-syntax", "Manifest JSON content is empty.", sourceFile));
            return errors;
        }

        var utf8Bytes = Encoding.UTF8.GetBytes(content);
        CheckJsonDuplicateKeys(utf8Bytes, sourceFile, errors);
        if (errors.Count > 0)
        {
            return errors;
        }

        try
        {
            document = JsonDocument.Parse(utf8Bytes, StrictJsonDocumentOptions);
        }
        catch (JsonException ex)
        {
            errors.Add(new ManifestValidationError("/", string.Empty, "json-syntax", $"Invalid JSON syntax: {ex.Message}", sourceFile));
        }

        return errors;
    }

    private static void CheckJsonDuplicateKeys(byte[] utf8Bytes, string? sourceFile, List<ManifestValidationError> errors)
    {
        var reader = new Utf8JsonReader(utf8Bytes, StrictJsonReaderOptions);
        var frames = new Stack<JsonContainerFrame>();
        string? pendingPropertyName = null;

        try
        {
            while (reader.Read())
            {
                switch (reader.TokenType)
                {
                    case JsonTokenType.StartObject:
                        if (frames.Count > 0 && frames.Peek().IsArray)
                        {
                            frames.Peek().ArrayIndex++;
                        }

                        frames.Push(new JsonContainerFrame(isArray: false, pendingPropertyName));
                        pendingPropertyName = null;
                        break;

                    case JsonTokenType.EndObject:
                        if (frames.Count > 0)
                        {
                            frames.Pop();
                        }

                        pendingPropertyName = null;
                        break;

                    case JsonTokenType.StartArray:
                        if (frames.Count > 0 && frames.Peek().IsArray)
                        {
                            frames.Peek().ArrayIndex++;
                        }

                        frames.Push(new JsonContainerFrame(isArray: true, pendingPropertyName));
                        pendingPropertyName = null;
                        break;

                    case JsonTokenType.EndArray:
                        if (frames.Count > 0)
                        {
                            frames.Pop();
                        }

                        pendingPropertyName = null;
                        break;

                    case JsonTokenType.PropertyName:
                        var propName = reader.GetString() ?? string.Empty;
                        pendingPropertyName = propName;
                        if (frames.Count > 0 && !frames.Peek().IsArray && !frames.Peek().SeenKeys!.Add(propName))
                        {
                            var pointer = BuildJsonPointer(frames, propName);
                            errors.Add(new ManifestValidationError(
                                pointer,
                                string.Empty,
                                "json-duplicate-key",
                                $"Duplicate JSON property '{propName}'.",
                                sourceFile));
                        }

                        break;

                    default:
                        if (frames.Count > 0 && frames.Peek().IsArray)
                        {
                            frames.Peek().ArrayIndex++;
                        }

                        pendingPropertyName = null;
                        break;
                }
            }
        }
        catch (JsonException ex)
        {
            errors.Add(new ManifestValidationError("/", string.Empty, "json-syntax", $"Invalid JSON syntax: {ex.Message}", sourceFile));
        }
    }

    private static string BuildJsonPointer(Stack<JsonContainerFrame> frames, string leafProperty)
    {
        var ordered = frames.Reverse().ToArray();
        var sb = new StringBuilder();
        for (var i = 0; i < ordered.Length; i++)
        {
            var frame = ordered[i];
            if (frame.NameFromParent is not null)
            {
                sb.Append('/');
                sb.Append(EscapeJsonPointer(frame.NameFromParent));
            }
            else if (i > 0 && ordered[i - 1].IsArray)
            {
                sb.Append('/');
                sb.Append(ordered[i - 1].ArrayIndex);
            }
        }

        sb.Append('/');
        sb.Append(EscapeJsonPointer(leafProperty));
        return sb.ToString();
    }

    private static List<ManifestValidationError> ExtractSchemaErrors(EvaluationResults evaluation, string? sourceFile)
    {
        var collected = new List<ManifestValidationError>();
        var dedup = new HashSet<(string InstanceLocation, string EvaluationPath, string Keyword, string Message)>();

        void AddError(string instanceLocation, string evaluationPath, string keyword, string message)
        {
            var loc = string.IsNullOrEmpty(instanceLocation) ? "/" : instanceLocation;
            if (dedup.Add((loc, evaluationPath, keyword, message)))
            {
                collected.Add(new ManifestValidationError(loc, evaluationPath, keyword, message, sourceFile));
            }
        }

        if (evaluation.Errors is { Count: > 0 })
        {
            var topLoc = evaluation.InstanceLocation.ToString();
            var topEval = evaluation.EvaluationPath.ToString();
            foreach (var kvp in evaluation.Errors)
            {
                AddError(topLoc, topEval, kvp.Key, kvp.Value);
            }
        }

        if (evaluation.Details is not null)
        {
            foreach (var detail in evaluation.Details)
            {
                if (detail.IsValid || detail.Errors is not { Count: > 0 })
                {
                    continue;
                }

                var loc = detail.InstanceLocation.ToString();
                var evalPath = detail.EvaluationPath.ToString();
                foreach (var kvp in detail.Errors)
                {
                    AddError(loc, evalPath, kvp.Key, kvp.Value);
                }
            }
        }

        if (collected.Count == 0)
        {
            collected.Add(new ManifestValidationError("/", string.Empty, "schema", "Manifest failed JSON Schema validation.", sourceFile));
        }

        return collected;
    }

    private static ManifestDefinition MapManifest(JsonElement root, string? sourceFile)
    {
        var schemaVersion = GetRequiredString(root, "schemaVersion");
        var id = GetRequiredString(root, "id");
        var name = GetRequiredString(root, "name");
        var description = GetRequiredString(root, "description");
        var category = ParseCategory(GetRequiredString(root, "category"));
        var detect = MapDetectRule(root.GetProperty("detect"));
        var classification = ParseClassification(GetRequiredString(root, "classification"));
        var paths = MapArray(root.GetProperty("paths"), MapPathRule);
        var registryKeys = MapArray(root.GetProperty("registryKeys"), MapRegistryRule);
        var backupRules = MapBackupRules(root.GetProperty("backupRules"));
        var migrateRules = MapMigrateRules(root.GetProperty("migrateRules"));
        var sanitizeRules = MapSanitizeRules(root.GetProperty("sanitizeRules"));

        IReadOnlyList<ManifestAppDefinition>? apps = root.TryGetProperty("apps", out var appsEl)
            ? MapArray(appsEl, MapAppDefinition)
            : null;
        IReadOnlyList<ManifestServiceRule>? services = root.TryGetProperty("services", out var servicesEl)
            ? MapArray(servicesEl, MapServiceRule)
            : null;
        ManifestPowerPlanRules? powerPlans = root.TryGetProperty("powerPlans", out var powerEl)
            ? MapPowerPlanRules(powerEl)
            : null;
        IReadOnlyList<ManifestScheduledTaskRule>? scheduledTasks = root.TryGetProperty("scheduledTasks", out var tasksEl)
            ? MapArray(tasksEl, MapScheduledTaskRule)
            : null;
        IReadOnlyList<ManifestStartupRule>? startupEntries = root.TryGetProperty("startupEntries", out var startupEl)
            ? MapArray(startupEl, MapStartupRule)
            : null;
        ManifestDefaultAssociationsRules? defaultAssociations = root.TryGetProperty("defaultAssociations", out var assocEl)
            ? MapDefaultAssociationsRules(assocEl)
            : null;
        ManifestAuditRules? auditRules = root.TryGetProperty("auditRules", out var auditEl)
            ? MapAuditRules(auditEl)
            : null;

        return new ManifestDefinition(
            schemaVersion: schemaVersion,
            id: id,
            name: name,
            description: description,
            category: category,
            detect: detect,
            classification: classification,
            paths: paths,
            registryKeys: registryKeys,
            backupRules: backupRules,
            migrateRules: migrateRules,
            sanitizeRules: sanitizeRules,
            apps: apps,
            services: services,
            powerPlans: powerPlans,
            scheduledTasks: scheduledTasks,
            startupEntries: startupEntries,
            defaultAssociations: defaultAssociations,
            auditRules: auditRules,
            sourceFilePath: sourceFile);
    }

    private static ManifestDetectRule MapDetectRule(JsonElement el)
    {
        return new ManifestDetectRule(
            alwaysPresent: GetOptionalBool(el, "alwaysPresent", defaultValue: false),
            paths: GetOptionalStringArray(el, "paths"),
            registryKeys: GetOptionalStringArray(el, "registryKeys"),
            wingetIds: GetOptionalStringArray(el, "wingetIds"),
            appxPackages: GetOptionalStringArray(el, "appxPackages"),
            services: GetOptionalStringArray(el, "services"));
    }

    private static ManifestPathRule MapPathRule(JsonElement el)
    {
        return new ManifestPathRule(
            id: GetRequiredString(el, "id"),
            path: GetRequiredString(el, "path"),
            kind: ParsePathKind(GetRequiredString(el, "kind")),
            appId: GetOptionalString(el, "appId"),
            description: GetOptionalString(el, "description"),
            classification: TryGetOptionalString(el, "classification", out var cls) ? ParseClassification(cls) : null,
            excludeGlobs: GetOptionalStringArray(el, "excludeGlobs"),
            optional: GetOptionalBool(el, "optional", defaultValue: true),
            containsSecretsRisk: GetOptionalBool(el, "containsSecretsRisk", defaultValue: false),
            personalPathSanitize: GetOptionalBool(el, "personalPathSanitize", defaultValue: false),
            backupAction: TryGetOptionalString(el, "backupAction", out var ba) ? ParseBackupAction(ba) : null,
            migrateAction: TryGetOptionalString(el, "migrateAction", out var ma) ? ParseMigrateAction(ma) : null,
            sanitizeAction: TryGetOptionalString(el, "sanitizeAction", out var sa) ? ParsePathSanitizeAction(sa) : null,
            dpapiGuidance: GetOptionalString(el, "dpapiGuidance"));
    }

    private static ManifestRegistryRule MapRegistryRule(JsonElement el)
    {
        return new ManifestRegistryRule(
            id: GetRequiredString(el, "id"),
            hive: ParseRegistryHive(GetRequiredString(el, "hive")),
            subKey: GetRequiredString(el, "subKey"),
            appId: GetOptionalString(el, "appId"),
            description: GetOptionalString(el, "description"),
            valueNames: GetOptionalStringArray(el, "valueNames"),
            excludeValuePatterns: GetOptionalStringArray(el, "excludeValuePatterns"),
            inheritToDefaultUser: GetOptionalBool(el, "inheritToDefaultUser", defaultValue: false),
            inheritTarget: TryGetOptionalString(el, "inheritTarget", out var it) ? ParseInheritTarget(it) : null,
            personalPathSanitize: GetOptionalBool(el, "personalPathSanitize", defaultValue: false),
            containsSecretsRisk: GetOptionalBool(el, "containsSecretsRisk", defaultValue: false),
            optional: GetOptionalBool(el, "optional", defaultValue: true),
            classification: TryGetOptionalString(el, "classification", out var cls) ? ParseClassification(cls) : null,
            backupAction: TryGetOptionalString(el, "backupAction", out var ba) ? ParseBackupAction(ba) : null,
            migrateAction: TryGetOptionalString(el, "migrateAction", out var ma) ? ParseMigrateAction(ma) : null,
            sanitizeAction: TryGetOptionalString(el, "sanitizeAction", out var sa) ? ParseRegistrySanitizeAction(sa) : null,
            dpapiGuidance: GetOptionalString(el, "dpapiGuidance"));
    }

    private static ManifestBackupRules MapBackupRules(JsonElement el)
    {
        return new ManifestBackupRules(
            includeInSnapshot: el.GetProperty("includeInSnapshot").GetBoolean(),
            includeInPersonalClone: el.GetProperty("includeInPersonalClone").GetBoolean(),
            encryptRequired: el.GetProperty("encryptRequired").GetBoolean(),
            excludeCaches: GetOptionalStringArray(el, "excludeCaches"));
    }

    private static ManifestMigrateRules MapMigrateRules(JsonElement el)
    {
        return new ManifestMigrateRules(
            autoRestore: el.GetProperty("autoRestore").GetBoolean(),
            wingetId: GetOptionalString(el, "wingetId"),
            dpapiGuidance: GetOptionalString(el, "dpapiGuidance"),
            crossMachineWarnings: GetOptionalStringArray(el, "crossMachineWarnings"));
    }

    private static ManifestSanitizeRules MapSanitizeRules(JsonElement el)
    {
        return new ManifestSanitizeRules(
            defaultResaleAction: ParseResalePolicyChoice(GetRequiredString(el, "defaultResaleAction")),
            allowKeepIntactWithoutWarning: GetOptionalBool(el, "allowKeepIntactWithoutWarning", defaultValue: false),
            stopProcesses: GetOptionalStringArray(el, "stopProcesses"),
            stopServicesDuringModify: GetOptionalStringArray(el, "stopServicesDuringModify"),
            stopAndDeleteServicesOnUninstall: GetOptionalStringArray(el, "stopAndDeleteServicesOnUninstall"),
            removeAppxPatternsOnUninstall: GetOptionalStringArray(el, "removeAppxPatternsOnUninstall"),
            verifyAbsentOnAudit: GetOptionalStringArray(el, "verifyAbsentOnAudit"),
            notes: GetOptionalString(el, "notes"));
    }

    private static ManifestAppDefinition MapAppDefinition(JsonElement el)
    {
        return new ManifestAppDefinition(
            id: GetRequiredString(el, "id"),
            name: GetRequiredString(el, "name"),
            defaultResaleAction: ParseResalePolicyChoice(GetRequiredString(el, "defaultResaleAction")),
            detect: el.TryGetProperty("detect", out var detectEl) ? MapDetectRule(detectEl) : null,
            wingetId: GetOptionalString(el, "wingetId"),
            allowKeepIntactWithoutWarning: GetOptionalBool(el, "allowKeepIntactWithoutWarning", defaultValue: false),
            stopProcesses: GetOptionalStringArray(el, "stopProcesses"),
            stopAndDeleteServicesOnUninstall: GetOptionalStringArray(el, "stopAndDeleteServicesOnUninstall"),
            removeAppxPatternsOnUninstall: GetOptionalStringArray(el, "removeAppxPatternsOnUninstall"),
            dpapiGuidance: GetOptionalString(el, "dpapiGuidance"),
            notes: GetOptionalString(el, "notes"));
    }

    private static ManifestServiceRule MapServiceRule(JsonElement el)
    {
        return new ManifestServiceRule(
            Id: GetRequiredString(el, "id"),
            ServiceName: GetRequiredString(el, "serviceName"),
            AppId: GetOptionalString(el, "appId"),
            DisplayName: GetOptionalString(el, "displayName"),
            CaptureStartupType: GetOptionalBool(el, "captureStartupType", defaultValue: true),
            IsProtected: GetOptionalBool(el, "isProtected", defaultValue: false),
            BackupAction: TryGetOptionalString(el, "backupAction", out var ba) ? ParseBackupAction(ba) : null,
            MigrateAction: TryGetOptionalString(el, "migrateAction", out var ma) ? ParseMigrateAction(ma) : null,
            SanitizeAction: TryGetOptionalString(el, "sanitizeAction", out var sa) ? ParseServiceSanitizeAction(sa) : null);
    }

    private static ManifestPowerPlanRules MapPowerPlanRules(JsonElement el)
    {
        return new ManifestPowerPlanRules(
            captureActiveScheme: el.GetProperty("captureActiveScheme").GetBoolean(),
            exportCustomSchemes: el.GetProperty("exportCustomSchemes").GetBoolean(),
            preserveOnResale: el.GetProperty("preserveOnResale").GetBoolean(),
            schemeGuids: GetOptionalStringArray(el, "schemeGuids"));
    }

    private static ManifestScheduledTaskRule MapScheduledTaskRule(JsonElement el)
    {
        return new ManifestScheduledTaskRule(
            Id: GetRequiredString(el, "id"),
            TaskPathPattern: GetRequiredString(el, "taskPathPattern"),
            AppId: GetOptionalString(el, "appId"),
            ExcludeMicrosoft: GetOptionalBool(el, "excludeMicrosoft", defaultValue: true),
            AuditUserPrincipal: GetOptionalBool(el, "auditUserPrincipal", defaultValue: true),
            BackupAction: TryGetOptionalString(el, "backupAction", out var ba) ? ParseBackupAction(ba) : null,
            MigrateAction: TryGetOptionalString(el, "migrateAction", out var ma) ? ParseMigrateAction(ma) : null,
            SanitizeAction: TryGetOptionalString(el, "sanitizeAction", out var sa) ? ParseTaskSanitizeAction(sa) : null);
    }

    private static ManifestStartupRule MapStartupRule(JsonElement el)
    {
        return new ManifestStartupRule(
            Id: GetRequiredString(el, "id"),
            AppId: GetOptionalString(el, "appId"),
            Hive: TryGetOptionalString(el, "hive", out var hive) ? ParseRegistryHive(hive) : null,
            SubKey: GetOptionalString(el, "subKey"),
            FolderPath: GetOptionalString(el, "folderPath"),
            BackupAction: TryGetOptionalString(el, "backupAction", out var ba) ? ParseBackupAction(ba) : null,
            MigrateAction: TryGetOptionalString(el, "migrateAction", out var ma) ? ParseMigrateAction(ma) : null,
            SanitizeAction: TryGetOptionalString(el, "sanitizeAction", out var sa) ? ParseStartupSanitizeAction(sa) : null);
    }

    private static ManifestDefaultAssociationsRules MapDefaultAssociationsRules(JsonElement el)
    {
        return new ManifestDefaultAssociationsRules(
            ExportViaDism: el.GetProperty("exportViaDism").GetBoolean(),
            ImportViaDismOnResale: el.GetProperty("importViaDismOnResale").GetBoolean(),
            FilterRemovedApps: GetOptionalBool(el, "filterRemovedApps", defaultValue: true));
    }

    private static ManifestAuditRules MapAuditRules(JsonElement el)
    {
        return new ManifestAuditRules(
            forbiddenPaths: GetOptionalStringArray(el, "forbiddenPaths"),
            forbiddenRegistryKeys: GetOptionalStringArray(el, "forbiddenRegistryKeys"),
            scanPathsForPiiAndSecrets: GetOptionalStringArray(el, "scanPathsForPiiAndSecrets"),
            scanRegistryKeysForPersonalPaths: GetOptionalStringArray(el, "scanRegistryKeysForPersonalPaths"),
            customSecretPatterns: GetOptionalStringArray(el, "customSecretPatterns"));
    }

    private static List<ManifestValidationError> ValidateSemantics(ManifestDefinition manifest, string? sourceFile)
    {
        var errors = new List<ManifestValidationError>();

        ValidateUniqueIds("apps", manifest.Apps.Select(static a => a.Id), sourceFile, errors);
        ValidateUniqueIds("paths", manifest.Paths.Select(static p => p.Id), sourceFile, errors);
        ValidateUniqueIds("registryKeys", manifest.RegistryKeys.Select(static r => r.Id), sourceFile, errors);
        ValidateUniqueIds("services", manifest.Services.Select(static s => s.Id), sourceFile, errors);
        ValidateUniqueIds("scheduledTasks", manifest.ScheduledTasks.Select(static t => t.Id), sourceFile, errors);
        ValidateUniqueIds("startupEntries", manifest.StartupEntries.Select(static e => e.Id), sourceFile, errors);

        var knownAppIds = new HashSet<string>(manifest.Apps.Select(static a => a.Id), StringComparer.OrdinalIgnoreCase);

        ValidateAppIdReferences("paths", manifest.Paths.Select(static p => p.AppId), knownAppIds, sourceFile, errors);
        ValidateAppIdReferences("registryKeys", manifest.RegistryKeys.Select(static r => r.AppId), knownAppIds, sourceFile, errors);
        ValidateAppIdReferences("services", manifest.Services.Select(static s => s.AppId), knownAppIds, sourceFile, errors);
        ValidateAppIdReferences("scheduledTasks", manifest.ScheduledTasks.Select(static t => t.AppId), knownAppIds, sourceFile, errors);
        ValidateAppIdReferences("startupEntries", manifest.StartupEntries.Select(static e => e.AppId), knownAppIds, sourceFile, errors);

        if (manifest.AuditRules is not null)
        {
            for (var i = 0; i < manifest.AuditRules.CustomSecretPatterns.Count; i++)
            {
                var pattern = manifest.AuditRules.CustomSecretPatterns[i];
                try
                {
                    _ = new Regex(pattern, RegexOptions.NonBacktracking);
                }
                catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
                {
                    errors.Add(new ManifestValidationError(
                        $"/auditRules/customSecretPatterns/{i}",
                        string.Empty,
                        "invalid-secret-regex",
                        $"Custom secret pattern '{pattern}' is invalid or unsupported by linear-time RegexOptions.NonBacktracking: {ex.Message}",
                        sourceFile));
                }
            }
        }

        return errors;
    }

    private static void ValidateUniqueIds(
        string section,
        IEnumerable<string> ids,
        string? sourceFile,
        List<ManifestValidationError> errors)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var idx = 0;
        foreach (var id in ids)
        {
            if (!seen.Add(id))
            {
                errors.Add(new ManifestValidationError(
                    $"/{section}/{idx}/id",
                    string.Empty,
                    "duplicate-rule-id",
                    $"Duplicate id '{id}' in '{section}'.",
                    sourceFile));
            }

            idx++;
        }
    }

    private static void ValidateAppIdReferences(
        string section,
        IEnumerable<string?> appIds,
        HashSet<string> knownAppIds,
        string? sourceFile,
        List<ManifestValidationError> errors)
    {
        var idx = 0;
        foreach (var appId in appIds)
        {
            if (appId is not null && !knownAppIds.Contains(appId))
            {
                errors.Add(new ManifestValidationError(
                    $"/{section}/{idx}/appId",
                    string.Empty,
                    "unknown-app-id",
                    $"Rule in '{section}[{idx}]' references unknown appId '{appId}' not declared in 'apps[]'.",
                    sourceFile));
            }

            idx++;
        }
    }

    private static string GetRequiredString(JsonElement el, string name) =>
        el.GetProperty(name).GetString() ?? throw new InvalidOperationException($"Required string property '{name}' was null.");

    private static string? GetOptionalString(JsonElement el, string name) =>
        el.TryGetProperty(name, out var prop) && prop.ValueKind == JsonValueKind.String ? prop.GetString() : null;

    private static bool TryGetOptionalString(JsonElement el, string name, out string value)
    {
        if (el.TryGetProperty(name, out var prop) && prop.ValueKind == JsonValueKind.String)
        {
            var str = prop.GetString();
            if (str is not null)
            {
                value = str;
                return true;
            }
        }

        value = string.Empty;
        return false;
    }

    private static bool GetOptionalBool(JsonElement el, string name, bool defaultValue) =>
        el.TryGetProperty(name, out var prop) && prop.ValueKind is JsonValueKind.True or JsonValueKind.False
            ? prop.GetBoolean()
            : defaultValue;

    private static IReadOnlyList<string>? GetOptionalStringArray(JsonElement el, string name)
    {
        if (!el.TryGetProperty(name, out var prop) || prop.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        var list = new List<string>(prop.GetArrayLength());
        foreach (var item in prop.EnumerateArray())
        {
            list.Add(item.GetString() ?? string.Empty);
        }

        return list;
    }

    private static IReadOnlyList<T> MapArray<T>(JsonElement arrayElement, Func<JsonElement, T> mapper)
    {
        var list = new List<T>(arrayElement.GetArrayLength());
        foreach (var item in arrayElement.EnumerateArray())
        {
            list.Add(mapper(item));
        }

        return list;
    }

    private static ManifestCategory ParseCategory(string token) => token switch
    {
        "system" => ManifestCategory.System,
        "customization" => ManifestCategory.Customization,
        "ai-ecosystem" => ManifestCategory.AiEcosystem,
        "browser" => ManifestCategory.Browser,
        "gaming-comms" => ManifestCategory.GamingComms,
        "dev-tools" => ManifestCategory.DevTools,
        "custom" => ManifestCategory.Custom,
        _ => throw new InvalidOperationException($"Unknown manifest category token '{token}'.")
    };

    private static DataClassification ParseClassification(string token) => token switch
    {
        "portable" => DataClassification.Portable,
        "dpapi" => DataClassification.Dpapi,
        "personal" => DataClassification.Personal,
        _ => throw new InvalidOperationException($"Unknown classification token '{token}'.")
    };

    private static ManifestPathKind ParsePathKind(string token) => token switch
    {
        "file" => ManifestPathKind.File,
        "directory" => ManifestPathKind.Directory,
        "glob" => ManifestPathKind.Glob,
        _ => throw new InvalidOperationException($"Unknown path kind token '{token}'.")
    };

    private static RegistryHive ParseRegistryHive(string token) => token switch
    {
        "HKLM" => RegistryHive.Hklm,
        "HKCU" => RegistryHive.Hkcu,
        "HKU" => RegistryHive.Hku,
        "HKCR" => RegistryHive.Hkcr,
        _ => throw new InvalidOperationException($"Unknown registry hive token '{token}'.")
    };

    private static RegistryInheritTarget ParseInheritTarget(string token) => token switch
    {
        "defaultNtuser" => RegistryInheritTarget.DefaultNtuser,
        "defaultUsrClassOrRunOnce" => RegistryInheritTarget.DefaultUsrClassOrRunOnce,
        _ => throw new InvalidOperationException($"Unknown inherit target token '{token}'.")
    };

    private static ManifestBackupAction ParseBackupAction(string token) => token switch
    {
        "include" => ManifestBackupAction.Include,
        "exclude" => ManifestBackupAction.Exclude,
        _ => throw new InvalidOperationException($"Unknown backup action token '{token}'.")
    };

    private static ManifestMigrateAction ParseMigrateAction(string token) => token switch
    {
        "copy" => ManifestMigrateAction.Copy,
        "skipDpapiWithGuidance" => ManifestMigrateAction.SkipDpapiWithGuidance,
        "exclude" => ManifestMigrateAction.Exclude,
        _ => throw new InvalidOperationException($"Unknown migrate action token '{token}'.")
    };

    private static ManifestPathSanitizeAction ParsePathSanitizeAction(string token) => token switch
    {
        "delete" => ManifestPathSanitizeAction.Delete,
        "preserveClean" => ManifestPathSanitizeAction.PreserveClean,
        "preserveIntact" => ManifestPathSanitizeAction.PreserveIntact,
        "scrubPersonalPaths" => ManifestPathSanitizeAction.ScrubPersonalPaths,
        _ => throw new InvalidOperationException($"Unknown path sanitize action token '{token}'.")
    };

    private static ManifestRegistrySanitizeAction ParseRegistrySanitizeAction(string token) => token switch
    {
        "delete" => ManifestRegistrySanitizeAction.Delete,
        "preserveClean" => ManifestRegistrySanitizeAction.PreserveClean,
        "preserveIntact" => ManifestRegistrySanitizeAction.PreserveIntact,
        "scrubPersonalPaths" => ManifestRegistrySanitizeAction.ScrubPersonalPaths,
        "injectToDefaultHive" => ManifestRegistrySanitizeAction.InjectToDefaultHive,
        _ => throw new InvalidOperationException($"Unknown registry sanitize action token '{token}'.")
    };

    private static ManifestServiceSanitizeAction ParseServiceSanitizeAction(string token) => token switch
    {
        "preserveIntact" => ManifestServiceSanitizeAction.PreserveIntact,
        "stopAndDeleteOnUninstall" => ManifestServiceSanitizeAction.StopAndDeleteOnUninstall,
        "resetToDefault" => ManifestServiceSanitizeAction.ResetToDefault,
        _ => throw new InvalidOperationException($"Unknown service sanitize action token '{token}'.")
    };

    private static ManifestTaskSanitizeAction ParseTaskSanitizeAction(string token) => token switch
    {
        "preserveIntact" => ManifestTaskSanitizeAction.PreserveIntact,
        "pruneUserOwned" => ManifestTaskSanitizeAction.PruneUserOwned,
        "delete" => ManifestTaskSanitizeAction.Delete,
        _ => throw new InvalidOperationException($"Unknown scheduled task sanitize action token '{token}'.")
    };

    private static ManifestStartupSanitizeAction ParseStartupSanitizeAction(string token) => token switch
    {
        "preserveIntact" => ManifestStartupSanitizeAction.PreserveIntact,
        "pruneUninstalledAndUserPaths" => ManifestStartupSanitizeAction.PruneUninstalledAndUserPaths,
        "delete" => ManifestStartupSanitizeAction.Delete,
        _ => throw new InvalidOperationException($"Unknown startup sanitize action token '{token}'.")
    };

    private static ResalePolicyChoice ParseResalePolicyChoice(string token) => token switch
    {
        "KeepClean" => ResalePolicyChoice.KeepClean,
        "UninstallCompletely" => ResalePolicyChoice.UninstallCompletely,
        "KeepIntact" => ResalePolicyChoice.KeepIntact,
        _ => throw new InvalidOperationException($"Unknown ResalePolicyChoice token '{token}'.")
    };

    private static string EscapeJsonPointer(string segment) =>
        segment.Replace("~", "~0", StringComparison.Ordinal).Replace("/", "~1", StringComparison.Ordinal);

    [GeneratedRegex("^[-+]?[0-9]+$", RegexOptions.NonBacktracking)]
    private static partial Regex YamlDecimalIntRegex();

    [GeneratedRegex("^0x[0-9a-fA-F]+$", RegexOptions.NonBacktracking)]
    private static partial Regex YamlHexIntRegex();

    [GeneratedRegex("^0o[0-7]+$", RegexOptions.NonBacktracking)]
    private static partial Regex YamlOctalIntRegex();

    [GeneratedRegex(@"^[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?$", RegexOptions.NonBacktracking)]
    private static partial Regex YamlFloatRegex();

    private sealed class YamlWalkContext
    {
        public YamlWalkContext(string? sourceFile, List<ManifestValidationError> errors)
        {
            SourceFile = sourceFile;
            Errors = errors;
        }

        public string? SourceFile { get; }

        public List<ManifestValidationError> Errors { get; }

        public HashSet<YamlNode> ActiveAncestors { get; } = new(ReferenceEqualityComparer.Instance);

        public int VisitedNodes { get; set; }

        public bool AbortWalk { get; set; }
    }

    private sealed class JsonContainerFrame
    {
        public JsonContainerFrame(bool isArray, string? nameFromParent)
        {
            IsArray = isArray;
            NameFromParent = nameFromParent;
            SeenKeys = isArray ? null : new HashSet<string>(StringComparer.Ordinal);
        }

        public bool IsArray { get; }

        public string? NameFromParent { get; }

        public int ArrayIndex { get; set; } = -1;

        public HashSet<string>? SeenKeys { get; }
    }
}
