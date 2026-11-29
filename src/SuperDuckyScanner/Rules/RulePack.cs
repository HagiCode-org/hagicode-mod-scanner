using System.Text.Json;
using System.Text.RegularExpressions;

namespace SuperDucky.Scanner.Rules;

public enum RuleKind
{
    /// <summary>A direct call, callvirt, newobj, jmp, ldftn or ldvirtftn to a referenced member.</summary>
    Call,
    /// <summary>A P/Invoke declaration (ImplMap import), matched on the declaration with no IL body.</summary>
    PInvoke,
}

/// <summary>One target a rule matches. A null list means "any".</summary>
public sealed class RuleMatch
{
    /// <summary>Full type name with generic arity and arguments removed; nested types use '/'.</summary>
    public required string TypeName { get; init; }
    public IReadOnlyList<string>? Methods { get; init; }
    public IReadOnlyList<string>? Assemblies { get; init; }
    /// <summary>Overload parameter lists, each a list of normalized type names. One must equal the call's list.</summary>
    public IReadOnlyList<IReadOnlyList<string>>? Parameters { get; init; }
    /// <summary>P/Invoke module names (case-insensitive).</summary>
    public IReadOnlyList<string>? Modules { get; init; }
}

public sealed class Rule
{
    public required string Id { get; init; }
    public required string Category { get; init; }
    public required string ExplanationKey { get; init; }
    public required RuleKind Kind { get; init; }
    public required IReadOnlyList<RuleMatch> Matches { get; init; }
}

/// <summary>
/// The versioned built-in rule pack. Shared rules carry a category and matchers; game-scoped capability
/// mappings say which declared capability, if any, a rule's finding is compared with for one game.
/// </summary>
public sealed class RulePack
{
    public static readonly IReadOnlySet<string> KnownCategories = new HashSet<string>(StringComparer.Ordinal)
    {
        "files", "network", "process", "dynamic-code", "native", "reflection-external", "steam",
    };

    private static readonly Regex IdPattern = new(@"^SD-[A-Z]+-\d{3}$", RegexOptions.CultureInvariant);

    public required string RuleSetVersion { get; init; }
    public required IReadOnlyList<Rule> Rules { get; init; }
    /// <summary>gameId -> ruleId -> capability name. A missing entry means the mapping is not confirmed.</summary>
    public required IReadOnlyDictionary<string, IReadOnlyDictionary<string, string>> CapabilityMappings { get; init; }
    /// <summary>Framework assembly name prefixes the bundled reference set covers (name or name.*).</summary>
    public required IReadOnlyList<string> TrustedReferencePrefixes { get; init; }

    public static RulePack Load(string path)
    {
        return Parse(File.ReadAllText(path));
    }

    public static RulePack Parse(string json)
    {
        RulePackFile? file;
        try
        {
            file = JsonSerializer.Deserialize<RulePackFile>(json, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        }
        catch (JsonException ex)
        {
            throw new RulePackException($"rule pack is not valid JSON: {ex.Message}");
        }

        if (file is null) throw new RulePackException("rule pack is empty");
        if (file.SchemaVersion != 1) throw new RulePackException($"unsupported rule pack schemaVersion {file.SchemaVersion}");
        if (string.IsNullOrWhiteSpace(file.RuleSetVersion)) throw new RulePackException("ruleSetVersion is missing");

        var rules = new List<Rule>();
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in file.Rules ?? new List<RuleFile>())
        {
            if (raw.Id is null || !IdPattern.IsMatch(raw.Id)) throw new RulePackException($"rule id is not SD-<GROUP>-<NNN>: {raw.Id}");
            if (!ids.Add(raw.Id)) throw new RulePackException($"duplicate rule id {raw.Id}");
            if (raw.Category is null || !KnownCategories.Contains(raw.Category))
                throw new RulePackException($"rule {raw.Id} has an unknown category {raw.Category}");
            if (string.IsNullOrWhiteSpace(raw.ExplanationKey)) throw new RulePackException($"rule {raw.Id} has no explanationKey");

            var kind = raw.Kind switch
            {
                "call" => RuleKind.Call,
                "pinvoke" => RuleKind.PInvoke,
                _ => throw new RulePackException($"rule {raw.Id} has an unknown kind {raw.Kind}"),
            };

            var matches = (raw.Match ?? new List<MatchFile>()).Select(m => ToMatch(raw.Id, kind, m)).ToList();
            if (kind == RuleKind.Call && matches.Count == 0)
                throw new RulePackException($"call rule {raw.Id} has no match");

            rules.Add(new Rule
            {
                Id = raw.Id,
                Category = raw.Category,
                ExplanationKey = raw.ExplanationKey,
                Kind = kind,
                Matches = matches,
            });
        }

        var mappings = new Dictionary<string, IReadOnlyDictionary<string, string>>(StringComparer.Ordinal);
        foreach (var (gameId, perRule) in file.CapabilityMappings ?? new Dictionary<string, Dictionary<string, string>>())
        {
            foreach (var (ruleId, capability) in perRule)
            {
                if (!ids.Contains(ruleId)) throw new RulePackException($"capability mapping for {gameId} names unknown rule {ruleId}");
                if (!KnownCategories.Contains(capability))
                    throw new RulePackException($"capability mapping {gameId}/{ruleId} names unknown capability {capability}");
            }
            mappings[gameId] = new Dictionary<string, string>(perRule, StringComparer.Ordinal);
        }

        var trusted = (file.TrustedReferencePrefixes ?? new List<string>()).ToList();
        return new RulePack
        {
            RuleSetVersion = file.RuleSetVersion,
            Rules = rules,
            CapabilityMappings = mappings,
            TrustedReferencePrefixes = trusted,
        };
    }

    /// <summary>The confirmed capability for a rule in a game, or null when no mapping is confirmed.</summary>
    public string? MappedCapability(string gameId, string ruleId)
    {
        return CapabilityMappings.TryGetValue(gameId, out var perRule) && perRule.TryGetValue(ruleId, out var capability)
            ? capability
            : null;
    }

    private static RuleMatch ToMatch(string ruleId, RuleKind kind, MatchFile m)
    {
        if (kind == RuleKind.Call && string.IsNullOrWhiteSpace(m.Type))
            throw new RulePackException($"rule {ruleId} has a match without a type");
        if (kind == RuleKind.PInvoke && !string.IsNullOrWhiteSpace(m.Type))
            throw new RulePackException($"pinvoke rule {ruleId} must not name a type");
        if (kind == RuleKind.Call && m.Modules is { Count: > 0 })
            throw new RulePackException($"call rule {ruleId} must not name modules");

        return new RuleMatch
        {
            TypeName = NormalizeTypeName(m.Type ?? ""),
            Methods = m.Methods,
            Assemblies = m.Assemblies,
            Parameters = m.Parameters?.Select(p => (IReadOnlyList<string>)p.Select(NormalizeTypeName).ToList()).ToList(),
            Modules = m.Modules,
        };
    }

    /// <summary>Drops generic arity and arguments so "List`1&lt;String&gt;" compares as "List".</summary>
    public static string NormalizeTypeName(string name)
    {
        return Regex.Replace(name, @"`\d+|<.*", "");
    }

    private sealed class RulePackFile
    {
        public int SchemaVersion { get; set; }
        public string RuleSetVersion { get; set; } = "";
        public List<RuleFile>? Rules { get; set; }
        public Dictionary<string, Dictionary<string, string>>? CapabilityMappings { get; set; }
        public List<string>? TrustedReferencePrefixes { get; set; }
    }

    private sealed class RuleFile
    {
        public string? Id { get; set; }
        public string? Category { get; set; }
        public string? ExplanationKey { get; set; }
        public string? Kind { get; set; }
        public List<MatchFile>? Match { get; set; }
    }

    private sealed class MatchFile
    {
        public string? Type { get; set; }
        public List<string>? Methods { get; set; }
        public List<string>? Assemblies { get; set; }
        public List<List<string>>? Parameters { get; set; }
        public List<string>? Modules { get; set; }
    }
}

public sealed class RulePackException(string message) : Exception(message);
