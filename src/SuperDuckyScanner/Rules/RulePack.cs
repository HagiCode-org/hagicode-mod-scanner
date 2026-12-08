using System.Text.Json;
using System.Text.RegularExpressions;

namespace SuperDucky.Scanner.Rules;

public enum RuleKind
{
    /// <summary>A direct call, callvirt, newobj, jmp, ldftn or ldvirtftn to a referenced member.</summary>
    Call,
    /// <summary>A P/Invoke declaration (ImplMap import), matched on the declaration with no IL body.</summary>
    PInvoke,
    /// <summary>A string literal (ldstr) that contains one of the rule's patterns, compared case-insensitively.</summary>
    String,
    /// <summary>A structural check implemented by the Scanner and selected by the rule's detector name.</summary>
    Heuristic,
}

/// <summary>
/// A binary the maintainers verified byte for byte against its publisher's build. Where its SHA-256 matches, the
/// Scanner trusts the binary instead of reading it: a scanned target is reported as one known component, and an
/// embedded resource is not reported as an unknown payload. A different byte is a different binary and gets no trust.
/// </summary>
public sealed class AllowlistEntry
{
    public required string Id { get; init; }
    /// <summary>Lowercase SHA-256 hex of the whole file (a scanned assembly, or an embedded resource).</summary>
    public required string Sha256 { get; init; }
    public required string Name { get; init; }
    public string? Version { get; init; }
    /// <summary>Where the digest was checked against, for example <c>nuget:Lib.Harmony/2.4.1/lib/net472/0Harmony.dll</c>.</summary>
    public required string Origin { get; init; }
    public required string Reason { get; init; }
    public required string Added { get; init; }
    /// <summary>
    /// The rule that still reports the component once, so the game's own verdict on it is kept (a bundled patch
    /// framework is refused by Probably Stolen). Null means the match is silent.
    /// </summary>
    public Rule? ReportAs { get; init; }
}

/// <summary>How a call's first string argument is judged. Only a literal the Scanner can see is "literal".</summary>
public sealed class ArgumentCondition
{
    /// <summary>literalPrefix: the argument is a string literal starting with one of the prefixes. otherwise: it is not.</summary>
    public required string Mode { get; init; }
    public required IReadOnlyList<string> Prefixes { get; init; }
}

/// <summary>One target a rule matches. A null list means "any".</summary>
public sealed class RuleMatch
{
    /// <summary>Full type name with generic arity and arguments removed; nested types use '/'. Empty when TypePrefixes is used.</summary>
    public required string TypeName { get; init; }
    /// <summary>Namespace or type-name prefixes; a call matches when its type name starts with one.</summary>
    public IReadOnlyList<string>? TypePrefixes { get; init; }
    /// <summary>Type names that never match, even when a prefix does.</summary>
    public IReadOnlyList<string>? ExcludeTypes { get; init; }
    /// <summary>Type-name suffixes that never match (for example "_t", the Steamworks value types).</summary>
    public IReadOnlyList<string>? ExcludeTypeSuffixes { get; init; }
    /// <summary>Type-name prefixes that never match (for example the "System.Net.Mime." namespace).</summary>
    public IReadOnlyList<string>? ExcludeTypePrefixes { get; init; }
    public IReadOnlyList<string>? Methods { get; init; }
    /// <summary>Method-name prefixes; a call matches when its method name starts with one.</summary>
    public IReadOnlyList<string>? MethodPrefixes { get; init; }
    /// <summary>Method names that never match.</summary>
    public IReadOnlyList<string>? ExcludeMethods { get; init; }
    /// <summary>Normalized type name the call's first parameter must have, for example System.String.</summary>
    public string? FirstParameter { get; init; }
    public ArgumentCondition? Argument { get; init; }
    /// <summary>Substrings (case-insensitive) a P/Invoke module name may contain.</summary>
    public IReadOnlyList<string>? ModuleContains { get; init; }
    /// <summary>
    /// P/Invoke entry-point names (case-insensitive). A trailing A or W (the ANSI and wide variants) is ignored, so
    /// "SetWindowsHookEx" matches SetWindowsHookExA and SetWindowsHookExW. Combined with a module filter, both must hold.
    /// </summary>
    public IReadOnlyList<string>? Entries { get; init; }
    public IReadOnlyList<string>? Assemblies { get; init; }
    /// <summary>Overload parameter lists, each a list of normalized type names. One must equal the call's list.</summary>
    public IReadOnlyList<IReadOnlyList<string>>? Parameters { get; init; }
    /// <summary>P/Invoke module names (case-insensitive).</summary>
    public IReadOnlyList<string>? Modules { get; init; }
}

/// <summary>Where a rule came from when it was inherited from an outside rule library.</summary>
public sealed class RuleSource
{
    public required string Name { get; init; }
    public required string License { get; init; }
    public string? Url { get; init; }
    /// <summary>Revision of the library the rule was read at (a commit id).</summary>
    public string? Revision { get; init; }
    /// <summary>The rule's own name in the library.</summary>
    public string? Rule { get; init; }
}

public sealed class Rule
{
    public required string Id { get; init; }
    public required string Category { get; init; }
    public required string ExplanationKey { get; init; }
    public required RuleKind Kind { get; init; }
    public required IReadOnlyList<RuleMatch> Matches { get; init; }
    /// <summary>notice | warning | critical, or null when the pack does not grade the rule.</summary>
    public string? Severity { get; init; }
    /// <summary>Optional gameId -> severity override when a game grades the rule differently from the default.</summary>
    public IReadOnlyDictionary<string, string> GameSeverities { get; init; } = new Dictionary<string, string>();
    /// <summary>Rule IDs that win when they match the same instruction; this rule's hit is then dropped.</summary>
    public IReadOnlyList<string> SuppressedBy { get; init; } = Array.Empty<string>();
    /// <summary>gameId -> what that game's own loader does with the evidence: refused | retiring.</summary>
    public IReadOnlyDictionary<string, string> GameVerdicts { get; init; } = new Dictionary<string, string>();
    /// <summary>Name of the built-in structural check, for heuristic rules.</summary>
    public string? Detector { get; init; }
    /// <summary>Lower-cased substrings, for string rules.</summary>
    public IReadOnlyList<string> Patterns { get; init; } = Array.Empty<string>();
    /// <summary>
    /// For string rules: a pattern counts in full only where it is not cut out of a longer word (a letter or digit
    /// before a pattern that starts with one, a letter after a pattern that ends with one). A match inside a longer
    /// word is still reported, as a notice with no game verdict.
    /// </summary>
    public bool WordBoundary { get; init; }
    /// <summary>Standard technique identifiers, "attack:T1027" (MITRE ATT&amp;CK) or "mbc:C0027.001" (Malware Behavior Catalog).</summary>
    public IReadOnlyList<string> Tags { get; init; } = Array.Empty<string>();
    /// <summary>Set for rules inherited from an outside library; null for rules written here.</summary>
    public RuleSource? Source { get; init; }
    /// <summary>
    /// When set, hits of this rule that match the same target in one assembly are reported as one finding: the first
    /// location, with <c>occurrences</c> giving how many there are. Targets that differ stay separate findings.
    /// </summary>
    public bool FoldPerTarget { get; init; }
    /// <summary>
    /// The severity this rule has on its own, when no other sign of concealment or dynamic loading is in the same
    /// assembly, for a game that records no verdict for the rule. Lower than <see cref="Severity"/>; with such a sign
    /// the rule keeps its full severity.
    /// </summary>
    public string? StandaloneSeverity { get; init; }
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
        "steam-auth", "threads", "obfuscation", "payload", "credential-access", "crypto", "anti-analysis",
        "persistence", "exfiltration", "injection", "input-capture", "recon", "loader-target",
    };

    public static readonly IReadOnlySet<string> KnownSeverities = new HashSet<string>(StringComparer.Ordinal)
    {
        "notice", "warning", "critical",
    };

    public static readonly IReadOnlySet<string> KnownGameVerdicts = new HashSet<string>(StringComparer.Ordinal)
    {
        "refused", "retiring",
    };

    /// <summary>Structural checks the Scanner implements. A heuristic rule names one of them.</summary>
    public static readonly IReadOnlySet<string> KnownDetectors = new HashSet<string>(StringComparer.Ordinal)
    {
        "undecodable-method", "opaque-resource", "packed-archive-resource", "payload-resource",
        "opaque-field-data", "static-data-table", "opaque-string", "obfuscated-names",
        "obfuscator-marker", "bundled-framework", "calli", "pointer-signature",
        "computed-reflection", "crypto-constants", "unsafe-json-type-handling",
        "renamed-identifiers", "control-flow-flattening",
    };

    private static readonly Regex TagPattern = new(@"^(attack|mbc):[A-Za-z0-9.]+$", RegexOptions.CultureInvariant);

    private static readonly Regex IdPattern = new(@"^SD-[A-Z]+-\d{3}$", RegexOptions.CultureInvariant);
    private static readonly Regex Sha256Pattern = new(@"^[0-9a-fA-F]{64}$", RegexOptions.CultureInvariant);
    private static readonly Regex AllowlistIdPattern = new(@"^AL-[0-9A-F]{12}$", RegexOptions.CultureInvariant);
    private static readonly Regex AddedPattern = new(@"^\d{4}-\d{2}-\d{2}$", RegexOptions.CultureInvariant);

    public required string RuleSetVersion { get; init; }
    public required IReadOnlyList<Rule> Rules { get; init; }
    /// <summary>gameId -> ruleId -> capability name. A missing entry means the mapping is not confirmed.</summary>
    public required IReadOnlyDictionary<string, IReadOnlyDictionary<string, string>> CapabilityMappings { get; init; }
    /// <summary>Framework assembly name prefixes the bundled reference set covers (name or name.*).</summary>
    public required IReadOnlyList<string> TrustedReferencePrefixes { get; init; }
    /// <summary>Verified binaries by lowercase SHA-256 hex. See <see cref="AllowlistEntry"/> and docs/rules.md.</summary>
    public IReadOnlyDictionary<string, AllowlistEntry> Allowlist { get; init; } = new Dictionary<string, AllowlistEntry>(StringComparer.Ordinal);
    /// <summary>
    /// Well-known libraries a mod may reference without shipping them (name or name.*). An unresolved reference to one
    /// is listed in the report's <c>knownLibraryReferences</c> and does not make coverage partial: the library is not
    /// the mod's own code and the mod's calls into it are matched by name either way.
    /// </summary>
    public IReadOnlyList<string> KnownLibraryReferences { get; init; } = Array.Empty<string>();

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
                "string" => RuleKind.String,
                "heuristic" => RuleKind.Heuristic,
                _ => throw new RulePackException($"rule {raw.Id} has an unknown kind {raw.Kind}"),
            };

            var matches = (raw.Match ?? new List<MatchFile>()).Select(m => ToMatch(raw.Id, kind, m)).ToList();
            if (kind == RuleKind.Call && matches.Count == 0)
                throw new RulePackException($"call rule {raw.Id} has no match");
            if (kind is RuleKind.String or RuleKind.Heuristic && matches.Count > 0)
                throw new RulePackException($"{raw.Kind} rule {raw.Id} must not have a match");

            if (raw.Severity is not null && !KnownSeverities.Contains(raw.Severity))
                throw new RulePackException($"rule {raw.Id} has an unknown severity {raw.Severity}");

            var gameSeverities = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var (gameId, severity) in raw.GameSeverities ?? new Dictionary<string, string>())
            {
                if (!KnownSeverities.Contains(severity))
                    throw new RulePackException($"rule {raw.Id} has an unknown game severity {severity} for {gameId}");
                gameSeverities[gameId] = severity;
            }

            var verdicts = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var (gameId, verdict) in raw.GameVerdicts ?? new Dictionary<string, string>())
            {
                if (!KnownGameVerdicts.Contains(verdict))
                    throw new RulePackException($"rule {raw.Id} has an unknown game verdict {verdict} for {gameId}");
                verdicts[gameId] = verdict;
            }

            if (kind == RuleKind.Heuristic)
            {
                if (raw.Detector is null || !KnownDetectors.Contains(raw.Detector))
                    throw new RulePackException($"heuristic rule {raw.Id} names an unknown detector {raw.Detector}");
            }
            else if (raw.Detector is not null)
            {
                throw new RulePackException($"rule {raw.Id} names a detector but is not a heuristic rule");
            }

            var patterns = (raw.Patterns ?? new List<string>()).Select(p => p.ToLowerInvariant()).ToList();
            if (kind == RuleKind.String && patterns.Count == 0)
                throw new RulePackException($"string rule {raw.Id} has no patterns");
            if (kind != RuleKind.String && patterns.Count > 0)
                throw new RulePackException($"rule {raw.Id} has patterns but is not a string rule");

            if (raw.WordBoundary && kind != RuleKind.String)
                throw new RulePackException($"rule {raw.Id} sets wordBoundary but is not a string rule");

            if (raw.StandaloneSeverity is not null && !KnownSeverities.Contains(raw.StandaloneSeverity))
                throw new RulePackException($"rule {raw.Id} has an unknown standalone severity {raw.StandaloneSeverity}");
            if (raw.StandaloneSeverity is not null && raw.Severity is null)
                throw new RulePackException($"rule {raw.Id} has a standalone severity but no severity");

            var tags = raw.Tags ?? new List<string>();
            foreach (var tag in tags)
            {
                if (!TagPattern.IsMatch(tag)) throw new RulePackException($"rule {raw.Id} has a malformed tag {tag}");
            }

            RuleSource? source = null;
            if (raw.Source is not null)
            {
                if (string.IsNullOrWhiteSpace(raw.Source.Name) || string.IsNullOrWhiteSpace(raw.Source.License))
                    throw new RulePackException($"rule {raw.Id} has a source without a name or license");
                source = new RuleSource { Name = raw.Source.Name, License = raw.Source.License, Url = raw.Source.Url, Revision = raw.Source.Revision, Rule = raw.Source.Rule };
            }

            rules.Add(new Rule
            {
                Id = raw.Id,
                Category = raw.Category,
                ExplanationKey = raw.ExplanationKey,
                Kind = kind,
                Matches = matches,
                Severity = raw.Severity,
                GameSeverities = gameSeverities,
                SuppressedBy = raw.SuppressedBy ?? new List<string>(),
                GameVerdicts = verdicts,
                Detector = raw.Detector,
                Patterns = patterns,
                WordBoundary = raw.WordBoundary,
                Tags = tags,
                Source = source,
                FoldPerTarget = raw.FoldPerTarget,
                StandaloneSeverity = raw.StandaloneSeverity,
            });
        }

        foreach (var rule in rules)
        {
            foreach (var other in rule.SuppressedBy)
            {
                if (!ids.Contains(other)) throw new RulePackException($"rule {rule.Id} is suppressed by unknown rule {other}");
            }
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
        var allowlist = new Dictionary<string, AllowlistEntry>(StringComparer.Ordinal);
        var allowlistIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in file.Allowlist ?? new List<AllowlistFile>())
        {
            if (raw.Sha256 is null || !Sha256Pattern.IsMatch(raw.Sha256))
                throw new RulePackException($"allowlist entry has an invalid SHA-256 {raw.Sha256}");
            var sha = raw.Sha256.ToLowerInvariant();
            // The id is the first twelve hex digits of the digest, so it can be read straight off a report.
            var expectedId = "AL-" + sha[..12].ToUpperInvariant();
            if (raw.Id is null || !AllowlistIdPattern.IsMatch(raw.Id) || raw.Id != expectedId)
                throw new RulePackException($"allowlist entry {sha[..12]} must have id {expectedId}, not {raw.Id}");
            if (!allowlistIds.Add(raw.Id) || allowlist.ContainsKey(sha))
                throw new RulePackException($"duplicate allowlist entry {raw.Id}");
            if (string.IsNullOrWhiteSpace(raw.Name)) throw new RulePackException($"allowlist entry {raw.Id} has no name");
            if (string.IsNullOrWhiteSpace(raw.Origin)) throw new RulePackException($"allowlist entry {raw.Id} has no origin");
            if (string.IsNullOrWhiteSpace(raw.Reason)) throw new RulePackException($"allowlist entry {raw.Id} has no reason");
            if (raw.Added is null || !AddedPattern.IsMatch(raw.Added))
                throw new RulePackException($"allowlist entry {raw.Id} needs an added date as yyyy-mm-dd");

            Rule? reportAs = null;
            if (raw.ReportAs is not null)
            {
                reportAs = rules.FirstOrDefault(r => r.Id == raw.ReportAs)
                    ?? throw new RulePackException($"allowlist entry {raw.Id} reports as unknown rule {raw.ReportAs}");
            }

            allowlist[sha] = new AllowlistEntry
            {
                Id = raw.Id,
                Sha256 = sha,
                Name = raw.Name,
                Version = raw.Version,
                Origin = raw.Origin,
                Reason = raw.Reason,
                Added = raw.Added,
                ReportAs = reportAs,
            };
        }

        return new RulePack
        {
            RuleSetVersion = file.RuleSetVersion,
            Rules = rules,
            CapabilityMappings = mappings,
            TrustedReferencePrefixes = trusted,
            Allowlist = allowlist,
            KnownLibraryReferences = (file.KnownLibraryReferences ?? new List<string>()).ToList(),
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
        if (kind == RuleKind.Call && string.IsNullOrWhiteSpace(m.Type) && m.TypePrefixes is not { Count: > 0 })
            throw new RulePackException($"rule {ruleId} has a match without a type or typePrefixes");
        if (kind == RuleKind.PInvoke && !string.IsNullOrWhiteSpace(m.Type))
            throw new RulePackException($"pinvoke rule {ruleId} must not name a type");
        if (kind == RuleKind.Call && (m.Modules is { Count: > 0 } || m.ModuleContains is { Count: > 0 } || m.Entries is { Count: > 0 }))
            throw new RulePackException($"call rule {ruleId} must not name modules or entries");
        if (kind == RuleKind.PInvoke && (m.TypePrefixes is { Count: > 0 } || m.Argument is not null))
            throw new RulePackException($"pinvoke rule {ruleId} must not use call-only match fields");

        ArgumentCondition? argument = null;
        if (m.Argument is not null)
        {
            if (m.Argument.Mode is not ("literalPrefix" or "otherwise"))
                throw new RulePackException($"rule {ruleId} has an unknown argument mode {m.Argument.Mode}");
            if (m.Argument.Prefixes is not { Count: > 0 })
                throw new RulePackException($"rule {ruleId} has an argument condition without prefixes");
            argument = new ArgumentCondition { Mode = m.Argument.Mode, Prefixes = m.Argument.Prefixes };
        }

        return new RuleMatch
        {
            TypeName = NormalizeTypeName(m.Type ?? ""),
            TypePrefixes = m.TypePrefixes,
            ExcludeTypes = m.ExcludeTypes?.Select(NormalizeTypeName).ToList(),
            ExcludeTypeSuffixes = m.ExcludeTypeSuffixes,
            ExcludeTypePrefixes = m.ExcludeTypePrefixes,
            Methods = m.Methods,
            MethodPrefixes = m.MethodPrefixes,
            ExcludeMethods = m.ExcludeMethods,
            FirstParameter = m.FirstParameter is null ? null : NormalizeTypeName(m.FirstParameter),
            Argument = argument,
            Assemblies = m.Assemblies,
            Parameters = m.Parameters?.Select(p => (IReadOnlyList<string>)p.Select(NormalizeTypeName).ToList()).ToList(),
            Modules = m.Modules,
            ModuleContains = m.ModuleContains?.Select(x => x.ToLowerInvariant()).ToList(),
            Entries = m.Entries?.Select(x => x.ToLowerInvariant()).ToList(),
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
        public List<string>? KnownLibraryReferences { get; set; }
        public List<AllowlistFile>? Allowlist { get; set; }
    }

    private sealed class AllowlistFile
    {
        public string? Id { get; set; }
        public string? Sha256 { get; set; }
        public string? Name { get; set; }
        public string? Version { get; set; }
        public string? Origin { get; set; }
        public string? Reason { get; set; }
        public string? Added { get; set; }
        public string? ReportAs { get; set; }
    }

    private sealed class RuleFile
    {
        public string? Id { get; set; }
        public string? Category { get; set; }
        public string? ExplanationKey { get; set; }
        public string? Kind { get; set; }
        public List<MatchFile>? Match { get; set; }
        public string? Severity { get; set; }
        public Dictionary<string, string>? GameSeverities { get; set; }
        public List<string>? SuppressedBy { get; set; }
        public Dictionary<string, string>? GameVerdicts { get; set; }
        public string? Detector { get; set; }
        public List<string>? Patterns { get; set; }
        public bool WordBoundary { get; set; }
        public List<string>? Tags { get; set; }
        public SourceFile? Source { get; set; }
        public bool FoldPerTarget { get; set; }
        public string? StandaloneSeverity { get; set; }
    }

    private sealed class SourceFile
    {
        public string? Name { get; set; }
        public string? License { get; set; }
        public string? Url { get; set; }
        public string? Revision { get; set; }
        public string? Rule { get; set; }
    }

    private sealed class ArgumentFile
    {
        public string Mode { get; set; } = "";
        public List<string>? Prefixes { get; set; }
    }

    private sealed class MatchFile
    {
        public string? Type { get; set; }
        public List<string>? Methods { get; set; }
        public List<string>? Assemblies { get; set; }
        public List<List<string>>? Parameters { get; set; }
        public List<string>? Modules { get; set; }
        public List<string>? TypePrefixes { get; set; }
        public List<string>? ExcludeTypes { get; set; }
        public List<string>? ExcludeTypeSuffixes { get; set; }
        public List<string>? ExcludeTypePrefixes { get; set; }
        public List<string>? MethodPrefixes { get; set; }
        public List<string>? ExcludeMethods { get; set; }
        public string? FirstParameter { get; set; }
        public ArgumentFile? Argument { get; set; }
        public List<string>? ModuleContains { get; set; }
        public List<string>? Entries { get; set; }
    }
}

public sealed class RulePackException(string message) : Exception(message);
