using SuperDucky.Scanner.Protocol;
using SuperDucky.Scanner.Rules;

namespace SuperDucky.Scanner.Analysis;

/// <summary>
/// Turns a request into a report. Every input is a staged copy under the request's input root; the engine
/// never opens a path outside that root and never executes mod code.
/// </summary>
public static class ScanEngine
{
    public const long DefaultMaxAssemblyBytes = 512L * 1024 * 1024;
    public const long HardMaxAssemblyBytes = 512L * 1024 * 1024;
    public const int MaxFindings = 5000;
    /// <summary>Dependency candidates beyond this count are not read; the gap is reported.</summary>
    public const int MaxDependencies = 256;

    public static ScanReport Run(ScanRequest request, RulePack rules, string scannerVersion)
    {
        var report = new ScanReport
        {
            ScannerVersion = scannerVersion,
            RuleSetVersion = rules.RuleSetVersion,
            RequestId = request.RequestId ?? "",
            GameId = request.GameId ?? "",
            ModRef = request.ModRef ?? new ModRef(),
            SnapshotId = request.SnapshotId ?? "",
            Fingerprints = new Dictionary<string, string>(request.Fingerprints ?? new(), StringComparer.Ordinal),
            ScopeSource = request.Scope?.Source ?? "unavailable",
            DeclaredCapabilities = request.Capabilities?.Declared?.Select(c => c.Trim().ToLowerInvariant()).Distinct().ToList() ?? new(),
            CapabilityDeclarationStatus = request.Capabilities?.Status == "known" ? "known" : "unavailable",
        };

        var problem = Validate(request);
        if (problem is not null)
        {
            report.Outcome = "failed";
            report.Diagnostics.Add(new Diagnostic { Code = problem });
            return report;
        }

        var maxBytes = Math.Clamp(request.MaxAssemblyBytes ?? DefaultMaxAssemblyBytes, 1, HardMaxAssemblyBytes);
        var root = Path.GetFullPath(request.InputRoot);
        var reasons = new List<ReasonEntry>();

        var trusted = rules.TrustedReferencePrefixes;
        var gameProvided = request.GameProvidedReferences ?? new List<string>();
        var gameAssemblyNames = ListGameAssemblyNames(request.GameAssemblyRoots);

        var hits = new List<(string Path, RawHit Hit, InspectionResult Inspection)>();
        var unresolved = new SortedSet<string>(StringComparer.Ordinal);
        var unresolvedList = new List<ReferenceEntry>();
        var gameReferences = new List<ReferenceEntry>();
        var knownLibraryReferences = new List<ReferenceEntry>();
        var seenKnownLibraryReferences = new HashSet<string>(StringComparer.Ordinal);
        var seenGameReferences = new HashSet<string>(StringComparer.Ordinal);

        var targets = request.Scope?.Targets ?? new List<TargetInput>();
        var scopeAvailable = request.Scope?.Source is "declared" or "discovered" && targets.Count > 0;
        var targetNames = new Dictionary<string, int>(StringComparer.Ordinal);
        var targetReferences = new List<(string Path, string? Name, List<string> References)>();

        if (scopeAvailable)
        {
            foreach (var target in targets)
            {
                var targetPath = target.Path ?? "";
                var isLibrary = string.Equals(target.Role, "library", StringComparison.OrdinalIgnoreCase);
                var result = new TargetResult { Path = targetPath, Role = target.Role };
                report.Coverage.Targets.Add(result);

                if (!target.Captured)
                {
                    result.Status = target.Reason switch
                    {
                        "missing" => "missing",
                        "tooLarge" or "total-size-limit" => "tooLarge",
                        _ => "rejected",
                    };
                    result.Reason = target.Reason ?? "not-captured";
                    continue;
                }

                using var stream = OpenStagedStream(root, targetPath, maxBytes, out var status, out var reason);
                if (stream is null)
                {
                    result.Status = status;
                    result.Reason = reason;
                    continue;
                }

                // A byte-identical copy of a verified binary is trusted as one component instead of being read again.
                var known = isLibrary ? null : FindAllowlisted(stream, rules);
                var inspection = known is not null
                    ? InspectKnown(stream, known)
                    : isLibrary
                        ? AssemblyInspector.InspectReference(stream)
                        : AssemblyInspector.Inspect(stream, rules);
                result.Status = inspection.State switch
                {
                    InspectionState.Analyzed => "analyzed",
                    InspectionState.Corrupt => "corrupt",
                    _ => "notManaged",
                };
                result.Reason = known is not null && inspection.State == InspectionState.Analyzed ? "allowlisted:" + known.Id : inspection.Reason;
                result.MethodsAnalyzed = inspection.MethodsAnalyzed;
                result.MethodsSkipped = inspection.MethodsSkipped;
                if (inspection.State != InspectionState.Analyzed) continue;

                foreach (var token in inspection.UndecodableMethodTokens)
                {
                    reasons.Add(new ReasonEntry { Code = "method-il-undecodable", Path = targetPath, Detail = token });
                }

                if (inspection.NativeMethodBodies > 0)
                {
                    reasons.Add(new ReasonEntry { Code = "method-native-body", Path = targetPath, Detail = inspection.NativeMethodBodies.ToString(System.Globalization.CultureInfo.InvariantCulture) });
                }

                if (inspection.UnreadableImportTokens.Count > 0)
                {
                    // One entry per assembly: a mixed-mode assembly can have thousands of them.
                    reasons.Add(new ReasonEntry { Code = "pinvoke-import-unreadable", Path = targetPath, Detail = inspection.UnreadableImportTokens.Count.ToString(System.Globalization.CultureInfo.InvariantCulture) });
                }

                // Obfuscation, packed payloads and undecodable code mean the Scanner cannot see everything this
                // assembly can do: say so in coverage as well as in the findings.
                var obfuscation = inspection.Hits
                    .Where(h => h.Rule.Category == "obfuscation")
                    .Select(h => h.Rule.Id)
                    .Distinct(StringComparer.Ordinal)
                    .OrderBy(id => id, StringComparer.Ordinal)
                    .ToList();
                if (obfuscation.Count > 0)
                {
                    reasons.Add(new ReasonEntry { Code = "obfuscation-suspected", Path = targetPath, Detail = string.Join(",", obfuscation) });
                }

                if (inspection.AssemblyName is { } name)
                    targetNames[name] = targetNames.GetValueOrDefault(name) + 1;
                targetReferences.Add((targetPath, inspection.AssemblyName, inspection.AssemblyReferences));

                foreach (var hit in inspection.Hits)
                {
                    hits.Add((targetPath, hit, inspection));
                }
            }
        }

        var dependencies = ReadDependencyNames(request, root, maxBytes, report.Coverage.Dependencies, reasons);
        foreach (var (targetPath, name, references) in targetReferences)
        {
            foreach (var reference in references)
            {
                if (reference == name || IsTrusted(reference, trusted)) continue;
                var candidates = targetNames.GetValueOrDefault(reference) + dependencies.GetValueOrDefault(reference);
                if (candidates == 1) continue;
                if (candidates > 1)
                {
                    reasons.Add(new ReasonEntry { Code = "reference-ambiguous", Path = targetPath, Detail = reference });
                }
                else if (gameAssemblyNames.Contains(reference) || gameProvided.Any(p => Matches(reference, p)))
                {
                    if (seenGameReferences.Add(reference + "\n" + targetPath))
                        gameReferences.Add(new ReferenceEntry { Assembly = reference, ReferencedBy = targetPath });
                    continue;
                }
                else if (rules.KnownLibraryReferences.Any(p => Matches(reference, p)))
                {
                    // A well-known library the mod does not ship: listed, but not a reason to call coverage partial.
                    if (seenKnownLibraryReferences.Add(reference + "\n" + targetPath))
                        knownLibraryReferences.Add(new ReferenceEntry { Assembly = reference, ReferencedBy = targetPath });
                    continue;
                }
                if (unresolved.Add(reference + "\n" + targetPath))
                    unresolvedList.Add(new ReferenceEntry { Assembly = reference, ReferencedBy = targetPath });
            }
        }

        foreach (var result in report.Coverage.Targets.Where(t => t.Status != "analyzed"))
        {
            reasons.Add(new ReasonEntry { Code = "target-" + result.Status, Path = result.Path, Detail = result.Reason });
        }

        report.Coverage.GameProvidedReferences = gameReferences.OrderBy(r => r.Assembly, StringComparer.Ordinal).ThenBy(r => r.ReferencedBy, StringComparer.Ordinal).ToList();
        if (knownLibraryReferences.Count > 0)
            report.Coverage.KnownLibraryReferences = knownLibraryReferences.OrderBy(r => r.Assembly, StringComparer.Ordinal).ThenBy(r => r.ReferencedBy, StringComparer.Ordinal).ToList();
        report.Coverage.UnresolvedReferences = unresolvedList.OrderBy(r => r.Assembly, StringComparer.Ordinal).ThenBy(r => r.ReferencedBy, StringComparer.Ordinal).ToList();
        foreach (var reference in report.Coverage.UnresolvedReferences)
        {
            reasons.Add(new ReasonEntry { Code = "reference-unresolved", Path = reference.ReferencedBy, Detail = reference.Assembly });
        }

        foreach (var native in (request.NativeFiles ?? new List<string>()).OrderBy(p => p, StringComparer.Ordinal))
        {
            report.Coverage.NativeFiles.Add(new NativeEntry { Path = native });
            reasons.Add(new ReasonEntry { Code = "native-binary-uncovered", Path = native });
        }

        var survey = ModFolderSurvey.Run(request.ModRoot);
        if (request.ModRoot is not null && !survey.Surveyed)
        {
            reasons.Add(new ReasonEntry { Code = "folder-survey-unavailable" });
        }

        foreach (var code in survey.CodeFiles)
        {
            report.Coverage.NativeFiles.Add(new NativeEntry { Path = code.Path, Reason = code.Reason });
            reasons.Add(new ReasonEntry { Code = code.Reason, Path = code.Path });
        }

        if (survey.Truncated)
        {
            reasons.Add(new ReasonEntry { Code = "folder-survey-limit", Detail = ModFolderSurvey.MaxEntries.ToString(System.Globalization.CultureInfo.InvariantCulture) });
        }

        if (survey.Unreadable > 0)
        {
            reasons.Add(new ReasonEntry { Code = "folder-survey-unreadable", Detail = survey.Unreadable.ToString(System.Globalization.CultureInfo.InvariantCulture) });
        }

        report.Findings = BuildFindings(hits, request, rules, report, reasons);
        Finish(report, request, reasons, scopeAvailable);
        return report;
    }

    private static string? Validate(ScanRequest request)
    {
        if (request.SchemaVersion != Wire.SchemaVersion) return "unsupported-schema";
        if (string.IsNullOrWhiteSpace(request.RequestId) || request.RequestId.Length > 128) return "request-invalid";
        if (string.IsNullOrWhiteSpace(request.GameId)) return "request-invalid";
        if (string.IsNullOrWhiteSpace(request.InputRoot) || !Path.IsPathRooted(request.InputRoot)) return "input-root-invalid";
        if (!Directory.Exists(request.InputRoot)) return "input-root-missing";
        return null;
    }

    private static Dictionary<string, int> ReadDependencyNames(
        ScanRequest request,
        string root,
        long maxBytes,
        List<DependencyResult> results,
        List<ReasonEntry> reasons)
    {
        var resolved = new Dictionary<string, int>(StringComparer.Ordinal);
        var index = 0;
        foreach (var dependency in request.Dependencies ?? new List<DependencyInput>())
        {
            var result = new DependencyResult { Path = dependency.Path ?? "" };
            results.Add(result);
            if (index++ >= MaxDependencies)
            {
                result.Status = "rejected";
                reasons.Add(new ReasonEntry { Code = "dependency-rejected", Path = result.Path, Detail = "count-limit" });
                continue;
            }

            if (!dependency.Captured)
            {
                result.Status = dependency.Reason == "missing" ? "missing" : "rejected";
                reasons.Add(new ReasonEntry { Code = "dependency-" + result.Status, Path = result.Path, Detail = dependency.Reason });
                continue;
            }

            using var stream = OpenStagedStream(root, dependency.Path, maxBytes, out var status, out var reason);
            if (stream is null)
            {
                result.Status = status;
                reasons.Add(new ReasonEntry { Code = "dependency-" + status, Path = result.Path, Detail = reason });
                continue;
            }

            var inspection = AssemblyInspector.InspectReference(stream);
            if (inspection.State != InspectionState.Analyzed || inspection.AssemblyName is null)
            {
                result.Status = inspection.State == InspectionState.Corrupt ? "corrupt" : "notManaged";
                reasons.Add(new ReasonEntry { Code = "dependency-" + result.Status, Path = result.Path, Detail = inspection.Reason });
                continue;
            }

            result.Status = "resolved";
            result.Assembly = inspection.AssemblyName;
            resolved[inspection.AssemblyName] = resolved.GetValueOrDefault(inspection.AssemblyName) + 1;
        }

        return resolved;
    }

    /// <summary>The allowlist entry whose SHA-256 equals the whole staged file, or null. Leaves the stream at its start.</summary>
    private static AllowlistEntry? FindAllowlisted(Stream stream, RulePack rules)
    {
        if (rules.Allowlist.Count == 0 || !stream.CanSeek) return null;
        stream.Position = 0;
        var sha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(stream)).ToLowerInvariant();
        stream.Position = 0;
        return rules.Allowlist.GetValueOrDefault(sha);
    }

    /// <summary>Reads only the assembly's identity. The findings are the entry's one reported rule, if it names one.</summary>
    private static InspectionResult InspectKnown(Stream stream, AllowlistEntry entry)
    {
        var inspection = AssemblyInspector.InspectReference(stream);
        if (inspection.State == InspectionState.Analyzed && entry.ReportAs is not null)
        {
            var label = entry.Version is null ? entry.Name : entry.Name + " " + entry.Version;
            inspection.Hits.Add(AllowlistHit.For(entry, "allowlisted assembly " + entry.Id + ": " + label, "Assembly"));
        }

        return inspection;
    }

    /// <summary>Opens a staged file as a read-only stream after checking its path and size. Nothing outside the root is opened.</summary>
    private static Stream? OpenStagedStream(string root, string? relative, long maxBytes, out string status, out string? reason)
    {
        var path = StagedPath.Resolve(root, relative);
        if (path is null)
        {
            status = "rejected";
            reason = "unsafe-path";
            return null;
        }

        var info = new FileInfo(path);
        if (!info.Exists)
        {
            status = "missing";
            reason = "missing";
            return null;
        }

        if ((info.Attributes & FileAttributes.ReparsePoint) != 0 || info.LinkTarget is not null)
        {
            status = "rejected";
            reason = "link";
            return null;
        }

        if (info.Length > maxBytes)
        {
            status = "tooLarge";
            reason = "size-limit";
            return null;
        }

        try
        {
            var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 64 * 1024, FileOptions.RandomAccess);
            if (stream.Length > maxBytes)
            {
                stream.Dispose();
                status = "tooLarge";
                reason = "size-limit";
                return null;
            }

            status = "analyzed";
            reason = null;
            return stream;
        }
        catch (IOException)
        {
            status = "unreadable";
            reason = "io-error";
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            status = "unreadable";
            reason = "access-denied";
            return null;
        }
    }

    /// <summary>Most files read from the game directories; a game has a few hundred assemblies, so this is generous.</summary>
    private const int MaxGameAssemblyFiles = 4096;

    /// <summary>
    /// The assembly names (file name without <c>.dll</c>) found at the top level of the given game directories.
    /// Names only: the files are neither opened nor loaded. A directory that is relative, missing or unreadable is
    /// skipped, because a game that is not installed must not fail a scan.
    /// </summary>
    private static HashSet<string> ListGameAssemblyNames(IReadOnlyList<string>? roots)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seen = 0;
        foreach (var directory in roots ?? Array.Empty<string>())
        {
            if (string.IsNullOrWhiteSpace(directory) || !Path.IsPathRooted(directory)) continue;
            try
            {
                foreach (var file in Directory.EnumerateFiles(directory, "*.dll", SearchOption.TopDirectoryOnly))
                {
                    if (++seen > MaxGameAssemblyFiles) return names;
                    names.Add(Path.GetFileNameWithoutExtension(file));
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                // Not installed or not readable: the references stay unresolved, as without the directory.
            }
        }

        return names;
    }

    private static bool IsTrusted(string assembly, IReadOnlyList<string> prefixes) =>
        prefixes.Any(p => Matches(assembly, p));

    private static bool Matches(string assembly, string prefix) =>
        assembly == prefix || assembly.StartsWith(prefix + ".", StringComparison.Ordinal);

    /// <summary>Obfuscation rules that conceal content (packed data, an obfuscator's own marker). A name or flow rule next to one of them is no coincidence.</summary>
    private static readonly string[] ConcealmentRules = ["SD-OBFUSC-002", "SD-OBFUSC-003", "SD-OBFUSC-004", "SD-OBFUSC-006"];

    /// <summary>The two structural rules: they raise each other as well.</summary>
    private static readonly string[] StructuralRules = ["SD-OBFUSC-009", "SD-OBFUSC-010"];

    /// <summary>
    /// The other obfuscation rules that raise a renamed-identifier or control-flow-flattening finding to critical:
    /// a concealment rule in the same assembly, or the other structural rule. Alone, either rule stays a warning,
    /// because a name pattern or a dispatcher can be a legitimate author's habit; two independent signs cannot.
    /// </summary>
    private static List<string> CorroboratingRules(Rule rule, HashSet<string>? assemblyRules)
    {
        if (assemblyRules is null || !StructuralRules.Contains(rule.Id, StringComparer.Ordinal)) return [];
        return ConcealmentRules.Concat(StructuralRules)
            .Where(id => id != rule.Id && assemblyRules.Contains(id))
            .OrderBy(id => id, StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>Rules that show an assembly can load code it does not carry in the open. Next to opaque data they are a sign of concealment.</summary>
    private static readonly string[] LoaderRules = ["SD-DYNLOAD-001", "SD-DYNLOAD-003", "SD-PAYLOAD-001"];

    /// <summary>
    /// The severity of a hit. A rule with a <c>standaloneSeverity</c> keeps its full severity only when the assembly has
    /// another sign of concealment or dynamic loading, or when the game records its own verdict for the rule; alone it
    /// is graded lower, because opaque data on its own is also how mods ship their own binary formats.
    /// </summary>
    private static string? SeverityFor(RawHit hit, List<string> corroborated, string gameId, HashSet<string>? assemblyRules)
    {
        if (hit.Loose) return "notice";
        if (corroborated.Count > 0) return "critical";
        var rule = hit.Rule;
        if (rule.StandaloneSeverity is not null && !rule.GameVerdicts.ContainsKey(gameId)
            && !ConcealmentRules.Concat(StructuralRules).Concat(LoaderRules).Any(id => id != rule.Id && assemblyRules?.Contains(id) == true))
            return rule.StandaloneSeverity;
        return rule.GameSeverities.GetValueOrDefault(gameId) ?? rule.Severity;
    }

    /// <summary>
    /// Folds the hits of rules marked <c>foldPerTarget</c>: one hit per assembly and matched target, the first by method
    /// and IL offset, with the number of hits it stands for. Other rules pass through unchanged.
    /// </summary>
    private static List<(string Path, RawHit Hit, InspectionResult Inspection, int? Occurrences)> Fold(List<(string Path, RawHit Hit, InspectionResult Inspection)> hits)
    {
        var result = new List<(string, RawHit, InspectionResult, int?)>(hits.Count);
        var groups = new Dictionary<(string, string, string), List<(string Path, RawHit Hit, InspectionResult Inspection)>>();
        foreach (var entry in hits)
        {
            if (!entry.Hit.Rule.FoldPerTarget || entry.Hit.Loose)
            {
                result.Add((entry.Path, entry.Hit, entry.Inspection, null));
                continue;
            }

            var key = (entry.Path, entry.Hit.Rule.Id, entry.Hit.MatchedTarget);
            if (!groups.TryGetValue(key, out var list)) groups[key] = list = new();
            list.Add(entry);
        }

        foreach (var list in groups.Values)
        {
            var first = list
                .OrderBy(e => e.Hit.MethodToken, StringComparer.Ordinal)
                .ThenBy(e => e.Hit.IlOffset ?? -1)
                .First();
            result.Add((first.Path, first.Hit, first.Inspection, list.Count > 1 ? list.Count : null));
        }

        return result;
    }

    /// <summary>
    /// Where a hit sits. Code inside an async method or an iterator is reported under the method the author wrote,
    /// not under the compiler's state machine; the token and signature stay those of the method that holds the code,
    /// and <c>generatedFrom</c> names that method so the evidence can still be found.
    /// </summary>
    private static MethodLocation Locate(RawHit hit)
    {
        var location = new MethodLocation
        {
            DeclaringType = hit.DeclaringType,
            Name = hit.MethodName,
            Signature = hit.MethodSignature,
            Token = hit.MethodToken,
        };
        if (hit.MethodName.Length > 0 && GeneratedNames.TryResolveStateMachine(hit.DeclaringType, out var authorType, out var authorMethod))
        {
            location.GeneratedFrom = hit.DeclaringType + "." + hit.MethodName;
            location.DeclaringType = authorType;
            location.Name = authorMethod;
        }

        return location;
    }

    private static List<FindingResult> BuildFindings(
        List<(string Path, RawHit Hit, InspectionResult Inspection)> hits,
        ScanRequest request,
        RulePack rules,
        ScanReport report,
        List<ReasonEntry> reasons)
    {
        var declaredKnown = report.CapabilityDeclarationStatus == "known";
        var declared = new HashSet<string>(report.DeclaredCapabilities, StringComparer.OrdinalIgnoreCase);

        var corroboration = hits
            .Where(h => h.Hit.Rule.Category == "obfuscation" || LoaderRules.Contains(h.Hit.Rule.Id, StringComparer.Ordinal))
            .GroupBy(h => h.Path, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.Select(h => h.Hit.Rule.Id).ToHashSet(StringComparer.Ordinal), StringComparer.Ordinal);

        var findings = Fold(hits).Select(entry =>
        {
            var hit = entry.Hit;
            var corroborated = hit.Loose ? [] : CorroboratingRules(hit.Rule, corroboration.GetValueOrDefault(entry.Path));
            return new FindingResult
            {
                RuleId = hit.Rule.Id,
                Category = hit.Rule.Category,
                ExplanationKey = hit.Rule.ExplanationKey,
                Assembly = entry.Path,
                ModuleName = entry.Inspection.ModuleName,
                ModuleMvid = entry.Inspection.ModuleMvid,
                Method = Locate(hit),
                IlOffset = hit.IlOffset,
                MatchedTarget = corroborated.Count == 0 ? hit.MatchedTarget : hit.MatchedTarget + " [corroborated by " + string.Join(", ", corroborated) + "]",
                MetadataLocation = hit.MetadataLocation,
                CapabilityComparison = Compare(rules, report.GameId, hit.Rule.Id, declaredKnown, declared),
                Severity = SeverityFor(hit, corroborated, report.GameId, corroboration.GetValueOrDefault(entry.Path)),
                Tags = hit.Rule.Tags.Count == 0 ? null : hit.Rule.Tags.ToList(),
                Source = hit.Rule.Source is null ? null : hit.Rule.Source.Name + ": " + hit.Rule.Source.Rule,
                GameVerdict = hit.Loose ? null : hit.Rule.GameVerdicts.GetValueOrDefault(report.GameId),
                Occurrences = entry.Occurrences,
            };
        })
        .OrderBy(f => f.Assembly, StringComparer.Ordinal)
        .ThenBy(f => f.Method.Token, StringComparer.Ordinal)
        .ThenBy(f => f.IlOffset ?? -1)
        .ThenBy(f => f.RuleId, StringComparer.Ordinal)
        .ThenBy(f => f.MatchedTarget, StringComparer.Ordinal)
        .ToList();

        if (findings.Count > MaxFindings)
        {
            findings = findings.Take(MaxFindings).ToList();
            report.Diagnostics.Add(new Diagnostic { Code = "findings-truncated", Detail = MaxFindings.ToString() });
            reasons.Add(new ReasonEntry { Code = "findings-truncated", Detail = MaxFindings.ToString() });
        }

        return findings;
    }

    /// <summary>
    /// The capability comparison for one finding. Unavailable declarations come first; a known declaration
    /// without a confirmed mapping is unmapped. Nothing falls back to another game's mapping.
    /// </summary>
    private static CapabilityComparison Compare(RulePack rules, string gameId, string ruleId, bool declaredKnown, HashSet<string> declared)
    {
        if (!declaredKnown) return new CapabilityComparison { Status = "unavailable" };

        var capability = rules.MappedCapability(gameId, ruleId);
        if (capability is null) return new CapabilityComparison { Status = "unmapped" };

        return new CapabilityComparison
        {
            Status = declared.Contains(capability) ? "declared" : "undeclared",
            Capability = capability,
        };
    }

    private static void Finish(ScanReport report, ScanRequest request, List<ReasonEntry> reasons, bool scopeAvailable)
    {
        var coverage = report.Coverage;
        coverage.Reasons = reasons
            .OrderBy(r => r.Code, StringComparer.Ordinal)
            .ThenBy(r => r.Path, StringComparer.Ordinal)
            .ThenBy(r => r.Detail, StringComparer.Ordinal)
            .ToList();

        var analyzed = coverage.Targets.Count(t => t.Status == "analyzed");
        coverage.AnalyzedEntries = analyzed;
        coverage.SkippedEntries = coverage.Targets.Count(t => t.Status != "analyzed") + coverage.NativeFiles.Count;

        if (!scopeAvailable)
        {
            report.Outcome = "completed";
            coverage.Status = "notAnalyzed";
            var reason = request.Scope?.Source is null or "unavailable" ? "scope-unavailable" : "no-managed-targets";
            var detail = request.Scope?.Reason;
            coverage.Reasons.Insert(0, new ReasonEntry { Code = reason, Detail = detail });
            return;
        }

        if (analyzed == 0)
        {
            report.Outcome = "failed";
            coverage.Status = "notAnalyzed";
            return;
        }

        report.Outcome = "completed";
        coverage.Status = coverage.Reasons.Count > 0 ? "partial" : "complete";
    }
}

/// <summary>Resolves a manifest-relative path under the staged input root, refusing anything unsafe.</summary>
internal static class StagedPath
{
    public static string? Resolve(string root, string? relative)
    {
        if (string.IsNullOrWhiteSpace(relative)) return null;
        if (Path.IsPathRooted(relative) || relative.Contains(':') || relative.StartsWith('/') || relative.StartsWith('\\'))
            return null;

        var segments = relative.Split('/', '\\');
        if (segments.Any(s => s.Length == 0 || s == "." || s == ".."))
            return null;

        var path = Path.GetFullPath(Path.Combine(root, Path.Combine(segments)));
        var prefix = root.EndsWith(Path.DirectorySeparatorChar) ? root : root + Path.DirectorySeparatorChar;
        return path.StartsWith(prefix, StringComparison.Ordinal) ? path : null;
    }
}
