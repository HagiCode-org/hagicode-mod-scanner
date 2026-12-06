using System.Text.Json;
using System.Text.Json.Serialization;

namespace SuperDucky.Scanner.Protocol;

/// <summary>
/// Versioned wire types shared by the analyze and snippet operations. The main process owns the
/// identity, snapshot and freshness fields; the Scanner only echoes them back so the main process can
/// reject a report that does not match the request it sent.
/// </summary>
public static class Wire
{
    public const int SchemaVersion = 1;

    public static readonly JsonSerializerOptions Options = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        PropertyNameCaseInsensitive = false,
    };
}

public sealed class ModRef
{
    [JsonPropertyName("source")] public string Source { get; set; } = "";
    [JsonPropertyName("id")] public string Id { get; set; } = "";
}

public sealed class ScopeInput
{
    /// <summary>declared | discovered | unavailable</summary>
    [JsonPropertyName("source")] public string Source { get; set; } = "unavailable";
    /// <summary>Reason code when the scope is unavailable or empty (for example no-manifest).</summary>
    [JsonPropertyName("reason")] public string? Reason { get; set; }
    [JsonPropertyName("targets")] public List<TargetInput> Targets { get; set; } = new();
    [JsonPropertyName("inputs")] public List<ScopeFileInput> Inputs { get; set; } = new();
}

public sealed class ScopeFileInput
{
    [JsonPropertyName("path")] public string Path { get; set; } = "";
    [JsonPropertyName("sha256")] public string? Sha256 { get; set; }
    [JsonPropertyName("reason")] public string? Reason { get; set; }
}

/// <summary>A managed-target entry, path relative to the staged input root.</summary>
public sealed class TargetInput
{
    [JsonPropertyName("path")] public string Path { get; set; } = "";
    /// <summary>False when the main process rejected or could not stage the entry; Reason then says why.</summary>
    [JsonPropertyName("captured")] public bool Captured { get; set; } = true;
    [JsonPropertyName("reason")] public string? Reason { get; set; }
    /// <summary>Optional file role: mod (default) or library (bundled dependency resolved for references only).</summary>
    [JsonPropertyName("role")] public string? Role { get; set; }
}

public sealed class DependencyInput
{
    [JsonPropertyName("path")] public string Path { get; set; } = "";
    [JsonPropertyName("captured")] public bool Captured { get; set; } = true;
    [JsonPropertyName("reason")] public string? Reason { get; set; }
}

public sealed class CapabilityInput
{
    /// <summary>known | unavailable</summary>
    [JsonPropertyName("status")] public string Status { get; set; } = "unavailable";
    [JsonPropertyName("declared")] public List<string> Declared { get; set; } = new();
}

public sealed class ScanRequest
{
    [JsonPropertyName("schemaVersion")] public int SchemaVersion { get; set; }
    [JsonPropertyName("requestId")] public string RequestId { get; set; } = "";
    [JsonPropertyName("gameId")] public string GameId { get; set; } = "";
    [JsonPropertyName("modRef")] public ModRef ModRef { get; set; } = new();
    [JsonPropertyName("snapshotId")] public string SnapshotId { get; set; } = "";
    /// <summary>Absolute path of the per-run private directory that holds the staged inputs.</summary>
    [JsonPropertyName("inputRoot")] public string InputRoot { get; set; } = "";
    [JsonPropertyName("scope")] public ScopeInput Scope { get; set; } = new();
    [JsonPropertyName("dependencies")] public List<DependencyInput> Dependencies { get; set; } = new();
    /// <summary>Mod-local native binaries the main process inventoried; reported as uncovered.</summary>
    [JsonPropertyName("nativeFiles")] public List<string> NativeFiles { get; set; } = new();
    /// <summary>Reference assembly name prefixes the game supplies at run time. Recorded, not resolved.</summary>
    [JsonPropertyName("gameProvidedReferences")] public List<string> GameProvidedReferences { get; set; } = new();
    /// <summary>
    /// Absolute directories of the game's own managed assemblies (for example the game's Managed folder). A reference
    /// whose name is a <c>*.dll</c> in one of them counts as game-provided. Only file names are listed: nothing in
    /// these directories is read or loaded, and the paths are not echoed in the report. A relative, missing or
    /// unreadable directory is skipped without an error.
    /// </summary>
    [JsonPropertyName("gameAssemblyRoots")] public List<string> GameAssemblyRoots { get; set; } = new();
    /// <summary>
    /// Absolute path of the real mod folder. The Scanner walks it to tell assemblies from other files by content: a
    /// file with a non-assembly name that starts like a PE, ELF or Mach-O image is reported as uncovered code. At
    /// most a header of each file is read; links are not followed; the path is not echoed in the report. Without it
    /// no survey runs; a path that is relative or missing is reported as an unavailable survey.
    /// </summary>
    [JsonPropertyName("modRoot")] public string? ModRoot { get; set; }
    /// <summary>Per-input SHA-256 from the main process, echoed in the report.</summary>
    [JsonPropertyName("fingerprints")] public Dictionary<string, string> Fingerprints { get; set; } = new();
    [JsonPropertyName("capabilities")] public CapabilityInput Capabilities { get; set; } = new();
    [JsonPropertyName("maxAssemblyBytes")] public long? MaxAssemblyBytes { get; set; }
}

public sealed class ReasonEntry
{
    [JsonPropertyName("code")] public string Code { get; set; } = "";
    [JsonPropertyName("path")] public string? Path { get; set; }
    [JsonPropertyName("detail")] public string? Detail { get; set; }
}

public sealed class TargetResult
{
    [JsonPropertyName("path")] public string Path { get; set; } = "";
    /// <summary>analyzed | missing | corrupt | notManaged | rejected | tooLarge</summary>
    [JsonPropertyName("status")] public string Status { get; set; } = "";
    [JsonPropertyName("reason")] public string? Reason { get; set; }
    [JsonPropertyName("role")] public string? Role { get; set; }
    [JsonPropertyName("methodsAnalyzed")] public int MethodsAnalyzed { get; set; }
    [JsonPropertyName("methodsSkipped")] public int MethodsSkipped { get; set; }
}

public sealed class DependencyResult
{
    [JsonPropertyName("path")] public string Path { get; set; } = "";
    /// <summary>resolved | missing | corrupt | notManaged | rejected</summary>
    [JsonPropertyName("status")] public string Status { get; set; } = "";
    [JsonPropertyName("assembly")] public string? Assembly { get; set; }
}

public sealed class ReferenceEntry
{
    [JsonPropertyName("assembly")] public string Assembly { get; set; } = "";
    [JsonPropertyName("referencedBy")] public string ReferencedBy { get; set; } = "";
}

public sealed class NativeEntry
{
    [JsonPropertyName("path")] public string Path { get; set; } = "";
    [JsonPropertyName("reason")] public string Reason { get; set; } = "native-binary-uncovered";
}

public sealed class CoverageResult
{
    /// <summary>complete | partial | notAnalyzed</summary>
    [JsonPropertyName("status")] public string Status { get; set; } = "notAnalyzed";
    [JsonPropertyName("reasons")] public List<ReasonEntry> Reasons { get; set; } = new();
    [JsonPropertyName("targets")] public List<TargetResult> Targets { get; set; } = new();
    [JsonPropertyName("dependencies")] public List<DependencyResult> Dependencies { get; set; } = new();
    [JsonPropertyName("analyzedEntries")] public int AnalyzedEntries { get; set; }
    [JsonPropertyName("skippedEntries")] public int SkippedEntries { get; set; }
    [JsonPropertyName("unresolvedReferences")] public List<ReferenceEntry> UnresolvedReferences { get; set; } = new();
    [JsonPropertyName("gameProvidedReferences")] public List<ReferenceEntry> GameProvidedReferences { get; set; } = new();
    /// <summary>
    /// References to well-known libraries (such as 0Harmony) that the mod does not ship. Listed, but they are not a
    /// coverage reason: the library is not the mod's own code. Absent when the pack names none or none is referenced.
    /// </summary>
    [JsonPropertyName("knownLibraryReferences")] public List<ReferenceEntry>? KnownLibraryReferences { get; set; }
    [JsonPropertyName("nativeFiles")] public List<NativeEntry> NativeFiles { get; set; } = new();
}

public sealed class MethodLocation
{
    [JsonPropertyName("declaringType")] public string DeclaringType { get; set; } = "";
    [JsonPropertyName("name")] public string Name { get; set; } = "";
    [JsonPropertyName("signature")] public string Signature { get; set; } = "";
    /// <summary>Hex metadata token of the containing MethodDef, for example 0x06000012.</summary>
    [JsonPropertyName("token")] public string Token { get; set; } = "";
    /// <summary>
    /// Set when the code sits in a compiler-generated state machine (an async method or an iterator):
    /// <c>declaringType</c> and <c>name</c> then name the method the author wrote, and this holds the generated
    /// type and method that carry the code, for example <c>Fx.Entry/&lt;Run&gt;d__0.MoveNext</c>. Absent otherwise.
    /// </summary>
    [JsonPropertyName("generatedFrom")] public string? GeneratedFrom { get; set; }
}

public sealed class CapabilityComparison
{
    /// <summary>declared | undeclared | unmapped | unavailable</summary>
    [JsonPropertyName("status")] public string Status { get; set; } = "";
    [JsonPropertyName("capability")] public string? Capability { get; set; }
}

public sealed class FindingResult
{
    [JsonPropertyName("ruleId")] public string RuleId { get; set; } = "";
    [JsonPropertyName("category")] public string Category { get; set; } = "";
    [JsonPropertyName("explanationKey")] public string ExplanationKey { get; set; } = "";
    /// <summary>Target path, relative to the input root.</summary>
    [JsonPropertyName("assembly")] public string Assembly { get; set; } = "";
    [JsonPropertyName("moduleName")] public string ModuleName { get; set; } = "";
    [JsonPropertyName("moduleMvid")] public string ModuleMvid { get; set; } = "";
    [JsonPropertyName("method")] public MethodLocation Method { get; set; } = new();
    /// <summary>IL offset of the matched instruction; absent for declaration-only (P/Invoke) evidence.</summary>
    [JsonPropertyName("ilOffset")] public int? IlOffset { get; set; }
    /// <summary>Matched API, for example System.Diagnostics.Process.Start or module!entry for P/Invoke.</summary>
    [JsonPropertyName("matchedTarget")] public string MatchedTarget { get; set; } = "";
    /// <summary>Hex token of the MemberRef or MethodDef that carries the declaration, when applicable.</summary>
    [JsonPropertyName("metadataLocation")] public string? MetadataLocation { get; set; }
    [JsonPropertyName("capabilityComparison")] public CapabilityComparison CapabilityComparison { get; set; } = new();
    /// <summary>notice | warning | critical. Absent when the rule pack does not grade the rule.</summary>
    [JsonPropertyName("severity")] public string? Severity { get; set; }
    /// <summary>
    /// What the game's own mod loader does with this evidence: refused (it will not enable the mod) or retiring
    /// (allowed today, announced for removal). Absent when the pack records no verdict for the report's game.
    /// </summary>
    [JsonPropertyName("gameVerdict")] public string? GameVerdict { get; set; }
    /// <summary>Technique identifiers the rule is filed under, such as attack:T1027 or mbc:C0027.001. Absent when the rule has none.</summary>
    [JsonPropertyName("tags")] public List<string>? Tags { get; set; }
    /// <summary>The outside rule library and rule this finding was inherited from, such as "capa-rules: send keystrokes". Absent for rules written here.</summary>
    [JsonPropertyName("source")] public string? Source { get; set; }
    /// <summary>
    /// How many matches of this rule and target in the same assembly this finding stands for, when the rule folds them
    /// (the finding then names the first one). Absent when the finding is a single match.
    /// </summary>
    [JsonPropertyName("occurrences")] public int? Occurrences { get; set; }
}

public sealed class Diagnostic
{
    [JsonPropertyName("code")] public string Code { get; set; } = "";
    [JsonPropertyName("detail")] public string? Detail { get; set; }
}

public sealed class ScanReport
{
    [JsonPropertyName("schemaVersion")] public int SchemaVersion { get; set; } = Wire.SchemaVersion;
    [JsonPropertyName("scannerVersion")] public string ScannerVersion { get; set; } = "";
    [JsonPropertyName("ruleSetVersion")] public string RuleSetVersion { get; set; } = "";
    [JsonPropertyName("requestId")] public string RequestId { get; set; } = "";
    /// <summary>completed | failed | cancelled</summary>
    [JsonPropertyName("outcome")] public string Outcome { get; set; } = "failed";
    [JsonPropertyName("diagnostics")] public List<Diagnostic> Diagnostics { get; set; } = new();
    [JsonPropertyName("coverage")] public CoverageResult Coverage { get; set; } = new();
    [JsonPropertyName("findings")] public List<FindingResult> Findings { get; set; } = new();
    [JsonPropertyName("gameId")] public string GameId { get; set; } = "";
    [JsonPropertyName("modRef")] public ModRef ModRef { get; set; } = new();
    [JsonPropertyName("snapshotId")] public string SnapshotId { get; set; } = "";
    [JsonPropertyName("fingerprints")] public Dictionary<string, string> Fingerprints { get; set; } = new();
    [JsonPropertyName("scopeSource")] public string ScopeSource { get; set; } = "unavailable";
    [JsonPropertyName("declaredCapabilities")] public List<string> DeclaredCapabilities { get; set; } = new();
    /// <summary>known | unavailable</summary>
    [JsonPropertyName("capabilityDeclarationStatus")] public string CapabilityDeclarationStatus { get; set; } = "unavailable";
}

/// <summary>On-demand decompilation request. The main process has already verified the inputs.</summary>
public sealed class SnippetRequest
{
    [JsonPropertyName("schemaVersion")] public int SchemaVersion { get; set; }
    [JsonPropertyName("requestId")] public string RequestId { get; set; } = "";
    [JsonPropertyName("inputRoot")] public string InputRoot { get; set; } = "";
    /// <summary>Assembly path relative to the input root.</summary>
    [JsonPropertyName("assembly")] public string Assembly { get; set; } = "";
    /// <summary>Hex MethodDef token from the finding, for example 0x06000012.</summary>
    [JsonPropertyName("methodToken")] public string MethodToken { get; set; } = "";
    [JsonPropertyName("dependencies")] public List<string> Dependencies { get; set; } = new();
}

public sealed class SnippetResult
{
    [JsonPropertyName("schemaVersion")] public int SchemaVersion { get; set; } = Wire.SchemaVersion;
    [JsonPropertyName("requestId")] public string RequestId { get; set; } = "";
    [JsonPropertyName("ok")] public bool Ok { get; set; }
    [JsonPropertyName("csharp")] public string? CSharp { get; set; }
    /// <summary>Stable reason code when ok is false.</summary>
    [JsonPropertyName("reason")] public string? Reason { get; set; }
}
