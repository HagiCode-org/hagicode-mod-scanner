using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using SuperDucky.Scanner.Rules;

namespace SuperDucky.Scanner.Analysis;

/// <summary>A rule match before the engine adds the game's capability comparison.</summary>
internal sealed class RawHit
{
    public required Rule Rule { get; init; }
    public required string DeclaringType { get; init; }
    public required string MethodName { get; init; }
    public required string MethodSignature { get; init; }
    public required string MethodToken { get; init; }
    public int? IlOffset { get; init; }
    public required string MatchedTarget { get; init; }
    public string? MetadataLocation { get; init; }
}

internal enum InspectionState
{
    Analyzed,
    Corrupt,
    NotManaged,
}

internal sealed class InspectionResult
{
    public required InspectionState State { get; init; }
    public string? Reason { get; init; }
    public string? AssemblyName { get; init; }
    public string ModuleName { get; init; } = "";
    public string ModuleMvid { get; init; } = "";
    public List<string> AssemblyReferences { get; init; } = new();
    public int MethodsAnalyzed { get; init; }
    public int MethodsSkipped { get; init; }
    public List<string> UndecodableMethodTokens { get; init; } = new();
    public List<RawHit> Hits { get; init; } = new();

    public static InspectionResult Failed(InspectionState state, string reason) =>
        new() { State = state, Reason = reason };
}

/// <summary>
/// Reads one assembly as data: PE headers, metadata tables and method IL. Nothing is loaded into the
/// process as code, so no static constructor or module initializer runs.
/// </summary>
internal static class AssemblyInspector
{
    public static InspectionResult Inspect(byte[] bytes, RulePack rules) =>
        InspectImage(bytes, rules);

    public static InspectionResult InspectReference(byte[] bytes) =>
        InspectImage(bytes, rules: null);

    private static InspectionResult InspectImage(byte[] bytes, RulePack? rules)
    {
        // PEReader parses its headers lazily, so the first header access (HasMetadata) can throw too.
        PEReader pe;
        bool hasMetadata;
        try
        {
            pe = new PEReader(new MemoryStream(bytes, writable: false));
            hasMetadata = pe.HasMetadata;
        }
        catch (Exception ex) when (ex is BadImageFormatException or InvalidDataException or IOException)
        {
            return InspectionResult.Failed(InspectionState.Corrupt, "not-a-pe-image");
        }

        using (pe)
        {
            if (!hasMetadata)
            {
                return InspectionResult.Failed(InspectionState.NotManaged, "native-image");
            }

            MetadataReader reader;
            try
            {
                reader = pe.GetMetadataReader();
                if (rules is null)
                {
                    return new InspectionResult
                    {
                        State = InspectionState.Analyzed,
                        AssemblyName = reader.IsAssembly ? reader.GetString(reader.GetAssemblyDefinition().Name) : null,
                    };
                }
            }
            catch (Exception ex) when (ex is BadImageFormatException or InvalidDataException)
            {
                return InspectionResult.Failed(InspectionState.Corrupt, "metadata-unreadable");
            }

            return InspectMetadata(pe, reader, rules);
        }
    }

    private static InspectionResult InspectMetadata(PEReader pe, MetadataReader reader, RulePack rules)
    {
        var module = reader.GetModuleDefinition();
        var names = MetadataNames.Instance;
        var references = reader.AssemblyReferences
            .Select(h => reader.GetString(reader.GetAssemblyReference(h).Name))
            .ToList();

        var hits = new List<RawHit>();
        var undecodable = new List<string>();
        var refs = new List<IlWalker.MethodReference>();
        var analyzed = 0;
        var skipped = 0;

        var pinvokeRules = rules.Rules.Where(r => r.Kind == RuleKind.PInvoke).ToList();
        var callRules = rules.Rules.Where(r => r.Kind == RuleKind.Call).ToList();

        foreach (var handle in reader.MethodDefinitions)
        {
            var method = reader.GetMethodDefinition(handle);
            var name = reader.GetString(method.Name);
            var declaring = MetadataNames.TypeName(reader, method.GetDeclaringType());
            var signature = MetadataNames.MethodDisplay(method.DecodeSignature(names, null), name);
            var token = TokenHex(handle);

            if (method.Attributes.HasFlag(MethodAttributes.PinvokeImpl))
            {
                var import = method.GetImport();
                var moduleName = reader.GetString(reader.GetModuleReference(import.Module).Name);
                var entry = reader.GetString(import.Name);
                foreach (var rule in pinvokeRules)
                {
                    if (!PInvokeMatches(rule, moduleName)) continue;
                    hits.Add(new RawHit
                    {
                        Rule = rule,
                        DeclaringType = declaring,
                        MethodName = name,
                        MethodSignature = signature,
                        MethodToken = token,
                        IlOffset = null,
                        MatchedTarget = moduleName + "!" + entry,
                        MetadataLocation = token,
                    });
                }
            }

            if (method.RelativeVirtualAddress == 0) continue;

            byte[] il;
            try
            {
                il = pe.GetMethodBody(method.RelativeVirtualAddress).GetILBytes() ?? Array.Empty<byte>();
            }
            catch (Exception ex) when (ex is BadImageFormatException or InvalidDataException or IndexOutOfRangeException or ArgumentOutOfRangeException)
            {
                skipped++;
                undecodable.Add(token);
                continue;
            }

            refs.Clear();
            if (!IlWalker.TryCollectMethodReferences(il, refs))
            {
                skipped++;
                undecodable.Add(token);
                continue;
            }
            analyzed++;

            foreach (var reference in refs)
            {
                var call = ResolveCall(reader, MetadataTokens.EntityHandle(reference.Token));
                if (call is null) continue;

                foreach (var rule in callRules)
                {
                    if (!CallMatches(rule, call)) continue;
                    hits.Add(new RawHit
                    {
                        Rule = rule,
                        DeclaringType = declaring,
                        MethodName = name,
                        MethodSignature = signature,
                        MethodToken = token,
                        IlOffset = reference.Offset,
                        MatchedTarget = call.TypeName + "." + call.MethodName,
                    });
                }
            }
        }

        return new InspectionResult
        {
            State = InspectionState.Analyzed,
            AssemblyName = reader.IsAssembly ? reader.GetString(reader.GetAssemblyDefinition().Name) : null,
            ModuleName = reader.GetString(module.Name),
            ModuleMvid = reader.GetGuid(module.Mvid).ToString(),
            AssemblyReferences = references,
            MethodsAnalyzed = analyzed,
            MethodsSkipped = skipped,
            UndecodableMethodTokens = undecodable,
            Hits = hits,
        };
    }

    private sealed record CallTarget(string Assembly, string TypeName, string MethodName, IReadOnlyList<string> Parameters);

    /// <summary>
    /// Resolves a call token to the referenced member. Calls to methods defined in the same module are
    /// not matched: the rules describe framework and library APIs, and a mod defining its own type with
    /// the same name must not produce a finding.
    /// </summary>
    private static CallTarget? ResolveCall(MetadataReader reader, EntityHandle handle)
    {
        if (handle.Kind == HandleKind.MethodSpecification)
        {
            var spec = reader.GetMethodSpecification((MethodSpecificationHandle)handle);
            handle = spec.Method;
        }

        if (handle.Kind != HandleKind.MemberReference) return null;

        var member = reader.GetMemberReference((MemberReferenceHandle)handle);
        if (member.Parent.Kind is HandleKind.MethodDefinition or HandleKind.ModuleReference) return null;

        var signature = member.DecodeMethodSignature(MetadataNames.Instance, null);
        var parameters = signature.ParameterTypes
            .Select(RulePack.NormalizeTypeName)
            .ToList();

        return new CallTarget(
            Assembly: MetadataNames.AssemblyOf(reader, member.Parent),
            TypeName: RulePack.NormalizeTypeName(MetadataNames.TypeName(reader, member.Parent)),
            MethodName: reader.GetString(member.Name),
            Parameters: parameters);
    }

    private static bool CallMatches(Rule rule, CallTarget call)
    {
        foreach (var match in rule.Matches)
        {
            if (match.TypeName != call.TypeName) continue;
            if (match.Methods is { Count: > 0 } && !match.Methods.Contains(call.MethodName, StringComparer.Ordinal)) continue;
            if (match.Assemblies is { Count: > 0 } && !match.Assemblies.Contains(call.Assembly, StringComparer.OrdinalIgnoreCase)) continue;
            if (match.Parameters is { Count: > 0 } && !match.Parameters.Any(p => p.SequenceEqual(call.Parameters, StringComparer.Ordinal))) continue;
            return true;
        }
        return false;
    }

    private static bool PInvokeMatches(Rule rule, string moduleName)
    {
        if (rule.Matches.Count == 0) return true;
        return rule.Matches.Any(m => m.Modules is not { Count: > 0 }
            || m.Modules.Contains(moduleName, StringComparer.OrdinalIgnoreCase));
    }

    internal static string TokenHex(EntityHandle handle) =>
        "0x" + ((uint)MetadataTokens.GetToken(handle)).ToString("X8");
}
