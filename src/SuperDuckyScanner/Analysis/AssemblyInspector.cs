using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using SuperDucky.Scanner.Rules;

namespace SuperDucky.Scanner.Analysis;

internal static class AllowlistHit
{
    /// <summary>The single finding an allowlisted binary leaves behind, so the game's verdict on it is kept.</summary>
    public static RawHit For(AllowlistEntry entry, string matchedTarget, string metadataLocation) => new()
    {
        Rule = entry.ReportAs!,
        DeclaringType = "",
        MethodName = "",
        MethodSignature = "",
        MethodToken = "",
        MatchedTarget = matchedTarget,
        MetadataLocation = metadataLocation,
    };
}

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
    /// <summary>A word-boundary string rule matched only inside a longer word: reported as a notice, with no game verdict.</summary>
    public bool Loose { get; init; }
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
    /// <summary>Tokens of P/Invoke declarations whose import could not be read; the rest of the assembly was analyzed.</summary>
    public List<string> UnreadableImportTokens { get; init; } = new();
    /// <summary>Methods whose body is native machine code, not IL. They are not analyzed and not counted as undecodable.</summary>
    public int NativeMethodBodies { get; init; }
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
        InspectImage(new MemoryStream(bytes, writable: false), rules, leaveOpen: false);

    public static InspectionResult Inspect(Stream stream, RulePack rules) =>
        InspectImage(stream, rules, leaveOpen: true);

    public static InspectionResult InspectReference(byte[] bytes) =>
        InspectImage(new MemoryStream(bytes, writable: false), rules: null, leaveOpen: false);

    public static InspectionResult InspectReference(Stream stream) =>
        InspectImage(stream, rules: null, leaveOpen: true);

    private static InspectionResult InspectImage(Stream stream, RulePack? rules, bool leaveOpen)
    {
        try
        {
            // PEReader parses its headers lazily, so the first header access (HasMetadata) can throw too.
            var options = leaveOpen ? PEStreamOptions.LeaveOpen : PEStreamOptions.Default;
            using var pe = new PEReader(stream, options);
            if (!pe.HasMetadata)
            {
                return InspectionResult.Failed(InspectionState.NotManaged, "native-image");
            }

            MetadataReader reader;
            try
            {
                reader = pe.GetMetadataReader();
                if (rules is null)
                {
                    var referenceModule = reader.GetModuleDefinition();
                    return new InspectionResult
                    {
                        State = InspectionState.Analyzed,
                        AssemblyName = reader.IsAssembly ? reader.GetString(reader.GetAssemblyDefinition().Name) : null,
                        ModuleName = reader.GetString(referenceModule.Name),
                        ModuleMvid = reader.GetGuid(referenceModule.Mvid).ToString(),
                    };
                }
            }
            catch (Exception ex) when (ex is BadImageFormatException or InvalidDataException)
            {
                return InspectionResult.Failed(InspectionState.Corrupt, "metadata-unreadable");
            }

            return InspectMetadata(pe, stream, reader, rules);
        }
        catch (Exception ex) when (ex is BadImageFormatException or InvalidDataException or IOException)
        {
            return InspectionResult.Failed(InspectionState.Corrupt, "not-a-pe-image");
        }
        finally
        {
            if (!leaveOpen) stream.Dispose();
        }
    }

    private static InspectionResult InspectMetadata(PEReader pe, Stream stream, MetadataReader reader, RulePack rules)
    {
        var module = reader.GetModuleDefinition();
        var names = MetadataNames.Instance;
        var references = reader.AssemblyReferences
            .Select(h => reader.GetString(reader.GetAssemblyReference(h).Name))
            .ToList();

        var hits = new List<RawHit>();
        var undecodable = new List<string>();
        var unreadableImports = new List<string>();
        var nativeBodies = 0;
        var instructions = new List<IlWalker.Instruction>();
        var branchTargets = new HashSet<int>();
        var analyzed = 0;
        var skipped = 0;

        var pinvokeRules = rules.Rules.Where(r => r.Kind == RuleKind.PInvoke).ToList();
        var callRules = rules.Rules.Where(r => r.Kind == RuleKind.Call).ToList();
        var detectors = new Detectors(rules, reader, stream);

        detectors.AssemblyLevel(pe, hits);
        detectors.PointerFields(hits);

        foreach (var handle in reader.MethodDefinitions)
        {
            var method = reader.GetMethodDefinition(handle);
            var name = reader.GetString(method.Name);
            var declaring = MetadataNames.TypeName(reader, method.GetDeclaringType());
            var signature = MetadataNames.MethodDisplay(method.DecodeSignature(names, null), name);
            var token = TokenHex(handle);

            if (method.Attributes.HasFlag(MethodAttributes.PinvokeImpl))
            {
                string moduleName;
                string entry;
                try
                {
                    var import = method.GetImport();
                    moduleName = reader.GetString(reader.GetModuleReference(import.Module).Name);
                    entry = reader.GetString(import.Name);
                }
                catch (Exception ex) when (ex is BadImageFormatException or InvalidDataException or ArgumentOutOfRangeException)
                {
                    // Mixed-mode (C++/CLI) assemblies can carry an import that points outside the metadata tables.
                    // That one declaration cannot be read; the rest of the assembly still can, so say so in coverage
                    // instead of calling the whole file corrupt.
                    unreadableImports.Add(token);
                    moduleName = "";
                    entry = "";
                }

                foreach (var rule in moduleName.Length == 0 ? new List<Rule>() : pinvokeRules)
                {
                    if (!PInvokeMatches(rule, moduleName, entry)) continue;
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

            // A native body (mixed-mode C++/CLI) is machine code, not IL. It cannot be read here, and it is not an
            // obfuscated method either: count it and say so once in coverage.
            if ((method.ImplAttributes & MethodImplAttributes.CodeTypeMask) is not MethodImplAttributes.IL)
            {
                nativeBodies++;
                skipped++;
                continue;
            }

            MethodBodyBlock bodyBlock;
            byte[] il;
            try
            {
                bodyBlock = pe.GetMethodBody(method.RelativeVirtualAddress);
                il = bodyBlock.GetILBytes() ?? Array.Empty<byte>();
            }
            catch (Exception ex) when (ex is BadImageFormatException or InvalidDataException or IndexOutOfRangeException or ArgumentOutOfRangeException)
            {
                skipped++;
                undecodable.Add(token);
                detectors.UndecodableMethod(new MethodInfoRef(declaring, name, signature, token, default), hits);
                continue;
            }

            var methodRef = new MethodInfoRef(declaring, name, signature, token, bodyBlock.LocalSignature);
            detectors.PointerSignature(method, methodRef, hits);

            instructions.Clear();
            branchTargets.Clear();
            if (!IlWalker.TryDecode(il, instructions, branchTargets))
            {
                skipped++;
                undecodable.Add(token);
                detectors.UndecodableMethod(methodRef, hits);
                continue;
            }
            analyzed++;

            BodyAnalysis? body = null;
            BodyAnalysis Body() => body ??= new BodyAnalysis(reader, instructions, branchTargets);

            for (var i = 0; i < instructions.Count; i++)
            {
                var ins = instructions[i];
                var isCall = ins.Code is 0x27 or 0x28 or 0x6F or 0x73 or 0xFE06 or 0xFE07;
                if (!isCall) continue;

                var call = CallMatching.ResolveCall(reader, MetadataTokens.EntityHandle(ins.Operand));
                if (call is null) continue;

                var index = i;
                foreach (var rule in callRules)
                {
                    if (!CallMatching.Matches(rule, call, () => FirstStringArgument(reader, Body(), index, call, ins))) continue;
                    hits.Add(new RawHit
                    {
                        Rule = rule,
                        DeclaringType = declaring,
                        MethodName = name,
                        MethodSignature = signature,
                        MethodToken = token,
                        IlOffset = ins.Offset,
                        MatchedTarget = call.TypeName + "." + call.MethodName,
                    });
                }
            }

            if (detectors.NeedsBodyAnalysis) detectors.Body(Body(), methodRef, hits);
        }

        detectors.EndOfAssembly(hits);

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
            UnreadableImportTokens = unreadableImports,
            NativeMethodBodies = nativeBodies,
            Hits = ApplySuppression(hits),
        };
    }

    /// <summary>The literal text of a call's first string argument, or null when it is not a literal the Scanner can see.</summary>
    private static string? FirstStringArgument(MetadataReader reader, BodyAnalysis body, int index, CallTarget call, IlWalker.Instruction ins)
    {
        var total = call.Parameters.Count + (call.HasThis && ins.Code != 0x73 ? 1 : 0);
        var argument = call.HasThis && ins.Code != 0x73 ? 1 : 0;
        var producer = body.ResolveThroughLocals(body.FindProducer(index, argument, total));
        if (producer < 0) return null;

        var prodIns = body.Instructions[producer];
        if (BodyAnalysis.IsLdstr(prodIns))
        {
            return SafeUserString(body, prodIns);
        }

        // Handle simple static string.Format("https://...", x) and string.Concat("https://...", x) prefixes.
        if (prodIns.Code is 0x28 or 0x6F)
        {
            var nested = CallMatching.ResolveCall(reader, MetadataTokens.EntityHandle(prodIns.Operand));
            if (nested is { TypeName: "System.String", MethodName: "Format" or "Concat", HasThis: false }
                && nested.Parameters.Count > 0)
            {
                var argIdx = nested.MethodName == "Format" && nested.Parameters[0] == "System.IFormatProvider" ? 1 : 0;
                if (argIdx < nested.Parameters.Count && nested.Parameters[argIdx] is "System.String" or "System.Object")
                {
                    var inner = body.ResolveThroughLocals(body.FindProducer(producer, argIdx, nested.Parameters.Count));
                    if (inner >= 0 && BodyAnalysis.IsLdstr(body.Instructions[inner]))
                    {
                        return SafeUserString(body, body.Instructions[inner]);
                    }
                }
            }
        }

        return null;
    }

    private static string? SafeUserString(BodyAnalysis body, IlWalker.Instruction ins)
    {
        try
        {
            return body.UserString(ins);
        }
        catch (Exception ex) when (ex is BadImageFormatException or ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    /// <summary>
    /// Drops a hit when another rule that outranks it matched the same instruction, so one call is described
    /// by its most specific rule instead of by every rule whose matcher happens to cover it.
    /// </summary>
    private static List<RawHit> ApplySuppression(List<RawHit> hits)
    {
        if (!hits.Any(h => h.Rule.SuppressedBy.Count > 0)) return hits;

        var matchedAt = hits
            .Where(h => h.IlOffset is not null)
            .GroupBy(h => (h.MethodToken, h.IlOffset))
            .ToDictionary(g => g.Key, g => g.Select(h => h.Rule.Id).ToHashSet(StringComparer.Ordinal));

        return hits.Where(h =>
        {
            if (h.Rule.SuppressedBy.Count == 0 || h.IlOffset is null) return true;
            return !h.Rule.SuppressedBy.Any(id => matchedAt[(h.MethodToken, h.IlOffset)].Contains(id));
        }).ToList();
    }

    private static bool PInvokeMatches(Rule rule, string moduleName, string entry)
    {
        if (rule.Matches.Count == 0) return true;
        return rule.Matches.Any(m =>
        {
            var hasModules = m.Modules is { Count: > 0 };
            var hasContains = m.ModuleContains is { Count: > 0 };
            var moduleOk = (!hasModules && !hasContains)
                || (hasModules && m.Modules!.Contains(moduleName, StringComparer.OrdinalIgnoreCase))
                || (hasContains && m.ModuleContains!.Any(c => moduleName.Contains(c, StringComparison.OrdinalIgnoreCase)));
            if (!moduleOk) return false;
            return m.Entries is not { Count: > 0 } || EntryMatches(m.Entries, entry);
        });
    }

    /// <summary>Entry names compare case-insensitively and ignore a trailing A or W (the ANSI and wide variants).</summary>
    private static bool EntryMatches(IReadOnlyList<string> entries, string entry)
    {
        var lower = entry.ToLowerInvariant();
        if (entries.Contains(lower, StringComparer.Ordinal)) return true;
        return lower.Length > 3 && lower[^1] is 'a' or 'w' && entries.Contains(lower[..^1], StringComparer.Ordinal);
    }

    internal static string TokenHex(EntityHandle handle) =>
        "0x" + ((uint)MetadataTokens.GetToken(handle)).ToString("X8");
}
