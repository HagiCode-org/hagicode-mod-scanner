using System.Reflection.Metadata;
using SuperDucky.Scanner.Rules;

namespace SuperDucky.Scanner.Analysis;

/// <summary>The member a call-family instruction refers to, resolved from metadata only.</summary>
internal sealed record CallTarget(string Assembly, string TypeName, string MethodName, IReadOnlyList<string> Parameters, bool HasThis);

internal static class CallMatching
{
    /// <summary>
    /// Resolves a call token to the referenced member. Calls to methods defined in the same module are
    /// not matched: the rules describe framework and library APIs, and a mod defining its own type with
    /// the same name must not produce a finding.
    /// </summary>
    public static CallTarget? ResolveCall(MetadataReader reader, EntityHandle handle)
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
            Parameters: parameters,
            HasThis: signature.Header.IsInstance);
    }

    /// <summary>
    /// True when a rule's matcher accepts the call. <paramref name="argumentLiteral"/> answers an argument
    /// condition: it receives the condition and returns the first string argument's literal value, or null
    /// when that argument is not a literal the Scanner can see. Pass null to skip argument conditions (a
    /// reflective lookup carries no arguments to judge).
    /// </summary>
    public static bool Matches(Rule rule, CallTarget call, Func<string?>? argumentLiteral)
    {
        foreach (var match in rule.Matches)
        {
            var typeOk = (match.TypeName.Length > 0 && match.TypeName == call.TypeName)
                || (match.TypePrefixes is { Count: > 0 } && match.TypePrefixes.Any(p => call.TypeName.StartsWith(p, StringComparison.Ordinal)));
            if (!typeOk) continue;
            if (match.ExcludeTypes is { Count: > 0 } && match.ExcludeTypes.Contains(call.TypeName, StringComparer.Ordinal)) continue;
            if (match.ExcludeTypePrefixes is { Count: > 0 } && match.ExcludeTypePrefixes.Any(x => call.TypeName.StartsWith(x, StringComparison.Ordinal))) continue;
            if (match.ExcludeTypeSuffixes is { Count: > 0 } && match.ExcludeTypeSuffixes.Any(s => call.TypeName.EndsWith(s, StringComparison.Ordinal))) continue;

            var hasMethods = match.Methods is { Count: > 0 };
            var hasPrefixes = match.MethodPrefixes is { Count: > 0 };
            if (hasMethods || hasPrefixes)
            {
                var methodOk = (hasMethods && match.Methods!.Contains(call.MethodName, StringComparer.Ordinal))
                    || (hasPrefixes && match.MethodPrefixes!.Any(p => call.MethodName.StartsWith(p, StringComparison.Ordinal)));
                if (!methodOk) continue;
            }

            if (match.ExcludeMethods is { Count: > 0 } && match.ExcludeMethods.Contains(call.MethodName, StringComparer.Ordinal)) continue;
            if (match.Assemblies is { Count: > 0 } && !match.Assemblies.Contains(call.Assembly, StringComparer.OrdinalIgnoreCase)) continue;
            if (match.Parameters is { Count: > 0 } && !match.Parameters.Any(p => p.SequenceEqual(call.Parameters, StringComparer.Ordinal))) continue;
            if (match.FirstParameter is not null && (call.Parameters.Count == 0 || call.Parameters[0] != match.FirstParameter)) continue;

            if (match.Argument is { } condition)
            {
                if (argumentLiteral is null) continue;
                var literal = argumentLiteral();
                var isLiteralMatch = literal is not null
                    && condition.Prefixes.Any(p => literal.StartsWith(p, StringComparison.OrdinalIgnoreCase));
                if (condition.Mode == "literalPrefix" ? !isLiteralMatch : isLiteralMatch) continue;
            }

            return true;
        }
        return false;
    }
}
