using System.Text.RegularExpressions;

namespace SuperDucky.Scanner.Analysis;

/// <summary>
/// Names the C# compiler gives to code it generates. The body of an <c>async</c> method or an iterator does not live
/// in the method the author wrote: it lives in <c>MoveNext</c> (and, for an iterator, <c>Dispose</c>) of a nested
/// type named <c>&lt;Method&gt;d__N</c>. The Scanner must read those bodies, or code hidden behind an <c>await</c>
/// would not be scanned. Only the way a finding names its location changes: it names the method the author wrote.
/// </summary>
internal static partial class GeneratedNames
{
    // <Name>d__N, with a generic arity suffix (`1) when the method or its type is generic. A name that itself holds
    // angle brackets (a local function, a lambda) is not matched: it has no single method the author wrote.
    [GeneratedRegex(@"^<(?<method>[^<>]+)>d__\d+(`\d+)?$", RegexOptions.CultureInvariant)]
    private static partial Regex StateMachineName();

    /// <summary>
    /// When <paramref name="declaringType"/> is an async or iterator state machine nested in the author's type,
    /// gives that type and the method the author wrote.
    /// </summary>
    public static bool TryResolveStateMachine(string declaringType, out string authorType, out string authorMethod)
    {
        authorType = declaringType;
        authorMethod = "";
        var slash = declaringType.LastIndexOf('/');
        if (slash <= 0) return false;

        var match = StateMachineName().Match(declaringType[(slash + 1)..]);
        if (!match.Success) return false;

        authorType = declaringType[..slash];
        authorMethod = match.Groups["method"].Value;
        return true;
    }
}
