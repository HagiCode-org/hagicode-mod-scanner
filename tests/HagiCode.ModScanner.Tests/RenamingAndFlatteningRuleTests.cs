using System.Reflection.Metadata;
using SuperDucky.Scanner.Protocol;
using Xunit;

namespace SuperDucky.Scanner.Tests;

/// <summary>
/// Obfuscation that keeps every name printable: machine-renamed identifiers (<c>SD-OBFUSC-009</c>) and a flattened
/// control flow (<c>SD-OBFUSC-010</c>). The thresholds were set against real Workshop mods; these tests pin the edges.
/// </summary>
public class RenamingAndFlatteningRuleTests
{
    private static IEnumerable<string> Ids(ScanReport report) =>
        report.Findings.Select(f => f.RuleId).Distinct().OrderBy(x => x, StringComparer.Ordinal);

    private static RawAssembly WithMethods(int count, Func<int, string> methodName, Func<int, string>? className = null)
    {
        var asm = new RawAssembly("Mod");
        asm.Class("Fx", "Holder", c =>
        {
            for (var i = 0; i < count; i++) c.Method(methodName(i), il => il.OpCode(ILOpCode.Ret));
        });
        if (className is not null)
        {
            for (var i = 0; i < count; i++) asm.Class("", className(i), c => c.Method("Run", il => il.OpCode(ILOpCode.Ret)));
        }
        return asm;
    }

    private static char Lower(int i) => (char)('a' + Math.Abs(i) % 26);
    private static char Upper(int i) => (char)('A' + Math.Abs(i) % 26);

    [Fact]
    public void SequentialGeneratedNamesAreReported()
    {
        var report = ExecutionAndSteamRuleTests.Scan(WithMethods(60, i => "method_" + i, i => "Class" + i));

        var finding = Assert.Single(report.Findings, f => f.RuleId == "SD-OBFUSC-009");
        Assert.Equal("obfuscation", finding.Category);
        Assert.Equal("warning", finding.Severity);
        Assert.Contains("sequential names", finding.MatchedTarget);
        Assert.Equal("partial", report.Coverage.Status);
        Assert.Contains(report.Coverage.Reasons, r => r.Code == "obfuscation-suspected" && r.Detail!.Contains("SD-OBFUSC-009"));
    }

    [Fact]
    public void RandomLookingNamesAreReported()
    {
        var report = ExecutionAndSteamRuleTests.Scan(WithMethods(60, i => $"{Lower(i)}{Upper(i * 7)}{i + 10}{Lower(i * 3)}{Upper(i * 5)}{i % 7 + 1}{Lower(i * 11)}"));

        var finding = Assert.Single(report.Findings, f => f.RuleId == "SD-OBFUSC-009");
        Assert.Contains("random-looking names", finding.MatchedTarget);
    }

    [Fact]
    public void ShortMixedCaseNamesAreReported()
    {
        var report = ExecutionAndSteamRuleTests.Scan(WithMethods(60, i => $"{Lower(i / 26 + 1)}{Upper(i % 26)}"));

        var finding = Assert.Single(report.Findings, f => f.RuleId == "SD-OBFUSC-009");
        Assert.Contains("two- or three-letter", finding.MatchedTarget);
    }

    [Fact]
    public void ReadableNamesAndSmallAssembliesAreNotReported()
    {
        var readable = ExecutionAndSteamRuleTests.Scan(WithMethods(80, i => "HandleItem" + i));
        var tooFew = ExecutionAndSteamRuleTests.Scan(WithMethods(20, i => "method_" + i));
        // Names real code uses: coordinates and abbreviations, and a few sequential ones below the 25% share.
        var abbreviations = new[] { "dx", "dy", "dz", "dt", "uv", "Id", "Pos", "Rot", "Len", "Idx" };
        var mixed = ExecutionAndSteamRuleTests.Scan(WithMethods(80, i => i < 10 ? abbreviations[i] : i < 20 ? "method_" + i : "Update" + i));

        Assert.DoesNotContain("SD-OBFUSC-009", Ids(readable));
        Assert.DoesNotContain("SD-OBFUSC-009", Ids(tooFew));
        Assert.DoesNotContain("SD-OBFUSC-009", Ids(mixed));
    }

    /// <summary>
    /// <c>ldc.i4.0; stloc.0; head: ldloc.0; switch(5); ret; { ldc.i4.s K; stloc.0; br.s head } x5</c>. Every case block
    /// hands a new state back to the one switch, which is the shape a flattening obfuscator produces.
    /// </summary>
    private static byte[] FlattenedBody(int cases)
    {
        var il = new List<byte> { 0x16, 0x0A, 0x06, 0x45 };
        il.AddRange(BitConverter.GetBytes(cases));
        for (var i = 0; i < cases; i++) il.AddRange(BitConverter.GetBytes(1 + 5 * i));
        il.Add(0x2A);
        const int head = 2;
        for (var i = 0; i < cases; i++)
        {
            il.Add(0x1F);
            il.Add((byte)(i + 1));
            il.Add(0x0A);
            var next = il.Count + 2;
            il.Add(0x2B);
            il.Add(unchecked((byte)(sbyte)(head - next)));
        }
        return [.. il];
    }

    [Fact]
    public void ASwitchDispatcherThatBlocksReturnToIsReportedOncePerAssembly()
    {
        var asm = new RawAssembly("Mod");
        asm.Class("Fx", "Entry", c =>
        {
            c.RawMethod("Flat1", FlattenedBody(5));
            c.RawMethod("Flat2", FlattenedBody(6));
            c.Method("Fine", il => il.OpCode(ILOpCode.Ret));
        });

        var report = ExecutionAndSteamRuleTests.Scan(asm);

        var finding = Assert.Single(report.Findings, f => f.RuleId == "SD-OBFUSC-010");
        Assert.Equal("Flat1", finding.Method.Name);
        Assert.Contains("2 methods", finding.MatchedTarget);
        Assert.Equal("partial", report.Coverage.Status);
    }

    [Fact]
    public void AnOrdinarySwitchOrLoopIsNotFlattening()
    {
        // switch with a single jump back (a plain loop), and a body with too few blocks returning to the switch.
        var asm = new RawAssembly("Mod");
        asm.Class("Fx", "Entry", c =>
        {
            c.RawMethod("TwoBlocks", FlattenedBody(3));
            c.RawMethod("OneBlock", FlattenedBody(1));
            c.RawMethod("NoSwitch", 0x16, 0x0A, 0x06, 0x2C, 0x00, 0x2A);
        });

        var report = ExecutionAndSteamRuleTests.Scan(asm);

        Assert.DoesNotContain("SD-OBFUSC-010", Ids(report));
    }
}
