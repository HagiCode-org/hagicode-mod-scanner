using System.Text.Json;
using SuperDucky.Scanner.Analysis;
using SuperDucky.Scanner.Protocol;
using Xunit;
using static System.Reflection.Metadata.ILOpCode;

namespace SuperDucky.Scanner.Tests;

/// <summary>
/// Regression tests built from obfuscation seen in real Workshop mods, and the escalation that follows from it.
/// The shapes and name lists below were read from real assemblies; the binaries stay out of the repository, so the
/// last test runs them only where <c>HAGICODE_WORKSHOP_CORPUS</c> points at a local Workshop folder.
/// </summary>
public class RealWorldObfuscationTests
{
    private static RawAssembly WithNames(IReadOnlyList<string> names, int total)
    {
        var asm = new RawAssembly("Mod");
        asm.Class("Fx", "Holder", c =>
        {
            for (var i = 0; i < total; i++) c.Method(names[i % names.Count], il => il.OpCode(Ret));
        });
        return asm;
    }

    private static ScanReport Scan(RawAssembly asm) => ExecutionAndSteamRuleTests.Scan(asm, "duckov");

    // ---------------------------------------------------------------- names read from real mods

    /// <summary>DuckMarket.Core: about half of the methods are two or three random letters; the rest read normally.</summary>
    private static readonly string[] ShortRandomLetters =
    [
        "aBM", "FQ", "abD", "tD", "Vy", "mv", "Qm", "aBb", "Qx", "pR", "wz", "Xs", "Fk", "bO", "cF", "CE", "dd", "hA",
        "UpdateNoEntryIndicatorText", "RemovePrefixFromQueue", "OnMarketFilterButtonClicked", "get_Instance", "set_quantity", "InitializePostfix",
    ];

    /// <summary>NetChatMod and TriangleDuckAttachmentExpansion: random strings with digits, next to readable names.</summary>
    private static readonly string[] RandomStrings =
    [
        "wI0WeGLh8V", "B85ygls5hY", "wqwQW6FwnT", "C0UQH40EAa", "Ex566DoZl", "cCEgXJQw6", "k4cvmiV3ju", "CFejTAr8d2", "sOKuuFtYnF",
        "EYwQFxuenX", "kbjFl1c6Tk", "Dnhv5McXTC", "VZiqfCdvk4HrHAJNiy", "u7yoXctSL", "SMTwhB79C", "qowNPnH56b", "ciZmBYP9K", "JjWEhBwm4",
        "Y93FU4dv4", "m_dc1693fa12a94373aa0a6ef1a6317167", "m_ef1769824fc14cd8a244a642fae9e055",
        "ClaimRedPacket", "SendMessage", "CreateMessageDetailPanel", "ApplyConfiguration", "GetWarlordGiftClaimedCount", "Cleanup",
    ];

    /// <summary>Fumos and about a dozen sibling mods: de4dot-style numbered names.</summary>
    private static readonly string[] NumberedNames =
    [
        "Class4", "Struct0", "Class7", "Class8", "Class5", "Class3", "Class2", "method_3", "method_26", "method_27", "method_0", "method_47",
        "smethod_0", "smethod_2", "method_41", "method_58", "method_6", "method_12", "int_5", "list_0", "bool_6", "string_1", "string_4",
        "AmmoConfig", "MeleeWeaponConfig", "GachaConfig", "BuffDurationConfig", "ModBehaviour",
    ];

    /// <summary>ZstdSharp, a legitimate C port: numbered and underscored names that are not obfuscation.</summary>
    private static readonly string[] CleanPortedNames =
    [
        "e322", "e308", "e59", "e142", "e181", "ZSTD_compressBlock_greedy_row", "maxNbLdmSequences", "ZSTD_cwksp_reserve_object",
        "FSE_symbolCompressionTransform", "UnwrapStream", "ddictIsCold", "offCodeSum", "refMultipleDDicts", "MEM_readST", "BIT_initDStream",
        "ZSTD_buildSeqTable", "ZSTD_c_chainLog", "dst", "src", "offset",
    ];

    [Theory]
    [InlineData("short", "two- or three-letter")]
    [InlineData("random", "random-looking")]
    [InlineData("numbered", "sequential")]
    public void NamesReadFromRealObfuscatedModsAreReported(string kind, string expected)
    {
        var names = kind switch { "short" => ShortRandomLetters, "random" => RandomStrings, _ => NumberedNames };

        var report = Scan(WithNames(names, 80));

        var finding = Assert.Single(report.Findings, f => f.RuleId == "SD-OBFUSC-009");
        Assert.Contains(expected, finding.MatchedTarget);
        Assert.Equal("warning", finding.Severity);
    }

    [Fact]
    public void NamesFromALegitimatePortedLibraryAreNotReported()
    {
        var report = Scan(WithNames(CleanPortedNames, 100));

        Assert.DoesNotContain(report.Findings, f => f.RuleId is "SD-OBFUSC-009" or "SD-OBFUSC-010");
    }

    // ---------------------------------------------------------------- dispatcher shapes read from real mods

    /// <summary>
    /// The ConfuserEx shape (EscapeFromDuckovDev): <c>ldc.i4 K; xor; dup; stloc; ldc.i4.s N; rem.un; switch</c>, and every
    /// case ends in <c>ldc.i4; mul; ldc.i4; xor; br head</c>.
    /// </summary>
    private static byte[] ConfuserShape(int cases)
    {
        var il = new List<byte>();
        void Op(params byte[] b) => il.AddRange(b);
        void Int(int v) { il.Add(0x20); il.AddRange(BitConverter.GetBytes(v)); }

        Int(887043886);
        const int head = 5;
        Int(244926619);
        Op(0x61, 0x25, 0x0B, 0x1F, (byte)cases, 0x5E, 0x45);
        il.AddRange(BitConverter.GetBytes(cases));
        for (var i = 0; i < cases; i++) il.AddRange(BitConverter.GetBytes(1 + 17 * i));
        Op(0x2A);
        for (var i = 0; i < cases; i++)
        {
            Int(-992300488 + i);
            Op(0x5A);
            Int(-109618381 + i);
            Op(0x61);
            var next = il.Count + 5;
            il.Add(0x38);
            il.AddRange(BitConverter.GetBytes(head - next));
        }
        return [.. il];
    }

    /// <summary>
    /// The shape of the flattened decryptor in TriangleDuckAttachmentExpansion: <c>ldc.i4 state; stloc; br; head: ldloc; switch</c>,
    /// and every case ends in <c>ldc.i4 next; br head</c>.
    /// </summary>
    private static byte[] StateLoopShape(int cases)
    {
        var il = new List<byte>();
        il.Add(0x20); il.AddRange(BitConverter.GetBytes(356));
        il.AddRange([0xFE, 0x0E, 0x0B, 0x00]);
        il.Add(0x38); il.AddRange(BitConverter.GetBytes(0));
        var head = il.Count;
        il.AddRange([0xFE, 0x0C, 0x0B, 0x00]);
        il.Add(0x45); il.AddRange(BitConverter.GetBytes(cases));
        for (var i = 0; i < cases; i++) il.AddRange(BitConverter.GetBytes(1 + 24 * i));
        il.Add(0x2A);
        for (var i = 0; i < cases; i++)
        {
            il.AddRange([0xFE, 0x0C, 0x03, 0x00]);
            il.Add(0x20); il.AddRange(BitConverter.GetBytes(63 + i));
            il.Add(0x58);
            il.AddRange([0xFE, 0x0E, 0x03, 0x00]);
            il.Add(0x20); il.AddRange(BitConverter.GetBytes(24 + i));
            var next = il.Count + 5;
            il.Add(0x38); il.AddRange(BitConverter.GetBytes(head - next));
        }
        return [.. il];
    }

    [Theory]
    [InlineData("confuser")]
    [InlineData("stateLoop")]
    public void DispatcherShapesReadFromRealObfuscatedModsAreReported(string shape)
    {
        var asm = new RawAssembly("Mod");
        asm.Class("Fx", "Entry", c => c.RawMethod("Flat", shape == "confuser" ? ConfuserShape(10) : StateLoopShape(8)));

        var report = Scan(asm);

        var finding = Assert.Single(report.Findings, f => f.RuleId == "SD-OBFUSC-010");
        Assert.Equal("Flat", finding.Method.Name);
        Assert.Equal("warning", finding.Severity);
    }

    // ---------------------------------------------------------------- escalation

    [Fact]
    public void RenamedNamesAloneStayAWarning()
    {
        var report = Scan(WithNames(NumberedNames, 80));

        var finding = Assert.Single(report.Findings, f => f.RuleId == "SD-OBFUSC-009");
        Assert.Equal("warning", finding.Severity);
        Assert.DoesNotContain("corroborated", finding.MatchedTarget);
    }

    [Fact]
    public void RenamedNamesNextToAnObfuscatorMarkerAreRaisedToCritical()
    {
        var asm = WithNames(NumberedNames, 80);
        asm.Class("", "ConfusedByAttribute", _ => { });

        var report = Scan(asm);

        var names = Assert.Single(report.Findings, f => f.RuleId == "SD-OBFUSC-009");
        Assert.Equal("critical", names.Severity);
        Assert.EndsWith("[corroborated by SD-OBFUSC-006]", names.MatchedTarget);
        Assert.Null(names.GameVerdict);
        // The marker rule itself is not changed by what it corroborates.
        Assert.Equal("warning", Assert.Single(report.Findings, f => f.RuleId == "SD-OBFUSC-006").Severity);
    }

    [Fact]
    public void RenamedNamesAndAFlattenedMethodRaiseEachOther()
    {
        var asm = WithNames(NumberedNames, 80);
        asm.Class("Fx", "Entry", c => c.RawMethod("Flat", ConfuserShape(10)));

        var report = Scan(asm);

        var names = Assert.Single(report.Findings, f => f.RuleId == "SD-OBFUSC-009");
        var flow = Assert.Single(report.Findings, f => f.RuleId == "SD-OBFUSC-010");
        Assert.Equal("critical", names.Severity);
        Assert.Equal("critical", flow.Severity);
        Assert.EndsWith("[corroborated by SD-OBFUSC-010]", names.MatchedTarget);
        Assert.EndsWith("[corroborated by SD-OBFUSC-009]", flow.MatchedTarget);
    }

    [Fact]
    public void AFlattenedMethodAloneStaysAWarning()
    {
        var asm = new RawAssembly("Mod");
        asm.Class("Fx", "Entry", c => c.RawMethod("Flat", ConfuserShape(10)));

        var finding = Assert.Single(Scan(asm).Findings, f => f.RuleId == "SD-OBFUSC-010");

        Assert.Equal("warning", finding.Severity);
    }

    // ---------------------------------------------------------------- real binaries, where available

    private sealed class CorpusEntry
    {
        public string WorkshopId { get; set; } = "";
        public string File { get; set; } = "";
        public List<string>? Rules { get; set; }
    }

    private sealed class Corpus
    {
        public string Game { get; set; } = "";
        public List<CorpusEntry> Obfuscated { get; set; } = [];
        public List<CorpusEntry> Clean { get; set; } = [];
    }

    private static ScanReport ScanFile(string path, string game)
    {
        var request = Fixtures.Request(Path.GetDirectoryName(path)!, "declared", [Fixtures.Captured(Path.GetFileName(path))], game);
        request.GameProvidedReferences = ["UnityEngine", "Steamworks", "Assembly-CSharp"];
        return ScanEngine.Run(request, Fixtures.LoadRules(), "0.1.0");
    }

    private static string Find(string content, CorpusEntry entry)
    {
        var folder = Path.Combine(content, entry.WorkshopId);
        Skip.IfNot(Directory.Exists(folder), "workshop item " + entry.WorkshopId + " is not downloaded");
        var found = Directory.EnumerateFiles(folder, entry.File, SearchOption.AllDirectories).FirstOrDefault();
        Skip.If(found is null, entry.File + " is not in workshop item " + entry.WorkshopId);
        return found!;
    }

    [SkippableFact]
    public void RealWorkshopModsKeepTheirObfuscationVerdicts()
    {
        var content = Environment.GetEnvironmentVariable("HAGICODE_WORKSHOP_CORPUS") ?? "";
        Skip.IfNot(content.Length > 0 && Directory.Exists(content), "HAGICODE_WORKSHOP_CORPUS not set");

        var corpus = JsonSerializer.Deserialize<Corpus>(
            File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "obfuscation-corpus.json")),
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;

        var problems = new List<string>();
        foreach (var entry in corpus.Obfuscated)
        {
            var ids = ScanFile(Find(content, entry), corpus.Game).Findings.Select(f => f.RuleId).ToHashSet();
            foreach (var rule in entry.Rules!.Where(r => !ids.Contains(r))) problems.Add(entry.File + " is missing " + rule);
        }

        foreach (var entry in corpus.Clean)
        {
            var hit = ScanFile(Find(content, entry), corpus.Game).Findings.Where(f => f.RuleId is "SD-OBFUSC-009" or "SD-OBFUSC-010").Select(f => f.RuleId).Distinct().ToList();
            if (hit.Count > 0) problems.Add(entry.File + " is reported as obfuscated (" + string.Join(", ", hit) + ")");
        }

        Assert.True(problems.Count == 0, string.Join("; ", problems));
    }
}
