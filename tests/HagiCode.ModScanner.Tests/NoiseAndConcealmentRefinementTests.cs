using System.IO.Compression;
using System.Reflection.Metadata;
using System.Text;
using SuperDucky.Scanner.Analysis;
using SuperDucky.Scanner.Protocol;
using SuperDucky.Scanner.Rules;
using Xunit;

namespace SuperDucky.Scanner.Tests;

/// <summary>
/// Rule pack 1.8.0: embedded Costura libraries are unpacked and judged, compressed data is looked into, matches of
/// the noisiest rules fold per assembly and target, opaque data alone is graded lower than opaque data next to
/// another sign of concealment, and an absent 0Harmony no longer makes coverage partial.
/// </summary>
public class NoiseAndConcealmentRefinementTests
{
    private const string Rt = "System.Runtime";

    private static byte[] Noise(int length, int seed = 20260101)
    {
        var data = new byte[length];
        new Random(seed).NextBytes(data);
        return data;
    }

    private static byte[] Deflate(byte[] data)
    {
        using var output = new MemoryStream();
        using (var deflate = new DeflateStream(output, CompressionLevel.Optimal, leaveOpen: true)) deflate.Write(data);
        return output.ToArray();
    }

    private static byte[] GZip(byte[] data)
    {
        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, CompressionLevel.Optimal, leaveOpen: true)) gzip.Write(data);
        return output.ToArray();
    }

    /// <summary>A small managed library, the kind Costura embeds. The name decides its bytes, so two libraries differ.</summary>
    private static byte[] Library(string name)
    {
        var lib = new RawAssembly(name);
        lib.Class("Lib", "Thing", c => c.Method("Run", il => il.OpCode(ILOpCode.Ret)));
        return lib.Build();
    }

    private static RawAssembly ModWith(Action<RawAssembly> addResources)
    {
        var asm = new RawAssembly("Mod");
        addResources(asm);
        asm.Class("Fx", "Entry", c => c.Method("Run", il => il.OpCode(ILOpCode.Ret)));
        return asm;
    }

    private static ScanReport Scan(RawAssembly asm, string game = "duckov", RulePack? rules = null)
    {
        var root = Fixtures.NewRoot();
        asm.Save(Path.Combine(root, "Mod.dll"));
        var request = Fixtures.Request(root, "declared", [Fixtures.Captured("Mod.dll")], game);
        request.GameProvidedReferences = ["UnityEngine", "Steamworks", "Assembly-CSharp"];
        return ScanEngine.Run(request, rules ?? Fixtures.LoadRules(), "0.1.0");
    }

    // ---------------------------------------------------------------- Costura

    [Fact]
    public void CosturaLibrariesNotOnTheAllowlistAreOneFindingThatNamesThem()
    {
        var asm = ModWith(a =>
        {
            foreach (var name in new[] { "Alpha", "Beta", "Gamma" })
                a.Resource($"costura.{name.ToLowerInvariant()}.dll.compressed", Deflate(Library(name)));
        });

        var report = Scan(asm);

        var finding = Assert.Single(report.Findings);
        Assert.Equal("SD-OBFUSC-007", finding.RuleId);
        Assert.Contains("3 embedded libraries", finding.MatchedTarget);
        Assert.Contains("alpha.dll", finding.MatchedTarget);
        Assert.Contains("gamma.dll", finding.MatchedTarget);
        Assert.Equal("partial", report.Coverage.Status);
    }

    [Fact]
    public void ManyCosturaLibrariesListOnlyTheFirstFewNames()
    {
        var asm = ModWith(a =>
        {
            for (var i = 0; i < 12; i++) a.Resource($"costura.lib{i}.dll.compressed", Deflate(Library("Lib" + i)));
        });

        var finding = Assert.Single(Scan(asm).Findings);

        Assert.Contains("12 embedded libraries", finding.MatchedTarget);
        Assert.Contains("and 7 more", finding.MatchedTarget);
    }

    [Fact]
    public void ACosturaLibraryOnTheAllowlistIsTrustedByTheDigestOfItsUnpackedBytes()
    {
        var library = Library("Known");
        var rules = Fixtures.LoadRulesWithAllowlist(Fixtures.AllowlistEntry(Fixtures.Sha256Hex(library), "Known", reportAs: null));
        var asm = ModWith(a => a.Resource("costura.known.dll.compressed", Deflate(library)));

        var report = Scan(asm, rules: rules);

        Assert.Empty(report.Findings);
        Assert.Equal("complete", report.Coverage.Status);
    }

    [Fact]
    public void ACosturaLibraryOnTheAllowlistWithAReportingRuleLeavesThatOneFinding()
    {
        var library = Library("Known");
        var sha = Fixtures.Sha256Hex(library);
        var rules = Fixtures.LoadRulesWithAllowlist(Fixtures.AllowlistEntry(sha, "0Harmony"));
        var asm = ModWith(a => a.Resource("costura.0harmony.dll.compressed", Deflate(library)));

        var finding = Assert.Single(Scan(asm, "probably-stolen", rules).Findings);

        Assert.Equal("SD-PAYLOAD-002", finding.RuleId);
        Assert.Equal("refused", finding.GameVerdict);
        Assert.Contains("AL-" + sha[..12].ToUpperInvariant(), finding.MatchedTarget);
    }

    [Fact]
    public void ACosturaNameDoesNotMakeAnAllowlistedLibraryOutOfAnotherFile()
    {
        var library = Library("Known");
        var rules = Fixtures.LoadRulesWithAllowlist(Fixtures.AllowlistEntry(Fixtures.Sha256Hex(library), "0Harmony", reportAs: null));
        var lookalike = Library("Lookalike");
        var asm = ModWith(a => a.Resource("costura.0harmony.dll.compressed", Deflate(lookalike)));

        var finding = Assert.Single(Scan(asm, rules: rules).Findings);

        Assert.Equal("SD-OBFUSC-007", finding.RuleId);
        Assert.Contains("0harmony.dll", finding.MatchedTarget);
    }

    [Fact]
    public void ACosturaResourceThatIsNotAUnpackableLibraryIsStillReportedOnItsOwn()
    {
        var asm = ModWith(a =>
        {
            a.Resource("costura.broken.dll.compressed", Noise(4096));
            a.Resource("costura.blob.dll.compressed", Deflate(Noise(4096, seed: 7)));
        });

        var findings = Scan(asm).Findings.Where(f => f.RuleId == "SD-OBFUSC-007").ToList();

        Assert.Equal(2, findings.Count);
        Assert.Contains(findings, f => f.MatchedTarget.Contains("costura.broken.dll.compressed"));
        Assert.Contains(findings, f => f.MatchedTarget.Contains("costura.blob.dll.compressed"));
    }

    [Fact]
    public void CosturaDebugSymbolsCarryNoFinding()
    {
        var pdb = Encoding.ASCII.GetBytes("BSJB").Concat(Noise(4096)).ToArray();
        var asm = ModWith(a => a.Resource("costura.lib.pdb.compressed", Deflate(pdb)));

        Assert.Empty(Scan(asm).Findings);
    }

    // ---------------------------------------------------------------- compressed data

    [Fact]
    public void GZipOfPlainTextOrKnownMediaIsNotAHiddenArchive()
    {
        var json = Encoding.UTF8.GetBytes("{" + string.Concat(Enumerable.Range(0, 400).Select(i => $"\"key{i}\": \"value {i * 7919 % 1009}\",")) + "\"end\": 1}");
        var wav = Encoding.ASCII.GetBytes("RIFF\0\0\0\0WAVEfmt ").Concat(Noise(8192)).ToArray();
        var asm = ModWith(a =>
        {
            a.Resource("Localization.en.json.gz", GZip(json));
            a.Resource("Audio.gz", GZip(wav));
        });

        Assert.Empty(Scan(asm).Findings);
    }

    [Fact]
    public void GZipOfUnreadableDataIsStillAPackedArchive()
    {
        var asm = ModWith(a => a.Resource("payload.gz", GZip(Noise(8192))));

        var finding = Assert.Single(Scan(asm).Findings);

        Assert.Equal("SD-OBFUSC-007", finding.RuleId);
    }

    // ---------------------------------------------------------------- opaque data on its own

    [Fact]
    public void OpaqueDataAloneIsAWarningWhereTheGameRecordsNoVerdict()
    {
        // An assembly can be built once, so each game gets its own copy of the same one.
        RawAssembly Mod() => ModWith(a => a.Resource("Pendant.bin", Noise(4096)));

        var duckov = Assert.Single(Scan(Mod(), "duckov").Findings);
        var stolen = Assert.Single(Scan(Mod(), "probably-stolen").Findings);

        Assert.Equal("SD-OBFUSC-002", duckov.RuleId);
        Assert.Equal("warning", duckov.Severity);
        Assert.Equal("critical", stolen.Severity);
        Assert.Equal("refused", stolen.GameVerdict);
    }

    [Fact]
    public void OpaqueDataNextToAnObfuscatorMarkerOrADynamicLoaderStaysCritical()
    {
        var asm = ModWith(a =>
        {
            a.Resource("Pendant.bin", Noise(4096));
            var load = a.Method(Rt, "System.Reflection", "Assembly", "Load", Sig.Object, instance: false, Sig.Object);
            a.Class("Fx", "Loader", c => c.Method("Load", il => { il.OpCode(ILOpCode.Ldnull); il.Call(load); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); }));
        });

        var report = Scan(asm, "duckov");

        Assert.Contains(report.Findings, f => f.RuleId == "SD-DYNLOAD-001");
        Assert.Equal("critical", Assert.Single(report.Findings, f => f.RuleId == "SD-OBFUSC-002").Severity);
    }

    // ---------------------------------------------------------------- folding and per-opcode noise

    [Fact]
    public void SameTargetInOneAssemblyFoldsIntoTheFirstFindingWithACount()
    {
        var asm = new RawAssembly("Mod");
        var exists = asm.Method(Rt, "System.IO", "File", "Exists", Sig.Bool, instance: false, Sig.String);
        var read = asm.Method(Rt, "System.IO", "File", "ReadAllText", Sig.String, instance: false, Sig.String);
        asm.Class("Fx", "Entry", c =>
        {
            foreach (var name in new[] { "A", "B", "C" })
                c.Method(name, il => { il.LoadString(asm.Str("x")); il.Call(exists); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            c.Method("D", il => { il.LoadString(asm.Str("x")); il.Call(read); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
        });

        var findings = Scan(asm).Findings.Where(f => f.RuleId == "SD-FILE-002").ToList();

        Assert.Equal(2, findings.Count);
        var folded = Assert.Single(findings, f => f.MatchedTarget.EndsWith("File.Exists", StringComparison.Ordinal));
        Assert.Equal(3, folded.Occurrences);
        Assert.Equal("A", folded.Method.Name);
        Assert.Null(Assert.Single(findings, f => f.MatchedTarget.EndsWith("File.ReadAllText", StringComparison.Ordinal)).Occurrences);
    }

    [Fact]
    public void DestructiveFileCallsAreNeverFolded()
    {
        var asm = new RawAssembly("Mod");
        var delete = asm.Method(Rt, "System.IO", "File", "Delete", Sig.Void, instance: false, Sig.String);
        asm.Class("Fx", "Entry", c =>
        {
            foreach (var name in new[] { "A", "B" })
                c.Method(name, il => { il.LoadString(asm.Str("x")); il.Call(delete); il.OpCode(ILOpCode.Ret); });
        });

        var findings = Scan(asm).Findings.Where(f => f.RuleId == "SD-FILE-001").ToList();

        Assert.Equal(2, findings.Count);
        Assert.All(findings, f => Assert.Null(f.Occurrences));
    }

    [Fact]
    public void EmittingInstructionsIntoADynamicMethodIsNotReportedPerInstruction()
    {
        var asm = new RawAssembly("Mod");
        var emit = asm.Method(Rt, "System.Reflection.Emit", "ILGenerator", "Emit", Sig.Void, instance: true, Sig.Object);
        var create = asm.Method(Rt, "System.Reflection.Emit", "DynamicMethod", ".ctor", Sig.Void, instance: true);
        asm.Class("Fx", "Entry", c =>
        {
            c.Method("EmitMany", il =>
            {
                for (var i = 0; i < 5; i++) { il.OpCode(ILOpCode.Ldnull); il.OpCode(ILOpCode.Ldnull); il.OpCode(ILOpCode.Callvirt); il.Token(emit); }
                il.OpCode(ILOpCode.Ret);
            });
            c.Method("Create", il => { il.OpCode(ILOpCode.Newobj); il.Token(create); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
        });

        var report = Scan(asm);

        Assert.DoesNotContain(report.Findings, f => f.Method.Name == "EmitMany");
        Assert.Contains(report.Findings, f => f.Method.Name == "Create" && f.RuleId == "SD-DYNLOAD-002");
    }

    // ---------------------------------------------------------------- 0Harmony

    private static RawAssembly ModCallingHarmony()
    {
        var asm = new RawAssembly("Mod");
        var patch = asm.Method("0Harmony", "HarmonyLib", "Harmony", "PatchAll", Sig.Void, instance: true);
        asm.Class("Fx", "Entry", c => c.Method("Run", il => { il.OpCode(ILOpCode.Ldnull); il.OpCode(ILOpCode.Callvirt); il.Token(patch); il.OpCode(ILOpCode.Ret); }));
        return asm;
    }

    [Fact]
    public void AnAbsentHarmonyIsListedAndDoesNotMakeCoveragePartial()
    {
        var report = Scan(ModCallingHarmony());

        Assert.Equal("complete", report.Coverage.Status);
        Assert.Empty(report.Coverage.UnresolvedReferences);
        var entry = Assert.Single(report.Coverage.KnownLibraryReferences!);
        Assert.Equal("0Harmony", entry.Assembly);
        Assert.Equal("Mod.dll", entry.ReferencedBy);
        Assert.DoesNotContain(report.Coverage.Reasons, r => r.Code == "reference-unresolved");
    }

    [Fact]
    public void AnotherAbsentLibraryStillMakesCoveragePartial()
    {
        var asm = new RawAssembly("Mod");
        var call = asm.Method("SomeLib", "Some", "Thing", "Do", Sig.Void, instance: false);
        asm.Class("Fx", "Entry", c => c.Method("Run", il => { il.Call(call); il.OpCode(ILOpCode.Ret); }));

        var report = Scan(asm);

        Assert.Equal("partial", report.Coverage.Status);
        Assert.Equal("SomeLib", Assert.Single(report.Coverage.UnresolvedReferences).Assembly);
        Assert.Null(report.Coverage.KnownLibraryReferences);
    }

    [Fact]
    public void TheNewFieldsAreAbsentFromTheWireWhenUnused()
    {
        var report = Scan(ModWith(_ => { }));

        var json = System.Text.Json.JsonSerializer.Serialize(report, Wire.Options);

        Assert.DoesNotContain("knownLibraryReferences", json);
        Assert.DoesNotContain("occurrences", json);
    }

    [Fact]
    public void ARuleCannotNameAStandaloneSeverityWithoutASeverity()
    {
        var pack = """
            {"schemaVersion":1,"ruleSetVersion":"t","rules":[
              {"id":"SD-FILE-001","category":"files","explanationKey":"k","kind":"call","standaloneSeverity":"notice","match":[{"type":"System.IO.File"}]}
            ],"capabilityMappings":{},"trustedReferencePrefixes":["System"]}
            """;

        Assert.Throws<RulePackException>(() => RulePack.Parse(pack));
    }
}
