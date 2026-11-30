using System.Text;
using SuperDucky.Scanner.Protocol;
using Xunit;

namespace SuperDucky.Scanner.Tests;

/// <summary>
/// Code the Scanner cannot read is reported instead of passed silently: unreadable IL, opaque blobs, executable
/// payloads, unreadable identifiers, obfuscator markers and a bundled patch framework.
/// </summary>
public class ObfuscationRuleTests
{
    private static byte[] Noise(int length)
    {
        var data = new byte[length];
        new Random(20260101).NextBytes(data);
        return data;
    }

    private static byte[] Text(int length) =>
        Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("The quick brown fox jumps over the lazy dog. ", length / 40 + 1)))[..length];

    private static byte[] WithHeader(byte[] header, int length)
    {
        var data = Noise(length);
        header.CopyTo(data, 0);
        return data;
    }

    private static IEnumerable<string> Ids(ScanReport report) => report.Findings.Select(f => f.RuleId).Distinct().OrderBy(x => x, StringComparer.Ordinal);

    [Fact]
    public void AnOpaqueResourceIsReportedAndLeavesCoveragePartial()
    {
        var asm = new RawAssembly("Mod");
        asm.Resource("payload.bin", Noise(2048));
        asm.Class("Fx", "Entry", c => c.Method("Run", il => il.OpCode(System.Reflection.Metadata.ILOpCode.Ret)));

        var report = ExecutionAndSteamRuleTests.Scan(asm);

        var finding = Assert.Single(report.Findings);
        Assert.Equal("SD-OBFUSC-002", finding.RuleId);
        Assert.Equal("obfuscation", finding.Category);
        Assert.Equal("critical", finding.Severity);
        Assert.Contains("payload.bin", finding.MatchedTarget);
        Assert.Equal("partial", report.Coverage.Status);
        var reason = Assert.Single(report.Coverage.Reasons, r => r.Code == "obfuscation-suspected");
        Assert.Equal("Mod.dll", reason.Path);
        Assert.Equal("SD-OBFUSC-002", reason.Detail);
    }

    [Fact]
    public void ResourcesThatAreReadableOrKnownMediaAreNotFlagged()
    {
        var asm = new RawAssembly("Mod");
        asm.Resource("readme.txt", Text(2048));
        asm.Resource("icon.png", WithHeader([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A], 4096));
        asm.Resource("tiny.bin", Noise(64));
        asm.Class("Fx", "Entry", c => c.Method("Run", il => il.OpCode(System.Reflection.Metadata.ILOpCode.Ret)));

        var report = ExecutionAndSteamRuleTests.Scan(asm);

        Assert.Empty(report.Findings);
        Assert.Equal("complete", report.Coverage.Status);
    }

    [Fact]
    public void AnEmbeddedExecutableIsAPayloadEvenWhenSmall()
    {
        var asm = new RawAssembly("Mod");
        asm.Resource("helper.dat", WithHeader([(byte)'M', (byte)'Z'], 80));
        asm.Resource("tool.dat", WithHeader([0x7F, (byte)'E', (byte)'L', (byte)'F'], 80));
        asm.Class("Fx", "Entry", c => c.Method("Run", il => il.OpCode(System.Reflection.Metadata.ILOpCode.Ret)));

        var report = ExecutionAndSteamRuleTests.Scan(asm);

        Assert.Equal(["SD-PAYLOAD-001"], Ids(report));
        Assert.Equal(2, report.Findings.Count);
        Assert.All(report.Findings, f => Assert.Equal("critical", f.Severity));
    }

    [Fact]
    public void OpaqueStaticDataIsReportedButAnOrdinaryArrayIsNot()
    {
        var asm = new RawAssembly("Mod");
        var blob = asm.SizedStruct("<PrivateImplementationDetails>", "__StaticArray_2048", 2048);
        var small = asm.SizedStruct("<PrivateImplementationDetails>", "__StaticArray_16", 16);
        asm.Class("<PrivateImplementationDetails>", "Data", c =>
        {
            c.DataField("Packed", blob, Noise(2048));
            c.DataField("Small", small, Noise(16));
        });

        var report = ExecutionAndSteamRuleTests.Scan(asm);

        var finding = Assert.Single(report.Findings);
        Assert.Equal("SD-OBFUSC-003", finding.RuleId);
        Assert.Contains("Packed", finding.MatchedTarget);
    }

    [Fact]
    public void AMethodBodyThatIsNotValidIlIsReported()
    {
        var asm = new RawAssembly("Mod");
        asm.Class("Fx", "Entry", c =>
        {
            c.RawMethod("Garbled", 0x24, 0x00, 0x2A);
            c.Method("Fine", il => il.OpCode(System.Reflection.Metadata.ILOpCode.Ret));
        });

        var report = ExecutionAndSteamRuleTests.Scan(asm);

        var finding = Assert.Single(report.Findings);
        Assert.Equal("SD-OBFUSC-001", finding.RuleId);
        Assert.Equal("Garbled", finding.Method.Name);
        Assert.Equal("warning", finding.Severity);
        Assert.Equal("partial", report.Coverage.Status);
    }

    [Fact]
    public void UnreadableIdentifiersAreReportedOnlyWhenTheyAreCommon()
    {
        var mostly = new RawAssembly("Mod");
        for (var i = 0; i < 12; i++)
        {
            var name = "​" + (char)(0xE100 + i);
            mostly.Class("", name, c => c.Method(name + "m", il => il.OpCode(System.Reflection.Metadata.ILOpCode.Ret)));
        }

        var few = new RawAssembly("Mod");
        for (var i = 0; i < 12; i++)
        {
            var name = "Readable" + i;
            few.Class("Fx", name, c => c.Method("Run", il => il.OpCode(System.Reflection.Metadata.ILOpCode.Ret)));
        }
        few.Class("Fx", "odd", c => c.Method("Run", il => il.OpCode(System.Reflection.Metadata.ILOpCode.Ret)));

        Assert.Equal(["SD-OBFUSC-005"], Ids(ExecutionAndSteamRuleTests.Scan(mostly)));
        Assert.Empty(ExecutionAndSteamRuleTests.Scan(few).Findings);
    }

    [Fact]
    public void ObfuscatorMarkerTypesAndABundledPatchFrameworkAreReported()
    {
        var marked = new RawAssembly("Mod");
        marked.Class("", "ConfusedByAttribute", _ => { });
        marked.Class("Fx", "Entry", c => c.Method("Run", il => il.OpCode(System.Reflection.Metadata.ILOpCode.Ret)));

        var bundled = new RawAssembly("Mod");
        bundled.Class("HarmonyLib", "Harmony", c => c.Method("PatchAll", il => il.OpCode(System.Reflection.Metadata.ILOpCode.Ret)));

        var markedReport = ExecutionAndSteamRuleTests.Scan(marked);
        var bundledReport = ExecutionAndSteamRuleTests.Scan(bundled);

        Assert.Equal(["SD-OBFUSC-006"], Ids(markedReport));
        Assert.Equal(["SD-PAYLOAD-002"], Ids(bundledReport));
        Assert.All(bundledReport.Findings, f => Assert.Equal("critical", f.Severity));
    }

    [Fact]
    public void ALongBase64ConstantIsReportedAndShortOnesAreNot()
    {
        var asm = new RawAssembly("Mod");
        var long64 = Convert.ToBase64String(Noise(1200));
        var short64 = Convert.ToBase64String(Noise(300));
        asm.Class("Fx", "Entry", c =>
        {
            c.Method("Blob", il => { il.LoadString(asm.Str(long64)); il.OpCode(System.Reflection.Metadata.ILOpCode.Pop); il.OpCode(System.Reflection.Metadata.ILOpCode.Ret); });
            c.Method("Short", il => { il.LoadString(asm.Str(short64)); il.OpCode(System.Reflection.Metadata.ILOpCode.Pop); il.OpCode(System.Reflection.Metadata.ILOpCode.Ret); });
        });

        var report = ExecutionAndSteamRuleTests.Scan(asm);

        var finding = Assert.Single(report.Findings);
        Assert.Equal("SD-OBFUSC-004", finding.RuleId);
        Assert.Equal("Blob", finding.Method.Name);
    }

    [Fact]
    public void LargeResourcesAboveEntropyCapAreStreamScannedWithoutFullBuffering()
    {
        var largeOpaque = new byte[9 * 1024 * 1024];
        new Random(42).NextBytes(largeOpaque.AsSpan(0, 512));

        var largeDosPayload = new byte[9 * 1024 * 1024];
        Encoding.ASCII.GetBytes("This program cannot be run in DOS mode").CopyTo(largeDosPayload, 65_520);

        var asm = new RawAssembly("Mod");
        asm.Resource("big.bin", largeOpaque);
        asm.Resource("stub.dat", largeDosPayload);
        asm.Class("Fx", "Entry", c => c.Method("Run", il => il.OpCode(System.Reflection.Metadata.ILOpCode.Ret)));

        var report = ExecutionAndSteamRuleTests.Scan(asm);

        Assert.Contains(report.Findings, f => f.RuleId == "SD-OBFUSC-002" && f.MatchedTarget.Contains("big.bin"));
        Assert.Contains(report.Findings, f => f.RuleId == "SD-PAYLOAD-001" && f.MatchedTarget.Contains("stub.dat"));
    }

    [Fact]
    public void PackedArchivesDdsMediaAndStaticLookupTablesAreDistinguishedAndGradedPerGame()
    {
        var zipPayload = WithHeader([(byte)'P', (byte)'K', 0x03, 0x04], 4096);
        var ddsMedia = WithHeader([(byte)'D', (byte)'D', (byte)'S', (byte)' '], 4096);
        // 875-byte table with entropy in (7.5, 7.75] (~7.58 bits/byte across 192 byte values) in <PrivateImplementationDetails>
        var lookupTable = Enumerable.Range(0, 875).Select(i => (byte)(i % 192)).ToArray();

        var asm = new RawAssembly("Mod");
        asm.Resource("mod.assets.pak", zipPayload);
        asm.Resource("portrait.dds", ddsMedia);
        asm.Class("InitLoader_Sans_Protector_Type", "Loader", _ => { });
        var smallTableType = asm.SizedStruct("<PrivateImplementationDetails>", "__StaticArray_875", 875);
        asm.Class("<PrivateImplementationDetails>", "Lookup", c => c.DataField("Table", smallTableType, lookupTable));

        var root = Fixtures.NewRoot();
        asm.Save(Path.Combine(root, "Mod.dll"));
        var rules = SuperDucky.Scanner.Rules.RulePack.Load(Path.Combine(AppContext.BaseDirectory, "built-in-rules.v1.json"));
        var duckov = SuperDucky.Scanner.Analysis.ScanEngine.Run(Fixtures.Request(root, "declared", [Fixtures.Captured("Mod.dll")], "duckov"), rules, "0.1.0");
        var ps = SuperDucky.Scanner.Analysis.ScanEngine.Run(Fixtures.Request(root, "declared", [Fixtures.Captured("Mod.dll")], "probably-stolen"), rules, "0.1.0");

        Assert.DoesNotContain(duckov.Findings, f => f.MatchedTarget.Contains("portrait.dds"));
        Assert.Contains(duckov.Findings, f => f.RuleId == "SD-OBFUSC-007" && f.Severity == "warning" && f.MatchedTarget.Contains("mod.assets.pak"));
        Assert.Contains(ps.Findings, f => f.RuleId == "SD-OBFUSC-007" && f.Severity == "critical" && f.GameVerdict == "refused");
        Assert.Contains(duckov.Findings, f => f.RuleId == "SD-OBFUSC-006" && f.MatchedTarget.Contains("Sans_Protector"));
        Assert.Contains(duckov.Findings, f => f.RuleId == "SD-OBFUSC-008" && f.Severity == "notice" && f.MatchedTarget.Contains("Table"));
    }

    [Fact]
    public void BundledFrameworkSeverityIsNoticeForDuckovAndCriticalForProbablyStolen()
    {
        var bundled = new RawAssembly("Mod");
        bundled.Class("HarmonyLib", "Harmony", c => c.Method("PatchAll", il => il.OpCode(System.Reflection.Metadata.ILOpCode.Ret)));

        var root = Fixtures.NewRoot();
        bundled.Save(Path.Combine(root, "Mod.dll"));
        var rules = Fixtures.LoadRules();
        var duckov = SuperDucky.Scanner.Analysis.ScanEngine.Run(Fixtures.Request(root, "declared", [Fixtures.Captured("Mod.dll")], "duckov"), rules, "0.1.0");
        var ps = SuperDucky.Scanner.Analysis.ScanEngine.Run(Fixtures.Request(root, "declared", [Fixtures.Captured("Mod.dll")], "probably-stolen"), rules, "0.1.0");

        var duckovFinding = Assert.Single(duckov.Findings);
        Assert.Equal("SD-PAYLOAD-002", duckovFinding.RuleId);
        Assert.Equal("notice", duckovFinding.Severity);
        Assert.Null(duckovFinding.GameVerdict);

        var psFinding = Assert.Single(ps.Findings);
        Assert.Equal("critical", psFinding.Severity);
        Assert.Equal("refused", psFinding.GameVerdict);
    }

    [Fact]
    public void EmbeddedPeDowngradesToBundledFrameworkOnlyWhenSha256Matches()
    {
        var trustedBytes = WithHeader([(byte)'M', (byte)'Z', 0x90, 0x00], 1024);
        var fakeBytes = WithHeader([(byte)'M', (byte)'Z', 0x90, 0x01], 1024);
        var trustedSha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(trustedBytes)).ToLowerInvariant();

        var asm = new RawAssembly("Mod");
        asm.Resource("Mod.0Harmony.dll", trustedBytes);
        asm.Resource("Fake.0Harmony.dll", fakeBytes);

        var root = Fixtures.NewRoot();
        asm.Save(Path.Combine(root, "Mod.dll"));

        var rulesJson = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "built-in-rules.v1.json"))
            .Replace("\"e96fc01100b6bbdc094b900efe47850cf97aa9df7c6a78cbe723b1decf5a506a\"", $"\"{trustedSha}\"");
        var rules = SuperDucky.Scanner.Rules.RulePack.Parse(rulesJson);

        var duckov = SuperDucky.Scanner.Analysis.ScanEngine.Run(Fixtures.Request(root, "declared", [Fixtures.Captured("Mod.dll")], "duckov"), rules, "0.1.0");
        var ps = SuperDucky.Scanner.Analysis.ScanEngine.Run(Fixtures.Request(root, "declared", [Fixtures.Captured("Mod.dll")], "probably-stolen"), rules, "0.1.0");

        Assert.Contains(duckov.Findings, f => f.RuleId == "SD-PAYLOAD-002" && f.Severity == "notice" && f.MatchedTarget.Contains("Mod.0Harmony.dll"));
        Assert.Contains(duckov.Findings, f => f.RuleId == "SD-PAYLOAD-001" && f.Severity == "critical" && f.MatchedTarget.Contains("Fake.0Harmony.dll"));
        Assert.DoesNotContain(duckov.Findings, f => f.RuleId == "SD-PAYLOAD-001" && f.MatchedTarget.Contains("Mod.0Harmony.dll"));
        Assert.Contains(ps.Findings, f => f.RuleId == "SD-PAYLOAD-002" && f.Severity == "critical" && f.GameVerdict == "refused" && f.MatchedTarget.Contains("Mod.0Harmony.dll"));
    }
}
