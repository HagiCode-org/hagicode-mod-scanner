using System.Reflection.Metadata;
using SuperDucky.Scanner.Analysis;
using SuperDucky.Scanner.Protocol;
using SuperDucky.Scanner.Rules;
using Xunit;

namespace SuperDucky.Scanner.Tests;

/// <summary>
/// The allowlist trusts a binary by its SHA-256 only. A byte-identical copy of a verified build is one known
/// component; any other file, including a one-byte change, is read like every other mod file.
/// </summary>
public class AllowlistTests
{
    private const string Rt = "System.Runtime";

    /// <summary>An assembly that starts a process, saved as Mod.dll; returns its folder and digest.</summary>
    private static (string Root, string Sha) SaveProcessStarter(byte[]? padding = null)
    {
        var asm = new RawAssembly("Mod");
        var start = asm.Method(Rt, "System.Diagnostics", "Process", "Start", Sig.Object, instance: false, Sig.String);
        asm.Class("Fx", "Entry", c =>
            c.Method("Start", il => { il.LoadString(asm.Str("x")); il.Call(start); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); }));
        var root = Fixtures.NewRoot();
        var path = Path.Combine(root, "Mod.dll");
        asm.Save(path);
        if (padding is not null) File.AppendAllText(path, string.Concat(padding.Select(b => (char)b)));
        return (root, Fixtures.Sha256Hex(File.ReadAllBytes(path)));
    }

    private static ScanReport Run(string root, RulePack rules, string game)
    {
        var request = Fixtures.Request(root, "declared", [Fixtures.Captured("Mod.dll")], game);
        return ScanEngine.Run(request, rules, "0.1.0");
    }

    [Fact]
    public void AnUnlistedAssemblyIsReadAsUsual()
    {
        var (root, _) = SaveProcessStarter();

        var report = Run(root, Fixtures.LoadRules(), "duckov");

        Assert.Contains(report.Findings, f => f.RuleId == "SD-PROCESS-001");
    }

    [Fact]
    public void AnAllowlistedAssemblyBecomesOneFindingWithTheGamesOwnVerdict()
    {
        var (root, sha) = SaveProcessStarter();
        var rules = Fixtures.LoadRulesWithAllowlist(Fixtures.AllowlistEntry(sha, "0Harmony"));

        var duckov = Run(root, rules, "duckov");
        var ps = Run(root, rules, "probably-stolen");

        var notice = Assert.Single(duckov.Findings);
        Assert.Equal("SD-PAYLOAD-002", notice.RuleId);
        Assert.Equal("notice", notice.Severity);
        Assert.Contains("AL-" + sha[..12].ToUpperInvariant(), notice.MatchedTarget);
        Assert.Equal("Mod.dll", notice.Assembly);
        Assert.False(string.IsNullOrEmpty(notice.ModuleName));
        Assert.False(string.IsNullOrEmpty(notice.ModuleMvid));

        var refused = Assert.Single(ps.Findings);
        Assert.Equal("critical", refused.Severity);
        Assert.Equal("refused", refused.GameVerdict);

        var target = Assert.Single(duckov.Coverage.Targets);
        Assert.Equal("analyzed", target.Status);
        Assert.Equal("allowlisted:AL-" + sha[..12].ToUpperInvariant(), target.Reason);
        Assert.Equal("complete", duckov.Coverage.Status);
    }

    [Fact]
    public void AnAllowlistEntryWithoutAReportingRuleIsSilent()
    {
        var (root, sha) = SaveProcessStarter();
        var rules = Fixtures.LoadRulesWithAllowlist(Fixtures.AllowlistEntry(sha, "SomeLib", reportAs: null));

        var report = Run(root, rules, "probably-stolen");

        Assert.Empty(report.Findings);
        Assert.Equal("analyzed", Assert.Single(report.Coverage.Targets).Status);
    }

    [Fact]
    public void ADifferentFileGetsNoTrust()
    {
        var (_, sha) = SaveProcessStarter();
        var (changedRoot, changedSha) = SaveProcessStarter([0x20]);
        Assert.NotEqual(sha, changedSha);
        var rules = Fixtures.LoadRulesWithAllowlist(Fixtures.AllowlistEntry(sha, "0Harmony"));

        var report = Run(changedRoot, rules, "duckov");

        Assert.Contains(report.Findings, f => f.RuleId == "SD-PROCESS-001");
        Assert.DoesNotContain(report.Findings, f => f.RuleId == "SD-PAYLOAD-002");
    }

    [Fact]
    public void ALibraryRoleTargetIsNeverTrustedByDigestAlone()
    {
        var (root, sha) = SaveProcessStarter();
        var rules = Fixtures.LoadRulesWithAllowlist(Fixtures.AllowlistEntry(sha, "0Harmony"));
        var request = Fixtures.Request(root, "declared", [new TargetInput { Path = "Mod.dll", Role = "library" }], "duckov");

        var report = ScanEngine.Run(request, rules, "0.1.0");

        // A library target is resolved for references only and never reports, so no allowlist finding appears.
        Assert.Empty(report.Findings);
    }
}
