using System.Reflection.Metadata;
using SuperDucky.Scanner.Analysis;
using SuperDucky.Scanner.Protocol;
using Xunit;

namespace SuperDucky.Scanner.Tests;

/// <summary>
/// Credential-store names and upload addresses count in full only as whole words, and Steam voice calls are not account
/// calls. Found when scanning real mods: "/CookieSpirit" matched "/cookies", "broker.ivy.transfer.short" matched
/// "transfer.sh", and voice mods were critical.
/// </summary>
public class NoiseReductionRuleTests
{
    [Theory]
    [InlineData(@"c:\users\x\appdata\local\google\chrome\cookies", @"\cookies", true)]
    [InlineData("/home/x/.config/chromium/default/cookies", "/cookies", true)]
    [InlineData("/cookiespirit/textures", "/cookies", false)]
    [InlineData("assets/tdata_loader", "/tdata", false)]
    [InlineData("ssfn1234567890", "ssfn", true)]
    [InlineData("classfn", "ssfn", false)]
    [InlineData("wallet.dat.bak", "wallet.dat", true)]
    [InlineData("a/cookiespirit and then /cookies", "/cookies", true)]
    public void ABoundaryPatternMustNotBeCutOutOfALongerWord(string value, string pattern, bool expected)
    {
        Assert.Equal(expected, Detectors.ContainsAtBoundary(value, pattern));
    }

    [Fact]
    public void ACredentialNameInsideALongerWordIsOnlyANotice()
    {
        var asm = new RawAssembly("Mod");
        asm.Class("Fx", "Entry", c =>
        {
            c.Method("Store", il => { il.LoadString(asm.Str(@"C:\Users\x\AppData\Local\Google\Chrome\User Data\Default\Cookies")); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            c.Method("Texture", il => { il.LoadString(asm.Str("Assets/CookieSpirit/Idle")); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
        });

        var report = ExecutionAndSteamRuleTests.Scan(asm);

        var store = Assert.Single(report.Findings, f => f.Method.Name == "Store");
        Assert.Equal("critical", store.Severity);
        Assert.Equal("refused", store.GameVerdict);
        var texture = Assert.Single(report.Findings, f => f.Method.Name == "Texture");
        Assert.Equal("SD-CRED-001", texture.RuleId);
        Assert.Equal("notice", texture.Severity);
        Assert.Null(texture.GameVerdict);
    }

    [Fact]
    public void AnUploadHostInsideALongerWordIsOnlyANotice()
    {
        var asm = new RawAssembly("Mod");
        asm.Class("Fx", "Entry", c =>
        {
            void Text(string name, string value) => c.Method(name, il => { il.LoadString(asm.Str(value)); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            Text("Localization", "broker.ivy.transfer.short");
            Text("Upload", "https://transfer.sh/report.zip");
            Text("Subdomain", "https://store1.gofile.io/uploadFile");
            Text("Bot", "https://api.telegram.org/bot123456:abc/sendDocument");
        });

        var report = ExecutionAndSteamRuleTests.Scan(asm);

        var localization = Assert.Single(report.Findings, f => f.Method.Name == "Localization");
        Assert.Equal("SD-EXFIL-001", localization.RuleId);
        Assert.Equal("notice", localization.Severity);
        foreach (var name in new[] { "Upload", "Subdomain", "Bot" })
            Assert.Equal("critical", Assert.Single(report.Findings, f => f.Method.Name == name).Severity);
    }

    [Fact]
    public void SteamVoiceCallsAreOwnRuleWarningElsewhereAndStillCriticalForProbablyStolen()
    {
        var asm = new RawAssembly("Mod");
        var voice = asm.Method("Steamworks.NET", "Steamworks", "SteamUser", "GetAvailableVoice", Sig.Int32);
        var ticket = asm.Method("Steamworks.NET", "Steamworks", "SteamUser", "GetAuthSessionTicket", Sig.Int32);
        asm.Class("Fx", "Entry", c =>
        {
            c.Method("Voice", il => { il.Call(voice); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            c.Method("Account", il => { il.Call(ticket); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
        });

        var root = Fixtures.NewRoot();
        asm.Save(Path.Combine(root, "Mod.dll"));
        ScanReport Run(string game)
        {
            var request = Fixtures.Request(root, "declared", [Fixtures.Captured("Mod.dll")], game);
            request.GameProvidedReferences = ["UnityEngine", "Steamworks"];
            return ScanEngine.Run(request, Fixtures.LoadRules(), "0.1.0");
        }

        var ps = Run("probably-stolen");
        var other = Run("tmodloader");

        var psVoice = Assert.Single(ps.Findings, f => f.Method.Name == "Voice");
        Assert.Equal("SD-STEAM-007", psVoice.RuleId);
        Assert.Equal("critical", psVoice.Severity);
        Assert.Equal("refused", psVoice.GameVerdict);
        var otherVoice = Assert.Single(other.Findings, f => f.Method.Name == "Voice");
        Assert.Equal("SD-STEAM-007", otherVoice.RuleId);
        Assert.Equal("warning", otherVoice.Severity);
        Assert.Null(otherVoice.GameVerdict);
        Assert.Equal("SD-STEAM-002", Assert.Single(other.Findings, f => f.Method.Name == "Account").RuleId);
    }

    [Fact]
    public void AnUnreadableImportIsACoverageGapNotACorruptAssembly()
    {
        var asm = new RawAssembly("Mod");
        var delete = asm.Method("System.Runtime", "System.IO", "File", "Delete", Sig.Void, instance: false, Sig.String);
        asm.Class("Fx", "Entry", c =>
        {
            c.PInvokeWithBrokenModuleReference("Native", "Anything");
            c.PInvoke("Good", "kernel32.dll", "CreateProcessW");
            c.Method("Delete", il => { il.LoadString(asm.Str("x")); il.Call(delete); il.OpCode(ILOpCode.Ret); });
        });

        var report = ExecutionAndSteamRuleTests.Scan(asm);

        var target = Assert.Single(report.Coverage.Targets);
        Assert.Equal("analyzed", target.Status);
        var gap = Assert.Single(report.Coverage.Reasons, r => r.Code == "pinvoke-import-unreadable");
        Assert.Equal("1", gap.Detail);
        Assert.Equal("partial", report.Coverage.Status);
        // The rest of the assembly was still read.
        Assert.Contains(report.Findings, f => f.RuleId == "SD-PROCESS-006");
        Assert.Contains(report.Findings, f => f.Method.Name == "Delete");
    }

    [Fact]
    public void ANativeMethodBodyIsCountedInCoverageAndIsNotObfuscation()
    {
        var asm = new RawAssembly("Mod");
        asm.Class("Fx", "Entry", c =>
        {
            c.NativeMethod("Thunk1", 0x55, 0x8B, 0xEC, 0xC3);
            c.NativeMethod("Thunk2", 0x55, 0x8B, 0xEC, 0xC3);
            c.RawMethod("Broken", 0xFE, 0xFE, 0xFE);
        });

        var report = ExecutionAndSteamRuleTests.Scan(asm);

        var native = Assert.Single(report.Coverage.Reasons, r => r.Code == "method-native-body");
        Assert.Equal("2", native.Detail);
        // Only the real IL that cannot be decoded is an undecodable method.
        Assert.Equal(1, report.Coverage.Reasons.Count(r => r.Code == "method-il-undecodable"));
        Assert.Equal(1, report.Findings.Count(f => f.RuleId == "SD-OBFUSC-001"));
    }
}
