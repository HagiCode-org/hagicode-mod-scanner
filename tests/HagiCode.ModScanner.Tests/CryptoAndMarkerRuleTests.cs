using System.Reflection.Metadata;
using SuperDucky.Scanner.Protocol;
using Xunit;

namespace SuperDucky.Scanner.Tests;

/// <summary>
/// Cryptography use, hand-written cipher tables, and the wider set of behaviour markers: anti-analysis, persistence,
/// exfiltration endpoints, process injection, input and media capture, reconnaissance. Also the rules inherited from
/// the capa-rules library.
/// </summary>
public class CryptoAndMarkerRuleTests
{
    private const string Rt = "System.Runtime";
    private const string Crypto = "System.Security.Cryptography";

    private static IEnumerable<string> Ids(ScanReport report, string method) =>
        report.Findings.Where(f => f.Method.Name == method).Select(f => f.RuleId).OrderBy(x => x, StringComparer.Ordinal);

    private static void Body(RawAssembly asm, RawAssembly.ClassScope c, string name, MemberReferenceHandle call, bool constructor = false) =>
        c.Method(name, il =>
        {
            if (constructor) il.OpCode(ILOpCode.Newobj); else il.OpCode(ILOpCode.Ldnull);
            if (constructor) il.Token(call); else il.Call(call);
            il.OpCode(ILOpCode.Pop);
            il.OpCode(ILOpCode.Ret);
        });

    [Fact]
    public void SymmetricAndAsymmetricCryptographyAreReportedAndHashingIsNot()
    {
        var asm = new RawAssembly("Mod");
        var obj = Sig.Class(asm.Type(Rt, "System", "Object"));
        var aes = asm.Method(Rt, Crypto, "Aes", "Create", obj);
        var rijndael = asm.Method(Rt, Crypto, "RijndaelManaged", ".ctor", Sig.Void, instance: true);
        var stream = asm.Method(Rt, Crypto, "CryptoStream", ".ctor", Sig.Void, instance: true);
        var tripleDes = asm.Method(Rt, Crypto, "TripleDESCryptoServiceProvider", "CreateEncryptor", obj, instance: true);
        var rsa = asm.Method(Rt, Crypto, "RSA", "Create", obj);
        var ecdsa = asm.Method(Rt, Crypto, "ECDsa", "Create", obj);
        var dpapi = asm.Method(Rt, Crypto, "ProtectedData", "Unprotect", obj);
        var sha = asm.Method(Rt, Crypto, "SHA256", "Create", obj);
        var random = asm.Method(Rt, Crypto, "RandomNumberGenerator", "GetBytes", Sig.Void);
        var bouncy = asm.Method("BouncyCastle.Crypto", "Org.BouncyCastle.Crypto.Engines", "AesEngine", ".ctor", Sig.Void, instance: true);
        asm.Class("Fx", "Entry", c =>
        {
            Body(asm, c, "Aes", aes);
            Body(asm, c, "Rijndael", rijndael, constructor: true);
            Body(asm, c, "Stream", stream, constructor: true);
            Body(asm, c, "TripleDes", tripleDes);
            Body(asm, c, "Rsa", rsa);
            Body(asm, c, "Ecdsa", ecdsa);
            Body(asm, c, "Dpapi", dpapi);
            Body(asm, c, "Sha", sha);
            Body(asm, c, "Random", random);
            Body(asm, c, "Library", bouncy, constructor: true);
        });

        var report = ExecutionAndSteamRuleTests.Scan(asm);

        Assert.Equal(["SD-CRYPTO-001"], Ids(report, "Aes"));
        Assert.Equal(["SD-CRYPTO-001"], Ids(report, "Rijndael"));
        Assert.Equal(["SD-CRYPTO-001"], Ids(report, "Stream"));
        // The inherited capa rule for the same call is dropped in favour of the one written here.
        Assert.Equal(["SD-CRYPTO-001"], Ids(report, "TripleDes"));
        Assert.Equal(["SD-CRYPTO-002"], Ids(report, "Rsa"));
        Assert.Equal(["SD-CRYPTO-002"], Ids(report, "Ecdsa"));
        Assert.Equal(["SD-CRYPTO-003"], Ids(report, "Dpapi"));
        Assert.Empty(Ids(report, "Sha"));
        Assert.Empty(Ids(report, "Random"));
        Assert.Equal(["SD-CRYPTO-004"], Ids(report, "Library"));

        var aesFinding = report.Findings.Single(f => f.Method.Name == "Aes");
        Assert.Equal("notice", aesFinding.Severity);
        Assert.Contains("mbc:C0027", aesFinding.Tags!);
        Assert.Null(aesFinding.Source);
        Assert.Equal("warning", report.Findings.Single(f => f.Method.Name == "Dpapi").Severity);
    }

    [Fact]
    public void NativeCryptographyIsReportedByModuleOrByEntryPoint()
    {
        var asm = new RawAssembly("Mod");
        asm.Class("Fx", "Entry", c =>
        {
            c.PInvoke("Bcrypt", "bcrypt.dll", "BCryptEncrypt");
            c.PInvoke("Advapi", "advapi32.dll", "CryptEncrypt");
            c.PInvoke("Registry", "advapi32.dll", "RegOpenKeyExW");
        });

        var report = ExecutionAndSteamRuleTests.Scan(asm);

        Assert.Equal(["SD-CRYPTO-005", "SD-PINVOKE-001"], Ids(report, "Bcrypt"));
        Assert.Equal(["SD-CRYPTO-005", "SD-PINVOKE-001"], Ids(report, "Advapi"));
        Assert.Equal(["SD-PINVOKE-001"], Ids(report, "Registry"));
    }

    [Fact]
    public void ACipherTableInStaticDataGivesAwayACipherThatNeverCallsTheFramework()
    {
        var sbox = new byte[256];
        new Random(7).NextBytes(sbox);
        byte[] aesStart = [0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76];
        aesStart.CopyTo(sbox, 0);
        var sha = new byte[256];
        new Random(8).NextBytes(sha);
        BitConverter.GetBytes(0x428A2F98u).CopyTo(sha, 16);
        BitConverter.GetBytes(0x71374491u).CopyTo(sha, 20);
        BitConverter.GetBytes(0xB5C0FBCFu).CopyTo(sha, 24);
        BitConverter.GetBytes(0xE9B5DBA5u).CopyTo(sha, 28);
        var plain = new byte[256];
        new Random(9).NextBytes(plain);
        plain[0] = 0x01;

        var asm = new RawAssembly("Mod");
        var box = asm.SizedStruct("<PrivateImplementationDetails>", "__StaticArray_256", 256);
        asm.Class("<PrivateImplementationDetails>", "Data", c =>
        {
            c.DataField("Sbox", box, sbox);
            c.DataField("Rounds", box, sha);
            c.DataField("Plain", box, plain);
        });

        var report = ExecutionAndSteamRuleTests.Scan(asm);

        Assert.Equal(2, report.Findings.Count);
        Assert.All(report.Findings, f => Assert.Equal("SD-CRYPTO-006", f.RuleId));
        Assert.Contains(report.Findings, f => f.MatchedTarget.StartsWith("AES S-box constants", StringComparison.Ordinal) && f.MatchedTarget.Contains("Sbox"));
        Assert.Contains(report.Findings, f => f.MatchedTarget.StartsWith("SHA-256 constants", StringComparison.Ordinal) && f.MatchedTarget.Contains("Rounds"));
    }

    [Fact]
    public void AntiAnalysisPersistenceAndExfiltrationMarkersAreReported()
    {
        var asm = new RawAssembly("Mod");
        var attached = asm.Method(Rt, "System.Diagnostics", "Debugger", "get_IsAttached", Sig.Bool);
        asm.Class("Fx", "Entry", c =>
        {
            Body(asm, c, "ManagedDebuggerCheck", attached);
            c.PInvoke("NativeDebuggerCheck", "kernel32.dll", "IsDebuggerPresent");
            void Text(string method, string value) => c.Method(method, il => { il.LoadString(asm.Str(value)); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            Text("VmProbe", "VBoxService.exe");
            Text("RunKey", @"Software\Microsoft\Windows\CurrentVersion\Run");
            Text("Webhook", "https://discord.com/api/webhooks/123/abc");
            Text("PublicIp", "https://api.ipify.org");
            Text("Shell", "powershell -EncodedCommand AAAA");
            Text("Harmless", "https://example.org/changelog");
        });

        var report = ExecutionAndSteamRuleTests.Scan(asm);

        Assert.Equal(["SD-ANTI-001"], Ids(report, "ManagedDebuggerCheck"));
        Assert.Equal(["SD-ANTI-002", "SD-PINVOKE-001"], Ids(report, "NativeDebuggerCheck"));
        Assert.Equal(["SD-ANTI-003"], Ids(report, "VmProbe"));
        Assert.Equal(["SD-PERSIST-001"], Ids(report, "RunKey"));
        Assert.Equal(["SD-EXFIL-001"], Ids(report, "Webhook"));
        Assert.Equal(["SD-RECON-002"], Ids(report, "PublicIp"));
        Assert.Equal(["SD-PROCESS-005"], Ids(report, "Shell"));
        Assert.Empty(Ids(report, "Harmless"));
        Assert.Equal("critical", report.Findings.Single(f => f.Method.Name == "RunKey").Severity);
        Assert.Contains("attack:T1547.001", report.Findings.Single(f => f.Method.Name == "RunKey").Tags!);
    }

    [Fact]
    public void ProcessInjectionAndInputCaptureAreReportedIgnoringTheAnsiAndWideSuffix()
    {
        var asm = new RawAssembly("Mod");
        var clipboard = asm.Method(Rt, "System.Windows.Forms", "Clipboard", "GetText", Sig.String);
        var shot = asm.Method("UnityEngine.CoreModule", "UnityEngine", "ScreenCapture", "CaptureScreenshot", Sig.Void, false, Sig.String);
        var copyBuffer = asm.Method("UnityEngine.CoreModule", "UnityEngine", "GUIUtility", "get_systemCopyBuffer", Sig.String);
        var microphone = asm.Method("UnityEngine.AudioModule", "UnityEngine", "Microphone", "Start", Sig.Object);
        var deviceId = asm.Method("UnityEngine.CoreModule", "UnityEngine", "SystemInfo", "get_deviceUniqueIdentifier", Sig.String);
        var user = asm.Method(Rt, "System", "Environment", "get_UserName", Sig.String);
        asm.Class("Fx", "Entry", c =>
        {
            c.PInvoke("Write", "kernel32.dll", "WriteProcessMemory");
            c.PInvoke("Remote", "kernel32.dll", "CreateRemoteThread");
            c.PInvoke("Alloc", "kernel32.dll", "VirtualAlloc");
            c.PInvoke("Hook", "user32.dll", "SetWindowsHookExW");
            c.PInvoke("Keys", "user32.dll", "GetAsyncKeyState");
            c.PInvoke("Message", "user32.dll", "MessageBoxA");
            Body(asm, c, "Clipboard", clipboard);
            Body(asm, c, "Shot", shot);
            Body(asm, c, "CopyBuffer", copyBuffer);
            Body(asm, c, "Mic", microphone);
            Body(asm, c, "DeviceId", deviceId);
            Body(asm, c, "User", user);
        });

        var report = ExecutionAndSteamRuleTests.Scan(asm);

        Assert.Equal(["SD-INJECT-001", "SD-PINVOKE-001"], Ids(report, "Write"));
        Assert.Equal(["SD-INJECT-001", "SD-PINVOKE-001"], Ids(report, "Remote"));
        Assert.Equal(["SD-INJECT-002", "SD-PINVOKE-001"], Ids(report, "Alloc"));
        Assert.Equal(["SD-INPUT-001", "SD-PINVOKE-001"], Ids(report, "Hook"));
        Assert.Equal(["SD-INPUT-001", "SD-PINVOKE-001"], Ids(report, "Keys"));
        Assert.Equal(["SD-PINVOKE-001"], Ids(report, "Message"));
        Assert.Equal(["SD-INPUT-002"], Ids(report, "Clipboard"));
        // The game files a screenshot under file access too, so both rules speak.
        Assert.Equal(["SD-FILE-002", "SD-INPUT-003"], Ids(report, "Shot"));
        Assert.Equal(["SD-INPUT-002"], Ids(report, "CopyBuffer"));
        Assert.Equal(["SD-INPUT-003"], Ids(report, "Mic"));
        Assert.Equal(["SD-RECON-001"], Ids(report, "DeviceId"));
        Assert.Equal(["SD-RECON-001"], Ids(report, "User"));
        Assert.Equal("critical", report.Findings.First(f => f.RuleId == "SD-INJECT-001").Severity);
    }

    [Fact]
    public void ARuleInheritedFromCapaReportsWhereTheRulesWrittenHereAreSilent()
    {
        var asm = new RawAssembly("Mod");
        var send = asm.Method("System.Windows.Forms", "System.Windows.Forms", "SendKeys", "Send", Sig.Void, false, Sig.String);
        asm.Class("Fx", "Entry", c => c.Method("Keys", il => { il.LoadString(asm.Str("a")); il.Call(send); il.OpCode(ILOpCode.Ret); }));

        var report = ExecutionAndSteamRuleTests.Scan(asm);

        var finding = Assert.Single(report.Findings);
        Assert.StartsWith("SD-CAPA-", finding.RuleId, StringComparison.Ordinal);
        Assert.Equal("input-capture", finding.Category);
        Assert.Equal("capa-rules: send keystrokes", finding.Source);
    }
}
