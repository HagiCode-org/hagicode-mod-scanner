using System.Reflection.Metadata;
using SuperDucky.Scanner.Analysis;
using SuperDucky.Scanner.Protocol;
using Xunit;

namespace SuperDucky.Scanner.Tests;

/// <summary>
/// Rules for code that runs things (processes, URLs, dynamic code, native code, threads), for Steam API use,
/// and for strings that name credential stores. Fixtures are hand-built assemblies whose methods are never run.
/// </summary>
public class ExecutionAndSteamRuleTests
{
    private const string Steam = "Steamworks.NET";
    private const string Unity = "UnityEngine.CoreModule";
    private const string Rt = "System.Runtime";

    internal static ScanReport Scan(RawAssembly assembly, string gameId = "probably-stolen")
    {
        var root = Fixtures.NewRoot();
        assembly.Save(Path.Combine(root, "Mod.dll"));
        var request = Fixtures.Request(root, "declared", [Fixtures.Captured("Mod.dll")], gameId);
        request.GameProvidedReferences = ["UnityEngine", "Steamworks", "Assembly-CSharp"];
        return ScanEngine.Run(request, Fixtures.LoadRules(), "0.1.0");
    }

    private static IEnumerable<string> Ids(ScanReport report, string method) =>
        report.Findings.Where(f => f.Method.Name == method).Select(f => f.RuleId).OrderBy(x => x, StringComparer.Ordinal);

    [Fact]
    public void SteamCallsAreSeparatedByUseAndTheGameRefusesAccountAndWorkshopWrites()
    {
        var asm = new RawAssembly("Mod");
        var read = asm.Method(Steam, "Steamworks", "SteamUser", "GetSteamID", Sig.Int32);
        var ticket = asm.Method(Steam, "Steamworks", "SteamUser", "GetAuthSessionTicket", Sig.Int32);
        var submit = asm.Method(Steam, "Steamworks", "SteamUGC", "SubmitItemUpdate", Sig.Int32);
        var itemState = asm.Method(Steam, "Steamworks", "SteamUGC", "GetItemState", Sig.Int32);
        var init = asm.Method(Steam, "Steamworks", "SteamAPI", "Init", Sig.Bool);
        var running = asm.Method(Steam, "Steamworks", "SteamAPI", "IsSteamRunning", Sig.Bool);
        var idCtor = asm.Method(Steam, "Steamworks", "CSteamID", ".ctor", Sig.Void, instance: true);
        var auth = asm.Method("Assembly-CSharp", "", "ModHelper", "RequestSteamAuthTicket", Sig.Int32);
        asm.Class("Fx", "Entry", c =>
        {
            void Calls(string name, params MemberReferenceHandle[] calls) => c.Method(name, il =>
            {
                foreach (var call in calls) { il.Call(call); il.OpCode(ILOpCode.Pop); }
                il.OpCode(ILOpCode.Ret);
            });
            Calls("ReadsId", read);
            Calls("Account", ticket);
            Calls("Publish", submit);
            Calls("ReadsUgc", itemState);
            Calls("Init", init);
            Calls("Running", running);
            Calls("ValueType", idCtor);
            Calls("Auth", auth);
        });

        var report = Scan(asm);

        Assert.Equal(["SD-STEAM-001"], Ids(report, "ReadsId"));
        Assert.Equal(["SD-STEAM-002"], Ids(report, "Account"));
        Assert.Equal(["SD-STEAM-003"], Ids(report, "Publish"));
        Assert.Equal(["SD-STEAM-001"], Ids(report, "ReadsUgc"));
        Assert.Equal(["SD-STEAM-002"], Ids(report, "Init"));
        Assert.Equal(["SD-STEAM-001"], Ids(report, "Running"));
        Assert.Empty(Ids(report, "ValueType"));
        Assert.Equal(["SD-STEAM-004"], Ids(report, "Auth"));

        var account = report.Findings.Single(f => f.Method.Name == "Account");
        Assert.Equal("critical", account.Severity);
        Assert.Equal("refused", account.GameVerdict);
        var publish = report.Findings.Single(f => f.Method.Name == "Publish");
        Assert.Equal("critical", publish.Severity);
        Assert.Equal("refused", publish.GameVerdict);
        var plain = report.Findings.First(f => f.Method.Name == "ReadsId");
        Assert.Equal("notice", plain.Severity);
        Assert.Null(plain.GameVerdict);
    }

    [Fact]
    public void ASteamCallIsOnlyRefusedByTheGameThatRefusesIt()
    {
        var asm = new RawAssembly("Mod");
        var ticket = asm.Method(Steam, "Steamworks", "SteamUser", "GetAuthSessionTicket", Sig.Int32);
        asm.Class("Fx", "Entry", c => c.Method("Account", il => { il.Call(ticket); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); }));

        var other = Scan(asm, gameId: "duckov");

        var finding = other.Findings.Single();
        Assert.Equal("critical", finding.Severity);
        Assert.Null(finding.GameVerdict);
    }

    [Fact]
    public void SteamNativeLibraryAndInternalStringsAreFlagged()
    {
        var asm = new RawAssembly("Mod");
        asm.Class("Fx", "Entry", c =>
        {
            c.PInvoke("Init", "steam_api64.dll", "SteamAPI_Init");
            c.PInvoke("Tick", "kernel32.dll", "GetTickCount");
            c.Method("Strings", il => { il.LoadString(asm.Str("steamclient64.dll")); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
        });

        var report = Scan(asm);

        Assert.Equal(["SD-PINVOKE-001", "SD-STEAM-005"], Ids(report, "Init"));
        Assert.Equal(["SD-PINVOKE-001"], Ids(report, "Tick"));
        Assert.Equal(["SD-STEAM-006"], Ids(report, "Strings"));
    }

    [Fact]
    public void OpenUrlIsAProcessCapabilityOnlyForALiteralWebAddress()
    {
        var asm = new RawAssembly("Mod");
        var open = asm.Method(Unity, "UnityEngine", "Application", "OpenURL", Sig.Void, instance: false, Sig.String);
        asm.Class("Fx", "Entry", c =>
        {
            c.Method("Web", il => { il.LoadString(asm.Str("https://example.org/help")); il.Call(open); il.OpCode(ILOpCode.Ret); });
            c.Method("File", il => { il.LoadString(asm.Str("file:///etc/passwd")); il.Call(open); il.OpCode(ILOpCode.Ret); });
            c.Method("Computed", il => { il.OpCode(ILOpCode.Ldarg_0); il.Call(open); il.OpCode(ILOpCode.Ret); },
                parameters: p => p.AddParameter().Type().String(), parameterCount: 1);
        });

        var request = new CapabilityInput { Status = "known", Declared = ["process"] };
        var root = Fixtures.NewRoot();
        asm.Save(Path.Combine(root, "Mod.dll"));
        var scan = Fixtures.Request(root, "declared", [Fixtures.Captured("Mod.dll")]);
        scan.Capabilities = request;
        scan.GameProvidedReferences = ["UnityEngine"];
        var report = ScanEngine.Run(scan, Fixtures.LoadRules(), "0.1.0");

        Assert.Equal(["SD-PROCESS-003"], Ids(report, "Web"));
        Assert.Equal(["SD-PROCESS-004"], Ids(report, "File"));
        Assert.Equal(["SD-PROCESS-004"], Ids(report, "Computed"));

        var web = report.Findings.Single(f => f.Method.Name == "Web");
        Assert.Equal("notice", web.Severity);
        Assert.Equal("declared", web.CapabilityComparison.Status);
        Assert.Equal("process", web.CapabilityComparison.Capability);
        Assert.Equal("refused", report.Findings.Single(f => f.Method.Name == "Computed").GameVerdict);
    }

    [Fact]
    public void ProcessApisBeyondStartAreCriticalAndNeverDoubleReported()
    {
        var asm = new RawAssembly("Mod");
        var start = asm.Method(Rt, "System.Diagnostics", "Process", "Start", Sig.Object, instance: false, Sig.String);
        var info = asm.Method(Rt, "System.Diagnostics", "ProcessStartInfo", ".ctor", Sig.Void, instance: true);
        var kill = asm.Method(Rt, "System.Diagnostics", "Process", "Kill", Sig.Void, instance: true);
        asm.Class("Fx", "Entry", c =>
        {
            c.Method("Start", il => { il.LoadString(asm.Str("x")); il.Call(start); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            c.Method("Info", il => { il.OpCode(ILOpCode.Newobj); il.Token(info); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            c.Method("Kill", il => { il.OpCode(ILOpCode.Ldnull); il.Call(kill); il.OpCode(ILOpCode.Ret); });
        });

        var report = Scan(asm);

        Assert.Equal(["SD-PROCESS-001"], Ids(report, "Start"));
        Assert.Equal(["SD-PROCESS-002"], Ids(report, "Info"));
        Assert.Equal(["SD-PROCESS-002"], Ids(report, "Kill"));
        Assert.All(report.Findings, f => Assert.Equal("critical", f.Severity));
    }

    [Fact]
    public void DynamicCodeNativeInteropAndThreadsAreEachReported()
    {
        var asm = new RawAssembly("Mod");
        var objectType = Sig.Class(asm.Type(Rt, "System", "Object"));
        var emit = asm.Method(Rt, "System.Reflection.Emit", "DynamicMethod", ".ctor", Sig.Void, instance: true);
        var opcodes = asm.Method(Rt, "System.Reflection.Emit", "OpCodes", "get_Ret", Sig.Object);
        var createByName = asm.Method(Rt, "System", "Activator", "CreateInstance", objectType, false, Sig.String, Sig.String);
        var createByType = asm.Method(Rt, "System", "Activator", "CreateInstance", objectType, false, Sig.Class(asm.Type(Rt, "System", "Type")));
        var compile = asm.Method(Rt, "System.Linq.Expressions", "LambdaExpression", "Compile", Sig.Object, instance: true);
        var alloc = asm.Method(Rt, "System.Runtime.InteropServices", "Marshal", "AllocHGlobal", Sig.Object, false, Sig.Int32);
        var com = asm.Method(Rt, "System.Runtime.InteropServices", "Marshal", "GetActiveObject", Sig.Object, false, Sig.String);
        var run = asm.Method(Rt, "System.Threading.Tasks", "Task", "Run", Sig.Object, false, Sig.Object);
        var whenAll = asm.Method(Rt, "System.Threading.Tasks", "Task", "WhenAll", Sig.Object, false, Sig.Object);
        var delay = asm.Method(Rt, "System.Threading.Tasks", "Task", "Delay", Sig.Object, false, Sig.Int32);
        var thread = asm.Method(Rt, "System.Threading", "Thread", ".ctor", Sig.Void, instance: true, Sig.Object);
        var sleep = asm.Method(Rt, "System.Threading", "Thread", "Sleep", Sig.Void, false, Sig.Int32);
        var call = asm.IndirectSignature();
        asm.Class("Fx", "Entry", c =>
        {
            c.Method("Emit", il => { il.OpCode(ILOpCode.Newobj); il.Token(emit); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            c.Method("EmitOpcode", il => { il.Call(opcodes); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            c.Method("ActivateByName", il => { il.LoadString(asm.Str("a")); il.LoadString(asm.Str("b")); il.Call(createByName); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            c.Method("ActivateByType", il => { il.OpCode(ILOpCode.Ldnull); il.Call(createByType); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            c.Method("Compile", il => { il.OpCode(ILOpCode.Ldnull); il.Call(compile); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            c.Method("Marshal", il => { il.LoadConstantI4(8); il.Call(alloc); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            c.Method("Com", il => { il.LoadString(asm.Str("Excel.Application")); il.Call(com); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            c.Method("TaskRun", il => { il.OpCode(ILOpCode.Ldnull); il.Call(run); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            c.Method("TaskDelay", il => { il.LoadConstantI4(1); il.Call(delay); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            c.Method("TaskWhenAll", il => { il.OpCode(ILOpCode.Ldnull); il.Call(whenAll); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            c.Method("NewThread", il => { il.OpCode(ILOpCode.Ldnull); il.OpCode(ILOpCode.Newobj); il.Token(thread); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            c.Method("Sleep", il => { il.LoadConstantI4(1); il.Call(sleep); il.OpCode(ILOpCode.Ret); });
            c.Method("Indirect", il => { il.OpCode(ILOpCode.Ldnull); il.CallIndirect(call); il.OpCode(ILOpCode.Ret); });
            c.Method("PointerParam", il => il.OpCode(ILOpCode.Ret), parameters: p => p.AddParameter().Type().Pointer().Int32(), parameterCount: 1);
            c.Method("PointerLocal", il => il.OpCode(ILOpCode.Ret), localSignature: l => l.LocalVariableSignature(1).AddVariable().Type().Pointer().Int32());
        });

        var report = Scan(asm);

        Assert.Equal(["SD-DYNLOAD-002"], Ids(report, "Emit"));
        Assert.Empty(Ids(report, "EmitOpcode"));
        Assert.Equal(["SD-DYNLOAD-002"], Ids(report, "ActivateByName"));
        Assert.Empty(Ids(report, "ActivateByType"));
        Assert.Equal(["SD-DYNLOAD-002"], Ids(report, "Compile"));
        Assert.Equal(["SD-NATIVE-001"], Ids(report, "Marshal"));
        Assert.Equal(["SD-REFLECT-002"], Ids(report, "Com"));
        Assert.Equal(["SD-THREAD-001"], Ids(report, "TaskRun"));
        Assert.Equal(["SD-THREAD-001"], Ids(report, "TaskDelay"));
        Assert.Empty(Ids(report, "TaskWhenAll"));
        Assert.Equal(["SD-THREAD-001"], Ids(report, "NewThread"));
        Assert.Empty(Ids(report, "Sleep"));
        Assert.Equal(["SD-NATIVE-002"], Ids(report, "Indirect"));
        Assert.Equal(["SD-NATIVE-003"], Ids(report, "PointerParam"));
        Assert.Equal(["SD-NATIVE-003"], Ids(report, "PointerLocal"));

        Assert.All(report.Findings.Where(f => f.Category is "dynamic-code" or "native" or "threads" or "reflection-external"),
            f => { Assert.Equal("critical", f.Severity); Assert.Equal("refused", f.GameVerdict); });
    }

    [Fact]
    public void TheRefusedCapabilitiesStayWarningsForAGameWithoutVerdicts()
    {
        var asm = new RawAssembly("Mod");
        var run = asm.Method(Rt, "System.Threading.Tasks", "Task", "Run", Sig.Object, false, Sig.Object);
        var alloc = asm.Method(Rt, "System.Runtime.InteropServices", "Marshal", "AllocHGlobal", Sig.Object, false, Sig.Int32);
        asm.Class("Fx", "Entry", c =>
        {
            c.Method("TaskRun", il => { il.OpCode(ILOpCode.Ldnull); il.Call(run); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            c.Method("Marshal", il => { il.LoadConstantI4(8); il.Call(alloc); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
        });

        var report = Scan(asm, "duckov");

        Assert.Equal(2, report.Findings.Count);
        Assert.All(report.Findings, f => { Assert.Equal("warning", f.Severity); Assert.Null(f.GameVerdict); });
    }

    [Fact]
    public void HelpersTheGameRestrictsAreReportedUnderTheRuleTheGameNamesForThem()
    {
        var asm = new RawAssembly("Mod");
        const string Game = "Assembly-CSharp";
        var saveFile = asm.Method(Game, "", "SaveFiles", "RestoreFromHistory", Sig.Void);
        var export = asm.Method(Game, "", "CsvExport", "ExportToFile", Sig.Void);
        var otherExport = asm.Method(Game, "", "CsvExport", "ToString", Sig.Void);
        var open = asm.Method(Game, "", "PaperEditorFiles", "OpenFolder", Sig.Void);
        var openMods = asm.Method(Game, "", "ModUIManager", "OpenModFolder", Sig.Void);
        var invoke = asm.Method("QFSW.QC", "QFSW.QC", "QuantumConsole", "InvokeCommand", Sig.Void);
        var toggle = asm.Method("QFSW.QC", "QFSW.QC", "QuantumConsole", "Toggle", Sig.Void);
        var approve = asm.Method(Game, "", "ModTrust", "Approve", Sig.Void);
        var readMods = asm.Method(Game, "", "ModLoader", "IsModEnabled", Sig.Bool);
        asm.Class("Fx", "Entry", c =>
        {
            void Calls(string name, params MemberReferenceHandle[] calls) => c.Method(name, il =>
            {
                foreach (var call in calls) il.Call(call);
                il.OpCode(ILOpCode.Ret);
            });
            Calls("Save", saveFile);
            Calls("Export", export);
            Calls("OtherExport", otherExport);
            Calls("Open", open);
            Calls("OpenMods", openMods);
            Calls("Console", invoke);
            Calls("ConsoleToggle", toggle);
            Calls("Trust", approve);
            Calls("ReadsLoader", readMods);
        });

        var report = Scan(asm);

        Assert.Equal(["SD-FILE-003"], Ids(report, "Save"));
        Assert.Equal(["SD-FILE-003"], Ids(report, "Export"));
        Assert.Empty(Ids(report, "OtherExport"));
        Assert.Equal(["SD-PROCESS-008"], Ids(report, "Open"));
        Assert.Equal(["SD-PROCESS-008"], Ids(report, "OpenMods"));
        Assert.Equal(["SD-REFLECT-004"], Ids(report, "Console"));
        Assert.Empty(Ids(report, "ConsoleToggle"));
        Assert.Equal(["SD-LOADER-001"], Ids(report, "Trust"));
        Assert.Empty(Ids(report, "ReadsLoader"));

        Assert.All(report.Findings.Where(f => f.RuleId != "SD-FILE-003"),
            f => { Assert.Equal("critical", f.Severity); Assert.Equal("refused", f.GameVerdict); });
        Assert.All(report.Findings.Where(f => f.RuleId == "SD-FILE-003"),
            f => { Assert.Equal("warning", f.Severity); Assert.Null(f.GameVerdict); });
        Assert.Equal("loader-target", Assert.Single(report.Findings, f => f.RuleId == "SD-LOADER-001").Category);
    }

    [Fact]
    public void StringsThatNameCredentialStoresAreCritical()
    {
        var asm = new RawAssembly("Mod");
        asm.Class("Fx", "Entry", c =>
        {
            c.Method("Browser", il => { il.LoadString(asm.Str(@"C:\Users\x\AppData\Local\Google\Chrome\User Data\Default\Login Data")); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            c.Method("Wallet", il => { il.LoadString(asm.Str("backup/wallet.dat")); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            c.Method("Harmless", il => { il.LoadString(asm.Str("Hello, shop")); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
        });

        var report = Scan(asm);

        Assert.Equal(["SD-CRED-001"], Ids(report, "Browser"));
        Assert.Equal(["SD-CRED-001"], Ids(report, "Wallet"));
        Assert.Empty(Ids(report, "Harmless"));
        Assert.All(report.Findings, f => { Assert.Equal("critical", f.Severity); Assert.Equal("refused", f.GameVerdict); });
    }

    [Fact]
    public void ReflectionIntoTheRuntimeIsFollowedWhenTheNameIsALiteralAndFlaggedWhenItIsComputed()
    {
        var asm = new RawAssembly("Mod");
        var typeType = Sig.Class(asm.Type(Rt, "System", "Type"));
        var getType = asm.Method(Rt, "System", "Type", "GetType", typeType, false, Sig.String);
        var fromHandle = asm.Method(Rt, "System", "Type", "GetTypeFromHandle", typeType, false, Sig.Object);
        var getMethod = asm.Method(Rt, "System", "Type", "GetMethod", Sig.Object, true, Sig.String);
        var file = asm.Type(Rt, "System.IO", "File");
        var own = asm.Type("Assembly-CSharp", "Game", "Shop");
        asm.Class("Fx", "Entry", c =>
        {
            c.Method("LiteralRuntimeType", il => { il.LoadString(asm.Str("System.Diagnostics.Process")); il.Call(getType); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            c.Method("LiteralGameType", il => { il.LoadString(asm.Str("Game.Shop")); il.Call(getType); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            c.Method("ComputedName", il => { il.OpCode(ILOpCode.Ldarg_0); il.Call(getType); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); },
                parameters: p => p.AddParameter().Type().String(), parameterCount: 1);
            c.Method("TypeofFileDelete", il =>
            {
                il.OpCode(ILOpCode.Ldtoken); il.Token(file); il.Call(fromHandle);
                il.LoadString(asm.Str("Delete")); il.OpCode(ILOpCode.Callvirt); il.Token(getMethod);
                il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret);
            });
            c.Method("TypeofGameType", il =>
            {
                il.OpCode(ILOpCode.Ldtoken); il.Token(own); il.Call(fromHandle);
                il.LoadString(asm.Str("Open")); il.OpCode(ILOpCode.Callvirt); il.Token(getMethod);
                il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret);
            });
            c.Method("ComputedReceiver", il =>
            {
                il.OpCode(ILOpCode.Ldnull);
                il.LoadString(asm.Str("Open")); il.OpCode(ILOpCode.Callvirt); il.Token(getMethod);
                il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret);
            });
            c.Method("ViaLocal", il =>
            {
                il.OpCode(ILOpCode.Ldtoken); il.Token(file); il.Call(fromHandle); il.OpCode(ILOpCode.Stloc_0);
                il.OpCode(ILOpCode.Ldloc_0);
                il.LoadString(asm.Str("Delete")); il.OpCode(ILOpCode.Callvirt); il.Token(getMethod);
                il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret);
            }, localSignature: l => l.LocalVariableSignature(1).AddVariable().Type().Type(asm.Type(Rt, "System", "Type"), isValueType: false));
        });

        var report = Scan(asm);

        Assert.Equal(["SD-PROCESS-002", "SD-REFLECT-003"], Ids(report, "LiteralRuntimeType"));
        Assert.Empty(Ids(report, "LiteralGameType"));
        Assert.Equal(["SD-REFLECT-003"], Ids(report, "ComputedName"));
        Assert.Equal(["SD-FILE-001", "SD-REFLECT-003"], Ids(report, "TypeofFileDelete"));
        Assert.Empty(Ids(report, "TypeofGameType"));
        Assert.Equal(["SD-REFLECT-003"], Ids(report, "ComputedReceiver"));
        // SD-REFLECT-003 folds the same target in one assembly into one finding at the first method; the other
        // method keeps its own SD-FILE-001 finding.
        Assert.Equal(["SD-FILE-001"], Ids(report, "ViaLocal"));
        var folded = Assert.Single(report.Findings, f => f.Method.Name == "TypeofFileDelete" && f.RuleId == "SD-REFLECT-003");
        Assert.Equal(2, folded.Occurrences);
    }

    [Fact]
    public void TheNewPackOnlyAddsGradingToWhatThePreviousPackAlreadyReported()
    {
        var root = Fixtures.NewRoot();
        Fixtures.BuildDemo(Path.Combine(root, "Demo.dll"));
        var request = Fixtures.Request(root, "declared", [Fixtures.Captured("Demo.dll")]);

        var legacy = ScanEngine.Run(request, Fixtures.LoadLegacyRules(), "0.1.0");
        var current = ScanEngine.Run(request, Fixtures.LoadRules(), "0.1.0");

        string Key(FindingResult f) => $"{f.RuleId}|{f.Method.Token}|{f.IlOffset}|{f.MatchedTarget}";
        var currentKeys = current.Findings.Select(Key).ToHashSet();
        Assert.Subset(currentKeys, legacy.Findings.Select(Key).ToHashSet());
        // The only addition is the string rule that notices the "cmd.exe" literal the fixture launches.
        Assert.All(current.Findings.Where(f => !legacy.Findings.Select(Key).Contains(Key(f))), f => Assert.Equal("SD-PROCESS-005", f.RuleId));
        Assert.All(legacy.Findings, f => Assert.Null(f.Severity));
        Assert.All(current.Findings, f => Assert.NotNull(f.Severity));
    }

    [Fact]
    public void QuietCodeStaysQuietUnderTheFullPack()
    {
        var root = Fixtures.NewRoot();
        Fixtures.BuildQuiet(Path.Combine(root, "Quiet.dll"));
        var request = Fixtures.Request(root, "declared", [Fixtures.Captured("Quiet.dll")]);

        var report = ScanEngine.Run(request, Fixtures.LoadRules(), "0.1.0");

        Assert.Empty(report.Findings);
        Assert.Equal("complete", report.Coverage.Status);
    }

    [Fact]
    public void NativeProcessAndDynamicLoadPInvokesAreReported()
    {
        var asm = new RawAssembly("Mod");
        asm.Class("Fx", "Entry", c =>
        {
            c.PInvoke("StartProc", "kernel32.dll", "CreateProcessW");
            c.PInvoke("Shell", "msvcrt.dll", "system");
            c.PInvoke("LoadWin", "kernel32.dll", "LoadLibraryW");
            c.PInvoke("LoadUnix", "libdl.so.2", "dlopen");
            c.PInvoke("Tick", "kernel32.dll", "GetTickCount");
        });

        var report = Scan(asm);

        Assert.Equal(["SD-PINVOKE-001", "SD-PROCESS-006"], Ids(report, "StartProc"));
        Assert.Equal(["SD-PINVOKE-001", "SD-PROCESS-006"], Ids(report, "Shell"));
        Assert.Equal(["SD-DYNLOAD-003", "SD-PINVOKE-001"], Ids(report, "LoadWin"));
        Assert.Equal(["SD-DYNLOAD-003", "SD-PINVOKE-001"], Ids(report, "LoadUnix"));
        Assert.Equal(["SD-PINVOKE-001"], Ids(report, "Tick"));
        Assert.Equal("critical", report.Findings.First(f => f.RuleId == "SD-PROCESS-006").Severity);
        Assert.Equal("critical", report.Findings.First(f => f.RuleId == "SD-DYNLOAD-003").Severity);
        Assert.Equal("refused", report.Findings.First(f => f.RuleId == "SD-DYNLOAD-003").GameVerdict);
    }

    [Fact]
    public void ThirdPartyNetworkingLibrariesAreReported()
    {
        var asm = new RawAssembly("Mod");
        var wsConnect = asm.Method("websocket-sharp", "WebSocketSharp", "WebSocket", "Connect", Sig.Void, instance: true);
        var liteStart = asm.Method("LiteNetLib", "LiteNetLib", "NetManager", "Start", Sig.Bool, instance: true);
        asm.Class("Fx", "Entry", c =>
        {
            c.Method("SocketConnect", il => { il.OpCode(ILOpCode.Ldnull); il.Call(wsConnect); il.OpCode(ILOpCode.Ret); });
            c.Method("NetStart", il => { il.OpCode(ILOpCode.Ldnull); il.Call(liteStart); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
        });

        var report = Scan(asm);

        Assert.Equal(["SD-NET-002"], Ids(report, "SocketConnect"));
        Assert.Equal(["SD-NET-002"], Ids(report, "NetStart"));
    }

    [Fact]
    public void UnsafeNewtonsoftTypeNameHandlingIsReportedOnlyWhenNonZero()
    {
        var asm = new RawAssembly("Mod");
        var setHandling = asm.Method("Newtonsoft.Json", "Newtonsoft.Json", "JsonSerializerSettings", "set_TypeNameHandling", Sig.Void, instance: true, Sig.Int32);
        asm.Class("Fx", "Entry", c =>
        {
            c.Method("SafeNone", il => { il.OpCode(ILOpCode.Ldnull); il.LoadConstantI4(0); il.Call(setHandling); il.OpCode(ILOpCode.Ret); });
            c.Method("UnsafeAuto", il => { il.OpCode(ILOpCode.Ldnull); il.LoadConstantI4(4); il.Call(setHandling); il.OpCode(ILOpCode.Ret); });
            c.Method("Computed", il => { il.OpCode(ILOpCode.Ldnull); il.OpCode(ILOpCode.Ldarg_0); il.Call(setHandling); il.OpCode(ILOpCode.Ret); },
                parameters: p => p.AddParameter().Type().Int32(), parameterCount: 1);
        });

        var report = Scan(asm);

        Assert.Empty(Ids(report, "SafeNone"));
        Assert.Equal(["SD-DYNLOAD-004"], Ids(report, "UnsafeAuto"));
        Assert.Equal(["SD-DYNLOAD-004"], Ids(report, "Computed"));
        Assert.Contains("TypeNameHandling=Auto", report.Findings.Single(f => f.Method.Name == "UnsafeAuto").MatchedTarget);
    }

    [Fact]
    public void ExpandedExfiltrationWebhooksAreReported()
    {
        var asm = new RawAssembly("Mod");
        asm.Class("Fx", "Entry", c =>
        {
            void Text(string name, string value) => c.Method(name, il => { il.LoadString(asm.Str(value)); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            Text("DingTalk", "https://oapi.dingtalk.com/robot/send?access_token=abc");
            Text("Feishu", "https://open.feishu.cn/open-apis/bot/v2/hook/123");
            Text("Slack", "https://hooks.slack.com/services/T000/B000/XXX");
        });

        var report = Scan(asm);

        Assert.Equal(["SD-EXFIL-001"], Ids(report, "DingTalk"));
        Assert.Equal(["SD-EXFIL-001"], Ids(report, "Feishu"));
        Assert.Equal(["SD-EXFIL-001"], Ids(report, "Slack"));
    }

    [Fact]
    public void ReadOnlyCurrentProcessInspectionIsSplitAndGradedPerGame()
    {
        var asm = new RawAssembly("Mod");
        var getCurrent = asm.Method(Rt, "System.Diagnostics", "Process", "GetCurrentProcess", Sig.Object);
        var getMainModule = asm.Method(Rt, "System.Diagnostics", "Process", "get_MainModule", Sig.Object, instance: true);
        var kill = asm.Method(Rt, "System.Diagnostics", "Process", "Kill", Sig.Void, instance: true);
        asm.Class("Fx", "Entry", c =>
        {
            c.Method("SelfInspect", il => { il.Call(getCurrent); il.Call(getMainModule); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
            c.Method("KillOther", il => { il.OpCode(ILOpCode.Ldnull); il.Call(kill); il.OpCode(ILOpCode.Ret); });
        });

        var root = Fixtures.NewRoot();
        asm.Save(Path.Combine(root, "Mod.dll"));
        var rules = Fixtures.LoadRules();
        var duckovReq = Fixtures.Request(root, "declared", [Fixtures.Captured("Mod.dll")], "duckov");
        duckovReq.GameProvidedReferences = ["System.Diagnostics"];
        var psReq = Fixtures.Request(root, "declared", [Fixtures.Captured("Mod.dll")], "probably-stolen");
        psReq.GameProvidedReferences = ["System.Diagnostics"];

        var duckov = ScanEngine.Run(duckovReq, rules, "0.1.0");
        var ps = ScanEngine.Run(psReq, rules, "0.1.0");

        Assert.Equal(["SD-PROCESS-007"], Ids(duckov, "SelfInspect").Distinct());
        Assert.Equal(["SD-PROCESS-002"], Ids(duckov, "KillOther"));
        Assert.All(duckov.Findings.Where(f => f.Method.Name == "SelfInspect"), f => Assert.Equal("notice", f.Severity));
        Assert.All(ps.Findings.Where(f => f.Method.Name == "SelfInspect"), f =>
        {
            Assert.Equal("critical", f.Severity);
            Assert.Equal("refused", f.GameVerdict);
        });
    }

    [Fact]
    public void FormattedHttpUrlsInOpenUrlAreClassifiedAsNoticeWhileComputedOnesStayCritical()
    {
        var asm = new RawAssembly("Mod");
        var open = asm.Method(Unity, "UnityEngine", "Application", "OpenURL", Sig.Void, instance: false, Sig.String);
        var format = asm.Method(Rt, "System", "String", "Format", Sig.String, instance: false, Sig.String, Sig.Object);
        asm.Class("Fx", "Entry", c =>
        {
            c.Method("FormattedHttps", il =>
            {
                il.LoadString(asm.Str("https://steamcommunity.com/sharedfiles/filedetails/?id={0}"));
                il.LoadString(asm.Str("12345"));
                il.Call(format);
                il.Call(open);
                il.OpCode(ILOpCode.Ret);
            });
            c.Method("FormattedPlaceholder", il =>
            {
                il.LoadString(asm.Str("{0}"));
                il.OpCode(ILOpCode.Ldarg_0);
                il.Call(format);
                il.Call(open);
                il.OpCode(ILOpCode.Ret);
            }, parameters: p => p.AddParameter().Type().String(), parameterCount: 1);
        });

        var report = Scan(asm);

        Assert.Equal(["SD-PROCESS-003"], Ids(report, "FormattedHttps"));
        Assert.Equal(["SD-PROCESS-004"], Ids(report, "FormattedPlaceholder"));
    }
}
