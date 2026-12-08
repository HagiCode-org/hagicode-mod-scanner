using System.Reflection.Metadata;
using SuperDucky.Scanner.Analysis;
using SuperDucky.Scanner.Protocol;
using Xunit;

namespace SuperDucky.Scanner.Tests;

/// <summary>
/// The body of an <c>async</c> method or an iterator lives in a compiler-generated state machine. The Scanner reads
/// those bodies, so nothing can hide behind an <c>await</c>, but it reports them under the method the author wrote
/// and it does not mistake the state machine's <c>switch</c> for a flattening obfuscator's dispatcher.
/// </summary>
public class StateMachineTests
{
    private const string Rt = "System.Runtime";

    /// <summary>The code the compiler writes for these members is what the flattening test scans; keep them varied.</summary>
    public static class Fixtures
    {
        public static async Task Loop(int count)
        {
            for (var i = 0; i < count; i++)
            {
                await Task.Delay(1);
                if (i == 2) await Task.Yield();
                else await Task.Delay(2);
                Console.WriteLine(i);
            }

            try
            {
                await Task.Delay(3);
            }
            catch (InvalidOperationException)
            {
                await Task.Delay(4);
            }
            finally
            {
                await Task.Delay(5);
            }

            await Task.Run(() => Console.WriteLine("work"));
        }

        public static async Task<int> Sequence()
        {
            var a = await Task.FromResult(1);
            var b = await Task.FromResult(2);
            var c = await Task.FromResult(3);
            var d = await Task.FromResult(4);
            var e = await Task.FromResult(5);
            return a + b + c + d + e;
        }

        public static IEnumerable<int> Iterator(int count)
        {
            for (var i = 0; i < count; i++)
            {
                yield return i;
                if (i > 3) yield return i * 2;
                else yield return i * 3;
                yield return 7;
                yield return 8;
            }
        }
    }

    [Theory]
    [InlineData("Fx.Entry/<Run>d__0", "Fx.Entry", "Run")]
    [InlineData("Fx.Entry/<Run>d__12", "Fx.Entry", "Run")]
    [InlineData("Fx.Entry`1/<Load>d__3`1", "Fx.Entry`1", "Load")]
    [InlineData("Fx.Entry/<System.Collections.IEnumerable.GetEnumerator>d__2", "Fx.Entry", "System.Collections.IEnumerable.GetEnumerator")]
    [InlineData("Fx.Entry/Outer/<Run>d__0", "Fx.Entry/Outer", "Run")]
    public void AStateMachineTypeIsMappedToTheMethodTheAuthorWrote(string generated, string authorType, string authorMethod)
    {
        Assert.True(GeneratedNames.TryResolveStateMachine(generated, out var type, out var method));
        Assert.Equal(authorType, type);
        Assert.Equal(authorMethod, method);
    }

    [Theory]
    [InlineData("Fx.Entry")]
    [InlineData("<Run>d__0")]
    [InlineData("Fx.Entry/<>c")]
    [InlineData("Fx.Entry/<>c__DisplayClass0_0")]
    [InlineData("Fx.Entry/<<Run>g__Inner|0_0>d")]
    [InlineData("Fx.Entry/<Run>d__x")]
    [InlineData("Fx.Entry/Run")]
    public void OtherTypesAreLeftAlone(string declaringType)
    {
        Assert.False(GeneratedNames.TryResolveStateMachine(declaringType, out _, out _));
    }

    private static ScanReport ScanStateMachine()
    {
        var asm = new RawAssembly("Mod");
        var run = asm.Method(Rt, "System.Threading.Tasks", "Task", "Run", Sig.Object, false, Sig.Object);
        var entry = asm.Class("Fx", "Entry", c =>
        {
            c.Method("Run", il => il.OpCode(ILOpCode.Ret));
            c.Method("Plain", il => { il.OpCode(ILOpCode.Ldnull); il.Call(run); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
        });
        asm.Class("", "<Run>d__0", c =>
        {
            c.Method("MoveNext", il => { il.OpCode(ILOpCode.Ldnull); il.Call(run); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
        }, enclosing: entry);
        asm.Class("", "<>c", c =>
        {
            c.Method("<Run>b__0_0", il => { il.OpCode(ILOpCode.Ldnull); il.Call(run); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); });
        }, enclosing: entry);
        return ExecutionAndSteamRuleTests.Scan(asm);
    }

    [Fact]
    public void ACallInsideAStateMachineIsReportedUnderTheAuthorsMethod()
    {
        var report = ScanStateMachine();

        var inMachine = Assert.Single(report.Findings, f => f.Method.GeneratedFrom is not null);
        Assert.Equal("SD-THREAD-001", inMachine.RuleId);
        Assert.Equal("Fx.Entry", inMachine.Method.DeclaringType);
        Assert.Equal("Run", inMachine.Method.Name);
        Assert.Equal("Fx.Entry/<Run>d__0.MoveNext", inMachine.Method.GeneratedFrom);
        // The token still points at the method that holds the code.
        Assert.StartsWith("0x06", inMachine.Method.Token);
    }

    [Fact]
    public void OrdinaryAndLambdaMethodsKeepTheirOwnLocation()
    {
        var report = ScanStateMachine();

        var plain = Assert.Single(report.Findings, f => f.Method.Name == "Plain");
        Assert.Null(plain.Method.GeneratedFrom);
        Assert.Equal("Fx.Entry", plain.Method.DeclaringType);

        var lambda = Assert.Single(report.Findings, f => f.Method.Name == "<Run>b__0_0");
        Assert.Null(lambda.Method.GeneratedFrom);
        Assert.Equal("Fx.Entry/<>c", lambda.Method.DeclaringType);
    }

    [Fact]
    public void TaskDelayIsAThreadRuleBecauseTheGameCountsItAsOne()
    {
        var asm = new RawAssembly("Mod");
        var delay = asm.Method(Rt, "System.Threading.Tasks", "Task", "Delay", Sig.Object, false, Sig.Int32);
        asm.Class("Fx", "Entry", c => c.Method("Wait", il => { il.LoadConstantI4(1); il.Call(delay); il.OpCode(ILOpCode.Pop); il.OpCode(ILOpCode.Ret); }));

        var report = ExecutionAndSteamRuleTests.Scan(asm);

        var finding = Assert.Single(report.Findings, f => f.RuleId == "SD-THREAD-001");
        Assert.Equal("refused", finding.GameVerdict);
    }

    [Fact]
    public void CompilerStateMachinesAreNotFlatteningAndAreStillScanned()
    {
        // This assembly holds the real compiler output for Fixtures (a state machine with loops, try/catch/finally and
        // many awaits, and an iterator with many yields), in the configuration the tests run in.
        var root = global::SuperDucky.Scanner.Tests.Fixtures.NewRoot();
        File.Copy(typeof(StateMachineTests).Assembly.Location, Path.Combine(root, "Mod.dll"));
        var request = global::SuperDucky.Scanner.Tests.Fixtures.Request(root, "declared", [global::SuperDucky.Scanner.Tests.Fixtures.Captured("Mod.dll")]);
        request.GameProvidedReferences = ["UnityEngine", "Steamworks", "Assembly-CSharp"];

        var report = ScanEngine.Run(request, global::SuperDucky.Scanner.Tests.Fixtures.LoadRules(), "0.1.0");

        Assert.DoesNotContain(report.Findings, f => f.RuleId is "SD-OBFUSC-009" or "SD-OBFUSC-010");
        // The await-heavy body was read: its Task.Run is found, under the method the author wrote. Its Task.Delay
        // calls are threads too, so the method has more than one SD-THREAD-001 finding.
        var found = Assert.Single(report.Findings, f => f.RuleId == "SD-THREAD-001" && f.Method.Name == "Loop" && f.MatchedTarget.Contains("Run"));
        Assert.Contains("StateMachineTests/Fixtures", found.Method.DeclaringType);
        Assert.Contains("MoveNext", found.Method.GeneratedFrom);
    }
}
