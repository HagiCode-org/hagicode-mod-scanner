using SuperDucky.Scanner.Analysis;
using Xunit;

namespace SuperDucky.Scanner.Tests;

public class IlWalkerTests
{
    [Fact]
    public void FindsCallWithItsOffsetAndToken()
    {
        // nop; call 0x0A000001; ret
        byte[] il = [0x00, 0x28, 0x01, 0x00, 0x00, 0x0A, 0x2A];
        var refs = new List<IlWalker.MethodReference>();

        Assert.True(IlWalker.TryCollectMethodReferences(il, refs));

        var call = Assert.Single(refs);
        Assert.Equal(1, call.Offset);
        Assert.Equal(0x0A000001, call.Token);
        Assert.False(call.IsDelegateLoad);
    }

    [Fact]
    public void SkipsOperandsOfOtherInstructionsSoLaterCallsStayAligned()
    {
        // ldstr 0x70000001; ldc.i8 (8 bytes); switch with 2 targets; callvirt 0x0A000002; ret
        byte[] il =
        [
            0x72, 0x01, 0x00, 0x00, 0x70,
            0x21, 1, 0, 0, 0, 0, 0, 0, 0,
            0x45, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0x6F, 0x02, 0x00, 0x00, 0x0A,
            0x2A,
        ];
        var refs = new List<IlWalker.MethodReference>();

        Assert.True(IlWalker.TryCollectMethodReferences(il, refs));

        var call = Assert.Single(refs);
        Assert.Equal(0x0A000002, call.Token);
        Assert.Equal(5 + 9 + 13, call.Offset);
    }

    [Fact]
    public void RecordsTwoByteDelegateLoads()
    {
        // ldftn 0x06000003; ret
        byte[] il = [0xFE, 0x06, 0x03, 0x00, 0x00, 0x06, 0x2A];
        var refs = new List<IlWalker.MethodReference>();

        Assert.True(IlWalker.TryCollectMethodReferences(il, refs));

        var load = Assert.Single(refs);
        Assert.True(load.IsDelegateLoad);
        Assert.Equal(0x06000003, load.Token);
    }

    [Fact]
    public void UnknownOpcodeMakesTheBodyUndecodable()
    {
        byte[] il = [0x00, 0xE1, 0x2A];

        Assert.False(IlWalker.TryCollectMethodReferences(il, new List<IlWalker.MethodReference>()));
    }

    [Fact]
    public void UnknownTwoByteOpcodeMakesTheBodyUndecodable()
    {
        byte[] il = [0xFE, 0x08, 0x2A];

        Assert.False(IlWalker.TryCollectMethodReferences(il, new List<IlWalker.MethodReference>()));
    }

    [Fact]
    public void TruncatedOperandMakesTheBodyUndecodable()
    {
        byte[] il = [0x28, 0x01, 0x00];

        Assert.False(IlWalker.TryCollectMethodReferences(il, new List<IlWalker.MethodReference>()));
    }

    [Fact]
    public void TruncatedTwoByteOpcodeMakesTheBodyUndecodable()
    {
        byte[] il = [0x00, 0xFE];

        Assert.False(IlWalker.TryCollectMethodReferences(il, new List<IlWalker.MethodReference>()));
    }

    [Fact]
    public void DecodeKeepsOperandsAndBranchTargetsForStackAnalysis()
    {
        // ldc.i4.s -2; brtrue.s +1; nop; ret
        byte[] il = [0x1F, 0xFE, 0x2D, 0x01, 0x00, 0x2A];
        var instructions = new List<IlWalker.Instruction>();
        var targets = new HashSet<int>();

        Assert.True(IlWalker.TryDecode(il, instructions, targets));

        Assert.Equal(4, instructions.Count);
        Assert.Equal(-2, instructions[0].Operand);
        Assert.Equal(5, instructions[1].Target);
        Assert.Contains(5, targets);
    }

    [Fact]
    public void DecodeRejectsAnUnknownOpcodeAndAnOversizedSwitch()
    {
        Assert.False(IlWalker.TryDecode([0x24, 0x2A], [], []));
        Assert.False(IlWalker.TryDecode([0x45, 0xFF, 0xFF, 0xFF, 0x7F, 0x2A], [], []));
    }
}
