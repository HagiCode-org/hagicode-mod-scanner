using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;

namespace SuperDucky.Scanner.Analysis;

/// <summary>
/// A decoded method body with just enough stack tracking to answer one question: which instruction produced
/// the value a call consumes? The answer tells a literal argument from a computed one. The tracking is
/// deliberately conservative: it gives up (returns -1) at a branch target, a branch, a return, a throw or an
/// instruction whose stack effect it cannot know, so a "computed" verdict can be a false positive but a
/// "literal" verdict is never invented.
/// </summary>
internal sealed class BodyAnalysis
{
    private static readonly IReadOnlyDictionary<int, OpCode> OpCodes = BuildOpCodes();

    private readonly MetadataReader reader;

    public BodyAnalysis(MetadataReader reader, IReadOnlyList<IlWalker.Instruction> instructions, HashSet<int> branchTargets)
    {
        this.reader = reader;
        Instructions = instructions;
        BranchTargets = branchTargets;
    }

    public IReadOnlyList<IlWalker.Instruction> Instructions { get; }
    public HashSet<int> BranchTargets { get; }

    private static IReadOnlyDictionary<int, OpCode> BuildOpCodes()
    {
        var table = new Dictionary<int, OpCode>();
        foreach (var field in typeof(System.Reflection.Emit.OpCodes).GetFields(BindingFlags.Public | BindingFlags.Static))
        {
            if (field.FieldType != typeof(OpCode)) continue;
            var op = (OpCode)field.GetValue(null)!;
            table[(ushort)op.Value] = op;
        }
        return table;
    }

    public static bool IsLdstr(IlWalker.Instruction ins) => ins.Code == 0x72;

    public string UserString(IlWalker.Instruction ins) =>
        reader.GetUserString(MetadataTokens.UserStringHandle(ins.Operand & 0x00FFFFFF));

    /// <summary>
    /// Index of the instruction that pushed argument <paramref name="argIndex"/> (counted from the left,
    /// <c>this</c> first) of the call at <paramref name="callIndex"/>, or -1 when it cannot be told.
    /// </summary>
    public int FindProducer(int callIndex, int argIndex, int totalArgs)
    {
        var needed = totalArgs - argIndex;
        for (var j = callIndex - 1; j >= 0; j--)
        {
            if (BranchTargets.Contains(Instructions[j + 1].Offset)) return -1;
            var ins = Instructions[j];
            if (ins.Code == 0x00) continue;
            if (!OpCodes.TryGetValue(ins.Code, out var op)) return -1;
            if (op.FlowControl is FlowControl.Branch or FlowControl.Cond_Branch or FlowControl.Return or FlowControl.Throw) return -1;

            var pushes = Pushes(ins, op);
            if (pushes < 0) return -1;
            if (pushes >= needed) return j;
            var pops = Pops(ins, op);
            if (pops < 0) return -1;
            needed = needed - pushes + pops;
        }
        return -1;
    }

    /// <summary>Shape of a call-family instruction: how many values it takes and whether it pushes one.</summary>
    public (int Parameters, bool HasThis, bool ReturnsValue)? CallShape(int token)
    {
        try
        {
            var handle = MetadataTokens.EntityHandle(token);
            if (handle.Kind == HandleKind.MethodSpecification)
                handle = reader.GetMethodSpecification((MethodSpecificationHandle)handle).Method;

            switch (handle.Kind)
            {
                case HandleKind.MemberReference:
                {
                    var signature = reader.GetMemberReference((MemberReferenceHandle)handle)
                        .DecodeMethodSignature(MetadataNames.Instance, null);
                    return (signature.ParameterTypes.Length, signature.Header.IsInstance, signature.ReturnType != "System.Void");
                }
                case HandleKind.MethodDefinition:
                {
                    var signature = reader.GetMethodDefinition((MethodDefinitionHandle)handle)
                        .DecodeSignature(MetadataNames.Instance, null);
                    return (signature.ParameterTypes.Length, signature.Header.IsInstance, signature.ReturnType != "System.Void");
                }
                default:
                    return null;
            }
        }
        catch (Exception ex) when (ex is BadImageFormatException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }

    private int Pushes(IlWalker.Instruction ins, OpCode op)
    {
        switch (op.StackBehaviourPush)
        {
            case StackBehaviour.Push0:
                return 0;
            case StackBehaviour.Push1:
            case StackBehaviour.Pushi:
            case StackBehaviour.Pushi8:
            case StackBehaviour.Pushr4:
            case StackBehaviour.Pushr8:
            case StackBehaviour.Pushref:
                return 1;
            case StackBehaviour.Push1_push1:
                return 2;
            case StackBehaviour.Varpush:
                if (ins.Code == 0x73) return 1;
                if (ins.Code is 0x28 or 0x6F && CallShape(ins.Operand) is { } shape) return shape.ReturnsValue ? 1 : 0;
                return -1;
            default:
                return -1;
        }
    }

    private int Pops(IlWalker.Instruction ins, OpCode op)
    {
        switch (op.StackBehaviourPop)
        {
            case StackBehaviour.Pop0:
                return 0;
            case StackBehaviour.Pop1:
            case StackBehaviour.Popi:
            case StackBehaviour.Popref:
                return 1;
            case StackBehaviour.Pop1_pop1:
            case StackBehaviour.Popi_pop1:
            case StackBehaviour.Popi_popi:
            case StackBehaviour.Popi_popi8:
            case StackBehaviour.Popi_popr4:
            case StackBehaviour.Popi_popr8:
            case StackBehaviour.Popref_pop1:
            case StackBehaviour.Popref_popi:
                return 2;
            case StackBehaviour.Popi_popi_popi:
            case StackBehaviour.Popref_popi_popi:
            case StackBehaviour.Popref_popi_popi8:
            case StackBehaviour.Popref_popi_popr4:
            case StackBehaviour.Popref_popi_popr8:
            case StackBehaviour.Popref_popi_popref:
                return 3;
            case StackBehaviour.Varpop:
                if (ins.Code is 0x28 or 0x6F or 0x73 && CallShape(ins.Operand) is { } shape)
                    return shape.Parameters + (shape.HasThis && ins.Code != 0x73 ? 1 : 0);
                return -1;
            default:
                return -1;
        }
    }

    /// <summary>
    /// Follows a load of a local or a dup back to the single store that fills it, so
    /// <c>var t = typeof(X); t.GetMethod("m")</c> reads like <c>typeof(X).GetMethod("m")</c>. Gives up when
    /// the local is address-taken or stored from more than one non-null source.
    /// </summary>
    public int ResolveThroughLocals(int producer, int depth = 0)
    {
        if (producer < 0 || depth > 6) return producer;
        var ins = Instructions[producer];
        if (ins.Code == 0x25)
        {
            var source = FindProducer(producer, 0, 1);
            return source >= 0 ? ResolveThroughLocals(source, depth + 1) : producer;
        }

        if (!TryLocalIndex(ins, load: true, out var local)) return producer;

        var store = -1;
        for (var k = 0; k < Instructions.Count; k++)
        {
            var other = Instructions[k];
            if (other.Code is 0x12 or 0xFE0D)
            {
                if (TryLocalIndex(other, load: false, out var addressed, allowAddress: true) && addressed == local) return producer;
                continue;
            }

            if (!TryLocalIndex(other, load: false, out var stored) || stored != local) continue;
            var value = FindProducer(k, 0, 1);
            if (value >= 0 && Instructions[value].Code == 0x14) continue; // ldnull
            if (store >= 0) return producer;
            store = k;
        }

        if (store < 0) return producer;
        var origin = FindProducer(store, 0, 1);
        return origin < 0 ? producer : ResolveThroughLocals(origin, depth + 1);
    }

    private static bool TryLocalIndex(IlWalker.Instruction ins, bool load, out int index, bool allowAddress = false)
    {
        index = -1;
        switch (ins.Code)
        {
            case >= 0x06 and <= 0x09:
                if (load) index = ins.Code - 0x06;
                break;
            case >= 0x0A and <= 0x0D:
                if (!load) index = ins.Code - 0x0A;
                break;
            case 0x11 or 0xFE0C:
                if (load) index = ins.Operand;
                break;
            case 0x13 or 0xFE0E:
                if (!load) index = ins.Operand;
                break;
            case 0x12 or 0xFE0D:
                if (allowAddress) index = ins.Operand;
                break;
        }
        return index >= 0;
    }
}
