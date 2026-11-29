namespace SuperDucky.Scanner.Analysis;

/// <summary>
/// Walks a method body's IL bytes and reports each instruction that references a method token.
/// Instruction sizes follow ECMA-335 Partition III. An unknown or truncated instruction makes the whole
/// body undecodable: the caller records a coverage gap instead of trusting a partial walk.
/// </summary>
internal static class IlWalker
{
    private const int Invalid = -1;
    private const int Switch = -2;

    private static readonly int[] OneByte = BuildOneByte();
    private static readonly int[] TwoByte = BuildTwoByte();

    /// <summary>A call-family instruction. Offset is the instruction's first byte within the body.</summary>
    public readonly record struct MethodReference(int Offset, int Token, bool IsDelegateLoad);

    /// <summary>
    /// One decoded instruction. Code is the one-byte opcode, or 0xFE00 | second byte for two-byte opcodes.
    /// Operand holds a 4-byte operand (a metadata token, an int32 constant or a branch displacement) or a
    /// 1-byte operand (sign-extended for ldc.i4.s and short branches); it is 0 for other operands.
    /// Target is the absolute offset a branch or leave jumps to, and -1 otherwise.
    /// </summary>
    public readonly record struct Instruction(int Offset, int Size, int Code, int Operand, int Target);

    /// <summary>Returns false when the body contains an instruction this walker cannot size.</summary>
    public static bool TryCollectMethodReferences(byte[] il, List<MethodReference> references)
    {
        var body = new List<Instruction>();
        if (!TryDecode(il, body, new HashSet<int>())) return false;

        foreach (var ins in body)
        {
            var isCall = ins.Code is 0x27 or 0x28 or 0x6F or 0x73 or 0xFE06 or 0xFE07;
            if (isCall) references.Add(new MethodReference(ins.Offset, ins.Operand, ins.Code is 0xFE06 or 0xFE07));
        }

        return true;
    }

    /// <summary>
    /// Decodes a whole body. Returns false when an instruction cannot be sized; the lists then hold a partial
    /// result that the caller must not trust.
    /// </summary>
    public static bool TryDecode(byte[] il, List<Instruction> instructions, HashSet<int> branchTargets)
    {
        var i = 0;
        while (i < il.Length)
        {
            var start = i;
            var opcode = il[i];
            bool isPrefixed = opcode == 0xFE;
            int operandSize;
            int headerLength;
            int code;

            if (isPrefixed)
            {
                if (i + 1 >= il.Length) return false;
                var second = il[i + 1];
                if (second >= TwoByte.Length || TwoByte[second] == Invalid) return false;
                operandSize = TwoByte[second];
                headerLength = 2;
                code = 0xFE00 | second;
            }
            else
            {
                operandSize = OneByte[opcode];
                headerLength = 1;
                code = opcode;
                if (operandSize == Invalid) return false;
            }

            i += headerLength;
            var isSwitch = operandSize == Switch;
            var switchCount = 0;
            if (isSwitch)
            {
                if (i + 4 > il.Length) return false;
                var count = (long)BitConverter.ToUInt32(il, i);
                if (count > il.Length) return false;
                switchCount = (int)count;
                operandSize = checked((int)(4 + 4 * count));
            }

            if (operandSize < 0 || i + operandSize > il.Length) return false;

            var operand = 0;
            var target = -1;
            var size = headerLength + operandSize;
            if (operandSize == 4 && !isSwitch)
            {
                operand = BitConverter.ToInt32(il, i);
                if (code is >= 0x38 and <= 0x44 or 0xDD) target = start + size + operand;
            }
            else if (operandSize == 2 && !isSwitch)
            {
                operand = BitConverter.ToUInt16(il, i);
            }
            else if (operandSize == 1)
            {
                operand = code is 0x1F or (>= 0x2B and <= 0x37) or 0xDE ? (sbyte)il[i] : il[i];
                if (code is >= 0x2B and <= 0x37 or 0xDE) target = start + size + operand;
            }
            else if (isSwitch)
            {
                var after = start + size;
                for (var k = 0; k < switchCount; k++)
                {
                    branchTargets.Add(after + BitConverter.ToInt32(il, i + 4 + 4 * k));
                }
            }

            if (target >= 0) branchTargets.Add(target);
            instructions.Add(new Instruction(start, size, code, operand, target));
            i += operandSize;
        }

        return true;
    }

    private static int[] BuildOneByte()
    {
        var t = new int[256];
        Array.Fill(t, Invalid);

        void Set(int from, int to, int size)
        {
            for (var op = from; op <= to; op++) t[op] = size;
        }

        Set(0x00, 0x01, 0);
        Set(0x02, 0x0D, 0);
        Set(0x0E, 0x13, 1);
        Set(0x14, 0x1E, 0);
        t[0x1F] = 1;
        t[0x20] = 4;
        t[0x21] = 8;
        t[0x22] = 4;
        t[0x23] = 8;
        t[0x25] = 0;
        t[0x26] = 0;
        t[0x27] = 4;
        t[0x28] = 4;
        t[0x29] = 4;
        t[0x2A] = 0;
        Set(0x2B, 0x37, 1);
        Set(0x38, 0x44, 4);
        t[0x45] = Switch;
        Set(0x46, 0x66, 0);
        Set(0x67, 0x6E, 0);
        t[0x6F] = 4;
        t[0x70] = 4;
        t[0x71] = 4;
        t[0x72] = 4;
        t[0x73] = 4;
        t[0x74] = 4;
        t[0x75] = 4;
        t[0x76] = 0;
        t[0x79] = 4;
        t[0x7A] = 0;
        Set(0x7B, 0x81, 4);
        Set(0x82, 0x8B, 0);
        t[0x8C] = 4;
        t[0x8D] = 4;
        t[0x8E] = 0;
        t[0x8F] = 4;
        Set(0x90, 0x9A, 0);
        Set(0x9B, 0xA2, 0);
        t[0xA3] = 4;
        t[0xA4] = 4;
        t[0xA5] = 4;
        Set(0xB3, 0xBA, 0);
        t[0xC2] = 4;
        t[0xC3] = 0;
        t[0xC6] = 4;
        t[0xD0] = 4;
        Set(0xD1, 0xDB, 0);
        t[0xDC] = 0;
        t[0xDD] = 4;
        t[0xDE] = 1;
        t[0xDF] = 0;
        t[0xE0] = 0;
        return t;
    }

    private static int[] BuildTwoByte()
    {
        var t = new int[0x1F];
        Array.Fill(t, Invalid);
        // arglist, ceq, cgt, cgt.un, clt, clt.un carry no operand.
        Array.Fill(t, 0, 0x00, 6);
        t[0x06] = 4;
        t[0x07] = 4;
        Array.Fill(t, 2, 0x09, 6);
        t[0x0F] = 0;
        t[0x11] = 0;
        t[0x12] = 1;
        t[0x13] = 0;
        t[0x14] = 0;
        t[0x15] = 4;
        t[0x16] = 4;
        t[0x17] = 0;
        t[0x18] = 0;
        t[0x1A] = 0;
        t[0x1C] = 4;
        t[0x1D] = 0;
        t[0x1E] = 0;
        return t;
    }
}
