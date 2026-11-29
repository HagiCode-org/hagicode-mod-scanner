namespace SuperDucky.Scanner.Analysis;

/// <summary>
/// Finds the constant tables that a hand-written or bundled cipher or hash carries. Code that implements AES, SHA-256,
/// MD5, Blowfish or ChaCha itself never calls <c>System.Security.Cryptography</c>, so the API rules cannot see it; the
/// tables give it away. Each table is the first bytes of a published constant, searched in the order the compiler
/// stores integers (little-endian) and in the big-endian order a byte-array port uses.
/// </summary>
internal static class CryptoTables
{
    private static readonly (string Algorithm, byte[] Needle)[] Tables = Build();

    public static IReadOnlyList<string> Find(byte[] data)
    {
        var found = new List<string>();
        foreach (var (algorithm, needle) in Tables)
        {
            if (!found.Contains(algorithm) && data.AsSpan().IndexOf(needle) >= 0) found.Add(algorithm);
        }
        return found;
    }

    private static (string, byte[])[] Build()
    {
        var tables = new List<(string, byte[])>
        {
            // Rijndael S-box and its inverse: the first sixteen entries.
            ("AES S-box", [0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76]),
            ("AES inverse S-box", [0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB]),
            // ChaCha and Salsa20 sigma constants.
            ("ChaCha/Salsa20", "expand 32-byte k"u8.ToArray()),
            ("ChaCha/Salsa20", "expand 16-byte k"u8.ToArray()),
        };

        AddWords(tables, "SHA-256", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5);
        AddLongs(tables, "SHA-512", 0x428A2F98D728AE22, 0x7137449123EF65CD);
        AddWords(tables, "MD5", 0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE);
        AddWords(tables, "Blowfish", 0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344);
        return tables.ToArray();
    }

    private static void AddWords(List<(string, byte[])> tables, string algorithm, params uint[] words)
    {
        var little = new byte[words.Length * 4];
        var big = new byte[words.Length * 4];
        for (var i = 0; i < words.Length; i++)
        {
            BitConverter.GetBytes(words[i]).CopyTo(little, i * 4);
            for (var b = 0; b < 4; b++) big[i * 4 + b] = (byte)(words[i] >> (24 - 8 * b));
        }
        tables.Add((algorithm, little));
        tables.Add((algorithm, big));
    }

    private static void AddLongs(List<(string, byte[])> tables, string algorithm, params ulong[] words)
    {
        var little = new byte[words.Length * 8];
        var big = new byte[words.Length * 8];
        for (var i = 0; i < words.Length; i++)
        {
            BitConverter.GetBytes(words[i]).CopyTo(little, i * 8);
            for (var b = 0; b < 8; b++) big[i * 8 + b] = (byte)(words[i] >> (56 - 8 * b));
        }
        tables.Add((algorithm, little));
        tables.Add((algorithm, big));
    }
}
