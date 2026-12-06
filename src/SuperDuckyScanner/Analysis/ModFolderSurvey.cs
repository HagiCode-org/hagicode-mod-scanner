using System.Buffers.Binary;

namespace SuperDucky.Scanner.Analysis;

/// <summary>What the survey found in the mod folder besides the files the main process already handles.</summary>
public sealed class ModFolderSurveyResult
{
    /// <summary>False when no usable folder was given, so nothing was surveyed.</summary>
    public bool Surveyed { get; init; }
    public int FilesSeen { get; init; }
    /// <summary>Code images hiding under a non-assembly file name, sorted by path.</summary>
    public IReadOnlyList<DisguisedCodeFile> CodeFiles { get; init; } = Array.Empty<DisguisedCodeFile>();
    public bool Truncated { get; init; }
    public int Unreadable { get; init; }
}

public sealed record DisguisedCodeFile(string Path, string Reason);

/// <summary>
/// Looks at the real mod folder to tell assemblies from everything else by content, not by file name. Assets such as
/// audio, images and JSON are the bulk of a big mod and are never read beyond a header. A file whose name is not an
/// assembly name but whose first bytes are a PE, ELF or Mach-O image is code the Scanner is not analyzing, and is
/// reported as uncovered. Files named like an assembly (<c>.dll .exe .so .dylib</c>) are the main process's business:
/// it stages them for analysis and detects native ones.
/// Reads at most <see cref="HeaderBytes"/> of each regular file, never follows a link or reparse point, never loads or
/// executes anything, and never echoes the folder's absolute path.
/// </summary>
public static class ModFolderSurvey
{
    public const string DisguisedManaged = "disguised-managed-assembly";
    public const string DisguisedNative = "disguised-native-binary";
    public const int MaxEntries = 200_000;
    public const int HeaderBytes = 4096;

    private static readonly string[] AssemblyExtensions = { ".dll", ".exe", ".so", ".dylib" };

    public static ModFolderSurveyResult Run(string? modRoot, CancellationToken cancel = default)
    {
        if (string.IsNullOrWhiteSpace(modRoot) || !Path.IsPathRooted(modRoot) || !Directory.Exists(modRoot))
            return new ModFolderSurveyResult { Surveyed = false };

        var found = new List<DisguisedCodeFile>();
        var seen = 0;
        var unreadable = 0;
        var truncated = false;
        var pending = new Stack<(string Full, string Relative)>();
        pending.Push((Path.GetFullPath(modRoot), ""));
        var buffer = new byte[HeaderBytes];

        while (pending.Count > 0 && !truncated)
        {
            cancel.ThrowIfCancellationRequested();
            var (directory, relativeDirectory) = pending.Pop();
            IEnumerable<FileSystemInfo> entries;
            try
            {
                entries = new DirectoryInfo(directory).EnumerateFileSystemInfos().ToList();
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                unreadable++;
                continue;
            }

            foreach (var entry in entries)
            {
                if (++seen > MaxEntries)
                {
                    truncated = true;
                    break;
                }

                // A link is never followed: what it points to is outside the mod folder as far as the survey knows.
                if (entry.Attributes.HasFlag(FileAttributes.ReparsePoint) || entry.LinkTarget is not null) continue;
                var relative = relativeDirectory.Length == 0 ? entry.Name : relativeDirectory + "/" + entry.Name;
                if (entry is DirectoryInfo)
                {
                    pending.Push((entry.FullName, relative));
                    continue;
                }

                if (HasAssemblyName(entry.Name)) continue;
                var read = ReadHeader(entry.FullName, buffer);
                if (read < 0)
                {
                    unreadable++;
                    continue;
                }

                var reason = Classify(buffer.AsSpan(0, read));
                if (reason is not null) found.Add(new DisguisedCodeFile(relative, reason));
            }
        }

        found.Sort((a, b) => string.CompareOrdinal(a.Path, b.Path));
        return new ModFolderSurveyResult { Surveyed = true, FilesSeen = seen, CodeFiles = found, Truncated = truncated, Unreadable = unreadable };
    }

    private static bool HasAssemblyName(string name) =>
        AssemblyExtensions.Any(extension => name.EndsWith(extension, StringComparison.OrdinalIgnoreCase));

    /// <summary>The bytes read, or -1 when the file cannot be opened.</summary>
    private static int ReadHeader(string path, byte[] buffer)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1, FileOptions.None);
            var total = 0;
            while (total < buffer.Length)
            {
                var read = stream.Read(buffer, total, buffer.Length - total);
                if (read == 0) break;
                total += read;
            }

            return total;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return -1;
        }
    }

    /// <summary>The reason code when the header is a code image, otherwise null. Never trusts a length it reads.</summary>
    public static string? Classify(ReadOnlySpan<byte> header)
    {
        if (header.Length >= 4)
        {
            // ELF, and the four Mach-O thin-image magics (both byte orders, 32 and 64 bit).
            if (header[0] == 0x7f && header[1] == (byte)'E' && header[2] == (byte)'L' && header[3] == (byte)'F') return DisguisedNative;
            var magic = BinaryPrimitives.ReadUInt32BigEndian(header);
            if (magic is 0xFEEDFACE or 0xFEEDFACF or 0xCEFAEDFE or 0xCFFAEDFE) return DisguisedNative;
        }

        if (header.Length < 0x40 || header[0] != (byte)'M' || header[1] != (byte)'Z') return null;
        var peOffset = BinaryPrimitives.ReadUInt32LittleEndian(header[0x3c..]);
        if (peOffset > int.MaxValue - 256 || peOffset + 24 > header.Length) return null;
        var pe = (int)peOffset;
        if (BinaryPrimitives.ReadUInt32LittleEndian(header[pe..]) != 0x00004550) return null;
        var optional = pe + 24;
        if (optional + 2 > header.Length) return null;
        var directories = BinaryPrimitives.ReadUInt16LittleEndian(header[optional..]) switch
        {
            0x10b => 96,
            0x20b => 112,
            _ => -1,
        };
        if (directories < 0) return null;
        var cli = optional + directories + 14 * 8;
        // A header too far into the file to read here still is a PE image: it is code, and not shown to be native.
        if (cli + 8 > header.Length) return DisguisedManaged;
        var rva = BinaryPrimitives.ReadUInt32LittleEndian(header[cli..]);
        var size = BinaryPrimitives.ReadUInt32LittleEndian(header[(cli + 4)..]);
        return rva != 0 && size != 0 ? DisguisedManaged : DisguisedNative;
    }
}
