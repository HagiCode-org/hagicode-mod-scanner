using System.Buffers;
using System.Buffers.Binary;
using System.Globalization;
using System.IO.Compression;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using SuperDucky.Scanner.Rules;

namespace SuperDucky.Scanner.Analysis;

/// <summary>
/// The structural checks a heuristic rule can name. They look at what an assembly is made of rather than
/// at one API call: opaque payloads, unreadable identifiers, undecodable code, native escape hatches and
/// reflection the Scanner cannot follow. Each one is ported from, or modelled on, the checks the Probably
/// Stolen mod loader runs on a mod before it enables it. Every check only reads metadata and bytes.
/// </summary>
internal sealed class Detectors
{
    /// <summary>Entropy above this, on at least <see cref="OpaqueMinBytes"/> bytes of unknown format, reads as packed or encrypted.</summary>
    internal const double OpaqueEntropyBits = 7.5;
    internal const int OpaqueMinBytes = 512;
    internal const int OpaqueStringChars = 1024;
    /// <summary>The smallest constant table worth looking at: the shortest known one (an SHA-256 round table) is 256 bytes, so this is generous.</summary>
    private const int CryptoTableMinBytes = 64;
    private const int OpaqueMaxAnalyzedBytes = 8 * 1024 * 1024;
    /// <summary>A Costura archive larger than this, or one that unpacks to more than <see cref="CosturaMaxUnpackedBytes"/>, is not unpacked.</summary>
    private const int CosturaMaxPackedBytes = 64 * 1024 * 1024;
    private const long CosturaMaxUnpackedBytes = 256L * 1024 * 1024;
    /// <summary>How many embedded library names one Costura finding lists.</summary>
    private const int CosturaListedNames = 5;

    private static readonly string[] ObfuscatorMarkerTypes =
    [
        "ConfusedByAttribute", "ObfuscatedByAttribute", "DotfuscatorAttribute", "BabelObfuscatorAttribute",
        "BabelAttribute", "ProtectedWithCryptoObfuscatorAttribute", "AgileDotNetRT", "ObfuscatedByGoliath",
    ];

    private static readonly string[] ObfuscatorMarkerNamespaces =
    [
        "SmartAssembly.", "Confuser", "Eazfuscator", "NineRays.", "Xenocode.",
    ];

    private static readonly string[] BundledFrameworkNamespaces = ["HarmonyLib", "MonoMod", "Mono.Cecil"];
    private static readonly string[] BundledFrameworkAssemblies = ["0Harmony", "MonoMod", "Mono.Cecil"];

    /// <summary>Assembly name prefixes the loader treats as part of the runtime, the engine or the patch library.</summary>
    private static readonly string[] ExternalScopePrefixes =
    [
        "mscorlib", "netstandard", "System", "Mono.", "Microsoft.", "UnityEngine", "UnityEditor", "Unity.",
        "0Harmony", "MonoMod", "Steamworks", "com.rlabrecque",
    ];

    private static readonly string[] ExternalNamePrefixes =
    [
        "System.", "Mono.", "Microsoft.", "UnityEngine.", "UnityEditor.", "Unity.", "HarmonyLib.", "MonoMod.", "Steamworks.", "ES3",
    ];

    /// <summary>Engine types a mod may look up by reflection without it counting as reaching into the engine.</summary>
    private static readonly string[] AllowedExternalPrefixes = ["UnityEngine.UI.", "TMPro.", "UnityEngine.EventSystems."];

    private static readonly string[] TypeMemberLookups =
    [
        "GetMethod", "GetMethods", "GetField", "GetFields", "GetProperty", "GetProperties", "GetMember", "GetMembers",
        "GetEvent", "GetEvents", "GetConstructor", "GetConstructors", "InvokeMember", "GetNestedType", "GetNestedTypes",
    ];

    private readonly IReadOnlyDictionary<string, List<Rule>> byDetector;
    private readonly IReadOnlyList<Rule> callRules;
    private readonly IReadOnlyList<Rule> stringRules;
    private readonly IReadOnlyDictionary<string, AllowlistEntry> allowlist;
    private readonly MetadataReader reader;
    private readonly Stream stream;

    public Detectors(RulePack rules, MetadataReader reader, Stream stream)
    {
        this.reader = reader;
        this.stream = stream;
        byDetector = rules.Rules
            .Where(r => r.Kind == RuleKind.Heuristic)
            .GroupBy(r => r.Detector!, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.Ordinal);
        callRules = rules.Rules.Where(r => r.Kind == RuleKind.Call).ToList();
        stringRules = rules.Rules.Where(r => r.Kind == RuleKind.String).ToList();
        allowlist = rules.Allowlist;
    }

    public bool Has(string detector) => byDetector.ContainsKey(detector);

    public bool HasStringWork => stringRules.Count > 0 || Has("opaque-string");

    public bool NeedsBodyAnalysis => Has("calli") || Has("control-flow-flattening") || Has("computed-reflection") || Has("unsafe-json-type-handling") || HasStringWork;

    // ---------------------------------------------------------------- assembly level

    public void AssemblyLevel(PEReader pe, List<RawHit> hits)
    {
        if (Has("opaque-resource") || Has("packed-archive-resource") || Has("payload-resource")) ManifestResources(pe, hits);
        if (Has("opaque-field-data") || Has("static-data-table") || Has("payload-resource") || Has("crypto-constants")) FieldData(pe, hits);
        if (Has("obfuscated-names")) ObfuscatedNames(hits);
        if (Has("renamed-identifiers")) RenamedIdentifiers(hits);
        if (Has("obfuscator-marker")) ObfuscatorMarkers(hits);
        if (Has("bundled-framework")) BundledFramework(hits);
    }

    private void ManifestResources(PEReader pe, List<RawHit> hits)
    {
        var cor = pe.PEHeaders.CorHeader;
        if (cor is null || cor.ResourcesDirectory.Size == 0) return;
        if (!TryResolveSectionOffset(pe.PEHeaders, cor.ResourcesDirectory.RelativeVirtualAddress, out var dirOffset, out var sectionRemaining))
            return;

        var available = Math.Min(sectionRemaining, Math.Max(0L, stream.Length - dirOffset));
        if (available < 4) return;

        var embeddedLibraries = new List<string>();
        foreach (var handle in reader.ManifestResources)
        {
            var resource = reader.GetManifestResource(handle);
            if (!resource.Implementation.IsNil) continue;
            var offset = resource.Offset;
            if (offset < 0 || offset + 4 > available) continue;
            if (!TryReadInt32(dirOffset + offset, out var length) || length <= 0 || offset + 4 + length > available)
                continue;

            var name = SafeString(resource.Name);
            if (Has("packed-archive-resource") && IsCosturaArchive(name)
                && TryJudgeCosturaLibrary(name, dirOffset + offset + 4, length, "ManifestResource:" + name, hits, embeddedLibraries))
                continue;
            InspectStreamBlob("resource:" + name, "ManifestResource:" + name, dirOffset + offset + 4, length, "opaque-resource", hits);
        }

        if (embeddedLibraries.Count > 0)
        {
            var listed = string.Join(", ", embeddedLibraries.Take(CosturaListedNames));
            var more = embeddedLibraries.Count > CosturaListedNames ? ", and " + (embeddedLibraries.Count - CosturaListedNames).ToString(CultureInfo.InvariantCulture) + " more" : "";
            Emit("packed-archive-resource", hits,
                "resource:costura (" + embeddedLibraries.Count.ToString(CultureInfo.InvariantCulture) + " embedded "
                + (embeddedLibraries.Count == 1 ? "library" : "libraries") + " in a Costura archive, not on the allowlist and not scanned: " + listed + more + ")",
                "ManifestResource:costura");
        }
    }

    /// <summary>A Costura.Fody resource: an assembly the mod carries inside itself, deflate-compressed.</summary>
    private static bool IsCosturaArchive(string name) =>
        name.StartsWith("costura", StringComparison.OrdinalIgnoreCase) && name.EndsWith(".compressed", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Unpacks one Costura resource in memory (bounded) and judges what is inside, so the archive is not reported as an
    /// opaque blob. Returns true when the resource is dealt with: a library on the allowlist (reported once under its
    /// <c>reportAs</c> rule, or not at all), debug data or other known media (not reported), or an executable that is
    /// not on the allowlist (collected into <paramref name="unknownLibraries"/> for one finding per assembly). Returns
    /// false when the resource is too large, is not valid deflate or holds something else; the caller then reports it
    /// as before.
    /// </summary>
    private bool TryJudgeCosturaLibrary(string resourceName, long fileOffset, int length, string location, List<RawHit> hits, List<string> unknownLibraries)
    {
        if (length <= 0 || length > CosturaMaxPackedBytes) return false;
        var packed = ReadExact(fileOffset, length);
        if (packed is null) return false;

        byte[] head;
        string sha;
        long unpackedLength = 0;
        try
        {
            using var deflate = new DeflateStream(new MemoryStream(packed, writable: false), CompressionMode.Decompress);
            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
            try
            {
                var first = true;
                head = [];
                int read;
                while ((read = deflate.Read(buffer, 0, buffer.Length)) > 0)
                {
                    if (first)
                    {
                        head = buffer.AsSpan(0, Math.Min(read, 4096)).ToArray();
                        first = false;
                    }

                    unpackedLength += read;
                    if (unpackedLength > CosturaMaxUnpackedBytes) return false;
                    hasher.AppendData(buffer, 0, read);
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }

            if (unpackedLength == 0) return false;
            sha = Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant();
        }
        catch (InvalidDataException)
        {
            return false;
        }

        if (IsExecutableHeader(head))
        {
            if (allowlist.TryGetValue(sha, out var entry))
            {
                if (entry.ReportAs is not null)
                {
                    hits.Add(AllowlistHit.For(entry,
                        "resource:" + resourceName + " (allowlisted " + entry.Id + ": " + entry.Name + ", " + unpackedLength.ToString(CultureInfo.InvariantCulture) + " bytes, unpacked from a Costura archive)",
                        location));
                }

                return true;
            }

            unknownLibraries.Add(CosturaLibraryName(resourceName));
            return true;
        }

        // Debug symbols and other known media carry no code.
        return IsKnownMedia(head);
    }

    /// <summary>"costura.yamldotnet.dll.compressed" reads as "yamldotnet.dll".</summary>
    private static string CosturaLibraryName(string resourceName)
    {
        var name = resourceName;
        var dot = name.IndexOf('.');
        if (dot >= 0) name = name[(dot + 1)..];
        if (name.EndsWith(".compressed", StringComparison.OrdinalIgnoreCase)) name = name[..^".compressed".Length];
        return name;
    }

    /// <summary>
    /// True when a GZip resource's own first bytes, once unpacked, are known media or plain text (a JSON file, audio,
    /// an image). Compressed data of that kind is not a hidden archive. Reads only the start of the resource.
    /// </summary>
    internal static bool GzipHoldsKnownContent(byte[] head)
    {
        if (head.Length < 3 || head[0] != 0x1F || head[1] != 0x8B || head[2] != 0x08) return false;
        try
        {
            using var gzip = new GZipStream(new MemoryStream(head, writable: false), CompressionMode.Decompress);
            var inner = new byte[256];
            var total = 0;
            int read;
            while (total < inner.Length && (read = gzip.Read(inner, total, inner.Length - total)) > 0) total += read;
            return total >= 4 && IsKnownMedia(inner.AsSpan(0, total).ToArray());
        }
        catch (InvalidDataException)
        {
            return false;
        }
    }

    private void FieldData(PEReader pe, List<RawHit> hits)
    {
        foreach (var handle in reader.FieldDefinitions)
        {
            var field = reader.GetFieldDefinition(handle);
            if (!field.Attributes.HasFlag(FieldAttributes.HasFieldRVA)) continue;
            var rva = field.GetRelativeVirtualAddress();
            if (rva == 0) continue;
            var size = FieldDataSize(field);
            if (size < (Has("crypto-constants") ? CryptoTableMinBytes : OpaqueMinBytes)) continue;

            if (!TryResolveSectionOffset(pe.PEHeaders, rva, out var fieldOffset, out var sectionRemaining))
                continue;
            if (size > sectionRemaining || fieldOffset + size > stream.Length)
                continue;

            var declaring = MetadataNames.TypeName(reader, field.GetDeclaringType());
            var name = declaring + "." + SafeString(field.Name);
            var location = "FieldDefinition:" + TokenHex(handle);

            if (size <= OpaqueMaxAnalyzedBytes)
            {
                var data = ReadExact(fieldOffset, size);
                if (data is null) continue;
                if (Has("crypto-constants"))
                {
                    foreach (var algorithm in CryptoTables.Find(data))
                        Emit("crypto-constants", hits, algorithm + " constants in field-data:" + name + " (" + data.Length + " bytes)", location);
                }

                if (size < OpaqueMinBytes) continue;
                BlobFindings("field-data:" + name, location, data, "opaque-field-data", hits);
            }
            else if (size >= OpaqueMinBytes)
            {
                InspectStreamBlob("field-data:" + name, location, fieldOffset, size, "opaque-field-data", hits);
            }
        }
    }

    private int FieldDataSize(FieldDefinition field)
    {
        try
        {
            var blob = reader.GetBlobReader(field.Signature);
            blob.ReadSignatureHeader();
            if (blob.ReadSignatureTypeCode() != SignatureTypeCode.TypeHandle) return 0;
            var type = blob.ReadTypeHandle();
            if (type.Kind != HandleKind.TypeDefinition) return 0;
            return reader.GetTypeDefinition((TypeDefinitionHandle)type).GetLayout().Size;
        }
        catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException)
        {
            return 0;
        }
    }

    private void InspectStreamBlob(string target, string location, long fileOffset, int length, string opaqueDetector, List<RawHit> hits)
    {
        if (length <= OpaqueMaxAnalyzedBytes)
        {
            var data = ReadExact(fileOffset, length);
            if (data is not null) BlobFindings(target, location, data, opaqueDetector, hits);
            return;
        }

        // Large blobs (> 8 MB) skip entropy calculation and full-array allocation; only inspect the header
        // and stream-scan for the DOS stub marker so media-heavy assemblies do not spike memory.
        var head = ReadExact(fileOffset, Math.Min(length, 4096));
        if (head is null) return;
        if (IsExecutableHeader(head) || StreamContainsAscii(fileOffset, length, "This program cannot be run in DOS mode"))
        {
            EmitExecutableResource(target, location, length, () => TryHashStreamRange(fileOffset, length), hits);
        }
        else if (!IsKnownMedia(head) && !GzipHoldsKnownContent(head) && length >= OpaqueMinBytes)
        {
            var detector = opaqueDetector == "opaque-resource" && Has("packed-archive-resource") && IsPackedArchive(target, head)
                ? "packed-archive-resource"
                : opaqueDetector;
            Emit(detector, hits, target + " (" + length + " bytes, unknown format)", location);
        }
    }

    private void BlobFindings(string target, string location, byte[] data, string opaqueDetector, List<RawHit> hits)
    {
        if (IsExecutableHeader(data) || ContainsAscii(data, "This program cannot be run in DOS mode"))
        {
            EmitExecutableResource(
                target,
                location,
                data.Length,
                () => Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant(),
                hits);
        }
        else if (!IsKnownMedia(data) && !GzipHoldsKnownContent(data) && data.Length >= OpaqueMinBytes)
        {
            if (data.Length > OpaqueMaxAnalyzedBytes)
            {
                var detector = opaqueDetector == "opaque-resource" && Has("packed-archive-resource") && IsPackedArchive(target, data)
                    ? "packed-archive-resource"
                    : opaqueDetector;
                Emit(detector, hits, target + " (" + data.Length + " bytes, unknown format)", location);
            }
            else
            {
                var entropy = Entropy(data);
                if (entropy > OpaqueEntropyBits)
                {
                    var detector = ResolveSmallBlobDetector(target, data, entropy, opaqueDetector);
                    Emit(detector, hits,
                        target + " (" + data.Length + " bytes, entropy " + entropy.ToString("0.00", CultureInfo.InvariantCulture) + " bits/byte, unknown format)",
                        location);
                }
            }
        }
    }

    private void EmitExecutableResource(string target, string location, int length, Func<string?> sha256Factory, List<RawHit> hits)
    {
        // Only an embedded resource whose SHA-256 is on the allowlist is trusted; checking the name alone would let a
        // renamed payload masquerade as 0Harmony. A match is reported once under the entry's rule, or not at all.
        if (target.StartsWith("resource:", StringComparison.Ordinal) && allowlist.Count > 0)
        {
            var sha = sha256Factory();
            if (sha is not null && allowlist.TryGetValue(sha, out var entry))
            {
                if (entry.ReportAs is not null)
                {
                    hits.Add(AllowlistHit.For(entry, target + " (allowlisted " + entry.Id + ": " + entry.Name + ", " + length + " bytes)", location));
                }

                return;
            }
        }

        Emit("payload-resource", hits, target + " (embedded executable, " + length + " bytes)", location);
    }

    private string? TryHashStreamRange(long fileOffset, int length)
    {
        if (length < 0 || fileOffset < 0 || fileOffset + length > stream.Length) return null;
        const int chunkSize = 64 * 1024;
        var buffer = ArrayPool<byte>.Shared.Rent(chunkSize);
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        try
        {
            stream.Position = fileOffset;
            var remaining = length;
            while (remaining > 0)
            {
                var read = ReadAtMost(buffer.AsSpan(0, Math.Min(chunkSize, remaining)));
                if (read == 0) return null;
                hasher.AppendData(buffer, 0, read);
                remaining -= read;
            }
            return Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private string ResolveSmallBlobDetector(string target, byte[] data, double entropy, string opaqueDetector)
    {
        if (opaqueDetector == "opaque-resource" && Has("packed-archive-resource") && IsPackedArchive(target, data))
            return "packed-archive-resource";
        if (opaqueDetector == "opaque-field-data" && Has("static-data-table")
            && target.StartsWith("field-data:<PrivateImplementationDetails>", StringComparison.Ordinal)
            && data.Length < 4096 && entropy <= 7.75)
            return "static-data-table";
        return opaqueDetector;
    }

    private static bool IsPackedArchive(string target, byte[] d) =>
        StartsWith(d, "PK\u0003\u0004")
        || (d.Length >= 3 && d[0] == 0x1F && d[1] == 0x8B && d[2] == 0x08)
        || (target.StartsWith("resource:costura.", StringComparison.OrdinalIgnoreCase)
            && target.EndsWith(".compressed", StringComparison.OrdinalIgnoreCase));

    private static bool TryResolveSectionOffset(PEHeaders headers, int rva, out long fileOffset, out int remainingInSection)
    {
        foreach (var section in headers.SectionHeaders)
        {
            var start = section.VirtualAddress;
            var virtualExtent = Math.Max(section.VirtualSize, section.SizeOfRawData);
            if (rva >= start && (long)rva < (long)start + virtualExtent)
            {
                var delta = rva - start;
                if (delta < 0 || delta >= section.SizeOfRawData)
                {
                    fileOffset = 0;
                    remainingInSection = 0;
                    return false;
                }

                fileOffset = (long)section.PointerToRawData + delta;
                remainingInSection = section.SizeOfRawData - delta;
                return fileOffset >= 0;
            }
        }

        fileOffset = 0;
        remainingInSection = 0;
        return false;
    }

    private bool TryReadInt32(long fileOffset, out int value)
    {
        Span<byte> buf = stackalloc byte[4];
        stream.Position = fileOffset;
        var read = ReadAtMost(buf);
        if (read < 4)
        {
            value = 0;
            return false;
        }
        value = BinaryPrimitives.ReadInt32LittleEndian(buf);
        return true;
    }

    private byte[]? ReadExact(long fileOffset, int length)
    {
        if (length < 0 || fileOffset < 0 || fileOffset + length > stream.Length) return null;
        var buffer = new byte[length];
        stream.Position = fileOffset;
        return ReadAtMost(buffer) == length ? buffer : null;
    }

    private int ReadAtMost(Span<byte> destination)
    {
        var total = 0;
        while (total < destination.Length)
        {
            var read = stream.Read(destination[total..]);
            if (read == 0) break;
            total += read;
        }
        return total;
    }

    private bool StreamContainsAscii(long fileOffset, int length, string ascii)
    {
        var needle = Encoding.ASCII.GetBytes(ascii);
        if (length < needle.Length) return false;

        const int chunkSize = 64 * 1024;
        var overlap = needle.Length - 1;
        var buffer = ArrayPool<byte>.Shared.Rent(chunkSize + overlap);
        try
        {
            stream.Position = fileOffset;
            var remaining = length;
            var carry = 0;
            while (remaining > 0)
            {
                var toRead = Math.Min(chunkSize, remaining);
                var read = ReadAtMost(buffer.AsSpan(carry, toRead));
                if (read == 0) break;
                var total = carry + read;
                if (buffer.AsSpan(0, total).IndexOf(needle) >= 0) return true;
                remaining -= read;
                if (remaining > 0 && total >= overlap)
                {
                    Buffer.BlockCopy(buffer, total - overlap, buffer, 0, overlap);
                    carry = overlap;
                }
                else
                {
                    carry = 0;
                }
            }
            return false;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private void ObfuscatedNames(List<RawHit> hits)
    {
        var total = 0;
        var suspicious = 0;
        string? example = null;

        void Consider(string name)
        {
            if (name.Length == 0 || name[0] is '<' or '.') return;
            total++;
            if (!HasUnreadableCharacters(name)) return;
            suspicious++;
            example ??= Printable(name);
        }

        foreach (var handle in reader.TypeDefinitions)
        {
            var type = reader.GetTypeDefinition(handle);
            Consider(SafeString(type.Name));
            var ns = SafeString(type.Namespace);
            if (ns.Length > 0) Consider(ns);
        }

        foreach (var handle in reader.MethodDefinitions) Consider(SafeString(reader.GetMethodDefinition(handle).Name));
        foreach (var handle in reader.FieldDefinitions) Consider(SafeString(reader.GetFieldDefinition(handle).Name));

        if (total >= 10 && suspicious * 4 >= total)
        {
            Emit("obfuscated-names", hits,
                suspicious + " of " + total + " type, method and field names contain control, private-use or invisible characters (for example " + example + ")",
                "Module");
        }
    }

    private static bool HasUnreadableCharacters(string name)
    {
        for (var i = 0; i < name.Length; i++)
        {
            var c = name[i];
            if (char.IsHighSurrogate(c) && i + 1 < name.Length && char.IsLowSurrogate(name[i + 1]))
            {
                i++;
                continue;
            }

            switch (CharUnicodeInfo.GetUnicodeCategory(c))
            {
                case UnicodeCategory.Control:
                case UnicodeCategory.Format:
                case UnicodeCategory.PrivateUse:
                case UnicodeCategory.Surrogate:
                case UnicodeCategory.OtherNotAssigned:
                    return true;
            }
        }
        return false;
    }

    private static string Printable(string name)
    {
        var sb = new StringBuilder();
        foreach (var c in name.Take(24))
        {
            sb.Append(c < 0x20 || c > 0x7E ? "\\u" + ((int)c).ToString("x4", CultureInfo.InvariantCulture) : c.ToString());
        }
        return "\"" + sb + (name.Length > 24 ? "..." : "") + "\"";
    }

    private void ObfuscatorMarkers(List<RawHit> hits)
    {
        string? found = null;
        foreach (var handle in reader.TypeDefinitions)
        {
            var type = reader.GetTypeDefinition(handle);
            var name = SafeString(type.Name);
            var ns = SafeString(type.Namespace);
            if (IsMarker(ns, name)) { found = (ns.Length == 0 ? name : ns + "." + name) + " (type defined in the assembly)"; break; }
        }

        if (found is null)
        {
            foreach (var handle in reader.GetCustomAttributes(EntityHandle.AssemblyDefinition))
            {
                var attribute = reader.GetCustomAttribute(handle);
                var (ns, name) = AttributeTypeName(attribute.Constructor);
                if (IsMarker(ns, name)) { found = (ns.Length == 0 ? name : ns + "." + name) + " (assembly attribute)"; break; }
            }
        }

        if (found is not null) Emit("obfuscator-marker", hits, "obfuscator marker " + found, "Assembly");
    }

    private static bool IsMarker(string ns, string name)
    {
        if (ObfuscatorMarkerTypes.Contains(name, StringComparer.Ordinal)) return true;
        if (name == "PoweredByAttribute" && ns.StartsWith("SmartAssembly", StringComparison.Ordinal)) return true;
        var full = ns.Length == 0 ? name : ns + "." + name;
        if (full.Contains("Sans_Protector", StringComparison.Ordinal)) return true;
        return ObfuscatorMarkerNamespaces.Any(p => full.StartsWith(p, StringComparison.Ordinal));
    }

    private (string Namespace, string Name) AttributeTypeName(EntityHandle constructor)
    {
        try
        {
            EntityHandle parent = constructor.Kind switch
            {
                HandleKind.MemberReference => reader.GetMemberReference((MemberReferenceHandle)constructor).Parent,
                HandleKind.MethodDefinition => reader.GetMethodDefinition((MethodDefinitionHandle)constructor).GetDeclaringType(),
                _ => default,
            };

            return parent.Kind switch
            {
                HandleKind.TypeReference => (SafeString(reader.GetTypeReference((TypeReferenceHandle)parent).Namespace),
                    SafeString(reader.GetTypeReference((TypeReferenceHandle)parent).Name)),
                HandleKind.TypeDefinition => (SafeString(reader.GetTypeDefinition((TypeDefinitionHandle)parent).Namespace),
                    SafeString(reader.GetTypeDefinition((TypeDefinitionHandle)parent).Name)),
                _ => ("", ""),
            };
        }
        catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException)
        {
            return ("", "");
        }
    }

    private void BundledFramework(List<RawHit> hits)
    {
        var count = 0;
        string? example = null;
        foreach (var handle in reader.TypeDefinitions)
        {
            var type = reader.GetTypeDefinition(handle);
            var ns = SafeString(type.Namespace);
            if (!BundledFrameworkNamespaces.Any(p => ns == p || ns.StartsWith(p + ".", StringComparison.Ordinal))) continue;
            count++;
            example ??= ns + "." + SafeString(type.Name);
        }

        var assembly = reader.IsAssembly ? SafeString(reader.GetAssemblyDefinition().Name) : "";
        var named = BundledFrameworkAssemblies.Any(p => assembly == p || assembly.StartsWith(p, StringComparison.Ordinal));
        if (named) Emit("bundled-framework", hits, "assembly name " + assembly, "Assembly");
        if (count > 0) Emit("bundled-framework", hits, "framework type compiled into the mod: " + example + " (" + count + " types)", "Module");
    }

    // ---------------------------------------------------------------- method level

    public void UndecodableMethod(MethodInfoRef method, List<RawHit> hits)
    {
        Emit("undecodable-method", hits, "method body cannot be decoded", method.Token, method);
    }

    public void PointerSignature(MethodDefinition definition, MethodInfoRef method, List<RawHit> hits)
    {
        if (!Has("pointer-signature")) return;
        string? where = null;
        try
        {
            var signature = definition.DecodeSignature(MetadataNames.Instance, null);
            if (IsPointer(signature.ReturnType) || signature.ParameterTypes.Any(IsPointer)) where = "pointer in signature";
            if (where is null && definition.RelativeVirtualAddress != 0 && method.LocalSignature is { IsNil: false } local)
            {
                var locals = reader.GetStandaloneSignature(local).DecodeLocalSignature(MetadataNames.Instance, null);
                if (locals.Any(IsPointer)) where = "pointer local";
            }
        }
        catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException)
        {
            return;
        }

        if (where is not null) Emit("pointer-signature", hits, where, method.Token, method);
    }

    public void PointerFields(List<RawHit> hits)
    {
        if (!Has("pointer-signature")) return;
        foreach (var handle in reader.FieldDefinitions)
        {
            var field = reader.GetFieldDefinition(handle);
            try
            {
                if (!IsPointer(field.DecodeSignature(MetadataNames.Instance, null))) continue;
            }
            catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException)
            {
                continue;
            }
            Emit("pointer-signature", hits,
                "pointer field " + MetadataNames.TypeName(reader, field.GetDeclaringType()) + "." + SafeString(field.Name),
                "FieldDefinition:" + TokenHex(handle));
        }
    }

    private static bool IsPointer(string type) => type.EndsWith('*') || type.Contains("fnptr", StringComparison.Ordinal);

    /// <summary>Instruction-level work for one decoded body: calli, string literals, reflection the Scanner cannot follow.</summary>
    public void Body(BodyAnalysis body, MethodInfoRef method, List<RawHit> hits)
    {
        var instructions = body.Instructions;
        if (Has("control-flow-flattening")) DetectFlattening(instructions, method);
        for (var i = 0; i < instructions.Count; i++)
        {
            var ins = instructions[i];
            switch (ins.Code)
            {
                case 0x29:
                    if (Has("calli")) Emit("calli", hits, "calli (indirect call through a function pointer)", method.Token, method, ins.Offset);
                    break;
                case 0x72:
                    Literal(body, ins, method, hits);
                    break;
                case 0x28 or 0x6F:
                    if (Has("computed-reflection")) Reflection(body, i, method, hits);
                    if (Has("unsafe-json-type-handling")) UnsafeJsonTypeHandling(body, i, method, hits);
                    break;
            }
        }
    }

    /// <summary>True when the pattern occurs at least once without being cut out of a longer word. Both strings are lower-case.</summary>
    // A digit after a pattern is allowed ("ssfn1234567890"); a digit before one is not.
    private static bool IsWordChar(char c, bool digits) => char.IsLetter(c) || c == '_' || (digits && char.IsDigit(c));

    internal static bool ContainsAtBoundary(string lower, string pattern)
    {
        var from = 0;
        while (from <= lower.Length - pattern.Length)
        {
            var at = lower.IndexOf(pattern, from, StringComparison.Ordinal);
            if (at < 0) return false;
            var end = at + pattern.Length;
            var leftOk = !char.IsLetterOrDigit(pattern[0]) || at == 0 || !IsWordChar(lower[at - 1], digits: true);
            var rightOk = !char.IsLetterOrDigit(pattern[^1]) || end == lower.Length || !IsWordChar(lower[end], digits: false);
            if (leftOk && rightOk) return true;
            from = at + 1;
        }

        return false;
    }

    private void Literal(BodyAnalysis body, IlWalker.Instruction ins, MethodInfoRef method, List<RawHit> hits)
    {
        string value;
        try
        {
            value = body.UserString(ins);
        }
        catch (Exception ex) when (ex is BadImageFormatException or ArgumentOutOfRangeException)
        {
            return;
        }

        if (value.Length == 0) return;
        var lower = value.ToLowerInvariant();
        foreach (var rule in stringRules)
        {
            var loose = false;
            string? pattern;
            if (rule.WordBoundary)
            {
                pattern = rule.Patterns.FirstOrDefault(p => ContainsAtBoundary(lower, p));
                if (pattern is null)
                {
                    pattern = rule.Patterns.FirstOrDefault(p => lower.Contains(p, StringComparison.Ordinal));
                    loose = pattern is not null;
                }
            }
            else
            {
                pattern = rule.Patterns.FirstOrDefault(p => lower.Contains(p, StringComparison.Ordinal));
            }

            if (pattern is null) continue;
            hits.Add(new RawHit
            {
                Loose = loose,
                Rule = rule,
                DeclaringType = method.DeclaringType,
                MethodName = method.Name,
                MethodSignature = method.Signature,
                MethodToken = method.Token,
                IlOffset = ins.Offset,
                MatchedTarget = "\"" + Truncate(value, 60) + "\"",
            });
        }

        if (Has("opaque-string") && value.Length >= OpaqueStringChars && IsBase64Alphabet(value))
            Emit("opaque-string", hits, value.Length + "-character base64 constant", method.Token, method, ins.Offset);
    }

    // ---------------------------------------------------------------- unsafe JSON deserialization

    private void UnsafeJsonTypeHandling(BodyAnalysis body, int index, MethodInfoRef method, List<RawHit> hits)
    {
        var ins = body.Instructions[index];
        var call = CallMatching.ResolveCall(reader, MetadataTokens.EntityHandle(ins.Operand));
        if (call is null || !call.HasThis || call.Parameters.Count != 1 || call.MethodName != "set_TypeNameHandling")
            return;
        if (call.TypeName is not ("Newtonsoft.Json.JsonSerializerSettings" or "Newtonsoft.Json.JsonSerializer"))
            return;

        var producer = body.ResolveThroughLocals(body.FindProducer(index, 1, 2));
        if (producer >= 0 && TryInt32Constant(body.Instructions[producer], out var value))
        {
            // TypeNameHandling.None (0) disables type metadata and is safe.
            if (value == 0) return;
            var mode = value switch
            {
                1 => "Objects",
                2 => "Arrays",
                3 => "All",
                4 => "Auto",
                _ => value.ToString(CultureInfo.InvariantCulture),
            };
            Emit("unsafe-json-type-handling", hits, call.TypeName + ".TypeNameHandling=" + mode, method.Token, method, ins.Offset);
            return;
        }

        Emit("unsafe-json-type-handling", hits, call.TypeName + ".set_TypeNameHandling", method.Token, method, ins.Offset);
    }

    private static bool TryInt32Constant(IlWalker.Instruction ins, out int value)
    {
        switch (ins.Code)
        {
            case >= 0x16 and <= 0x1E:
                value = ins.Code - 0x16;
                return true;
            case 0x15:
                value = -1;
                return true;
            case 0x1F or 0x20:
                value = ins.Operand;
                return true;
            default:
                value = 0;
                return false;
        }
    }

    // ---------------------------------------------------------------- reflection

    private void Reflection(BodyAnalysis body, int index, MethodInfoRef method, List<RawHit> hits)
    {
        var ins = body.Instructions[index];
        var call = CallMatching.ResolveCall(reader, MetadataTokens.EntityHandle(ins.Operand));
        if (call is null) return;

        var parameterCount = call.Parameters.Count;
        var firstIsString = parameterCount > 0 && call.Parameters[0] == "System.String";
        var firstIsType = parameterCount > 0 && call.Parameters[0] == "System.Type";
        var label = ShortName(call.TypeName) + "." + call.MethodName;

        switch (call.TypeName)
        {
            case "System.Type" when call.MethodName == "GetType" && firstIsString && !call.HasThis:
                ClassifyNameArgument(body, index, 0, parameterCount, label, member: null, method, hits);
                return;
            case "System.Reflection.Assembly" when call.HasThis && call.MethodName == "GetType" && firstIsString:
                ClassifyNameArgument(body, index, 1, parameterCount + 1, label, member: null, method, hits);
                return;
            case "HarmonyLib.AccessTools" when call.MethodName == "TypeByName" && parameterCount == 1 && firstIsString:
                ClassifyNameArgument(body, index, 0, 1, label, member: null, method, hits);
                return;
            case "System.Type" when call.HasThis && TypeMemberLookups.Contains(call.MethodName, StringComparer.Ordinal):
            {
                var member = call.MethodName == "GetConstructor" ? ".ctor" : StringArgument(body, index, 1, parameterCount + 1, firstIsString);
                ClassifyReceiver(body, body.FindProducer(index, 0, parameterCount + 1), label, member, method, hits);
                return;
            }
            case "System.Reflection.Assembly" when call.HasThis && call.MethodName is "GetTypes" or "GetExportedTypes" or "CreateInstance":
                ClassifyAssemblyReceiver(body, index, parameterCount, label, method, hits);
                return;
            case "HarmonyLib.AccessTools" or "HarmonyLib.Traverse" when !call.HasThis && parameterCount > 0:
            {
                if (firstIsString)
                {
                    var literal = LiteralAt(body, body.FindProducer(index, 0, parameterCount));
                    if (literal is null) Report("computed-reflection", hits, label + " with a computed name", method, body, index);
                    else ClassifyLiteralTypeName(literal, label, member: null, method, hits, ins.Offset);
                }
                else if (firstIsType)
                {
                    var member = call.MethodName is "Constructor" or "DeclaredConstructor"
                        ? ".ctor"
                        : StringArgument(body, index, 1, parameterCount, parameterCount > 1 && call.Parameters[1] == "System.String");
                    ClassifyReceiver(body, body.FindProducer(index, 0, parameterCount), label, member, method, hits);
                }
                return;
            }
        }
    }

    private string? StringArgument(BodyAnalysis body, int index, int argIndex, int total, bool isString)
    {
        if (!isString) return null;
        return LiteralAt(body, body.FindProducer(index, argIndex, total));
    }

    private string? LiteralAt(BodyAnalysis body, int producer)
    {
        producer = body.ResolveThroughLocals(producer);
        if (producer < 0 || !BodyAnalysis.IsLdstr(body.Instructions[producer])) return null;
        try
        {
            return body.UserString(body.Instructions[producer]);
        }
        catch (Exception ex) when (ex is BadImageFormatException or ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    private void ClassifyNameArgument(BodyAnalysis body, int index, int argIndex, int total, string label, string? member, MethodInfoRef method, List<RawHit> hits)
    {
        var literal = LiteralAt(body, body.FindProducer(index, argIndex, total));
        var offset = body.Instructions[index].Offset;
        if (literal is null) Report("computed-reflection", hits, label + " with a computed name", method, body, index);
        else ClassifyLiteralTypeName(literal, label, member, method, hits, offset);
    }

    private void ClassifyReceiver(BodyAnalysis body, int producer, string label, string? member, MethodInfoRef method, List<RawHit> hits)
    {
        var index = producer;
        producer = body.ResolveThroughLocals(producer);
        if (producer < 0)
        {
            ReportAt("computed-reflection", hits, label + " on a computed type", method, callOffset: CallOffsetNear(body, index));
            return;
        }

        var typeName = TypeofTarget(body, producer, out var isExternal);
        if (typeName is not null)
        {
            if (isExternal) ReflectExternal(typeName, label, member, method, hits, CallOffsetNear(body, producer));
            return;
        }

        var ins = body.Instructions[producer];
        if (ins.Code is 0x28 or 0x6F && CallMatching.ResolveCall(reader, MetadataTokens.EntityHandle(ins.Operand)) is { } source)
        {
            string? literal = null;
            if (source.TypeName == "System.Type" && source.MethodName == "GetType" && source.Parameters.Count > 0 && source.Parameters[0] == "System.String" && !source.HasThis)
                literal = LiteralAt(body, body.FindProducer(producer, 0, source.Parameters.Count));
            else if (source.TypeName == "System.Reflection.Assembly" && source.MethodName == "GetType" && source.HasThis && source.Parameters.Count > 0 && source.Parameters[0] == "System.String")
                literal = LiteralAt(body, body.FindProducer(producer, 1, source.Parameters.Count + 1));
            else if (source.TypeName == "HarmonyLib.AccessTools" && source.MethodName == "TypeByName" && source.Parameters.Count == 1)
                literal = LiteralAt(body, body.FindProducer(producer, 0, 1));
            if (literal is not null)
            {
                ClassifyLiteralTypeName(literal, label, member, method, hits, ins.Offset);
                return;
            }
        }

        ReportAt("computed-reflection", hits, label + " on a computed type", method, callOffset: CallOffsetNear(body, producer));
    }

    private static int CallOffsetNear(BodyAnalysis body, int index) =>
        body.Instructions[Math.Clamp(index, 0, body.Instructions.Count - 1)].Offset;

    private void ClassifyAssemblyReceiver(BodyAnalysis body, int index, int parameterCount, string label, MethodInfoRef method, List<RawHit> hits)
    {
        var producer = body.ResolveThroughLocals(body.FindProducer(index, 0, parameterCount + 1));
        if (producer >= 0 && body.Instructions[producer].Code is 0x28 or 0x6F)
        {
            var source = CallMatching.ResolveCall(reader, MetadataTokens.EntityHandle(body.Instructions[producer].Operand));
            if (source is { TypeName: "System.Reflection.Assembly", MethodName: "GetExecutingAssembly" or "GetCallingAssembly" }) return;
            if (source is { TypeName: "System.Type", MethodName: "get_Assembly" })
            {
                var typeProducer = body.FindProducer(producer, 0, 1);
                var typeName = typeProducer < 0 ? null : TypeofTarget(body, typeProducer, out var external);
                if (typeName is not null)
                {
                    if (typeProducer >= 0 && IsExternalTypeName(typeName)) ReflectExternal(typeName, label, null, method, hits, body.Instructions[index].Offset);
                    return;
                }
            }
        }

        ReportAt("computed-reflection", hits, label + " on a computed assembly", method, callOffset: body.Instructions[index].Offset);
    }

    /// <summary>The type named by a <c>typeof(X)</c> that ends at <paramref name="producer"/>, or null when it is not one.</summary>
    private string? TypeofTarget(BodyAnalysis body, int producer, out bool isExternal)
    {
        isExternal = false;
        producer = body.ResolveThroughLocals(producer);
        if (producer < 0) return null;
        var ins = body.Instructions[producer];
        if (ins.Code is not (0x28 or 0x6F)) return null;
        var call = CallMatching.ResolveCall(reader, MetadataTokens.EntityHandle(ins.Operand));
        if (call is not { TypeName: "System.Type", MethodName: "GetTypeFromHandle" }) return null;
        var load = body.FindProducer(producer, 0, 1);
        if (load < 0 || body.Instructions[load].Code != 0xD0) return null;

        var handle = MetadataTokens.EntityHandle(body.Instructions[load].Operand);
        try
        {
            switch (handle.Kind)
            {
                case HandleKind.TypeDefinition:
                    return MetadataNames.TypeName(reader, handle);
                case HandleKind.TypeReference:
                case HandleKind.TypeSpecification:
                {
                    var name = RulePack.NormalizeTypeName(MetadataNames.TypeName(reader, handle));
                    var assembly = MetadataNames.AssemblyOf(reader, handle);
                    isExternal = IsExternalScope(assembly, name);
                    return name;
                }
                default:
                    return null;
            }
        }
        catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException)
        {
            return null;
        }
    }

    private static bool IsExternalScope(string assembly, string typeName)
    {
        if (!typeName.Contains('.') && typeName.StartsWith("ES3", StringComparison.Ordinal)) return true;
        var scope = assembly.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ? assembly[..^4] : assembly;
        if (scope is "Assembly-CSharp" or "Assembly-CSharp-firstpass" or "<self>" or "<unknown>" or "<module>") return false;
        return ExternalScopePrefixes.Any(p => scope.StartsWith(p, StringComparison.Ordinal));
    }

    private static bool IsExternalTypeName(string typeName) =>
        ExternalNamePrefixes.Any(p => typeName.StartsWith(p, StringComparison.Ordinal));

    private void ClassifyLiteralTypeName(string literal, string label, string? member, MethodInfoRef method, List<RawHit> hits, int offset)
    {
        var typeName = literal.Split(':')[0].Split(',')[0].Trim();
        if (member is null && literal.Contains(':')) member = literal[(literal.IndexOf(':') + 1)..].Split(',')[0].Trim();
        if (AllowedExternalPrefixes.Any(p => typeName.StartsWith(p, StringComparison.Ordinal))) return;
        if (!IsExternalTypeName(typeName)) return;
        ReflectExternal(typeName, label, string.IsNullOrEmpty(member) ? null : member, method, hits, offset);
    }

    /// <summary>
    /// Reflection that reaches an engine, runtime or patch-library type. The lookup itself is reported, and so
    /// is every call rule the named member would match if it were called directly.
    /// </summary>
    private void ReflectExternal(string typeName, string label, string? member, MethodInfoRef method, List<RawHit> hits, int offset)
    {
        if (AllowedExternalPrefixes.Any(p => typeName.StartsWith(p, StringComparison.Ordinal))) return;
        var target = label + " on " + typeName + (member is null ? "" : "." + member);
        foreach (var rule in callRules)
        {
            var asCall = new CallTarget("<reflection>", RulePack.NormalizeTypeName(typeName), member ?? "", Array.Empty<string>(), false);
            if (member is null)
            {
                // Without a member name any rule for the type could apply; report only rules without a method filter.
                if (!rule.Matches.Any(m => m.Methods is not { Count: > 0 } && m.MethodPrefixes is not { Count: > 0 } && m.Argument is null
                    && CallMatching.Matches(new Rule { Id = rule.Id, Category = rule.Category, ExplanationKey = rule.ExplanationKey, Kind = rule.Kind, Matches = [m] }, asCall, null)))
                    continue;
            }
            else if (!CallMatching.Matches(rule, asCall, null))
            {
                continue;
            }

            hits.Add(new RawHit
            {
                Rule = rule,
                DeclaringType = method.DeclaringType,
                MethodName = method.Name,
                MethodSignature = method.Signature,
                MethodToken = method.Token,
                IlOffset = offset,
                MatchedTarget = target,
            });
        }

        if (byDetector.TryGetValue("computed-reflection", out var rules))
        {
            foreach (var rule in rules)
            {
                hits.Add(new RawHit
                {
                    Rule = rule,
                    DeclaringType = method.DeclaringType,
                    MethodName = method.Name,
                    MethodSignature = method.Signature,
                    MethodToken = method.Token,
                    IlOffset = offset,
                    MatchedTarget = target,
                });
            }
        }
    }

    private void Report(string detector, List<RawHit> hits, string target, MethodInfoRef method, BodyAnalysis body, int index) =>
        ReportAt(detector, hits, target, method, body.Instructions[index].Offset);

    private void ReportAt(string detector, List<RawHit> hits, string target, MethodInfoRef method, int callOffset) =>
        Emit(detector, hits, target, method.Token, method, callOffset);

    // ---------------------------------------------------------------- renamed identifiers

    /// <summary>Fewer identifiers than this say nothing about how a mod names things.</summary>
    internal const int RenamedMinIdentifiers = 50;
    internal const double SequentialNameShare = 0.25;
    internal const double RandomNameShare = 0.20;
    internal const double ShortNameShare = 0.20;

    private static readonly Regex SequentialName = new(@"^(Class|Struct|Interface|Enum|Delegate|method_|smethod_|[a-z]{3,8}_)\d+$", RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex HexGuidField = new(@"^m_[0-9a-f]{32}$", RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex AlphaNumeric = new(@"^_?[A-Za-z0-9]+$", RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex DigitBetweenLetters = new(@"[A-Za-z]\d+[A-Za-z]", RegexOptions.CultureInvariant | RegexOptions.Compiled);
    private static readonly Regex NameToken = new(@"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", RegexOptions.CultureInvariant | RegexOptions.Compiled);

    /// <summary>Two- and three-letter names that real code uses (coordinates, abbreviations, keywords of the domain).</summary>
    private static readonly HashSet<string> CommonShortNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Id", "Ok", "On", "Is", "To", "Do", "As", "Go", "Op", "Add", "Get", "Set", "Run", "Key", "Max", "Min", "Map", "Log",
        "Pos", "Rot", "Tag", "Row", "Col", "Sum", "Dir", "Net", "Mod", "Cfg", "Obj", "Ref", "Num", "Len", "Tmp", "Idx", "Val",
        "Int", "Str", "Rpc", "Ui", "dx", "dy", "dz", "dt", "uv", "hp", "xy", "xz", "yz", "rb", "rt", "ex", "fn", "cb", "no",
        "me", "my", "up", "it", "at", "or", "by", "in", "of", "if", "an", "be", "we", "he", "tc", "cur", "pre", "src", "dst",
        "buf", "ptr", "arr", "msg", "res", "ret", "err", "cnt", "img", "tex", "mat", "vec", "def", "ctx", "web", "fps", "uid",
        "avg", "std", "hex", "utf", "vsd", "Eq", "Ab",
    };

    /// <summary>
    /// Counts identifiers an obfuscator renamed and reports the assembly once when one renaming pattern is common.
    /// A renamer that keeps every name printable (<c>Class12</c>, <c>method_7</c>, <c>wI0WeGLh8V</c>, <c>aBM</c>) is
    /// not caught by the unreadable-character check, so its code reads as ordinary but is not.
    /// </summary>
    private void RenamedIdentifiers(List<RawHit> hits)
    {
        var total = 0;
        var sequential = 0;
        var random = 0;
        var shortNames = 0;
        string? seqExample = null, randomExample = null, shortExample = null;

        void Consider(string name)
        {
            if (name.Length == 0 || name[0] is '<' or '.') return;
            total++;
            if (SequentialName.IsMatch(name)) { sequential++; seqExample ??= name; }
            else if (LooksRandom(name)) { random++; randomExample ??= name; }
            else if (LooksShortRenamed(name)) { shortNames++; shortExample ??= name; }
        }

        foreach (var handle in reader.TypeDefinitions)
        {
            var name = SafeString(reader.GetTypeDefinition(handle).Name);
            if (name.StartsWith("__StaticArrayInit", StringComparison.Ordinal)) continue;
            Consider(name);
        }

        foreach (var handle in reader.MethodDefinitions)
        {
            var method = reader.GetMethodDefinition(handle);
            if (method.Attributes.HasFlag(MethodAttributes.SpecialName)) continue;
            // An override or interface implementation keeps the name of what it overrides, so the name is not the author's.
            if (method.Attributes.HasFlag(MethodAttributes.Virtual) && !method.Attributes.HasFlag(MethodAttributes.NewSlot)) continue;
            Consider(SafeString(method.Name));
        }

        foreach (var handle in reader.FieldDefinitions)
        {
            var field = reader.GetFieldDefinition(handle);
            var holder = SafeString(reader.GetTypeDefinition(field.GetDeclaringType()).Name);
            if (holder.StartsWith("<PrivateImplementationDetails>", StringComparison.Ordinal) || holder.StartsWith("__StaticArrayInit", StringComparison.Ordinal)) continue;
            Consider(SafeString(field.Name));
        }

        if (total < RenamedMinIdentifiers) return;

        var reasons = new List<string>();
        if (sequential >= total * SequentialNameShare) reasons.Add(Percent(sequential, total) + " sequential names (for example " + Printable(seqExample!) + ")");
        if (random >= total * RandomNameShare) reasons.Add(Percent(random, total) + " random-looking names (for example " + Printable(randomExample!) + ")");
        if (shortNames >= total * ShortNameShare) reasons.Add(Percent(shortNames, total) + " two- or three-letter mixed-case names (for example " + Printable(shortExample!) + ")");
        if (reasons.Count == 0) return;

        Emit("renamed-identifiers", hits, "identifiers look machine-renamed: " + string.Join("; ", reasons) + ", of " + total + " counted", "Module");
    }

    private static string Percent(int part, int whole) => (100 * part / whole).ToString(CultureInfo.InvariantCulture) + "%";

    private static bool LooksShortRenamed(string name) =>
        name.Length is >= 2 and <= 3
        && name.All(char.IsLetter)
        && !name.All(char.IsUpper)
        && !CommonShortNames.Contains(name);

    /// <summary>
    /// A GUID-sized hex field name, or a name of at least eight letters and digits that does not read as words:
    /// a digit between letters, or several case flips between very short pieces.
    /// </summary>
    private static bool LooksRandom(string name)
    {
        if (name.Length < 8) return false;
        if (!AlphaNumeric.IsMatch(name)) return HexGuidField.IsMatch(name);

        var flips = 0;
        for (var i = 1; i < name.Length; i++)
        {
            if (char.IsLower(name[i - 1]) && char.IsUpper(name[i])) flips++;
        }

        var tokens = NameToken.Matches(name);
        if (tokens.Count == 0) return false;
        var average = tokens.Average(m => m.Length);
        return (DigitBetweenLetters.IsMatch(name) && average < 3.2) || (flips >= 3 && average < 2.6);
    }

    // ---------------------------------------------------------------- control-flow flattening

    private int flattenedMethods;
    private MethodInfoRef? firstFlattened;
    private int firstFlattenedOffset;

    /// <summary>
    /// Looks for the dispatcher a flattening obfuscator leaves: a <c>switch</c> that at least four unconditional
    /// jumps return to, where most of those jumps follow a state update (a constant, a store or arithmetic on the
    /// state). Ordinary code has loops and switches, but not four blocks that all hand a new state back to one switch.
    /// </summary>
    private void DetectFlattening(IReadOnlyList<IlWalker.Instruction> instructions, MethodInfoRef method)
    {
        const int MinReturns = 4;
        const int HeadWindow = 8;

        var backEdges = 0;
        var hasSwitch = false;
        foreach (var ins in instructions)
        {
            if (ins.Code == 0x45) hasSwitch = true;
            else if ((ins.Code is 0x38 or 0x2B) && ins.Target >= 0 && ins.Target < ins.Offset) backEdges++;
        }

        if (!hasSwitch || backEdges < MinReturns) return;

        for (var s = 0; s < instructions.Count; s++)
        {
            if (instructions[s].Code != 0x45) continue;
            var switchOffset = instructions[s].Offset;
            var headOffset = instructions[Math.Max(0, s - HeadWindow)].Offset;

            var returns = 0;
            var stateUpdates = 0;
            for (var k = s + 1; k < instructions.Count; k++)
            {
                var jump = instructions[k];
                if (jump.Code is not (0x38 or 0x2B) || jump.Target < headOffset || jump.Target > switchOffset) continue;
                returns++;
                if (IsStateUpdate(instructions[k - 1].Code)) stateUpdates++;
            }

            if (returns < MinReturns || stateUpdates * 2 < returns) continue;

            flattenedMethods++;
            if (firstFlattened is null)
            {
                firstFlattened = method;
                firstFlattenedOffset = switchOffset;
            }

            return;
        }
    }

    /// <summary>stloc, starg, arithmetic mixing, pop, or a constant push: what sets the next state just before the jump back.</summary>
    private static bool IsStateUpdate(int code) =>
        code is (>= 0x0A and <= 0x0D) or 0x10 or 0x13 or 0x58 or 0x59 or 0x5A or 0x5E or 0x61 or 0x26 or 0x1F or 0x20 or (>= 0x15 and <= 0x1E);

    /// <summary>Reports the flattened methods of one assembly once, after every body has been walked.</summary>
    public void EndOfAssembly(List<RawHit> hits)
    {
        if (flattenedMethods == 0 || firstFlattened is null) return;
        Emit("control-flow-flattening", hits,
            flattenedMethods + " method" + (flattenedMethods == 1 ? "" : "s") + " use a switch dispatcher that blocks return to with a new state (control-flow flattening), first in " + firstFlattened.Name,
            firstFlattened.Token, firstFlattened, firstFlattenedOffset);
    }

    // ---------------------------------------------------------------- emit and helpers

    private void Emit(string detector, List<RawHit> hits, string target, string metadataLocation, MethodInfoRef? method = null, int? ilOffset = null)
    {
        if (!byDetector.TryGetValue(detector, out var rules)) return;
        foreach (var rule in rules)
        {
            hits.Add(new RawHit
            {
                Rule = rule,
                DeclaringType = method?.DeclaringType ?? "",
                MethodName = method?.Name ?? "",
                MethodSignature = method?.Signature ?? "",
                MethodToken = method?.Token ?? "",
                IlOffset = ilOffset,
                MatchedTarget = target,
                MetadataLocation = method is null || ilOffset is null ? metadataLocation : null,
            });
        }
    }

    private string SafeString(StringHandle handle)
    {
        try
        {
            return reader.GetString(handle);
        }
        catch (Exception ex) when (ex is BadImageFormatException or ArgumentOutOfRangeException)
        {
            return "";
        }
    }

    private static string ShortName(string typeName)
    {
        var dot = typeName.LastIndexOf('.');
        return dot < 0 ? typeName : typeName[(dot + 1)..];
    }

    private static string TokenHex(EntityHandle handle) => AssemblyInspector.TokenHex(handle);

    private static string Truncate(string s, int max) => s.Length > max ? s[..max] + "..." : s;

    private static bool IsBase64Alphabet(string s)
    {
        foreach (var c in s)
        {
            if (!(c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '+' or '/' or '=' or '\n' or '\r')) return false;
        }
        return true;
    }

    // ---------------------------------------------------------------- blob classification (ported from the game loader)

    internal static bool StartsWith(byte[] data, string ascii)
    {
        if (data.Length < ascii.Length) return false;
        for (var i = 0; i < ascii.Length; i++)
        {
            if (data[i] != (byte)ascii[i]) return false;
        }
        return true;
    }

    internal static bool ContainsAscii(byte[] data, string ascii)
    {
        var needle = Encoding.ASCII.GetBytes(ascii);
        return data.AsSpan().IndexOf(needle) >= 0;
    }

    internal static bool IsExecutableHeader(byte[] d)
    {
        if (StartsWith(d, "MZ") || StartsWith(d, "\u007fELF") || StartsWith(d, "#!")) return true;
        if (d.Length >= 4)
        {
            var magic = (uint)(d[0] | (d[1] << 8) | (d[2] << 16) | (d[3] << 24));
            // Mach-O (32/64 bit, both byte orders) and fat binaries.
            if (magic is 0xFEEDFACEu or 0xFEEDFACFu or 0xCEFAEDFEu or 0xCFFAEDFEu or 0xBEBAFECAu) return true;
        }
        return false;
    }

    internal static bool IsKnownMedia(byte[] d)
    {
        if (StartsWith(d, "\u0089PNG")) return true;
        if (StartsWith(d, "BSJB") || StartsWith(d, "Microsoft C/C++ MSF 7.00")) return true;
        if (StartsWith(d, "\0\u0001\0\0") || StartsWith(d, "OTTO") || StartsWith(d, "true") || StartsWith(d, "wOFF") || StartsWith(d, "wOF2")) return true;
        if (StartsWith(d, "UnityFS")) return true;
        if (StartsWith(d, "DDS ")) return true;
        if (StartsWith(d, "fLaC") || (d.Length > 8 && d[4] == 102 && d[5] == 116 && d[6] == 121 && d[7] == 112)) return true;
        if (d.Length > 4 && d[0] == 26 && d[1] == 69 && d[2] == 223 && d[3] == 163) return true;
        if (d.Length > 2 && ((d[0] == 0xFF && d[1] == 0xFE) || (d[0] == 0xFE && d[1] == 0xFF))) return true;
        if (d.Length > 3 && d[0] == 0xFF && d[1] == 0xD8 && d[2] == 0xFF) return true;
        if (StartsWith(d, "GIF8") || StartsWith(d, "BM") || StartsWith(d, "OggS") || StartsWith(d, "RIFF")) return true;
        if (StartsWith(d, "ID3") || (d.Length > 2 && d[0] == 0xFF && (d[1] & 0xE0) == 0xE0)) return true;
        // .NET resources (.resources) magic 0xBEEFCACE.
        if (d.Length > 4 && d[0] == 0xCE && d[1] == 0xCA && d[2] == 0xEF && d[3] == 0xBE) return true;
        if (StartsWith(d, "<?xml") || StartsWith(d, "{") || StartsWith(d, "[") || StartsWith(d, "<") || (d.Length > 3 && d[0] == 0xEF && d[1] == 0xBB && d[2] == 0xBF))
            return MostlyPrintable(d);
        return false;
    }

    internal static bool MostlyPrintable(byte[] d, int max = 256)
    {
        var count = Math.Min(d.Length, max);
        if (count == 0) return false;
        var printable = 0;
        for (var i = 0; i < count; i++)
        {
            var b = d[i];
            if ((b >= 32 && b < 127) || b is 10 or 13 or 9 || b >= 128) printable++;
        }
        return printable >= count * 0.95;
    }

    internal static double Entropy(byte[] data)
    {
        var histogram = new int[256];
        foreach (var b in data) histogram[b]++;
        var entropy = 0.0;
        foreach (var count in histogram)
        {
            if (count == 0) continue;
            var p = (double)count / data.Length;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }
}

/// <summary>The method a body-level hit is attributed to.</summary>
internal sealed record MethodInfoRef(string DeclaringType, string Name, string Signature, string Token, StandaloneSignatureHandle LocalSignature);
