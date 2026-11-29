using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Text.RegularExpressions;
using ICSharpCode.Decompiler;
using ICSharpCode.Decompiler.CSharp;
using ICSharpCode.Decompiler.Metadata;
using SuperDucky.Scanner.Analysis;
using SuperDucky.Scanner.Protocol;

namespace SuperDucky.Scanner.Snippets;

/// <summary>
/// Decompiles one method from an already verified staged assembly with the pinned ICSharpCode.Decompiler.
/// Failures return a stable reason; the caller keeps the finding's IL or metadata location regardless.
/// </summary>
public static class SnippetEngine
{
    private static readonly Regex MethodTokenPattern = new(@"^0x06[0-9A-Fa-f]{6}$", RegexOptions.CultureInvariant);

    /// <param name="request">The snippet request; the assembly path is relative to its input root.</param>
    /// <param name="referenceDirectory">Optional trusted bundled reference directory used for resolution.</param>
    public static SnippetResult Run(SnippetRequest request, string? referenceDirectory)
    {
        var result = new SnippetResult { RequestId = request.RequestId ?? "" };

        if (request.SchemaVersion != Wire.SchemaVersion) return Fail(result, "unsupported-schema");
        if (string.IsNullOrWhiteSpace(request.InputRoot) || !Path.IsPathRooted(request.InputRoot)) return Fail(result, "input-root-invalid");

        var root = Path.GetFullPath(request.InputRoot);
        if (!Directory.Exists(root)) return Fail(result, "input-root-missing");

        var assemblyPath = StagedPath.Resolve(root, request.Assembly);
        if (assemblyPath is null) return Fail(result, "assembly-unsafe-path");
        if (!File.Exists(assemblyPath)) return Fail(result, "assembly-missing");

        if (!MethodTokenPattern.IsMatch(request.MethodToken ?? "")) return Fail(result, "method-token-invalid");
        var token = Convert.ToInt32(request.MethodToken![2..], 16);

        try
        {
            using var pe = new PEFile(assemblyPath);
            var metadata = pe.Metadata;
            var row = token & 0x00FFFFFF;
            if (row == 0 || row > metadata.GetTableRowCount(TableIndex.MethodDef)) return Fail(result, "method-not-found");

            var handle = (MethodDefinitionHandle)MetadataTokens.EntityHandle(token);
            var method = metadata.GetMethodDefinition(handle);
            if (method.RelativeVirtualAddress == 0)
            {
                return Fail(result, "method-has-no-body");
            }

            var dependencies = (request.Dependencies ?? []).Take(2000)
                .Select(relative => StagedPath.Resolve(root, relative))
                .OfType<string>()
                .Where(file => file != assemblyPath);
            var trustedReferences = referenceDirectory is not null && Directory.Exists(referenceDirectory)
                ? Directory.EnumerateFiles(referenceDirectory, "*.dll") : [];
            using var resolver = new SnapshotResolver(dependencies.Concat(trustedReferences));

            var settings = new DecompilerSettings(LanguageVersion.Latest)
            {
                ThrowOnAssemblyResolveErrors = false,
            };
            var decompiler = new CSharpDecompiler(pe, resolver, settings);
            var text = decompiler.DecompileAsString(handle);

            result.Ok = true;
            result.CSharp = text;
            return result;
        }
        catch (Exception ex) when (ex.GetType().Name.Contains("Resolve", StringComparison.Ordinal))
        {
            return Fail(result, "resolution-failed");
        }
        catch (Exception ex) when (ex is BadImageFormatException or InvalidDataException or IOException)
        {
            return Fail(result, "assembly-unreadable");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return Fail(result, "decompilation-failed:" + ex.GetType().Name);
        }
    }

    /// <summary>Only explicitly staged assemblies and trusted bundled metadata can satisfy a reference.</summary>
    private sealed class SnapshotResolver : IAssemblyResolver, IDisposable
    {
        private readonly Dictionary<string, List<PEFile>> assemblies = new(StringComparer.OrdinalIgnoreCase);

        public SnapshotResolver(IEnumerable<string> paths)
        {
            try
            {
                foreach (var path in paths.Distinct(StringComparer.OrdinalIgnoreCase))
                {
                    PEFile? file = null;
                    try
                    {
                        file = new PEFile(path);
                        if (!file.Metadata.IsAssembly) continue;
                        var identity = file.FullName;
                        if (!assemblies.TryGetValue(identity, out var candidates))
                            assemblies.Add(identity, candidates = []);
                        candidates.Add(file);
                        file = null;
                    }
                    catch (Exception ex) when (ex is BadImageFormatException or IOException or UnauthorizedAccessException)
                    {
                        // A missing or unreadable reference must not suppress method evidence.
                    }
                    finally
                    {
                        file?.Dispose();
                    }
                }
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        public MetadataFile? Resolve(IAssemblyReference reference) =>
            assemblies.TryGetValue(reference.FullName, out var candidates) && candidates.Count == 1 ? candidates[0] : null;

        public MetadataFile? ResolveModule(MetadataFile mainModule, string moduleName) => null;
        public Task<MetadataFile?> ResolveAsync(IAssemblyReference reference) => Task.FromResult(Resolve(reference));
        public Task<MetadataFile?> ResolveModuleAsync(MetadataFile mainModule, string moduleName) => Task.FromResult<MetadataFile?>(null);
        public IDisposable? BeginSnapshot() => null;

        public void Dispose()
        {
            foreach (var file in assemblies.Values.SelectMany(files => files)) file.Dispose();
        }
    }

    private static SnippetResult Fail(SnippetResult result, string reason)
    {
        result.Ok = false;
        result.Reason = reason;
        return result;
    }
}
