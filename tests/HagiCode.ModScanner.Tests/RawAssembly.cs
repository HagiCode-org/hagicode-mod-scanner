using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;

namespace SuperDucky.Scanner.Tests;

/// <summary>A parameter or return type in a hand-built signature.</summary>
internal readonly record struct Sig(string Kind, EntityHandle Handle = default)
{
    public static readonly Sig Void = new("void");
    public static readonly Sig String = new("string");
    public static readonly Sig Int32 = new("int");
    public static readonly Sig Object = new("object");
    public static readonly Sig Bool = new("bool");
    public static Sig Class(EntityHandle handle) => new("class", handle);
}

/// <summary>
/// Builds a tiny, inert .NET assembly straight from metadata tables. Unlike Reflection.Emit it can write
/// references to types that exist nowhere (Steamworks, UnityEngine), garbage identifiers, opaque resources and
/// bodies that are not valid IL. The scanner only reads the result as data; nothing here is ever loaded.
/// </summary>
internal sealed class RawAssembly
{
    private readonly string name;
    private readonly MetadataBuilder md = new();
    private readonly BlobBuilder ilStream = new();
    private readonly BlobBuilder resources = new();
    private readonly BlobBuilder fieldData = new();
    private readonly MethodBodyStreamEncoder bodies;
    private readonly Dictionary<string, AssemblyReferenceHandle> assemblies = new();
    private readonly Dictionary<(string, string, string), TypeReferenceHandle> types = new();
    private readonly List<(TypeDefinitionHandle Nested, TypeDefinitionHandle Outer)> nestings = new();
    private int nextMethod = 1;
    private int nextField = 1;
    private bool built;

    public RawAssembly(string name)
    {
        this.name = name;
        bodies = new MethodBodyStreamEncoder(ilStream);
        md.AddModule(0, md.GetOrAddString(name + ".dll"), md.GetOrAddGuid(Guid.NewGuid()), default, default);
        md.AddAssembly(md.GetOrAddString(name), new Version(1, 0, 0, 0), default, default, 0, AssemblyHashAlgorithm.None);
        md.AddTypeDefinition(default, default, md.GetOrAddString("<Module>"), default, MetadataTokens.FieldDefinitionHandle(1), MetadataTokens.MethodDefinitionHandle(1));
    }

    public TypeReferenceHandle Type(string assembly, string ns, string typeName)
    {
        if (types.TryGetValue((assembly, ns, typeName), out var existing)) return existing;
        if (!assemblies.TryGetValue(assembly, out var scope))
        {
            scope = md.AddAssemblyReference(md.GetOrAddString(assembly), new Version(1, 0, 0, 0), default, default, 0, default);
            assemblies[assembly] = scope;
        }
        var handle = md.AddTypeReference(scope, md.GetOrAddString(ns), md.GetOrAddString(typeName));
        types[(assembly, ns, typeName)] = handle;
        return handle;
    }

    /// <summary>A reference to <c>ns.type.method</c> in another assembly.</summary>
    public MemberReferenceHandle Method(string assembly, string ns, string typeName, string method, Sig returns, bool instance = false, params Sig[] parameters)
    {
        var parent = Type(assembly, ns, typeName);
        var blob = new BlobBuilder();
        new BlobEncoder(blob).MethodSignature(isInstanceMethod: instance).Parameters(
            parameters.Length,
            r => { if (returns == Sig.Void) r.Void(); else Encode(r.Type(), returns); },
            p => { foreach (var parameter in parameters) Encode(p.AddParameter().Type(), parameter); });
        return md.AddMemberReference(parent, md.GetOrAddString(method), md.GetOrAddBlob(blob));
    }

    public UserStringHandle Str(string value) => md.GetOrAddUserString(value);

    public StandaloneSignatureHandle IndirectSignature()
    {
        var blob = new BlobBuilder();
        new BlobEncoder(blob).MethodSignature().Parameters(0, r => r.Void(), p => { });
        return md.AddStandaloneSignature(md.GetOrAddBlob(blob));
    }

    public void Resource(string resourceName, byte[] data)
    {
        var offset = resources.Count;
        resources.WriteInt32(data.Length);
        resources.WriteBytes(data);
        md.AddManifestResource(ManifestResourceAttributes.Public, md.GetOrAddString(resourceName), default, (uint)offset);
    }

    /// <summary>
    /// Adds a class whose members are defined by <paramref name="define"/>. With <paramref name="enclosing"/> the class is
    /// nested in that type, the way the compiler nests an async or iterator state machine (<c>&lt;Run&gt;d__0</c>).
    /// Define the enclosing class first.
    /// </summary>
    public TypeDefinitionHandle Class(string ns, string className, Action<ClassScope> define, TypeReferenceHandle? baseType = null, TypeDefinitionHandle? enclosing = null)
    {
        var firstMethod = nextMethod;
        var firstField = nextField;
        define(new ClassScope(this));
        var handle = md.AddTypeDefinition(
            enclosing is null
                ? TypeAttributes.Public | TypeAttributes.Class | TypeAttributes.Abstract | TypeAttributes.Sealed
                : TypeAttributes.NestedPrivate | TypeAttributes.Class | TypeAttributes.Sealed,
            md.GetOrAddString(enclosing is null ? ns : ""),
            md.GetOrAddString(className),
            baseType ?? Type("System.Runtime", "System", "Object"),
            MetadataTokens.FieldDefinitionHandle(firstField),
            MetadataTokens.MethodDefinitionHandle(firstMethod));
        if (enclosing is not null) nestings.Add((handle, enclosing.Value));
        return handle;
    }

    /// <summary>Adds a value type with an explicit size, the shape the compiler uses for static array data.</summary>
    public TypeDefinitionHandle SizedStruct(string ns, string structName, int size)
    {
        var handle = md.AddTypeDefinition(
            TypeAttributes.Public | TypeAttributes.Sealed | TypeAttributes.ExplicitLayout,
            md.GetOrAddString(ns),
            md.GetOrAddString(structName),
            Type("System.Runtime", "System", "ValueType"),
            MetadataTokens.FieldDefinitionHandle(nextField),
            MetadataTokens.MethodDefinitionHandle(nextMethod));
        md.AddTypeLayout(handle, 1, (uint)size);
        return handle;
    }

    public byte[] Build()
    {
        if (built) throw new InvalidOperationException("already built");
        built = true;
        // The NestedClass table must be sorted by the nested type.
        foreach (var (nested, outer) in nestings.OrderBy(n => MetadataTokens.GetRowNumber(n.Nested))) md.AddNestedType(nested, outer);
        var pe = new ManagedPEBuilder(
            PEHeaderBuilder.CreateLibraryHeader(),
            new MetadataRootBuilder(md),
            ilStream,
            mappedFieldData: fieldData,
            managedResources: resources,
            flags: CorFlags.ILOnly);
        var output = new BlobBuilder();
        pe.Serialize(output);
        return output.ToArray();
    }

    public string Save(string path)
    {
        File.WriteAllBytes(path, Build());
        return path;
    }

    private void Encode(SignatureTypeEncoder encoder, Sig type)
    {
        switch (type.Kind)
        {
            case "string": encoder.String(); break;
            case "int": encoder.Int32(); break;
            case "object": encoder.Object(); break;
            case "bool": encoder.Boolean(); break;
            case "class": encoder.Type(type.Handle, isValueType: false); break;
            default: throw new ArgumentException("unsupported signature type " + type.Kind);
        }
    }

    internal sealed class ClassScope
    {
        private readonly RawAssembly owner;

        internal ClassScope(RawAssembly owner) => this.owner = owner;

        /// <summary>A public static method with no parameters and a void result.</summary>
        /// <summary>A method whose body is native machine code (a mixed-mode C++/CLI function), not IL.</summary>
        public void NativeMethod(string methodName, params byte[] machineCode) =>
            Method(methodName, e => e.CodeBuilder.WriteBytes(machineCode), implAttributes: MethodImplAttributes.Native | MethodImplAttributes.Unmanaged);

        public void Method(string methodName, Action<InstructionEncoder> emit, Action<BlobEncoder>? localSignature = null, Action<ParametersEncoder>? parameters = null, int parameterCount = 0, MethodImplAttributes implAttributes = MethodImplAttributes.IL)
        {
            var il = new InstructionEncoder(new BlobBuilder());
            emit(il);

            var signature = new BlobBuilder();
            new BlobEncoder(signature).MethodSignature().Parameters(parameterCount, r => r.Void(), p => parameters?.Invoke(p));

            var locals = default(StandaloneSignatureHandle);
            if (localSignature is not null)
            {
                var blob = new BlobBuilder();
                localSignature(new BlobEncoder(blob));
                locals = owner.md.AddStandaloneSignature(owner.md.GetOrAddBlob(blob));
            }

            var body = owner.bodies.AddMethodBody(il, maxStack: 8, localVariablesSignature: locals, attributes: MethodBodyAttributes.InitLocals);
            owner.md.AddMethodDefinition(
                MethodAttributes.Public | MethodAttributes.Static,
                implAttributes,
                owner.md.GetOrAddString(methodName),
                owner.md.GetOrAddBlob(signature),
                body,
                MetadataTokens.ParameterHandle(1));
            owner.nextMethod++;
        }

        /// <summary>A method whose body is raw bytes, which may not be valid IL.</summary>
        public void RawMethod(string methodName, params byte[] il) =>
            Method(methodName, e => e.CodeBuilder.WriteBytes(il));

        public void PInvoke(string methodName, string module, string entry) => PInvokeCore(methodName, module, entry, brokenModuleRow: false);

        /// <summary>A P/Invoke whose module reference points past the end of the table, as some C++/CLI assemblies do.</summary>
        public void PInvokeWithBrokenModuleReference(string methodName, string entry) => PInvokeCore(methodName, "x", entry, brokenModuleRow: true);

        private void PInvokeCore(string methodName, string module, string entry, bool brokenModuleRow)
        {
            var signature = new BlobBuilder();
            new BlobEncoder(signature).MethodSignature().Parameters(0, r => r.Void(), p => { });
            var handle = owner.md.AddMethodDefinition(
                MethodAttributes.Public | MethodAttributes.Static | MethodAttributes.PinvokeImpl,
                MethodImplAttributes.PreserveSig,
                owner.md.GetOrAddString(methodName),
                owner.md.GetOrAddBlob(signature),
                -1,
                MetadataTokens.ParameterHandle(1));
            var moduleRow = owner.md.AddModuleReference(owner.md.GetOrAddString(module));
            owner.md.AddMethodImport(handle, MethodImportAttributes.CallingConventionWinApi, owner.md.GetOrAddString(entry),
                brokenModuleRow ? MetadataTokens.ModuleReferenceHandle(500) : moduleRow);
            owner.nextMethod++;
        }

        /// <summary>A static field initialised from <paramref name="data"/>, as the compiler does for constant arrays.</summary>
        public void DataField(string fieldName, TypeDefinitionHandle sizedStruct, byte[] data)
        {
            owner.fieldData.Align(8);
            var offset = owner.fieldData.Count;
            owner.fieldData.WriteBytes(data);

            var signature = new BlobBuilder();
            new BlobEncoder(signature).Field().Type().Type(sizedStruct, isValueType: true);
            var field = owner.md.AddFieldDefinition(
                FieldAttributes.Static | FieldAttributes.Assembly | FieldAttributes.HasFieldRVA,
                owner.md.GetOrAddString(fieldName),
                owner.md.GetOrAddBlob(signature));
            owner.md.AddFieldRelativeVirtualAddress(field, offset);
            owner.nextField++;
        }
    }
}
