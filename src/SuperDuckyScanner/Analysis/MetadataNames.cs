using System.Collections.Immutable;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;

namespace SuperDucky.Scanner.Analysis;

/// <summary>
/// Turns metadata handles and signature blobs into display names. Names are read from metadata only; no
/// assembly is loaded or executed.
/// </summary>
internal sealed class MetadataNames : ISignatureTypeProvider<string, object?>
{
    public static readonly MetadataNames Instance = new();

    public string GetPrimitiveType(PrimitiveTypeCode typeCode) => "System." + typeCode.ToString();

    public string GetSZArrayType(string elementType) => elementType + "[]";

    public string GetArrayType(string elementType, ArrayShape shape)
    {
        return elementType + "[" + new string(',', Math.Max(0, shape.Rank - 1)) + "]";
    }

    public string GetByReferenceType(string elementType) => elementType + "&";

    public string GetPointerType(string elementType) => elementType + "*";

    public string GetPinnedType(string elementType) => elementType;

    public string GetFunctionPointerType(MethodSignature<string> signature) => "fnptr";

    public string GetGenericInstantiation(string genericType, ImmutableArray<string> typeArguments)
    {
        return genericType + "<" + string.Join(", ", typeArguments) + ">";
    }

    public string GetGenericMethodParameter(object? genericContext, int index) => "!!" + index;

    public string GetGenericTypeParameter(object? genericContext, int index) => "!" + index;

    public string GetModifiedType(string modifier, string unmodifiedType, bool isRequired) => unmodifiedType;

    public string GetTypeFromDefinition(MetadataReader reader, TypeDefinitionHandle handle, byte rawTypeKind)
    {
        return DefinitionName(reader, handle);
    }

    public string GetTypeFromReference(MetadataReader reader, TypeReferenceHandle handle, byte rawTypeKind)
    {
        return ReferenceName(reader, handle);
    }

    public string GetTypeFromSpecification(MetadataReader reader, object? genericContext, TypeSpecificationHandle handle, byte rawTypeKind)
    {
        return reader.GetTypeSpecification(handle).DecodeSignature(this, genericContext);
    }

    /// <summary>Display name of any type handle: "Namespace.Outer/Inner", with generic arguments for specs.</summary>
    public static string TypeName(MetadataReader reader, EntityHandle handle)
    {
        return handle.Kind switch
        {
            HandleKind.TypeDefinition => DefinitionName(reader, (TypeDefinitionHandle)handle),
            HandleKind.TypeReference => ReferenceName(reader, (TypeReferenceHandle)handle),
            HandleKind.TypeSpecification => reader.GetTypeSpecification((TypeSpecificationHandle)handle)
                .DecodeSignature(Instance, null),
            _ => "<unknown>",
        };
    }

    /// <summary>The module-level assembly simple name a type handle belongs to.</summary>
    public static string AssemblyOf(MetadataReader reader, EntityHandle handle)
    {
        switch (handle.Kind)
        {
            case HandleKind.TypeDefinition:
                return "<self>";
            case HandleKind.TypeReference:
            {
                var type = reader.GetTypeReference((TypeReferenceHandle)handle);
                return ScopeAssembly(reader, type.ResolutionScope);
            }
            case HandleKind.TypeSpecification:
            {
                // Only the generic-instance form can be followed to its definition; other specs have no single owner.
                var blob = reader.GetBlobReader(reader.GetTypeSpecification((TypeSpecificationHandle)handle).Signature);
                if (blob.ReadSignatureTypeCode() != SignatureTypeCode.GenericTypeInstance) return "<unknown>";
                blob.ReadSignatureTypeCode(); // class or value type marker
                var definition = blob.ReadTypeHandle();
                return definition.Kind == HandleKind.TypeSpecification ? "<unknown>" : AssemblyOf(reader, definition);
            }
            default:
                return "<unknown>";
        }
    }

    public static string ScopeAssembly(MetadataReader reader, EntityHandle scope)
    {
        switch (scope.Kind)
        {
            case HandleKind.AssemblyReference:
                return reader.GetString(reader.GetAssemblyReference((AssemblyReferenceHandle)scope).Name);
            case HandleKind.TypeReference:
                return ScopeAssembly(reader, reader.GetTypeReference((TypeReferenceHandle)scope).ResolutionScope);
            case HandleKind.ModuleReference:
                return "<module>";
            default:
                return "<module>";
        }
    }

    /// <summary>Signature display: "ReturnType Name(Param1, Param2)".</summary>
    public static string MethodDisplay(MethodSignature<string> signature, string name)
    {
        return signature.ReturnType + " " + name + "(" + string.Join(", ", signature.ParameterTypes) + ")";
    }

    private static string DefinitionName(MetadataReader reader, TypeDefinitionHandle handle)
    {
        var type = reader.GetTypeDefinition(handle);
        var name = reader.GetString(type.Name);
        var declaring = type.GetDeclaringType();
        if (!declaring.IsNil) return DefinitionName(reader, declaring) + "/" + name;
        var ns = reader.GetString(type.Namespace);
        return ns.Length == 0 ? name : ns + "." + name;
    }

    private static string ReferenceName(MetadataReader reader, TypeReferenceHandle handle)
    {
        var type = reader.GetTypeReference(handle);
        var name = reader.GetString(type.Name);
        if (type.ResolutionScope.Kind == HandleKind.TypeReference)
            return ReferenceName(reader, (TypeReferenceHandle)type.ResolutionScope) + "/" + name;
        var ns = reader.GetString(type.Namespace);
        return ns.Length == 0 ? name : ns + "." + name;
    }
}
