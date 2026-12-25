using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Globalization;
using System.Reflection.Metadata;

namespace Basalt.Verify
{
    /// <summary>Decodes ECMA-335 method and property signatures into Roslyn XML documentation ID type strings.</summary>
    internal sealed class XmlDocSignatureProvider : ISignatureTypeProvider<string, object?>
    {
        /// <summary>Tracks active metadata handles during signature decoding to reject cyclic references.</summary>
        private readonly HashSet<EntityHandle> _visitedHandles = new HashSet<EntityHandle>();

        /// <summary>Initializes a new instance of <see cref="XmlDocSignatureProvider"/>.</summary>
        internal XmlDocSignatureProvider() { }

        /// <summary>Formats a primitive metadata type code as its full System type name.</summary>
        /// <param name="typeCode">ECMA-335 primitive type code.</param>
        /// <returns>The full primitive type name used in XML doc IDs.</returns>
        public string GetPrimitiveType(PrimitiveTypeCode typeCode) => typeCode switch
        {
            PrimitiveTypeCode.Void => "System.Void",
            PrimitiveTypeCode.Boolean => "System.Boolean",
            PrimitiveTypeCode.Char => "System.Char",
            PrimitiveTypeCode.SByte => "System.SByte",
            PrimitiveTypeCode.Byte => "System.Byte",
            PrimitiveTypeCode.Int16 => "System.Int16",
            PrimitiveTypeCode.UInt16 => "System.UInt16",
            PrimitiveTypeCode.Int32 => "System.Int32",
            PrimitiveTypeCode.UInt32 => "System.UInt32",
            PrimitiveTypeCode.Int64 => "System.Int64",
            PrimitiveTypeCode.UInt64 => "System.UInt64",
            PrimitiveTypeCode.Single => "System.Single",
            PrimitiveTypeCode.Double => "System.Double",
            PrimitiveTypeCode.IntPtr => "System.IntPtr",
            PrimitiveTypeCode.UIntPtr => "System.UIntPtr",
            PrimitiveTypeCode.Object => "System.Object",
            PrimitiveTypeCode.String => "System.String",
            PrimitiveTypeCode.TypedReference => "System.TypedReference",
            _ => typeCode.ToString()
        };

        /// <summary>Resolves a type defined in the current assembly into its full dotted XML doc type name.</summary>
        /// <param name="reader">Metadata reader for the current assembly.</param>
        /// <param name="handle">Type definition handle.</param>
        /// <param name="rawTypeKind">Raw signature kind byte.</param>
        /// <returns>Full dotted type name.</returns>
        public string GetTypeFromDefinition(MetadataReader reader, TypeDefinitionHandle handle, byte rawTypeKind)
        {
            return XmlDocCoverageAudit.GetFullTypeName(reader, handle);
        }

        /// <summary>Resolves an external type reference into its full dotted XML doc type name.</summary>
        /// <param name="reader">Metadata reader for the current assembly.</param>
        /// <param name="handle">Type reference handle.</param>
        /// <param name="rawTypeKind">Raw signature kind byte.</param>
        /// <returns>Full dotted type name.</returns>
        public string GetTypeFromReference(MetadataReader reader, TypeReferenceHandle handle, byte rawTypeKind)
        {
            if (!_visitedHandles.Add(handle))
            {
                throw new BadImageFormatException("Cyclic TypeReference resolution scope detected");
            }
            try
            {
                TypeReference tr = reader.GetTypeReference(handle);
                string name = reader.GetString(tr.Name);
                string ns = reader.GetString(tr.Namespace);
                if (tr.ResolutionScope.Kind == HandleKind.TypeReference)
                {
                    string parent = GetTypeFromReference(reader, (TypeReferenceHandle)tr.ResolutionScope, 0);
                    return parent + "." + name;
                }
                return string.IsNullOrEmpty(ns) ? name : ns + "." + name;
            }
            finally
            {
                _visitedHandles.Remove(handle);
            }
        }

        /// <summary>Resolves a type specification handle.</summary>
        /// <param name="reader">Metadata reader.</param>
        /// <param name="genericContext">Unused generic context.</param>
        /// <param name="handle">Type specification handle.</param>
        /// <param name="rawTypeKind">Raw signature kind byte.</param>
        /// <returns>Decoded type string.</returns>
        public string GetTypeFromSpecification(MetadataReader reader, object? genericContext, TypeSpecificationHandle handle, byte rawTypeKind)
        {
            if (!_visitedHandles.Add(handle))
            {
                throw new BadImageFormatException("Cyclic TypeSpecification metadata detected");
            }
            try
            {
                return reader.GetTypeSpecification(handle).DecodeSignature(this, genericContext);
            }
            finally
            {
                _visitedHandles.Remove(handle);
            }
        }

        /// <summary>Formats a single-dimensional zero-based array type.</summary>
        /// <param name="elementType">Formatted element type.</param>
        /// <returns>The array type string.</returns>
        public string GetSZArrayType(string elementType) => elementType + "[]";

        /// <summary>Formats a multi-dimensional array type.</summary>
        /// <param name="elementType">Formatted element type.</param>
        /// <param name="shape">Array rank and bounds descriptor.</param>
        /// <returns>The multi-dimensional array type string.</returns>
        public string GetArrayType(string elementType, ArrayShape shape) => elementType + "[" + new string(',', Math.Max(0, shape.Rank - 1)) + "]";

        /// <summary>Formats a by-reference parameter type with trailing @.</summary>
        /// <param name="elementType">Formatted target type.</param>
        /// <returns>The by-ref XML doc type string.</returns>
        public string GetByReferenceType(string elementType) => elementType + "@";

        /// <summary>Formats an unmanaged pointer type with trailing *.</summary>
        /// <param name="elementType">Formatted pointee type.</param>
        /// <returns>The pointer XML doc type string.</returns>
        public string GetPointerType(string elementType) => elementType + "*";

        /// <summary>Formats a constructed generic type instantiation using curly braces.</summary>
        /// <param name="genericType">Open generic type name.</param>
        /// <param name="typeArguments">Formatted generic arguments.</param>
        /// <returns>Constructed generic XML doc type string.</returns>
        public string GetGenericInstantiation(string genericType, ImmutableArray<string> typeArguments)
        {
            int tick = genericType.LastIndexOf('`');
            string baseName = tick >= 0 ? genericType.Substring(0, tick) : genericType;
            return baseName + "{" + string.Join(",", typeArguments) + "}";
        }

        /// <summary>Formats a type-level generic parameter reference.</summary>
        /// <param name="genericContext">Unused generic context.</param>
        /// <param name="index">Zero-based generic parameter index.</param>
        /// <returns>XML doc type parameter token.</returns>
        public string GetGenericTypeParameter(object? genericContext, int index) => "`" + index.ToString(CultureInfo.InvariantCulture);

        /// <summary>Formats a method-level generic parameter reference.</summary>
        /// <param name="genericContext">Unused generic context.</param>
        /// <param name="index">Zero-based generic method parameter index.</param>
        /// <returns>XML doc method generic parameter token.</returns>
        public string GetGenericMethodParameter(object? genericContext, int index) => "``" + index.ToString(CultureInfo.InvariantCulture);

        /// <summary>Strips custom modifiers (modreq/modopt) because XML doc IDs omit them.</summary>
        /// <param name="modifier">Modifier type name.</param>
        /// <param name="unmodifiedType">Underlying type name.</param>
        /// <param name="isRequired">True for modreq.</param>
        /// <returns>The unmodified type string.</returns>
        public string GetModifiedType(string modifier, string unmodifiedType, bool isRequired) => unmodifiedType;

        /// <summary>Unwraps pinned local types.</summary>
        /// <param name="elementType">Pinned element type.</param>
        /// <returns>The element type string.</returns>
        public string GetPinnedType(string elementType) => elementType;

        /// <summary>Formats an unmanaged function pointer signature.</summary>
        /// <param name="signature">Decoded function pointer signature.</param>
        /// <returns>Formatted function pointer placeholder.</returns>
        public string GetFunctionPointerType(MethodSignature<string> signature) => "System.IntPtr";
    }
}
