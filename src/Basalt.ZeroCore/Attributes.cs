namespace System
{
    /// <summary>Base class for custom metadata attributes.</summary>
    [AttributeUsage(AttributeTargets.All, Inherited = true, AllowMultiple = false)]
    public abstract class Attribute : Object
    {
        /// <summary>Initializes a new instance of the <see cref="Attribute"/> class.</summary>
        protected Attribute() { }
    }

    /// <summary>Specifies the metadata elements to which an attribute may be applied.</summary>
    [Flags]
    public enum AttributeTargets
    {
        /// <summary>Attribute can be applied to an assembly.</summary>
        Assembly = 0x0001,

        /// <summary>Attribute can be applied to a module.</summary>
        Module = 0x0002,

        /// <summary>Attribute can be applied to a class.</summary>
        Class = 0x0004,

        /// <summary>Attribute can be applied to a struct.</summary>
        Struct = 0x0008,

        /// <summary>Attribute can be applied to an enumeration.</summary>
        Enum = 0x0010,

        /// <summary>Attribute can be applied to a constructor.</summary>
        Constructor = 0x0020,

        /// <summary>Attribute can be applied to a method.</summary>
        Method = 0x0040,

        /// <summary>Attribute can be applied to a property.</summary>
        Property = 0x0080,

        /// <summary>Attribute can be applied to a field.</summary>
        Field = 0x0100,

        /// <summary>Attribute can be applied to an event.</summary>
        Event = 0x0200,

        /// <summary>Attribute can be applied to an interface.</summary>
        Interface = 0x0400,

        /// <summary>Attribute can be applied to a parameter.</summary>
        Parameter = 0x0800,

        /// <summary>Attribute can be applied to a delegate.</summary>
        Delegate = 0x1000,

        /// <summary>Attribute can be applied to a return value.</summary>
        ReturnValue = 0x2000,

        /// <summary>Attribute can be applied to a generic parameter.</summary>
        GenericParameter = 0x4000,

        /// <summary>Attribute can be applied to any program element.</summary>
        All = 0x7FFF
    }

    /// <summary>Specifies usage rules for a custom attribute class.</summary>
    [AttributeUsage(AttributeTargets.Class, Inherited = true)]
    public sealed class AttributeUsageAttribute : Attribute
    {
        /// <summary>Initializes a new instance of <see cref="AttributeUsageAttribute"/>.</summary>
        /// <param name="validOn">Bitmask of metadata targets that accept the attribute.</param>
        public AttributeUsageAttribute(AttributeTargets validOn)
        {
            ValidOn = validOn;
        }

        /// <summary>Gets the bitmask of valid metadata targets.</summary>
        public AttributeTargets ValidOn { get; }

        /// <summary>Gets or sets a value indicating whether multiple instances can be applied to one element.</summary>
        public bool AllowMultiple { get; set; }

        /// <summary>Gets or sets a value indicating whether derived types inherit the attribute.</summary>
        public bool Inherited { get; set; }
    }

    /// <summary>Indicates that an enumeration represents a bitmask of flags.</summary>
    [AttributeUsage(AttributeTargets.Enum, Inherited = false)]
    public sealed class FlagsAttribute : Attribute
    {
        /// <summary>Initializes a new instance of <see cref="FlagsAttribute"/>.</summary>
        public FlagsAttribute() { }
    }

    /// <summary>Indicates that a method parameter accepts a variable number of arguments.</summary>
    [AttributeUsage(AttributeTargets.Parameter, Inherited = true, AllowMultiple = false)]
    public sealed class ParamArrayAttribute : Attribute
    {
        /// <summary>Initializes a new instance of <see cref="ParamArrayAttribute"/>.</summary>
        public ParamArrayAttribute() { }
    }

    /// <summary>Marks a program element as obsolete.</summary>
    [AttributeUsage(AttributeTargets.All, Inherited = false)]
    public sealed class ObsoleteAttribute : Attribute
    {
        /// <summary>Initializes a new instance of <see cref="ObsoleteAttribute"/> with default settings.</summary>
        public ObsoleteAttribute() { }

        /// <summary>Initializes a new instance of <see cref="ObsoleteAttribute"/> with a diagnostic message.</summary>
        /// <param name="message">The diagnostic message describing the deprecation.</param>
        public ObsoleteAttribute(string message) { }

        /// <summary>Initializes a new instance of <see cref="ObsoleteAttribute"/> with a message and error flag.</summary>
        /// <param name="message">The diagnostic message describing the deprecation.</param>
        /// <param name="error">True to treat usage as a compilation error.</param>
        public ObsoleteAttribute(string message, bool error) { }
    }

    /// <summary>Indicates whether a program element is CLS-compliant.</summary>
    [AttributeUsage(AttributeTargets.All, Inherited = true)]
    public sealed class CLSCompliantAttribute : Attribute
    {
        /// <summary>Initializes a new instance of <see cref="CLSCompliantAttribute"/>.</summary>
        /// <param name="isCompliant">True if the attributed element is CLS-compliant.</param>
        public CLSCompliantAttribute(bool isCompliant) { }
    }
}

namespace System.Runtime
{
    /// <summary>Exports a managed method with a fixed native linker symbol name for NativeAOT.</summary>
    [AttributeUsage(AttributeTargets.Method, Inherited = false)]
    public sealed class RuntimeExportAttribute : Attribute
    {
        /// <summary>Native linker symbol name exported for the method.</summary>
        public string EntryPoint;

        /// <summary>Initializes a new instance of <see cref="RuntimeExportAttribute"/>.</summary>
        /// <param name="entry">The native symbol name to export.</param>
        public RuntimeExportAttribute(string entry)
        {
            EntryPoint = entry;
        }
    }
}

namespace System.Reflection
{
    /// <summary>Defines the default indexed member name of a type.</summary>
    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Struct | AttributeTargets.Interface)]
    public sealed class DefaultMemberAttribute : Attribute
    {
        /// <summary>Gets the name of the default member.</summary>
        public string MemberName { get; }

        /// <summary>Initializes a new instance of <see cref="DefaultMemberAttribute"/>.</summary>
        /// <param name="memberName">The name of the default member.</param>
        public DefaultMemberAttribute(string memberName)
        {
            MemberName = memberName;
        }
    }
}

namespace System.Runtime.InteropServices
{
    /// <summary>Specifies how primitive types marshal across native boundaries.</summary>
    public enum UnmanagedType
    {
        /// <summary>4-byte native Boolean value.</summary>
        Bool = 2,

        /// <summary>1-byte signed integer.</summary>
        I1 = 3,

        /// <summary>1-byte unsigned integer.</summary>
        U1 = 4,

        /// <summary>2-byte signed integer.</summary>
        I2 = 5,

        /// <summary>2-byte unsigned integer.</summary>
        U2 = 6,

        /// <summary>4-byte signed integer.</summary>
        I4 = 7,

        /// <summary>4-byte unsigned integer.</summary>
        U4 = 8,

        /// <summary>8-byte signed integer.</summary>
        I8 = 9,

        /// <summary>8-byte unsigned integer.</summary>
        U8 = 10,

        /// <summary>4-byte IEEE floating-point number.</summary>
        R4 = 11,

        /// <summary>8-byte IEEE floating-point number.</summary>
        R8 = 12
    }

    /// <summary>Controls the memory layout strategy of a struct or class.</summary>
    public enum LayoutKind
    {
        /// <summary>Fields are laid out sequentially in declaration order.</summary>
        Sequential = 0,

        /// <summary>Each field specifies an explicit byte offset.</summary>
        Explicit = 2,

        /// <summary>The runtime selects field layout automatically.</summary>
        Auto = 3
    }

    /// <summary>Specifies the native calling convention for imported functions.</summary>
    public enum CallingConvention
    {
        /// <summary>Platform default calling convention.</summary>
        Winapi = 1,

        /// <summary>Caller cleans the stack.</summary>
        Cdecl = 2,

        /// <summary>Callee cleans the stack.</summary>
        StdCall = 3,

        /// <summary>C++ member function calling convention.</summary>
        ThisCall = 4,

        /// <summary>Register-based fast calling convention.</summary>
        FastCall = 5
    }

    /// <summary>Specifies character encoding for native interop declarations.</summary>
    public enum CharSet
    {
        /// <summary>No character set override.</summary>
        None = 1,

        /// <summary>Single-byte ANSI encoding.</summary>
        Ansi = 2,

        /// <summary>UTF-16 Unicode encoding.</summary>
        Unicode = 3,

        /// <summary>Platform default character encoding.</summary>
        Auto = 4
    }

    /// <summary>Controls physical field layout and packing for unmanaged structures.</summary>
    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Struct, Inherited = false)]
    public sealed class StructLayoutAttribute : Attribute
    {
        /// <summary>Layout strategy applied to the type.</summary>
        public LayoutKind Value;

        /// <summary>Field alignment packing boundary in bytes.</summary>
        public int Pack;

        /// <summary>Minimum total size of the type in bytes.</summary>
        public int Size;

        /// <summary>Character encoding applied to string fields.</summary>
        public CharSet CharSet;

        /// <summary>Initializes a new instance of <see cref="StructLayoutAttribute"/>.</summary>
        /// <param name="layoutKind">The layout strategy to apply.</param>
        public StructLayoutAttribute(LayoutKind layoutKind)
        {
            Value = layoutKind;
        }
    }

    /// <summary>Specifies the exact byte offset of a field within an explicit-layout struct.</summary>
    [AttributeUsage(AttributeTargets.Field, Inherited = false)]
    public sealed class FieldOffsetAttribute : Attribute
    {
        /// <summary>Zero-based byte offset from the start of the enclosing structure.</summary>
        public int Value;

        /// <summary>Initializes a new instance of <see cref="FieldOffsetAttribute"/>.</summary>
        /// <param name="offset">The byte offset of the field.</param>
        public FieldOffsetAttribute(int offset)
        {
            Value = offset;
        }
    }

    /// <summary>Marks a static method as directly callable from unmanaged native code.</summary>
    [AttributeUsage(AttributeTargets.Method, Inherited = false)]
    public sealed class UnmanagedCallersOnlyAttribute : Attribute
    {
        /// <summary>Optional calling convention marker types.</summary>
        public Type[] CallConvs;

        /// <summary>Optional exported native symbol name.</summary>
        public string EntryPoint;

        /// <summary>Initializes a new instance of <see cref="UnmanagedCallersOnlyAttribute"/>.</summary>
        public UnmanagedCallersOnlyAttribute() { }
    }

    /// <summary>Declares an external native symbol imported from an object file or library.</summary>
    [AttributeUsage(AttributeTargets.Method, Inherited = false)]
    public sealed class DllImportAttribute : Attribute
    {
        /// <summary>Module or library identifier.</summary>
        public string Value;

        /// <summary>Native symbol name in the target module.</summary>
        public string EntryPoint;

        /// <summary>Calling convention of the native symbol.</summary>
        public CallingConvention CallingConvention;

        /// <summary>Character set used for string parameters.</summary>
        public CharSet CharSet;

        /// <summary>True to disable entry point name mangling.</summary>
        public bool ExactSpelling;

        /// <summary>True to capture platform error codes after invocation.</summary>
        public bool SetLastError;

        /// <summary>Initializes a new instance of <see cref="DllImportAttribute"/>.</summary>
        /// <param name="dllName">The module or library name.</param>
        public DllImportAttribute(string dllName)
        {
            Value = dllName;
        }
    }

    /// <summary>Suppresses managed-to-unmanaged GC state transition emission around a P/Invoke call in NativeAOT.</summary>
    [AttributeUsage(AttributeTargets.Method, Inherited = false)]
    public sealed class SuppressGCTransitionAttribute : Attribute
    {
        /// <summary>Initializes a new instance of <see cref="SuppressGCTransitionAttribute"/>.</summary>
        public SuppressGCTransitionAttribute() { }
    }

    /// <summary>Indicates that parameter data flows from callee to caller.</summary>
    [AttributeUsage(AttributeTargets.Parameter, Inherited = false)]
    public sealed class OutAttribute : Attribute
    {
        /// <summary>Initializes a new instance of <see cref="OutAttribute"/>.</summary>
        public OutAttribute() { }
    }

    /// <summary>Indicates that parameter data flows from caller to callee.</summary>
    [AttributeUsage(AttributeTargets.Parameter, Inherited = false)]
    public sealed class InAttribute : Attribute
    {
        /// <summary>Initializes a new instance of <see cref="InAttribute"/>.</summary>
        public InAttribute() { }
    }
}

namespace System.Runtime.CompilerServices
{
    /// <summary>Specifies assembly-wide runtime compatibility options emitted by Roslyn.</summary>
    [AttributeUsage(AttributeTargets.Assembly, Inherited = false, AllowMultiple = false)]
    public sealed class RuntimeCompatibilityAttribute : Attribute
    {
        /// <summary>Gets or sets whether non-Exception throws are wrapped.</summary>
        public bool WrapNonExceptionThrows { get; set; }

        /// <summary>Initializes a new instance of <see cref="RuntimeCompatibilityAttribute"/>.</summary>
        public RuntimeCompatibilityAttribute() { }
    }

    /// <summary>Marks a metadata element as generated by the compiler.</summary>
    [AttributeUsage(AttributeTargets.All, Inherited = true)]
    public sealed class CompilerGeneratedAttribute : Attribute
    {
        /// <summary>Initializes a new instance of <see cref="CompilerGeneratedAttribute"/>.</summary>
        public CompilerGeneratedAttribute() { }
    }

    /// <summary>Specifies the CLR metadata property name emitted for an indexer property.</summary>
    [AttributeUsage(AttributeTargets.Property, Inherited = true)]
    public sealed class IndexerNameAttribute : Attribute
    {
        /// <summary>Initializes a new instance of <see cref="IndexerNameAttribute"/>.</summary>
        /// <param name="indexerName">Metadata name emitted for the indexer property.</param>
        public IndexerNameAttribute(string indexerName)
        {
            _ = indexerName;
        }
    }

    /// <summary>Marks a generic type parameter or type as satisfying the unmanaged constraint.</summary>
    [AttributeUsage(AttributeTargets.All)]
    public sealed class IsUnmanagedAttribute : Attribute
    {
        /// <summary>Initializes a new instance of <see cref="IsUnmanagedAttribute"/>.</summary>
        public IsUnmanagedAttribute() { }
    }

    /// <summary>Marks a type or member recognized directly as a compiler or codegen intrinsic.</summary>
    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Struct | AttributeTargets.Method | AttributeTargets.Constructor | AttributeTargets.Field, Inherited = false)]
    public sealed class IntrinsicAttribute : Attribute
    {
        /// <summary>Initializes a new instance of <see cref="IntrinsicAttribute"/>.</summary>
        public IntrinsicAttribute() { }
    }

    /// <summary>Marker class used by modreq signatures for volatile fields.</summary>
    public static class IsVolatile { }

    /// <summary>Marks a struct as stack-only ref-like.</summary>
    [AttributeUsage(AttributeTargets.Struct)]
    public sealed class IsByRefLikeAttribute : Attribute
    {
        /// <summary>Initializes a new instance of <see cref="IsByRefLikeAttribute"/>.</summary>
        public IsByRefLikeAttribute() { }
    }

    /// <summary>Marks a ref or ref-struct parameter as scoped to the current method call.</summary>
    [AttributeUsage(AttributeTargets.Parameter)]
    public sealed class ScopedRefAttribute : Attribute
    {
        /// <summary>Initializes a new instance of <see cref="ScopedRefAttribute"/>.</summary>
        public ScopedRefAttribute() { }
    }

    /// <summary>Records the C# ref safety rule version emitted by the compiler on the module.</summary>
    [AttributeUsage(AttributeTargets.Module, AllowMultiple = false, Inherited = false)]
    public sealed class RefSafetyRulesAttribute : Attribute
    {
        /// <summary>Gets the ref safety ruleset version number.</summary>
        public int Version { get; }

        /// <summary>Initializes a new instance of <see cref="RefSafetyRulesAttribute"/>.</summary>
        /// <param name="version">The compiler ref safety rules version.</param>
        public RefSafetyRulesAttribute(int version) { Version = version; }
    }

    /// <summary>Suppresses zero-initialization of local stack variables in the attributed scope.</summary>
    [AttributeUsage(AttributeTargets.Module | AttributeTargets.Class | AttributeTargets.Struct | AttributeTargets.Interface | AttributeTargets.Constructor | AttributeTargets.Method | AttributeTargets.Property | AttributeTargets.Event, Inherited = false)]
    public sealed class SkipLocalsInitAttribute : Attribute
    {
        /// <summary>Initializes a new instance of <see cref="SkipLocalsInitAttribute"/>.</summary>
        public SkipLocalsInitAttribute() { }
    }

    /// <summary>Defines code generation and inlining hints for methods.</summary>
    [Flags]
    public enum MethodImplOptions
    {
        /// <summary>Method is implemented in unmanaged code.</summary>
        Unmanaged = 0x0004,

        /// <summary>Prevents the compiler from inlining the method.</summary>
        NoInlining = 0x0008,

        /// <summary>Disables compiler optimizations for the method.</summary>
        NoOptimization = 0x0040,

        /// <summary>Requests aggressive inlining where profitable.</summary>
        AggressiveInlining = 0x0100,

        /// <summary>Requests aggressive optimization for the method.</summary>
        AggressiveOptimization = 0x0200,

        /// <summary>Method is an internal runtime call.</summary>
        InternalCall = 0x1000
    }

    /// <summary>Applies <see cref="MethodImplOptions"/> flags to a method or constructor.</summary>
    [AttributeUsage(AttributeTargets.Method | AttributeTargets.Constructor, Inherited = false)]
    public sealed class MethodImplAttribute : Attribute
    {
        /// <summary>The requested method implementation options.</summary>
        public MethodImplOptions Value;

        /// <summary>Initializes a new instance of <see cref="MethodImplAttribute"/>.</summary>
        /// <param name="methodImplOptions">The code generation hint flags.</param>
        public MethodImplAttribute(MethodImplOptions methodImplOptions) { Value = methodImplOptions; }
    }

    /// <summary>Metadata attribute emitted by C# for fixed-size buffer fields inside unsafe structs.</summary>
    [AttributeUsage(AttributeTargets.Field, Inherited = false)]
    public sealed class FixedBufferAttribute : Attribute
    {
        /// <summary>Gets the unmanaged element type stored in the buffer.</summary>
        public Type ElementType { get; }

        /// <summary>Gets the number of elements in the fixed buffer.</summary>
        public int Length { get; }

        /// <summary>Initializes a new instance of <see cref="FixedBufferAttribute"/>.</summary>
        /// <param name="elementType">The element type of the buffer.</param>
        /// <param name="length">The fixed element count.</param>
        public FixedBufferAttribute(Type elementType, int length)
        {
            ElementType = elementType;
            Length = length;
        }
    }

    /// <summary>Marks a single-field struct as a fixed-length inline array.</summary>
    [AttributeUsage(AttributeTargets.Struct, Inherited = false)]
    public sealed class InlineArrayAttribute : Attribute
    {
        /// <summary>Gets the fixed element count of the inline array.</summary>
        public int Length { get; }

        /// <summary>Initializes a new instance of <see cref="InlineArrayAttribute"/>.</summary>
        /// <param name="length">The number of contiguous elements.</param>
        public InlineArrayAttribute(int length)
        {
            Length = length;
        }
    }

    /// <summary>Declares runtime capability constants checked by Roslyn during compilation.</summary>
    public static class RuntimeFeature
    {
        /// <summary>Signals support for unmanaged function pointer calling convention modifiers.</summary>
        public const string UnmanagedSignatureCallingConvention = nameof(UnmanagedSignatureCallingConvention);
    }

    /// <summary>Calling convention modifier representing the Cdecl convention on unmanaged function pointers.</summary>
    public class CallConvCdecl
    {
        /// <summary>Initializes a new instance of <see cref="CallConvCdecl"/>.</summary>
        public CallConvCdecl() { }
    }

    /// <summary>Calling convention modifier representing the Stdcall convention on unmanaged function pointers.</summary>
    public class CallConvStdcall
    {
        /// <summary>Initializes a new instance of <see cref="CallConvStdcall"/>.</summary>
        public CallConvStdcall() { }
    }

    /// <summary>Calling convention modifier suppressing GC state transition emission on unmanaged calls.</summary>
    public class CallConvSuppressGCTransition
    {
        /// <summary>Initializes a new instance of <see cref="CallConvSuppressGCTransition"/>.</summary>
        public CallConvSuppressGCTransition() { }
    }

    /// <summary>Provides low-level runtime layout helpers expected by the compiler.</summary>
    public static class RuntimeHelpers
    {
        /// <summary>Gets the byte offset from a <see cref="string"/> object reference to its first UTF-16 character.</summary>
        public static int OffsetToStringData => 12;

        /// <summary>Reports whether <typeparamref name="T"/> is or contains managed references, always false in Ring 0.</summary>
        /// <typeparam name="T">The type being inspected.</typeparam>
        /// <returns>Always false in the zero-GC kernel core library.</returns>
        [Intrinsic]
        public static bool IsReferenceOrContainsReferences<T>() => false;
    }

    /// <summary>Provides compiler-intrinsic raw pointer and reference reinterpretation primitives.</summary>
    public static unsafe class Unsafe
    {
        /// <summary>Reinterprets a raw unmanaged pointer as a managed reference to <typeparamref name="T"/>.</summary>
        /// <typeparam name="T">The target value type.</typeparam>
        /// <param name="source">The raw memory address.</param>
        /// <returns>A managed reference pointing to <paramref name="source"/>.</returns>
        [Intrinsic]
        public static extern ref T AsRef<T>(void* source);

        /// <summary>Obtains the raw memory address of a managed reference.</summary>
        /// <typeparam name="T">The referenced value type.</typeparam>
        /// <param name="value">The reference whose address is retrieved.</param>
        /// <returns>An unmanaged pointer to <paramref name="value"/>.</returns>
        [Intrinsic]
        public static extern void* AsPointer<T>(ref T value);

        /// <summary>Returns the unmanaged byte size of <typeparamref name="T"/>.</summary>
        /// <typeparam name="T">The type whose size is queried.</typeparam>
        /// <returns>The size of <typeparamref name="T"/> in bytes.</returns>
        [Intrinsic]
        public static extern int SizeOf<T>();

        /// <summary>Reinterprets a managed object reference as <typeparamref name="T"/> without runtime type checking.</summary>
        /// <typeparam name="T">Destination reference type.</typeparam>
        /// <param name="o">Source object reference.</param>
        /// <returns>The reinterpreted object reference.</returns>
        [Intrinsic]
        public static extern T As<T>(object o) where T : class;

        /// <summary>Reinterprets a managed reference from <typeparamref name="TFrom"/> to <typeparamref name="TTo"/>.</summary>
        /// <typeparam name="TFrom">Source element type.</typeparam>
        /// <typeparam name="TTo">Destination element type.</typeparam>
        /// <param name="source">Reference to reinterpret.</param>
        /// <returns>The reinterpreted managed reference.</returns>
        [Intrinsic]
        public static extern ref TTo As<TFrom, TTo>(ref TFrom source);
    }

    /// <summary>Tracks lazy one-time execution state of a NativeAOT static class constructor (.cctor).</summary>
    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
    public struct StaticClassConstructionContext
    {
        /// <summary>Native entry pointer of the static constructor, cleared to 0 once initialization finishes.</summary>
        public nint cctorMethodAddress;
    }

    /// <summary>Forwards a type reference from a facade assembly to its defining core assembly.</summary>
    [AttributeUsage(AttributeTargets.Assembly, AllowMultiple = true, Inherited = false)]
    public sealed class TypeForwardedToAttribute : Attribute
    {
        /// <summary>Gets the destination type in the target assembly.</summary>
        public Type Destination { get; }

        /// <summary>Initializes a new instance of <see cref="TypeForwardedToAttribute"/>.</summary>
        /// <param name="destination">The type to forward to its defining assembly.</param>
        public TypeForwardedToAttribute(Type destination)
        {
            Destination = destination;
        }
    }
}
