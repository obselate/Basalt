namespace System
{
    /// <summary>Root base class of all managed and value types in the minimal Ring-0 core library.</summary>
    public class Object
    {
        /// <summary>Runtime MethodTable header pointer stored at offset 0 of every NativeAOT heap object.</summary>
        internal unsafe Internal.Runtime.MethodTable* m_pEEType;

        /// <summary>Initializes a new instance of the <see cref="Object"/> class.</summary>
        public Object() { }

        /// <summary>Returns the runtime MethodTable pointer stored in this object's header slot.</summary>
        /// <returns>Pointer to the object's MethodTable header.</returns>
        internal unsafe Internal.Runtime.MethodTable* GetMethodTable() => m_pEEType;

        /// <summary>Initializes the runtime MethodTable pointer in this object's header slot.</summary>
        /// <param name="mt">Target MethodTable pointer.</param>
        internal unsafe void SetMethodTable(Internal.Runtime.MethodTable* mt) => m_pEEType = mt;

        /// <summary>Determines whether the specified object reference equals this instance.</summary>
        /// <param name="obj">Object to compare against.</param>
        /// <returns>True when both references point to the same object.</returns>
        public virtual bool Equals(object obj) => this == obj;

        /// <summary>Returns a deterministic hash code for this instance.</summary>
        /// <returns>Default zero hash code unless overridden by a derived type.</returns>
        public virtual int GetHashCode() => 0;

        /// <summary>Returns a string representation of this instance.</summary>
        /// <returns>Empty string unless overridden by a derived type.</returns>
        public virtual string ToString() => "";
    }

    /// <summary>Base class for all value types in the minimal Ring-0 core library.</summary>
    public abstract class ValueType : Object
    {
        /// <summary>Initializes a new instance of the <see cref="ValueType"/> class.</summary>
        protected ValueType() { }
    }

    /// <summary>Base class for all enumeration types.</summary>
    public abstract class Enum : ValueType
    {
        /// <summary>Initializes a new instance of the <see cref="Enum"/> class.</summary>
        protected Enum() { }
    }

    /// <summary>Represents a method return type with no value.</summary>
    public struct Void { }

    /// <summary>Represents a Boolean value.</summary>
    public struct Boolean { }

    /// <summary>Represents a UTF-16 code unit.</summary>
    public struct Char { }

    /// <summary>Represents an 8-bit signed integer.</summary>
    public struct SByte { }

    /// <summary>Represents an 8-bit unsigned integer.</summary>
    public struct Byte { }

    /// <summary>Represents a 16-bit signed integer.</summary>
    public struct Int16 { }

    /// <summary>Represents a 16-bit unsigned integer.</summary>
    public struct UInt16 { }

    /// <summary>Represents a 32-bit signed integer.</summary>
    public struct Int32 { }

    /// <summary>Represents a 32-bit unsigned integer.</summary>
    public struct UInt32 { }

    /// <summary>Represents a 64-bit signed integer.</summary>
    public struct Int64 { }

    /// <summary>Represents a 64-bit unsigned integer.</summary>
    public struct UInt64 { }

    /// <summary>Represents a single-precision floating-point number.</summary>
    public struct Single { }

    /// <summary>Represents a double-precision floating-point number.</summary>
    public struct Double { }

    /// <summary>Represents a platform-sized signed pointer or handle.</summary>
    public struct IntPtr
    {
        /// <summary>Stores the raw pointer value.</summary>
        private unsafe void* _value;

        /// <summary>Initializes a new instance of <see cref="IntPtr"/> from an unmanaged pointer.</summary>
        /// <param name="value">The raw pointer address.</param>
        public unsafe IntPtr(void* value) { _value = value; }

        /// <summary>Initializes a new instance of <see cref="IntPtr"/> from a 64-bit signed integer.</summary>
        /// <param name="value">The signed integer address.</param>
        public unsafe IntPtr(long value) { _value = (void*)value; }

        /// <summary>Converts this instance to an unmanaged pointer.</summary>
        /// <returns>The underlying raw pointer value.</returns>
        public unsafe void* ToPointer() => _value;
    }

    /// <summary>Represents a platform-sized unsigned pointer or handle.</summary>
    public struct UIntPtr
    {
        /// <summary>Stores the raw unsigned pointer value.</summary>
        private unsafe void* _value;

        /// <summary>Initializes a new instance of <see cref="UIntPtr"/> from an unmanaged pointer.</summary>
        /// <param name="value">The raw pointer address.</param>
        public unsafe UIntPtr(void* value) { _value = value; }

        /// <summary>Initializes a new instance of <see cref="UIntPtr"/> from a 64-bit unsigned integer.</summary>
        /// <param name="value">The unsigned integer address.</param>
        public unsafe UIntPtr(ulong value) { _value = (void*)value; }

        /// <summary>Converts this instance to an unmanaged pointer.</summary>
        /// <returns>The underlying raw pointer value.</returns>
        public unsafe void* ToPointer() => _value;
    }

    /// <summary>Internal layout overlay exposing the 32-bit length header of a NativeAOT single-dimensional array.</summary>
    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
    internal sealed class RawArrayData
    {
        /// <summary>Number of elements stored in the array.</summary>
        internal uint Length;

        /// <summary>Alignment padding preceding the first array element on x64.</summary>
        internal uint Padding;

        /// <summary>First byte of the contiguous array element storage.</summary>
        internal byte Data;

        /// <summary>Prevents direct instantiation of the layout overlay.</summary>
        private RawArrayData() { }
    }

    /// <summary>Base class for compiler-synthesized array types.</summary>
    public abstract class Array : Object
    {
        /// <summary>Initializes a new instance of the <see cref="Array"/> class.</summary>
        protected Array() { }

        /// <summary>Gets the total number of elements in the single-dimensional array.</summary>
        public int Length => (int)System.Runtime.CompilerServices.Unsafe.As<RawArrayData>(this).Length;

        /// <summary>Gets the total number of elements in the single-dimensional array as a 64-bit integer.</summary>
        public long LongLength => (long)Length;
    }

    /// <summary>Compiler-referenced generic single-dimensional array helper type required by NativeAOT SZArray lowering.</summary>
    /// <typeparam name="T">Element type of the single-dimensional array.</typeparam>
    internal sealed class Array<T> : Array
    {
        /// <summary>Prevents direct instantiation of the array helper class.</summary>
        private Array() { }
    }

    /// <summary>Represents an immutable sequence of UTF-16 code units stored as a frozen NativeAOT literal.</summary>
    public sealed class String : Object
    {
        /// <summary>Number of UTF-16 code units in the string layout header.</summary>
        private readonly int _stringLength;

        /// <summary>First UTF-16 code unit in the string payload.</summary>
        private readonly char _firstChar;

        /// <summary>Initializes a string layout placeholder instance.</summary>
        /// <param name="length">The UTF-16 character length.</param>
        /// <param name="firstChar">The first UTF-16 code unit.</param>
        private String(int length, char firstChar)
        {
            _stringLength = length;
            _firstChar = firstChar;
        }

        /// <summary>Gets the number of UTF-16 code units directly from the NativeAOT string header preceding the pinned first character.</summary>
        public unsafe int Length
        {
            get
            {
                fixed (char* ptr = this)
                {
                    return *(int*)((byte*)ptr - 4);
                }
            }
        }

        /// <summary>Gets the first UTF-16 code unit stored in the string header.</summary>
        public char FirstChar => _firstChar;

        /// <summary>Gets the UTF-16 code unit at zero-based <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based character index.</param>
        /// <returns>The UTF-16 character at <paramref name="index"/>.</returns>
        [System.Runtime.CompilerServices.IndexerName("Chars")]
        public unsafe char this[int index]
        {
            get
            {
                if ((uint)index >= (uint)Length)
                {
                    Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowIndexOutOfRangeException();
                }
                fixed (char* ptr = this)
                {
                    return ptr[index];
                }
            }
        }
    }

    /// <summary>Base class for delegate types.</summary>
    public abstract class Delegate : Object
    {
        /// <summary>Initializes a new instance of the <see cref="Delegate"/> class.</summary>
        protected Delegate() { }
    }

    /// <summary>Base class for multicast delegate types.</summary>
    public abstract class MulticastDelegate : Delegate
    {
        /// <summary>Initializes a new instance of the <see cref="MulticastDelegate"/> class.</summary>
        protected MulticastDelegate() { }
    }

    /// <summary>Represents a metadata type reference used by attribute signatures.</summary>
    public abstract class Type : Object
    {
        /// <summary>Initializes a new instance of the <see cref="Type"/> class.</summary>
        protected Type() { }
    }

    /// <summary>Concrete runtime type placeholder required by RyuJIT builtin class lookups.</summary>
    internal sealed class RuntimeType : Type
    {
        /// <summary>Initializes a new instance of the <see cref="RuntimeType"/> class.</summary>
        private RuntimeType() { }
    }

    /// <summary>Minimal placeholder base class required by compiler metadata resolution.</summary>
    public class Exception : Object
    {
        /// <summary>Initializes a new instance of the <see cref="Exception"/> class.</summary>
        public Exception() { }
    }

    /// <summary>Represents a runtime type metadata token.</summary>
    public struct RuntimeTypeHandle { }

    /// <summary>Represents a runtime method metadata token.</summary>
    public struct RuntimeMethodHandle { }

    /// <summary>Represents a runtime field metadata token.</summary>
    public struct RuntimeFieldHandle { }

    /// <summary>Represents a typed managed reference placeholder required by the C# compiler.</summary>
    public struct TypedReference { }

    /// <summary>Defines a contract for releasing unmanaged resources.</summary>
    public interface IDisposable
    {
        /// <summary>Releases resources owned by the implementing type.</summary>
        void Dispose();
    }

    /// <summary>Defines a generalized method that a value type or class implements to create a type-specific equality comparison.</summary>
    /// <typeparam name="T">The type of objects to compare.</typeparam>
    public interface IEquatable<T>
    {
        /// <summary>Indicates whether the current object is equal to another object of the same type.</summary>
        /// <param name="other">An object to compare with this object.</param>
        /// <returns>True when the current object equals <paramref name="other"/>.</returns>
        bool Equals(T other);
    }
}
