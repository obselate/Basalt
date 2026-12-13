namespace System
{
    public class Object
    {
        public Object() { }
        ~Object() { }
    }

    public abstract class ValueType : Object { }

    public abstract class Enum : ValueType { }

    public struct Void { }

    public struct Boolean { }
    public struct Char { }
    public struct SByte { }
    public struct Byte { }
    public struct Int16 { }
    public struct UInt16 { }
    public struct Int32 { }
    public struct UInt32 { }
    public struct Int64 { }
    public struct UInt64 { }
    public struct Single { }
    public struct Double { }

    public struct IntPtr
    {
        private unsafe void* _value;
        public unsafe IntPtr(void* value) { _value = value; }
        public unsafe IntPtr(long value) { _value = (void*)value; }
        public unsafe void* ToPointer() => _value;
    }

    public struct UIntPtr
    {
        private unsafe void* _value;
        public unsafe UIntPtr(void* value) { _value = value; }
        public unsafe UIntPtr(ulong value) { _value = (void*)value; }
        public unsafe void* ToPointer() => _value;
    }

    public abstract class Array : Object { }

    public sealed class String : Object
    {
        private readonly int _stringLength;
        private readonly char _firstChar;

        private String(int length, char firstChar)
        {
            _stringLength = length;
            _firstChar = firstChar;
        }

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

        public char FirstChar => _firstChar;
    }

    public abstract class Delegate : Object { }

    public abstract class MulticastDelegate : Delegate { }

    public abstract class Type : Object { }

    public class Exception : Object { }

    public struct RuntimeTypeHandle { }
    public struct RuntimeMethodHandle { }
    public struct RuntimeFieldHandle { }
    public struct TypedReference { }

    public interface IDisposable
    {
        void Dispose();
    }
}
