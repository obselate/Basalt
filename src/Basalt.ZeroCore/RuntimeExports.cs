using System;
using System.Runtime;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace System
{
    public static unsafe class Buffer
    {
        internal static void Memmove(ref byte dest, ref byte src, nuint len)
        {
            byte* d = (byte*)Unsafe.AsPointer(ref dest);
            byte* s = (byte*)Unsafe.AsPointer(ref src);
            if (d > s && d < s + len)
            {
                for (nuint i = len; i > 0; i--)
                {
                    d[i - 1] = s[i - 1];
                }
                return;
            }
            for (nuint i = 0; i < len; i++)
            {
                d[i] = s[i];
            }
        }

        internal static void BulkMoveWithWriteBarrier(ref byte destination, ref byte source, nuint byteCount)
        {
            Memmove(ref destination, ref source, byteCount);
        }

        internal static void ZeroMemory(ref byte b, nuint byteLength)
        {
            byte* d = (byte*)Unsafe.AsPointer(ref b);
            for (nuint i = 0; i < byteLength; i++)
            {
                d[i] = 0;
            }
        }
    }

    internal static unsafe class SpanHelpers
    {
        internal static void Memmove(ref byte dest, ref byte src, nuint len)
        {
            Buffer.Memmove(ref dest, ref src, len);
        }

        internal static void ClearWithoutReferences(ref byte b, nuint byteLength)
        {
            byte* d = (byte*)Unsafe.AsPointer(ref b);
            for (nuint i = 0; i < byteLength; i++)
            {
                d[i] = 0;
            }
        }

        internal static void ClearWithReferences(ref nint ip, nuint pointerSizeLength)
        {
            nint* d = (nint*)Unsafe.AsPointer(ref ip);
            for (nuint i = 0; i < pointerSizeLength; i++)
            {
                d[i] = 0;
            }
        }

        internal static void Fill(ref byte refData, nuint numBytes, byte value)
        {
            byte* d = (byte*)Unsafe.AsPointer(ref refData);
            for (nuint i = 0; i < numBytes; i++)
            {
                d[i] = value;
            }
        }
    }
}

namespace System.Runtime
{
    internal static unsafe class TypeCast
    {
        internal static object CheckCastClass(Internal.Runtime.MethodTable* targetType, object obj) => obj;
        internal static object CheckCastClassSpecial(Internal.Runtime.MethodTable* targetType, object obj, bool throwIfNotFound) => obj;
        internal static object CheckCastAny(Internal.Runtime.MethodTable* targetType, object obj) => obj;
        internal static object CheckCastInterface(Internal.Runtime.MethodTable* targetType, object obj) => obj;
        internal static object IsInstanceOfClass(Internal.Runtime.MethodTable* targetType, object obj) => null;
        internal static object IsInstanceOfAny(Internal.Runtime.MethodTable* targetType, object obj) => null;
        internal static object IsInstanceOfInterface(Internal.Runtime.MethodTable* targetType, object obj) => null;
        internal static void StelemRef(Array array, nint index, object obj) { }
        internal static ref object LdelemaRef(Array array, nint index, Internal.Runtime.MethodTable* type)
        {
            while (true) { }
        }
    }
}

namespace Internal.Runtime
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct MethodTable
    {
        internal uint Flags;
        internal uint BaseSize;
        internal ushort RelatedType;
        internal ushort NumVtableSlots;
        internal ushort NumInterfaces;
        internal uint HashCode;
    }
}

namespace Internal.Runtime.CompilerHelpers
{
    internal static class StartupCodeHelpers
    {
        internal static void RunModuleInitializers() { }
    }

    internal static class ThrowHelpers
    {
        private static void HaltForever()
        {
            while (true) { }
        }

        internal static void ThrowNullReferenceException() => HaltForever();
        internal static void ThrowIndexOutOfRangeException() => HaltForever();
        internal static void ThrowInvalidCastException() => HaltForever();
        internal static void ThrowOverflowException() => HaltForever();
        internal static void ThrowDivideByZeroException() => HaltForever();
        internal static void ThrowArrayTypeMismatchException() => HaltForever();
    }
}

namespace Basalt.ZeroCore
{
    internal static unsafe class RuntimeExports
    {
        [RuntimeExport("RhpReversePInvoke")]
        internal static void RhpReversePInvoke(void* frame) { }

        [RuntimeExport("RhpReversePInvokeReturn")]
        internal static void RhpReversePInvokeReturn(void* frame) { }

        [RuntimeExport("RhpPInvoke")]
        internal static void RhpPInvoke(void* frame) { }

        [RuntimeExport("RhpPInvokeReturn")]
        internal static void RhpPInvokeReturn(void* frame) { }

        [RuntimeExport("RhpGcPoll")]
        internal static void RhpGcPoll() { }

        [RuntimeExport("RhpFallbackFailFast")]
        internal static void RhpFallbackFailFast()
        {
            while (true) { }
        }
    }
}
