using System;
using System.Runtime;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace System
{
    /// <summary>Provides overlap-safe block copy and zeroing routines required by NativeAOT code generation.</summary>
    public static unsafe class Buffer
    {
        /// <summary>Copies <paramref name="len"/> bytes from <paramref name="src"/> to <paramref name="dest"/>, handling overlapping ranges safely.</summary>
        /// <param name="dest">First destination byte.</param>
        /// <param name="src">First source byte.</param>
        /// <param name="len">Number of bytes to copy.</param>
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

        /// <summary>Performs a bulk byte copy without GC write barriers in the zero-GC kernel.</summary>
        /// <param name="destination">First destination byte.</param>
        /// <param name="source">First source byte.</param>
        /// <param name="byteCount">Number of bytes to move.</param>
        internal static void BulkMoveWithWriteBarrier(ref byte destination, ref byte source, nuint byteCount)
        {
            Memmove(ref destination, ref source, byteCount);
        }

        /// <summary>Zeroes <paramref name="byteLength"/> contiguous bytes starting at <paramref name="b"/>.</summary>
        /// <param name="b">First byte to clear.</param>
        /// <param name="byteLength">Number of bytes to zero.</param>
        internal static void ZeroMemory(ref byte b, nuint byteLength)
        {
            byte* d = (byte*)Unsafe.AsPointer(ref b);
            for (nuint i = 0; i < byteLength; i++)
            {
                d[i] = 0;
            }
        }
    }

    /// <summary>Provides span memory primitives referenced directly by the NativeAOT compiler.</summary>
    internal static unsafe class SpanHelpers
    {
        /// <summary>Copies bytes between potentially overlapping span buffers.</summary>
        /// <param name="dest">First destination byte.</param>
        /// <param name="src">First source byte.</param>
        /// <param name="len">Number of bytes to copy.</param>
        internal static void Memmove(ref byte dest, ref byte src, nuint len)
        {
            Buffer.Memmove(ref dest, ref src, len);
        }

        /// <summary>Clears unmanaged memory without managed object references.</summary>
        /// <param name="b">First byte to clear.</param>
        /// <param name="byteLength">Number of bytes to clear.</param>
        internal static void ClearWithoutReferences(ref byte b, nuint byteLength)
        {
            byte* d = (byte*)Unsafe.AsPointer(ref b);
            for (nuint i = 0; i < byteLength; i++)
            {
                d[i] = 0;
            }
        }

        /// <summary>Clears pointer-sized slots in zero-GC storage.</summary>
        /// <param name="ip">First pointer-sized slot to clear.</param>
        /// <param name="pointerSizeLength">Number of pointer-sized slots to zero.</param>
        internal static void ClearWithReferences(ref nint ip, nuint pointerSizeLength)
        {
            nint* d = (nint*)Unsafe.AsPointer(ref ip);
            for (nuint i = 0; i < pointerSizeLength; i++)
            {
                d[i] = 0;
            }
        }

        /// <summary>Fills a contiguous byte range with a constant byte value.</summary>
        /// <param name="refData">First byte to fill.</param>
        /// <param name="numBytes">Number of bytes to fill.</param>
        /// <param name="value">Byte value written to each slot.</param>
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
    /// <summary>Minimal type-casting helper stubs required by the NativeAOT IL compiler metadata contract.</summary>
    internal static unsafe class TypeCast
    {
        /// <summary>Traps immediately on an unsupported polymorphic class cast in zero-GC code.</summary>
        /// <param name="targetType">Target method table pointer.</param>
        /// <param name="obj">Source object reference.</param>
        /// <returns>Does not return.</returns>
        internal static object CheckCastClass(Internal.Runtime.MethodTable* targetType, object obj)
        {
            Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowInvalidCastException();
            return null;
        }

        /// <summary>Traps immediately on an unsupported special class cast in zero-GC code.</summary>
        /// <param name="targetType">Target method table pointer.</param>
        /// <param name="obj">Source object reference.</param>
        /// <param name="throwIfNotFound">Indicates whether a failed cast would throw.</param>
        /// <returns>Does not return.</returns>
        internal static object CheckCastClassSpecial(Internal.Runtime.MethodTable* targetType, object obj, bool throwIfNotFound)
        {
            Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowInvalidCastException();
            return null;
        }

        /// <summary>Traps immediately on an unsupported general type cast in zero-GC code.</summary>
        /// <param name="targetType">Target method table pointer.</param>
        /// <param name="obj">Source object reference.</param>
        /// <returns>Does not return.</returns>
        internal static object CheckCastAny(Internal.Runtime.MethodTable* targetType, object obj)
        {
            Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowInvalidCastException();
            return null;
        }

        /// <summary>Traps immediately on an unsupported interface cast in zero-GC code.</summary>
        /// <param name="targetType">Target interface method table pointer.</param>
        /// <param name="obj">Source object reference.</param>
        /// <returns>Does not return.</returns>
        internal static object CheckCastInterface(Internal.Runtime.MethodTable* targetType, object obj)
        {
            Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowInvalidCastException();
            return null;
        }

        /// <summary>Traps immediately on an unsupported class instance check in zero-GC code.</summary>
        /// <param name="targetType">Target class method table pointer.</param>
        /// <param name="obj">Source object reference.</param>
        /// <returns>Does not return.</returns>
        internal static object IsInstanceOfClass(Internal.Runtime.MethodTable* targetType, object obj)
        {
            Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowInvalidCastException();
            return null;
        }

        /// <summary>Traps immediately on an unsupported general instance check in zero-GC code.</summary>
        /// <param name="targetType">Target method table pointer.</param>
        /// <param name="obj">Source object reference.</param>
        /// <returns>Does not return.</returns>
        internal static object IsInstanceOfAny(Internal.Runtime.MethodTable* targetType, object obj)
        {
            Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowInvalidCastException();
            return null;
        }

        /// <summary>Traps immediately on an unsupported interface instance check in zero-GC code.</summary>
        /// <param name="targetType">Target interface method table pointer.</param>
        /// <param name="obj">Source object reference.</param>
        /// <returns>Does not return.</returns>
        internal static object IsInstanceOfInterface(Internal.Runtime.MethodTable* targetType, object obj)
        {
            Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowInvalidCastException();
            return null;
        }

        /// <summary>Traps immediately on an unsupported reference array element store in zero-GC code.</summary>
        /// <param name="array">Target array instance.</param>
        /// <param name="index">Element index.</param>
        /// <param name="obj">Value to store.</param>
        internal static void StelemRef(Array array, nint index, object obj)
        {
            Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowInvalidCastException();
        }

        /// <summary>Traps immediately on an unsupported reference array element address lookup in zero-GC code.</summary>
        /// <param name="array">Target array instance.</param>
        /// <param name="index">Element index.</param>
        /// <param name="type">Expected element method table pointer.</param>
        /// <returns>Does not return.</returns>
        internal static ref object LdelemaRef(Array array, nint index, Internal.Runtime.MethodTable* type)
        {
            Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowInvalidCastException();
            while (true) { }
        }
    }
}

namespace Internal.Runtime
{
    /// <summary>Minimal NativeAOT runtime method table header structure.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct MethodTable
    {
        /// <summary>Encoded type attribute and layout flags.</summary>
        internal uint Flags;

        /// <summary>Base allocation size of an instance in bytes.</summary>
        internal uint BaseSize;

        /// <summary>Encoded related type or component size field.</summary>
        internal ushort RelatedType;

        /// <summary>Number of virtual dispatch slots.</summary>
        internal ushort NumVtableSlots;

        /// <summary>Number of implemented interface map entries.</summary>
        internal ushort NumInterfaces;

        /// <summary>Stable runtime type hash code.</summary>
        internal uint HashCode;
    }
}

namespace Internal.Runtime.CompilerHelpers
{
    /// <summary>Provides startup helper hooks recognized by the NativeAOT compiler.</summary>
    internal static class StartupCodeHelpers
    {
        /// <summary>No-op module initializer hook because Ring-0 initialization is driven explicitly from EfiMain.</summary>
        internal static void RunModuleInitializers() { }
    }

    /// <summary>Provides deterministic fail-fast trap stubs for compiler-emitted exception throw helpers.</summary>
    internal static unsafe class ThrowHelpers
    {
        /// <summary>Triggers a deterministic null-guard hardware page fault when an unrecoverable throw helper executes.</summary>
        private static void HaltForever()
        {
            byte* p = null;
            *p = 0;
            while (true) { }
        }

        /// <summary>Halts execution on a null reference violation.</summary>
        internal static void ThrowNullReferenceException() => HaltForever();

        /// <summary>Halts execution on a bounds violation.</summary>
        internal static void ThrowIndexOutOfRangeException() => HaltForever();

        /// <summary>Halts execution on an invalid cast.</summary>
        internal static void ThrowInvalidCastException() => HaltForever();

        /// <summary>Halts execution on a checked arithmetic overflow.</summary>
        internal static void ThrowOverflowException() => HaltForever();

        /// <summary>Halts execution on integer division by zero.</summary>
        internal static void ThrowDivideByZeroException() => HaltForever();

        /// <summary>Halts execution on an array element type mismatch.</summary>
        internal static void ThrowArrayTypeMismatchException() => HaltForever();
    }
}

namespace Basalt.ZeroCore
{
    /// <summary>Exports minimal runtime helper symbols referenced by NativeAOT-generated native code.</summary>
    internal static unsafe class RuntimeExports
    {
        /// <summary>No-op reverse P/Invoke transition entry stub.</summary>
        /// <param name="frame">Transition frame pointer.</param>
        [RuntimeExport("RhpReversePInvoke")]
        internal static void RhpReversePInvoke(void* frame) { }

        /// <summary>No-op reverse P/Invoke transition exit stub.</summary>
        /// <param name="frame">Transition frame pointer.</param>
        [RuntimeExport("RhpReversePInvokeReturn")]
        internal static void RhpReversePInvokeReturn(void* frame) { }

        /// <summary>No-op P/Invoke transition entry stub.</summary>
        /// <param name="frame">Transition frame pointer.</param>
        [RuntimeExport("RhpPInvoke")]
        internal static void RhpPInvoke(void* frame) { }

        /// <summary>No-op P/Invoke transition exit stub.</summary>
        /// <param name="frame">Transition frame pointer.</param>
        [RuntimeExport("RhpPInvokeReturn")]
        internal static void RhpPInvokeReturn(void* frame) { }

        /// <summary>No-op GC poll stub in the allocation-free Ring-0 kernel.</summary>
        [RuntimeExport("RhpGcPoll")]
        internal static void RhpGcPoll() { }

        /// <summary>Traps immediately if NativeAOT fallback fail-fast is triggered.</summary>
        [RuntimeExport("RhpFallbackFailFast")]
        internal static void RhpFallbackFailFast()
        {
            Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowInvalidCastException();
        }
    }
}
