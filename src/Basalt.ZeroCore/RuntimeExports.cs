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
            if (len == 0 || d == s)
            {
                return;
            }
            if (d > s && d < s + len)
            {
                nuint rem = len;
                if (rem >= 8 && ((((nuint)d) ^ ((nuint)s)) & (nuint)7) == 0)
                {
                    while (rem > 0 && (((nuint)(d + rem)) & (nuint)7) != 0)
                    {
                        rem--;
                        d[rem] = s[rem];
                    }
                    while (rem >= 32)
                    {
                        rem -= 32;
                        ulong* dw = (ulong*)(d + rem);
                        ulong* sw = (ulong*)(s + rem);
                        dw[3] = sw[3];
                        dw[2] = sw[2];
                        dw[1] = sw[1];
                        dw[0] = sw[0];
                    }
                    while (rem >= 8)
                    {
                        rem -= 8;
                        *(ulong*)(d + rem) = *(ulong*)(s + rem);
                    }
                }
                while (rem > 0)
                {
                    rem--;
                    d[rem] = s[rem];
                }
                return;
            }
            nuint i = 0;
            if (len >= 8 && ((((nuint)d) ^ ((nuint)s)) & (nuint)7) == 0)
            {
                while (i < len && (((nuint)(d + i)) & (nuint)7) != 0)
                {
                    d[i] = s[i];
                    i++;
                }
                while (len - i >= 32)
                {
                    ulong* dw = (ulong*)(d + i);
                    ulong* sw = (ulong*)(s + i);
                    dw[0] = sw[0];
                    dw[1] = sw[1];
                    dw[2] = sw[2];
                    dw[3] = sw[3];
                    i += 32;
                }
                while (len - i >= 8)
                {
                    *(ulong*)(d + i) = *(ulong*)(s + i);
                    i += 8;
                }
            }
            while (i < len)
            {
                d[i] = s[i];
                i++;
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
            nuint i = 0;
            if (byteLength >= 8)
            {
                while (i < byteLength && (((nuint)(d + i)) & (nuint)7) != 0)
                {
                    d[i] = 0;
                    i++;
                }
                while (byteLength - i >= 32)
                {
                    ulong* dw = (ulong*)(d + i);
                    dw[0] = 0UL;
                    dw[1] = 0UL;
                    dw[2] = 0UL;
                    dw[3] = 0UL;
                    i += 32;
                }
                while (byteLength - i >= 8)
                {
                    *(ulong*)(d + i) = 0UL;
                    i += 8;
                }
            }
            while (i < byteLength)
            {
                d[i] = 0;
                i++;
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
            nuint i = 0;
            if (byteLength >= 8)
            {
                while (i < byteLength && (((nuint)(d + i)) & (nuint)7) != 0)
                {
                    d[i] = 0;
                    i++;
                }
                while (byteLength - i >= 32)
                {
                    ulong* dw = (ulong*)(d + i);
                    dw[0] = 0UL;
                    dw[1] = 0UL;
                    dw[2] = 0UL;
                    dw[3] = 0UL;
                    i += 32;
                }
                while (byteLength - i >= 8)
                {
                    *(ulong*)(d + i) = 0UL;
                    i += 8;
                }
            }
            while (i < byteLength)
            {
                d[i] = 0;
                i++;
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
            nuint i = 0;
            if (numBytes >= 8)
            {
                ulong word = (ulong)value * 0x0101_0101_0101_0101UL;
                while (i < numBytes && (((nuint)(d + i)) & (nuint)7) != 0)
                {
                    d[i] = value;
                    i++;
                }
                while (numBytes - i >= 32)
                {
                    ulong* dw = (ulong*)(d + i);
                    dw[0] = word;
                    dw[1] = word;
                    dw[2] = word;
                    dw[3] = word;
                    i += 32;
                }
                while (numBytes - i >= 8)
                {
                    *(ulong*)(d + i) = word;
                    i += 8;
                }
            }
            while (i < numBytes)
            {
                d[i] = value;
                i++;
            }
        }
    }
}

namespace Internal.Runtime
{
    /// <summary>Exact 24-byte NativeAOT x64 runtime MethodTable header structure.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public unsafe struct MethodTable
    {
        /// <summary>Flag indicating low 16 bits hold the variable-size element ComponentSize.</summary>
        public const uint HasComponentSizeFlag = 0x8000_0000u;

        /// <summary>Bitmask isolating the EEType kind (0 = Canonical, 0x10000 = FunctionPointer, 0x20000 = Parameterized, 0x30000 = GenericTypeDef).</summary>
        public const uint EETypeKindMask = 0x0003_0000u;

        /// <summary>Flag indicating a DispatchMap relative pointer follows WritableData after the interface map.</summary>
        public const uint HasDispatchMapFlag = 0x0004_0000u;

        /// <summary>Flag indicating a Finalizer relative pointer is present in the optional field list.</summary>
        public const uint HasFinalizerFlag = 0x0010_0000u;

        /// <summary>Flag indicating a SealedVirtualSlots relative pointer is present in the optional field list.</summary>
        public const uint HasSealedVTableEntriesFlag = 0x0040_0000u;

        /// <summary>Encoded type attribute, kind, optional-field, and ComponentSize flags.</summary>
        public uint Flags;

        /// <summary>Base allocation size of an instance in bytes.</summary>
        public uint BaseSize;

        /// <summary>Pointer to the base class MethodTable for canonical classes, or element MethodTable for parameterized arrays.</summary>
        public MethodTable* RelatedType;

        /// <summary>Number of virtual dispatch slots immediately following this 24-byte header.</summary>
        public ushort NumVtableSlots;

        /// <summary>Number of implemented interface MethodTable pointers following the vtable.</summary>
        public ushort NumInterfaces;

        /// <summary>Stable runtime type hash code.</summary>
        public uint HashCode;

        /// <summary>Gets the element byte size for variable-size types (arrays and strings), or 0 for fixed-size types.</summary>
        public ushort ComponentSize => (Flags & HasComponentSizeFlag) != 0u ? (ushort)(Flags & 0xFFFFu) : (ushort)0;

        /// <summary>Gets whether this MethodTable represents a canonical class, struct, or interface rather than a parameterized type.</summary>
        public bool IsCanonical => (Flags & EETypeKindMask) == 0u;

        /// <summary>Gets whether this MethodTable has a DispatchMap optional field.</summary>
        public bool HasDispatchMap => (Flags & HasDispatchMapFlag) != 0u;

        /// <summary>Gets whether this MethodTable has a Finalizer optional field.</summary>
        public bool HasFinalizer => (Flags & HasFinalizerFlag) != 0u;

        /// <summary>Gets whether this MethodTable has sealed virtual slot entries.</summary>
        public bool HasSealedVTableEntries => (Flags & HasSealedVTableEntriesFlag) != 0u;

        /// <summary>Gets whether this MethodTable describes a value type.</summary>
        public bool IsValueType => ((Flags >> 26) & 0x1Fu) < 0x14u;

        /// <summary>Gets whether this MethodTable describes a single-dimensional or multi-dimensional array.</summary>
        public bool IsArray => (((Flags >> 26) & 0x1Fu) == 0x17u) || (((Flags >> 26) & 0x1Fu) == 0x18u);

        /// <summary>Gets the exact unboxed payload byte size of a value type excluding header and alignment padding.</summary>
        public uint ValueTypeSize => BaseSize > 16u ? BaseSize - 16u - ((Flags & 0xE0u) >> 5) : 0u;
    }

    /// <summary>8-byte header of a NativeAOT interface dispatch map immediately followed by packed 6-byte entries.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct DispatchMap
    {
        /// <summary>Count of standard instance interface dispatch entries.</summary>
        public ushort StandardEntryCount;

        /// <summary>Count of default interface method entries.</summary>
        public ushort DefaultEntryCount;

        /// <summary>Count of standard static interface dispatch entries.</summary>
        public ushort StandardStaticEntryCount;

        /// <summary>Count of default static interface method entries.</summary>
        public ushort DefaultStaticEntryCount;
    }

    /// <summary>Packed 6-byte entry mapping one interface slot to an implementation vtable or sealed-vtable slot.</summary>
    [StructLayout(LayoutKind.Sequential, Pack = 2)]
    public struct DispatchMapEntry
    {
        /// <summary>Zero-based index into the implementing type's InterfaceMap.</summary>
        public ushort InterfaceIndex;

        /// <summary>Zero-based method slot index on the interface type.</summary>
        public ushort InterfaceMethodSlot;

        /// <summary>Target vtable slot index (below NumVtableSlots) or sealed vtable slot index (at or above NumVtableSlots).</summary>
        public ushort ImplMethodSlot;
    }
}

namespace System.Runtime
{
    /// <summary>Provides allocation-free runtime type checking, safe casting, and reference array store helpers for NativeAOT.</summary>
    public static unsafe class TypeCast
    {
        /// <summary>Extracts the runtime <see cref="Internal.Runtime.MethodTable"/> pointer from a non-null managed object.</summary>
        /// <param name="obj">Non-null managed object reference.</param>
        /// <returns>Pointer to the object's MethodTable header.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static Internal.Runtime.MethodTable* GetObjectMethodTable(object obj)
        {
            object local = obj;
            byte* raw = *(byte**)Unsafe.AsPointer(ref local);
            return *(Internal.Runtime.MethodTable**)raw;
        }

        /// <summary>Tests whether <paramref name="obj"/> is an instance of class <paramref name="targetType"/> by walking the base chain.</summary>
        /// <param name="targetType">Target class MethodTable pointer.</param>
        /// <param name="obj">Candidate object reference (may be null).</param>
        /// <returns><paramref name="obj"/> when assignable, or null otherwise.</returns>
        public static object IsInstanceOfClass(Internal.Runtime.MethodTable* targetType, object obj)
        {
            if (obj == null || targetType == null)
            {
                return null;
            }
            Internal.Runtime.MethodTable* cur = GetObjectMethodTable(obj);
            if (cur == targetType)
            {
                return obj;
            }
            if (!cur->IsCanonical)
            {
                return null;
            }
            cur = cur->RelatedType;
            while (cur != null)
            {
                if (cur == targetType)
                {
                    return obj;
                }
                if (!cur->IsCanonical)
                {
                    break;
                }
                cur = cur->RelatedType;
            }
            return null;
        }

        /// <summary>Tests whether <paramref name="obj"/> implements interface <paramref name="targetType"/>.</summary>
        /// <param name="targetType">Target interface MethodTable pointer.</param>
        /// <param name="obj">Candidate object reference (may be null).</param>
        /// <returns><paramref name="obj"/> when the object implements <paramref name="targetType"/>, or null otherwise.</returns>
        public static object IsInstanceOfInterface(Internal.Runtime.MethodTable* targetType, object obj)
        {
            if (obj == null || targetType == null)
            {
                return null;
            }
            Internal.Runtime.MethodTable* mt = GetObjectMethodTable(obj);
            Internal.Runtime.MethodTable** ifaces = (Internal.Runtime.MethodTable**)((byte*)mt + 24 + ((nuint)mt->NumVtableSlots * 8));
            int count = mt->NumInterfaces;
            for (int i = 0; i < count; i++)
            {
                if (ifaces[i] == targetType)
                {
                    return obj;
                }
            }
            return null;
        }

        /// <summary>Determines whether runtime type <paramref name="srcMt"/> is assignable to <paramref name="dstMt"/>.</summary>
        /// <param name="srcMt">Concrete source object MethodTable pointer.</param>
        /// <param name="dstMt">Target class, interface, or array MethodTable pointer.</param>
        /// <returns>True when <paramref name="srcMt"/> is assignable to <paramref name="dstMt"/>.</returns>
        private static bool AreTypesAssignable(Internal.Runtime.MethodTable* srcMt, Internal.Runtime.MethodTable* dstMt)
        {
            if (srcMt == null || dstMt == null)
            {
                return false;
            }
            if (srcMt == dstMt)
            {
                return true;
            }
            if (srcMt->IsArray && dstMt->IsArray)
            {
                Internal.Runtime.MethodTable* srcElem = srcMt->RelatedType;
                Internal.Runtime.MethodTable* dstElem = dstMt->RelatedType;
                if (srcElem != null && dstElem != null && !srcElem->IsValueType && !dstElem->IsValueType)
                {
                    return AreTypesAssignable(srcElem, dstElem);
                }
                return false;
            }
            if (srcMt->IsCanonical)
            {
                Internal.Runtime.MethodTable* cur = srcMt->RelatedType;
                while (cur != null)
                {
                    if (cur == dstMt)
                    {
                        return true;
                    }
                    if (!cur->IsCanonical)
                    {
                        break;
                    }
                    cur = cur->RelatedType;
                }
            }
            Internal.Runtime.MethodTable** ifaces = (Internal.Runtime.MethodTable**)((byte*)srcMt + 24 + ((nuint)srcMt->NumVtableSlots * 8));
            int count = srcMt->NumInterfaces;
            for (int i = 0; i < count; i++)
            {
                if (ifaces[i] == dstMt)
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>Tests whether <paramref name="obj"/> is assignable to any class, array, or interface <paramref name="targetType"/>.</summary>
        /// <param name="targetType">Target MethodTable pointer.</param>
        /// <param name="obj">Candidate object reference (may be null).</param>
        /// <returns><paramref name="obj"/> when assignable, or null otherwise.</returns>
        public static object IsInstanceOfAny(Internal.Runtime.MethodTable* targetType, object obj)
        {
            if (obj == null || targetType == null)
            {
                return null;
            }
            return AreTypesAssignable(GetObjectMethodTable(obj), targetType) ? obj : null;
        }

        /// <summary>Tests whether <paramref name="obj"/> is an array assignable to <paramref name="targetType"/>.</summary>
        /// <param name="targetType">Target array MethodTable pointer.</param>
        /// <param name="obj">Candidate object reference (may be null).</param>
        /// <returns><paramref name="obj"/> when assignable, or null otherwise.</returns>
        public static object IsInstanceOfArray(Internal.Runtime.MethodTable* targetType, object obj)
        {
            if (obj == null || targetType == null)
            {
                return null;
            }
            return AreTypesAssignable(GetObjectMethodTable(obj), targetType) ? obj : null;
        }

        /// <summary>Casts <paramref name="obj"/> to array type <paramref name="targetType"/>, trapping on mismatch for non-null objects.</summary>
        /// <param name="targetType">Target array MethodTable pointer.</param>
        /// <param name="obj">Source object reference.</param>
        /// <returns><paramref name="obj"/> when null or assignable.</returns>
        public static object CheckCastArray(Internal.Runtime.MethodTable* targetType, object obj)
        {
            if (obj == null)
            {
                return null;
            }
            if (AreTypesAssignable(GetObjectMethodTable(obj), targetType))
            {
                return obj;
            }
            Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowInvalidCastException();
            return null;
        }

        /// <summary>Casts <paramref name="obj"/> to class <paramref name="targetType"/>, trapping on mismatch for non-null objects.</summary>
        /// <param name="targetType">Target class MethodTable pointer.</param>
        /// <param name="obj">Source object reference.</param>
        /// <returns><paramref name="obj"/> when null or assignable.</returns>
        public static object CheckCastClass(Internal.Runtime.MethodTable* targetType, object obj)
        {
            if (obj == null)
            {
                return null;
            }
            if (IsInstanceOfClass(targetType, obj) != null)
            {
                return obj;
            }
            Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowInvalidCastException();
            return null;
        }

        /// <summary>Casts <paramref name="obj"/> to class <paramref name="targetType"/> using the .NET 11 special cast helper signature.</summary>
        /// <param name="targetType">Target class MethodTable pointer.</param>
        /// <param name="obj">Source object reference.</param>
        /// <returns><paramref name="obj"/> when null or assignable.</returns>
        public static object CheckCastClassSpecial(Internal.Runtime.MethodTable* targetType, object obj)
        {
            if (obj == null)
            {
                return null;
            }
            if (IsInstanceOfClass(targetType, obj) != null)
            {
                return obj;
            }
            Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowInvalidCastException();
            return null;
        }

        /// <summary>Casts <paramref name="obj"/> to any class or interface <paramref name="targetType"/>.</summary>
        /// <param name="targetType">Target MethodTable pointer.</param>
        /// <param name="obj">Source object reference.</param>
        /// <returns><paramref name="obj"/> when null or assignable.</returns>
        public static object CheckCastAny(Internal.Runtime.MethodTable* targetType, object obj)
        {
            if (obj == null)
            {
                return null;
            }
            if (IsInstanceOfAny(targetType, obj) != null)
            {
                return obj;
            }
            Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowInvalidCastException();
            return null;
        }

        /// <summary>Casts <paramref name="obj"/> to interface <paramref name="targetType"/>.</summary>
        /// <param name="targetType">Target interface MethodTable pointer.</param>
        /// <param name="obj">Source object reference.</param>
        /// <returns><paramref name="obj"/> when null or implementing <paramref name="targetType"/>.</returns>
        public static object CheckCastInterface(Internal.Runtime.MethodTable* targetType, object obj)
        {
            if (obj == null)
            {
                return null;
            }
            if (IsInstanceOfInterface(targetType, obj) != null)
            {
                return obj;
            }
            Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowInvalidCastException();
            return null;
        }

        /// <summary>Performs a bounds-checked and type-checked reference array element store.</summary>
        /// <param name="array">Target reference array instance.</param>
        /// <param name="index">Zero-based element index.</param>
        /// <param name="obj">Reference value to store (may be null).</param>
        public static void StelemRef(object[] array, nint index, object obj)
        {
            if (array == null)
            {
                Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowNullReferenceException();
            }
            if ((nuint)index >= (nuint)array.Length)
            {
                Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowIndexOutOfRangeException();
            }
            Internal.Runtime.MethodTable* arrayMt = GetObjectMethodTable(array);
            if (obj != null && IsInstanceOfAny(arrayMt->RelatedType, obj) == null)
            {
                Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowArrayTypeMismatchException();
            }
            object[] localArr = array;
            byte* arrRaw = *(byte**)Unsafe.AsPointer(ref localArr);
            object localObj = obj;
            nint objRaw = *(nint*)Unsafe.AsPointer(ref localObj);
            *(nint*)(arrRaw + 16 + ((nuint)index * 8)) = objRaw;
        }

        /// <summary>Performs a type-checked reference store into an already-indexed array element slot.</summary>
        /// <param name="element">Managed reference to the target array element slot.</param>
        /// <param name="elementType">Expected array element MethodTable pointer.</param>
        /// <param name="obj">Reference value to store (may be null).</param>
        public static void StelemRef_Helper(ref object element, Internal.Runtime.MethodTable* elementType, object obj)
        {
            if (obj != null && IsInstanceOfAny(elementType, obj) == null)
            {
                Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowArrayTypeMismatchException();
            }
            element = obj;
        }

        /// <summary>Returns a type-checked managed reference to an element of a reference array.</summary>
        /// <param name="array">Target reference array instance.</param>
        /// <param name="index">Zero-based element index.</param>
        /// <param name="type">Expected element MethodTable pointer.</param>
        /// <returns>Managed reference to the requested array slot.</returns>
        public static ref object LdelemaRef(object[] array, nint index, Internal.Runtime.MethodTable* type)
        {
            if (array == null)
            {
                Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowNullReferenceException();
            }
            if ((nuint)index >= (nuint)array.Length)
            {
                Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowIndexOutOfRangeException();
            }
            Internal.Runtime.MethodTable* arrayMt = GetObjectMethodTable(array);
            if (type != null && arrayMt->RelatedType != type)
            {
                Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowArrayTypeMismatchException();
            }
            object[] localArr = array;
            byte* arrRaw = *(byte**)Unsafe.AsPointer(ref localArr);
            return ref Unsafe.AsRef<object>(arrRaw + 16 + ((nuint)index * 8));
        }
    }

    /// <summary>Resolves NativeAOT interface dispatch targets from MethodTable DispatchMaps, vtables, and sealed virtual slots.</summary>
    public static unsafe class DispatchResolve
    {
        /// <summary>Resolves the native method entry address implementing <paramref name="pItfType"/> slot <paramref name="itfSlotNumber"/> on <paramref name="pTgtType"/>.</summary>
        /// <param name="pTgtType">Runtime MethodTable of the receiver object.</param>
        /// <param name="pItfType">Target interface MethodTable.</param>
        /// <param name="itfSlotNumber">Zero-based method slot index on <paramref name="pItfType"/>.</param>
        /// <returns>Native code pointer of the target implementation, or 0 if not found.</returns>
        public static nint FindInterfaceMethodImplementationTarget(
            Internal.Runtime.MethodTable* pTgtType,
            Internal.Runtime.MethodTable* pItfType,
            ushort itfSlotNumber)
        {
            if (pTgtType == null || pItfType == null)
            {
                return 0;
            }

            Internal.Runtime.MethodTable* cur = pTgtType;
            while (cur != null)
            {
                int itfIdx = FindInterfaceIndex(cur, pItfType);
                if (itfIdx >= 0 && cur->HasDispatchMap)
                {
                    Internal.Runtime.DispatchMap* map = GetDispatchMap(cur);
                    if (map != null)
                    {
                        uint stdCount = map->StandardEntryCount;
                        Internal.Runtime.DispatchMapEntry* entries = (Internal.Runtime.DispatchMapEntry*)((byte*)map + sizeof(Internal.Runtime.DispatchMap));
                        for (uint i = 0; i < stdCount; i++)
                        {
                            if (entries[i].InterfaceIndex == (ushort)itfIdx &&
                                entries[i].InterfaceMethodSlot == itfSlotNumber)
                            {
                                return ResolveImplSlot(pTgtType, cur, entries[i].ImplMethodSlot);
                            }
                        }
                    }
                }
                if (!cur->IsCanonical)
                {
                    break;
                }
                cur = cur->RelatedType;
            }

            return 0;
        }

        /// <summary>Finds the zero-based index of <paramref name="pItfType"/> in <paramref name="mt"/>'s InterfaceMap.</summary>
        /// <param name="mt">Implementing type MethodTable.</param>
        /// <param name="pItfType">Interface MethodTable to search for.</param>
        /// <returns>Zero-based interface index, or -1 if absent.</returns>
        private static int FindInterfaceIndex(Internal.Runtime.MethodTable* mt, Internal.Runtime.MethodTable* pItfType)
        {
            Internal.Runtime.MethodTable** ifaces = (Internal.Runtime.MethodTable**)((byte*)mt + 24 + ((nuint)mt->NumVtableSlots * 8));
            int count = mt->NumInterfaces;
            for (int i = 0; i < count; i++)
            {
                if (ifaces[i] == pItfType)
                {
                    return i;
                }
            }
            return -1;
        }

        /// <summary>Returns the pointer to the relative-pointer optional field section immediately following <paramref name="mt"/>'s InterfaceMap.</summary>
        /// <param name="mt">Target MethodTable.</param>
        /// <returns>Pointer to the first 4-byte optional field slot (TypeManagerIndirection).</returns>
        private static byte* GetOptionalFieldsStart(Internal.Runtime.MethodTable* mt)
        {
            return (byte*)mt + 24 + ((nuint)mt->NumVtableSlots * 8) + ((nuint)mt->NumInterfaces * 8);
        }

        /// <summary>Resolves a 4-byte signed relative pointer stored at <paramref name="slot"/>.</summary>
        /// <param name="slot">Address of the 4-byte relative offset field.</param>
        /// <returns>Absolute target address, or null if the offset is 0.</returns>
        private static byte* DerefRelPtr32(byte* slot)
        {
            int delta = *(int*)slot;
            return delta == 0 ? null : (slot + delta);
        }

        /// <summary>Retrieves the <see cref="Internal.Runtime.DispatchMap"/> pointer for <paramref name="mt"/>.</summary>
        /// <param name="mt">MethodTable with <see cref="Internal.Runtime.MethodTable.HasDispatchMap"/> set.</param>
        /// <returns>Pointer to the DispatchMap header, or null.</returns>
        private static Internal.Runtime.DispatchMap* GetDispatchMap(Internal.Runtime.MethodTable* mt)
        {
            if (!mt->HasDispatchMap)
            {
                return null;
            }
            byte* opt = GetOptionalFieldsStart(mt);
            return (Internal.Runtime.DispatchMap*)DerefRelPtr32(opt + 8);
        }

        /// <summary>Retrieves the sealed virtual slot relative-pointer table for <paramref name="mt"/>.</summary>
        /// <param name="mt">MethodTable with <see cref="Internal.Runtime.MethodTable.HasSealedVTableEntries"/> set.</param>
        /// <returns>Pointer to the array of 4-byte relative code pointers, or null.</returns>
        private static byte* GetSealedVTableSlots(Internal.Runtime.MethodTable* mt)
        {
            if (!mt->HasSealedVTableEntries)
            {
                return null;
            }
            byte* opt = GetOptionalFieldsStart(mt);
            int offset = 8;
            if (mt->HasDispatchMap)
            {
                offset += 4;
            }
            if (mt->HasFinalizer)
            {
                offset += 4;
            }
            return DerefRelPtr32(opt + offset);
        }

        /// <summary>Resolves an implementation slot index from either <paramref name="concreteMt"/>'s vtable or <paramref name="declaringMt"/>'s sealed virtual slots.</summary>
        /// <param name="concreteMt">Runtime MethodTable of the receiver object.</param>
        /// <param name="declaringMt">MethodTable whose DispatchMap supplied <paramref name="implSlot"/>.</param>
        /// <param name="implSlot">Target slot index.</param>
        /// <returns>Absolute native method entry pointer, or 0 if invalid.</returns>
        private static nint ResolveImplSlot(
            Internal.Runtime.MethodTable* concreteMt,
            Internal.Runtime.MethodTable* declaringMt,
            ushort implSlot)
        {
            if (implSlot < concreteMt->NumVtableSlots)
            {
                nint* vtable = (nint*)((byte*)concreteMt + 24);
                return vtable[implSlot];
            }
            if (implSlot >= declaringMt->NumVtableSlots)
            {
                byte* sealedSlots = GetSealedVTableSlots(declaringMt);
                if (sealedSlots != null)
                {
                    uint sealedIdx = (uint)(implSlot - declaringMt->NumVtableSlots);
                    byte* entryAddr = sealedSlots + (sealedIdx * 4u);
                    return (nint)DerefRelPtr32(entryAddr);
                }
            }
            return 0;
        }
    }
}

namespace Internal.TypeSystem
{
    /// <summary>Placeholder exception string identifier enum required by NativeAOT TypeSystemThrowingILEmitter.</summary>
    public enum ExceptionStringID
    {
        /// <summary>Default placeholder identifier.</summary>
        Default = 0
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

    /// <summary>Executes NativeAOT lazy static class constructors (.cctor) exactly once on first static access.</summary>
    public static unsafe class ClassConstructorRunner
    {
        /// <summary>Runs the pending static constructor in <paramref name="context"/> if needed and returns <paramref name="nonGcStaticBase"/>.</summary>
        /// <param name="context">Per-type static constructor context in writable static data.</param>
        /// <param name="nonGcStaticBase">Address of the type's non-GC static data block.</param>
        /// <returns><paramref name="nonGcStaticBase"/> after ensuring the static constructor has run.</returns>
        public static nint CheckStaticClassConstructionReturnNonGCStaticBase(
            ref StaticClassConstructionContext context,
            nint nonGcStaticBase)
        {
            RunClassConstructor(ref context);
            return nonGcStaticBase;
        }

        /// <summary>Runs the pending static constructor in <paramref name="context"/> if needed and returns <paramref name="gcStaticBase"/>.</summary>
        /// <param name="context">Per-type static constructor context in writable static data.</param>
        /// <param name="gcStaticBase">Reference to the type's GC static data block.</param>
        /// <returns><paramref name="gcStaticBase"/> after ensuring the static constructor has run.</returns>
        public static object CheckStaticClassConstructionReturnGCStaticBase(
            ref StaticClassConstructionContext context,
            object gcStaticBase)
        {
            RunClassConstructor(ref context);
            return gcStaticBase;
        }

        /// <summary>Runs the pending static constructor in <paramref name="context"/> if needed and returns <paramref name="threadStaticBase"/>.</summary>
        /// <param name="context">Per-type static constructor context in writable static data.</param>
        /// <param name="threadStaticBase">Address of the thread-static data block.</param>
        /// <returns><paramref name="threadStaticBase"/> after ensuring the static constructor has run.</returns>
        public static nint CheckStaticClassConstructionReturnThreadStaticBase(
            ref StaticClassConstructionContext context,
            nint threadStaticBase)
        {
            RunClassConstructor(ref context);
            return threadStaticBase;
        }

        /// <summary>Invokes the native static constructor pointer once and clears it prior to invocation to prevent re-entrancy loops.</summary>
        /// <param name="context">Per-type static constructor context.</param>
        private static void RunClassConstructor(ref StaticClassConstructionContext context)
        {
            nint cctorAddr = context.cctorMethodAddress;
            if (cctorAddr == 0)
            {
                return;
            }
            context.cctorMethodAddress = 0;
            ((delegate*<void>)cctorAddr)();
        }
    }

    /// <summary>Provides deterministic fail-fast trap stubs for compiler-emitted exception throw helpers.</summary>
    public static unsafe class ThrowHelpers
    {
        /// <summary>Triggers a deterministic null-guard hardware page fault when an unrecoverable throw helper executes.</summary>
        private static void HaltForever()
        {
            byte* p = null;
            *p = 0;
            while (true) { }
        }

        /// <summary>Halts execution on a null reference violation.</summary>
        public static void ThrowNullReferenceException() => HaltForever();

        /// <summary>Halts execution on a bounds violation.</summary>
        public static void ThrowIndexOutOfRangeException() => HaltForever();

        /// <summary>Halts execution on an invalid cast.</summary>
        public static void ThrowInvalidCastException() => HaltForever();

        /// <summary>Halts execution on a checked arithmetic overflow.</summary>
        public static void ThrowOverflowException() => HaltForever();

        /// <summary>Halts execution on integer division by zero.</summary>
        public static void ThrowDivideByZeroException() => HaltForever();

        /// <summary>Halts execution on an array element type mismatch.</summary>
        public static void ThrowArrayTypeMismatchException() => HaltForever();

        /// <summary>Halts execution on an invalid argument.</summary>
        public static void ThrowArgumentException() => HaltForever();

        /// <summary>Halts execution on an out-of-range argument.</summary>
        public static void ThrowArgumentOutOfRangeException() => HaltForever();

        /// <summary>Halts execution on an unsupported operation.</summary>
        public static void ThrowNotSupportedException() => HaltForever();

        /// <summary>Halts execution on a platform-unsupported operation.</summary>
        public static void ThrowPlatformNotSupportedException() => HaltForever();

        /// <summary>Halts execution on a bad image format diagnostic.</summary>
        /// <param name="id">Exception string identifier.</param>
        public static void ThrowBadImageFormatException(Internal.TypeSystem.ExceptionStringID id)
        {
            _ = id;
            HaltForever();
        }

        /// <summary>Halts execution on a type load failure.</summary>
        /// <param name="id">Exception string identifier.</param>
        /// <param name="className">Unresolved class name.</param>
        /// <param name="typeName">Unresolved type name.</param>
        public static void ThrowTypeLoadException(Internal.TypeSystem.ExceptionStringID id, string className, string typeName)
        {
            _ = id;
            _ = className;
            _ = typeName;
            HaltForever();
        }

        /// <summary>Halts execution on a parameterized type load failure.</summary>
        /// <param name="id">Exception string identifier.</param>
        /// <param name="className">Unresolved class name.</param>
        /// <param name="typeName">Unresolved type name.</param>
        /// <param name="messageArg">Diagnostic argument string.</param>
        public static void ThrowTypeLoadExceptionWithArgument(Internal.TypeSystem.ExceptionStringID id, string className, string typeName, string messageArg)
        {
            _ = id;
            _ = className;
            _ = typeName;
            _ = messageArg;
            HaltForever();
        }

        /// <summary>Halts execution on a missing method diagnostic.</summary>
        /// <param name="id">Exception string identifier.</param>
        /// <param name="methodName">Missing method name.</param>
        public static void ThrowMissingMethodException(Internal.TypeSystem.ExceptionStringID id, string methodName)
        {
            _ = id;
            _ = methodName;
            HaltForever();
        }

        /// <summary>Halts execution on a missing field diagnostic.</summary>
        /// <param name="id">Exception string identifier.</param>
        /// <param name="fieldName">Missing field name.</param>
        public static void ThrowMissingFieldException(Internal.TypeSystem.ExceptionStringID id, string fieldName)
        {
            _ = id;
            _ = fieldName;
            HaltForever();
        }

        /// <summary>Halts execution on an invalid program diagnostic.</summary>
        /// <param name="id">Exception string identifier.</param>
        public static void ThrowInvalidProgramException(Internal.TypeSystem.ExceptionStringID id)
        {
            _ = id;
            HaltForever();
        }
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
