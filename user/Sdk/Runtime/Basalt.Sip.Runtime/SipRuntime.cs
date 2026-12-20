using System;
using System.Runtime;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Internal.Runtime;
using Internal.Runtime.CompilerHelpers;

namespace Basalt.Sip.Runtime
{
    /// <summary>16-byte static AOT interface dispatch cache cell passed in R11 to RhpInterfaceDispatch.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct StaticDispatchCell
    {
        /// <summary>Cached concrete receiver MethodTable pointer.</summary>
        internal MethodTable* CachedMethodTable;

        /// <summary>Cached resolved target code pointer matching <see cref="CachedMethodTable"/>.</summary>
        internal nint CachedCodePointer;
    }

    /// <summary>Provides Ring-3 .NET 11 NativeAOT allocation, boxing, interface dispatch, and heap lifecycle exports for G# SIPs.</summary>
    internal static unsafe class SipRuntime
    {
        /// <summary>ReadyToRun module header magic signature ("RTR\0").</summary>
        private const uint ReadyToRunMagic = 0x0052_5452u;

        /// <summary>ReadyToRun section identifier for the 4-byte relative pointer GCStaticRegion fixup table.</summary>
        private const uint SectionGcStaticRegion = 0x0000_00C9u;

        /// <summary>ReadyToRun section identifier for the 4-byte relative pointer EagerCctor table.</summary>
        private const uint SectionEagerCctor = 0x0000_00CDu;

        /// <summary>ReadyToRun section identifier for the compact NativeArray of interface dispatch cell descriptors.</summary>
        private const uint SectionInterfaceDispatchCellInfo = 0x0000_00D1u;

        /// <summary>ReadyToRun section identifier for the 16-byte static interface dispatch cell table in writable data.</summary>
        private const uint SectionInterfaceDispatchCell = 0x0000_00D2u;

        /// <summary>ReadyToRun section identifier for the 4-byte relative pointer NativeReferences table.</summary>
        private const uint SectionNativeReferences = 0x0000_014Bu;

        /// <summary>Start address of the ReadyToRun static interface dispatch cell array.</summary>
        private static byte* _dispatchCellsStart;

        /// <summary>Byte length of the ReadyToRun static interface dispatch cell array.</summary>
        private static uint _dispatchCellsBytes;

        /// <summary>Start address of the ReadyToRun interface dispatch cell NativeArray metadata.</summary>
        private static byte* _dispatchCellInfoStart;

        /// <summary>Byte length of the ReadyToRun interface dispatch cell NativeArray metadata.</summary>
        private static uint _dispatchCellInfoBytes;

        /// <summary>Start address of the ReadyToRun 4-byte relative pointer NativeReferences table.</summary>
        private static byte* _nativeRefsStart;

        /// <summary>Byte length of the ReadyToRun NativeReferences table.</summary>
        private static uint _nativeRefsBytes;

        /// <summary>Initializes the per-SIP runtime and discovers ReadyToRun dispatch tables before SipMain executes.</summary>
        /// <param name="modulesStart">Start pointer of the .modules$A ready-to-run module section bookend.</param>
        /// <param name="modulesEnd">End pointer of the .modules$Z ready-to-run module section bookend.</param>
        [RuntimeExport("SipRuntimeInitialize")]
        internal static void SipRuntimeInitialize(void* modulesStart, void* modulesEnd)
        {
            SipLocalHeap.Initialize();
            _dispatchCellsStart = null;
            _dispatchCellsBytes = 0u;
            _dispatchCellInfoStart = null;
            _dispatchCellInfoBytes = 0u;
            _nativeRefsStart = null;
            _nativeRefsBytes = 0u;

            if (modulesStart == null || modulesEnd == null)
            {
                return;
            }

            for (byte** p = (byte**)modulesStart; p < (byte**)modulesEnd; p++)
            {
                byte* rtr = *p;
                if (rtr == null || *(uint*)rtr != ReadyToRunMagic || rtr[14] != 16)
                {
                    continue;
                }
                ushort sectionCount = *(ushort*)(rtr + 12);
                for (ushort i = 0; i < sectionCount; i++)
                {
                    byte* row = rtr + 16 + ((nuint)i * 16);
                    uint id = *(uint*)row;
                    uint len = *(uint*)(row + 4);
                    byte* ptr = *(byte**)(row + 8);
                    if (id == SectionInterfaceDispatchCellInfo)
                    {
                        _dispatchCellInfoStart = ptr;
                        _dispatchCellInfoBytes = len;
                    }
                    else if (id == SectionInterfaceDispatchCell)
                    {
                        _dispatchCellsStart = ptr;
                        _dispatchCellsBytes = len;
                    }
                    else if (id == SectionNativeReferences)
                    {
                        _nativeRefsStart = ptr;
                        _nativeRefsBytes = len;
                    }
                    else if (id == SectionGcStaticRegion)
                    {
                        InitializeGcStaticRegion(ptr, len);
                    }
                }
            }

            for (byte** p = (byte**)modulesStart; p < (byte**)modulesEnd; p++)
            {
                byte* rtr = *p;
                if (rtr == null || *(uint*)rtr != ReadyToRunMagic || rtr[14] != 16)
                {
                    continue;
                }
                ushort sectionCount = *(ushort*)(rtr + 12);
                for (ushort i = 0; i < sectionCount; i++)
                {
                    byte* row = rtr + 16 + ((nuint)i * 16);
                    uint id = *(uint*)row;
                    uint len = *(uint*)(row + 4);
                    byte* ptr = *(byte**)(row + 8);
                    if (id == SectionEagerCctor)
                    {
                        RunEagerCctors(ptr, len);
                    }
                }
            }
        }

        /// <summary>Executes all ReadyToRun EagerCctor static constructors recorded in the 4-byte relative pointer table.</summary>
        /// <param name="tableStart">Start pointer of the 4-byte relative pointer EagerCctor table.</param>
        /// <param name="tableBytes">Byte length of the EagerCctor table.</param>
        private static void RunEagerCctors(byte* tableStart, uint tableBytes)
        {
            if (tableStart == null || tableBytes < 4u)
            {
                return;
            }

            uint count = tableBytes >> 2;
            for (uint i = 0; i < count; i++)
            {
                byte* entryAddr = tableStart + ((nuint)i * 4u);
                int rel = *(int*)entryAddr;
                if (rel == 0)
                {
                    continue;
                }

                byte* fn = entryAddr + rel;
                ((delegate*<void>)fn)();
            }
        }

        /// <summary>Allocates and pre-initializes static reference-type holder objects for all ReadyToRun GCStaticRegion cells.</summary>
        /// <param name="regionStart">Start pointer of the 4-byte relative pointer GCStaticRegion table.</param>
        /// <param name="regionBytes">Byte length of the GCStaticRegion table.</param>
        private static void InitializeGcStaticRegion(byte* regionStart, uint regionBytes)
        {
            if (regionStart == null || regionBytes < 4u)
            {
                return;
            }

            uint count = regionBytes >> 2;
            for (uint i = 0; i < count; i++)
            {
                byte* entryAddr = regionStart + ((nuint)i * 4u);
                byte* cell = entryAddr + *(int*)entryAddr;
                int mtRelRaw = *(int*)cell;
                if ((mtRelRaw & 1) == 0)
                {
                    continue;
                }

                MethodTable* mt = (mtRelRaw & 4) != 0
                    ? *(MethodTable**)(cell + (mtRelRaw & ~7))
                    : (MethodTable*)(cell + (mtRelRaw & ~3));
                if (mt == null)
                {
                    ThrowHelpers.ThrowNullReferenceException();
                }

                ulong payloadBytes = mt->BaseSize >= 8u ? (ulong)(mt->BaseSize - 8u) : 16UL;
                byte* mem = SipLocalHeap.AllocZeroed(payloadBytes);
                if (mem == null)
                {
                    ThrowHelpers.ThrowOverflowException();
                }

                *(MethodTable**)mem = mt;
                if ((mtRelRaw & 2) != 0 && mt->BaseSize > 16u)
                {
                    byte* preInitAddr = (cell + 4) + *(int*)(cell + 4);
                    SipLocalHeap.MemCopy(mem + 8, preInitAddr, mt->BaseSize - 16u);
                }

                SipLocalHeap.MemoryFence();
                *(byte**)cell = mem;
            }
        }

        /// <summary>Allocates a zero-initialized managed object instance on the per-SIP VMO heap.</summary>
        /// <param name="mt">Target class MethodTable pointer.</param>
        /// <returns>Allocated managed object reference.</returns>
        [RuntimeExport("RhpNewFast")]
        internal static object RhpNewFast(MethodTable* mt)
        {
            return AllocObjectCore(mt);
        }

        /// <summary>Allocates a zero-initialized finalizable object instance on the per-SIP VMO heap.</summary>
        /// <param name="mt">Target class MethodTable pointer.</param>
        /// <returns>Allocated managed object reference.</returns>
        [RuntimeExport("RhpNewFinalizable")]
        internal static object RhpNewFinalizable(MethodTable* mt)
        {
            return AllocObjectCore(mt);
        }

        /// <summary>Allocates a zero-initialized object instance for NativeAOT generic allocation sites.</summary>
        /// <param name="mt">Target class MethodTable pointer.</param>
        /// <returns>Allocated managed object reference.</returns>
        [RuntimeExport("RhpNewObject")]
        internal static object RhpNewObject(MethodTable* mt)
        {
            return AllocObjectCore(mt);
        }

        /// <summary>Allocates a zero-initialized object instance for CoreLib RhNewObject sites.</summary>
        /// <param name="mt">Target class MethodTable pointer.</param>
        /// <returns>Allocated managed object reference.</returns>
        [RuntimeExport("RhNewObject")]
        internal static object RhNewObject(MethodTable* mt)
        {
            return AllocObjectCore(mt);
        }

        /// <summary>Allocates a zero-initialized single-dimensional value-type array on the per-SIP VMO heap.</summary>
        /// <param name="mt">Array MethodTable pointer.</param>
        /// <param name="numElements">Non-negative element count.</param>
        /// <returns>Allocated array object reference.</returns>
        [RuntimeExport("RhpNewArrayFast")]
        internal static object RhpNewArrayFast(MethodTable* mt, nint numElements)
        {
            return AllocArrayCore(mt, numElements);
        }

        /// <summary>Allocates a zero-initialized single-dimensional reference-type array on the per-SIP VMO heap.</summary>
        /// <param name="mt">Reference array MethodTable pointer.</param>
        /// <param name="numElements">Non-negative element count.</param>
        /// <returns>Allocated array object reference.</returns>
        [RuntimeExport("RhpNewPtrArrayFast")]
        internal static object RhpNewPtrArrayFast(MethodTable* mt, nint numElements)
        {
            return AllocArrayCore(mt, numElements);
        }

        /// <summary>Allocates a zero-initialized variable-size object (array or string) on the per-SIP VMO heap.</summary>
        /// <param name="mt">Variable-size MethodTable pointer.</param>
        /// <param name="numElements">Non-negative element count.</param>
        /// <returns>Allocated object reference.</returns>
        [RuntimeExport("RhpNewVariableSizeObject")]
        internal static object RhpNewVariableSizeObject(MethodTable* mt, nint numElements)
        {
            return AllocArrayCore(mt, numElements);
        }

        /// <summary>Allocates a zero-initialized single-dimensional array for CoreLib RhNewArray sites.</summary>
        /// <param name="mt">Array MethodTable pointer.</param>
        /// <param name="numElements">Non-negative element count.</param>
        /// <returns>Allocated array object reference.</returns>
        [RuntimeExport("RhNewArray")]
        internal static object RhNewArray(MethodTable* mt, nint numElements)
        {
            return AllocArrayCore(mt, numElements);
        }

        /// <summary>Allocates a zero-initialized UTF-16 string instance of <paramref name="numChars"/> code units.</summary>
        /// <param name="mt">String MethodTable pointer.</param>
        /// <param name="numChars">Non-negative UTF-16 character length.</param>
        /// <returns>Allocated string object reference.</returns>
        [RuntimeExport("RhNewString")]
        internal static object RhNewString(MethodTable* mt, nint numChars)
        {
            if (mt == null || numChars < 0)
            {
                ThrowHelpers.ThrowOverflowException();
            }
            ulong count = (ulong)numChars;
            ulong bytes = (ulong)mt->BaseSize + (count * 2UL);
            if (bytes < count)
            {
                ThrowHelpers.ThrowOverflowException();
            }
            byte* mem = SipLocalHeap.AllocZeroed(bytes);
            if (mem == null)
            {
                ThrowHelpers.ThrowOverflowException();
            }
            *(MethodTable**)mem = mt;
            *(uint*)(mem + 8) = (uint)count;
            return ReinterpretAsObject(mem);
        }

        /// <summary>Boxes a value type instance from <paramref name="data"/> into a newly allocated managed object.</summary>
        /// <param name="mt">Value type MethodTable pointer.</param>
        /// <param name="data">Pointer to raw value-type bytes.</param>
        /// <returns>Boxed object reference.</returns>
        [RuntimeExport("RhBox")]
        internal static object RhBox(MethodTable* mt, byte* data)
        {
            object obj = AllocObjectCore(mt);
            uint valueSize = mt->ValueTypeSize;
            if (data != null && valueSize > 0u)
            {
                byte* raw = ReinterpretAsBytePtr(obj);
                SipLocalHeap.MemCopy(raw + 8, data, valueSize);
            }
            return obj;
        }

        /// <summary>Boxes an arbitrary value or reference payload from <paramref name="data"/> according to <paramref name="mt"/>.</summary>
        /// <param name="data">Pointer to raw payload bytes.</param>
        /// <param name="mt">Type MethodTable pointer.</param>
        /// <returns>Boxed object reference.</returns>
        [RuntimeExport("RhBoxAny")]
        internal static object RhBoxAny(byte* data, MethodTable* mt)
        {
            return RhBox(mt, data);
        }

        /// <summary>Copies the unboxed value-type payload from <paramref name="obj"/> into <paramref name="data"/> after checking <paramref name="mt"/>.</summary>
        /// <param name="obj">Boxed object instance.</param>
        /// <param name="data">Destination value-type buffer.</param>
        /// <param name="mt">Expected value-type MethodTable pointer.</param>
        [RuntimeExport("RhUnbox")]
        internal static void RhUnbox(object obj, byte* data, MethodTable* mt)
        {
            if (obj == null)
            {
                ThrowHelpers.ThrowNullReferenceException();
            }
            MethodTable* objMt = TypeCast.GetObjectMethodTable(obj);
            if (mt != null && objMt != mt)
            {
                ThrowHelpers.ThrowInvalidCastException();
            }
            uint valueSize = objMt->ValueTypeSize;
            if (data != null && valueSize > 0u)
            {
                byte* raw = ReinterpretAsBytePtr(obj);
                SipLocalHeap.MemCopy(data, raw + 8, valueSize);
            }
        }

        /// <summary>Validates that <paramref name="obj"/> is a boxed instance of <paramref name="mt"/> and returns a pointer to its unboxed value payload.</summary>
        /// <param name="mt">Expected value-type MethodTable pointer.</param>
        /// <param name="obj">Boxed object reference.</param>
        /// <returns>Pointer to the unboxed payload at offset +8.</returns>
        [RuntimeExport("RhUnbox2")]
        internal static byte* RhUnbox2(MethodTable* mt, object obj)
        {
            if (obj == null)
            {
                ThrowHelpers.ThrowNullReferenceException();
            }
            MethodTable* objMt = TypeCast.GetObjectMethodTable(obj);
            if (mt != null && objMt != mt)
            {
                ThrowHelpers.ThrowInvalidCastException();
            }
            return ReinterpretAsBytePtr(obj) + 8;
        }

        /// <summary>Resolves a static AOT interface dispatch cache miss via ReadyToRun dispatch cell tables and populates the 1-entry inline cache once.</summary>
        /// <param name="obj">Receiver object instance.</param>
        /// <param name="cell">16-byte static interface dispatch cell passed from R11.</param>
        /// <returns>Native target method code pointer.</returns>
        [RuntimeExport("SipCidResolve")]
        internal static nint SipCidResolve(object obj, StaticDispatchCell* cell)
        {
            if (obj == null ||
                cell == null ||
                _dispatchCellsStart == null ||
                _dispatchCellInfoStart == null ||
                _nativeRefsStart == null)
            {
                ThrowHelpers.ThrowNullReferenceException();
            }

            nuint cellByteOff = (nuint)((byte*)cell - _dispatchCellsStart);
            if (cellByteOff + 16u > _dispatchCellsBytes || (cellByteOff & 15u) != 0u)
            {
                ThrowHelpers.ThrowInvalidCastException();
            }

            uint cellIndex = (uint)(cellByteOff >> 4);
            byte* entryPtr = ResolveNativeArrayEntry(_dispatchCellInfoStart, _dispatchCellInfoBytes, cellIndex);
            if (entryPtr == null)
            {
                ThrowHelpers.ThrowInvalidCastException();
            }

            uint itfTypeIdx = DecodeUnsigned(ref entryPtr);
            uint slotNumber = DecodeUnsigned(ref entryPtr);
            if (((ulong)itfTypeIdx + 1UL) * 4UL > _nativeRefsBytes)
            {
                ThrowHelpers.ThrowInvalidCastException();
            }

            byte* refSlot = _nativeRefsStart + (itfTypeIdx * 4u);
            MethodTable* itfMt = (MethodTable*)(refSlot + *(int*)refSlot);
            MethodTable* objMt = TypeCast.GetObjectMethodTable(obj);
            nint target = DispatchResolve.FindInterfaceMethodImplementationTarget(objMt, itfMt, (ushort)slotNumber);
            if (target == 0)
            {
                ThrowHelpers.ThrowInvalidCastException();
            }

            if (cell->CachedMethodTable == null)
            {
                cell->CachedCodePointer = target;
                SipLocalHeap.MemoryFence();
                cell->CachedMethodTable = objMt;
            }
            return target;
        }

        /// <summary>Resolves element <paramref name="index"/> inside a ReadyToRun NativeArray (16-element binary-tree blocks).</summary>
        /// <param name="tableStart">Start pointer of the serialized NativeArray section.</param>
        /// <param name="tableBytes">Byte length of the serialized NativeArray section.</param>
        /// <param name="index">Zero-based logical element index to locate.</param>
        /// <returns>Pointer to the element payload bytes, or null when absent or out of bounds.</returns>
        private static byte* ResolveNativeArrayEntry(byte* tableStart, uint tableBytes, uint index)
        {
            if (tableStart == null || tableBytes == 0u)
            {
                return null;
            }
            byte* tableEnd = tableStart + tableBytes;
            byte* basePtr = tableStart;
            uint arrHdr = DecodeUnsigned(ref basePtr);
            uint numElements = arrHdr >> 2;
            uint elemIdxSize = arrHdr & 3u;
            if (index >= numElements || elemIdxSize > 2u || basePtr >= tableEnd)
            {
                return null;
            }

            uint blockIndex = index >> 4;
            uint stride = 1u << (int)elemIdxSize;
            ulong indexByteOff = (ulong)blockIndex * stride;
            if (indexByteOff + stride > (ulong)(tableEnd - basePtr))
            {
                return null;
            }

            uint blockOff = elemIdxSize == 0u
                ? basePtr[indexByteOff]
                : (elemIdxSize == 1u ? *(ushort*)(basePtr + indexByteOff) : *(uint*)(basePtr + indexByteOff));
            byte* cur = basePtr + blockOff;

            for (uint bit = 8u; bit > 0u; bit >>= 1)
            {
                if (cur < basePtr || cur >= tableEnd)
                {
                    return null;
                }
                byte* next = cur;
                uint val = DecodeUnsigned(ref next);
                if ((index & bit) != 0u)
                {
                    if ((val & 2u) != 0u)
                    {
                        cur = cur + (val >> 2);
                        continue;
                    }
                }
                else if ((val & 1u) != 0u)
                {
                    cur = next;
                    continue;
                }

                if ((val & 3u) != 0u || (val >> 2) != (index & 15u))
                {
                    return null;
                }
                cur = next;
                break;
            }

            return cur >= basePtr && cur < tableEnd ? cur : null;
        }

        /// <summary>Decodes one variable-length unsigned NativeFormat integer and advances <paramref name="p"/>.</summary>
        /// <param name="p">Cursor pointing to the encoded integer stream.</param>
        /// <returns>Decoded 32-bit unsigned integer value.</returns>
        private static uint DecodeUnsigned(ref byte* p)
        {
            byte b0 = *p;
            if ((b0 & 0x01) == 0)
            {
                p += 1;
                return (uint)(b0 >> 1);
            }
            if ((b0 & 0x02) == 0)
            {
                uint v = (uint)((b0 >> 2) | (p[1] << 6));
                p += 2;
                return v;
            }
            if ((b0 & 0x04) == 0)
            {
                uint v = (uint)((b0 >> 3) | (p[1] << 5) | (p[2] << 13));
                p += 3;
                return v;
            }
            if ((b0 & 0x08) == 0)
            {
                uint v = (uint)((b0 >> 4) | (p[1] << 4) | (p[2] << 12) | (p[3] << 20));
                p += 4;
                return v;
            }
            uint full = *(uint*)(p + 1);
            p += 5;
            return full;
        }

        /// <summary>Explicitly recycles a managed object or array back to the per-SIP heap free list.</summary>
        /// <param name="obj">Managed object or array reference to release.</param>
        [RuntimeExport("SipHeapReleaseObj")]
        internal static void SipHeapReleaseObj(object obj)
        {
            if (obj == null)
            {
                return;
            }
            SipLocalHeap.Release(ReinterpretAsBytePtr(obj));
        }

        /// <summary>Explicitly recycles a managed object or array given its raw object address.</summary>
        /// <param name="addr">Raw object header address cast from a managed reference.</param>
        [RuntimeExport("SipHeapReleaseRaw")]
        internal static void SipHeapReleaseRaw(ulong addr)
        {
            if (addr == 0UL)
            {
                return;
            }
            SipLocalHeap.Release((void*)addr);
        }

        /// <summary>Allocates a fixed-size managed object for <paramref name="mt"/>.</summary>
        /// <param name="mt">Target MethodTable pointer.</param>
        /// <returns>Allocated managed object reference.</returns>
        private static object AllocObjectCore(MethodTable* mt)
        {
            if (mt == null)
            {
                ThrowHelpers.ThrowNullReferenceException();
            }
            ulong payloadBytes = mt->BaseSize >= 8u ? (ulong)(mt->BaseSize - 8u) : 16UL;
            byte* mem = SipLocalHeap.AllocZeroed(payloadBytes);
            if (mem == null)
            {
                ThrowHelpers.ThrowOverflowException();
            }
            *(MethodTable**)mem = mt;
            return ReinterpretAsObject(mem);
        }

        /// <summary>Allocates a single-dimensional array for <paramref name="mt"/> with <paramref name="numElements"/> items.</summary>
        /// <param name="mt">Array MethodTable pointer.</param>
        /// <param name="numElements">Non-negative element count.</param>
        /// <returns>Allocated array object reference.</returns>
        private static object AllocArrayCore(MethodTable* mt, nint numElements)
        {
            if (mt == null || numElements < 0)
            {
                ThrowHelpers.ThrowOverflowException();
            }
            ulong count = (ulong)numElements;
            ulong elemSize = mt->ComponentSize;
            ulong elemBytes = count * elemSize;
            if (elemSize != 0UL && elemBytes / elemSize != count)
            {
                ThrowHelpers.ThrowOverflowException();
            }
            ulong headerBytes = mt->BaseSize > 8u ? (ulong)(mt->BaseSize - 8u) : 16UL;
            ulong totalBytes = headerBytes + elemBytes;
            if (totalBytes < elemBytes)
            {
                ThrowHelpers.ThrowOverflowException();
            }
            byte* mem = SipLocalHeap.AllocZeroed(totalBytes);
            if (mem == null)
            {
                ThrowHelpers.ThrowOverflowException();
            }
            *(MethodTable**)mem = mt;
            *(uint*)(mem + 8) = (uint)count;
            return ReinterpretAsObject(mem);
        }

        /// <summary>Reinterprets a raw heap object pointer as a managed <see cref="object"/> reference.</summary>
        /// <param name="ptr">Pointer to the object's MethodTable header slot.</param>
        /// <returns>Managed object reference.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static object ReinterpretAsObject(byte* ptr)
        {
            nint local = (nint)ptr;
            return Unsafe.As<nint, object>(ref local);
        }

        /// <summary>Reinterprets a managed <see cref="object"/> reference as a raw byte pointer.</summary>
        /// <param name="obj">Managed object reference.</param>
        /// <returns>Pointer to the object's MethodTable header slot.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static byte* ReinterpretAsBytePtr(object obj)
        {
            object local = obj;
            return (byte*)Unsafe.As<object, nint>(ref local);
        }
    }
}
