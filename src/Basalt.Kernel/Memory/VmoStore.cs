using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Memory
{
    /// <summary>Tracks a single active virtual mapping of a VMO inside a task address space.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct VmoMappingEntry
    {
        /// <summary>Non-zero when this mapping slot is live.</summary>
        internal uint Active;

        /// <summary>Task identifier owning the virtual address space.</summary>
        internal uint TaskId;

        /// <summary>Starting 4 KiB-aligned Ring-3 virtual address of the mapping.</summary>
        internal ulong UserVirt;

        /// <summary>Number of contiguous 4 KiB pages mapped.</summary>
        internal uint PageCount;

        /// <summary>Non-zero if this mapping was created via an attenuated derived VMO grant.</summary>
        internal byte IsDerivedGrant;

        /// <summary>Reserved alignment byte.</summary>
        internal byte Pad0;

        /// <summary>Reserved alignment word.</summary>
        internal ushort Pad1;
    }

    /// <summary>Records a derived VMO capability handle slot for authoritative revocation.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct VmoDerivedHandleEntry
    {
        /// <summary>Non-zero when this derived handle entry is active.</summary>
        internal uint Active;

        /// <summary>Task identifier holding the derived handle slot.</summary>
        internal uint TaskId;

        /// <summary>Zero-based handle slot index inside the holding task.</summary>
        internal uint SlotIndex;

        /// <summary>Explicit alignment padding.</summary>
        internal uint Pad;
    }

    /// <summary>Represents the kernel state of one Virtual Memory Object.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct VmoObject
    {
        /// <summary>Non-zero when this VMO descriptor is active.</summary>
        internal uint Active;

        /// <summary>Task identifier that created and owns this VMO.</summary>
        internal uint OwnerTaskId;

        /// <summary>Total page-rounded byte length of the VMO.</summary>
        internal ulong ByteSize;

        /// <summary>Number of backing 4 KiB physical frames.</summary>
        internal uint PageCount;

        /// <summary>Non-zero once authoritative revocation has been invoked on this VMO.</summary>
        internal uint Revoked;

        /// <summary>Physical address of the 4 KiB frame storing the array of backing frame addresses.</summary>
        internal ulong FrameListPhys;
    }

    /// <summary>Static storage buffer holding up to 128 <see cref="VmoObject"/> descriptors.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct VmoTableStorage
    {
        /// <summary>Raw byte backing store for the VMO descriptor array.</summary>
        internal fixed byte Bytes[128 * 32];
    }

    /// <summary>Static storage buffer holding up to 16 <see cref="VmoMappingEntry"/> records per VMO.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct VmoMappingStorage
    {
        /// <summary>Raw byte backing store for the VMO mapping table.</summary>
        internal fixed byte Bytes[128 * 16 * 24];
    }

    /// <summary>Static storage buffer holding up to 16 <see cref="VmoDerivedHandleEntry"/> records per VMO.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct VmoDerivedStorage
    {
        /// <summary>Raw byte backing store for the derived VMO handle table.</summary>
        internal fixed byte Bytes[128 * 16 * 16];
    }

    /// <summary>Implements capability-checked Virtual Memory Object creation, mapping, attenuation, revocation, and teardown.</summary>
    internal static unsafe class VmoStore
    {
        /// <summary>Maximum number of concurrently active VMOs.</summary>
        internal const int MaxVmos = 128;

        /// <summary>Maximum number of concurrent mappings tracked per VMO.</summary>
        internal const int MaxMappingsPerVmo = 16;

        /// <summary>Maximum number of derived handles tracked per VMO.</summary>
        internal const int MaxDerivedPerVmo = 16;

        /// <summary>Exclusive upper virtual address allowed for Ring-3 VmoMap calls, protecting kernel-managed thread stacks and trampoline.</summary>
        internal const ulong UserMapMax = 0x0000_7FFF_0000_0000UL;

        /// <summary>Exclusive upper virtual address allowed for kernel-internal thread stack VMO mappings.</summary>
        internal const ulong SystemUserMapMax = 0x0000_7FFF_FFFF_0000UL;

        /// <summary>Standard 4 KiB page size in bytes.</summary>
        private const ulong Page4K = 0x1000UL;

        /// <summary>Maximum 4 KiB backing pages supported by a single 4 KiB frame-list page.</summary>
        private const uint MaxPagesPerVmo = 512;

        /// <summary>Rank-2 IRQ-safe ticket spinlock protecting VMO descriptors, mappings, derived handles, and user page tables.</summary>
        internal static TicketSpinLock VmoLock;

        /// <summary>Static VMO descriptor table.</summary>
        internal static VmoTableStorage Vmos;

        /// <summary>Static VMO active mapping table.</summary>
        internal static VmoMappingStorage Mappings;

        /// <summary>Static VMO derived capability handle tracking table.</summary>
        internal static VmoDerivedStorage DerivedHandles;

        /// <summary>Returns a pointer to the descriptor for the specified VMO identifier.</summary>
        /// <param name="vmoId">Zero-based VMO slot identifier.</param>
        /// <returns>Pointer to the <see cref="VmoObject"/> slot.</returns>
        internal static VmoObject* GetVmoPtr(uint vmoId)
        {
            fixed (VmoTableStorage* storage = &Vmos)
            {
                return ((VmoObject*)storage->Bytes) + vmoId;
            }
        }

        /// <summary>Returns a pointer to the mapping record array for the specified VMO.</summary>
        /// <param name="vmoId">Zero-based VMO slot identifier.</param>
        /// <returns>Pointer to the first <see cref="VmoMappingEntry"/> for <paramref name="vmoId"/>.</returns>
        internal static VmoMappingEntry* GetMappingsPtr(uint vmoId)
        {
            fixed (VmoMappingStorage* storage = &Mappings)
            {
                return ((VmoMappingEntry*)storage->Bytes) + (vmoId * MaxMappingsPerVmo);
            }
        }

        /// <summary>Returns a pointer to the derived handle tracking array for the specified VMO.</summary>
        /// <param name="vmoId">Zero-based VMO slot identifier.</param>
        /// <returns>Pointer to the first <see cref="VmoDerivedHandleEntry"/> for <paramref name="vmoId"/>.</returns>
        internal static VmoDerivedHandleEntry* GetDerivedPtr(uint vmoId)
        {
            fixed (VmoDerivedStorage* storage = &DerivedHandles)
            {
                return ((VmoDerivedHandleEntry*)storage->Bytes) + (vmoId * MaxDerivedPerVmo);
            }
        }

        /// <summary>Reports whether a VMO identifier refers to an active VMO descriptor.</summary>
        /// <param name="vmoId">Zero-based VMO slot identifier.</param>
        /// <returns>True if <paramref name="vmoId"/> is in bounds and active.</returns>
        internal static bool IsVmoActive(uint vmoId)
        {
            return vmoId < MaxVmos && GetVmoPtr(vmoId)->Active != 0;
        }

        /// <summary>Zeroes all VMO descriptor, mapping, and derived handle tables.</summary>
        internal static void Reset()
        {
            fixed (TicketSpinLock* lk = &VmoLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.VmoTable);
                fixed (VmoTableStorage* s = &Vmos)
                {
                    for (int i = 0; i < MaxVmos * sizeof(VmoObject); i++)
                    {
                        s->Bytes[i] = 0;
                    }
                }
                fixed (VmoMappingStorage* s = &Mappings)
                {
                    for (int i = 0; i < MaxVmos * MaxMappingsPerVmo * sizeof(VmoMappingEntry); i++)
                    {
                        s->Bytes[i] = 0;
                    }
                }
                fixed (VmoDerivedStorage* s = &DerivedHandles)
                {
                    for (int i = 0; i < MaxVmos * MaxDerivedPerVmo * sizeof(VmoDerivedHandleEntry); i++)
                    {
                        s->Bytes[i] = 0;
                    }
                }
                IrqSpinLock.Release(lk, tok);
            }
        }

        /// <summary>Allocates a zero-filled VMO and inserts a handle into <paramref name="caller"/> under TaskLock and VmoLock.</summary>
        /// <param name="caller">Task invoking VmoCreate.</param>
        /// <param name="byteLength">Requested byte length, rounded up to 4 KiB pages.</param>
        /// <param name="flags">Reserved creation flags (must be zero).</param>
        /// <param name="outHandle">Receives the newly created 64-bit capability handle on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus Create(TaskControlBlock* caller, ulong byteLength, ulong flags, out ulong outHandle)
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                KernelStatus status = CreateLocked(caller, byteLength, flags, out outHandle);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Creates a VMO while the caller holds both <see cref="TaskManager.TaskLock"/> and <see cref="VmoLock"/>.</summary>
        /// <param name="caller">Task owning the new VMO.</param>
        /// <param name="byteLength">Requested byte length, rounded up to 4 KiB pages.</param>
        /// <param name="flags">Reserved creation flags (must be zero).</param>
        /// <param name="outHandle">Receives the newly created 64-bit capability handle on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus CreateLocked(TaskControlBlock* caller, ulong byteLength, ulong flags, out ulong outHandle)
        {
            outHandle = 0;
            if (byteLength == 0 || flags != 0 || byteLength > (MaxPagesPerVmo * Page4K))
            {
                return KernelStatus.InvalidArgument;
            }

            uint pageCount = (uint)((byteLength + Page4K - 1) >> 12);
            if (pageCount == 0 || pageCount > MaxPagesPerVmo)
            {
                return KernelStatus.InvalidArgument;
            }

            int freeId = -1;
            for (int i = 0; i < MaxVmos; i++)
            {
                if (GetVmoPtr((uint)i)->Active == 0)
                {
                    freeId = i;
                    break;
                }
            }
            if (freeId < 0)
            {
                return KernelStatus.OutOfMemory;
            }

            ulong frameListPhys = PhysicalAllocator.AllocZeroFrame4K();
            if (frameListPhys == 0)
            {
                return KernelStatus.OutOfMemory;
            }

            ulong* frameList = (ulong*)PhysicalAllocator.PhysToVirt(frameListPhys);
            for (uint p = 0; p < pageCount; p++)
            {
                ulong frame = PhysicalAllocator.AllocZeroFrame4K();
                if (frame == 0)
                {
                    for (uint k = 0; k < p; k++)
                    {
                        PhysicalAllocator.FreeFrame4K(frameList[k]);
                    }
                    PhysicalAllocator.FreeFrame4K(frameListPhys);
                    return KernelStatus.OutOfMemory;
                }
                frameList[p] = frame;
            }

            if (!TaskManager.TryInsertHandleLocked(caller, ObjectKind.Vmo, RightsMask.AllVmo, (uint)freeId, 0, out ulong handle, out _))
            {
                for (uint p = 0; p < pageCount; p++)
                {
                    PhysicalAllocator.FreeFrame4K(frameList[p]);
                }
                PhysicalAllocator.FreeFrame4K(frameListPhys);
                return KernelStatus.OutOfMemory;
            }

            VmoObject* vmo = GetVmoPtr((uint)freeId);
            vmo->Active = 1;
            vmo->OwnerTaskId = caller->TaskId;
            vmo->ByteSize = (ulong)pageCount * Page4K;
            vmo->PageCount = pageCount;
            vmo->Revoked = 0;
            vmo->FrameListPhys = frameListPhys;

            outHandle = handle;
            return KernelStatus.Ok;
        }

        /// <summary>Copies raw kernel bytes directly into a VMO's physical backing frames under TaskLock and VmoLock.</summary>
        /// <param name="caller">Task holding the VMO handle.</param>
        /// <param name="vmoHandle">Capability handle referencing the VMO.</param>
        /// <param name="vmoOffset">Destination byte offset inside the VMO.</param>
        /// <param name="src">Source byte buffer pointer.</param>
        /// <param name="length">Number of bytes to copy.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus WriteBytes(TaskControlBlock* caller, ulong vmoHandle, ulong vmoOffset, byte* src, ulong length)
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                KernelStatus status = WriteBytesLocked(caller, vmoHandle, vmoOffset, src, length);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Copies raw bytes into a VMO while the caller holds both TaskLock and VmoLock.</summary>
        /// <param name="caller">Task holding the VMO handle.</param>
        /// <param name="vmoHandle">Capability handle referencing the VMO.</param>
        /// <param name="vmoOffset">Destination byte offset inside the VMO.</param>
        /// <param name="src">Source byte buffer pointer.</param>
        /// <param name="length">Number of bytes to copy.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus WriteBytesLocked(TaskControlBlock* caller, ulong vmoHandle, ulong vmoOffset, byte* src, ulong length)
        {
            if (length == 0)
            {
                return KernelStatus.Ok;
            }
            if (src == null)
            {
                return KernelStatus.InvalidArgument;
            }
            if (!TaskManager.TryResolveHandleLocked(caller, vmoHandle, ObjectKind.Vmo, out CapabilitySlot* vmoSlot))
            {
                return KernelStatus.InvalidHandle;
            }
            VmoObject* vmo = GetVmoPtr(vmoSlot->ObjectId);
            if (vmo->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }
            if (vmoOffset > vmo->ByteSize || length > vmo->ByteSize - vmoOffset)
            {
                return KernelStatus.InvalidArgument;
            }
            ulong* frameList = (ulong*)PhysicalAllocator.PhysToVirt(vmo->FrameListPhys);
            ulong remaining = length;
            ulong dstCursor = vmoOffset;
            ulong srcCursor = 0;
            while (remaining > 0)
            {
                uint pageIdx = (uint)(dstCursor >> 12);
                ulong pageOff = dstCursor & (Page4K - 1);
                ulong chunk = Page4K - pageOff;
                if (chunk > remaining)
                {
                    chunk = remaining;
                }
                byte* dst = (byte*)(PhysicalAllocator.PhysToVirt(frameList[pageIdx]) + pageOff);
                for (ulong i = 0; i < chunk; i++)
                {
                    dst[i] = src[srcCursor + i];
                }
                dstCursor += chunk;
                srcCursor += chunk;
                remaining -= chunk;
            }
            return KernelStatus.Ok;
        }

        /// <summary>Reads raw bytes from a VMO's physical backing frames under TaskLock and VmoLock.</summary>
        /// <param name="caller">Task holding the VMO handle.</param>
        /// <param name="vmoHandle">Capability handle referencing the VMO.</param>
        /// <param name="vmoOffset">Source byte offset inside the VMO.</param>
        /// <param name="dst">Destination byte buffer pointer.</param>
        /// <param name="length">Number of bytes to read.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus ReadBytes(TaskControlBlock* caller, ulong vmoHandle, ulong vmoOffset, byte* dst, ulong length)
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                KernelStatus status = ReadBytesLocked(caller, vmoHandle, vmoOffset, dst, length);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Reads raw bytes from a VMO while the caller holds both TaskLock and VmoLock.</summary>
        /// <param name="caller">Task holding the VMO handle.</param>
        /// <param name="vmoHandle">Capability handle referencing the VMO.</param>
        /// <param name="vmoOffset">Source byte offset inside the VMO.</param>
        /// <param name="dst">Destination byte buffer pointer.</param>
        /// <param name="length">Number of bytes to read.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus ReadBytesLocked(TaskControlBlock* caller, ulong vmoHandle, ulong vmoOffset, byte* dst, ulong length)
        {
            if (length == 0)
            {
                return KernelStatus.Ok;
            }
            if (dst == null)
            {
                return KernelStatus.InvalidArgument;
            }
            if (!TaskManager.TryResolveHandleLocked(caller, vmoHandle, ObjectKind.Vmo, out CapabilitySlot* vmoSlot))
            {
                return KernelStatus.InvalidHandle;
            }
            VmoObject* vmo = GetVmoPtr(vmoSlot->ObjectId);
            if (vmo->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }
            if (vmoOffset > vmo->ByteSize || length > vmo->ByteSize - vmoOffset)
            {
                return KernelStatus.InvalidArgument;
            }
            ulong* frameList = (ulong*)PhysicalAllocator.PhysToVirt(vmo->FrameListPhys);
            ulong remaining = length;
            ulong srcCursor = vmoOffset;
            ulong dstCursor = 0;
            while (remaining > 0)
            {
                uint pageIdx = (uint)(srcCursor >> 12);
                ulong pageOff = srcCursor & (Page4K - 1);
                ulong chunk = Page4K - pageOff;
                if (chunk > remaining)
                {
                    chunk = remaining;
                }
                byte* src = (byte*)(PhysicalAllocator.PhysToVirt(frameList[pageIdx]) + pageOff);
                for (ulong i = 0; i < chunk; i++)
                {
                    dst[dstCursor + i] = src[i];
                }
                srcCursor += chunk;
                dstCursor += chunk;
                remaining -= chunk;
            }
            return KernelStatus.Ok;
        }

        /// <summary>Copies raw bytes into an active VMO addressed by <paramref name="vmoId"/> while holding VmoLock.</summary>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <param name="vmoOffset">Destination byte offset inside the VMO.</param>
        /// <param name="src">Source byte buffer pointer.</param>
        /// <param name="length">Number of bytes to copy.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus WriteBytesByIdLocked(uint vmoId, ulong vmoOffset, byte* src, ulong length)
        {
            if (length == 0)
            {
                return KernelStatus.Ok;
            }
            if (src == null || vmoId >= MaxVmos)
            {
                return KernelStatus.InvalidArgument;
            }
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }
            if (vmoOffset > vmo->ByteSize || length > vmo->ByteSize - vmoOffset)
            {
                return KernelStatus.InvalidArgument;
            }
            ulong* frameList = (ulong*)PhysicalAllocator.PhysToVirt(vmo->FrameListPhys);
            ulong remaining = length;
            ulong dstCursor = vmoOffset;
            ulong srcCursor = 0;
            while (remaining > 0)
            {
                uint pageIdx = (uint)(dstCursor >> 12);
                ulong pageOff = dstCursor & (Page4K - 1);
                ulong chunk = Page4K - pageOff;
                if (chunk > remaining)
                {
                    chunk = remaining;
                }
                byte* dst = (byte*)(PhysicalAllocator.PhysToVirt(frameList[pageIdx]) + pageOff);
                for (ulong i = 0; i < chunk; i++)
                {
                    dst[i] = src[srcCursor + i];
                }
                dstCursor += chunk;
                srcCursor += chunk;
                remaining -= chunk;
            }
            return KernelStatus.Ok;
        }

        /// <summary>Reads raw bytes from an active VMO addressed by <paramref name="vmoId"/> while holding VmoLock.</summary>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <param name="vmoOffset">Source byte offset inside the VMO.</param>
        /// <param name="dst">Destination byte buffer pointer.</param>
        /// <param name="length">Number of bytes to read.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus ReadBytesByIdLocked(uint vmoId, ulong vmoOffset, byte* dst, ulong length)
        {
            if (length == 0)
            {
                return KernelStatus.Ok;
            }
            if (dst == null || vmoId >= MaxVmos)
            {
                return KernelStatus.InvalidArgument;
            }
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }
            if (vmoOffset > vmo->ByteSize || length > vmo->ByteSize - vmoOffset)
            {
                return KernelStatus.InvalidArgument;
            }
            ulong* frameList = (ulong*)PhysicalAllocator.PhysToVirt(vmo->FrameListPhys);
            ulong remaining = length;
            ulong srcCursor = vmoOffset;
            ulong dstCursor = 0;
            while (remaining > 0)
            {
                uint pageIdx = (uint)(srcCursor >> 12);
                ulong pageOff = srcCursor & (Page4K - 1);
                ulong chunk = Page4K - pageOff;
                if (chunk > remaining)
                {
                    chunk = remaining;
                }
                byte* src = (byte*)(PhysicalAllocator.PhysToVirt(frameList[pageIdx]) + pageOff);
                for (ulong i = 0; i < chunk; i++)
                {
                    dst[dstCursor + i] = src[i];
                }
                srcCursor += chunk;
                dstCursor += chunk;
                remaining -= chunk;
            }
            return KernelStatus.Ok;
        }

        /// <summary>Updates VMO ownership or derived-handle tracking atomically during a linear IPC HandleTransfer move.</summary>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <param name="isDerivedGrant">Non-zero when the transferred capability was derived via VmoGrant.</param>
        /// <param name="fromTaskId">One-based identifier of the sending task.</param>
        /// <param name="fromSlotIndex">Handle table slot index invalidated in the sending task.</param>
        /// <param name="toTaskId">One-based identifier of the receiving task.</param>
        /// <param name="toSlotIndex">Handle table slot index populated in the receiving task.</param>
        internal static void OnHandleTransferredLocked(
            uint vmoId,
            byte isDerivedGrant,
            uint fromTaskId,
            uint fromSlotIndex,
            uint toTaskId,
            uint toSlotIndex)
        {
            if (vmoId >= MaxVmos)
            {
                return;
            }
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo->Active == 0)
            {
                return;
            }
            if (isDerivedGrant != 0)
            {
                VmoDerivedHandleEntry* derived = GetDerivedPtr(vmoId);
                for (int i = 0; i < MaxDerivedPerVmo; i++)
                {
                    if (derived[i].Active != 0 && derived[i].TaskId == fromTaskId && derived[i].SlotIndex == fromSlotIndex)
                    {
                        derived[i].TaskId = toTaskId;
                        derived[i].SlotIndex = toSlotIndex;
                        return;
                    }
                }
                return;
            }
            if (vmo->OwnerTaskId == fromTaskId)
            {
                vmo->OwnerTaskId = toTaskId;
            }
        }

        /// <summary>Maps a slice of a VMO into a target task address space under TaskLock and VmoLock.</summary>
        /// <param name="caller">Task invoking VmoMap.</param>
        /// <param name="taskHandle">Target task capability handle, or 0 for <paramref name="caller"/> itself.</param>
        /// <param name="vmoHandle">Capability handle referencing the VMO to map.</param>
        /// <param name="vaddrHint">4 KiB-aligned Ring-3 virtual address inside the user VMO window.</param>
        /// <param name="offset">4 KiB-aligned byte offset into the VMO.</param>
        /// <param name="length">4 KiB-aligned mapping length in bytes.</param>
        /// <param name="prot">Requested page protection flags.</param>
        /// <param name="outMappedVaddr">Receives the mapped Ring-3 virtual base address on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus Map(
            TaskControlBlock* caller,
            ulong taskHandle,
            ulong vmoHandle,
            ulong vaddrHint,
            ulong offset,
            ulong length,
            MapProt prot,
            out ulong outMappedVaddr)
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                KernelStatus status = MapLocked(caller, taskHandle, vmoHandle, vaddrHint, offset, length, prot, allowSystemUserRange: false, out outMappedVaddr);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Maps a VMO slice while the caller holds both <see cref="TaskManager.TaskLock"/> and <see cref="VmoLock"/>.</summary>
        /// <param name="caller">Task invoking VmoMap.</param>
        /// <param name="taskHandle">Target task capability handle, or 0 for <paramref name="caller"/> itself.</param>
        /// <param name="vmoHandle">Capability handle referencing the VMO to map.</param>
        /// <param name="vaddrHint">4 KiB-aligned Ring-3 virtual address.</param>
        /// <param name="offset">4 KiB-aligned byte offset into the VMO.</param>
        /// <param name="length">4 KiB-aligned mapping length in bytes.</param>
        /// <param name="prot">Requested page protection flags.</param>
        /// <param name="allowSystemUserRange">True only for kernel-internal thread stack mappings above <see cref="UserMapMax"/>.</param>
        /// <param name="outMappedVaddr">Receives the mapped Ring-3 virtual base address on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus MapLocked(
            TaskControlBlock* caller,
            ulong taskHandle,
            ulong vmoHandle,
            ulong vaddrHint,
            ulong offset,
            ulong length,
            MapProt prot,
            bool allowSystemUserRange,
            out ulong outMappedVaddr)
        {
            outMappedVaddr = 0;

            bool wantWrite = (prot & MapProt.Write) != 0;
            bool wantExec = (prot & MapProt.Execute) != 0;
            bool wantRead = (prot & MapProt.Read) != 0;

            if (wantWrite && wantExec)
            {
                return KernelStatus.WxViolation;
            }
            if (!wantRead && !wantWrite && !wantExec)
            {
                return KernelStatus.InvalidArgument;
            }

            TaskControlBlock* targetTask;
            if (taskHandle == 0)
            {
                targetTask = caller;
            }
            else
            {
                if (!TaskManager.TryResolveHandleLocked(caller, taskHandle, ObjectKind.Task, out CapabilitySlot* taskSlot))
                {
                    return KernelStatus.InvalidHandle;
                }
                if ((taskSlot->Rights & RightsMask.Map) == 0)
                {
                    return KernelStatus.AccessDenied;
                }
                targetTask = TaskManager.GetTaskById(taskSlot->ObjectId);
                if (targetTask == null || targetTask->State == TaskState.Free || targetTask->State == TaskState.Killed)
                {
                    return KernelStatus.InvalidHandle;
                }
            }

            if (!TaskManager.TryResolveHandleLocked(caller, vmoHandle, ObjectKind.Vmo, out CapabilitySlot* vmoSlot))
            {
                return KernelStatus.InvalidHandle;
            }

            if ((vmoSlot->Rights & RightsMask.Map) == 0)
            {
                return KernelStatus.AccessDenied;
            }
            if (wantRead && (vmoSlot->Rights & RightsMask.Read) == 0)
            {
                return KernelStatus.AccessDenied;
            }
            if (wantWrite && (vmoSlot->Rights & RightsMask.Write) == 0)
            {
                return KernelStatus.AccessDenied;
            }
            if (wantExec && (vmoSlot->Rights & RightsMask.Execute) == 0)
            {
                return KernelStatus.AccessDenied;
            }

            VmoObject* vmo = GetVmoPtr(vmoSlot->ObjectId);
            if (vmo->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }
            if (vmo->Revoked != 0 && vmoSlot->IsDerivedGrant != 0)
            {
                return KernelStatus.Revoked;
            }

            if ((vaddrHint & (Page4K - 1)) != 0 || (offset & (Page4K - 1)) != 0 || (length & (Page4K - 1)) != 0 || length == 0)
            {
                return KernelStatus.InvalidArgument;
            }
            if (offset > vmo->ByteSize || length > vmo->ByteSize - offset)
            {
                return KernelStatus.InvalidArgument;
            }

            ulong maxAllowed = allowSystemUserRange ? SystemUserMapMax : UserMapMax;
            if (vaddrHint < PageTables.UserVirtMin || vaddrHint + length > maxAllowed || vaddrHint + length < vaddrHint)
            {
                return KernelStatus.InvalidArgument;
            }

            uint startPage = (uint)(offset >> 12);
            uint pageCount = (uint)(length >> 12);
            ulong* frameList = (ulong*)PhysicalAllocator.PhysToVirt(vmo->FrameListPhys);

            VmoMappingEntry* mappings = GetMappingsPtr(vmoSlot->ObjectId);
            int mapIdx = -1;
            for (int i = 0; i < MaxMappingsPerVmo; i++)
            {
                if (mappings[i].Active == 0)
                {
                    mapIdx = i;
                    break;
                }
            }
            if (mapIdx < 0)
            {
                return KernelStatus.OutOfMemory;
            }

            for (uint p = 0; p < pageCount; p++)
            {
                ulong vaddr = vaddrHint + ((ulong)p * Page4K);
                if (!PageTables.MapUser4K(targetTask->Pml4Physical, vaddr, frameList[startPage + p], wantWrite, wantExec))
                {
                    for (uint k = 0; k < p; k++)
                    {
                        PageTables.UnmapUser4K(targetTask->Pml4Physical, vaddrHint + ((ulong)k * Page4K));
                    }
                    return KernelStatus.OutOfMemory;
                }
            }

            mappings[mapIdx].Active = 1;
            mappings[mapIdx].TaskId = targetTask->TaskId;
            mappings[mapIdx].UserVirt = vaddrHint;
            mappings[mapIdx].PageCount = pageCount;
            mappings[mapIdx].IsDerivedGrant = vmoSlot->IsDerivedGrant;

            outMappedVaddr = vaddrHint;
            return KernelStatus.Ok;
        }

        /// <summary>Derives a monotonically attenuated VMO handle with a subset of source handle rights under TaskLock and VmoLock.</summary>
        /// <param name="caller">Task invoking VmoGrant.</param>
        /// <param name="vmoHandle">Source VMO capability handle with <see cref="RightsMask.Grant"/>.</param>
        /// <param name="restrictedRights">Requested rights bitmask, which must be a subset of the source rights.</param>
        /// <param name="outDerivedHandle">Receives the new attenuated capability handle on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus Grant(TaskControlBlock* caller, ulong vmoHandle, RightsMask restrictedRights, out ulong outDerivedHandle)
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                KernelStatus status = GrantLocked(caller, vmoHandle, restrictedRights, out outDerivedHandle);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Derives an attenuated VMO handle while the caller holds both TaskLock and VmoLock.</summary>
        /// <param name="caller">Task invoking VmoGrant.</param>
        /// <param name="vmoHandle">Source VMO capability handle with <see cref="RightsMask.Grant"/>.</param>
        /// <param name="restrictedRights">Requested rights bitmask, which must be a subset of the source rights.</param>
        /// <param name="outDerivedHandle">Receives the new attenuated capability handle on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus GrantLocked(TaskControlBlock* caller, ulong vmoHandle, RightsMask restrictedRights, out ulong outDerivedHandle)
        {
            outDerivedHandle = 0;
            if (!TaskManager.TryResolveHandleLocked(caller, vmoHandle, ObjectKind.Vmo, out CapabilitySlot* sourceSlot))
            {
                return KernelStatus.InvalidHandle;
            }
            if ((sourceSlot->Rights & RightsMask.Grant) == 0)
            {
                return KernelStatus.AccessDenied;
            }
            if (((byte)restrictedRights & ~(byte)sourceSlot->Rights) != 0)
            {
                return KernelStatus.AccessDenied;
            }

            uint vmoId = sourceSlot->ObjectId;
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }

            VmoDerivedHandleEntry* derived = GetDerivedPtr(vmoId);
            int dIdx = -1;
            for (int i = 0; i < MaxDerivedPerVmo; i++)
            {
                if (derived[i].Active == 0)
                {
                    dIdx = i;
                    break;
                }
            }
            if (dIdx < 0)
            {
                return KernelStatus.OutOfMemory;
            }

            if (!TaskManager.TryInsertHandleLocked(caller, ObjectKind.Vmo, restrictedRights, vmoId, 1, out ulong newHandle, out uint newSlotIndex))
            {
                return KernelStatus.OutOfMemory;
            }

            derived[dIdx].Active = 1;
            derived[dIdx].TaskId = caller->TaskId;
            derived[dIdx].SlotIndex = newSlotIndex;

            outDerivedHandle = newHandle;
            return KernelStatus.Ok;
        }

        /// <summary>Authoritatively revokes all derived handles and derived mappings for a VMO and issues TLB shootdowns.</summary>
        /// <param name="caller">Owner task invoking VmoRevoke.</param>
        /// <param name="vmoHandle">Non-derived VMO handle possessing <see cref="RightsMask.Manage"/>.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus Revoke(TaskControlBlock* caller, ulong vmoHandle)
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                KernelStatus status = RevokeLocked(caller, vmoHandle);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Revokes derived VMO handles and mappings while the caller holds both TaskLock and VmoLock.</summary>
        /// <param name="caller">Owner task invoking VmoRevoke.</param>
        /// <param name="vmoHandle">Non-derived VMO handle possessing <see cref="RightsMask.Manage"/>.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus RevokeLocked(TaskControlBlock* caller, ulong vmoHandle)
        {
            if (!TaskManager.TryResolveHandleLocked(caller, vmoHandle, ObjectKind.Vmo, out CapabilitySlot* slot))
            {
                return KernelStatus.InvalidHandle;
            }
            if ((slot->Rights & RightsMask.Manage) == 0 || slot->IsDerivedGrant != 0)
            {
                return KernelStatus.AccessDenied;
            }

            uint vmoId = slot->ObjectId;
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }

            vmo->Revoked = 1;
            ulong shootdownMask = 0;

            VmoMappingEntry* mappings = GetMappingsPtr(vmoId);
            for (int i = 0; i < MaxMappingsPerVmo; i++)
            {
                if (mappings[i].Active == 0 || mappings[i].IsDerivedGrant == 0)
                {
                    continue;
                }
                TaskControlBlock* targetTask = TaskManager.GetTaskById(mappings[i].TaskId);
                if (targetTask != null && targetTask->Pml4Physical != 0)
                {
                    shootdownMask |= targetTask->ActiveCpuMask;
                    for (uint p = 0; p < mappings[i].PageCount; p++)
                    {
                        PageTables.UnmapUser4K(targetTask->Pml4Physical, mappings[i].UserVirt + ((ulong)p * Page4K));
                    }
                }
                mappings[i].Active = 0;
            }

            VmoDerivedHandleEntry* derived = GetDerivedPtr(vmoId);
            for (int i = 0; i < MaxDerivedPerVmo; i++)
            {
                if (derived[i].Active == 0)
                {
                    continue;
                }
                TaskControlBlock* holder = TaskManager.GetTaskById(derived[i].TaskId);
                if (holder != null)
                {
                    TaskManager.InvalidateHandleSlotLocked(holder, derived[i].SlotIndex);
                }
                derived[i].Active = 0;
            }

            KernelPlatform.ShootdownTlb(shootdownMask, 0, fullFlush: true);
            return KernelStatus.Ok;
        }

        /// <summary>Clears mapping and derived handle references belonging to a task while holding TaskLock and VmoLock.</summary>
        /// <param name="taskId">Identifier of the destroyed task.</param>
        internal static void RemoveTaskReferencesLocked(uint taskId)
        {
            for (uint v = 0; v < MaxVmos; v++)
            {
                VmoObject* vmo = GetVmoPtr(v);
                if (vmo->Active == 0)
                {
                    continue;
                }
                VmoMappingEntry* mappings = GetMappingsPtr(v);
                for (int i = 0; i < MaxMappingsPerVmo; i++)
                {
                    if (mappings[i].Active != 0 && mappings[i].TaskId == taskId)
                    {
                        mappings[i].Active = 0;
                    }
                }
                VmoDerivedHandleEntry* derived = GetDerivedPtr(v);
                for (int i = 0; i < MaxDerivedPerVmo; i++)
                {
                    if (derived[i].Active != 0 && derived[i].TaskId == taskId)
                    {
                        derived[i].Active = 0;
                    }
                }
            }
        }

        /// <summary>Unmaps, revokes derived handles, and frees all frames for VMOs owned by <paramref name="ownerTaskId"/> while holding TaskLock and VmoLock.</summary>
        /// <param name="ownerTaskId">Identifier of the owning task being torn down.</param>
        internal static void DestroyOwnedByTaskLocked(uint ownerTaskId)
        {
            ulong shootdownMask = 0;
            for (uint v = 0; v < MaxVmos; v++)
            {
                VmoObject* vmo = GetVmoPtr(v);
                if (vmo->Active == 0 || vmo->OwnerTaskId != ownerTaskId)
                {
                    continue;
                }

                VmoMappingEntry* mappings = GetMappingsPtr(v);
                for (int i = 0; i < MaxMappingsPerVmo; i++)
                {
                    if (mappings[i].Active == 0)
                    {
                        continue;
                    }
                    TaskControlBlock* targetTask = TaskManager.GetTaskById(mappings[i].TaskId);
                    if (targetTask != null && targetTask->Pml4Physical != 0)
                    {
                        shootdownMask |= targetTask->ActiveCpuMask;
                        for (uint p = 0; p < mappings[i].PageCount; p++)
                        {
                            PageTables.UnmapUser4K(targetTask->Pml4Physical, mappings[i].UserVirt + ((ulong)p * Page4K));
                        }
                    }
                    mappings[i].Active = 0;
                }

                VmoDerivedHandleEntry* derived = GetDerivedPtr(v);
                for (int i = 0; i < MaxDerivedPerVmo; i++)
                {
                    if (derived[i].Active == 0)
                    {
                        continue;
                    }
                    TaskControlBlock* holder = TaskManager.GetTaskById(derived[i].TaskId);
                    if (holder != null)
                    {
                        TaskManager.InvalidateHandleSlotLocked(holder, derived[i].SlotIndex);
                    }
                    derived[i].Active = 0;
                }

                if (vmo->FrameListPhys != 0)
                {
                    ulong* frameList = (ulong*)PhysicalAllocator.PhysToVirt(vmo->FrameListPhys);
                    for (uint p = 0; p < vmo->PageCount; p++)
                    {
                        if (frameList[p] != 0)
                        {
                            PhysicalAllocator.FreeFrame4K(frameList[p]);
                        }
                    }
                    PhysicalAllocator.FreeFrame4K(vmo->FrameListPhys);
                }

                vmo->Active = 0;
                vmo->OwnerTaskId = 0;
                vmo->ByteSize = 0;
                vmo->PageCount = 0;
                vmo->Revoked = 0;
                vmo->FrameListPhys = 0;
            }
            if (shootdownMask != 0)
            {
                KernelPlatform.ShootdownTlb(shootdownMask, 0, fullFlush: true);
            }
        }
    }
}
