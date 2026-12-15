using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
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

        /// <summary>Zero-based starting page index inside the backing VMO.</summary>
        internal uint StartPage;

        /// <summary>Non-zero if this mapping was created via an attenuated derived VMO grant.</summary>
        internal byte IsDerivedGrant;

        /// <summary>Reserved alignment byte.</summary>
        internal byte Pad0;

        /// <summary>Reserved alignment word.</summary>
        internal ushort Pad1;

        /// <summary>Explicit 8-byte alignment padding.</summary>
        internal uint Pad2;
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

    /// <summary>Represents the kernel state of one Virtual Memory Object up to 64 MiB or one physical MMIO window.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct VmoObject
    {
        /// <summary>Non-zero when this VMO descriptor is active.</summary>
        internal uint Active;

        /// <summary>Task identifier that created and owns this VMO.</summary>
        internal uint OwnerTaskId;

        /// <summary>Total page-rounded byte length of the VMO.</summary>
        internal ulong ByteSize;

        /// <summary>Number of backing 4 KiB frames (1 to 16,384).</summary>
        internal uint PageCount;

        /// <summary>Non-zero once authoritative revocation has been invoked on this VMO.</summary>
        internal uint Revoked;

        /// <summary>Number of allocated 4 KiB frame-list metadata pages stored in <see cref="FrameListPages"/> (0 to 32).</summary>
        internal uint FrameListPageCount;

        /// <summary>Non-zero when this VMO is kernel-internal (PE sections or thread stacks) without a Ring-3 root handle.</summary>
        internal uint InternalOwned;

        /// <summary>Monotonically incremented generation counter preventing stale RingVmoId aliasing across VMO reuse.</summary>
        internal uint ObjectGeneration;

        /// <summary>Non-zero when any IOMMU DMA invalidation referencing this VMO timed out and backing frames must be quarantined on teardown.</summary>
        internal uint UnconfirmedDma;

        /// <summary>Count of active virtual mappings referencing this VMO.</summary>
        internal ushort ActiveMappingCount;

        /// <summary>Count of active derived capability handles referencing this VMO.</summary>
        internal ushort ActiveDerivedCount;

        /// <summary>Count of active hardware IOMMU DMA bindings referencing this VMO.</summary>
        internal ushort DmaBindCount;

        /// <summary>Non-zero when this physical MMIO VMO maps using PAT PA4 Write-Combining rather than UC.</summary>
        internal byte IsWriteCombining;

        /// <summary>Explicit alignment padding.</summary>
        internal byte PadCounts;

        /// <summary>Non-zero 4 KiB-aligned physical base address for non-RAM physical MMIO VMOs (such as UEFI GOP), or 0 for RAM VMOs.</summary>
        internal ulong MmioPhysBase;

        /// <summary>Inline backing frame addresses when <see cref="FrameListPageCount"/> is 0 (1..32 pages), or up to 32 4 KiB frame-list metadata page addresses.</summary>
        internal fixed ulong FrameListPages[32];
    }

    /// <summary>Static storage buffer holding up to 2048 <see cref="VmoObject"/> descriptors.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct VmoTableStorage
    {
        /// <summary>Raw byte backing store for the VMO descriptor array.</summary>
        internal fixed byte Bytes[2048 * 320];
    }

    /// <summary>Static storage buffer holding up to 64 <see cref="VmoMappingEntry"/> records per VMO.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct VmoMappingStorage
    {
        /// <summary>Raw byte backing store for the VMO mapping table.</summary>
        internal fixed byte Bytes[2048 * 64 * 32];
    }

    /// <summary>Static storage buffer holding up to 64 <see cref="VmoDerivedHandleEntry"/> records per VMO.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct VmoDerivedStorage
    {
        /// <summary>Raw byte backing store for the derived VMO handle table.</summary>
        internal fixed byte Bytes[2048 * 64 * 16];
    }

    /// <summary>Implements capability-checked Virtual Memory Object creation, mapping, attenuation, revocation, and shootdown-ordered teardown.</summary>
    internal static unsafe class VmoStore
    {
        /// <summary>Maximum number of concurrently active VMOs.</summary>
        internal const int MaxVmos = 2048;

        /// <summary>Maximum number of concurrent mappings tracked per VMO.</summary>
        internal const int MaxMappingsPerVmo = 64;

        /// <summary>Maximum number of derived handles tracked per VMO.</summary>
        internal const int MaxDerivedPerVmo = 64;

        /// <summary>Maximum number of 4 KiB frame-list pages per VMO (32 pages * 512 entries = 64 MiB).</summary>
        internal const uint MaxFrameListPagesPerVmo = 32u;

        /// <summary>Maximum number of 4 KiB backing pages supported per VMO (16,384 pages = 64 MiB).</summary>
        internal const uint MaxPagesPerVmo = MaxFrameListPagesPerVmo * 512u;

        /// <summary>Exclusive upper virtual address allowed for Ring-3 VmoMap calls, protecting kernel-managed thread stacks and trampoline.</summary>
        internal const ulong UserMapMax = 0x0000_7FFF_0000_0000UL;

        /// <summary>Exclusive upper virtual address allowed for kernel-internal thread stack VMO mappings.</summary>
        internal const ulong SystemUserMapMax = 0x0000_7FFF_FFFF_0000UL;

        /// <summary>Standard 4 KiB page size in bytes.</summary>
        private const ulong Page4K = 0x1000UL;

        /// <summary>Rank-3 IRQ-safe ticket spinlock protecting VMO descriptors, mappings, derived handles, and user page tables.</summary>
        internal static TicketSpinLock VmoLock;

        /// <summary>Static VMO descriptor table.</summary>
        internal static VmoTableStorage Vmos;

        /// <summary>Static VMO active mapping table.</summary>
        internal static VmoMappingStorage Mappings;

        /// <summary>Static VMO derived capability handle tracking table.</summary>
        internal static VmoDerivedStorage DerivedHandles;

        /// <summary>Roving allocation hint for <see cref="Vmos"/>.</summary>
        private static int _nextFreeVmo;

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

        /// <summary>Marks an active VMO as having unconfirmed hardware DMA invalidation so its backing frames are quarantined on destruction.</summary>
        /// <param name="vmoId">Zero-based VMO slot identifier.</param>
        internal static void MarkUnconfirmedDmaLocked(uint vmoId)
        {
            if (vmoId >= MaxVmos)
            {
                return;
            }
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo->Active != 0)
            {
                vmo->UnconfirmedDma = 1u;
            }
        }

        /// <summary>Increments the active DMA binding counter for <paramref name="vmoId"/> while holding VmoLock.</summary>
        /// <param name="vmoId">Zero-based VMO slot identifier.</param>
        internal static void OnDmaBoundLocked(uint vmoId)
        {
            if (vmoId < MaxVmos)
            {
                VmoObject* vmo = GetVmoPtr(vmoId);
                if (vmo->Active != 0)
                {
                    vmo->DmaBindCount++;
                }
            }
        }

        /// <summary>Decrements the active DMA binding counter for <paramref name="vmoId"/> while holding VmoLock.</summary>
        /// <param name="vmoId">Zero-based VMO slot identifier.</param>
        internal static void OnDmaUnboundLocked(uint vmoId)
        {
            if (vmoId < MaxVmos)
            {
                VmoObject* vmo = GetVmoPtr(vmoId);
                if (vmo->Active != 0 && vmo->DmaBindCount > 0)
                {
                    vmo->DmaBindCount--;
                }
            }
        }

        /// <summary>Returns the current object generation counter of an active VMO while holding VmoLock.</summary>
        /// <param name="vmoId">Zero-based VMO slot identifier.</param>
        /// <returns>Non-zero generation counter when active, or 0 otherwise.</returns>
        internal static uint GetVmoGenerationLocked(uint vmoId)
        {
            if (vmoId >= MaxVmos)
            {
                return 0u;
            }
            VmoObject* vmo = GetVmoPtr(vmoId);
            return vmo->Active != 0 ? vmo->ObjectGeneration : 0u;
        }

        /// <summary>Validates VMO liveness, generation, and minimum byte length and returns a higher-half pointer to page 0 while holding VmoLock.</summary>
        /// <param name="vmoId">Zero-based VMO slot identifier.</param>
        /// <param name="expectedGen">Expected object generation, or 0 to match any live generation.</param>
        /// <param name="minByteSize">Minimum required VMO byte length.</param>
        /// <returns>Higher-half virtual pointer to page 0, or null if validation failed.</returns>
        internal static byte* TryGetPageZeroVirtLocked(uint vmoId, uint expectedGen, ulong minByteSize)
        {
            if (vmoId >= MaxVmos)
            {
                return null;
            }
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo->Active == 0 ||
                vmo->MmioPhysBase != 0UL ||
                (expectedGen != 0u && vmo->ObjectGeneration != expectedGen) ||
                vmo->ByteSize < minByteSize ||
                vmo->PageCount == 0)
            {
                return null;
            }
            ulong phys0 = GetBackingFramePhys(vmo, 0u);
            return phys0 != 0 ? (byte*)PhysicalAllocator.PhysToVirt(phys0) : null;
        }

        /// <summary>Returns the page-rounded byte size of an active VMO while holding VmoLock.</summary>
        /// <param name="vmoId">Zero-based VMO slot identifier.</param>
        /// <returns>Byte size when active, or 0 otherwise.</returns>
        internal static ulong GetVmoByteSizeLocked(uint vmoId)
        {
            if (vmoId >= MaxVmos)
            {
                return 0UL;
            }
            VmoObject* vmo = GetVmoPtr(vmoId);
            return vmo->Active != 0 ? vmo->ByteSize : 0UL;
        }

        /// <summary>Reads the backing 4 KiB physical frame address for <paramref name="pageIndex"/> inside <paramref name="vmo"/>.</summary>
        /// <param name="vmo">Active VMO descriptor.</param>
        /// <param name="pageIndex">Zero-based backing page index below <see cref="VmoObject.PageCount"/>.</param>
        /// <returns>4 KiB-aligned physical backing frame address, or 0 if out of range.</returns>
        internal static ulong GetBackingFramePhys(VmoObject* vmo, uint pageIndex)
        {
            if (vmo == null || pageIndex >= vmo->PageCount)
            {
                return 0;
            }
            if (vmo->MmioPhysBase != 0UL)
            {
                return vmo->MmioPhysBase + ((ulong)pageIndex * Page4K);
            }
            if (vmo->FrameListPageCount == 0u)
            {
                return pageIndex < MaxFrameListPagesPerVmo ? vmo->FrameListPages[pageIndex] : 0;
            }
            uint listIdx = pageIndex >> 9;
            if (listIdx >= vmo->FrameListPageCount)
            {
                return 0;
            }
            ulong listPhys = vmo->FrameListPages[listIdx];
            if (listPhys == 0)
            {
                return 0;
            }
            ulong* listVirt = (ulong*)PhysicalAllocator.PhysToVirt(listPhys);
            return listVirt[pageIndex & 511u];
        }

        /// <summary>Writes the backing 4 KiB physical frame address for <paramref name="pageIndex"/> inside <paramref name="vmo"/>.</summary>
        /// <param name="vmo">Active VMO descriptor.</param>
        /// <param name="pageIndex">Zero-based backing page index.</param>
        /// <param name="framePhys">4 KiB-aligned physical backing frame address.</param>
        private static void SetBackingFramePhys(VmoObject* vmo, uint pageIndex, ulong framePhys)
        {
            if (vmo->FrameListPageCount == 0u)
            {
                vmo->FrameListPages[pageIndex] = framePhys;
                return;
            }
            uint listIdx = pageIndex >> 9;
            ulong* listVirt = (ulong*)PhysicalAllocator.PhysToVirt(vmo->FrameListPages[listIdx]);
            listVirt[pageIndex & 511u] = framePhys;
        }

        /// <summary>Zeroes all VMO descriptor, mapping, and derived handle tables.</summary>
        internal static void Reset()
        {
            fixed (TicketSpinLock* lk = &VmoLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.VmoTable);
                _nextFreeVmo = 0;
                fixed (VmoTableStorage* s = &Vmos)
                {
                    ulong* words = (ulong*)s->Bytes;
                    int totalWords = (MaxVmos * sizeof(VmoObject)) / 8;
                    for (int i = 0; i < totalWords; i++)
                    {
                        words[i] = 0UL;
                    }
                    for (uint v = 0; v < MaxVmos; v++)
                    {
                        GetVmoPtr(v)->ObjectGeneration = 1u;
                    }
                }
                fixed (VmoMappingStorage* s = &Mappings)
                {
                    ulong* words = (ulong*)s->Bytes;
                    int totalWords = (MaxVmos * MaxMappingsPerVmo * sizeof(VmoMappingEntry)) / 8;
                    for (int i = 0; i < totalWords; i++)
                    {
                        words[i] = 0UL;
                    }
                }
                fixed (VmoDerivedStorage* s = &DerivedHandles)
                {
                    ulong* words = (ulong*)s->Bytes;
                    int totalWords = (MaxVmos * MaxDerivedPerVmo * sizeof(VmoDerivedHandleEntry)) / 8;
                    for (int i = 0; i < totalWords; i++)
                    {
                        words[i] = 0UL;
                    }
                }
                IrqSpinLock.Release(lk, tok);
            }
        }

        /// <summary>Allocates backing frames and frame-list metadata pages for a new VMO descriptor while holding <see cref="VmoLock"/>.</summary>
        /// <param name="ownerTaskId">One-based owning task identifier.</param>
        /// <param name="byteLength">Requested byte length, rounded up to 4 KiB pages.</param>
        /// <param name="internalOwned">Non-zero for kernel-internal VMOs with no Ring-3 root handle.</param>
        /// <param name="outVmoId">Receives the zero-based VMO slot identifier on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        private static KernelStatus AllocateVmoDescriptorLocked(uint ownerTaskId, ulong byteLength, uint internalOwned, out uint outVmoId)
        {
            outVmoId = 0;
            if (ownerTaskId == 0 || byteLength == 0 || byteLength > (MaxPagesPerVmo * Page4K))
            {
                return KernelStatus.InvalidArgument;
            }

            uint pageCount = (uint)((byteLength + Page4K - 1) >> 12);
            if (pageCount == 0 || pageCount > MaxPagesPerVmo)
            {
                return KernelStatus.InvalidArgument;
            }
            uint listPageCount = pageCount <= MaxFrameListPagesPerVmo ? 0u : ((pageCount + 511u) >> 9);

            int freeId = -1;
            int start = _nextFreeVmo;
            if (start < 0 || start >= MaxVmos)
            {
                start = 0;
            }
            for (int off = 0; off < MaxVmos; off++)
            {
                int i = start + off;
                if (i >= MaxVmos)
                {
                    i -= MaxVmos;
                }
                if (GetVmoPtr((uint)i)->Active == 0)
                {
                    freeId = i;
                    _nextFreeVmo = (i + 1) < MaxVmos ? (i + 1) : 0;
                    break;
                }
            }
            if (freeId < 0)
            {
                return KernelStatus.OutOfMemory;
            }

            VmoObject* vmo = GetVmoPtr((uint)freeId);
            uint nextGen = vmo->ObjectGeneration + 1u;
            if (nextGen == 0u)
            {
                nextGen = 1u;
            }
            vmo->Active = 0;
            vmo->OwnerTaskId = 0;
            vmo->ByteSize = 0;
            vmo->PageCount = 0;
            vmo->Revoked = 0;
            vmo->FrameListPageCount = 0;
            vmo->InternalOwned = 0;
            vmo->ObjectGeneration = nextGen;
            vmo->UnconfirmedDma = 0;
            vmo->ActiveMappingCount = 0;
            vmo->ActiveDerivedCount = 0;
            vmo->DmaBindCount = 0;
            vmo->IsWriteCombining = 0;
            vmo->PadCounts = 0;
            vmo->MmioPhysBase = 0;

            for (uint l = 0; l < listPageCount; l++)
            {
                ulong listPhys = PhysicalAllocator.AllocZeroFrame4K();
                if (listPhys == 0)
                {
                    for (uint k = 0; k < l; k++)
                    {
                        PhysicalAllocator.FreeFrame4K(vmo->FrameListPages[k]);
                    }
                    ResetVmoDescriptorLocked(vmo, l, nextGen);
                    return KernelStatus.OutOfMemory;
                }
                vmo->FrameListPages[l] = listPhys;
            }
            vmo->FrameListPageCount = listPageCount;
            vmo->PageCount = pageCount;

            for (uint p = 0; p < pageCount; p++)
            {
                ulong frame = PhysicalAllocator.AllocZeroFrame4K();
                if (frame == 0)
                {
                    for (uint k = 0; k < p; k++)
                    {
                        PhysicalAllocator.FreeFrame4K(GetBackingFramePhys(vmo, k));
                    }
                    for (uint l = 0; l < listPageCount; l++)
                    {
                        PhysicalAllocator.FreeFrame4K(vmo->FrameListPages[l]);
                    }
                    uint usedSlots = listPageCount > 0u ? listPageCount : p;
                    ResetVmoDescriptorLocked(vmo, usedSlots, nextGen);
                    return KernelStatus.OutOfMemory;
                }
                SetBackingFramePhys(vmo, p, frame);
            }

            vmo->Active = 1;
            vmo->OwnerTaskId = ownerTaskId;
            vmo->ByteSize = (ulong)pageCount * Page4K;
            vmo->Revoked = 0;
            vmo->InternalOwned = internalOwned;
            TaskControlBlock* ownerTask = TaskManager.GetTaskById(ownerTaskId);
            if (ownerTask != null)
            {
                ownerTask->OwnedVmoCount++;
            }
            outVmoId = (uint)freeId;
            return KernelStatus.Ok;
        }

        /// <summary>Allocates a kernel-internal VMO owned by <paramref name="ownerTaskId"/> without consuming a Ring-3 handle slot.</summary>
        /// <param name="ownerTaskId">One-based owning task identifier.</param>
        /// <param name="byteLength">Requested byte length, rounded up to 4 KiB pages.</param>
        /// <param name="outVmoId">Receives the zero-based VMO slot identifier on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus CreateInternal(uint ownerTaskId, ulong byteLength, out uint outVmoId)
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                KernelStatus status = CreateInternalLocked(ownerTaskId, byteLength, out outVmoId);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Allocates a kernel-internal VMO while holding <see cref="TaskManager.TaskLock"/> and <see cref="VmoLock"/>.</summary>
        /// <param name="ownerTaskId">One-based owning task identifier.</param>
        /// <param name="byteLength">Requested byte length, rounded up to 4 KiB pages.</param>
        /// <param name="outVmoId">Receives the zero-based VMO slot identifier on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus CreateInternalLocked(uint ownerTaskId, ulong byteLength, out uint outVmoId)
        {
            return AllocateVmoDescriptorLocked(ownerTaskId, byteLength, internalOwned: 1u, out outVmoId);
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
            if (caller == null || flags != 0)
            {
                return KernelStatus.InvalidArgument;
            }
            if (!TaskManager.IsTaskAliveLocked(caller))
            {
                return KernelStatus.InvalidHandle;
            }

            KernelStatus allocStatus = AllocateVmoDescriptorLocked(caller->TaskId, byteLength, internalOwned: 0u, out uint vmoId);
            if (allocStatus != KernelStatus.Ok)
            {
                return allocStatus;
            }

            if (!TaskManager.TryInsertHandleLocked(caller, ObjectKind.Vmo, RightsMask.AllVmo, vmoId, 0, out ulong handle, out _))
            {
                DestroyVmoByIdLocked(vmoId);
                return KernelStatus.OutOfMemory;
            }

            outHandle = handle;
            return KernelStatus.Ok;
        }

        /// <summary>Creates a capability VMO backed by a contiguous physical MMIO region (such as UEFI GOP) without allocating or freeing RAM frames.</summary>
        /// <param name="owner">Task receiving the root physical MMIO VMO handle (Read, Write, Map, Grant, Transfer, Manage without Execute).</param>
        /// <param name="physBase">4 KiB-aligned non-zero physical base address of the MMIO window.</param>
        /// <param name="byteLength">Requested byte length rounded up to 4 KiB pages (up to 64 MiB).</param>
        /// <param name="writeCombining">True to map Ring-3 views with PAT PA4 Write-Combining, or false for strongly uncacheable UC.</param>
        /// <param name="outHandle">Receives the packed 64-bit capability handle on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus CreatePhysicalMmio(
            TaskControlBlock* owner,
            ulong physBase,
            ulong byteLength,
            bool writeCombining,
            out ulong outHandle)
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                KernelStatus status = CreatePhysicalMmioLocked(owner, physBase, byteLength, writeCombining, out outHandle);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Creates a physical MMIO VMO while holding <see cref="TaskManager.TaskLock"/> and <see cref="VmoLock"/>.</summary>
        /// <param name="owner">Task owning the new physical MMIO VMO.</param>
        /// <param name="physBase">4 KiB-aligned non-zero physical base address.</param>
        /// <param name="byteLength">Requested byte length rounded up to 4 KiB pages.</param>
        /// <param name="writeCombining">True for PAT PA4 Write-Combining, false for UC.</param>
        /// <param name="outHandle">Receives the packed 64-bit capability handle on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus CreatePhysicalMmioLocked(
            TaskControlBlock* owner,
            ulong physBase,
            ulong byteLength,
            bool writeCombining,
            out ulong outHandle)
        {
            outHandle = 0;
            if (owner == null || !TaskManager.IsTaskAliveLocked(owner))
            {
                return KernelStatus.InvalidHandle;
            }
            if (physBase == 0UL || (physBase & (Page4K - 1UL)) != 0UL || byteLength == 0UL || byteLength > (MaxPagesPerVmo * Page4K))
            {
                return KernelStatus.InvalidArgument;
            }
            uint pageCount = (uint)((byteLength + Page4K - 1UL) >> 12);
            ulong roundedBytes = (ulong)pageCount * Page4K;
            if (pageCount == 0u || pageCount > MaxPagesPerVmo || physBase + roundedBytes < physBase)
            {
                return KernelStatus.InvalidArgument;
            }

            int freeId = -1;
            int start = _nextFreeVmo;
            if (start < 0 || start >= MaxVmos)
            {
                start = 0;
            }
            for (int off = 0; off < MaxVmos; off++)
            {
                int i = start + off;
                if (i >= MaxVmos)
                {
                    i -= MaxVmos;
                }
                if (GetVmoPtr((uint)i)->Active == 0)
                {
                    freeId = i;
                    _nextFreeVmo = (i + 1) < MaxVmos ? (i + 1) : 0;
                    break;
                }
            }
            if (freeId < 0)
            {
                return KernelStatus.OutOfMemory;
            }

            VmoObject* vmo = GetVmoPtr((uint)freeId);
            uint nextGen = vmo->ObjectGeneration + 1u;
            if (nextGen == 0u)
            {
                nextGen = 1u;
            }
            ResetVmoDescriptorLocked(vmo, 0u, nextGen);
            vmo->Active = 1u;
            vmo->OwnerTaskId = owner->TaskId;
            vmo->ByteSize = roundedBytes;
            vmo->PageCount = pageCount;
            vmo->FrameListPageCount = 0u;
            vmo->IsWriteCombining = writeCombining ? (byte)1 : (byte)0;
            vmo->MmioPhysBase = physBase;
            owner->OwnedVmoCount++;

            RightsMask mmioRights = RightsMask.Read | RightsMask.Write | RightsMask.Map | RightsMask.Grant | RightsMask.Transfer | RightsMask.Manage;
            if (!TaskManager.TryInsertHandleLocked(owner, ObjectKind.Vmo, mmioRights, (uint)freeId, 0, out ulong handle, out _))
            {
                DestroyVmoByIdLocked((uint)freeId);
                return KernelStatus.OutOfMemory;
            }

            outHandle = handle;
            return KernelStatus.Ok;
        }

        /// <summary>Copies raw bytes to or from an active VMO addressed by <paramref name="vmoId"/> while holding VmoLock.</summary>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <param name="vmoOffset">Byte offset inside the VMO.</param>
        /// <param name="buffer">Caller buffer pointer.</param>
        /// <param name="length">Number of bytes to copy.</param>
        /// <param name="writeToVmo">True to write from <paramref name="buffer"/> into the VMO, or false to read from the VMO.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        private static KernelStatus CopyBytesByIdLocked(uint vmoId, ulong vmoOffset, byte* buffer, ulong length, bool writeToVmo)
        {
            if (length == 0)
            {
                return KernelStatus.Ok;
            }
            if (buffer == null || vmoId >= MaxVmos)
            {
                return KernelStatus.InvalidArgument;
            }
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }
            if (vmo->MmioPhysBase != 0UL)
            {
                return KernelStatus.InvalidArgument;
            }
            if (vmoOffset > vmo->ByteSize || length > vmo->ByteSize - vmoOffset)
            {
                return KernelStatus.InvalidArgument;
            }

            ulong remaining = length;
            ulong vmoCursor = vmoOffset;
            ulong bufCursor = 0;
            while (remaining > 0)
            {
                uint pageIdx = (uint)(vmoCursor >> 12);
                ulong pageOff = vmoCursor & (Page4K - 1);
                ulong chunk = Page4K - pageOff;
                if (chunk > remaining)
                {
                    chunk = remaining;
                }
                byte* pagePtr = (byte*)(PhysicalAllocator.PhysToVirt(GetBackingFramePhys(vmo, pageIdx)) + pageOff);
                if (writeToVmo)
                {
                    for (ulong i = 0; i < chunk; i++)
                    {
                        pagePtr[i] = buffer[bufCursor + i];
                    }
                }
                else
                {
                    for (ulong i = 0; i < chunk; i++)
                    {
                        buffer[bufCursor + i] = pagePtr[i];
                    }
                }
                vmoCursor += chunk;
                bufCursor += chunk;
                remaining -= chunk;
            }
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
            if (!TaskManager.TryResolveHandleLocked(caller, vmoHandle, ObjectKind.Vmo, out CapabilitySlot* vmoSlot))
            {
                return KernelStatus.InvalidHandle;
            }
            if ((vmoSlot->Rights & RightsMask.Write) == 0)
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
            return CopyBytesByIdLocked(vmoSlot->ObjectId, vmoOffset, src, length, writeToVmo: true);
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
            if (!TaskManager.TryResolveHandleLocked(caller, vmoHandle, ObjectKind.Vmo, out CapabilitySlot* vmoSlot))
            {
                return KernelStatus.InvalidHandle;
            }
            if ((vmoSlot->Rights & RightsMask.Read) == 0)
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
            return CopyBytesByIdLocked(vmoSlot->ObjectId, vmoOffset, dst, length, writeToVmo: false);
        }

        /// <summary>Copies raw bytes into an active VMO addressed by <paramref name="vmoId"/> under TaskLock and VmoLock.</summary>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <param name="vmoOffset">Destination byte offset inside the VMO.</param>
        /// <param name="src">Source byte buffer pointer.</param>
        /// <param name="length">Number of bytes to copy.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus WriteBytesById(uint vmoId, ulong vmoOffset, byte* src, ulong length)
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                KernelStatus status = CopyBytesByIdLocked(vmoId, vmoOffset, src, length, writeToVmo: true);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Copies raw bytes into an active VMO addressed by <paramref name="vmoId"/> while holding VmoLock.</summary>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <param name="vmoOffset">Destination byte offset inside the VMO.</param>
        /// <param name="src">Source byte buffer pointer.</param>
        /// <param name="length">Number of bytes to copy.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus WriteBytesByIdLocked(uint vmoId, ulong vmoOffset, byte* src, ulong length)
        {
            return CopyBytesByIdLocked(vmoId, vmoOffset, src, length, writeToVmo: true);
        }

        /// <summary>Reads raw bytes from an active VMO addressed by <paramref name="vmoId"/> under TaskLock and VmoLock.</summary>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <param name="vmoOffset">Source byte offset inside the VMO.</param>
        /// <param name="dst">Destination byte buffer pointer.</param>
        /// <param name="length">Number of bytes to read.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus ReadBytesById(uint vmoId, ulong vmoOffset, byte* dst, ulong length)
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                KernelStatus status = CopyBytesByIdLocked(vmoId, vmoOffset, dst, length, writeToVmo: false);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Reads raw bytes from an active VMO addressed by <paramref name="vmoId"/> while holding VmoLock.</summary>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <param name="vmoOffset">Source byte offset inside the VMO.</param>
        /// <param name="dst">Destination byte buffer pointer.</param>
        /// <param name="length">Number of bytes to read.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus ReadBytesByIdLocked(uint vmoId, ulong vmoOffset, byte* dst, ulong length)
        {
            return CopyBytesByIdLocked(vmoId, vmoOffset, dst, length, writeToVmo: false);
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
                        TaskControlBlock* fromTask = TaskManager.GetTaskById(fromTaskId);
                        if (fromTask != null && fromTask->VmoRefCount > 0)
                        {
                            fromTask->VmoRefCount--;
                        }
                        TaskControlBlock* toTask = TaskManager.GetTaskById(toTaskId);
                        if (toTask != null)
                        {
                            toTask->VmoRefCount++;
                        }
                        return;
                    }
                }
                return;
            }
            if (vmo->OwnerTaskId == fromTaskId)
            {
                vmo->OwnerTaskId = toTaskId;
                TaskControlBlock* fromTask = TaskManager.GetTaskById(fromTaskId);
                if (fromTask != null && fromTask->OwnedVmoCount > 0)
                {
                    fromTask->OwnedVmoCount--;
                }
                TaskControlBlock* toTask = TaskManager.GetTaskById(toTaskId);
                if (toTask != null)
                {
                    toTask->OwnedVmoCount++;
                }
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

        /// <summary>Maps a kernel-internal VMO by identifier into <paramref name="targetTask"/> under TaskLock and VmoLock.</summary>
        /// <param name="targetTask">Destination task address space.</param>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <param name="vaddrHint">4 KiB-aligned Ring-3 virtual address.</param>
        /// <param name="offset">4 KiB-aligned byte offset into the VMO.</param>
        /// <param name="length">4 KiB-aligned mapping length in bytes.</param>
        /// <param name="prot">Requested page protection flags.</param>
        /// <param name="allowSystemUserRange">True only for kernel-managed thread stacks above <see cref="UserMapMax"/>.</param>
        /// <param name="outMappedVaddr">Receives the mapped virtual base address on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus MapInternalById(
            TaskControlBlock* targetTask,
            uint vmoId,
            ulong vaddrHint,
            ulong offset,
            ulong length,
            MapProt prot,
            bool allowSystemUserRange,
            out ulong outMappedVaddr)
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                KernelStatus status = MapInternalByIdLocked(targetTask, vmoId, vaddrHint, offset, length, prot, allowSystemUserRange, out outMappedVaddr);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Maps a kernel-internal VMO by identifier while holding TaskLock and VmoLock.</summary>
        /// <param name="targetTask">Destination task address space.</param>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <param name="vaddrHint">4 KiB-aligned Ring-3 virtual address.</param>
        /// <param name="offset">4 KiB-aligned byte offset into the VMO.</param>
        /// <param name="length">4 KiB-aligned mapping length in bytes.</param>
        /// <param name="prot">Requested page protection flags.</param>
        /// <param name="allowSystemUserRange">True only for kernel-managed thread stacks above <see cref="UserMapMax"/>.</param>
        /// <param name="outMappedVaddr">Receives the mapped virtual base address on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus MapInternalByIdLocked(
            TaskControlBlock* targetTask,
            uint vmoId,
            ulong vaddrHint,
            ulong offset,
            ulong length,
            MapProt prot,
            bool allowSystemUserRange,
            out ulong outMappedVaddr)
        {
            outMappedVaddr = 0;
            if (targetTask == null || targetTask->Pml4Physical == 0 || vmoId >= MaxVmos)
            {
                return KernelStatus.InvalidArgument;
            }
            return MapCoreLocked(targetTask, vmoId, isDerivedGrant: 0, vaddrHint, offset, length, prot, allowSystemUserRange, out outMappedVaddr);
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
            if (!TaskManager.IsTaskAliveLocked(caller))
            {
                return KernelStatus.InvalidHandle;
            }

            bool isReplace = (prot & MapProt.Replace) != 0;
            MapProt baseProt = prot & ~MapProt.Replace;
            bool wantWrite = (baseProt & MapProt.Write) != 0;
            bool wantExec = (baseProt & MapProt.Execute) != 0;
            bool wantRead = (baseProt & MapProt.Read) != 0;

            if (wantWrite && wantExec)
            {
                return KernelStatus.WxViolation;
            }
            if ((prot & ~(MapProt.Read | MapProt.Write | MapProt.Execute | MapProt.Replace)) != 0)
            {
                return KernelStatus.InvalidArgument;
            }
            if (isReplace && baseProt == MapProt.None)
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
                if (targetTask == null ||
                    targetTask->ObjectGeneration != taskSlot->TargetGeneration ||
                    targetTask->State == TaskState.Free ||
                    targetTask->State == TaskState.Killed ||
                    targetTask->State == TaskState.Stopping ||
                    targetTask->State == TaskState.Frozen)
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
            if (prot != MapProt.None)
            {
                if ((vmoSlot->Rights & RightsMask.Read) == 0)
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
            }

            VmoObject* vmo = GetVmoPtr(vmoSlot->ObjectId);
            if (vmo->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }
            if (vmo->Revoked != 0 && vmoSlot->IsDerivedGrant != 0 && prot != MapProt.None)
            {
                return KernelStatus.Revoked;
            }

            if (prot == MapProt.None)
            {
                return UnmapViewLocked(targetTask, vmoSlot->ObjectId, vmoSlot->IsDerivedGrant, vaddrHint, offset, length, allowSystemUserRange, out outMappedVaddr);
            }
            if (isReplace)
            {
                return ReprotectViewLocked(targetTask, vmoSlot->ObjectId, vmoSlot->IsDerivedGrant, vaddrHint, offset, length, baseProt, allowSystemUserRange, out outMappedVaddr);
            }

            return MapCoreLocked(targetTask, vmoSlot->ObjectId, vmoSlot->IsDerivedGrant, vaddrHint, offset, length, baseProt, allowSystemUserRange, out outMappedVaddr);
        }

        /// <summary>Selectively unmaps an exact or subrange virtual mapping of <paramref name="vmoId"/> inside <paramref name="targetTask"/> while holding TaskLock and VmoLock.</summary>
        /// <param name="targetTask">Destination task control block.</param>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <param name="callerIsDerived">Non-zero when invoked through a derived grant handle.</param>
        /// <param name="vaddrHint">4 KiB-aligned Ring-3 virtual start address.</param>
        /// <param name="offset">4 KiB-aligned byte offset into the VMO.</param>
        /// <param name="length">4 KiB-aligned byte length to unmap.</param>
        /// <param name="allowSystemUserRange">True only for kernel-managed stack mappings.</param>
        /// <param name="outUnmappedVaddr">Receives <paramref name="vaddrHint"/> on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        private static KernelStatus UnmapViewLocked(
            TaskControlBlock* targetTask,
            uint vmoId,
            byte callerIsDerived,
            ulong vaddrHint,
            ulong offset,
            ulong length,
            bool allowSystemUserRange,
            out ulong outUnmappedVaddr)
        {
            outUnmappedVaddr = 0;
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo->Active == 0)
            {
                return KernelStatus.InvalidHandle;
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
            ulong reqEnd = vaddrHint + length;

            VmoMappingEntry* mappings = GetMappingsPtr(vmoId);
            ushort totalMaps = vmo->ActiveMappingCount;
            if (!TryVerifyContiguousSpanLocked(mappings, totalMaps, targetTask->TaskId, callerIsDerived, vaddrHint, reqEnd, startPage, out bool accessDenied))
            {
                return accessDenied ? KernelStatus.AccessDenied : KernelStatus.InvalidArgument;
            }

            int enclosingIdx = -1;
            int freeIdx = -1;
            ushort seenMaps = 0;
            for (int i = 0; i < MaxMappingsPerVmo; i++)
            {
                if ((enclosingIdx < 0 || freeIdx >= 0) && seenMaps >= totalMaps)
                {
                    break;
                }
                if (mappings[i].Active == 0)
                {
                    if (freeIdx < 0)
                    {
                        freeIdx = i;
                    }
                    continue;
                }
                seenMaps++;
                if (mappings[i].TaskId != targetTask->TaskId)
                {
                    continue;
                }
                ulong entryStart = mappings[i].UserVirt;
                ulong entryEnd = entryStart + ((ulong)mappings[i].PageCount * Page4K);
                if (entryStart < vaddrHint && entryEnd > reqEnd)
                {
                    enclosingIdx = i;
                }
            }
            if (enclosingIdx >= 0 && freeIdx < 0)
            {
                return KernelStatus.OutOfMemory;
            }

            for (uint p = 0; p < pageCount; p++)
            {
                PageTables.UnmapUser4K(
                    targetTask->Pml4Physical,
                    vaddrHint + ((ulong)p * Page4K),
                    flushLocalTlb: false,
                    mutationEpoch: &targetTask->Pml4MutationEpoch);
            }

            ushort remainingMaps = totalMaps;
            for (int i = 0; i < MaxMappingsPerVmo && remainingMaps > 0; i++)
            {
                if (mappings[i].Active == 0)
                {
                    continue;
                }
                remainingMaps--;
                if (mappings[i].TaskId != targetTask->TaskId)
                {
                    continue;
                }
                ulong mStart = mappings[i].UserVirt;
                ulong mEnd = mStart + ((ulong)mappings[i].PageCount * Page4K);
                if (mEnd <= vaddrHint || mStart >= reqEnd)
                {
                    continue;
                }
                bool hasLeft = vaddrHint > mStart;
                bool hasRight = reqEnd < mEnd;
                if (!hasLeft && !hasRight)
                {
                    mappings[i].Active = 0;
                    if (vmo->ActiveMappingCount > 0)
                    {
                        vmo->ActiveMappingCount--;
                    }
                    if (targetTask->VmoRefCount > 0)
                    {
                        targetTask->VmoRefCount--;
                    }
                }
                else if (!hasLeft && hasRight)
                {
                    uint trimPages = (uint)((reqEnd - mStart) >> 12);
                    mappings[i].UserVirt = reqEnd;
                    mappings[i].StartPage += trimPages;
                    mappings[i].PageCount -= trimPages;
                }
                else if (hasLeft && !hasRight)
                {
                    mappings[i].PageCount = (uint)((vaddrHint - mStart) >> 12);
                }
                else
                {
                    uint leftPages = (uint)((vaddrHint - mStart) >> 12);
                    uint rightPages = (uint)((mEnd - reqEnd) >> 12);
                    mappings[freeIdx].Active = 1;
                    mappings[freeIdx].TaskId = mappings[i].TaskId;
                    mappings[freeIdx].UserVirt = reqEnd;
                    mappings[freeIdx].PageCount = rightPages;
                    mappings[freeIdx].StartPage = startPage + pageCount;
                    mappings[freeIdx].IsDerivedGrant = mappings[i].IsDerivedGrant;
                    mappings[i].PageCount = leftPages;
                    vmo->ActiveMappingCount++;
                    targetTask->VmoRefCount++;
                    break;
                }
            }

            ulong* unlinkedTables = stackalloc ulong[32];
            uint unlinkedCount = targetTask->UserTableFrameCount > PageTables.UserTablePruneThreshold
                ? PageTables.UnlinkEmptyUserTablesInRange(
                    targetTask->Pml4Physical,
                    vaddrHint,
                    pageCount,
                    &targetTask->UserTableFrameCount,
                    unlinkedTables,
                    32u)
                : 0u;

            ulong shootdownMask = KernelPlatform.AtomicReadFencedU64(&targetTask->ActiveCpuMask);
            if (shootdownMask != 0)
            {
                KernelPlatform.ShootdownTlb(shootdownMask, vaddrHint, fullFlush: pageCount > 1u || unlinkedCount > 0u);
            }
            for (uint f = 0; f < unlinkedCount; f++)
            {
                PhysicalAllocator.FreeFrame4K(unlinkedTables[f]);
            }

            outUnmappedVaddr = vaddrHint;
            return KernelStatus.Ok;
        }

        /// <summary>Verifies that [<paramref name="vaddrHint"/>, <paramref name="reqEnd"/>) is fully covered by contiguous matching mapping records of one VMO.</summary>
        /// <param name="mappings">Mapping record table for the target VMO.</param>
        /// <param name="activeCount">Current active mapping count for early-exit bounds.</param>
        /// <param name="taskId">Target task identifier.</param>
        /// <param name="callerIsDerived">Non-zero when invoked through an attenuated derived VMO handle.</param>
        /// <param name="vaddrHint">Inclusive Ring-3 virtual start address.</param>
        /// <param name="reqEnd">Exclusive Ring-3 virtual end address.</param>
        /// <param name="startPage">Expected starting VMO page index at <paramref name="vaddrHint"/>.</param>
        /// <param name="accessDenied">Set to true if the span is covered but touches a root mapping via a derived handle.</param>
        /// <returns>True when the entire requested span is covered and permitted for the caller.</returns>
        private static bool TryVerifyContiguousSpanLocked(
            VmoMappingEntry* mappings,
            ushort activeCount,
            uint taskId,
            byte callerIsDerived,
            ulong vaddrHint,
            ulong reqEnd,
            uint startPage,
            out bool accessDenied)
        {
            accessDenied = false;
            ulong curVirt = vaddrHint;
            uint curPage = startPage;
            bool sawRoot = false;
            while (curVirt < reqEnd)
            {
                bool advanced = false;
                ushort seen = 0;
                for (int i = 0; i < MaxMappingsPerVmo && seen < activeCount; i++)
                {
                    if (mappings[i].Active == 0)
                    {
                        continue;
                    }
                    seen++;
                    if (mappings[i].TaskId != taskId)
                    {
                        continue;
                    }
                    ulong entryStart = mappings[i].UserVirt;
                    ulong entryEnd = entryStart + ((ulong)mappings[i].PageCount * Page4K);
                    if (curVirt >= entryStart && curVirt < entryEnd)
                    {
                        uint deltaPages = (uint)((curVirt - entryStart) >> 12);
                        if (mappings[i].StartPage + deltaPages != curPage)
                        {
                            return false;
                        }
                        if (mappings[i].IsDerivedGrant == 0)
                        {
                            sawRoot = true;
                        }
                        ulong nextVirt = entryEnd < reqEnd ? entryEnd : reqEnd;
                        curPage += (uint)((nextVirt - curVirt) >> 12);
                        curVirt = nextVirt;
                        advanced = true;
                        break;
                    }
                }
                if (!advanced)
                {
                    return false;
                }
            }
            if (callerIsDerived != 0 && sawRoot)
            {
                accessDenied = true;
                return false;
            }
            return true;
        }

        /// <summary>Updates W^X page protections in-place on an existing matching mapping of <paramref name="vmoId"/> inside <paramref name="targetTask"/> while holding TaskLock and VmoLock.</summary>
        /// <param name="targetTask">Destination task control block.</param>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <param name="callerIsDerived">Non-zero when invoked through a derived grant handle.</param>
        /// <param name="vaddrHint">4 KiB-aligned Ring-3 virtual start address.</param>
        /// <param name="offset">4 KiB-aligned byte offset into the VMO.</param>
        /// <param name="length">4 KiB-aligned byte length to reprotect.</param>
        /// <param name="baseProt">Validated target W^X protection mask without Replace.</param>
        /// <param name="allowSystemUserRange">True only for kernel-managed stack mappings.</param>
        /// <param name="outMappedVaddr">Receives <paramref name="vaddrHint"/> on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        private static KernelStatus ReprotectViewLocked(
            TaskControlBlock* targetTask,
            uint vmoId,
            byte callerIsDerived,
            ulong vaddrHint,
            ulong offset,
            ulong length,
            MapProt baseProt,
            bool allowSystemUserRange,
            out ulong outMappedVaddr)
        {
            outMappedVaddr = 0;
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo->Active == 0)
            {
                return KernelStatus.InvalidHandle;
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
            ulong reqEnd = vaddrHint + length;

            VmoMappingEntry* mappings = GetMappingsPtr(vmoId);
            if (!TryVerifyContiguousSpanLocked(mappings, vmo->ActiveMappingCount, targetTask->TaskId, callerIsDerived, vaddrHint, reqEnd, startPage, out bool accessDenied))
            {
                if (accessDenied)
                {
                    return KernelStatus.AccessDenied;
                }
                for (uint p = 0; p < pageCount; p++)
                {
                    if (PageTables.TryLookupUserPte(targetTask->Pml4Physical, vaddrHint + ((ulong)p * Page4K), out _))
                    {
                        return KernelStatus.Busy;
                    }
                }
                return KernelStatus.InvalidArgument;
            }

            bool wantWrite = (baseProt & MapProt.Write) != 0;
            bool wantExec = (baseProt & MapProt.Execute) != 0;
            if (vmo->MmioPhysBase != 0UL && wantExec)
            {
                return KernelStatus.AccessDenied;
            }
            for (uint p = 0; p < pageCount; p++)
            {
                ulong vaddr = vaddrHint + ((ulong)p * Page4K);
                ulong phys = GetBackingFramePhys(vmo, startPage + p);
                bool mapped = vmo->MmioPhysBase != 0UL
                    ? (vmo->IsWriteCombining != 0
                        ? PageTables.MapUserWc4K(targetTask->Pml4Physical, vaddr, phys, wantWrite, flushLocalTlb: false, mutationEpoch: &targetTask->Pml4MutationEpoch, userTableFrameCount: &targetTask->UserTableFrameCount)
                        : PageTables.MapUserMmio4K(targetTask->Pml4Physical, vaddr, phys, wantWrite, flushLocalTlb: false, mutationEpoch: &targetTask->Pml4MutationEpoch, userTableFrameCount: &targetTask->UserTableFrameCount))
                    : PageTables.MapUser4K(targetTask->Pml4Physical, vaddr, phys, wantWrite, wantExec, flushLocalTlb: false, mutationEpoch: &targetTask->Pml4MutationEpoch, userTableFrameCount: &targetTask->UserTableFrameCount);
                if (!mapped)
                {
                    return KernelStatus.OutOfMemory;
                }
            }

            ulong shootdownMask = KernelPlatform.AtomicReadFencedU64(&targetTask->ActiveCpuMask);
            if (shootdownMask != 0)
            {
                KernelPlatform.ShootdownTlb(shootdownMask, vaddrHint, fullFlush: pageCount > 1u);
            }

            outMappedVaddr = vaddrHint;
            return KernelStatus.Ok;
        }

        /// <summary>Validates alignment, range, W^X, and non-overlap before mapping backing pages of <paramref name="vmoId"/> into <paramref name="targetTask"/>.</summary>
        /// <param name="targetTask">Destination task control block.</param>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <param name="isDerivedGrant">Non-zero when mapped through an attenuated grant handle.</param>
        /// <param name="vaddrHint">4 KiB-aligned Ring-3 virtual address.</param>
        /// <param name="offset">4 KiB-aligned byte offset into the VMO.</param>
        /// <param name="length">4 KiB-aligned mapping length in bytes.</param>
        /// <param name="prot">Requested page protection flags.</param>
        /// <param name="allowSystemUserRange">True only for kernel-managed thread stacks above <see cref="UserMapMax"/>.</param>
        /// <param name="outMappedVaddr">Receives the mapped virtual address on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, <see cref="KernelStatus.Busy"/> on overlap, or another negative error code.</returns>
        private static KernelStatus MapCoreLocked(
            TaskControlBlock* targetTask,
            uint vmoId,
            byte isDerivedGrant,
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
            if ((prot & ~(MapProt.Read | MapProt.Write | MapProt.Execute)) != 0)
            {
                return KernelStatus.InvalidArgument;
            }
            if (!wantRead && !wantWrite && !wantExec)
            {
                return KernelStatus.InvalidArgument;
            }

            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }
            if (vmo->MmioPhysBase != 0UL && wantExec)
            {
                return KernelStatus.AccessDenied;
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

            VmoMappingEntry* mappings = GetMappingsPtr(vmoId);
            ulong reqEnd = vaddrHint + length;
            int mapIdx = -1;
            int leftIdx = -1;
            int rightIdx = -1;
            ushort totalMaps = vmo->ActiveMappingCount;
            ushort seenMaps = 0;
            for (int i = 0; i < MaxMappingsPerVmo; i++)
            {
                if (mapIdx >= 0 && seenMaps >= totalMaps)
                {
                    break;
                }
                if (mappings[i].Active == 0)
                {
                    if (mapIdx < 0)
                    {
                        mapIdx = i;
                    }
                    continue;
                }
                seenMaps++;
                if (mappings[i].TaskId != targetTask->TaskId || mappings[i].IsDerivedGrant != isDerivedGrant)
                {
                    continue;
                }
                ulong entryStart = mappings[i].UserVirt;
                ulong entryEnd = entryStart + ((ulong)mappings[i].PageCount * Page4K);
                if (entryEnd == vaddrHint && mappings[i].StartPage + mappings[i].PageCount == startPage)
                {
                    leftIdx = i;
                }
                else if (entryStart == reqEnd && startPage + pageCount == mappings[i].StartPage)
                {
                    rightIdx = i;
                }
            }
            if (leftIdx < 0 && rightIdx < 0 && mapIdx < 0)
            {
                return KernelStatus.OutOfMemory;
            }

            for (uint p = 0; p < pageCount; p++)
            {
                ulong vaddr = vaddrHint + ((ulong)p * Page4K);
                if (PageTables.TryLookupUserPte(targetTask->Pml4Physical, vaddr, out _))
                {
                    return KernelStatus.Busy;
                }
            }

            targetTask->TrampolineOnlyPt = 0;
            for (uint p = 0; p < pageCount; p++)
            {
                ulong vaddr = vaddrHint + ((ulong)p * Page4K);
                ulong phys = GetBackingFramePhys(vmo, startPage + p);
                bool mapped = vmo->MmioPhysBase != 0UL
                    ? (vmo->IsWriteCombining != 0
                        ? PageTables.MapUserWc4K(targetTask->Pml4Physical, vaddr, phys, wantWrite, flushLocalTlb: false, mutationEpoch: &targetTask->Pml4MutationEpoch, userTableFrameCount: &targetTask->UserTableFrameCount)
                        : PageTables.MapUserMmio4K(targetTask->Pml4Physical, vaddr, phys, wantWrite, flushLocalTlb: false, mutationEpoch: &targetTask->Pml4MutationEpoch, userTableFrameCount: &targetTask->UserTableFrameCount))
                    : PageTables.MapUser4K(targetTask->Pml4Physical, vaddr, phys, wantWrite, wantExec, flushLocalTlb: false, mutationEpoch: &targetTask->Pml4MutationEpoch, userTableFrameCount: &targetTask->UserTableFrameCount);
                if (!mapped)
                {
                    for (uint k = 0; k < p; k++)
                    {
                        PageTables.UnmapUser4K(
                            targetTask->Pml4Physical,
                            vaddrHint + ((ulong)k * Page4K),
                            flushLocalTlb: false,
                            mutationEpoch: &targetTask->Pml4MutationEpoch);
                    }
                    return KernelStatus.OutOfMemory;
                }
            }

            if (leftIdx >= 0 && rightIdx >= 0)
            {
                mappings[leftIdx].PageCount += pageCount + mappings[rightIdx].PageCount;
                mappings[rightIdx].Active = 0;
                if (vmo->ActiveMappingCount > 0)
                {
                    vmo->ActiveMappingCount--;
                }
                if (targetTask->VmoRefCount > 0)
                {
                    targetTask->VmoRefCount--;
                }
            }
            else if (leftIdx >= 0)
            {
                mappings[leftIdx].PageCount += pageCount;
            }
            else if (rightIdx >= 0)
            {
                mappings[rightIdx].UserVirt = vaddrHint;
                mappings[rightIdx].StartPage = startPage;
                mappings[rightIdx].PageCount += pageCount;
            }
            else
            {
                mappings[mapIdx].Active = 1;
                mappings[mapIdx].TaskId = targetTask->TaskId;
                mappings[mapIdx].UserVirt = vaddrHint;
                mappings[mapIdx].PageCount = pageCount;
                mappings[mapIdx].StartPage = startPage;
                mappings[mapIdx].IsDerivedGrant = isDerivedGrant;
                vmo->ActiveMappingCount++;
                targetTask->VmoRefCount++;
            }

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
            if (!TaskManager.IsTaskAliveLocked(caller))
            {
                return KernelStatus.InvalidHandle;
            }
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
            if (vmo->Revoked != 0)
            {
                return KernelStatus.Revoked;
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
            vmo->ActiveDerivedCount++;
            caller->VmoRefCount++;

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
            if (!TaskManager.IsTaskAliveLocked(caller))
            {
                return KernelStatus.InvalidHandle;
            }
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

            if (vmo->ActiveMappingCount > 0)
            {
                VmoMappingEntry* mappings = GetMappingsPtr(vmoId);
                ushort seenMaps = 0;
                ushort totalMaps = vmo->ActiveMappingCount;
                for (int i = 0; i < MaxMappingsPerVmo && seenMaps < totalMaps; i++)
                {
                    if (mappings[i].Active == 0)
                    {
                        continue;
                    }
                    seenMaps++;
                    if (mappings[i].IsDerivedGrant == 0 && mappings[i].TaskId == caller->TaskId)
                    {
                        continue;
                    }
                    TaskControlBlock* targetTask = TaskManager.GetTaskById(mappings[i].TaskId);
                    if (targetTask != null && targetTask->Pml4Physical != 0)
                    {
                        for (uint p = 0; p < mappings[i].PageCount; p++)
                        {
                            PageTables.UnmapUser4K(
                                targetTask->Pml4Physical,
                                mappings[i].UserVirt + ((ulong)p * Page4K),
                                flushLocalTlb: false,
                                mutationEpoch: &targetTask->Pml4MutationEpoch);
                        }
                        shootdownMask |= KernelPlatform.AtomicReadFencedU64(&targetTask->ActiveCpuMask);
                        if (targetTask->VmoRefCount > 0)
                        {
                            targetTask->VmoRefCount--;
                        }
                    }
                    mappings[i].Active = 0;
                    if (vmo->ActiveMappingCount > 0)
                    {
                        vmo->ActiveMappingCount--;
                    }
                }
            }

            if (vmo->ActiveDerivedCount > 0)
            {
                VmoDerivedHandleEntry* derived = GetDerivedPtr(vmoId);
                ushort remaining = vmo->ActiveDerivedCount;
                for (int i = 0; i < MaxDerivedPerVmo && remaining > 0; i++)
                {
                    if (derived[i].Active == 0)
                    {
                        continue;
                    }
                    remaining--;
                    TaskControlBlock* holder = TaskManager.GetTaskById(derived[i].TaskId);
                    if (holder != null)
                    {
                        TaskManager.InvalidateHandleSlotLocked(holder, derived[i].SlotIndex);
                        if (holder->VmoRefCount > 0)
                        {
                            holder->VmoRefCount--;
                        }
                    }
                    derived[i].Active = 0;
                }
                vmo->ActiveDerivedCount = 0;
            }

            bool dmaFlushed = vmo->DmaBindCount == 0 || IommuDomainStore.UnbindVmoDmaLocked(vmoId, derivedOnly: true);
            KernelPlatform.ShootdownTlb(shootdownMask, 0, fullFlush: true);
            return dmaFlushed ? KernelStatus.Ok : KernelStatus.HardwareError;
        }

        /// <summary>Closes a VMO capability handle, destroying the VMO with shootdown-before-free on root close and propagating HardwareError on unconfirmed DMA.</summary>
        /// <param name="caller">Task closing the handle.</param>
        /// <param name="slot">Validated VMO capability slot pointer.</param>
        /// <param name="slotIndex">Zero-based slot index inside <paramref name="caller"/>.</param>
        /// <returns><see cref="KernelStatus.Ok"/> once closed cleanly, or <see cref="KernelStatus.HardwareError"/> when DMA invalidation failed and frames were quarantined.</returns>
        internal static KernelStatus CloseVmoHandleLocked(TaskControlBlock* caller, CapabilitySlot* slot, uint slotIndex)
        {
            uint vmoId = slot->ObjectId;
            byte isDerived = slot->IsDerivedGrant;
            TaskManager.ClearSlotForLinearMoveLocked(caller, slotIndex);
            if (vmoId >= MaxVmos)
            {
                return KernelStatus.Ok;
            }
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo->Active == 0)
            {
                return KernelStatus.Ok;
            }
            if (isDerived != 0)
            {
                VmoDerivedHandleEntry* derived = GetDerivedPtr(vmoId);
                for (int i = 0; i < MaxDerivedPerVmo; i++)
                {
                    if (derived[i].Active != 0 && derived[i].TaskId == caller->TaskId && derived[i].SlotIndex == slotIndex)
                    {
                        derived[i].Active = 0;
                        if (vmo->ActiveDerivedCount > 0)
                        {
                            vmo->ActiveDerivedCount--;
                        }
                        if (caller->VmoRefCount > 0)
                        {
                            caller->VmoRefCount--;
                        }
                        break;
                    }
                }
                return KernelStatus.Ok;
            }
            return DestroyVmoByIdLocked(vmoId) ? KernelStatus.Ok : KernelStatus.HardwareError;
        }

        /// <summary>Unmaps all mappings of <paramref name="vmoId"/>, invalidates derived handles, shoots down TLBs, and frees physical frames.</summary>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        internal static void DestroyVmoById(uint vmoId)
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                DestroyVmoByIdLocked(vmoId);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
            }
        }

        /// <summary>Unmaps, shoots down TLBs, and frees or quarantines every physical frame belonging to <paramref name="vmoId"/> while holding TaskLock and VmoLock.</summary>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <returns>True when all hardware DMA invalidations for this VMO were confirmed, or false when backing frames had to be quarantined.</returns>
        internal static bool DestroyVmoByIdLocked(uint vmoId)
        {
            if (vmoId >= MaxVmos)
            {
                return true;
            }
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo->Active == 0)
            {
                return true;
            }

            bool dmaFlushed = vmo->DmaBindCount == 0 || IommuDomainStore.UnbindVmoDmaLocked(vmoId, derivedOnly: false);
            bool confirmed = dmaFlushed && vmo->UnconfirmedDma == 0u;
            ulong shootdownMask = UnmapAndInvalidateVmoLocked(vmoId);
            if (shootdownMask != 0)
            {
                KernelPlatform.ShootdownTlb(shootdownMask, 0, fullFlush: true);
            }
            FreeVmoFramesLocked(vmoId, vmo, quarantineBackingFrames: !confirmed);
            return confirmed;
        }

        /// <summary>Unmaps all active mappings and invalidates derived handles for <paramref name="vmoId"/>, returning the fenced active-CPU shootdown mask.</summary>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <returns>Bitmask of CPUs requiring TLB shootdown before physical frame release.</returns>
        private static ulong UnmapAndInvalidateVmoLocked(uint vmoId)
        {
            ulong shootdownMask = 0;
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo->ActiveMappingCount > 0)
            {
                VmoMappingEntry* mappings = GetMappingsPtr(vmoId);
                ushort remaining = vmo->ActiveMappingCount;
                for (int i = 0; i < MaxMappingsPerVmo && remaining > 0; i++)
                {
                    if (mappings[i].Active == 0)
                    {
                        continue;
                    }
                    remaining--;
                    TaskControlBlock* targetTask = TaskManager.GetTaskById(mappings[i].TaskId);
                    if (targetTask != null && targetTask->Pml4Physical != 0)
                    {
                        for (uint p = 0; p < mappings[i].PageCount; p++)
                        {
                            PageTables.UnmapUser4K(
                                targetTask->Pml4Physical,
                                mappings[i].UserVirt + ((ulong)p * Page4K),
                                flushLocalTlb: false,
                                mutationEpoch: &targetTask->Pml4MutationEpoch);
                        }
                        shootdownMask |= KernelPlatform.AtomicReadFencedU64(&targetTask->ActiveCpuMask);
                        if (targetTask->VmoRefCount > 0)
                        {
                            targetTask->VmoRefCount--;
                        }
                    }
                    mappings[i].Active = 0;
                }
                vmo->ActiveMappingCount = 0;
            }

            if (vmo->ActiveDerivedCount > 0)
            {
                VmoDerivedHandleEntry* derived = GetDerivedPtr(vmoId);
                ushort remaining = vmo->ActiveDerivedCount;
                for (int i = 0; i < MaxDerivedPerVmo && remaining > 0; i++)
                {
                    if (derived[i].Active == 0)
                    {
                        continue;
                    }
                    remaining--;
                    TaskControlBlock* holder = TaskManager.GetTaskById(derived[i].TaskId);
                    if (holder != null)
                    {
                        TaskManager.InvalidateHandleSlotLocked(holder, derived[i].SlotIndex);
                        if (holder->VmoRefCount > 0)
                        {
                            holder->VmoRefCount--;
                        }
                    }
                    derived[i].Active = 0;
                }
                vmo->ActiveDerivedCount = 0;
            }

            return shootdownMask;
        }

        /// <summary>Resets a VMO descriptor's header fields and active <see cref="VmoObject.FrameListPages"/> slots without touching cold tail cache lines.</summary>
        /// <param name="vmo">Target VMO descriptor pointer.</param>
        /// <param name="usedSlots">Number of leading <see cref="VmoObject.FrameListPages"/> slots written for this VMO.</param>
        /// <param name="nextGen">Next non-zero object generation counter to retain in the freed slot.</param>
        private static void ResetVmoDescriptorLocked(VmoObject* vmo, uint usedSlots, uint nextGen)
        {
            uint clearCount = usedSlots <= MaxFrameListPagesPerVmo ? usedSlots : MaxFrameListPagesPerVmo;
            for (uint i = 0; i < clearCount; i++)
            {
                vmo->FrameListPages[i] = 0;
            }
            vmo->Active = 0;
            vmo->OwnerTaskId = 0;
            vmo->ByteSize = 0;
            vmo->PageCount = 0;
            vmo->Revoked = 0;
            vmo->FrameListPageCount = 0;
            vmo->InternalOwned = 0;
            vmo->ObjectGeneration = nextGen;
            vmo->UnconfirmedDma = 0;
            vmo->ActiveMappingCount = 0;
            vmo->ActiveDerivedCount = 0;
            vmo->DmaBindCount = 0;
            vmo->IsWriteCombining = 0;
            vmo->PadCounts = 0;
            vmo->MmioPhysBase = 0;
        }

        /// <summary>Frees or quarantines physical backing frames and frees frame-list metadata pages owned by <paramref name="vmo"/>.</summary>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <param name="vmo">Active VMO descriptor whose mappings have already been shot down.</param>
        /// <param name="quarantineBackingFrames">True when an IOMMU IOTLB flush failed and backing frames must be quarantined against reuse.</param>
        private static void FreeVmoFramesLocked(uint vmoId, VmoObject* vmo, bool quarantineBackingFrames)
        {
            uint ownerTaskId = vmo->OwnerTaskId;
            if (ownerTaskId != 0)
            {
                TaskControlBlock* owner = TaskManager.GetTaskById(ownerTaskId);
                if (owner != null && owner->OwnedVmoCount > 0)
                {
                    owner->OwnedVmoCount--;
                }
            }
            uint nextGen = vmo->ObjectGeneration + 1u;
            if (nextGen == 0u)
            {
                nextGen = 1u;
            }
            uint usedSlots = 0u;
            if (vmo->MmioPhysBase == 0UL)
            {
                usedSlots = vmo->FrameListPageCount > 0u ? vmo->FrameListPageCount : vmo->PageCount;
                for (uint p = 0; p < vmo->PageCount; p++)
                {
                    ulong frame = GetBackingFramePhys(vmo, p);
                    if (frame != 0)
                    {
                        if (quarantineBackingFrames)
                        {
                            IommuDomainStore.QuarantineUnconfirmedFrame(frame);
                        }
                        else
                        {
                            PhysicalAllocator.FreeFrame4K(frame);
                        }
                    }
                }
                for (uint l = 0; l < vmo->FrameListPageCount; l++)
                {
                    if (vmo->FrameListPages[l] != 0)
                    {
                        PhysicalAllocator.FreeFrame4K(vmo->FrameListPages[l]);
                    }
                }
            }
            ResetVmoDescriptorLocked(vmo, usedSlots, nextGen);
            _nextFreeVmo = (int)vmoId;
        }

        /// <summary>Clears mapping and derived handle references belonging to a task while holding TaskLock and VmoLock.</summary>
        /// <param name="taskId">Identifier of the destroyed task.</param>
        internal static void RemoveTaskReferencesLocked(uint taskId)
        {
            TaskControlBlock* task = TaskManager.GetTaskById(taskId);
            if (task != null && task->VmoRefCount == 0)
            {
                return;
            }
            for (uint v = 0; v < MaxVmos; v++)
            {
                VmoObject* vmo = GetVmoPtr(v);
                if (vmo->Active == 0)
                {
                    continue;
                }
                if (vmo->ActiveMappingCount > 0)
                {
                    VmoMappingEntry* mappings = GetMappingsPtr(v);
                    for (int i = 0; i < MaxMappingsPerVmo; i++)
                    {
                        if (mappings[i].Active != 0 && mappings[i].TaskId == taskId)
                        {
                            mappings[i].Active = 0;
                            if (vmo->ActiveMappingCount > 0)
                            {
                                vmo->ActiveMappingCount--;
                            }
                        }
                    }
                }
                if (vmo->ActiveDerivedCount > 0)
                {
                    VmoDerivedHandleEntry* derived = GetDerivedPtr(v);
                    for (int i = 0; i < MaxDerivedPerVmo; i++)
                    {
                        if (derived[i].Active != 0 && derived[i].TaskId == taskId)
                        {
                            derived[i].Active = 0;
                            if (vmo->ActiveDerivedCount > 0)
                            {
                                vmo->ActiveDerivedCount--;
                            }
                        }
                    }
                }
            }
            if (task != null)
            {
                task->VmoRefCount = 0;
            }
        }

        /// <summary>Unmaps, shoots down TLBs, and frees or quarantines physical frames for all VMOs owned by <paramref name="ownerTaskId"/>.</summary>
        /// <param name="ownerTaskId">Identifier of the owning task being torn down.</param>
        /// <returns>True when all hardware DMA invalidations for owned VMOs were confirmed, or false when any frames had to be quarantined.</returns>
        internal static bool DestroyOwnedByTaskLocked(uint ownerTaskId)
        {
            TaskControlBlock* owner = TaskManager.GetTaskById(ownerTaskId);
            if (owner != null && owner->OwnedVmoCount == 0)
            {
                return true;
            }
            bool allSynced = true;
            ulong shootdownMask = 0;
            for (uint v = 0; v < MaxVmos; v++)
            {
                VmoObject* vmo = GetVmoPtr(v);
                if (vmo->Active == 0 || vmo->OwnerTaskId != ownerTaskId)
                {
                    continue;
                }
                bool dmaOk = vmo->DmaBindCount == 0 || IommuDomainStore.UnbindVmoDmaLocked(v, derivedOnly: false);
                if (!dmaOk || vmo->UnconfirmedDma != 0u)
                {
                    vmo->UnconfirmedDma = 1u;
                    allSynced = false;
                }
                shootdownMask |= UnmapAndInvalidateVmoLocked(v);
            }

            if (shootdownMask != 0)
            {
                KernelPlatform.ShootdownTlb(shootdownMask, 0, fullFlush: true);
            }

            for (uint v = 0; v < MaxVmos; v++)
            {
                VmoObject* vmo = GetVmoPtr(v);
                if (vmo->Active == 0 || vmo->OwnerTaskId != ownerTaskId)
                {
                    continue;
                }
                FreeVmoFramesLocked(v, vmo, quarantineBackingFrames: vmo->UnconfirmedDma != 0u);
            }
            return allSynced;
        }
    }
}
