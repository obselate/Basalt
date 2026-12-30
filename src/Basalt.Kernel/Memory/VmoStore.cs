using System.Runtime.InteropServices;
using Basalt.Kernel.Arch;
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

        /// <summary>Starting 4 KB-aligned Ring-3 virtual address of the mapping.</summary>
        internal ulong UserVirt;

        /// <summary>Number of contiguous 4 KB pages mapped.</summary>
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

    /// <summary>Represents one demand-paged 4 KB overflow block storing up to 127 <see cref="VmoMappingEntry"/> records for a VMO.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct VmoMappingBlock
    {
        /// <summary>4 KB physical address of the next overflow block in the chain, or 0 at tail.</summary>
        internal ulong NextBlockPhys;

        /// <summary>Number of currently active <see cref="VmoMappingEntry"/> records in this block (0 to 127).</summary>
        internal uint LiveCount;

        /// <summary>One-based hierarchical quota group charged for this 4 KB overflow block, or 0 if unconstrained.</summary>
        internal uint ChargedQuotaGroupId;

        /// <summary>Raw byte backing store for 127 32-byte <see cref="VmoMappingEntry"/> records.</summary>
        internal fixed byte Entries[127 * 32];
    }

    /// <summary>Represents one demand-paged 4 KB overflow block storing up to 255 <see cref="VmoDerivedHandleEntry"/> records for a VMO.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct VmoDerivedBlock
    {
        /// <summary>4 KB physical address of the next overflow block in the chain, or 0 at tail.</summary>
        internal ulong NextBlockPhys;

        /// <summary>Number of currently active <see cref="VmoDerivedHandleEntry"/> records in this block (0 to 255).</summary>
        internal uint LiveCount;

        /// <summary>One-based hierarchical quota group charged for this 4 KB overflow block, or 0 if unconstrained.</summary>
        internal uint ChargedQuotaGroupId;

        /// <summary>Raw byte backing store for 255 16-byte <see cref="VmoDerivedHandleEntry"/> records.</summary>
        internal fixed byte Entries[255 * 16];
    }

    /// <summary>Represents the kernel state of one Virtual Memory Object up to 32 GB RAM (3-depth radix) or 64 GB physical MMIO with inline plus demand-paged mapping and derived chains.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct VmoObject
    {
        /// <summary>Non-zero when this VMO descriptor is active.</summary>
        internal uint Active;

        /// <summary>Task identifier that created and owns this VMO.</summary>
        internal uint OwnerTaskId;

        /// <summary>Total page-rounded byte length of the VMO.</summary>
        internal ulong ByteSize;

        /// <summary>Number of backing 4 KB pages (up to 8,388,608 RAM or 16,777,216 MMIO).</summary>
        internal uint PageCount;

        /// <summary>Non-zero once authoritative revocation has been invoked on this VMO.</summary>
        internal uint Revoked;

        /// <summary>Count of leading entries populated in <see cref="FrameListPages"/> (inline frames for depth 0, L0 pages for depth 1, L1 directory pages for depth 2).</summary>
        internal uint TopRadixSlots;

        /// <summary>Non-zero when this VMO is kernel-internal (PE sections or thread stacks) without a Ring-3 root handle.</summary>
        internal uint InternalOwned;

        /// <summary>Monotonically incremented generation counter preventing stale RingVmoId aliasing across VMO reuse.</summary>
        internal uint ObjectGeneration;

        /// <summary>Non-zero when any IOMMU DMA invalidation referencing this VMO timed out and backing frames must be quarantined on teardown.</summary>
        internal uint UnconfirmedDma;

        /// <summary>Count of active virtual mappings referencing this VMO across inline and overflow blocks.</summary>
        internal uint ActiveMappingCount;

        /// <summary>Count of active derived capability handles referencing this VMO across inline and overflow blocks.</summary>
        internal uint ActiveDerivedCount;

        /// <summary>Exact count of 4 KB metadata pages owned by this VMO (radix L0/L1 pages plus mapping and derived overflow blocks).</summary>
        internal uint MetadataPageCount;

        /// <summary>Count of active hardware IOMMU DMA bindings referencing this VMO.</summary>
        internal ushort DmaBindCount;

        /// <summary>Radix tree depth for RAM VMOs (0 for inline up to 32 pages, 1 for up to 64 MB, 2 for up to 32 GB).</summary>
        internal byte RadixDepth;

        /// <summary>Non-zero when this physical MMIO VMO maps using PAT PA4 Write-Combining rather than UC.</summary>
        internal byte IsWriteCombining;

        /// <summary>Non-zero 4 KB-aligned physical base address for non-RAM physical MMIO VMOs (such as UEFI GOP), or 0 for RAM VMOs.</summary>
        internal ulong MmioPhysBase;

        /// <summary>Physical head pointer of the demand-paged <see cref="VmoMappingBlock"/> overflow chain, or 0 when empty.</summary>
        internal ulong MappingOverflowHeadPhys;

        /// <summary>Physical head pointer of the demand-paged <see cref="VmoDerivedBlock"/> overflow chain, or 0 when empty.</summary>
        internal ulong DerivedOverflowHeadPhys;

        /// <summary>One-based hierarchical quota group permanently charged for this VMO's backing and radix frames until destruction, or 0 if unconstrained.</summary>
        internal uint ChargedQuotaGroupId;

        /// <summary>Non-zero once this VMO has been mapped into at least one address space during its current generation.</summary>
        internal uint EverMapped;

        /// <summary>Exact count of backing plus radix metadata 4 KB frames charged to <see cref="ChargedQuotaGroupId"/>.</summary>
        internal ulong ChargedFrameCount;

        /// <summary>Count of leading backing 4 KB pages currently populated in the radix tree (equals <see cref="PageCount"/> once <see cref="Initializing"/> is 0).</summary>
        internal uint AllocatedBackingPages;

        /// <summary>Non-zero while bulk frame allocation and out-of-lock zeroing are still in progress before Ring-3 handle publication.</summary>
        internal byte Initializing;

        /// <summary>Non-zero when owning task teardown aborted an in-flight <see cref="Initializing"/> VMO so the creator thread reclaims it on re-acquire.</summary>
        internal byte AbortedInit;

        /// <summary>Explicit alignment padding.</summary>
        internal ushort InitPad;

        /// <summary>Count of active out-of-lock TLB shootdowns referencing this VMO descriptor.</summary>
        internal uint InFlightShootdowns;

        /// <summary>Explicit alignment padding keeping <see cref="FrameListPages"/> 8-byte aligned.</summary>
        internal uint ShootdownPad;

        /// <summary>Top-level radix slots: inline backing frame addresses (depth 0), L0 frame-list pages (depth 1), or L1 directory pages (depth 2).</summary>
        internal fixed ulong FrameListPages[32];

        /// <summary>Four inline 32-byte <see cref="VmoMappingEntry"/> slots avoiding overflow allocation for typical VMOs.</summary>
        internal fixed byte InlineMappings[4 * 32];

        /// <summary>Four inline 16-byte <see cref="VmoDerivedHandleEntry"/> slots avoiding overflow allocation for typical VMOs.</summary>
        internal fixed byte InlineDerived[4 * 16];
    }

    /// <summary>Captures detached TLB shootdowns and physical 4 KB frames executed strictly outside TaskLock and VmoLock.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct DeferredVmoRelease
    {
        /// <summary>Maximum number of detached 4 KB frames carried in one stack-allocated release batch.</summary>
        internal const int MaxDeferredFrames = 32;

        /// <summary>Physical addresses of detached 4 KB frames awaiting post-lock zeroing and return.</summary>
        internal fixed ulong Frames[MaxDeferredFrames];

        /// <summary>Number of valid entries stored in <see cref="Frames"/>.</summary>
        internal uint FrameCount;

        /// <summary>True when <see cref="PhysicalAllocator.BeginDeferredFree"/> was incremented for this batch.</summary>
        internal bool HasDeferredFree;

        /// <summary>True when a synchronous TLB shootdown must run before returning or freeing frames.</summary>
        internal bool HasShootdown;

        /// <summary>True when the shootdown requires a full non-global flush rather than a range invalidation.</summary>
        internal bool FullFlush;

        /// <summary>True when the local CPU context tag epoch may be restored after a range shootdown.</summary>
        internal bool RestoreLocalTag;

        /// <summary>Active 64-bit word count of <see cref="ShootdownMask"/>.</summary>
        internal int CpuWords;

        /// <summary>Starting virtual address invalidated when <see cref="FullFlush"/> is false.</summary>
        internal ulong ShootdownVaddr;

        /// <summary>Number of contiguous 4 KB pages invalidated when <see cref="FullFlush"/> is false.</summary>
        internal uint ShootdownPages;

        /// <summary>Captured object generation of <see cref="RestoreTask"/>.</summary>
        internal uint RestoreTaskGen;

        /// <summary>Captured post-mutation PML4 epoch of <see cref="RestoreTask"/>.</summary>
        internal ulong RestorePostEpoch;

        /// <summary>Optional single task whose <see cref="TaskControlBlock.InFlightShootdowns"/> counter was incremented.</summary>
        internal TaskControlBlock* RestoreTask;

        /// <summary>Optional live VMO descriptor whose <see cref="VmoObject.InFlightShootdowns"/> counter was incremented.</summary>
        internal VmoObject* ShootdownVmo;

        /// <summary>Number of additional unique tasks recorded in <see cref="ExtraTask0"/> through <see cref="ExtraTask2"/>.</summary>
        internal uint ExtraTaskCount;

        /// <summary>Explicit alignment padding.</summary>
        internal uint ExtraTaskPad;

        /// <summary>First additional task whose <see cref="TaskControlBlock.InFlightShootdowns"/> counter was incremented.</summary>
        internal TaskControlBlock* ExtraTask0;

        /// <summary>Second additional task whose <see cref="TaskControlBlock.InFlightShootdowns"/> counter was incremented.</summary>
        internal TaskControlBlock* ExtraTask1;

        /// <summary>Third additional task whose <see cref="TaskControlBlock.InFlightShootdowns"/> counter was incremented.</summary>
        internal TaskControlBlock* ExtraTask2;

        /// <summary>Multi-word bitmask of logical CPUs requiring synchronous TLB invalidation.</summary>
        internal CpuMask ShootdownMask;
    }

    /// <summary>Captures up to four distinct tasks affected by a multi-mapping TLB shootdown before falling back to synchronous execution.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct ShootdownTaskSet
    {
        /// <summary>First recorded unique task control block.</summary>
        internal TaskControlBlock* Task0;

        /// <summary>Second recorded unique task control block.</summary>
        internal TaskControlBlock* Task1;

        /// <summary>Third recorded unique task control block.</summary>
        internal TaskControlBlock* Task2;

        /// <summary>Fourth recorded unique task control block.</summary>
        internal TaskControlBlock* Task3;

        /// <summary>Number of unique tasks stored in <see cref="Task0"/> through <see cref="Task3"/>.</summary>
        internal uint Count;

        /// <summary>True when more than four distinct tasks were affected, requiring synchronous shootdown.</summary>
        internal bool Overflow;
    }

    /// <summary>Implements capability-checked Virtual Memory Object creation, mapping, attenuation, revocation, and shootdown-ordered teardown.</summary>
    internal static unsafe class VmoStore
    {
        /// <summary>Spins until all out-of-lock TLB shootdowns referencing <paramref name="vmo"/> finish.</summary>
        /// <param name="vmo">Target VMO descriptor.</param>
        private static void WaitVmoInFlightShootdowns(VmoObject* vmo)
        {
            if (vmo == null)
            {
                return;
            }
            while (KernelPlatform.AtomicLoadAcquireU32(&vmo->InFlightShootdowns) != 0u)
            {
                KernelPlatform.PollIpiWhileSpinningIrqsDisabled();
                KernelPlatform.SpinPause();
            }
        }

        /// <summary>Spins until all out-of-lock TLB shootdowns referencing <paramref name="task"/> finish.</summary>
        /// <param name="task">Target task control block.</param>
        private static void WaitTaskInFlightShootdowns(TaskControlBlock* task)
        {
            if (task == null)
            {
                return;
            }
            while (KernelPlatform.AtomicLoadAcquireU32(&task->InFlightShootdowns) != 0u)
            {
                KernelPlatform.PollIpiWhileSpinningIrqsDisabled();
                KernelPlatform.SpinPause();
            }
        }

        /// <summary>Records one unique affected task inside <paramref name="set"/>, setting <see cref="ShootdownTaskSet.Overflow"/> when exceeding four tasks.</summary>
        /// <param name="set">Target bounded task set.</param>
        /// <param name="task">Affected task control block, or null.</param>
        private static void RecordTaskInSet(ShootdownTaskSet* set, TaskControlBlock* task)
        {
            if (set == null || task == null || set->Overflow)
            {
                return;
            }
            if ((set->Count > 0u && set->Task0 == task) ||
                (set->Count > 1u && set->Task1 == task) ||
                (set->Count > 2u && set->Task2 == task) ||
                (set->Count > 3u && set->Task3 == task))
            {
                return;
            }
            if (set->Count == 0u)
            {
                set->Task0 = task;
            }
            else if (set->Count == 1u)
            {
                set->Task1 = task;
            }
            else if (set->Count == 2u)
            {
                set->Task2 = task;
            }
            else if (set->Count == 3u)
            {
                set->Task3 = task;
            }
            else
            {
                set->Overflow = true;
                return;
            }
            set->Count++;
        }

        /// <summary>Increments per-task and optional per-VMO in-flight shootdown counters for a single-task deferred release.</summary>
        /// <param name="rel">Target deferred release batch.</param>
        /// <param name="targetTask">Single affected task, or null.</param>
        /// <param name="shootdownVmo">Optional live VMO descriptor pinned during the deferred shootdown.</param>
        private static void BeginInFlightShootdownLocked(DeferredVmoRelease* rel, TaskControlBlock* targetTask, VmoObject* shootdownVmo)
        {
            rel->RestoreTask = targetTask;
            rel->ShootdownVmo = shootdownVmo;
            rel->ExtraTaskCount = 0u;
            rel->ExtraTask0 = null;
            rel->ExtraTask1 = null;
            rel->ExtraTask2 = null;
            if (targetTask != null)
            {
                KernelPlatform.AtomicFetchAddU32(&targetTask->InFlightShootdowns, 1u);
            }
            if (shootdownVmo != null)
            {
                KernelPlatform.AtomicFetchAddU32(&shootdownVmo->InFlightShootdowns, 1u);
            }
        }

        /// <summary>Increments per-task and optional per-VMO in-flight shootdown counters for up to four unique affected tasks.</summary>
        /// <param name="rel">Target deferred release batch.</param>
        /// <param name="shootdownVmo">Optional live VMO descriptor pinned during the deferred shootdown.</param>
        /// <param name="restoreTask">Optional primary task eligible for local context-tag restoration.</param>
        /// <param name="tasks">Bounded set of up to four unique affected tasks.</param>
        private static void BeginInFlightShootdownMultiLocked(
            DeferredVmoRelease* rel,
            VmoObject* shootdownVmo,
            TaskControlBlock* restoreTask,
            in ShootdownTaskSet tasks)
        {
            rel->RestoreTask = restoreTask;
            rel->ShootdownVmo = shootdownVmo;
            rel->ExtraTaskCount = 0u;
            rel->ExtraTask0 = null;
            rel->ExtraTask1 = null;
            rel->ExtraTask2 = null;
            if (restoreTask != null)
            {
                KernelPlatform.AtomicFetchAddU32(&restoreTask->InFlightShootdowns, 1u);
            }
            if (shootdownVmo != null)
            {
                KernelPlatform.AtomicFetchAddU32(&shootdownVmo->InFlightShootdowns, 1u);
            }
            for (uint i = 0u; i < tasks.Count; i++)
            {
                TaskControlBlock* t = i == 0u ? tasks.Task0 : (i == 1u ? tasks.Task1 : (i == 2u ? tasks.Task2 : tasks.Task3));
                if (t == null || t == restoreTask)
                {
                    continue;
                }
                KernelPlatform.AtomicFetchAddU32(&t->InFlightShootdowns, 1u);
                if (rel->RestoreTask == null)
                {
                    rel->RestoreTask = t;
                }
                else if (rel->ExtraTaskCount == 0u)
                {
                    rel->ExtraTask0 = t;
                    rel->ExtraTaskCount = 1u;
                }
                else if (rel->ExtraTaskCount == 1u)
                {
                    rel->ExtraTask1 = t;
                    rel->ExtraTaskCount = 2u;
                }
                else if (rel->ExtraTaskCount == 2u)
                {
                    rel->ExtraTask2 = t;
                    rel->ExtraTaskCount = 3u;
                }
            }
        }

        /// <summary>Queues one detached 4 KB frame into <paramref name="rel"/>, calling <see cref="PhysicalAllocator.BeginDeferredFree"/> once per batch.</summary>
        /// <param name="rel">Target deferred release batch.</param>
        /// <param name="phys">4 KB-aligned physical address to release outside locks.</param>
        internal static void EnqueueDeferredFrame(ref DeferredVmoRelease rel, ulong phys)
        {
            if (phys == 0UL || rel.FrameCount >= DeferredVmoRelease.MaxDeferredFrames)
            {
                if (phys != 0UL)
                {
                    PhysicalAllocator.FreeFrame4K(phys);
                }
                return;
            }
            if (!rel.HasDeferredFree)
            {
                PhysicalAllocator.BeginDeferredFree();
                rel.HasDeferredFree = true;
            }
            rel.Frames[rel.FrameCount++] = phys;
        }

        /// <summary>Executes any detached TLB shootdown and frame releases recorded in <paramref name="rel"/> strictly outside Rank 0..3 locks.</summary>
        /// <param name="rel">Deferred release batch populated under TaskLock and VmoLock.</param>
        internal static void ExecuteDeferredRelease(ref DeferredVmoRelease rel)
        {
            if (rel.HasShootdown)
            {
                fixed (CpuMask* maskPtr = &rel.ShootdownMask)
                {
                    KernelPlatform.ShootdownTlb(maskPtr, rel.FullFlush ? 0UL : rel.ShootdownVaddr, rel.FullFlush, rel.FullFlush ? 1u : rel.ShootdownPages);
                    uint localCpu = KernelPlatform.GetCurrentCpuId();
                    if (rel.RestoreLocalTag && rel.RestoreTask != null && CpuMask.Test(maskPtr, localCpu))
                    {
                        if (KernelPlatform.AtomicLoadAcquireU32(&rel.RestoreTask->ObjectGeneration) == rel.RestoreTaskGen &&
                            KernelPlatform.AtomicLoadAcquireU64(&rel.RestoreTask->Pml4MutationEpoch) == rel.RestorePostEpoch)
                        {
                            ContextTagCache.RestoreSlotEpoch(
                                localCpu,
                                rel.RestoreTask->TaskId,
                                rel.RestoreTaskGen,
                                rel.RestoreTask->Pml4Physical,
                                rel.RestorePostEpoch);
                        }
                    }
                }
                if (rel.RestoreTask != null)
                {
                    KernelPlatform.AtomicFetchAddU32(&rel.RestoreTask->InFlightShootdowns, 0xFFFF_FFFFu);
                    rel.RestoreTask = null;
                }
                uint extraCount = rel.ExtraTaskCount;
                if (extraCount > 0u && rel.ExtraTask0 != null)
                {
                    KernelPlatform.AtomicFetchAddU32(&rel.ExtraTask0->InFlightShootdowns, 0xFFFF_FFFFu);
                    rel.ExtraTask0 = null;
                }
                if (extraCount > 1u && rel.ExtraTask1 != null)
                {
                    KernelPlatform.AtomicFetchAddU32(&rel.ExtraTask1->InFlightShootdowns, 0xFFFF_FFFFu);
                    rel.ExtraTask1 = null;
                }
                if (extraCount > 2u && rel.ExtraTask2 != null)
                {
                    KernelPlatform.AtomicFetchAddU32(&rel.ExtraTask2->InFlightShootdowns, 0xFFFF_FFFFu);
                    rel.ExtraTask2 = null;
                }
                rel.ExtraTaskCount = 0u;
                if (rel.ShootdownVmo != null)
                {
                    KernelPlatform.AtomicFetchAddU32(&rel.ShootdownVmo->InFlightShootdowns, 0xFFFF_FFFFu);
                    rel.ShootdownVmo = null;
                }
                rel.HasShootdown = false;
            }

            if (rel.FrameCount > 0u || rel.HasDeferredFree)
            {
                for (uint i = 0u; i < rel.FrameCount; i++)
                {
                    ulong f = rel.Frames[i];
                    if (f != 0UL)
                    {
                        PhysicalAllocator.FreeFrame4K(f, alreadyDeferred: true);
                    }
                }
                rel.FrameCount = 0u;
                if (rel.HasDeferredFree)
                {
                    rel.HasDeferredFree = false;
                    PhysicalAllocator.EndDeferredFree();
                }
            }
        }
        /// <summary>Dynamic boot-proportional capacity of concurrently active VMOs.</summary>
        internal static int MaxVmos;

        /// <summary>Number of inline mapping entries embedded directly inside <see cref="VmoObject"/>.</summary>
        internal const int InlineMappingCount = 4;

        /// <summary>Number of inline derived handle entries embedded directly inside <see cref="VmoObject"/>.</summary>
        internal const int InlineDerivedCount = 4;

        /// <summary>Number of <see cref="VmoMappingEntry"/> records stored per 4 KB <see cref="VmoMappingBlock"/>.</summary>
        internal const int MappingsPerOverflowBlock = 127;

        /// <summary>Number of <see cref="VmoDerivedHandleEntry"/> records stored per 4 KB <see cref="VmoDerivedBlock"/>.</summary>
        internal const int DerivedPerOverflowBlock = 255;

        /// <summary>Maximum number of top-level radix slots inside <see cref="VmoObject.FrameListPages"/>.</summary>
        internal const uint MaxTopRadixSlots = 32u;

        /// <summary>Maximum number of 4 KB pages stored at radix depth 1 (32 * 512 = 16,384 pages = 64 MB).</summary>
        internal const uint MaxDepth1Pages = MaxTopRadixSlots * 512u;

        /// <summary>Maximum number of 4 KB backing pages supported per RAM VMO (32 * 512 * 512 = 8,388,608 pages = 32 GB).</summary>
        internal const uint MaxPagesPerVmo = MaxTopRadixSlots * 512u * 512u;

        /// <summary>Maximum number of 4 KB pages supported per contiguous physical MMIO VMO (16,777,216 pages = 64 GB).</summary>
        internal const uint MaxMmioPagesPerVmo = 16u * 1024u * 1024u;

        /// <summary>Exclusive upper virtual address allowed for Ring-3 VmoMap calls, protecting kernel-managed thread stacks and trampoline.</summary>
        internal const ulong UserMapMax = 0x0000_7FFF_0000_0000UL;

        /// <summary>Exclusive upper virtual address allowed for kernel-internal thread stack VMO mappings.</summary>
        internal const ulong SystemUserMapMax = 0x0000_7FFF_FFFF_0000UL;

        /// <summary>Standard 4 KB page size in bytes.</summary>
        private const ulong Page4K = 0x1000UL;

        /// <summary>Holds the top-level directory physical addresses for the demand-paged 2-level <see cref="VmoObject"/> table.</summary>
        [StructLayout(LayoutKind.Sequential)]
        private unsafe struct VmoDirRoot
        {
            /// <summary>Physical addresses of allocated 4 KB L1 directory pages, each holding 512 4 KB chunk pointers.</summary>
            internal fixed ulong DirPhys[VmoStore.MaxVmoDirs];
        }

        /// <summary>Number of <see cref="VmoObject"/> descriptors stored per 4 KB chunk page.</summary>
        internal const int VmosPerChunk = 7;

        /// <summary>Number of 4 KB chunk pointers stored per 4 KB L1 directory page.</summary>
        internal const int ChunksPerDir = 512;

        /// <summary>Number of VMO descriptor slots addressed by one 4 KB L1 directory page.</summary>
        internal const int VmosPerDir = ChunksPerDir * VmosPerChunk;

        /// <summary>Maximum number of top-level L1 directory pages supporting up to 114,688 VMOs.</summary>
        internal const int MaxVmoDirs = 32;

        /// <summary>Rank-3 IRQ-safe ticket spinlock protecting VMO descriptors, mappings, derived handles, and user page tables.</summary>
        internal static TicketSpinLock VmoLock;

        /// <summary>Top-level directory root storing physical addresses of demand-paged L1 directory pages.</summary>
        private static VmoDirRoot _vmoDirs;

        /// <summary>Exact count of live demand-paged 4 KB directory and chunk table frames owned by <see cref="VmoStore"/>.</summary>
        internal static ulong TableFrameCount;

        /// <summary>Monotonic non-zero generation counter assigned whenever a VMO descriptor slot is allocated.</summary>
        private static uint _nextVmoGeneration = 1u;

        /// <summary>PhysicalAllocator initialization epoch for which <see cref="_vmoDirs"/> was initialized.</summary>
        private static ulong _allocatedEpoch;

        /// <summary>Roving allocation hint for VMO descriptors.</summary>
        private static int _nextFreeVmo;

        /// <summary>Computes the boot-proportional logical VMO cap for the current <see cref="PhysicalAllocator.InitEpoch"/> without carving chunk memory upfront.</summary>
        private static void EnsureInitialized()
        {
            ulong epoch = PhysicalAllocator.InitEpoch;
            if (_allocatedEpoch == epoch && MaxVmos > 0)
            {
                return;
            }
            ulong ramMB = (PhysicalAllocator.TotalFrameCount + 255UL) >> 8;
            int cap = 2048;
            while (cap < 65536 && (ulong)(cap * 2) <= ramMB * 16UL)
            {
                cap *= 2;
            }
            int hardCap = MaxVmoDirs * VmosPerDir;
            if (cap > hardCap)
            {
                cap = hardCap;
            }
            for (int d = 0; d < MaxVmoDirs; d++)
            {
                _vmoDirs.DirPhys[d] = 0UL;
            }
            TableFrameCount = 0UL;
            _nextVmoGeneration = 1u;
            _nextFreeVmo = 0;
            MaxVmos = cap;
            _allocatedEpoch = epoch;
        }

        /// <summary>Allocates the next non-zero monotonic VMO object generation distinct from <paramref name="previousGen"/>.</summary>
        /// <param name="previousGen">Previous generation stored in the descriptor slot.</param>
        /// <returns>Fresh non-zero object generation counter.</returns>
        private static uint NextVmoGenerationLocked(uint previousGen)
        {
            uint gen = _nextVmoGeneration;
            _nextVmoGeneration = gen == 0xFFFF_FFFFu ? 1u : (gen + 1u);
            if (gen == 0u || gen == previousGen)
            {
                gen = _nextVmoGeneration;
                _nextVmoGeneration = gen == 0xFFFF_FFFFu ? 1u : (gen + 1u);
            }
            return gen;
        }

        /// <summary>Returns a pointer to the descriptor for <paramref name="vmoId"/>, or null when unallocated or out of range.</summary>
        /// <param name="vmoId">Zero-based VMO slot identifier.</param>
        /// <returns>Pointer to the <see cref="VmoObject"/> slot, or null if its chunk is not allocated.</returns>
        internal static VmoObject* GetVmoPtr(uint vmoId)
        {
            if (vmoId >= (uint)MaxVmos)
            {
                return null;
            }
            uint chunkIdx = vmoId / (uint)VmosPerChunk;
            uint slotIdx = vmoId % (uint)VmosPerChunk;
            uint dirIdx = chunkIdx >> 9;
            if (dirIdx >= (uint)MaxVmoDirs)
            {
                return null;
            }
            ulong dirPhys = _vmoDirs.DirPhys[dirIdx];
            if (dirPhys == 0UL)
            {
                return null;
            }
            ulong chunkPhys = ((ulong*)PhysicalAllocator.PhysToVirt(dirPhys))[chunkIdx & 511u];
            if (chunkPhys == 0UL)
            {
                return null;
            }
            return ((VmoObject*)PhysicalAllocator.PhysToVirt(chunkPhys)) + slotIdx;
        }

        /// <summary>Finds an inactive VMO descriptor slot in already-allocated chunks or demand-allocates a new 4 KB chunk/directory page while holding <see cref="VmoLock"/>.</summary>
        /// <param name="allowEmergencyReserve">True when the caller is allowed to consume the root emergency frame reserve.</param>
        /// <param name="extraReservedFrames">Minimum additional backing and radix frames the caller still needs after descriptor allocation.</param>
        /// <param name="outVmoId">Receives the allocated zero-based VMO slot identifier.</param>
        /// <param name="outVmo">Receives a pointer to the allocated <see cref="VmoObject"/> descriptor.</param>
        /// <param name="outNextGen">Receives the fresh non-zero generation counter assigned to this slot.</param>
        /// <returns>True when a slot was acquired, or false on capacity exhaustion or out-of-memory.</returns>
        private static bool TryAllocateVmoSlotLocked(
            bool allowEmergencyReserve,
            ulong extraReservedFrames,
            out uint outVmoId,
            out VmoObject* outVmo,
            out uint outNextGen)
        {
            outVmoId = 0u;
            outVmo = null;
            outNextGen = 0u;

            int maxVmos = MaxVmos;
            if (maxVmos <= 0)
            {
                return false;
            }
            int maxChunks = (maxVmos + VmosPerChunk - 1) / VmosPerChunk;
            int startChunk = (_nextFreeVmo >= 0 && _nextFreeVmo < maxVmos) ? (_nextFreeVmo / VmosPerChunk) : 0;

            for (int off = 0; off < maxChunks; off++)
            {
                int chunkIdx = startChunk + off;
                if (chunkIdx >= maxChunks)
                {
                    chunkIdx -= maxChunks;
                }
                int dirIdx = chunkIdx >> 9;
                ulong dirPhys = _vmoDirs.DirPhys[dirIdx];
                if (dirPhys == 0UL)
                {
                    continue;
                }
                ulong chunkPhys = ((ulong*)PhysicalAllocator.PhysToVirt(dirPhys))[chunkIdx & 511];
                if (chunkPhys == 0UL)
                {
                    continue;
                }
                VmoObject* chunk = (VmoObject*)PhysicalAllocator.PhysToVirt(chunkPhys);
                uint baseId = (uint)chunkIdx * (uint)VmosPerChunk;
                for (uint s = 0u; s < (uint)VmosPerChunk; s++)
                {
                    uint id = baseId + s;
                    if (id >= (uint)maxVmos)
                    {
                        break;
                    }
                    if (chunk[s].Active == 0u)
                    {
                        outVmoId = id;
                        outVmo = chunk + s;
                        outNextGen = NextVmoGenerationLocked(outVmo->ObjectGeneration);
                        _nextFreeVmo = (id + 1u) < (uint)maxVmos ? (int)(id + 1u) : 0;
                        return true;
                    }
                }
            }

            for (int chunkIdx = 0; chunkIdx < maxChunks; chunkIdx++)
            {
                uint baseId = (uint)chunkIdx * (uint)VmosPerChunk;
                if (baseId >= (uint)maxVmos)
                {
                    break;
                }
                int dirIdx = chunkIdx >> 9;
                int dirSlot = chunkIdx & 511;
                ulong dirPhys = _vmoDirs.DirPhys[dirIdx];
                ulong chunkPhys = dirPhys != 0UL ? ((ulong*)PhysicalAllocator.PhysToVirt(dirPhys))[dirSlot] : 0UL;
                if (chunkPhys != 0UL)
                {
                    continue;
                }
                ulong metaNeeded = dirPhys == 0UL ? 2UL : 1UL;
                if (!allowEmergencyReserve && !PhysicalAllocator.HasUnprivilegedHeadroom(extraReservedFrames + metaNeeded))
                {
                    return false;
                }
                if (dirPhys == 0UL)
                {
                    dirPhys = PhysicalAllocator.AllocZeroFrame4K();
                    if (dirPhys == 0UL)
                    {
                        return false;
                    }
                    _vmoDirs.DirPhys[dirIdx] = dirPhys;
                    TableFrameCount++;
                }
                chunkPhys = PhysicalAllocator.AllocZeroFrame4K();
                if (chunkPhys == 0UL)
                {
                    if (IsUlongPageEmpty((ulong*)PhysicalAllocator.PhysToVirt(dirPhys)))
                    {
                        _vmoDirs.DirPhys[dirIdx] = 0UL;
                        PhysicalAllocator.FreeFrame4K(dirPhys);
                        TableFrameCount--;
                    }
                    return false;
                }
                ((ulong*)PhysicalAllocator.PhysToVirt(dirPhys))[dirSlot] = chunkPhys;
                TableFrameCount++;
                VmoObject* slot = (VmoObject*)PhysicalAllocator.PhysToVirt(chunkPhys);
                outVmoId = baseId;
                outVmo = slot;
                outNextGen = NextVmoGenerationLocked(0u);
                _nextFreeVmo = (baseId + 1u) < (uint)maxVmos ? (int)(baseId + 1u) : 0;
                return true;
            }
            return false;
        }

        /// <summary>Reports whether all 512 64-bit entries of a 4 KB directory page are zero.</summary>
        /// <param name="entries">Pointer to the 512 entries.</param>
        /// <returns>True when every entry is zero.</returns>
        private static bool IsUlongPageEmpty(ulong* entries)
        {
            for (int i = 0; i < 512; i++)
            {
                if (entries[i] != 0UL)
                {
                    return false;
                }
            }
            return true;
        }

        /// <summary>Frees the 4 KB chunk page holding <paramref name="vmoId"/> (and its parent L1 directory page) when all descriptors in that chunk are inactive.</summary>
        /// <param name="vmoId">Zero-based VMO slot identifier whose descriptor was just deactivated.</param>
        private static void ReleaseVmoChunkIfEmptyLocked(uint vmoId)
        {
            uint chunkIdx = vmoId / (uint)VmosPerChunk;
            uint dirIdx = chunkIdx >> 9;
            if (dirIdx >= (uint)MaxVmoDirs)
            {
                return;
            }
            ulong dirPhys = _vmoDirs.DirPhys[dirIdx];
            if (dirPhys == 0UL)
            {
                return;
            }
            ulong* dir = (ulong*)PhysicalAllocator.PhysToVirt(dirPhys);
            uint dirSlot = chunkIdx & 511u;
            ulong chunkPhys = dir[dirSlot];
            if (chunkPhys == 0UL)
            {
                return;
            }
            VmoObject* chunk = (VmoObject*)PhysicalAllocator.PhysToVirt(chunkPhys);
            for (int s = 0; s < VmosPerChunk; s++)
            {
                if (chunk[s].Active != 0u)
                {
                    return;
                }
            }
            dir[dirSlot] = 0UL;
            PhysicalAllocator.FreeFrame4K(chunkPhys);
            if (TableFrameCount > 0UL)
            {
                TableFrameCount--;
            }
            if (IsUlongPageEmpty(dir))
            {
                _vmoDirs.DirPhys[dirIdx] = 0UL;
                PhysicalAllocator.FreeFrame4K(dirPhys);
                if (TableFrameCount > 0UL)
                {
                    TableFrameCount--;
                }
            }
        }

        /// <summary>Walks every live demand-paged VMO directory and chunk frame, marking each unique in <see cref="Audit.KernelAudit"/>.</summary>
        /// <param name="seenWords">Audit uniqueness bitmap words.</param>
        /// <param name="freeWords">Physical allocator free bitmap words.</param>
        /// <param name="usedWords">Active word count in the bitmaps.</param>
        /// <param name="violations">Violation counter incremented on overlap or invalid address.</param>
        /// <returns>Exact count of live 4 KB directory and chunk pages visited.</returns>
        internal static ulong WalkTableUniqueFrames(
            ulong* seenWords,
            ulong* freeWords,
            int usedWords,
            ref ulong violations)
        {
            ulong count = 0UL;
            for (int d = 0; d < MaxVmoDirs; d++)
            {
                ulong dirPhys = _vmoDirs.DirPhys[d];
                if (dirPhys == 0UL)
                {
                    continue;
                }
                MarkAuditFrameUnique(dirPhys, seenWords, freeWords, usedWords, ref violations);
                count++;
                ulong* dir = (ulong*)PhysicalAllocator.PhysToVirt(dirPhys);
                for (int c = 0; c < ChunksPerDir; c++)
                {
                    ulong chunkPhys = dir[c];
                    if (chunkPhys == 0UL)
                    {
                        continue;
                    }
                    MarkAuditFrameUnique(chunkPhys, seenWords, freeWords, usedWords, ref violations);
                    count++;
                }
            }
            return count;
        }

        /// <summary>Marks one 4 KB metadata frame unique inside the audit seen bitmap.</summary>
        /// <param name="phys">4 KB-aligned physical address.</param>
        /// <param name="seenWords">Audit uniqueness bitmap words.</param>
        /// <param name="freeWords">Physical allocator free bitmap words.</param>
        /// <param name="usedWords">Active word count in the bitmaps.</param>
        /// <param name="violations">Violation counter incremented on invalid address or overlap.</param>
        private static void MarkAuditFrameUnique(
            ulong phys,
            ulong* seenWords,
            ulong* freeWords,
            int usedWords,
            ref ulong violations)
        {
            if (!PhysicalAllocator.TryPhysToCompactBit(phys, out ulong bitIdx))
            {
                violations++;
                return;
            }
            int wordIdx = (int)(bitIdx >> 6);
            if (wordIdx >= usedWords)
            {
                violations++;
                return;
            }
            ulong bit = 1UL << (int)(bitIdx & 63UL);
            if ((freeWords[wordIdx] & bit) != 0UL || (seenWords[wordIdx] & bit) != 0UL)
            {
                violations++;
                return;
            }
            seenWords[wordIdx] |= bit;
        }

        /// <summary>Allocates a free mapping record slot from <paramref name="vmo"/>'s inline slots or demand-paged overflow chain.</summary>
        /// <param name="vmo">Target active VMO descriptor.</param>
        /// <param name="allowEmergencyReserve">True for root tasks permitted to consume the emergency frame reserve.</param>
        /// <param name="quotaGroupId">One-based hierarchical quota group charged if a new 4 KB overflow block is allocated.</param>
        /// <param name="outBlock">Receives the owning overflow block pointer, or null when allocated inline.</param>
        /// <returns>Pointer to the allocated <see cref="VmoMappingEntry"/> slot, or null on out-of-memory.</returns>
        private static VmoMappingEntry* AllocateMappingSlotLocked(VmoObject* vmo, bool allowEmergencyReserve, uint quotaGroupId, out VmoMappingBlock* outBlock)
        {
            outBlock = null;
            VmoMappingEntry* inlineMaps = (VmoMappingEntry*)vmo->InlineMappings;
            for (int i = 0; i < InlineMappingCount; i++)
            {
                if (inlineMaps[i].Active == 0)
                {
                    return inlineMaps + i;
                }
            }
            ulong blkPhys = vmo->MappingOverflowHeadPhys;
            if (blkPhys != 0UL)
            {
                VmoMappingBlock* blk = (VmoMappingBlock*)PhysicalAllocator.PhysToVirt(blkPhys);
                if (blk->LiveCount < (uint)MappingsPerOverflowBlock)
                {
                    VmoMappingEntry* entries = (VmoMappingEntry*)blk->Entries;
                    for (int i = 0; i < MappingsPerOverflowBlock; i++)
                    {
                        if (entries[i].Active == 0)
                        {
                            outBlock = blk;
                            return entries + i;
                        }
                    }
                }
            }

            if (!allowEmergencyReserve && !PhysicalAllocator.HasUnprivilegedHeadroom(1UL))
            {
                return null;
            }
            if (quotaGroupId != 0u && !TaskQuotaStore.TryChargeFramesLocked(quotaGroupId, 1UL))
            {
                return null;
            }
            ulong newPhys = PhysicalAllocator.AllocZeroFrame4K();
            if (newPhys == 0UL)
            {
                if (quotaGroupId != 0u)
                {
                    TaskQuotaStore.RefundFramesLocked(quotaGroupId, 1UL);
                }
                return null;
            }
            if (quotaGroupId != 0u)
            {
                TaskQuotaStore.AddReferenceLocked(quotaGroupId);
            }
            VmoMappingBlock* newBlk = (VmoMappingBlock*)PhysicalAllocator.PhysToVirt(newPhys);
            newBlk->NextBlockPhys = vmo->MappingOverflowHeadPhys;
            newBlk->LiveCount = 0u;
            newBlk->ChargedQuotaGroupId = quotaGroupId;
            vmo->MappingOverflowHeadPhys = newPhys;
            vmo->MetadataPageCount++;
            outBlock = newBlk;
            return (VmoMappingEntry*)newBlk->Entries;
        }

        /// <summary>Deactivates one mapping entry and immediately unlinks and frees any overflow block whose live count drops to zero.</summary>
        /// <param name="vmo">Owning VMO descriptor.</param>
        /// <param name="prevBlock">Preceding overflow block in the chain, or null when head or inline.</param>
        /// <param name="block">Owning overflow block, or null when <paramref name="entry"/> is inline.</param>
        /// <param name="blockPhys">Physical address of <paramref name="block"/>, or 0 when inline.</param>
        /// <param name="entry">Mapping entry pointer to deactivate.</param>
        private static void ReleaseMappingSlotLocked(
            VmoObject* vmo,
            VmoMappingBlock* prevBlock,
            VmoMappingBlock* block,
            ulong blockPhys,
            VmoMappingEntry* entry)
        {
            if (entry->Active == 0)
            {
                return;
            }
            entry->Active = 0;
            if (vmo->ActiveMappingCount > 0u)
            {
                vmo->ActiveMappingCount--;
            }
            if (block != null && block->LiveCount > 0u)
            {
                block->LiveCount--;
                if (block->LiveCount == 0u)
                {
                    if (prevBlock != null)
                    {
                        prevBlock->NextBlockPhys = block->NextBlockPhys;
                    }
                    else
                    {
                        vmo->MappingOverflowHeadPhys = block->NextBlockPhys;
                    }
                    uint blkQg = block->ChargedQuotaGroupId;
                    block->ChargedQuotaGroupId = 0u;
                    PhysicalAllocator.FreeFrame4K(blockPhys);
                    if (blkQg != 0u)
                    {
                        TaskQuotaStore.RefundFramesLocked(blkQg, 1UL);
                        TaskQuotaStore.ReleaseReferenceLocked(blkQg);
                    }
                    if (vmo->MetadataPageCount > 0u)
                    {
                        vmo->MetadataPageCount--;
                    }
                }
            }
        }

        /// <summary>Allocates a free derived handle slot from <paramref name="vmo"/>'s inline slots or demand-paged overflow chain.</summary>
        /// <param name="vmo">Target active VMO descriptor.</param>
        /// <param name="allowEmergencyReserve">True for root tasks permitted to consume the emergency frame reserve.</param>
        /// <param name="quotaGroupId">One-based hierarchical quota group charged if a new 4 KB overflow block is allocated.</param>
        /// <param name="outBlock">Receives the owning overflow block pointer, or null when allocated inline.</param>
        /// <returns>Pointer to the allocated <see cref="VmoDerivedHandleEntry"/> slot, or null on out-of-memory.</returns>
        private static VmoDerivedHandleEntry* AllocateDerivedSlotLocked(VmoObject* vmo, bool allowEmergencyReserve, uint quotaGroupId, out VmoDerivedBlock* outBlock)
        {
            outBlock = null;
            VmoDerivedHandleEntry* inlineDer = (VmoDerivedHandleEntry*)vmo->InlineDerived;
            for (int i = 0; i < InlineDerivedCount; i++)
            {
                if (inlineDer[i].Active == 0)
                {
                    return inlineDer + i;
                }
            }
            ulong blkPhys = vmo->DerivedOverflowHeadPhys;
            while (blkPhys != 0UL)
            {
                VmoDerivedBlock* blk = (VmoDerivedBlock*)PhysicalAllocator.PhysToVirt(blkPhys);
                if (blk->LiveCount < (uint)DerivedPerOverflowBlock)
                {
                    VmoDerivedHandleEntry* entries = (VmoDerivedHandleEntry*)blk->Entries;
                    for (int i = 0; i < DerivedPerOverflowBlock; i++)
                    {
                        if (entries[i].Active == 0)
                        {
                            outBlock = blk;
                            return entries + i;
                        }
                    }
                }
                blkPhys = blk->NextBlockPhys;
            }

            if (!allowEmergencyReserve && !PhysicalAllocator.HasUnprivilegedHeadroom(1UL))
            {
                return null;
            }
            if (quotaGroupId != 0u && !TaskQuotaStore.TryChargeFramesLocked(quotaGroupId, 1UL))
            {
                return null;
            }
            ulong newPhys = PhysicalAllocator.AllocZeroFrame4K();
            if (newPhys == 0UL)
            {
                if (quotaGroupId != 0u)
                {
                    TaskQuotaStore.RefundFramesLocked(quotaGroupId, 1UL);
                }
                return null;
            }
            if (quotaGroupId != 0u)
            {
                TaskQuotaStore.AddReferenceLocked(quotaGroupId);
            }
            VmoDerivedBlock* newBlk = (VmoDerivedBlock*)PhysicalAllocator.PhysToVirt(newPhys);
            newBlk->NextBlockPhys = vmo->DerivedOverflowHeadPhys;
            newBlk->LiveCount = 0u;
            newBlk->ChargedQuotaGroupId = quotaGroupId;
            vmo->DerivedOverflowHeadPhys = newPhys;
            vmo->MetadataPageCount++;
            outBlock = newBlk;
            return (VmoDerivedHandleEntry*)newBlk->Entries;
        }

        /// <summary>Deactivates one derived handle entry and immediately unlinks and frees any overflow block whose live count drops to zero.</summary>
        /// <param name="vmo">Owning VMO descriptor.</param>
        /// <param name="prevBlock">Preceding overflow block in the chain, or null when head or inline.</param>
        /// <param name="block">Owning overflow block, or null when <paramref name="entry"/> is inline.</param>
        /// <param name="blockPhys">Physical address of <paramref name="block"/>, or 0 when inline.</param>
        /// <param name="entry">Derived handle entry pointer to deactivate.</param>
        private static void ReleaseDerivedSlotLocked(
            VmoObject* vmo,
            VmoDerivedBlock* prevBlock,
            VmoDerivedBlock* block,
            ulong blockPhys,
            VmoDerivedHandleEntry* entry)
        {
            if (entry->Active == 0)
            {
                return;
            }
            entry->Active = 0;
            if (vmo->ActiveDerivedCount > 0u)
            {
                vmo->ActiveDerivedCount--;
            }
            if (block != null && block->LiveCount > 0u)
            {
                block->LiveCount--;
                if (block->LiveCount == 0u)
                {
                    if (prevBlock != null)
                    {
                        prevBlock->NextBlockPhys = block->NextBlockPhys;
                    }
                    else
                    {
                        vmo->DerivedOverflowHeadPhys = block->NextBlockPhys;
                    }
                    uint blkQg = block->ChargedQuotaGroupId;
                    block->ChargedQuotaGroupId = 0u;
                    PhysicalAllocator.FreeFrame4K(blockPhys);
                    if (blkQg != 0u)
                    {
                        TaskQuotaStore.RefundFramesLocked(blkQg, 1UL);
                        TaskQuotaStore.ReleaseReferenceLocked(blkQg);
                    }
                    if (vmo->MetadataPageCount > 0u)
                    {
                        vmo->MetadataPageCount--;
                    }
                }
            }
        }

        /// <summary>Frees all remaining mapping overflow blocks on <paramref name="vmo"/> and zeroes inline mapping slots.</summary>
        /// <param name="vmo">Target VMO descriptor.</param>
        private static void FreeMappingOverflowChainLocked(VmoObject* vmo)
        {
            VmoMappingEntry* inlineMaps = (VmoMappingEntry*)vmo->InlineMappings;
            for (int i = 0; i < InlineMappingCount; i++)
            {
                inlineMaps[i].Active = 0;
            }
            ulong blkPhys = vmo->MappingOverflowHeadPhys;
            vmo->MappingOverflowHeadPhys = 0UL;
            while (blkPhys != 0UL)
            {
                VmoMappingBlock* blk = (VmoMappingBlock*)PhysicalAllocator.PhysToVirt(blkPhys);
                ulong next = blk->NextBlockPhys;
                uint blkQg = blk->ChargedQuotaGroupId;
                blk->ChargedQuotaGroupId = 0u;
                PhysicalAllocator.FreeFrame4K(blkPhys);
                if (blkQg != 0u)
                {
                    TaskQuotaStore.RefundFramesLocked(blkQg, 1UL);
                    TaskQuotaStore.ReleaseReferenceLocked(blkQg);
                }
                if (vmo->MetadataPageCount > 0u)
                {
                    vmo->MetadataPageCount--;
                }
                blkPhys = next;
            }
            vmo->ActiveMappingCount = 0u;
        }

        /// <summary>Frees all remaining derived-handle overflow blocks on <paramref name="vmo"/> and zeroes inline derived slots.</summary>
        /// <param name="vmo">Target VMO descriptor.</param>
        private static void FreeDerivedOverflowChainLocked(VmoObject* vmo)
        {
            VmoDerivedHandleEntry* inlineDer = (VmoDerivedHandleEntry*)vmo->InlineDerived;
            for (int i = 0; i < InlineDerivedCount; i++)
            {
                inlineDer[i].Active = 0;
            }
            ulong blkPhys = vmo->DerivedOverflowHeadPhys;
            vmo->DerivedOverflowHeadPhys = 0UL;
            while (blkPhys != 0UL)
            {
                VmoDerivedBlock* blk = (VmoDerivedBlock*)PhysicalAllocator.PhysToVirt(blkPhys);
                ulong next = blk->NextBlockPhys;
                uint blkQg = blk->ChargedQuotaGroupId;
                blk->ChargedQuotaGroupId = 0u;
                PhysicalAllocator.FreeFrame4K(blkPhys);
                if (blkQg != 0u)
                {
                    TaskQuotaStore.RefundFramesLocked(blkQg, 1UL);
                    TaskQuotaStore.ReleaseReferenceLocked(blkQg);
                }
                if (vmo->MetadataPageCount > 0u)
                {
                    vmo->MetadataPageCount--;
                }
                blkPhys = next;
            }
            vmo->ActiveDerivedCount = 0u;
        }

        /// <summary>Prunes any empty overflow mapping blocks on <paramref name="vmo"/> immediately after a bulk pass.</summary>
        /// <param name="vmo">Target VMO descriptor.</param>
        private static void PruneEmptyMappingBlocksLocked(VmoObject* vmo)
        {
            VmoMappingBlock* prev = null;
            ulong blkPhys = vmo->MappingOverflowHeadPhys;
            while (blkPhys != 0UL)
            {
                VmoMappingBlock* blk = (VmoMappingBlock*)PhysicalAllocator.PhysToVirt(blkPhys);
                ulong next = blk->NextBlockPhys;
                if (blk->LiveCount == 0u)
                {
                    if (prev != null)
                    {
                        prev->NextBlockPhys = next;
                    }
                    else
                    {
                        vmo->MappingOverflowHeadPhys = next;
                    }
                    uint blkQg = blk->ChargedQuotaGroupId;
                    blk->ChargedQuotaGroupId = 0u;
                    PhysicalAllocator.FreeFrame4K(blkPhys);
                    if (blkQg != 0u)
                    {
                        TaskQuotaStore.RefundFramesLocked(blkQg, 1UL);
                        TaskQuotaStore.ReleaseReferenceLocked(blkQg);
                    }
                    if (vmo->MetadataPageCount > 0u)
                    {
                        vmo->MetadataPageCount--;
                    }
                }
                else
                {
                    prev = blk;
                }
                blkPhys = next;
            }
        }

        /// <summary>Prunes any empty overflow derived-handle blocks on <paramref name="vmo"/> immediately after a bulk pass.</summary>
        /// <param name="vmo">Target VMO descriptor.</param>
        private static void PruneEmptyDerivedBlocksLocked(VmoObject* vmo)
        {
            VmoDerivedBlock* prev = null;
            ulong blkPhys = vmo->DerivedOverflowHeadPhys;
            while (blkPhys != 0UL)
            {
                VmoDerivedBlock* blk = (VmoDerivedBlock*)PhysicalAllocator.PhysToVirt(blkPhys);
                ulong next = blk->NextBlockPhys;
                if (blk->LiveCount == 0u)
                {
                    if (prev != null)
                    {
                        prev->NextBlockPhys = next;
                    }
                    else
                    {
                        vmo->DerivedOverflowHeadPhys = next;
                    }
                    uint blkQg = blk->ChargedQuotaGroupId;
                    blk->ChargedQuotaGroupId = 0u;
                    PhysicalAllocator.FreeFrame4K(blkPhys);
                    if (blkQg != 0u)
                    {
                        TaskQuotaStore.RefundFramesLocked(blkQg, 1UL);
                        TaskQuotaStore.ReleaseReferenceLocked(blkQg);
                    }
                    if (vmo->MetadataPageCount > 0u)
                    {
                        vmo->MetadataPageCount--;
                    }
                }
                else
                {
                    prev = blk;
                }
                blkPhys = next;
            }
        }

        /// <summary>Reports whether a VMO identifier refers to an active VMO descriptor.</summary>
        /// <param name="vmoId">Zero-based VMO slot identifier.</param>
        /// <returns>True if <paramref name="vmoId"/> is in bounds and active.</returns>
        internal static bool IsVmoActive(uint vmoId)
        {
            VmoObject* vmo = GetVmoPtr(vmoId);
            return vmo != null && vmo->Active != 0;
        }

        /// <summary>Marks an active VMO as having unconfirmed hardware DMA invalidation so its backing frames are quarantined on destruction.</summary>
        /// <param name="vmoId">Zero-based VMO slot identifier.</param>
        internal static void MarkUnconfirmedDmaLocked(uint vmoId)
        {
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo != null && vmo->Active != 0)
            {
                vmo->UnconfirmedDma = 1u;
            }
        }

        /// <summary>Increments the active DMA binding counter for <paramref name="vmoId"/> while holding VmoLock.</summary>
        /// <param name="vmoId">Zero-based VMO slot identifier.</param>
        internal static void OnDmaBoundLocked(uint vmoId)
        {
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo != null && vmo->Active != 0)
            {
                vmo->DmaBindCount++;
            }
        }

        /// <summary>Decrements the active DMA binding counter for <paramref name="vmoId"/> while holding VmoLock.</summary>
        /// <param name="vmoId">Zero-based VMO slot identifier.</param>
        internal static void OnDmaUnboundLocked(uint vmoId)
        {
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo != null && vmo->Active != 0 && vmo->DmaBindCount > 0)
            {
                vmo->DmaBindCount--;
            }
        }

        /// <summary>Returns the current object generation counter of an active VMO while holding VmoLock.</summary>
        /// <param name="vmoId">Zero-based VMO slot identifier.</param>
        /// <returns>Non-zero generation counter when active, or 0 otherwise.</returns>
        internal static uint GetVmoGenerationLocked(uint vmoId)
        {
            VmoObject* vmo = GetVmoPtr(vmoId);
            return vmo != null && vmo->Active != 0 ? vmo->ObjectGeneration : 0u;
        }

        /// <summary>Validates VMO liveness, generation, and minimum byte length and returns a higher-half pointer to page 0 while holding VmoLock.</summary>
        /// <param name="vmoId">Zero-based VMO slot identifier.</param>
        /// <param name="expectedGen">Expected object generation, or 0 to match any live generation.</param>
        /// <param name="minByteSize">Minimum required VMO byte length.</param>
        /// <returns>Higher-half virtual pointer to page 0, or null if validation failed.</returns>
        internal static byte* TryGetPageZeroVirtLocked(uint vmoId, uint expectedGen, ulong minByteSize)
        {
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo == null ||
                vmo->Active == 0 ||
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
            VmoObject* vmo = GetVmoPtr(vmoId);
            return vmo != null && vmo->Active != 0 ? vmo->ByteSize : 0UL;
        }

        /// <summary>Reads the backing 4 KB physical frame address for <paramref name="pageIndex"/> inside <paramref name="vmo"/>.</summary>
        /// <param name="vmo">Active VMO descriptor.</param>
        /// <param name="pageIndex">Zero-based backing page index below <see cref="VmoObject.PageCount"/>.</param>
        /// <returns>4 KB-aligned physical backing frame address, or 0 if out of range.</returns>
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
            if (vmo->RadixDepth == 0)
            {
                return pageIndex < MaxTopRadixSlots ? vmo->FrameListPages[pageIndex] : 0;
            }
            if (vmo->RadixDepth == 1)
            {
                uint listIdx = pageIndex >> 9;
                if (listIdx >= vmo->TopRadixSlots)
                {
                    return 0;
                }
                ulong listPhys = vmo->FrameListPages[listIdx];
                if (listPhys == 0)
                {
                    return 0;
                }
                return ((ulong*)PhysicalAllocator.PhysToVirt(listPhys))[pageIndex & 511u];
            }
            uint l1Idx = pageIndex >> 18;
            if (l1Idx >= vmo->TopRadixSlots)
            {
                return 0;
            }
            ulong l1Phys = vmo->FrameListPages[l1Idx];
            if (l1Phys == 0)
            {
                return 0;
            }
            uint l0Idx = (pageIndex >> 9) & 511u;
            ulong l0Phys = ((ulong*)PhysicalAllocator.PhysToVirt(l1Phys))[l0Idx];
            if (l0Phys == 0)
            {
                return 0;
            }
            return ((ulong*)PhysicalAllocator.PhysToVirt(l0Phys))[pageIndex & 511u];
        }

        /// <summary>Writes the backing 4 KB physical frame address for <paramref name="pageIndex"/> inside <paramref name="vmo"/>.</summary>
        /// <param name="vmo">Active VMO descriptor.</param>
        /// <param name="pageIndex">Zero-based backing page index.</param>
        /// <param name="framePhys">4 KB-aligned physical backing frame address.</param>
        private static void SetBackingFramePhys(VmoObject* vmo, uint pageIndex, ulong framePhys)
        {
            if (vmo->RadixDepth == 0)
            {
                vmo->FrameListPages[pageIndex] = framePhys;
                return;
            }
            if (vmo->RadixDepth == 1)
            {
                uint listIdx = pageIndex >> 9;
                ulong* listVirt = (ulong*)PhysicalAllocator.PhysToVirt(vmo->FrameListPages[listIdx]);
                listVirt[pageIndex & 511u] = framePhys;
                return;
            }
            uint l1Idx = pageIndex >> 18;
            uint l0Idx = (pageIndex >> 9) & 511u;
            ulong* l1Virt = (ulong*)PhysicalAllocator.PhysToVirt(vmo->FrameListPages[l1Idx]);
            ulong* l0Virt = (ulong*)PhysicalAllocator.PhysToVirt(l1Virt[l0Idx]);
            l0Virt[pageIndex & 511u] = framePhys;
        }

        /// <summary>Checks whether 512 backing pages starting at <paramref name="startPage"/> form a 2 MB-aligned physically contiguous RAM block.</summary>
        /// <param name="vmo">Active VMO descriptor.</param>
        /// <param name="startPage">Zero-based starting page index inside <paramref name="vmo"/>.</param>
        /// <param name="basePhys2M">Receives the 2 MB-aligned physical base address when contiguous.</param>
        /// <returns>True when all 512 pages are RAM-backed, contiguous, and 2 MB-aligned.</returns>
        private static bool IsContiguous2MBackingRun(VmoObject* vmo, uint startPage, out ulong basePhys2M)
        {
            basePhys2M = 0UL;
            if (vmo == null || vmo->MmioPhysBase != 0UL || startPage > vmo->PageCount || (vmo->PageCount - startPage) < 512u)
            {
                return false;
            }
            ulong phys0 = GetBackingFramePhys(vmo, startPage);
            if (phys0 == 0UL || (phys0 & (PageTables.Page2M - 1UL)) != 0UL)
            {
                return false;
            }
            for (uint k = 1u; k < 512u; k++)
            {
                if (GetBackingFramePhys(vmo, startPage + k) != (phys0 + ((ulong)k * Page4K)))
                {
                    return false;
                }
            }
            basePhys2M = phys0;
            return true;
        }

        /// <summary>Reclaims all demand-paged VMO directory and chunk pages and resets descriptor allocation state for the active <see cref="PhysicalAllocator.InitEpoch"/>.</summary>
        internal static void Reset()
        {
            EnsureInitialized();
            fixed (TicketSpinLock* lk = &VmoLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.VmoTable);
                for (int d = 0; d < MaxVmoDirs; d++)
                {
                    ulong dirPhys = _vmoDirs.DirPhys[d];
                    if (dirPhys == 0UL)
                    {
                        continue;
                    }
                    ulong* dir = (ulong*)PhysicalAllocator.PhysToVirt(dirPhys);
                    for (int c = 0; c < ChunksPerDir; c++)
                    {
                        ulong chunkPhys = dir[c];
                        if (chunkPhys != 0UL)
                        {
                            dir[c] = 0UL;
                            PhysicalAllocator.FreeFrame4K(chunkPhys);
                        }
                    }
                    _vmoDirs.DirPhys[d] = 0UL;
                    PhysicalAllocator.FreeFrame4K(dirPhys);
                }
                TableFrameCount = 0UL;
                _nextFreeVmo = 0;
                _nextVmoGeneration = 1u;
                IrqSpinLock.Release(lk, tok);
            }
        }

        /// <summary>Allocates backing frames and 3-depth radix metadata pages for a new RAM VMO descriptor while holding <see cref="VmoLock"/>.</summary>
        /// <param name="ownerTaskId">One-based owning task identifier.</param>
        /// <param name="byteLength">Requested byte length, rounded up to 4 KB pages (up to 32 GB).</param>
        /// <param name="internalOwned">Non-zero for kernel-internal VMOs with no Ring-3 root handle.</param>
        /// <param name="outVmoId">Receives the zero-based VMO slot identifier on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        private static KernelStatus AllocateVmoDescriptorLocked(uint ownerTaskId, ulong byteLength, uint internalOwned, out uint outVmoId)
        {
            outVmoId = 0;
            if (ownerTaskId == 0 || byteLength == 0 || byteLength > ((ulong)MaxPagesPerVmo * Page4K))
            {
                return KernelStatus.InvalidArgument;
            }

            uint pageCount = (uint)((byteLength + Page4K - 1UL) >> 12);
            if (pageCount == 0 || pageCount > MaxPagesPerVmo)
            {
                return KernelStatus.InvalidArgument;
            }

            byte radixDepth;
            uint l0Count;
            uint l1Count;
            uint topSlots;
            ulong radixMetaPages;
            if (pageCount <= MaxTopRadixSlots)
            {
                radixDepth = 0;
                l0Count = 0u;
                l1Count = 0u;
                topSlots = pageCount;
                radixMetaPages = 0UL;
            }
            else if (pageCount <= MaxDepth1Pages)
            {
                radixDepth = 1;
                l0Count = (pageCount + 511u) >> 9;
                l1Count = 0u;
                topSlots = l0Count;
                radixMetaPages = l0Count;
            }
            else
            {
                radixDepth = 2;
                l0Count = (pageCount + 511u) >> 9;
                l1Count = (l0Count + 511u) >> 9;
                topSlots = l1Count;
                radixMetaPages = (ulong)l1Count + (ulong)l0Count;
            }

            TaskControlBlock* ownerTask = TaskManager.GetTaskById(ownerTaskId);
            bool allowEmergency = internalOwned != 0u || (ownerTask != null && ownerTask->IsRootTask != 0u);
            ulong totalNeededFrames = (ulong)pageCount + radixMetaPages;
            uint ownerQuotaGroup = ownerTask != null ? ownerTask->QuotaGroupId : 0u;
            bool hasCapacity = PhysicalAllocator.FreeFrameCount >= totalNeededFrames &&
                               (allowEmergency || PhysicalAllocator.HasUnprivilegedHeadroom(totalNeededFrames));
            if (!hasCapacity && PhysicalAllocator.HasInFlightDeferredFrees())
            {
                PhysicalAllocator.WaitInFlightDeferredFrees();
                hasCapacity = PhysicalAllocator.FreeFrameCount >= totalNeededFrames &&
                              (allowEmergency || PhysicalAllocator.HasUnprivilegedHeadroom(totalNeededFrames));
            }
            if (!hasCapacity)
            {
                return KernelStatus.OutOfMemory;
            }
            if (ownerQuotaGroup != 0u && !TaskQuotaStore.TryChargeFramesLocked(ownerQuotaGroup, totalNeededFrames))
            {
                return KernelStatus.OutOfMemory;
            }

            if (!TryAllocateVmoSlotLocked(allowEmergency, totalNeededFrames, out uint freeId, out VmoObject* vmo, out uint nextGen))
            {
                if (ownerQuotaGroup != 0u)
                {
                    TaskQuotaStore.RefundFramesLocked(ownerQuotaGroup, totalNeededFrames);
                }
                return KernelStatus.OutOfMemory;
            }
            ResetVmoDescriptorLocked(vmo, 0u, nextGen);
            vmo->RadixDepth = radixDepth;
            vmo->TopRadixSlots = topSlots;
            vmo->PageCount = pageCount;

            if (radixDepth == 1)
            {
                for (uint l = 0; l < l0Count; l++)
                {
                    ulong listPhys = PhysicalAllocator.AllocZeroFrame4K();
                    if (listPhys == 0)
                    {
                        FreeRadixTreeLocked(vmo, allocatedBackingPages: 0u, quarantineBackingFrames: false);
                        ResetVmoDescriptorLocked(vmo, l, nextGen);
                        ReleaseVmoChunkIfEmptyLocked(freeId);
                        if (ownerQuotaGroup != 0u)
                        {
                            TaskQuotaStore.RefundFramesLocked(ownerQuotaGroup, totalNeededFrames);
                        }
                        return KernelStatus.OutOfMemory;
                    }
                    vmo->FrameListPages[l] = listPhys;
                    vmo->MetadataPageCount++;
                }
            }
            else if (radixDepth == 2)
            {
                uint remainingL0 = l0Count;
                for (uint d = 0; d < l1Count; d++)
                {
                    ulong l1Phys = PhysicalAllocator.AllocZeroFrame4K();
                    if (l1Phys == 0)
                    {
                        FreeRadixTreeLocked(vmo, allocatedBackingPages: 0u, quarantineBackingFrames: false);
                        ResetVmoDescriptorLocked(vmo, d, nextGen);
                        ReleaseVmoChunkIfEmptyLocked(freeId);
                        if (ownerQuotaGroup != 0u)
                        {
                            TaskQuotaStore.RefundFramesLocked(ownerQuotaGroup, totalNeededFrames);
                        }
                        return KernelStatus.OutOfMemory;
                    }
                    vmo->FrameListPages[d] = l1Phys;
                    vmo->MetadataPageCount++;
                    ulong* l1Virt = (ulong*)PhysicalAllocator.PhysToVirt(l1Phys);
                    uint batch = remainingL0 > 512u ? 512u : remainingL0;
                    for (uint l = 0; l < batch; l++)
                    {
                        ulong l0Phys = PhysicalAllocator.AllocZeroFrame4K();
                        if (l0Phys == 0)
                        {
                            FreeRadixTreeLocked(vmo, allocatedBackingPages: 0u, quarantineBackingFrames: false);
                            ResetVmoDescriptorLocked(vmo, d + 1u, nextGen);
                            ReleaseVmoChunkIfEmptyLocked(freeId);
                            if (ownerQuotaGroup != 0u)
                            {
                                TaskQuotaStore.RefundFramesLocked(ownerQuotaGroup, totalNeededFrames);
                            }
                            return KernelStatus.OutOfMemory;
                        }
                        l1Virt[l] = l0Phys;
                        vmo->MetadataPageCount++;
                    }
                    remainingL0 -= batch;
                }
            }

            uint p = 0u;
            while (p < pageCount)
            {
                if ((pageCount - p) >= 512u)
                {
                    ulong frame2M = PhysicalAllocator.AllocZeroFrame2M();
                    if (frame2M == 0UL && IommuDomainStore.PendingFlushFrameCount > 0u)
                    {
                        _ = IommuDomainStore.DrainPendingDestroyedVmoFlushesLocked();
                        frame2M = PhysicalAllocator.AllocZeroFrame2M();
                    }
                    if (frame2M != 0UL)
                    {
                        for (uint k = 0u; k < 512u; k++)
                        {
                            SetBackingFramePhys(vmo, p + k, frame2M + ((ulong)k * Page4K));
                        }
                        p += 512u;
                        continue;
                    }
                }
                ulong frame = PhysicalAllocator.AllocZeroFrame4K();
                if (frame == 0UL && IommuDomainStore.PendingFlushFrameCount > 0u)
                {
                    _ = IommuDomainStore.DrainPendingDestroyedVmoFlushesLocked();
                    frame = PhysicalAllocator.AllocZeroFrame4K();
                }
                if (frame == 0UL)
                {
                    FreeRadixTreeLocked(vmo, allocatedBackingPages: p, quarantineBackingFrames: false);
                    ResetVmoDescriptorLocked(vmo, topSlots, nextGen);
                    ReleaseVmoChunkIfEmptyLocked(freeId);
                    if (ownerQuotaGroup != 0u)
                    {
                        TaskQuotaStore.RefundFramesLocked(ownerQuotaGroup, totalNeededFrames);
                    }
                    return KernelStatus.OutOfMemory;
                }
                SetBackingFramePhys(vmo, p, frame);
                p++;
            }

            vmo->Active = 1;
            vmo->OwnerTaskId = ownerTaskId;
            vmo->ByteSize = (ulong)pageCount * Page4K;
            vmo->AllocatedBackingPages = pageCount;
            vmo->Initializing = 0;
            vmo->AbortedInit = 0;
            vmo->Revoked = 0;
            vmo->InternalOwned = internalOwned;
            if (ownerQuotaGroup != 0u)
            {
                TaskQuotaStore.AddReferenceLocked(ownerQuotaGroup);
                vmo->ChargedQuotaGroupId = ownerQuotaGroup;
                vmo->ChargedFrameCount = totalNeededFrames;
            }
            if (ownerTask != null)
            {
                ownerTask->OwnedVmoCount++;
            }
            outVmoId = freeId;
            return KernelStatus.Ok;
        }

        /// <summary>Allocates a kernel-internal VMO owned by <paramref name="ownerTaskId"/> without consuming a Ring-3 handle slot.</summary>
        /// <param name="ownerTaskId">One-based owning task identifier.</param>
        /// <param name="byteLength">Requested byte length, rounded up to 4 KB pages.</param>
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
        /// <param name="byteLength">Requested byte length, rounded up to 4 KB pages.</param>
        /// <param name="outVmoId">Receives the zero-based VMO slot identifier on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus CreateInternalLocked(uint ownerTaskId, ulong byteLength, out uint outVmoId)
        {
            return AllocateVmoDescriptorLocked(ownerTaskId, byteLength, internalOwned: 1u, out outVmoId);
        }

        /// <summary>Ensures radix intermediate L1 and L0 pages exist for <paramref name="pageIndex"/> while holding <see cref="VmoLock"/>.</summary>
        /// <param name="vmo">Initializing VMO descriptor.</param>
        /// <param name="pageIndex">Zero-based backing page index.</param>
        /// <returns>True when the radix path is ready for <see cref="SetBackingFramePhys"/>.</returns>
        private static bool EnsureRadixSlotForPageLocked(VmoObject* vmo, uint pageIndex)
        {
            if (vmo->RadixDepth == 0)
            {
                return true;
            }
            if (vmo->RadixDepth == 1)
            {
                uint l0Idx = pageIndex >> 9;
                if (vmo->FrameListPages[l0Idx] == 0UL)
                {
                    ulong l0Phys = PhysicalAllocator.AllocZeroFrame4K();
                    if (l0Phys == 0UL && IommuDomainStore.PendingFlushFrameCount > 0u)
                    {
                        _ = IommuDomainStore.DrainPendingDestroyedVmoFlushesLocked();
                        l0Phys = PhysicalAllocator.AllocZeroFrame4K();
                    }
                    if (l0Phys == 0UL)
                    {
                        return false;
                    }
                    vmo->FrameListPages[l0Idx] = l0Phys;
                    vmo->MetadataPageCount++;
                }
                return true;
            }

            uint l1Idx = pageIndex >> 18;
            uint l0InL1 = (pageIndex >> 9) & 511u;
            if (vmo->FrameListPages[l1Idx] == 0UL)
            {
                ulong l1Phys = PhysicalAllocator.AllocZeroFrame4K();
                if (l1Phys == 0UL && IommuDomainStore.PendingFlushFrameCount > 0u)
                {
                    _ = IommuDomainStore.DrainPendingDestroyedVmoFlushesLocked();
                    l1Phys = PhysicalAllocator.AllocZeroFrame4K();
                }
                if (l1Phys == 0UL)
                {
                    return false;
                }
                vmo->FrameListPages[l1Idx] = l1Phys;
                vmo->MetadataPageCount++;
            }
            ulong* l1Virt = (ulong*)PhysicalAllocator.PhysToVirt(vmo->FrameListPages[l1Idx]);
            if (l1Virt[l0InL1] == 0UL)
            {
                ulong l0Phys = PhysicalAllocator.AllocZeroFrame4K();
                if (l0Phys == 0UL && IommuDomainStore.PendingFlushFrameCount > 0u)
                {
                    _ = IommuDomainStore.DrainPendingDestroyedVmoFlushesLocked();
                    l0Phys = PhysicalAllocator.AllocZeroFrame4K();
                }
                if (l0Phys == 0UL)
                {
                    return false;
                }
                l1Virt[l0InL1] = l0Phys;
                vmo->MetadataPageCount++;
            }
            return true;
        }

        /// <summary>Reclaims all backing frames, radix metadata, quota charges, and descriptor state of an aborted staged VMO under TaskLock and VmoLock.</summary>
        /// <param name="vmoId">Zero-based VMO slot identifier.</param>
        /// <param name="vmo">Staged initializing VMO descriptor to reclaim.</param>
        private static void AbortInitializingVmoLocked(uint vmoId, VmoObject* vmo)
        {
            uint ownerTaskId = vmo->OwnerTaskId;
            if (ownerTaskId != 0u)
            {
                TaskControlBlock* owner = TaskManager.GetTaskById(ownerTaskId);
                if (owner != null && owner->OwnedVmoCount > 0u)
                {
                    owner->OwnedVmoCount--;
                }
            }
            uint nextGen = NextVmoGenerationLocked(vmo->ObjectGeneration);
            uint qg = vmo->ChargedQuotaGroupId;
            ulong charged = vmo->ChargedFrameCount;
            uint topSlots = vmo->TopRadixSlots;
            FreeRadixTreeLocked(vmo, vmo->AllocatedBackingPages, quarantineBackingFrames: false);
            if (qg != 0u)
            {
                TaskQuotaStore.RefundFramesLocked(qg, charged);
                TaskQuotaStore.ReleaseReferenceLocked(qg);
            }
            ResetVmoDescriptorLocked(vmo, topSlots, nextGen);
            ReleaseVmoChunkIfEmptyLocked(vmoId);
        }

        /// <summary>Allocates a zero-filled VMO and inserts a handle into <paramref name="caller"/>, executing bulk frame zeroing outside TaskLock and VmoLock.</summary>
        /// <param name="caller">Task invoking VmoCreate.</param>
        /// <param name="byteLength">Requested byte length, rounded up to 4 KB pages.</param>
        /// <param name="flags">Reserved creation flags (must be zero).</param>
        /// <param name="outHandle">Receives the newly created 64-bit capability handle on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus Create(TaskControlBlock* caller, ulong byteLength, ulong flags, out ulong outHandle)
        {
            outHandle = 0;
            if (caller == null || flags != 0 || byteLength == 0 || byteLength > ((ulong)MaxPagesPerVmo * Page4K))
            {
                return KernelStatus.InvalidArgument;
            }
            uint pageCount = (uint)((byteLength + Page4K - 1UL) >> 12);
            if (pageCount == 0u || pageCount > MaxPagesPerVmo)
            {
                return KernelStatus.InvalidArgument;
            }

            if (pageCount <= 8u)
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

            byte radixDepth;
            uint l0Count;
            uint l1Count;
            uint topSlots;
            ulong radixMetaPages;
            if (pageCount <= MaxTopRadixSlots)
            {
                radixDepth = 0;
                l0Count = 0u;
                l1Count = 0u;
                topSlots = pageCount;
                radixMetaPages = 0UL;
            }
            else if (pageCount <= MaxDepth1Pages)
            {
                radixDepth = 1;
                l0Count = (pageCount + 511u) >> 9;
                l1Count = 0u;
                topSlots = l0Count;
                radixMetaPages = l0Count;
            }
            else
            {
                radixDepth = 2;
                l0Count = (pageCount + 511u) >> 9;
                l1Count = (l0Count + 511u) >> 9;
                topSlots = l1Count;
                radixMetaPages = (ulong)l1Count + (ulong)l0Count;
            }

            uint vmoId = 0u;
            VmoObject* vmo = null;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                if (!TaskManager.IsTaskAliveLocked(caller))
                {
                    IrqSpinLock.Release(vlk, vTok);
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.InvalidHandle;
                }

                bool allowEmergency = caller->IsRootTask != 0u;
                ulong totalNeededFrames = (ulong)pageCount + radixMetaPages;
                uint ownerQuotaGroup = caller->QuotaGroupId;
                bool hasCapacity = PhysicalAllocator.FreeFrameCount >= totalNeededFrames &&
                                   (allowEmergency || PhysicalAllocator.HasUnprivilegedHeadroom(totalNeededFrames));
                if (!hasCapacity && PhysicalAllocator.HasInFlightDeferredFrees())
                {
                    PhysicalAllocator.WaitInFlightDeferredFrees();
                    hasCapacity = PhysicalAllocator.FreeFrameCount >= totalNeededFrames &&
                                  (allowEmergency || PhysicalAllocator.HasUnprivilegedHeadroom(totalNeededFrames));
                }
                if (!hasCapacity)
                {
                    IrqSpinLock.Release(vlk, vTok);
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.OutOfMemory;
                }
                if (ownerQuotaGroup != 0u && !TaskQuotaStore.TryChargeFramesLocked(ownerQuotaGroup, totalNeededFrames))
                {
                    IrqSpinLock.Release(vlk, vTok);
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.OutOfMemory;
                }

                if (!TryAllocateVmoSlotLocked(allowEmergency, totalNeededFrames, out vmoId, out vmo, out uint nextGen))
                {
                    if (ownerQuotaGroup != 0u)
                    {
                        TaskQuotaStore.RefundFramesLocked(ownerQuotaGroup, totalNeededFrames);
                    }
                    IrqSpinLock.Release(vlk, vTok);
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.OutOfMemory;
                }
                ResetVmoDescriptorLocked(vmo, 0u, nextGen);
                vmo->Active = 1u;
                vmo->OwnerTaskId = caller->TaskId;
                vmo->ByteSize = (ulong)pageCount * Page4K;
                vmo->PageCount = pageCount;
                vmo->RadixDepth = radixDepth;
                vmo->TopRadixSlots = topSlots;
                vmo->AllocatedBackingPages = 0u;
                vmo->Initializing = 1;
                vmo->AbortedInit = 0;
                vmo->InternalOwned = 1u;
                if (ownerQuotaGroup != 0u)
                {
                    TaskQuotaStore.AddReferenceLocked(ownerQuotaGroup);
                    vmo->ChargedQuotaGroupId = ownerQuotaGroup;
                    vmo->ChargedFrameCount = totalNeededFrames;
                }
                caller->OwnedVmoCount++;
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
            }

            const int MaxBatchItems = 32;
            ulong* batchPhys = stackalloc ulong[MaxBatchItems];
            byte* batchIs2M = stackalloc byte[MaxBatchItems];
            byte* batchNeedZero = stackalloc byte[MaxBatchItems];

            uint populated = 0u;
            while (populated < pageCount)
            {
                int batchCount = 0;
                int twoMegCount = 0;
                fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
                fixed (TicketSpinLock* vlk = &VmoLock)
                {
                    SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                    SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                    if (!TaskManager.IsTaskAliveLocked(caller) || vmo->AbortedInit != 0)
                    {
                        AbortInitializingVmoLocked(vmoId, vmo);
                        IrqSpinLock.Release(vlk, vTok);
                        IrqSpinLock.Release(tlk, tTok);
                        return KernelStatus.InvalidHandle;
                    }

                    while (populated < pageCount && batchCount < MaxBatchItems && twoMegCount < 4)
                    {
                        if ((pageCount - populated) >= 512u)
                        {
                            ulong frame2M = PhysicalAllocator.AllocRawFrame2M();
                            if (frame2M == 0UL && IommuDomainStore.PendingFlushFrameCount > 0u)
                            {
                                _ = IommuDomainStore.DrainPendingDestroyedVmoFlushesLocked();
                                frame2M = PhysicalAllocator.AllocRawFrame2M();
                            }
                            if (frame2M != 0UL)
                            {
                                bool radixOk = true;
                                for (uint k = 0u; k < 512u; k++)
                                {
                                    if (!EnsureRadixSlotForPageLocked(vmo, populated + k))
                                    {
                                        radixOk = false;
                                        break;
                                    }
                                    SetBackingFramePhys(vmo, populated + k, frame2M + ((ulong)k * Page4K));
                                    vmo->AllocatedBackingPages++;
                                }
                                if (!radixOk)
                                {
                                    for (uint k = vmo->AllocatedBackingPages - populated; k < 512u; k++)
                                    {
                                        PhysicalAllocator.FreeFrame4K(frame2M + ((ulong)k * Page4K));
                                    }
                                    AbortInitializingVmoLocked(vmoId, vmo);
                                    IrqSpinLock.Release(vlk, vTok);
                                    IrqSpinLock.Release(tlk, tTok);
                                    return KernelStatus.OutOfMemory;
                                }
                                populated += 512u;
                                batchPhys[batchCount] = frame2M;
                                batchIs2M[batchCount] = 1;
                                batchNeedZero[batchCount] = 1;
                                batchCount++;
                                twoMegCount++;
                                continue;
                            }
                        }

                        if (!EnsureRadixSlotForPageLocked(vmo, populated))
                        {
                            AbortInitializingVmoLocked(vmoId, vmo);
                            IrqSpinLock.Release(vlk, vTok);
                            IrqSpinLock.Release(tlk, tTok);
                            return KernelStatus.OutOfMemory;
                        }
                        ulong frame = PhysicalAllocator.AllocRawFrame4K(out bool alreadyZeroed);
                        if (frame == 0UL && IommuDomainStore.PendingFlushFrameCount > 0u)
                        {
                            _ = IommuDomainStore.DrainPendingDestroyedVmoFlushesLocked();
                            frame = PhysicalAllocator.AllocRawFrame4K(out alreadyZeroed);
                        }
                        if (frame == 0UL)
                        {
                            AbortInitializingVmoLocked(vmoId, vmo);
                            IrqSpinLock.Release(vlk, vTok);
                            IrqSpinLock.Release(tlk, tTok);
                            return KernelStatus.OutOfMemory;
                        }
                        SetBackingFramePhys(vmo, populated, frame);
                        populated++;
                        vmo->AllocatedBackingPages = populated;
                        batchPhys[batchCount] = frame;
                        batchIs2M[batchCount] = 0;
                        batchNeedZero[batchCount] = alreadyZeroed ? (byte)0 : (byte)1;
                        batchCount++;
                    }

                    IrqSpinLock.Release(vlk, vTok);
                    IrqSpinLock.Release(tlk, tTok);
                }

                for (int b = 0; b < batchCount; b++)
                {
                    if (batchNeedZero[b] == 0)
                    {
                        continue;
                    }
                    if (batchIs2M[b] != 0)
                    {
                        PhysicalAllocator.ZeroFrame2M(batchPhys[b]);
                    }
                    else
                    {
                        PhysicalAllocator.ZeroFrame4K(batchPhys[b]);
                    }
                }
            }

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                if (!TaskManager.IsTaskAliveLocked(caller) || vmo->AbortedInit != 0)
                {
                    AbortInitializingVmoLocked(vmoId, vmo);
                    IrqSpinLock.Release(vlk, vTok);
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.InvalidHandle;
                }

                vmo->Initializing = 0;
                vmo->InternalOwned = 0u;
                if (!TaskManager.TryInsertHandleLocked(caller, ObjectKind.Vmo, RightsMask.AllVmo, vmoId, 0, out ulong handle, out _))
                {
                    DestroyVmoByIdLocked(vmoId);
                    IrqSpinLock.Release(vlk, vTok);
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.OutOfMemory;
                }

                outHandle = handle;
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return KernelStatus.Ok;
            }
        }

        /// <summary>Creates a single-page 4 KB VMO using the local per-core magazine fast path with scalar writes only (zero XMM/FP).</summary>
        /// <param name="caller">Alive calling task.</param>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <param name="outHandle">Receives the packed VMO handle on success.</param>
        /// <returns>True when created cleanly on the fast path, or false to fall back to the slow path.</returns>
        internal static bool TryCreateSinglePageFromMagazineFastLocked(TaskControlBlock* caller, uint cpuId, out ulong outHandle)
        {
            outHandle = 0UL;
            if (!TaskManager.IsTaskAliveLocked(caller) || MaxVmos <= 0 || TableFrameCount == 0UL)
            {
                return false;
            }
            if (caller->IsRootTask == 0u && !PhysicalAllocator.HasUnprivilegedHeadroom(1UL))
            {
                return false;
            }
            uint ownerQuotaGroup = caller->QuotaGroupId;
            if (ownerQuotaGroup != 0u && !TaskQuotaStore.TryChargeFramesLocked(ownerQuotaGroup, 1UL))
            {
                return false;
            }

            int freeId = -1;
            int maxChunks = (MaxVmos + VmosPerChunk - 1) / VmosPerChunk;
            int startChunk = (_nextFreeVmo >= 0 && _nextFreeVmo < MaxVmos) ? (_nextFreeVmo / VmosPerChunk) : 0;
            for (int off = 0; off < maxChunks && freeId < 0; off++)
            {
                int chunkIdx = startChunk + off;
                if (chunkIdx >= maxChunks)
                {
                    chunkIdx -= maxChunks;
                }
                int dirIdx = chunkIdx >> 9;
                ulong dirPhys = _vmoDirs.DirPhys[dirIdx];
                if (dirPhys == 0UL)
                {
                    continue;
                }
                ulong chunkPhys = ((ulong*)PhysicalAllocator.PhysToVirt(dirPhys))[chunkIdx & 511];
                if (chunkPhys == 0UL)
                {
                    continue;
                }
                VmoObject* chunk = (VmoObject*)PhysicalAllocator.PhysToVirt(chunkPhys);
                uint baseId = (uint)chunkIdx * (uint)VmosPerChunk;
                for (uint s = 0u; s < (uint)VmosPerChunk; s++)
                {
                    uint id = baseId + s;
                    if (id >= (uint)MaxVmos)
                    {
                        break;
                    }
                    if (chunk[s].Active == 0u)
                    {
                        freeId = (int)id;
                        _nextFreeVmo = (id + 1u) < (uint)MaxVmos ? (int)(id + 1u) : 0;
                        break;
                    }
                }
            }
            if (freeId < 0)
            {
                if (ownerQuotaGroup != 0u)
                {
                    TaskQuotaStore.RefundFramesLocked(ownerQuotaGroup, 1UL);
                }
                return false;
            }

            if (!PhysicalAllocator.TryPopMagazineFrameFast(cpuId, out ulong framePhys))
            {
                if (ownerQuotaGroup != 0u)
                {
                    TaskQuotaStore.RefundFramesLocked(ownerQuotaGroup, 1UL);
                }
                return false;
            }

            if (!TaskManager.TryInsertHandleLocked(caller, ObjectKind.Vmo, RightsMask.AllVmo, (uint)freeId, 0, out ulong handle, out _))
            {
                PhysicalAllocator.FreeFrame4K(framePhys);
                if (ownerQuotaGroup != 0u)
                {
                    TaskQuotaStore.RefundFramesLocked(ownerQuotaGroup, 1UL);
                }
                return false;
            }

            VmoObject* vmo = GetVmoPtr((uint)freeId);
            uint nextGen = NextVmoGenerationLocked(vmo->ObjectGeneration);
            vmo->Active = 1u;
            vmo->OwnerTaskId = caller->TaskId;
            vmo->ByteSize = Page4K;
            vmo->PageCount = 1u;
            vmo->Revoked = 0u;
            vmo->TopRadixSlots = 1u;
            vmo->InternalOwned = 0u;
            vmo->ObjectGeneration = nextGen;
            vmo->UnconfirmedDma = 0u;
            vmo->ActiveMappingCount = 0u;
            vmo->ActiveDerivedCount = 0u;
            vmo->MetadataPageCount = 0u;
            vmo->DmaBindCount = 0;
            vmo->RadixDepth = 0;
            vmo->IsWriteCombining = 0;
            vmo->MmioPhysBase = 0UL;
            vmo->MappingOverflowHeadPhys = 0UL;
            vmo->DerivedOverflowHeadPhys = 0UL;
            vmo->ChargedQuotaGroupId = ownerQuotaGroup;
            vmo->EverMapped = 0u;
            vmo->ChargedFrameCount = ownerQuotaGroup != 0u ? 1UL : 0UL;
            vmo->AllocatedBackingPages = 1u;
            vmo->Initializing = 0;
            vmo->AbortedInit = 0;
            vmo->FrameListPages[0] = framePhys;
            if (ownerQuotaGroup != 0u)
            {
                TaskQuotaStore.AddReferenceLocked(ownerQuotaGroup);
            }
            caller->OwnedVmoCount++;
            outHandle = handle;
            return true;
        }

        /// <summary>Closes an inline derived VMO handle or an unmapped leaf 1-page root VMO handle with scalar writes only (zero XMM/FP), deferring frame free outside locks.</summary>
        /// <param name="caller">Alive calling task.</param>
        /// <param name="vmoHandle">Packed VMO capability handle.</param>
        /// <param name="deferredFramePhys">Receives the detached 4 KB backing frame requiring post-lock <see cref="PhysicalAllocator.FreeFrame4K"/> and <see cref="PhysicalAllocator.EndDeferredFree"/>, or 0.</param>
        /// <returns>True when handled cleanly on the fast path, or false to fall back to the slow path.</returns>
        internal static bool TryFastCloseSimpleVmoLocked(TaskControlBlock* caller, ulong vmoHandle, out ulong deferredFramePhys)
        {
            deferredFramePhys = 0UL;
            if (!TaskManager.IsTaskAliveLocked(caller) || !TaskManager.TryResolveHandleLocked(caller, vmoHandle, ObjectKind.Vmo, out CapabilitySlot* slot))
            {
                return false;
            }
            uint slotIndex = HandleCodec.GetSlotIndex(vmoHandle);
            uint vmoId = slot->ObjectId;
            if (vmoId >= (uint)MaxVmos)
            {
                return false;
            }
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo == null || vmo->Active == 0u)
            {
                return false;
            }

            if (slot->IsDerivedGrant != 0)
            {
                VmoDerivedHandleEntry* inlineDer = (VmoDerivedHandleEntry*)vmo->InlineDerived;
                for (int i = 0; i < InlineDerivedCount; i++)
                {
                    if (inlineDer[i].Active != 0u && inlineDer[i].TaskId == caller->TaskId && inlineDer[i].SlotIndex == slotIndex)
                    {
                        inlineDer[i].Active = 0u;
                        inlineDer[i].TaskId = 0u;
                        inlineDer[i].SlotIndex = 0u;
                        inlineDer[i].Pad = 0u;
                        if (vmo->ActiveDerivedCount > 0u)
                        {
                            vmo->ActiveDerivedCount--;
                        }
                        if (caller->VmoRefCount > 0u)
                        {
                            caller->VmoRefCount--;
                        }
                        TaskManager.ClearSlotForLinearMoveLocked(caller, slotIndex);
                        return true;
                    }
                }
                return false;
            }

            if (vmo->MmioPhysBase != 0UL ||
                vmo->PageCount != 1u ||
                vmo->RadixDepth != 0 ||
                vmo->ActiveMappingCount != 0u ||
                vmo->ActiveDerivedCount != 0u ||
                vmo->DmaBindCount != 0 ||
                vmo->UnconfirmedDma != 0u ||
                vmo->MappingOverflowHeadPhys != 0UL ||
                vmo->DerivedOverflowHeadPhys != 0UL ||
                (vmo->EverMapped != 0u &&
                 KernelPlatform.AtomicLoadAcquireU32(&vmo->InFlightShootdowns) != 0u))
            {
                return false;
            }

            uint chunkBaseId = (vmoId / (uint)VmosPerChunk) * (uint)VmosPerChunk;
            bool otherActiveInChunk = false;
            for (uint s = 0u; s < (uint)VmosPerChunk; s++)
            {
                uint peerId = chunkBaseId + s;
                if (peerId != vmoId && peerId < (uint)MaxVmos)
                {
                    VmoObject* peer = GetVmoPtr(peerId);
                    if (peer != null && peer->Active != 0u)
                    {
                        otherActiveInChunk = true;
                        break;
                    }
                }
            }
            if (!otherActiveInChunk)
            {
                return false;
            }

            ulong framePhys = vmo->FrameListPages[0];
            uint ownerTaskId = vmo->OwnerTaskId;
            if (ownerTaskId != 0u)
            {
                TaskControlBlock* owner = TaskManager.GetTaskById(ownerTaskId);
                if (owner != null && owner->OwnedVmoCount > 0u)
                {
                    owner->OwnedVmoCount--;
                }
            }
            uint vmoQuotaGroup = vmo->ChargedQuotaGroupId;
            ulong chargedFrames = vmo->ChargedFrameCount;
            if (vmoQuotaGroup != 0u)
            {
                TaskQuotaStore.RefundFramesLocked(vmoQuotaGroup, chargedFrames);
                TaskQuotaStore.ReleaseReferenceLocked(vmoQuotaGroup);
            }
            uint nextGen = NextVmoGenerationLocked(vmo->ObjectGeneration);
            vmo->FrameListPages[0] = 0UL;
            vmo->Active = 0u;
            vmo->OwnerTaskId = 0u;
            vmo->ByteSize = 0UL;
            vmo->PageCount = 0u;
            vmo->Revoked = 0u;
            vmo->TopRadixSlots = 0u;
            vmo->InternalOwned = 0u;
            vmo->ObjectGeneration = nextGen;
            vmo->UnconfirmedDma = 0u;
            vmo->ActiveMappingCount = 0u;
            vmo->ActiveDerivedCount = 0u;
            vmo->MetadataPageCount = 0u;
            vmo->DmaBindCount = 0;
            vmo->RadixDepth = 0;
            vmo->IsWriteCombining = 0;
            vmo->MmioPhysBase = 0UL;
            vmo->MappingOverflowHeadPhys = 0UL;
            vmo->DerivedOverflowHeadPhys = 0UL;
            vmo->ChargedQuotaGroupId = 0u;
            vmo->EverMapped = 0u;
            vmo->ChargedFrameCount = 0UL;
            _nextFreeVmo = (int)vmoId;
            TaskManager.ClearSlotForLinearMoveLocked(caller, slotIndex);
            if (framePhys != 0UL)
            {
                PhysicalAllocator.BeginDeferredFree();
                deferredFramePhys = framePhys;
            }
            return true;
        }

        /// <summary>Creates a VMO while the caller holds both <see cref="TaskManager.TaskLock"/> and <see cref="VmoLock"/>.</summary>
        /// <param name="caller">Task owning the new VMO.</param>
        /// <param name="byteLength">Requested byte length, rounded up to 4 KB pages.</param>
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
        /// <param name="physBase">4 KB-aligned non-zero physical base address of the MMIO window.</param>
        /// <param name="byteLength">Requested byte length rounded up to 4 KB pages (up to 64 MB).</param>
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
        /// <param name="physBase">4 KB-aligned non-zero physical base address.</param>
        /// <param name="byteLength">Requested byte length rounded up to 4 KB pages.</param>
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
            if (physBase == 0UL || (physBase & (Page4K - 1UL)) != 0UL || byteLength == 0UL || byteLength > ((ulong)MaxMmioPagesPerVmo * Page4K))
            {
                return KernelStatus.InvalidArgument;
            }
            uint pageCount = (uint)((byteLength + Page4K - 1UL) >> 12);
            ulong roundedBytes = (ulong)pageCount * Page4K;
            if (pageCount == 0u || pageCount > MaxMmioPagesPerVmo || physBase + roundedBytes < physBase)
            {
                return KernelStatus.InvalidArgument;
            }

            if (!TryAllocateVmoSlotLocked(owner->IsRootTask != 0u, 0UL, out uint freeId, out VmoObject* vmo, out uint nextGen))
            {
                return KernelStatus.OutOfMemory;
            }
            ResetVmoDescriptorLocked(vmo, 0u, nextGen);
            vmo->Active = 1u;
            vmo->OwnerTaskId = owner->TaskId;
            vmo->ByteSize = roundedBytes;
            vmo->PageCount = pageCount;
            vmo->AllocatedBackingPages = pageCount;
            vmo->TopRadixSlots = 0u;
            vmo->RadixDepth = 0;
            vmo->IsWriteCombining = writeCombining ? (byte)1 : (byte)0;
            vmo->MmioPhysBase = physBase;
            owner->OwnedVmoCount++;

            RightsMask mmioRights = RightsMask.Read | RightsMask.Write | RightsMask.Map | RightsMask.Grant | RightsMask.Transfer | RightsMask.Manage;
            if (!TaskManager.TryInsertHandleLocked(owner, ObjectKind.Vmo, mmioRights, freeId, 0, out ulong handle, out _))
            {
                DestroyVmoByIdLocked(freeId);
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
            if (buffer == null)
            {
                return KernelStatus.InvalidArgument;
            }
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo == null || vmo->Active == 0)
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
            if (vmo == null || vmo->Active == 0)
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
            if (vmo == null || vmo->Active == 0)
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
                VmoDerivedHandleEntry* inlineDer = (VmoDerivedHandleEntry*)vmo->InlineDerived;
                for (int i = 0; i < InlineDerivedCount; i++)
                {
                    if (inlineDer[i].Active != 0 && inlineDer[i].TaskId == fromTaskId && inlineDer[i].SlotIndex == fromSlotIndex)
                    {
                        inlineDer[i].TaskId = toTaskId;
                        inlineDer[i].SlotIndex = toSlotIndex;
                        UpdateTransferredVmoRefCountsLocked(fromTaskId, toTaskId);
                        return;
                    }
                }
                ulong blkPhys = vmo->DerivedOverflowHeadPhys;
                while (blkPhys != 0UL)
                {
                    VmoDerivedBlock* blk = (VmoDerivedBlock*)PhysicalAllocator.PhysToVirt(blkPhys);
                    VmoDerivedHandleEntry* entries = (VmoDerivedHandleEntry*)blk->Entries;
                    for (int i = 0; i < DerivedPerOverflowBlock; i++)
                    {
                        if (entries[i].Active != 0 && entries[i].TaskId == fromTaskId && entries[i].SlotIndex == fromSlotIndex)
                        {
                            entries[i].TaskId = toTaskId;
                            entries[i].SlotIndex = toSlotIndex;
                            UpdateTransferredVmoRefCountsLocked(fromTaskId, toTaskId);
                            return;
                        }
                    }
                    blkPhys = blk->NextBlockPhys;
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

        /// <summary>Transfers one derived VMO reference count between sending and receiving tasks.</summary>
        /// <param name="fromTaskId">One-based sending task identifier.</param>
        /// <param name="toTaskId">One-based receiving task identifier.</param>
        private static void UpdateTransferredVmoRefCountsLocked(uint fromTaskId, uint toTaskId)
        {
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
        }

        /// <summary>Maps a slice of a VMO into a target task address space under TaskLock and VmoLock.</summary>
        /// <param name="caller">Task invoking VmoMap.</param>
        /// <param name="taskHandle">Target task capability handle, or 0 for <paramref name="caller"/> itself.</param>
        /// <param name="vmoHandle">Capability handle referencing the VMO to map.</param>
        /// <param name="vaddrHint">4 KB-aligned Ring-3 virtual address inside the user VMO window.</param>
        /// <param name="offset">4 KB-aligned byte offset into the VMO.</param>
        /// <param name="length">4 KB-aligned mapping length in bytes.</param>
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
            bool mayDefer = prot == MapProt.None || (prot & MapProt.Replace) != 0;
            if (!mayDefer)
            {
                fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
                fixed (TicketSpinLock* vlk = &VmoLock)
                {
                    SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                    SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                    KernelStatus mapStatus = MapLocked(caller, taskHandle, vmoHandle, vaddrHint, offset, length, prot, allowSystemUserRange: false, null, out outMappedVaddr);
                    IrqSpinLock.Release(vlk, vTok);
                    IrqSpinLock.Release(tlk, tTok);
                    return mapStatus;
                }
            }
            DeferredVmoRelease deferred = default;
            KernelStatus status;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                status = MapLocked(caller, taskHandle, vmoHandle, vaddrHint, offset, length, prot, allowSystemUserRange: false, &deferred, out outMappedVaddr);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
            }
            ExecuteDeferredRelease(ref deferred);
            return status;
        }

        /// <summary>Maps a kernel-internal VMO by identifier into <paramref name="targetTask"/> under TaskLock and VmoLock.</summary>
        /// <param name="targetTask">Destination task address space.</param>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <param name="vaddrHint">4 KB-aligned Ring-3 virtual address.</param>
        /// <param name="offset">4 KB-aligned byte offset into the VMO.</param>
        /// <param name="length">4 KB-aligned mapping length in bytes.</param>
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
        /// <param name="vaddrHint">4 KB-aligned Ring-3 virtual address.</param>
        /// <param name="offset">4 KB-aligned byte offset into the VMO.</param>
        /// <param name="length">4 KB-aligned mapping length in bytes.</param>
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
        /// <param name="vaddrHint">4 KB-aligned Ring-3 virtual address.</param>
        /// <param name="offset">4 KB-aligned byte offset into the VMO.</param>
        /// <param name="length">4 KB-aligned mapping length in bytes.</param>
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
            return MapLocked(caller, taskHandle, vmoHandle, vaddrHint, offset, length, prot, allowSystemUserRange, null, out outMappedVaddr);
        }

        /// <summary>Maps, unmaps, or reprotects a VMO slice while holding TaskLock and VmoLock, optionally deferring TLB shootdown and freed table frames into <paramref name="deferred"/>.</summary>
        /// <param name="caller">Task invoking VmoMap.</param>
        /// <param name="taskHandle">Target task capability handle, or 0 for <paramref name="caller"/> itself.</param>
        /// <param name="vmoHandle">Capability handle referencing the VMO to map.</param>
        /// <param name="vaddrHint">4 KB-aligned Ring-3 virtual address.</param>
        /// <param name="offset">4 KB-aligned byte offset into the VMO.</param>
        /// <param name="length">4 KB-aligned mapping length in bytes.</param>
        /// <param name="prot">Requested page protection flags.</param>
        /// <param name="allowSystemUserRange">True only for kernel-internal thread stack mappings above <see cref="UserMapMax"/>.</param>
        /// <param name="deferred">Optional deferred shootdown and frame-release batch executed outside locks.</param>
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
            DeferredVmoRelease* deferred,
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
            if (vmo == null || vmo->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }
            if (vmo->Revoked != 0 && vmoSlot->IsDerivedGrant != 0 && prot != MapProt.None)
            {
                return KernelStatus.Revoked;
            }

            if (prot == MapProt.None)
            {
                return UnmapViewLocked(targetTask, vmoSlot->ObjectId, vmoSlot->IsDerivedGrant, vaddrHint, offset, length, allowSystemUserRange, deferred, out outMappedVaddr);
            }
            if (isReplace)
            {
                return ReprotectViewLocked(targetTask, vmoSlot->ObjectId, vmoSlot->IsDerivedGrant, vaddrHint, offset, length, baseProt, allowSystemUserRange, deferred, out outMappedVaddr);
            }

            return MapCoreLocked(targetTask, vmoSlot->ObjectId, vmoSlot->IsDerivedGrant, vaddrHint, offset, length, baseProt, allowSystemUserRange, out outMappedVaddr);
        }

        /// <summary>Selectively unmaps an exact or subrange virtual mapping of <paramref name="vmoId"/> inside <paramref name="targetTask"/> while holding TaskLock and VmoLock.</summary>
        /// <param name="targetTask">Destination task control block.</param>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <param name="callerIsDerived">Non-zero when invoked through a derived grant handle.</param>
        /// <param name="vaddrHint">4 KB-aligned Ring-3 virtual start address.</param>
        /// <param name="offset">4 KB-aligned byte offset into the VMO.</param>
        /// <param name="length">4 KB-aligned byte length to unmap.</param>
        /// <param name="allowSystemUserRange">True only for kernel-managed stack mappings.</param>
        /// <param name="deferred">Optional deferred shootdown and table-frame release batch executed outside locks.</param>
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
            DeferredVmoRelease* deferred,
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

            if (!TryVerifyContiguousSpanLocked(vmo, targetTask->TaskId, callerIsDerived, vaddrHint, reqEnd, startPage, out bool accessDenied))
            {
                return accessDenied ? KernelStatus.AccessDenied : KernelStatus.InvalidArgument;
            }

            bool needsSplit = HasEnclosingMappingLocked(vmo, targetTask->TaskId, vaddrHint, reqEnd);
            VmoMappingEntry* splitSlot = null;
            VmoMappingBlock* splitBlock = null;
            if (needsSplit)
            {
                bool allowEmergency = targetTask->IsRootTask != 0u;
                splitSlot = AllocateMappingSlotLocked(vmo, allowEmergency, targetTask->QuotaGroupId, out splitBlock);
                if (splitSlot == null)
                {
                    return KernelStatus.OutOfMemory;
                }
            }

            ulong preOpEpoch = targetTask->Pml4MutationEpoch;
            bool splitAny2M = false;
            bool touched2M = false;
            bool startPartial = (vaddrHint & (PageTables.Page2M - 1UL)) != 0UL || length < PageTables.Page2M;
            if (startPartial && PageTables.HasUser2MLargePageAt(targetTask->Pml4Physical, vaddrHint))
            {
                if (!PageTables.SplitUser2MTo4K(targetTask->Pml4Physical, vaddrHint, &targetTask->Pml4MutationEpoch, &targetTask->UserTableFrameCount, targetTask->QuotaGroupId))
                {
                    if (splitBlock != null && splitBlock->LiveCount == 0u)
                    {
                        PruneEmptyMappingBlocksLocked(vmo);
                    }
                    return KernelStatus.OutOfMemory;
                }
                splitAny2M = true;
            }
            ulong lastAddr = reqEnd - Page4K;
            if ((reqEnd & (PageTables.Page2M - 1UL)) != 0UL &&
                (lastAddr & ~(PageTables.Page2M - 1UL)) != (vaddrHint & ~(PageTables.Page2M - 1UL)) &&
                PageTables.HasUser2MLargePageAt(targetTask->Pml4Physical, lastAddr))
            {
                if (!PageTables.SplitUser2MTo4K(targetTask->Pml4Physical, lastAddr, &targetTask->Pml4MutationEpoch, &targetTask->UserTableFrameCount, targetTask->QuotaGroupId))
                {
                    if (splitAny2M)
                    {
                        KernelPlatform.AtomicStoreReleaseU64(&targetTask->Pml4MutationEpoch, targetTask->Pml4MutationEpoch);
                        TaskManager.WaitInFlightPicoReflect(targetTask);
                        int failCpuWords = CpuMask.ActiveWordCount(KernelPlatform.GetOnlineCpuCount());
                        CpuMask failMask;
                        CpuMask.Clear(&failMask, failCpuWords);
                        CpuMask.OrFencedInto(&failMask, &targetTask->ActiveCpuMask, failCpuWords);
                        ContextTagCache.InvalidateTaskAcrossMask(&targetTask->EverLoadedCpuMask, targetTask->TaskId, KernelPlatform.GetOnlineCpuCount());
                        if (CpuMask.IsAnySet(&failMask, failCpuWords))
                        {
                            KernelPlatform.ShootdownTlb(&failMask, 0UL, fullFlush: true);
                        }
                    }
                    if (splitBlock != null && splitBlock->LiveCount == 0u)
                    {
                        PruneEmptyMappingBlocksLocked(vmo);
                    }
                    return KernelStatus.OutOfMemory;
                }
                splitAny2M = true;
            }

            for (uint p = 0; p < pageCount;)
            {
                ulong curVirt = vaddrHint + ((ulong)p * Page4K);
                if ((curVirt & (PageTables.Page2M - 1UL)) == 0UL &&
                    (pageCount - p) >= 512u &&
                    PageTables.HasUser2MLargePageAt(targetTask->Pml4Physical, curVirt))
                {
                    PageTables.UnmapUser2M(
                        targetTask->Pml4Physical,
                        curVirt,
                        flushLocalTlb: false,
                        mutationEpoch: &targetTask->Pml4MutationEpoch);
                    touched2M = true;
                    p += 512u;
                    continue;
                }
                if (PageTables.HasUser2MLargePageAt(targetTask->Pml4Physical, curVirt))
                {
                    if (!PageTables.SplitUser2MTo4K(targetTask->Pml4Physical, curVirt, &targetTask->Pml4MutationEpoch, &targetTask->UserTableFrameCount, targetTask->QuotaGroupId))
                    {
                        KernelPlatform.AtomicStoreReleaseU64(&targetTask->Pml4MutationEpoch, targetTask->Pml4MutationEpoch);
                        TaskManager.WaitInFlightPicoReflect(targetTask);
                        int failCpuWords = CpuMask.ActiveWordCount(KernelPlatform.GetOnlineCpuCount());
                        CpuMask failMask;
                        CpuMask.Clear(&failMask, failCpuWords);
                        CpuMask.OrFencedInto(&failMask, &targetTask->ActiveCpuMask, failCpuWords);
                        ContextTagCache.InvalidateTaskAcrossMask(&targetTask->EverLoadedCpuMask, targetTask->TaskId, KernelPlatform.GetOnlineCpuCount());
                        if (CpuMask.IsAnySet(&failMask, failCpuWords))
                        {
                            KernelPlatform.ShootdownTlb(&failMask, 0UL, fullFlush: true);
                        }
                        if (splitBlock != null && splitBlock->LiveCount == 0u)
                        {
                            PruneEmptyMappingBlocksLocked(vmo);
                        }
                        return KernelStatus.OutOfMemory;
                    }
                    splitAny2M = true;
                }
                PageTables.UnmapUser4K(
                    targetTask->Pml4Physical,
                    curVirt,
                    flushLocalTlb: false,
                    mutationEpoch: &targetTask->Pml4MutationEpoch);
                p++;
            }
            KernelPlatform.AtomicStoreReleaseU64(&targetTask->Pml4MutationEpoch, targetTask->Pml4MutationEpoch);
            TaskManager.WaitInFlightPicoReflect(targetTask);

            bool splitDone = false;
            VmoMappingEntry* inlineMaps = (VmoMappingEntry*)vmo->InlineMappings;
            for (int i = 0; i < InlineMappingCount && !splitDone; i++)
            {
                if (ApplyUnmapToMappingEntryLocked(vmo, null, inlineMaps + i, targetTask, vaddrHint, reqEnd, startPage, pageCount, splitSlot, splitBlock))
                {
                    splitDone = true;
                }
            }
            ulong blkPhys = vmo->MappingOverflowHeadPhys;
            while (blkPhys != 0UL && !splitDone)
            {
                VmoMappingBlock* blk = (VmoMappingBlock*)PhysicalAllocator.PhysToVirt(blkPhys);
                VmoMappingEntry* entries = (VmoMappingEntry*)blk->Entries;
                for (int i = 0; i < MappingsPerOverflowBlock && !splitDone; i++)
                {
                    if (ApplyUnmapToMappingEntryLocked(vmo, blk, entries + i, targetTask, vaddrHint, reqEnd, startPage, pageCount, splitSlot, splitBlock))
                    {
                        splitDone = true;
                    }
                }
                blkPhys = blk->NextBlockPhys;
            }
            PruneEmptyMappingBlocksLocked(vmo);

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

            uint onlineCpus = KernelPlatform.GetOnlineCpuCount();
            bool fullFlush = pageCount > KernelPlatform.MaxRangeShootdownPages || unlinkedCount > 0u || touched2M || splitAny2M;
            uint localCpu = KernelPlatform.GetCurrentCpuId();
            bool localMatchedPreEpoch = !fullFlush &&
                KernelPlatform.IsActiveCr3(targetTask->Pml4Physical) &&
                KernelPlatform.CanPreserveLocalContextTagAfterRangeShootdown() &&
                ContextTagCache.SlotMatches(localCpu, targetTask->TaskId, targetTask->ObjectGeneration, targetTask->Pml4Physical, preOpEpoch);
            ContextTagCache.InvalidateTaskAcrossMask(&targetTask->EverLoadedCpuMask, targetTask->TaskId, onlineCpus);
            int cpuWords = CpuMask.ActiveWordCount(onlineCpus);
            CpuMask shootdownMask;
            CpuMask.Clear(&shootdownMask, cpuWords);
            CpuMask.OrFencedInto(&shootdownMask, &targetTask->ActiveCpuMask, cpuWords);
            bool anyShootdown = CpuMask.IsAnySet(&shootdownMask, cpuWords);
            bool hasRemote = anyShootdown && CpuMask.HasAnyOtherCpu(&shootdownMask, localCpu, cpuWords);
            bool noPriorTaskShootdowns = KernelPlatform.AtomicLoadAcquireU32(&targetTask->InFlightShootdowns) == 0u;
            bool canDeferUnlinked = unlinkedCount == 0u || noPriorTaskShootdowns;
            if (deferred != null)
            {
                if (hasRemote && canDeferUnlinked && !deferred->HasShootdown)
                {
                    BeginInFlightShootdownLocked(deferred, targetTask, vmo);
                    deferred->HasShootdown = true;
                    deferred->FullFlush = fullFlush;
                    deferred->CpuWords = cpuWords;
                    deferred->ShootdownVaddr = vaddrHint;
                    deferred->ShootdownPages = pageCount;
                    CpuMask.Copy(&deferred->ShootdownMask, &shootdownMask, cpuWords);
                    deferred->RestoreTaskGen = targetTask->ObjectGeneration;
                    deferred->RestorePostEpoch = targetTask->Pml4MutationEpoch;
                    deferred->RestoreLocalTag = localMatchedPreEpoch;
                    for (uint f = 0; f < unlinkedCount; f++)
                    {
                        EnqueueDeferredFrame(ref *deferred, unlinkedTables[f]);
                    }
                }
                else
                {
                    if (anyShootdown)
                    {
                        KernelPlatform.ShootdownTlb(&shootdownMask, vaddrHint, fullFlush, pageCount);
                        if (localMatchedPreEpoch && CpuMask.Test(&shootdownMask, localCpu))
                        {
                            ContextTagCache.RestoreSlotEpoch(localCpu, targetTask->TaskId, targetTask->ObjectGeneration, targetTask->Pml4Physical, targetTask->Pml4MutationEpoch);
                        }
                    }
                    if (unlinkedCount > 0u && !noPriorTaskShootdowns)
                    {
                        WaitTaskInFlightShootdowns(targetTask);
                        for (uint f = 0; f < unlinkedCount; f++)
                        {
                            PhysicalAllocator.FreeFrame4K(unlinkedTables[f]);
                        }
                    }
                    else
                    {
                        for (uint f = 0; f < unlinkedCount; f++)
                        {
                            EnqueueDeferredFrame(ref *deferred, unlinkedTables[f]);
                        }
                    }
                }
            }
            else
            {
                if (anyShootdown)
                {
                    KernelPlatform.ShootdownTlb(&shootdownMask, vaddrHint, fullFlush, pageCount);
                    if (localMatchedPreEpoch && CpuMask.Test(&shootdownMask, localCpu))
                    {
                        ContextTagCache.RestoreSlotEpoch(localCpu, targetTask->TaskId, targetTask->ObjectGeneration, targetTask->Pml4Physical, targetTask->Pml4MutationEpoch);
                    }
                }
                for (uint f = 0; f < unlinkedCount; f++)
                {
                    PhysicalAllocator.FreeFrame4K(unlinkedTables[f]);
                }
            }
            if (unlinkedCount > 0u && targetTask->QuotaGroupId != 0u)
            {
                TaskQuotaStore.RefundFramesLocked(targetTask->QuotaGroupId, unlinkedCount);
            }

            outUnmappedVaddr = vaddrHint;
            return KernelStatus.Ok;
        }

        /// <summary>Reports whether any active mapping on <paramref name="vmo"/> strictly encloses [<paramref name="vaddrHint"/>, <paramref name="reqEnd"/>) for <paramref name="taskId"/>.</summary>
        /// <param name="vmo">Target VMO descriptor.</param>
        /// <param name="taskId">Target task identifier.</param>
        /// <param name="vaddrHint">Inclusive unmap start address.</param>
        /// <param name="reqEnd">Exclusive unmap end address.</param>
        /// <returns>True when splitting one mapping record into left and right pieces is required.</returns>
        private static bool HasEnclosingMappingLocked(VmoObject* vmo, uint taskId, ulong vaddrHint, ulong reqEnd)
        {
            VmoMappingEntry* inlineMaps = (VmoMappingEntry*)vmo->InlineMappings;
            for (int i = 0; i < InlineMappingCount; i++)
            {
                if (inlineMaps[i].Active != 0 && inlineMaps[i].TaskId == taskId)
                {
                    ulong entryStart = inlineMaps[i].UserVirt;
                    ulong entryEnd = entryStart + ((ulong)inlineMaps[i].PageCount * Page4K);
                    if (entryStart < vaddrHint && entryEnd > reqEnd)
                    {
                        return true;
                    }
                }
            }
            ulong blkPhys = vmo->MappingOverflowHeadPhys;
            while (blkPhys != 0UL)
            {
                VmoMappingBlock* blk = (VmoMappingBlock*)PhysicalAllocator.PhysToVirt(blkPhys);
                VmoMappingEntry* entries = (VmoMappingEntry*)blk->Entries;
                for (int i = 0; i < MappingsPerOverflowBlock; i++)
                {
                    if (entries[i].Active != 0 && entries[i].TaskId == taskId)
                    {
                        ulong entryStart = entries[i].UserVirt;
                        ulong entryEnd = entryStart + ((ulong)entries[i].PageCount * Page4K);
                        if (entryStart < vaddrHint && entryEnd > reqEnd)
                        {
                            return true;
                        }
                    }
                }
                blkPhys = blk->NextBlockPhys;
            }
            return false;
        }

        /// <summary>Updates, trims, removes, or splits one mapping record intersected by an unmap span.</summary>
        /// <param name="vmo">Owning VMO descriptor.</param>
        /// <param name="ownerBlock">Overflow block containing <paramref name="entry"/>, or null when inline.</param>
        /// <param name="entry">Candidate mapping record.</param>
        /// <param name="targetTask">Target task control block.</param>
        /// <param name="vaddrHint">Inclusive unmap start virtual address.</param>
        /// <param name="reqEnd">Exclusive unmap end virtual address.</param>
        /// <param name="startPage">Starting VMO page index at <paramref name="vaddrHint"/>.</param>
        /// <param name="pageCount">Number of 4 KB pages unmapped.</param>
        /// <param name="splitSlot">Preallocated right-half mapping slot used if an enclosing record is split.</param>
        /// <param name="splitBlock">Overflow block owning <paramref name="splitSlot"/>, or null when inline.</param>
        /// <returns>True when an enclosing mapping was split and the unmap scan can terminate immediately.</returns>
        private static bool ApplyUnmapToMappingEntryLocked(
            VmoObject* vmo,
            VmoMappingBlock* ownerBlock,
            VmoMappingEntry* entry,
            TaskControlBlock* targetTask,
            ulong vaddrHint,
            ulong reqEnd,
            uint startPage,
            uint pageCount,
            VmoMappingEntry* splitSlot,
            VmoMappingBlock* splitBlock)
        {
            if (entry->Active == 0 || entry->TaskId != targetTask->TaskId)
            {
                return false;
            }
            ulong mStart = entry->UserVirt;
            ulong mEnd = mStart + ((ulong)entry->PageCount * Page4K);
            if (mEnd <= vaddrHint || mStart >= reqEnd)
            {
                return false;
            }
            bool hasLeft = vaddrHint > mStart;
            bool hasRight = reqEnd < mEnd;
            if (!hasLeft && !hasRight)
            {
                entry->Active = 0;
                if (ownerBlock != null && ownerBlock->LiveCount > 0u)
                {
                    ownerBlock->LiveCount--;
                }
                if (vmo->ActiveMappingCount > 0u)
                {
                    vmo->ActiveMappingCount--;
                }
                if (targetTask->VmoRefCount > 0)
                {
                    targetTask->VmoRefCount--;
                }
                return false;
            }
            if (!hasLeft && hasRight)
            {
                uint trimPages = (uint)((reqEnd - mStart) >> 12);
                entry->UserVirt = reqEnd;
                entry->StartPage += trimPages;
                entry->PageCount -= trimPages;
                return false;
            }
            if (hasLeft && !hasRight)
            {
                entry->PageCount = (uint)((vaddrHint - mStart) >> 12);
                return false;
            }
            uint leftPages = (uint)((vaddrHint - mStart) >> 12);
            uint rightPages = (uint)((mEnd - reqEnd) >> 12);
            splitSlot->Active = 1;
            splitSlot->TaskId = entry->TaskId;
            splitSlot->UserVirt = reqEnd;
            splitSlot->PageCount = rightPages;
            splitSlot->StartPage = startPage + pageCount;
            splitSlot->IsDerivedGrant = entry->IsDerivedGrant;
            if (splitBlock != null)
            {
                splitBlock->LiveCount++;
            }
            entry->PageCount = leftPages;
            vmo->ActiveMappingCount++;
            targetTask->VmoRefCount++;
            return true;
        }

        /// <summary>Verifies in a single linear pass that disjoint active mappings for <paramref name="taskId"/> cover [<paramref name="vaddrHint"/>, <paramref name="reqEnd"/>) with contiguous VMO pages.</summary>
        /// <param name="vmo">Target VMO descriptor.</param>
        /// <param name="taskId">Target task identifier.</param>
        /// <param name="callerIsDerived">Non-zero when invoked through an attenuated derived VMO handle.</param>
        /// <param name="vaddrHint">Inclusive Ring-3 virtual start address.</param>
        /// <param name="reqEnd">Exclusive Ring-3 virtual end address.</param>
        /// <param name="startPage">Expected starting VMO page index at <paramref name="vaddrHint"/>.</param>
        /// <param name="accessDenied">Set to true if the span is covered but touches a root mapping via a derived handle.</param>
        /// <returns>True when the entire requested span is covered and permitted for the caller.</returns>
        private static bool TryVerifyContiguousSpanLocked(
            VmoObject* vmo,
            uint taskId,
            byte callerIsDerived,
            ulong vaddrHint,
            ulong reqEnd,
            uint startPage,
            out bool accessDenied)
        {
            accessDenied = false;
            if (reqEnd <= vaddrHint)
            {
                return false;
            }
            ulong reqBytes = reqEnd - vaddrHint;
            ulong coveredBytes = 0UL;
            bool sawRoot = false;

            VmoMappingEntry* inlineMaps = (VmoMappingEntry*)vmo->InlineMappings;
            for (int i = 0; i < InlineMappingCount; i++)
            {
                if (!AccumulateSpanOverlap(inlineMaps + i, taskId, vaddrHint, reqEnd, reqBytes, startPage, ref coveredBytes, ref sawRoot))
                {
                    return false;
                }
            }
            ulong blkPhys = vmo->MappingOverflowHeadPhys;
            while (blkPhys != 0UL)
            {
                VmoMappingBlock* blk = (VmoMappingBlock*)PhysicalAllocator.PhysToVirt(blkPhys);
                VmoMappingEntry* entries = (VmoMappingEntry*)blk->Entries;
                for (int i = 0; i < MappingsPerOverflowBlock; i++)
                {
                    if (!AccumulateSpanOverlap(entries + i, taskId, vaddrHint, reqEnd, reqBytes, startPage, ref coveredBytes, ref sawRoot))
                    {
                        return false;
                    }
                }
                blkPhys = blk->NextBlockPhys;
            }
            if (coveredBytes != reqBytes)
            {
                return false;
            }
            if (callerIsDerived != 0 && sawRoot)
            {
                accessDenied = true;
                return false;
            }
            return true;
        }

        /// <summary>Validates and accumulates the clipped overlap of one mapping entry against [<paramref name="vaddrHint"/>, <paramref name="reqEnd"/>).</summary>
        /// <param name="entry">Candidate mapping entry.</param>
        /// <param name="taskId">Target task identifier.</param>
        /// <param name="vaddrHint">Inclusive virtual start address of the requested span.</param>
        /// <param name="reqEnd">Exclusive virtual end address of the requested span.</param>
        /// <param name="reqBytes">Total requested byte length (<paramref name="reqEnd"/> - <paramref name="vaddrHint"/>).</param>
        /// <param name="startPage">Expected starting VMO page index at <paramref name="vaddrHint"/>.</param>
        /// <param name="coveredBytes">Running sum of verified disjoint covered bytes.</param>
        /// <param name="sawRoot">Set to true when any overlapping entry is a non-derived root mapping.</param>
        /// <returns>True when the entry is non-overlapping or matches contiguous VMO page offsets cleanly.</returns>
        private static bool AccumulateSpanOverlap(
            VmoMappingEntry* entry,
            uint taskId,
            ulong vaddrHint,
            ulong reqEnd,
            ulong reqBytes,
            uint startPage,
            ref ulong coveredBytes,
            ref bool sawRoot)
        {
            if (entry->Active == 0 || entry->TaskId != taskId)
            {
                return true;
            }
            ulong entryStart = entry->UserVirt;
            ulong entryEnd = entryStart + ((ulong)entry->PageCount * Page4K);
            if (entryEnd <= vaddrHint || entryStart >= reqEnd)
            {
                return true;
            }
            ulong clipStart = entryStart > vaddrHint ? entryStart : vaddrHint;
            ulong clipEnd = entryEnd < reqEnd ? entryEnd : reqEnd;
            ulong expectedPage = (ulong)startPage + ((clipStart - vaddrHint) >> 12);
            ulong actualPage = (ulong)entry->StartPage + ((clipStart - entryStart) >> 12);
            if (actualPage != expectedPage)
            {
                return false;
            }
            ulong segBytes = clipEnd - clipStart;
            if (segBytes > reqBytes - coveredBytes)
            {
                return false;
            }
            coveredBytes += segBytes;
            if (entry->IsDerivedGrant == 0)
            {
                sawRoot = true;
            }
            return true;
        }

        /// <summary>Updates W^X page protections in-place on an existing matching mapping of <paramref name="vmoId"/> inside <paramref name="targetTask"/> while holding TaskLock and VmoLock.</summary>
        /// <param name="targetTask">Destination task control block.</param>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <param name="callerIsDerived">Non-zero when invoked through a derived grant handle.</param>
        /// <param name="vaddrHint">4 KB-aligned Ring-3 virtual start address.</param>
        /// <param name="offset">4 KB-aligned byte offset into the VMO.</param>
        /// <param name="length">4 KB-aligned byte length to reprotect.</param>
        /// <param name="baseProt">Validated target W^X protection mask without Replace.</param>
        /// <param name="allowSystemUserRange">True only for kernel-managed stack mappings.</param>
        /// <param name="deferred">Optional deferred shootdown batch executed outside locks.</param>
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
            DeferredVmoRelease* deferred,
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

            if (!TryVerifyContiguousSpanLocked(vmo, targetTask->TaskId, callerIsDerived, vaddrHint, reqEnd, startPage, out bool accessDenied))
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
            if ((wantWrite || wantExec) &&
                HasConflictingWxAliasLocked(vmo, startPage, pageCount, wantWrite, wantExec, targetTask->TaskId, vaddrHint, reqEnd))
            {
                return KernelStatus.WxViolation;
            }
            ulong preOpEpoch = targetTask->Pml4MutationEpoch;
            bool touched2M = false;
            bool startPartial = (vaddrHint & (PageTables.Page2M - 1UL)) != 0UL || length < PageTables.Page2M;
            if (startPartial && PageTables.HasUser2MLargePageAt(targetTask->Pml4Physical, vaddrHint))
            {
                if (!PageTables.SplitUser2MTo4K(targetTask->Pml4Physical, vaddrHint, &targetTask->Pml4MutationEpoch, &targetTask->UserTableFrameCount, targetTask->QuotaGroupId))
                {
                    return KernelStatus.OutOfMemory;
                }
                touched2M = true;
            }
            ulong lastAddr = reqEnd - Page4K;
            if ((reqEnd & (PageTables.Page2M - 1UL)) != 0UL &&
                (lastAddr & ~(PageTables.Page2M - 1UL)) != (vaddrHint & ~(PageTables.Page2M - 1UL)) &&
                PageTables.HasUser2MLargePageAt(targetTask->Pml4Physical, lastAddr))
            {
                if (!PageTables.SplitUser2MTo4K(targetTask->Pml4Physical, lastAddr, &targetTask->Pml4MutationEpoch, &targetTask->UserTableFrameCount, targetTask->QuotaGroupId))
                {
                    if (touched2M)
                    {
                        KernelPlatform.AtomicStoreReleaseU64(&targetTask->Pml4MutationEpoch, targetTask->Pml4MutationEpoch);
                        TaskManager.WaitInFlightPicoReflect(targetTask);
                        int failCpuWords = CpuMask.ActiveWordCount(KernelPlatform.GetOnlineCpuCount());
                        CpuMask failMask;
                        CpuMask.Clear(&failMask, failCpuWords);
                        CpuMask.OrFencedInto(&failMask, &targetTask->ActiveCpuMask, failCpuWords);
                        ContextTagCache.InvalidateTaskAcrossMask(&targetTask->EverLoadedCpuMask, targetTask->TaskId, KernelPlatform.GetOnlineCpuCount());
                        if (CpuMask.IsAnySet(&failMask, failCpuWords))
                        {
                            KernelPlatform.ShootdownTlb(&failMask, 0UL, fullFlush: true);
                        }
                    }
                    return KernelStatus.OutOfMemory;
                }
                touched2M = true;
            }

            for (uint p = 0; p < pageCount;)
            {
                ulong vaddr = vaddrHint + ((ulong)p * Page4K);
                if (vmo->MmioPhysBase == 0UL &&
                    (vaddr & (PageTables.Page2M - 1UL)) == 0UL &&
                    (pageCount - p) >= 512u &&
                    PageTables.HasUser2MLargePageAt(targetTask->Pml4Physical, vaddr) &&
                    IsContiguous2MBackingRun(vmo, startPage + p, out ulong phys2M))
                {
                    if (!PageTables.MapUser2M(targetTask->Pml4Physical, vaddr, phys2M, wantWrite, wantExec, flushLocalTlb: false, mutationEpoch: &targetTask->Pml4MutationEpoch, userTableFrameCount: &targetTask->UserTableFrameCount, quotaGroupId: targetTask->QuotaGroupId))
                    {
                        return KernelStatus.OutOfMemory;
                    }
                    touched2M = true;
                    p += 512u;
                    continue;
                }
                if (PageTables.HasUser2MLargePageAt(targetTask->Pml4Physical, vaddr))
                {
                    if (!PageTables.SplitUser2MTo4K(targetTask->Pml4Physical, vaddr, &targetTask->Pml4MutationEpoch, &targetTask->UserTableFrameCount, targetTask->QuotaGroupId))
                    {
                        if (touched2M)
                        {
                            KernelPlatform.AtomicStoreReleaseU64(&targetTask->Pml4MutationEpoch, targetTask->Pml4MutationEpoch);
                            TaskManager.WaitInFlightPicoReflect(targetTask);
                            int failCpuWords = CpuMask.ActiveWordCount(KernelPlatform.GetOnlineCpuCount());
                            CpuMask failMask;
                            CpuMask.Clear(&failMask, failCpuWords);
                            CpuMask.OrFencedInto(&failMask, &targetTask->ActiveCpuMask, failCpuWords);
                            ContextTagCache.InvalidateTaskAcrossMask(&targetTask->EverLoadedCpuMask, targetTask->TaskId, KernelPlatform.GetOnlineCpuCount());
                            if (CpuMask.IsAnySet(&failMask, failCpuWords))
                            {
                                KernelPlatform.ShootdownTlb(&failMask, 0UL, fullFlush: true);
                            }
                        }
                        return KernelStatus.OutOfMemory;
                    }
                    touched2M = true;
                }
                ulong phys = GetBackingFramePhys(vmo, startPage + p);
                bool mapped = vmo->MmioPhysBase != 0UL
                    ? (vmo->IsWriteCombining != 0
                        ? PageTables.MapUserWc4K(targetTask->Pml4Physical, vaddr, phys, wantWrite, flushLocalTlb: false, mutationEpoch: &targetTask->Pml4MutationEpoch, userTableFrameCount: &targetTask->UserTableFrameCount, quotaGroupId: targetTask->QuotaGroupId)
                        : PageTables.MapUserMmio4K(targetTask->Pml4Physical, vaddr, phys, wantWrite, flushLocalTlb: false, mutationEpoch: &targetTask->Pml4MutationEpoch, userTableFrameCount: &targetTask->UserTableFrameCount, quotaGroupId: targetTask->QuotaGroupId))
                    : PageTables.MapUser4K(targetTask->Pml4Physical, vaddr, phys, wantWrite, wantExec, flushLocalTlb: false, mutationEpoch: &targetTask->Pml4MutationEpoch, userTableFrameCount: &targetTask->UserTableFrameCount, quotaGroupId: targetTask->QuotaGroupId);
                if (!mapped)
                {
                    return KernelStatus.OutOfMemory;
                }
                p++;
            }

            if (targetTask->Pml4MutationEpoch != preOpEpoch)
            {
                KernelPlatform.AtomicStoreReleaseU64(&targetTask->Pml4MutationEpoch, targetTask->Pml4MutationEpoch);
                TaskManager.WaitInFlightPicoReflect(targetTask);
                uint onlineCpus = KernelPlatform.GetOnlineCpuCount();
                bool fullFlush = pageCount > KernelPlatform.MaxRangeShootdownPages || touched2M;
                uint localCpu = KernelPlatform.GetCurrentCpuId();
                bool localMatchedPreEpoch = !fullFlush &&
                    KernelPlatform.IsActiveCr3(targetTask->Pml4Physical) &&
                    KernelPlatform.CanPreserveLocalContextTagAfterRangeShootdown() &&
                    ContextTagCache.SlotMatches(localCpu, targetTask->TaskId, targetTask->ObjectGeneration, targetTask->Pml4Physical, preOpEpoch);
                ContextTagCache.InvalidateTaskAcrossMask(&targetTask->EverLoadedCpuMask, targetTask->TaskId, onlineCpus);
                int cpuWords = CpuMask.ActiveWordCount(onlineCpus);
                CpuMask shootdownMask;
                CpuMask.Clear(&shootdownMask, cpuWords);
                CpuMask.OrFencedInto(&shootdownMask, &targetTask->ActiveCpuMask, cpuWords);
                if (CpuMask.IsAnySet(&shootdownMask, cpuWords))
                {
                    bool hasRemote = CpuMask.HasAnyOtherCpu(&shootdownMask, localCpu, cpuWords);
                    if (deferred != null && hasRemote && !deferred->HasShootdown)
                    {
                        BeginInFlightShootdownLocked(deferred, targetTask, vmo);
                        deferred->HasShootdown = true;
                        deferred->FullFlush = fullFlush;
                        deferred->CpuWords = cpuWords;
                        deferred->ShootdownVaddr = vaddrHint;
                        deferred->ShootdownPages = pageCount;
                        CpuMask.Copy(&deferred->ShootdownMask, &shootdownMask, cpuWords);
                        deferred->RestoreTaskGen = targetTask->ObjectGeneration;
                        deferred->RestorePostEpoch = targetTask->Pml4MutationEpoch;
                        deferred->RestoreLocalTag = localMatchedPreEpoch;
                    }
                    else
                    {
                        KernelPlatform.ShootdownTlb(&shootdownMask, vaddrHint, fullFlush, pageCount);
                        if (localMatchedPreEpoch && CpuMask.Test(&shootdownMask, localCpu))
                        {
                            ContextTagCache.RestoreSlotEpoch(localCpu, targetTask->TaskId, targetTask->ObjectGeneration, targetTask->Pml4Physical, targetTask->Pml4MutationEpoch);
                        }
                    }
                }
            }

            outMappedVaddr = vaddrHint;
            return KernelStatus.Ok;
        }

        /// <summary>Validates alignment, range, W^X, and non-overlap before mapping backing pages of <paramref name="vmoId"/> into <paramref name="targetTask"/>.</summary>
        /// <param name="targetTask">Destination task control block.</param>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <param name="isDerivedGrant">Non-zero when mapped through an attenuated grant handle.</param>
        /// <param name="vaddrHint">4 KB-aligned Ring-3 virtual address.</param>
        /// <param name="offset">4 KB-aligned byte offset into the VMO.</param>
        /// <param name="length">4 KB-aligned mapping length in bytes.</param>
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

            ulong reqEnd = vaddrHint + length;
            VmoMappingEntry* leftEntry = null;
            VmoMappingEntry* rightEntry = null;
            VmoMappingBlock* rightPrevBlk = null;
            VmoMappingBlock* rightBlk = null;
            ulong rightBlkPhys = 0UL;

            VmoMappingEntry* inlineMaps = (VmoMappingEntry*)vmo->InlineMappings;
            for (int i = 0; i < InlineMappingCount; i++)
            {
                if (inlineMaps[i].Active == 0 || inlineMaps[i].TaskId != targetTask->TaskId || inlineMaps[i].IsDerivedGrant != isDerivedGrant)
                {
                    continue;
                }
                ulong entryStart = inlineMaps[i].UserVirt;
                ulong entryEnd = entryStart + ((ulong)inlineMaps[i].PageCount * Page4K);
                if (entryEnd == vaddrHint && inlineMaps[i].StartPage + inlineMaps[i].PageCount == startPage)
                {
                    leftEntry = inlineMaps + i;
                }
                else if (entryStart == reqEnd && startPage + pageCount == inlineMaps[i].StartPage)
                {
                    rightEntry = inlineMaps + i;
                    rightPrevBlk = null;
                    rightBlk = null;
                    rightBlkPhys = 0UL;
                }
            }
            ulong scanBlkPhys = vmo->MappingOverflowHeadPhys;
            if (scanBlkPhys != 0UL && (leftEntry == null || rightEntry == null))
            {
                VmoMappingBlock* blk = (VmoMappingBlock*)PhysicalAllocator.PhysToVirt(scanBlkPhys);
                VmoMappingEntry* entries = (VmoMappingEntry*)blk->Entries;
                for (int i = 0; i < MappingsPerOverflowBlock; i++)
                {
                    if (entries[i].Active == 0 || entries[i].TaskId != targetTask->TaskId || entries[i].IsDerivedGrant != isDerivedGrant)
                    {
                        continue;
                    }
                    ulong entryStart = entries[i].UserVirt;
                    ulong entryEnd = entryStart + ((ulong)entries[i].PageCount * Page4K);
                    if (leftEntry == null && entryEnd == vaddrHint && entries[i].StartPage + entries[i].PageCount == startPage)
                    {
                        leftEntry = entries + i;
                    }
                    else if (rightEntry == null && entryStart == reqEnd && startPage + pageCount == entries[i].StartPage)
                    {
                        rightEntry = entries + i;
                        rightPrevBlk = null;
                        rightBlk = blk;
                        rightBlkPhys = scanBlkPhys;
                    }
                }
            }

            for (uint p = 0; p < pageCount; p++)
            {
                ulong vaddr = vaddrHint + ((ulong)p * Page4K);
                if (PageTables.TryLookupUserPte(targetTask->Pml4Physical, vaddr, out _))
                {
                    return KernelStatus.Busy;
                }
            }

            while (KernelPlatform.AtomicLoadAcquireU32(&targetTask->InFlightShootdowns) != 0u)
            {
                KernelPlatform.PollIpiWhileSpinningIrqsDisabled();
                KernelPlatform.SpinPause();
            }

            if ((wantWrite || wantExec) &&
                HasConflictingWxAliasLocked(vmo, startPage, pageCount, wantWrite, wantExec, skipTaskId: 0u, skipVirtStart: 0UL, skipVirtEnd: 0UL))
            {
                return KernelStatus.WxViolation;
            }

            VmoMappingEntry* newSlot = null;
            VmoMappingBlock* newSlotBlock = null;
            if (leftEntry == null && rightEntry == null)
            {
                bool allowEmergency = allowSystemUserRange || targetTask->IsRootTask != 0u;
                newSlot = AllocateMappingSlotLocked(vmo, allowEmergency, targetTask->QuotaGroupId, out newSlotBlock);
                if (newSlot == null)
                {
                    return KernelStatus.OutOfMemory;
                }
            }

            targetTask->TrampolineOnlyPt = 0;
            for (uint p = 0; p < pageCount;)
            {
                ulong vaddr = vaddrHint + ((ulong)p * Page4K);
                bool mapped;
                uint step = 1u;
                if (vmo->MmioPhysBase == 0UL &&
                    (vaddr & (PageTables.Page2M - 1UL)) == 0UL &&
                    (pageCount - p) >= 512u &&
                    IsContiguous2MBackingRun(vmo, startPage + p, out ulong phys2M) &&
                    PageTables.MapUser2M(targetTask->Pml4Physical, vaddr, phys2M, wantWrite, wantExec, flushLocalTlb: false, mutationEpoch: &targetTask->Pml4MutationEpoch, userTableFrameCount: &targetTask->UserTableFrameCount, quotaGroupId: targetTask->QuotaGroupId))
                {
                    mapped = true;
                    step = 512u;
                }
                else
                {
                    ulong phys = GetBackingFramePhys(vmo, startPage + p);
                    mapped = vmo->MmioPhysBase != 0UL
                        ? (vmo->IsWriteCombining != 0
                            ? PageTables.MapUserWc4K(targetTask->Pml4Physical, vaddr, phys, wantWrite, flushLocalTlb: false, mutationEpoch: &targetTask->Pml4MutationEpoch, userTableFrameCount: &targetTask->UserTableFrameCount, quotaGroupId: targetTask->QuotaGroupId)
                            : PageTables.MapUserMmio4K(targetTask->Pml4Physical, vaddr, phys, wantWrite, flushLocalTlb: false, mutationEpoch: &targetTask->Pml4MutationEpoch, userTableFrameCount: &targetTask->UserTableFrameCount, quotaGroupId: targetTask->QuotaGroupId))
                        : PageTables.MapUser4K(targetTask->Pml4Physical, vaddr, phys, wantWrite, wantExec, flushLocalTlb: false, mutationEpoch: &targetTask->Pml4MutationEpoch, userTableFrameCount: &targetTask->UserTableFrameCount, quotaGroupId: targetTask->QuotaGroupId);
                }
                if (!mapped)
                {
                    for (uint k = 0; k < p;)
                    {
                        ulong rbVirt = vaddrHint + ((ulong)k * Page4K);
                        if ((rbVirt & (PageTables.Page2M - 1UL)) == 0UL &&
                            (p - k) >= 512u &&
                            PageTables.HasUser2MLargePageAt(targetTask->Pml4Physical, rbVirt))
                        {
                            PageTables.UnmapUser2M(
                                targetTask->Pml4Physical,
                                rbVirt,
                                flushLocalTlb: false,
                                mutationEpoch: &targetTask->Pml4MutationEpoch);
                            k += 512u;
                            continue;
                        }
                        PageTables.UnmapUser4K(
                            targetTask->Pml4Physical,
                            rbVirt,
                            flushLocalTlb: false,
                            mutationEpoch: &targetTask->Pml4MutationEpoch);
                        k++;
                    }
                    if (newSlotBlock != null && newSlotBlock->LiveCount == 0u)
                    {
                        PruneEmptyMappingBlocksLocked(vmo);
                    }
                    return KernelStatus.OutOfMemory;
                }
                p += step;
            }

            if (leftEntry != null && rightEntry != null)
            {
                leftEntry->PageCount += pageCount + rightEntry->PageCount;
                ReleaseMappingSlotLocked(vmo, rightPrevBlk, rightBlk, rightBlkPhys, rightEntry);
                if (targetTask->VmoRefCount > 0)
                {
                    targetTask->VmoRefCount--;
                }
            }
            else if (leftEntry != null)
            {
                leftEntry->PageCount += pageCount;
            }
            else if (rightEntry != null)
            {
                rightEntry->UserVirt = vaddrHint;
                rightEntry->StartPage = startPage;
                rightEntry->PageCount += pageCount;
            }
            else
            {
                newSlot->Active = 1;
                newSlot->TaskId = targetTask->TaskId;
                newSlot->UserVirt = vaddrHint;
                newSlot->PageCount = pageCount;
                newSlot->StartPage = startPage;
                newSlot->IsDerivedGrant = isDerivedGrant;
                if (newSlotBlock != null)
                {
                    newSlotBlock->LiveCount++;
                }
                vmo->ActiveMappingCount++;
                targetTask->VmoRefCount++;
            }

            vmo->EverMapped = 1u;
            outMappedVaddr = vaddrHint;
            return KernelStatus.Ok;
        }

        /// <summary>Checks whether any existing active mapping of <paramref name="vmo"/> overlaps [<paramref name="startPage"/>, <paramref name="startPage"/> + <paramref name="pageCount"/>) with a conflicting W^X permission.</summary>
        /// <param name="vmo">Target active VMO descriptor.</param>
        /// <param name="startPage">Zero-based starting backing page index.</param>
        /// <param name="pageCount">Number of contiguous backing pages requested.</param>
        /// <param name="wantWrite">True when the requested mapping or reprotect grants write permission.</param>
        /// <param name="wantExec">True when the requested mapping or reprotect grants execute permission.</param>
        /// <param name="skipTaskId">Task identifier of an in-place reprotect window to exclude, or 0 for a new mapping.</param>
        /// <param name="skipVirtStart">Inclusive virtual start of the excluded in-place reprotect window.</param>
        /// <param name="skipVirtEnd">Exclusive virtual end of the excluded in-place reprotect window.</param>
        /// <returns>True when any overlapping backing page already has a writable mapping while requesting execute, or an executable mapping while requesting write.</returns>
        private static bool HasConflictingWxAliasLocked(
            VmoObject* vmo,
            uint startPage,
            uint pageCount,
            bool wantWrite,
            bool wantExec,
            uint skipTaskId,
            ulong skipVirtStart,
            ulong skipVirtEnd)
        {
            if (vmo->ActiveMappingCount == 0u || pageCount == 0u || (!wantWrite && !wantExec))
            {
                return false;
            }
            uint reqEndPage = startPage + pageCount;
            VmoMappingEntry* inlineMaps = (VmoMappingEntry*)vmo->InlineMappings;
            for (int i = 0; i < InlineMappingCount; i++)
            {
                if (EntryHasConflictingWxAliasLocked(inlineMaps + i, startPage, reqEndPage, wantWrite, wantExec, skipTaskId, skipVirtStart, skipVirtEnd))
                {
                    return true;
                }
            }
            ulong blkPhys = vmo->MappingOverflowHeadPhys;
            while (blkPhys != 0UL)
            {
                VmoMappingBlock* blk = (VmoMappingBlock*)PhysicalAllocator.PhysToVirt(blkPhys);
                VmoMappingEntry* entries = (VmoMappingEntry*)blk->Entries;
                for (int i = 0; i < MappingsPerOverflowBlock; i++)
                {
                    if (EntryHasConflictingWxAliasLocked(entries + i, startPage, reqEndPage, wantWrite, wantExec, skipTaskId, skipVirtStart, skipVirtEnd))
                    {
                        return true;
                    }
                }
                blkPhys = blk->NextBlockPhys;
            }
            return false;
        }

        /// <summary>Inspects one active mapping record for backing-page overlap with conflicting W^X leaf PTE permissions.</summary>
        /// <param name="entry">Candidate mapping record on the VMO.</param>
        /// <param name="reqStartPage">Inclusive requested starting backing page index.</param>
        /// <param name="reqEndPage">Exclusive requested ending backing page index.</param>
        /// <param name="wantWrite">True when requesting writable permission.</param>
        /// <param name="wantExec">True when requesting executable permission.</param>
        /// <param name="skipTaskId">Excluded in-place reprotect task identifier, or 0.</param>
        /// <param name="skipVirtStart">Inclusive excluded virtual start address.</param>
        /// <param name="skipVirtEnd">Exclusive excluded virtual end address.</param>
        /// <returns>True when any overlapping leaf PTE conflicts with W^X.</returns>
        private static bool EntryHasConflictingWxAliasLocked(
            VmoMappingEntry* entry,
            uint reqStartPage,
            uint reqEndPage,
            bool wantWrite,
            bool wantExec,
            uint skipTaskId,
            ulong skipVirtStart,
            ulong skipVirtEnd)
        {
            if (entry->Active == 0 || entry->PageCount == 0u)
            {
                return false;
            }
            uint mStart = entry->StartPage;
            uint mEnd = mStart + entry->PageCount;
            uint ovStart = mStart > reqStartPage ? mStart : reqStartPage;
            uint ovEnd = mEnd < reqEndPage ? mEnd : reqEndPage;
            if (ovStart >= ovEnd)
            {
                return false;
            }
            TaskControlBlock* mappedTask = TaskManager.GetTaskById(entry->TaskId);
            if (mappedTask == null || mappedTask->Pml4Physical == 0UL)
            {
                return false;
            }
            for (uint p = ovStart; p < ovEnd; p++)
            {
                ulong existingVirt = entry->UserVirt + ((ulong)(p - mStart) * Page4K);
                if (skipTaskId != 0u &&
                    entry->TaskId == skipTaskId &&
                    existingVirt >= skipVirtStart &&
                    existingVirt < skipVirtEnd)
                {
                    continue;
                }
                if (!PageTables.TryLookupUserPte(mappedTask->Pml4Physical, existingVirt, out ulong existingPte))
                {
                    continue;
                }
                if ((wantExec && PageTables.IsLeafUserWritableData(existingPte)) ||
                    (wantWrite && PageTables.IsLeafUserExecutable(existingPte)))
                {
                    return true;
                }
            }
            return false;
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

            VmoDerivedHandleEntry* derivedSlot = AllocateDerivedSlotLocked(vmo, caller->IsRootTask != 0u, caller->QuotaGroupId, out VmoDerivedBlock* derivedBlock);
            if (derivedSlot == null)
            {
                return KernelStatus.OutOfMemory;
            }

            if (!TaskManager.TryInsertHandleLocked(caller, ObjectKind.Vmo, restrictedRights, vmoId, 1, out ulong newHandle, out uint newSlotIndex))
            {
                if (derivedBlock != null && derivedBlock->LiveCount == 0u)
                {
                    PruneEmptyDerivedBlocksLocked(vmo);
                }
                return KernelStatus.OutOfMemory;
            }

            derivedSlot->Active = 1;
            derivedSlot->TaskId = caller->TaskId;
            derivedSlot->SlotIndex = newSlotIndex;
            if (derivedBlock != null)
            {
                derivedBlock->LiveCount++;
            }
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
            DeferredVmoRelease deferred = default;
            ShardedLockTable.AcquireSubtreeRevokeBarrier();
            KernelStatus status;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                status = RevokeLocked(caller, vmoHandle, &deferred);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
            }
            ShardedLockTable.ReleaseSubtreeRevokeBarrier();
            ExecuteDeferredRelease(ref deferred);
            return status;
        }

        /// <summary>Revokes derived VMO handles and mappings while the caller holds both TaskLock and VmoLock.</summary>
        /// <param name="caller">Owner task invoking VmoRevoke.</param>
        /// <param name="vmoHandle">Non-derived VMO handle possessing <see cref="RightsMask.Manage"/>.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus RevokeLocked(TaskControlBlock* caller, ulong vmoHandle)
        {
            return RevokeLocked(caller, vmoHandle, null);
        }

        /// <summary>Revokes derived VMO handles and mappings while holding TaskLock and VmoLock, optionally deferring TLB shootdown outside locks.</summary>
        /// <param name="caller">Owner task invoking VmoRevoke.</param>
        /// <param name="vmoHandle">Non-derived VMO handle possessing <see cref="RightsMask.Manage"/>.</param>
        /// <param name="deferred">Optional deferred shootdown batch executed outside locks.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus RevokeLocked(TaskControlBlock* caller, ulong vmoHandle, DeferredVmoRelease* deferred)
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
            int cpuWords = CpuMask.ActiveWordCount(KernelPlatform.GetOnlineCpuCount());
            CpuMask shootdownMask;
            CpuMask.Clear(&shootdownMask, cpuWords);
            ShootdownTaskSet affectedTasks = default;

            if (vmo->ActiveMappingCount > 0u)
            {
                VmoMappingEntry* inlineMaps = (VmoMappingEntry*)vmo->InlineMappings;
                for (int i = 0; i < InlineMappingCount; i++)
                {
                    RevokeSingleMappingEntryLocked(vmo, null, inlineMaps + i, caller->TaskId, &shootdownMask, cpuWords, &affectedTasks);
                }
                ulong blkPhys = vmo->MappingOverflowHeadPhys;
                while (blkPhys != 0UL)
                {
                    VmoMappingBlock* blk = (VmoMappingBlock*)PhysicalAllocator.PhysToVirt(blkPhys);
                    VmoMappingEntry* entries = (VmoMappingEntry*)blk->Entries;
                    for (int i = 0; i < MappingsPerOverflowBlock; i++)
                    {
                        RevokeSingleMappingEntryLocked(vmo, blk, entries + i, caller->TaskId, &shootdownMask, cpuWords, &affectedTasks);
                    }
                    blkPhys = blk->NextBlockPhys;
                }
                PruneEmptyMappingBlocksLocked(vmo);
            }

            if (vmo->ActiveDerivedCount > 0u)
            {
                VmoDerivedHandleEntry* inlineDer = (VmoDerivedHandleEntry*)vmo->InlineDerived;
                for (int i = 0; i < InlineDerivedCount; i++)
                {
                    InvalidateSingleDerivedEntryLocked(inlineDer + i);
                }
                ulong blkPhys = vmo->DerivedOverflowHeadPhys;
                while (blkPhys != 0UL)
                {
                    VmoDerivedBlock* blk = (VmoDerivedBlock*)PhysicalAllocator.PhysToVirt(blkPhys);
                    VmoDerivedHandleEntry* entries = (VmoDerivedHandleEntry*)blk->Entries;
                    for (int i = 0; i < DerivedPerOverflowBlock; i++)
                    {
                        InvalidateSingleDerivedEntryLocked(entries + i);
                    }
                    blkPhys = blk->NextBlockPhys;
                }
                FreeDerivedOverflowChainLocked(vmo);
            }

            bool dmaFlushed = vmo->DmaBindCount == 0 || IommuDomainStore.UnbindVmoDmaLocked(vmoId, derivedOnly: true);
            uint localCpu = KernelPlatform.GetCurrentCpuId();
            bool hasRemote = CpuMask.HasAnyOtherCpu(&shootdownMask, localCpu, cpuWords);
            if (deferred != null && hasRemote && !affectedTasks.Overflow && !deferred->HasShootdown)
            {
                BeginInFlightShootdownMultiLocked(deferred, vmo, restoreTask: null, in affectedTasks);
                deferred->HasShootdown = true;
                deferred->FullFlush = true;
                deferred->CpuWords = cpuWords;
                deferred->ShootdownVaddr = 0UL;
                deferred->ShootdownPages = 1u;
                CpuMask.Copy(&deferred->ShootdownMask, &shootdownMask, cpuWords);
                deferred->RestoreTaskGen = 0u;
                deferred->RestorePostEpoch = 0UL;
                deferred->RestoreLocalTag = false;
            }
            else
            {
                KernelPlatform.ShootdownTlb(&shootdownMask, 0, fullFlush: true);
            }
            return dmaFlushed ? KernelStatus.Ok : KernelStatus.HardwareError;
        }

        /// <summary>Revokes one derived or non-owner mapping record and records affected CPUs in <paramref name="shootdownMask"/>.</summary>
        /// <param name="vmo">Target VMO descriptor.</param>
        /// <param name="ownerBlock">Overflow block owning <paramref name="entry"/>, or null when inline.</param>
        /// <param name="entry">Mapping record to inspect.</param>
        /// <param name="ownerTaskId">Task identifier of the root owner invoking revoke.</param>
        /// <param name="shootdownMask">Cumulative CPU mask requiring TLB shootdown.</param>
        /// <param name="cpuWords">Active 64-bit word count of <paramref name="shootdownMask"/>.</param>
        /// <param name="affectedTasks">Bounded set capturing distinct affected tasks for deferred tracking.</param>
        private static void RevokeSingleMappingEntryLocked(
            VmoObject* vmo,
            VmoMappingBlock* ownerBlock,
            VmoMappingEntry* entry,
            uint ownerTaskId,
            CpuMask* shootdownMask,
            int cpuWords,
            ShootdownTaskSet* affectedTasks)
        {
            if (entry->Active == 0)
            {
                return;
            }
            if (entry->IsDerivedGrant == 0 && entry->TaskId == ownerTaskId)
            {
                return;
            }
            TaskControlBlock* targetTask = TaskManager.GetTaskById(entry->TaskId);
            if (targetTask != null && targetTask->Pml4Physical != 0)
            {
                RecordTaskInSet(affectedTasks, targetTask);
                for (uint p = 0; p < entry->PageCount;)
                {
                    ulong curVirt = entry->UserVirt + ((ulong)p * Page4K);
                    if ((curVirt & (PageTables.Page2M - 1UL)) == 0UL &&
                        (entry->PageCount - p) >= 512u &&
                        PageTables.HasUser2MLargePageAt(targetTask->Pml4Physical, curVirt))
                    {
                        PageTables.UnmapUser2M(
                            targetTask->Pml4Physical,
                            curVirt,
                            flushLocalTlb: false,
                            mutationEpoch: &targetTask->Pml4MutationEpoch);
                        p += 512u;
                        continue;
                    }
                    if (PageTables.HasUser2MLargePageAt(targetTask->Pml4Physical, curVirt))
                    {
                        _ = PageTables.SplitUser2MTo4K(targetTask->Pml4Physical, curVirt, &targetTask->Pml4MutationEpoch, &targetTask->UserTableFrameCount, targetTask->QuotaGroupId);
                    }
                    PageTables.UnmapUser4K(
                        targetTask->Pml4Physical,
                        curVirt,
                        flushLocalTlb: false,
                        mutationEpoch: &targetTask->Pml4MutationEpoch);
                    p++;
                }
                KernelPlatform.AtomicStoreReleaseU64(&targetTask->Pml4MutationEpoch, targetTask->Pml4MutationEpoch);
                TaskManager.WaitInFlightPicoReflect(targetTask);
                ContextTagCache.InvalidateTaskAcrossMask(&targetTask->EverLoadedCpuMask, targetTask->TaskId, KernelPlatform.GetOnlineCpuCount());
                CpuMask.OrFencedInto(shootdownMask, &targetTask->ActiveCpuMask, cpuWords);
                if (targetTask->VmoRefCount > 0)
                {
                    targetTask->VmoRefCount--;
                }
            }
            entry->Active = 0;
            if (ownerBlock != null && ownerBlock->LiveCount > 0u)
            {
                ownerBlock->LiveCount--;
            }
            if (vmo->ActiveMappingCount > 0u)
            {
                vmo->ActiveMappingCount--;
            }
        }

        /// <summary>Invalidates one derived VMO handle entry in its holder task and clears its active marker.</summary>
        /// <param name="entry">Derived handle record to invalidate.</param>
        private static void InvalidateSingleDerivedEntryLocked(VmoDerivedHandleEntry* entry)
        {
            if (entry->Active == 0)
            {
                return;
            }
            TaskControlBlock* holder = TaskManager.GetTaskById(entry->TaskId);
            if (holder != null)
            {
                TaskManager.InvalidateHandleSlotLocked(holder, entry->SlotIndex);
                if (holder->VmoRefCount > 0)
                {
                    holder->VmoRefCount--;
                }
            }
            entry->Active = 0;
        }

        /// <summary>Closes a VMO capability handle, destroying the VMO with shootdown-before-free on root close and propagating HardwareError on unconfirmed DMA.</summary>
        /// <param name="caller">Task closing the handle.</param>
        /// <param name="slot">Validated VMO capability slot pointer.</param>
        /// <param name="slotIndex">Zero-based slot index inside <paramref name="caller"/>.</param>
        /// <returns><see cref="KernelStatus.Ok"/> once closed cleanly, or <see cref="KernelStatus.HardwareError"/> when DMA invalidation failed and frames were quarantined.</returns>
        internal static KernelStatus CloseVmoHandleLocked(TaskControlBlock* caller, CapabilitySlot* slot, uint slotIndex)
        {
            return CloseVmoHandleLocked(caller, slot, slotIndex, null);
        }

        /// <summary>Closes a VMO capability handle, optionally deferring TLB shootdown and detached backing frame release into <paramref name="deferred"/>.</summary>
        /// <param name="caller">Task closing the handle.</param>
        /// <param name="slot">Validated VMO capability slot pointer.</param>
        /// <param name="slotIndex">Zero-based slot index inside <paramref name="caller"/>.</param>
        /// <param name="deferred">Optional deferred shootdown and frame-release batch executed outside locks.</param>
        /// <returns><see cref="KernelStatus.Ok"/> once closed cleanly, or <see cref="KernelStatus.HardwareError"/> when DMA invalidation failed and frames were quarantined.</returns>
        internal static KernelStatus CloseVmoHandleLocked(TaskControlBlock* caller, CapabilitySlot* slot, uint slotIndex, DeferredVmoRelease* deferred)
        {
            uint vmoId = slot->ObjectId;
            byte isDerived = slot->IsDerivedGrant;
            TaskManager.ClearSlotForLinearMoveLocked(caller, slotIndex);
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo == null || vmo->Active == 0)
            {
                return KernelStatus.Ok;
            }
            if (isDerived != 0)
            {
                VmoDerivedHandleEntry* inlineDer = (VmoDerivedHandleEntry*)vmo->InlineDerived;
                for (int i = 0; i < InlineDerivedCount; i++)
                {
                    if (inlineDer[i].Active != 0 && inlineDer[i].TaskId == caller->TaskId && inlineDer[i].SlotIndex == slotIndex)
                    {
                        ReleaseDerivedSlotLocked(vmo, null, null, 0UL, inlineDer + i);
                        if (caller->VmoRefCount > 0)
                        {
                            caller->VmoRefCount--;
                        }
                        return KernelStatus.Ok;
                    }
                }
                VmoDerivedBlock* prevBlk = null;
                ulong blkPhys = vmo->DerivedOverflowHeadPhys;
                while (blkPhys != 0UL)
                {
                    VmoDerivedBlock* blk = (VmoDerivedBlock*)PhysicalAllocator.PhysToVirt(blkPhys);
                    VmoDerivedHandleEntry* entries = (VmoDerivedHandleEntry*)blk->Entries;
                    for (int i = 0; i < DerivedPerOverflowBlock; i++)
                    {
                        if (entries[i].Active != 0 && entries[i].TaskId == caller->TaskId && entries[i].SlotIndex == slotIndex)
                        {
                            ReleaseDerivedSlotLocked(vmo, prevBlk, blk, blkPhys, entries + i);
                            if (caller->VmoRefCount > 0)
                            {
                                caller->VmoRefCount--;
                            }
                            return KernelStatus.Ok;
                        }
                    }
                    prevBlk = blk;
                    blkPhys = blk->NextBlockPhys;
                }
                return KernelStatus.Ok;
            }
            return DestroyVmoByIdLocked(vmoId, deferred) ? KernelStatus.Ok : KernelStatus.HardwareError;
        }

        /// <summary>Unmaps all mappings of <paramref name="vmoId"/>, invalidates derived handles, shoots down TLBs, and frees physical frames.</summary>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        internal static void DestroyVmoById(uint vmoId)
        {
            DeferredVmoRelease deferred = default;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                DestroyVmoByIdLocked(vmoId, &deferred);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
            }
            ExecuteDeferredRelease(ref deferred);
        }

        /// <summary>Captures single-mapping range metadata during VMO teardown so small single-mapped VMOs avoid full CR3 flushes.</summary>
        private struct DestroyShootdownSummary
        {
            /// <summary>Number of active mapping entries unmapped during teardown.</summary>
            internal uint MappingCount;

            /// <summary>Starting Ring-3 virtual address of the first unmapped entry.</summary>
            internal ulong SingleVaddr;

            /// <summary>Page count of the first unmapped entry.</summary>
            internal uint SinglePageCount;

            /// <summary>Task control block owning the first unmapped entry.</summary>
            internal TaskControlBlock* SingleTask;

            /// <summary>True when the executing CPU's context tag matched <see cref="SingleTask"/> prior to unmapping.</summary>
            internal bool LocalMatchedPreEpoch;

            /// <summary>Bounded set of unique affected tasks tracked for deferred shootdown teardown.</summary>
            internal ShootdownTaskSet Tasks;
        }

        /// <summary>Unmaps, shoots down TLBs, and frees or quarantines every physical frame belonging to <paramref name="vmoId"/> while holding TaskLock and VmoLock.</summary>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <returns>True when all hardware DMA invalidations for this VMO were confirmed, or false when backing frames had to be quarantined.</returns>
        internal static bool DestroyVmoByIdLocked(uint vmoId)
        {
            return DestroyVmoByIdLocked(vmoId, null);
        }

        /// <summary>Unmaps, shoots down TLBs, and frees or quarantines every physical frame belonging to <paramref name="vmoId"/>, optionally deferring shootdown and frame release into <paramref name="deferred"/>.</summary>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <param name="deferred">Optional deferred shootdown and frame-release batch executed outside locks.</param>
        /// <returns>True when all hardware DMA invalidations for this VMO were confirmed, or false when backing frames had to be quarantined.</returns>
        internal static bool DestroyVmoByIdLocked(uint vmoId, DeferredVmoRelease* deferred)
        {
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo == null || vmo->Active == 0)
            {
                return true;
            }

            uint deferredFlushDeviceId = 0u;
            bool allowDeferredFlush = vmo->UnconfirmedDma == 0u && vmo->MmioPhysBase == 0UL;
            bool dmaFlushed = vmo->DmaBindCount == 0 ||
                IommuDomainStore.UnbindVmoDmaLocked(vmoId, derivedOnly: false, allowDeferredFlush, out deferredFlushDeviceId);
            bool confirmed = dmaFlushed && vmo->UnconfirmedDma == 0u;
            int cpuWords = CpuMask.ActiveWordCount(KernelPlatform.GetOnlineCpuCount());
            CpuMask shootdownMask;
            CpuMask.Clear(&shootdownMask, cpuWords);
            DestroyShootdownSummary summary = default;
            UnmapAndInvalidateVmoLocked(vmoId, &shootdownMask, cpuWords, &summary);
            bool anyShootdown = CpuMask.IsAnySet(&shootdownMask, cpuWords);
            bool canDeferFrames = deferred != null &&
                                  confirmed &&
                                  deferredFlushDeviceId == 0u &&
                                  vmo->MmioPhysBase == 0UL &&
                                  vmo->RadixDepth == 0 &&
                                  !summary.Tasks.Overflow &&
                                  KernelPlatform.AtomicLoadAcquireU32(&vmo->InFlightShootdowns) == 0u &&
                                  (deferred->FrameCount + vmo->PageCount) <= DeferredVmoRelease.MaxDeferredFrames;
            if (anyShootdown)
            {
                uint localCpu = KernelPlatform.GetCurrentCpuId();
                bool hasRemote = CpuMask.HasAnyOtherCpu(&shootdownMask, localCpu, cpuWords);
                bool fullFlush = summary.MappingCount != 1u ||
                    summary.SinglePageCount == 0u ||
                    summary.SinglePageCount > KernelPlatform.MaxRangeShootdownPages;
                if (deferred != null && canDeferFrames && hasRemote && !deferred->HasShootdown)
                {
                    TaskControlBlock* singleTask = !fullFlush ? summary.SingleTask : null;
                    BeginInFlightShootdownMultiLocked(deferred, shootdownVmo: null, restoreTask: singleTask, in summary.Tasks);
                    deferred->HasShootdown = true;
                    deferred->FullFlush = fullFlush;
                    deferred->CpuWords = cpuWords;
                    deferred->ShootdownVaddr = fullFlush ? 0UL : summary.SingleVaddr;
                    deferred->ShootdownPages = fullFlush ? 1u : summary.SinglePageCount;
                    CpuMask.Copy(&deferred->ShootdownMask, &shootdownMask, cpuWords);
                    deferred->RestoreTaskGen = singleTask != null ? singleTask->ObjectGeneration : 0u;
                    deferred->RestorePostEpoch = singleTask != null ? singleTask->Pml4MutationEpoch : 0UL;
                    deferred->RestoreLocalTag = !fullFlush && summary.LocalMatchedPreEpoch && singleTask != null;
                }
                else
                {
                    KernelPlatform.ShootdownTlb(&shootdownMask, fullFlush ? 0UL : summary.SingleVaddr, fullFlush, fullFlush ? 1u : summary.SinglePageCount);
                    if (!fullFlush && summary.LocalMatchedPreEpoch && summary.SingleTask != null && CpuMask.Test(&shootdownMask, localCpu))
                    {
                        ContextTagCache.RestoreSlotEpoch(
                            localCpu,
                            summary.SingleTask->TaskId,
                            summary.SingleTask->ObjectGeneration,
                            summary.SingleTask->Pml4Physical,
                            summary.SingleTask->Pml4MutationEpoch);
                    }
                }
            }
            if (!canDeferFrames)
            {
                WaitVmoInFlightShootdowns(vmo);
            }
            FreeVmoFramesLocked(vmoId, vmo, quarantineBackingFrames: !confirmed, deferredFlushDeviceId: confirmed ? deferredFlushDeviceId : 0u, canDeferFrames ? deferred : null);
            return confirmed;
        }

        /// <summary>Unmaps all active mappings and invalidates derived handles for <paramref name="vmoId"/>, merging fenced active-CPU bits into <paramref name="shootdownMask"/>.</summary>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <param name="shootdownMask">Cumulative multi-word bitmask of CPUs requiring TLB shootdown before physical frame release.</param>
        /// <param name="cpuWords">Active 64-bit word count of <paramref name="shootdownMask"/>.</param>
        /// <param name="summary">Optional single-mapping range summary populated for targeted teardown shootdowns, or null for whole-task teardown.</param>
        private static void UnmapAndInvalidateVmoLocked(uint vmoId, CpuMask* shootdownMask, int cpuWords, DestroyShootdownSummary* summary)
        {
            VmoObject* vmo = GetVmoPtr(vmoId);
            if (vmo->ActiveMappingCount > 0u || vmo->MappingOverflowHeadPhys != 0UL)
            {
                VmoMappingEntry* inlineMaps = (VmoMappingEntry*)vmo->InlineMappings;
                for (int i = 0; i < InlineMappingCount; i++)
                {
                    UnmapSingleMappingEntryLocked(inlineMaps + i, shootdownMask, cpuWords, summary);
                }
                ulong blkPhys = vmo->MappingOverflowHeadPhys;
                while (blkPhys != 0UL)
                {
                    VmoMappingBlock* blk = (VmoMappingBlock*)PhysicalAllocator.PhysToVirt(blkPhys);
                    VmoMappingEntry* entries = (VmoMappingEntry*)blk->Entries;
                    for (int i = 0; i < MappingsPerOverflowBlock; i++)
                    {
                        UnmapSingleMappingEntryLocked(entries + i, shootdownMask, cpuWords, summary);
                    }
                    blkPhys = blk->NextBlockPhys;
                }
                FreeMappingOverflowChainLocked(vmo);
            }

            if (vmo->ActiveDerivedCount > 0u || vmo->DerivedOverflowHeadPhys != 0UL)
            {
                VmoDerivedHandleEntry* inlineDer = (VmoDerivedHandleEntry*)vmo->InlineDerived;
                for (int i = 0; i < InlineDerivedCount; i++)
                {
                    InvalidateSingleDerivedEntryLocked(inlineDer + i);
                }
                ulong blkPhys = vmo->DerivedOverflowHeadPhys;
                while (blkPhys != 0UL)
                {
                    VmoDerivedBlock* blk = (VmoDerivedBlock*)PhysicalAllocator.PhysToVirt(blkPhys);
                    VmoDerivedHandleEntry* entries = (VmoDerivedHandleEntry*)blk->Entries;
                    for (int i = 0; i < DerivedPerOverflowBlock; i++)
                    {
                        InvalidateSingleDerivedEntryLocked(entries + i);
                    }
                    blkPhys = blk->NextBlockPhys;
                }
                FreeDerivedOverflowChainLocked(vmo);
            }
        }

        /// <summary>Unmaps one active mapping record during VMO teardown and merges affected CPUs into <paramref name="shootdownMask"/>.</summary>
        /// <param name="entry">Mapping record to tear down.</param>
        /// <param name="shootdownMask">Cumulative CPU mask requiring TLB shootdown.</param>
        /// <param name="cpuWords">Active 64-bit word count of <paramref name="shootdownMask"/>.</param>
        /// <param name="summary">Optional single-mapping range summary updated before invalidation.</param>
        private static void UnmapSingleMappingEntryLocked(VmoMappingEntry* entry, CpuMask* shootdownMask, int cpuWords, DestroyShootdownSummary* summary)
        {
            if (entry->Active == 0)
            {
                return;
            }
            TaskControlBlock* targetTask = TaskManager.GetTaskById(entry->TaskId);
            if (targetTask != null && targetTask->Pml4Physical != 0)
            {
                if (summary != null)
                {
                    RecordTaskInSet(&summary->Tasks, targetTask);
                    if (summary->MappingCount == 0u)
                    {
                        uint localCpu = KernelPlatform.GetCurrentCpuId();
                        summary->SingleVaddr = entry->UserVirt;
                        summary->SinglePageCount = entry->PageCount;
                        summary->SingleTask = targetTask;
                        summary->LocalMatchedPreEpoch = entry->PageCount > 0u &&
                            entry->PageCount <= KernelPlatform.MaxRangeShootdownPages &&
                            KernelPlatform.IsActiveCr3(targetTask->Pml4Physical) &&
                            KernelPlatform.CanPreserveLocalContextTagAfterRangeShootdown() &&
                            ContextTagCache.SlotMatches(localCpu, targetTask->TaskId, targetTask->ObjectGeneration, targetTask->Pml4Physical, targetTask->Pml4MutationEpoch);
                    }
                    summary->MappingCount++;
                }
                for (uint p = 0; p < entry->PageCount;)
                {
                    ulong curVirt = entry->UserVirt + ((ulong)p * Page4K);
                    if ((curVirt & (PageTables.Page2M - 1UL)) == 0UL &&
                        (entry->PageCount - p) >= 512u &&
                        PageTables.HasUser2MLargePageAt(targetTask->Pml4Physical, curVirt))
                    {
                        PageTables.UnmapUser2M(
                            targetTask->Pml4Physical,
                            curVirt,
                            flushLocalTlb: false,
                            mutationEpoch: &targetTask->Pml4MutationEpoch);
                        p += 512u;
                        continue;
                    }
                    if (PageTables.HasUser2MLargePageAt(targetTask->Pml4Physical, curVirt))
                    {
                        _ = PageTables.SplitUser2MTo4K(targetTask->Pml4Physical, curVirt, &targetTask->Pml4MutationEpoch, &targetTask->UserTableFrameCount, targetTask->QuotaGroupId);
                    }
                    PageTables.UnmapUser4K(
                        targetTask->Pml4Physical,
                        curVirt,
                        flushLocalTlb: false,
                        mutationEpoch: &targetTask->Pml4MutationEpoch);
                    p++;
                }
                KernelPlatform.AtomicStoreReleaseU64(&targetTask->Pml4MutationEpoch, targetTask->Pml4MutationEpoch);
                TaskManager.WaitInFlightPicoReflect(targetTask);
                ContextTagCache.InvalidateTaskAcrossMask(&targetTask->EverLoadedCpuMask, targetTask->TaskId, KernelPlatform.GetOnlineCpuCount());
                CpuMask.OrFencedInto(shootdownMask, &targetTask->ActiveCpuMask, cpuWords);
                if (targetTask->VmoRefCount > 0)
                {
                    targetTask->VmoRefCount--;
                }
            }
            entry->Active = 0;
        }

        /// <summary>Resets a VMO descriptor's header fields, inline arrays, and active top-level radix slots.</summary>
        /// <param name="vmo">Target VMO descriptor pointer.</param>
        /// <param name="usedSlots">Number of leading <see cref="VmoObject.FrameListPages"/> slots written for this VMO.</param>
        /// <param name="nextGen">Next non-zero object generation counter to retain in the freed slot.</param>
        private static void ResetVmoDescriptorLocked(VmoObject* vmo, uint usedSlots, uint nextGen)
        {
            uint clearCount = usedSlots <= MaxTopRadixSlots ? usedSlots : MaxTopRadixSlots;
            for (uint i = 0; i < clearCount; i++)
            {
                vmo->FrameListPages[i] = 0;
            }
            VmoMappingEntry* inlineMaps = (VmoMappingEntry*)vmo->InlineMappings;
            for (int i = 0; i < InlineMappingCount; i++)
            {
                inlineMaps[i].Active = 0;
            }
            VmoDerivedHandleEntry* inlineDer = (VmoDerivedHandleEntry*)vmo->InlineDerived;
            for (int i = 0; i < InlineDerivedCount; i++)
            {
                inlineDer[i].Active = 0;
            }
            vmo->Active = 0;
            vmo->OwnerTaskId = 0;
            vmo->ByteSize = 0;
            vmo->PageCount = 0;
            vmo->Revoked = 0;
            vmo->RadixDepth = 0;
            vmo->TopRadixSlots = 0;
            vmo->MetadataPageCount = 0;
            vmo->InternalOwned = 0;
            vmo->ObjectGeneration = nextGen;
            vmo->UnconfirmedDma = 0;
            vmo->ActiveMappingCount = 0;
            vmo->ActiveDerivedCount = 0;
            vmo->DmaBindCount = 0;
            vmo->IsWriteCombining = 0;
            vmo->MmioPhysBase = 0;
            vmo->MappingOverflowHeadPhys = 0;
            vmo->DerivedOverflowHeadPhys = 0;
            vmo->ChargedQuotaGroupId = 0;
            vmo->EverMapped = 0;
            vmo->ChargedFrameCount = 0;
            vmo->AllocatedBackingPages = 0;
            vmo->Initializing = 0;
            vmo->AbortedInit = 0;
            vmo->InFlightShootdowns = 0;
            vmo->ShootdownPad = 0;
        }

        /// <summary>Frees, buffers for deferred IOTLB flush, or quarantines backing frames and releases all Depth-1/Depth-2 radix metadata pages owned by <paramref name="vmo"/>.</summary>
        /// <param name="vmo">Target VMO descriptor.</param>
        /// <param name="allocatedBackingPages">Number of leading backing pages allocated on <paramref name="vmo"/>.</param>
        /// <param name="quarantineBackingFrames">True when an IOMMU IOTLB flush failed and backing frames must be quarantined.</param>
        /// <param name="deferredFlushDeviceId">Non-zero dirty device identifier when backing frames must enter the bounded IOMMU holding pen instead of immediate release.</param>
        private static void FreeRadixTreeLocked(VmoObject* vmo, uint allocatedBackingPages, bool quarantineBackingFrames, uint deferredFlushDeviceId = 0u)
        {
            for (uint p = 0; p < allocatedBackingPages; p++)
            {
                ulong frame = GetBackingFramePhys(vmo, p);
                if (frame != 0UL)
                {
                    if (quarantineBackingFrames)
                    {
                        IommuDomainStore.QuarantineUnconfirmedFrame(frame);
                    }
                    else if (deferredFlushDeviceId != 0u && IommuDomainStore.EnqueuePendingFlushFrameLocked(frame, deferredFlushDeviceId))
                    {
                    }
                    else
                    {
                        PhysicalAllocator.FreeFrame4K(frame);
                    }
                }
            }
            if (vmo->RadixDepth == 1)
            {
                uint slots = vmo->TopRadixSlots <= MaxTopRadixSlots ? vmo->TopRadixSlots : MaxTopRadixSlots;
                for (uint l = 0; l < slots; l++)
                {
                    ulong l0Phys = vmo->FrameListPages[l];
                    if (l0Phys != 0UL)
                    {
                        PhysicalAllocator.FreeFrame4K(l0Phys);
                        vmo->FrameListPages[l] = 0UL;
                        if (vmo->MetadataPageCount > 0u)
                        {
                            vmo->MetadataPageCount--;
                        }
                    }
                }
            }
            else if (vmo->RadixDepth == 2)
            {
                uint l1Slots = vmo->TopRadixSlots <= MaxTopRadixSlots ? vmo->TopRadixSlots : MaxTopRadixSlots;
                for (uint d = 0; d < l1Slots; d++)
                {
                    ulong l1Phys = vmo->FrameListPages[d];
                    if (l1Phys == 0UL)
                    {
                        continue;
                    }
                    ulong* l1Virt = (ulong*)PhysicalAllocator.PhysToVirt(l1Phys);
                    for (uint l = 0; l < 512u; l++)
                    {
                        ulong l0Phys = l1Virt[l];
                        if (l0Phys != 0UL)
                        {
                            PhysicalAllocator.FreeFrame4K(l0Phys);
                            if (vmo->MetadataPageCount > 0u)
                            {
                                vmo->MetadataPageCount--;
                            }
                        }
                    }
                    PhysicalAllocator.FreeFrame4K(l1Phys);
                    vmo->FrameListPages[d] = 0UL;
                    if (vmo->MetadataPageCount > 0u)
                    {
                        vmo->MetadataPageCount--;
                    }
                }
            }
        }

        /// <summary>Frees, defers for batched IOTLB flush, or quarantines physical backing frames and frees radix and overflow metadata pages owned by <paramref name="vmo"/>.</summary>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <param name="vmo">Active VMO descriptor whose mappings have already been shot down.</param>
        /// <param name="quarantineBackingFrames">True when an IOMMU IOTLB flush failed and backing frames must be quarantined against reuse.</param>
        /// <param name="deferredFlushDeviceId">Non-zero dirty device identifier when backing frames enter the bounded 256-frame IOMMU holding pen.</param>
        /// <param name="deferred">Optional deferred frame-release batch executed outside locks.</param>
        private static void FreeVmoFramesLocked(uint vmoId, VmoObject* vmo, bool quarantineBackingFrames, uint deferredFlushDeviceId = 0u, DeferredVmoRelease* deferred = null)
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
            uint nextGen = NextVmoGenerationLocked(vmo->ObjectGeneration);
            FreeMappingOverflowChainLocked(vmo);
            FreeDerivedOverflowChainLocked(vmo);
            uint usedSlots = 0u;
            uint vmoQuotaGroup = vmo->ChargedQuotaGroupId;
            ulong chargedFrames = vmo->ChargedFrameCount;
            uint backingPages = vmo->PageCount;
            bool isRamVmo = vmo->MmioPhysBase == 0UL;
            if (isRamVmo)
            {
                usedSlots = vmo->TopRadixSlots;
                if (deferred != null && !quarantineBackingFrames && deferredFlushDeviceId == 0u && vmo->RadixDepth == 0)
                {
                    for (uint p = 0; p < backingPages; p++)
                    {
                        ulong frame = vmo->FrameListPages[p];
                        if (frame != 0UL)
                        {
                            EnqueueDeferredFrame(ref *deferred, frame);
                        }
                    }
                }
                else
                {
                    uint backingLimit = vmo->Initializing != 0 ? vmo->AllocatedBackingPages : vmo->PageCount;
                    FreeRadixTreeLocked(vmo, backingLimit, quarantineBackingFrames, deferredFlushDeviceId);
                }
            }
            if (vmoQuotaGroup != 0u)
            {
                if (!quarantineBackingFrames || !isRamVmo)
                {
                    TaskQuotaStore.RefundFramesLocked(vmoQuotaGroup, chargedFrames);
                }
                else
                {
                    ulong radixFreed = chargedFrames > backingPages ? (chargedFrames - backingPages) : 0UL;
                    TaskQuotaStore.RefundFramesLocked(vmoQuotaGroup, radixFreed);
                    TaskQuotaStore.RecordQuarantinedFramesLocked(vmoQuotaGroup, backingPages);
                }
                TaskQuotaStore.ReleaseReferenceLocked(vmoQuotaGroup);
            }
            ResetVmoDescriptorLocked(vmo, usedSlots, nextGen);
            ReleaseVmoChunkIfEmptyLocked(vmoId);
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
            for (int d = 0; d < MaxVmoDirs; d++)
            {
                ulong dirPhys = _vmoDirs.DirPhys[d];
                if (dirPhys == 0UL)
                {
                    continue;
                }
                ulong* dir = (ulong*)PhysicalAllocator.PhysToVirt(dirPhys);
                for (int c = 0; c < ChunksPerDir; c++)
                {
                    ulong chunkPhys = dir[c];
                    if (chunkPhys == 0UL)
                    {
                        continue;
                    }
                    VmoObject* chunk = (VmoObject*)PhysicalAllocator.PhysToVirt(chunkPhys);
                    for (int s = 0; s < VmosPerChunk; s++)
                    {
                        VmoObject* vmo = chunk + s;
                        if (vmo->Active == 0)
                        {
                            continue;
                        }
                        if (vmo->ActiveMappingCount > 0u)
                        {
                            VmoMappingEntry* inlineMaps = (VmoMappingEntry*)vmo->InlineMappings;
                            for (int i = 0; i < InlineMappingCount; i++)
                            {
                                if (inlineMaps[i].Active != 0 && inlineMaps[i].TaskId == taskId)
                                {
                                    inlineMaps[i].Active = 0;
                                    if (vmo->ActiveMappingCount > 0u)
                                    {
                                        vmo->ActiveMappingCount--;
                                    }
                                }
                            }
                            ulong blkPhys = vmo->MappingOverflowHeadPhys;
                            while (blkPhys != 0UL)
                            {
                                VmoMappingBlock* blk = (VmoMappingBlock*)PhysicalAllocator.PhysToVirt(blkPhys);
                                VmoMappingEntry* entries = (VmoMappingEntry*)blk->Entries;
                                for (int i = 0; i < MappingsPerOverflowBlock; i++)
                                {
                                    if (entries[i].Active != 0 && entries[i].TaskId == taskId)
                                    {
                                        entries[i].Active = 0;
                                        if (blk->LiveCount > 0u)
                                        {
                                            blk->LiveCount--;
                                        }
                                        if (vmo->ActiveMappingCount > 0u)
                                        {
                                            vmo->ActiveMappingCount--;
                                        }
                                    }
                                }
                                blkPhys = blk->NextBlockPhys;
                            }
                            PruneEmptyMappingBlocksLocked(vmo);
                        }
                        if (vmo->ActiveDerivedCount > 0u)
                        {
                            VmoDerivedHandleEntry* inlineDer = (VmoDerivedHandleEntry*)vmo->InlineDerived;
                            for (int i = 0; i < InlineDerivedCount; i++)
                            {
                                if (inlineDer[i].Active != 0 && inlineDer[i].TaskId == taskId)
                                {
                                    inlineDer[i].Active = 0;
                                    if (vmo->ActiveDerivedCount > 0u)
                                    {
                                        vmo->ActiveDerivedCount--;
                                    }
                                }
                            }
                            ulong blkPhys = vmo->DerivedOverflowHeadPhys;
                            while (blkPhys != 0UL)
                            {
                                VmoDerivedBlock* blk = (VmoDerivedBlock*)PhysicalAllocator.PhysToVirt(blkPhys);
                                VmoDerivedHandleEntry* entries = (VmoDerivedHandleEntry*)blk->Entries;
                                for (int i = 0; i < DerivedPerOverflowBlock; i++)
                                {
                                    if (entries[i].Active != 0 && entries[i].TaskId == taskId)
                                    {
                                        entries[i].Active = 0;
                                        if (blk->LiveCount > 0u)
                                        {
                                            blk->LiveCount--;
                                        }
                                        if (vmo->ActiveDerivedCount > 0u)
                                        {
                                            vmo->ActiveDerivedCount--;
                                        }
                                    }
                                }
                                blkPhys = blk->NextBlockPhys;
                            }
                            PruneEmptyDerivedBlocksLocked(vmo);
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
            int cpuWords = CpuMask.ActiveWordCount(KernelPlatform.GetOnlineCpuCount());
            CpuMask shootdownMask;
            CpuMask.Clear(&shootdownMask, cpuWords);
            for (int d = 0; d < MaxVmoDirs; d++)
            {
                ulong dirPhys = _vmoDirs.DirPhys[d];
                if (dirPhys == 0UL)
                {
                    continue;
                }
                ulong* dir = (ulong*)PhysicalAllocator.PhysToVirt(dirPhys);
                for (int c = 0; c < ChunksPerDir; c++)
                {
                    ulong chunkPhys = dir[c];
                    if (chunkPhys == 0UL)
                    {
                        continue;
                    }
                    VmoObject* chunk = (VmoObject*)PhysicalAllocator.PhysToVirt(chunkPhys);
                    uint baseId = (uint)((d << 9) + c) * (uint)VmosPerChunk;
                    for (uint s = 0u; s < (uint)VmosPerChunk; s++)
                    {
                        uint v = baseId + s;
                        if (v >= (uint)MaxVmos)
                        {
                            break;
                        }
                        VmoObject* vmo = chunk + s;
                        if (vmo->Active == 0 || vmo->OwnerTaskId != ownerTaskId)
                        {
                            continue;
                        }
                        if (vmo->Initializing != 0)
                        {
                            vmo->AbortedInit = 1;
                            vmo->OwnerTaskId = 0u;
                            if (owner != null && owner->OwnedVmoCount > 0u)
                            {
                                owner->OwnedVmoCount--;
                            }
                            continue;
                        }
                        bool dmaOk = vmo->DmaBindCount == 0 || IommuDomainStore.UnbindVmoDmaLocked(v, derivedOnly: false);
                        if (!dmaOk || vmo->UnconfirmedDma != 0u)
                        {
                            vmo->UnconfirmedDma = 1u;
                            allSynced = false;
                        }
                        UnmapAndInvalidateVmoLocked(v, &shootdownMask, cpuWords, null);
                    }
                }
            }

            if (CpuMask.IsAnySet(&shootdownMask, cpuWords))
            {
                KernelPlatform.ShootdownTlb(&shootdownMask, 0, fullFlush: true);
            }

            for (int d = 0; d < MaxVmoDirs; d++)
            {
                ulong dirPhys = _vmoDirs.DirPhys[d];
                if (dirPhys == 0UL)
                {
                    continue;
                }
                ulong* dir = (ulong*)PhysicalAllocator.PhysToVirt(dirPhys);
                for (int c = 0; c < ChunksPerDir; c++)
                {
                    ulong chunkPhys = dir[c];
                    if (chunkPhys == 0UL)
                    {
                        continue;
                    }
                    VmoObject* chunk = (VmoObject*)PhysicalAllocator.PhysToVirt(chunkPhys);
                    uint baseId = (uint)((d << 9) + c) * (uint)VmosPerChunk;
                    for (uint s = 0u; s < (uint)VmosPerChunk; s++)
                    {
                        uint v = baseId + s;
                        if (v >= (uint)MaxVmos)
                        {
                            break;
                        }
                        VmoObject* vmo = chunk + s;
                        if (vmo->Active == 0 || vmo->OwnerTaskId != ownerTaskId)
                        {
                            continue;
                        }
                        WaitVmoInFlightShootdowns(vmo);
                        FreeVmoFramesLocked(v, vmo, quarantineBackingFrames: vmo->UnconfirmedDma != 0u);
                        if (_vmoDirs.DirPhys[d] == 0UL || dir[c] == 0UL)
                        {
                            break;
                        }
                    }
                    if (_vmoDirs.DirPhys[d] == 0UL)
                    {
                        break;
                    }
                }
            }
            return allSynced;
        }
    }
}
