using System.Runtime.InteropServices;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;

namespace Basalt.Kernel.Arch
{
    /// <summary>Caches the last task identity, page-table mutation epoch, and LRU sequence bound to one hardware PCID or ASID slot.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct ContextTagSlot
    {
        /// <summary>One-based task identifier currently associated with this hardware context tag, or 0 when empty.</summary>
        internal uint TaskId;

        /// <summary>Task object generation preventing stale TLB reuse across recycled task slots.</summary>
        internal uint TaskGeneration;

        /// <summary>Physical address of the task root page table associated with this tag.</summary>
        internal ulong Pml4Physical;

        /// <summary>Observed <c>Pml4MutationEpoch</c> at the time this core last validated or flushed this tag, or 0 when invalidated.</summary>
        internal ulong MutationEpoch;

        /// <summary>Per-core monotonic access sequence used for true 8-way LRU victim selection.</summary>
        internal ulong LastAccessSeq;
    }

    /// <summary>Per-core header holding the monotonic LRU access sequence counter for one <see cref="ContextTagCache"/> table.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct CoreContextHeader
    {
        /// <summary>Monotonically incremented access sequence assigned on every tag hit or insertion on this core.</summary>
        internal ulong NextSeq;

        /// <summary>Reserved alignment padding.</summary>
        internal ulong Pad0;

        /// <summary>Reserved alignment padding.</summary>
        internal ulong Pad1;

        /// <summary>Reserved alignment padding.</summary>
        internal ulong Pad2;
    }

    /// <summary>Tracks per-core 8-way set-associative LRU epoch-checked PCID (x86_64) and ASID (ARM64) allocations across up to 1,024 logical processors.</summary>
    internal static unsafe class ContextTagCache
    {
        /// <summary>Maximum non-zero kernel-root PCID tag leaving bit 11 free for paired KPTI user-root PCIDs (2,049..4,095) on x86_64.</summary>
        internal const ushort MaxX64KptiPcidTag = 2047;

        /// <summary>Maximum non-zero 8-bit ASID tag on ARM64 processors without 16-bit ASIDs (reserving ASID 0 for the kernel).</summary>
        internal const ushort MaxArm64Asid8Tag = 255;

        /// <summary>Maximum non-zero 16-bit ASID tag supported by <see cref="ContextTagCache"/> on ARM64 processors with 16-bit ASIDs.</summary>
        internal const ushort MaxArm64Asid16Tag = 4096;

        /// <summary>Number of associative ways per set for LRU context-tag replacement.</summary>
        internal const int WaysPerSet = 8;

        /// <summary>Upper bound on per-core tag slots supported by <see cref="ContextTagCache"/>.</summary>
        internal const int MaxSupportedSlots = 4096;

        /// <summary>PCID bit separating KPTI user-root tags (2,049..4,095) from kernel-root task tags (1..2,047) on x86_64.</summary>
        internal const ushort KptiUserPcidBit = 0x0800;

        /// <summary>CR3 bit 63 instructing x86_64 PCID hardware to preserve cached TLB translations for the loaded PCID.</summary>
        internal const ulong X64Cr3NoFlushBit = 1UL << 63;

        /// <summary>Physical base address of the permanently carved per-CPU context-tag array for CPUs 0..CapacityCpuCount-1.</summary>
        private static ulong _tablesPhys;

        /// <summary>PhysicalAllocator initialization epoch for which <see cref="_tablesPhys"/> was carved.</summary>
        private static ulong _allocatedEpoch;

        /// <summary>Detected hardware maximum non-zero tag configured by CPU feature probing, or 0 before probing.</summary>
        private static ushort _hardwareMaxTag;

        /// <summary>Currently active non-zero tag count per core.</summary>
        private static ushort _activeMaxTag = MaxX64KptiPcidTag;

        /// <summary>Slot stride capacity backed by <see cref="_tablesPhys"/>.</summary>
        private static int _allocatedMaxTag;

        /// <summary>Logical CPU capacity currently backed by <see cref="_tablesPhys"/>.</summary>
        internal static uint CapacityCpuCount;

        /// <summary>Gets the active number of hardware context-tag slots cached per logical processor.</summary>
        internal static int SlotsPerCore => _activeMaxTag;

        /// <summary>Records the architecture-detected maximum non-zero PCID or ASID tag for subsequent cache resets and AP sizing.</summary>
        /// <param name="maxTag">Maximum non-zero hardware context tag clamped to [1..<see cref="MaxSupportedSlots"/>].</param>
        internal static void ConfigureHardwareMaxTag(ushort maxTag)
        {
            if (maxTag == 0)
            {
                return;
            }
            if (maxTag > MaxSupportedSlots)
            {
                maxTag = MaxSupportedSlots;
            }
            _hardwareMaxTag = maxTag;
            _activeMaxTag = maxTag;
        }

        /// <summary>Computes a deterministic non-zero hardware context tag in [1..<see cref="SlotsPerCore"/>] for <paramref name="taskId"/>.</summary>
        /// <param name="taskId">One-based task identifier.</param>
        /// <returns>Non-zero context tag in [1..<see cref="SlotsPerCore"/>], or 0 when <paramref name="taskId"/> is 0.</returns>
        internal static ushort ComputeTagForTask(uint taskId)
        {
            if (taskId == 0u || _activeMaxTag == 0)
            {
                return 0;
            }
            return (ushort)(((taskId - 1u) % (uint)_activeMaxTag) + 1u);
        }

        /// <summary>Derives the paired KPTI user-root PCID from a kernel-root task PCID on x86_64.</summary>
        /// <param name="kernelPcid">Non-zero kernel-root task PCID in [1..2,047].</param>
        /// <returns>Paired user-root PCID with <see cref="KptiUserPcidBit"/> set, or 0 when <paramref name="kernelPcid"/> is 0.</returns>
        internal static ushort ComputeKptiUserPcid(ushort kernelPcid)
        {
            return kernelPcid == 0 ? (ushort)0 : (ushort)(kernelPcid | KptiUserPcidBit);
        }

        /// <summary>Resolves the 0-based base slot and valid way count for the set assigned to <paramref name="taskId"/>.</summary>
        /// <param name="taskId">One-based task identifier.</param>
        /// <param name="baseSlot">Receives the 0-based starting index into the core slot array.</param>
        /// <param name="ways">Receives the number of valid associative ways in the set.</param>
        private static void GetSetBounds(uint taskId, out int baseSlot, out int ways)
        {
            int maxTag = _activeMaxTag;
            if (taskId == 0u || maxTag <= 0)
            {
                baseSlot = 0;
                ways = 0;
                return;
            }
            int setCount = (maxTag + WaysPerSet - 1) / WaysPerSet;
            uint rawSet = (taskId - 1u) >> 3;
            int setIdx = (int)(((setCount & (setCount - 1)) == 0)
                ? (rawSet & (uint)(setCount - 1))
                : (rawSet % (uint)setCount));
            baseSlot = setIdx << 3;
            int rem = maxTag - baseSlot;
            ways = rem > WaysPerSet ? WaysPerSet : rem;
        }

        /// <summary>Resets BSP and dynamic AP context-tag caches and selects the active tag capacity.</summary>
        /// <param name="cpuCount">Total logical processor count to size capacity for.</param>
        /// <param name="maxTag">Explicit tag capacity override, or 0 to use hardware configuration or arena-safe default.</param>
        internal static void Reset(uint cpuCount = 1u, ushort maxTag = 0)
        {
            if (_allocatedEpoch != PhysicalAllocator.InitEpoch)
            {
                _tablesPhys = 0UL;
                CapacityCpuCount = 0u;
                _allocatedMaxTag = 0;
                _allocatedEpoch = PhysicalAllocator.InitEpoch;
            }
            ushort effectiveMax = maxTag != 0
                ? maxTag
                : (_hardwareMaxTag != 0
                    ? _hardwareMaxTag
                    : ((PhysicalAllocator.TotalFrameCount > 0UL && PhysicalAllocator.TotalFrameCount < 4096UL)
                        ? MaxArm64Asid8Tag
                        : MaxX64KptiPcidTag));
            if (effectiveMax > MaxSupportedSlots)
            {
                effectiveMax = MaxSupportedSlots;
            }
            _activeMaxTag = effectiveMax;
            EnsureCapacityForCpus(cpuCount);
            for (uint c = 0u; c < CapacityCpuCount; c++)
            {
                ClearCoreTable(c);
            }
        }

        /// <summary>Permanently carves per-CPU context-tag tables for logical processors 0 through <paramref name="totalCpuCount"/> minus one.</summary>
        /// <param name="totalCpuCount">Total logical processors discovered (1 to <see cref="CpuMask.MaxCpus"/>).</param>
        /// <returns>True when tag tables for all processors are ready.</returns>
        internal static bool EnsureCapacityForCpus(uint totalCpuCount)
        {
            if (totalCpuCount == 0u)
            {
                totalCpuCount = 1u;
            }
            if (totalCpuCount > (uint)CpuMask.MaxCpus)
            {
                totalCpuCount = (uint)CpuMask.MaxCpus;
            }
            int neededMax = _activeMaxTag > 0 ? _activeMaxTag : MaxX64KptiPcidTag;
            if (_allocatedEpoch == PhysicalAllocator.InitEpoch &&
                CapacityCpuCount >= totalCpuCount &&
                _allocatedMaxTag >= neededMax &&
                _tablesPhys != 0UL)
            {
                return true;
            }

            ulong strideBytes = (ulong)sizeof(CoreContextHeader) + ((ulong)neededMax * (ulong)sizeof(ContextTagSlot));
            ulong bytes = (ulong)totalCpuCount * strideBytes;
            ulong phys = PhysicalAllocator.CarvePermanentArenaBytes(bytes);
            if (phys == 0UL)
            {
                return false;
            }

            _tablesPhys = phys;
            _allocatedEpoch = PhysicalAllocator.InitEpoch;
            _allocatedMaxTag = neededMax;
            CapacityCpuCount = totalCpuCount;
            return true;
        }

        /// <summary>Returns the raw base byte pointer for logical processor <paramref name="cpuId"/>'s header and slot table.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <returns>Pointer to the core header byte base, or null if out of range.</returns>
        private static byte* GetCoreBase(uint cpuId)
        {
            if (_tablesPhys == 0UL || _allocatedEpoch != PhysicalAllocator.InitEpoch || cpuId >= CapacityCpuCount)
            {
                return null;
            }
            int strideSlots = _allocatedMaxTag > 0 ? _allocatedMaxTag : _activeMaxTag;
            ulong strideBytes = (ulong)sizeof(CoreContextHeader) + ((ulong)strideSlots * (ulong)sizeof(ContextTagSlot));
            return ((byte*)PhysicalAllocator.PhysToVirt(_tablesPhys)) + ((ulong)cpuId * strideBytes);
        }

        /// <summary>Returns the header and slot array pointers for logical processor <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <param name="header">Receives the pointer to the core's <see cref="CoreContextHeader"/>.</param>
        /// <param name="slots">Receives the pointer to slot 0 for <paramref name="cpuId"/>.</param>
        /// <returns>True when the requested core table exists.</returns>
        private static bool TryGetCoreTable(uint cpuId, out CoreContextHeader* header, out ContextTagSlot* slots)
        {
            byte* coreBase = GetCoreBase(cpuId);
            if (coreBase == null)
            {
                header = null;
                slots = null;
                return false;
            }
            header = (CoreContextHeader*)coreBase;
            slots = (ContextTagSlot*)(coreBase + sizeof(CoreContextHeader));
            return true;
        }

        /// <summary>Zeroes the header sequence and every active slot entry on logical processor <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        private static void ClearCoreTable(uint cpuId)
        {
            if (!TryGetCoreTable(cpuId, out CoreContextHeader* header, out ContextTagSlot* slots))
            {
                return;
            }
            header->NextSeq = 0UL;
            header->Pad0 = 0UL;
            header->Pad1 = 0UL;
            header->Pad2 = 0UL;
            int limit = _activeMaxTag;
            for (int i = 0; i < limit; i++)
            {
                slots[i].TaskId = 0u;
                slots[i].TaskGeneration = 0u;
                slots[i].Pml4Physical = 0UL;
                slots[i].LastAccessSeq = 0UL;
                KernelPlatform.AtomicStoreReleaseU64(&slots[i].MutationEpoch, 0UL);
            }
        }

        /// <summary>Validates or updates the per-core 8-way LRU context-tag slot for an incoming task dispatch.</summary>
        /// <param name="cpuId">Executing logical processor identifier.</param>
        /// <param name="taskId">One-based task identifier.</param>
        /// <param name="taskGeneration">Task object generation counter.</param>
        /// <param name="pml4Physical">Physical address of the task root page table.</param>
        /// <param name="mutationEpoch">Current <c>Pml4MutationEpoch</c> captured under TaskLock.</param>
        /// <param name="tag">Receives the assigned non-zero hardware PCID or ASID tag in [1..<see cref="SlotsPerCore"/>].</param>
        /// <returns>True when the cached tag matches task identity, root table, and mutation epoch so a TLB flush may be skipped, or false when the caller must flush the tag.</returns>
        internal static bool PrepareDispatch(
            uint cpuId,
            uint taskId,
            uint taskGeneration,
            ulong pml4Physical,
            ulong mutationEpoch,
            out ushort tag)
        {
            tag = 0;
            if (taskId == 0u || pml4Physical == 0UL || mutationEpoch == 0UL)
            {
                return false;
            }
            if (!TryGetCoreTable(cpuId, out CoreContextHeader* header, out ContextTagSlot* coreTable))
            {
                return false;
            }
            GetSetBounds(taskId, out int baseSlot, out int ways);
            if (ways <= 0)
            {
                return false;
            }

            int emptyIdx = -1;
            int invalidIdx = -1;
            int lruIdx = 0;
            ulong lruSeq = 0xFFFF_FFFF_FFFF_FFFFUL;

            for (int w = 0; w < ways; w++)
            {
                int idx = baseSlot + w;
                ContextTagSlot* slot = coreTable + idx;
                uint slotTask = slot->TaskId;
                if (slotTask == taskId)
                {
                    ulong cachedEpoch = KernelPlatform.AtomicLoadAcquireU64(&slot->MutationEpoch);
                    slot->LastAccessSeq = ++header->NextSeq;
                    tag = (ushort)(idx + 1);
                    if (slot->TaskGeneration == taskGeneration &&
                        slot->Pml4Physical == pml4Physical &&
                        cachedEpoch == mutationEpoch)
                    {
                        return true;
                    }
                    slot->TaskGeneration = taskGeneration;
                    slot->Pml4Physical = pml4Physical;
                    KernelPlatform.AtomicStoreReleaseU64(&slot->MutationEpoch, mutationEpoch);
                    return false;
                }
                if (emptyIdx < 0 && slotTask == 0u)
                {
                    emptyIdx = idx;
                }
                else if (invalidIdx < 0 && KernelPlatform.AtomicLoadAcquireU64(&slot->MutationEpoch) == 0UL)
                {
                    invalidIdx = idx;
                }
                ulong seq = slot->LastAccessSeq;
                if (seq < lruSeq)
                {
                    lruSeq = seq;
                    lruIdx = idx;
                }
            }

            int victimIdx = emptyIdx >= 0 ? emptyIdx : (invalidIdx >= 0 ? invalidIdx : lruIdx);
            ContextTagSlot* victim = coreTable + victimIdx;
            victim->TaskId = taskId;
            victim->TaskGeneration = taskGeneration;
            victim->Pml4Physical = pml4Physical;
            victim->LastAccessSeq = ++header->NextSeq;
            KernelPlatform.AtomicStoreReleaseU64(&victim->MutationEpoch, mutationEpoch);
            tag = (ushort)(victimIdx + 1);
            return false;
        }

        /// <summary>Clears every cached context-tag epoch on logical processor <paramref name="cpuId"/> so subsequent dispatches flush cleanly.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        internal static void InvalidateAllForCpu(uint cpuId)
        {
            if (!TryGetCoreTable(cpuId, out _, out ContextTagSlot* coreTable))
            {
                return;
            }
            int limit = _activeMaxTag;
            for (int i = 0; i < limit; i++)
            {
                KernelPlatform.AtomicStoreReleaseU64(&coreTable[i].MutationEpoch, 0UL);
            }
        }

        /// <summary>Invalidates any cached context-tag slot for <paramref name="taskId"/> on every logical processor recorded in <paramref name="everLoadedMask"/>.</summary>
        /// <param name="everLoadedMask">Multi-word bitmask of logical processors that have ever loaded this task's page tables.</param>
        /// <param name="taskId">One-based task identifier whose page tables were mutated or torn down.</param>
        /// <param name="onlineCpuCount">Count of online logical processors.</param>
        internal static void InvalidateTaskAcrossMask(CpuMask* everLoadedMask, uint taskId, uint onlineCpuCount)
        {
            if (everLoadedMask == null || taskId == 0u)
            {
                return;
            }
            GetSetBounds(taskId, out int baseSlot, out int ways);
            if (ways <= 0)
            {
                return;
            }
            uint limit = onlineCpuCount < CapacityCpuCount ? onlineCpuCount : CapacityCpuCount;
            if (limit > (uint)CpuMask.MaxCpus)
            {
                limit = (uint)CpuMask.MaxCpus;
            }
            int activeWords = CpuMask.ActiveWordCount(limit);
            for (int w = 0; w < activeWords; w++)
            {
                ulong word = KernelPlatform.AtomicReadFencedU64(&everLoadedMask->Words[w]);
                uint baseCpu = (uint)(w << 6);
                while (word != 0UL)
                {
                    int tz = KernelPlatform.TrailingZeroCount64(word);
                    word &= word - 1UL;
                    uint cpuId = baseCpu + (uint)tz;
                    if (cpuId >= limit)
                    {
                        break;
                    }
                    if (!TryGetCoreTable(cpuId, out _, out ContextTagSlot* coreTable))
                    {
                        continue;
                    }
                    for (int way = 0; way < ways; way++)
                    {
                        ContextTagSlot* slot = coreTable + baseSlot + way;
                        if (slot->TaskId == taskId)
                        {
                            KernelPlatform.AtomicStoreReleaseU64(&slot->MutationEpoch, 0UL);
                        }
                    }
                }
            }
        }

        /// <summary>Reports whether a cached slot on <paramref name="cpuId"/> matches the task identity, root table, and <paramref name="expectedEpoch"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <param name="taskId">One-based task identifier.</param>
        /// <param name="taskGeneration">Task object generation counter.</param>
        /// <param name="pml4Physical">Physical address of the task root page table.</param>
        /// <param name="expectedEpoch">Expected pre-mutation <c>Pml4MutationEpoch</c> value.</param>
        /// <returns>True when the local slot is already coherent at <paramref name="expectedEpoch"/>.</returns>
        internal static bool SlotMatches(
            uint cpuId,
            uint taskId,
            uint taskGeneration,
            ulong pml4Physical,
            ulong expectedEpoch)
        {
            if (taskId == 0u || expectedEpoch == 0UL)
            {
                return false;
            }
            if (!TryGetCoreTable(cpuId, out _, out ContextTagSlot* coreTable))
            {
                return false;
            }
            GetSetBounds(taskId, out int baseSlot, out int ways);
            for (int way = 0; way < ways; way++)
            {
                ContextTagSlot* slot = coreTable + baseSlot + way;
                if (slot->TaskId == taskId)
                {
                    return slot->TaskGeneration == taskGeneration &&
                           slot->Pml4Physical == pml4Physical &&
                           KernelPlatform.AtomicLoadAcquireU64(&slot->MutationEpoch) == expectedEpoch;
                }
            }
            return false;
        }

        /// <summary>Restores the cached slot epoch on <paramref name="cpuId"/> after a synchronous local range shootdown completed with interrupts disabled.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <param name="taskId">One-based task identifier.</param>
        /// <param name="taskGeneration">Task object generation counter.</param>
        /// <param name="pml4Physical">Physical address of the task root page table.</param>
        /// <param name="newEpoch">Post-mutation <c>Pml4MutationEpoch</c> value now coherent on <paramref name="cpuId"/>.</param>
        internal static void RestoreSlotEpoch(
            uint cpuId,
            uint taskId,
            uint taskGeneration,
            ulong pml4Physical,
            ulong newEpoch)
        {
            if (taskId == 0u || newEpoch == 0UL)
            {
                return;
            }
            if (!TryGetCoreTable(cpuId, out _, out ContextTagSlot* coreTable))
            {
                return;
            }
            GetSetBounds(taskId, out int baseSlot, out int ways);
            for (int way = 0; way < ways; way++)
            {
                ContextTagSlot* slot = coreTable + baseSlot + way;
                if (slot->TaskId == taskId &&
                    slot->TaskGeneration == taskGeneration &&
                    slot->Pml4Physical == pml4Physical)
                {
                    KernelPlatform.AtomicStoreReleaseU64(&slot->MutationEpoch, newEpoch);
                    return;
                }
            }
        }

        /// <summary>Reads the cached <see cref="ContextTagSlot"/> snapshot for (<paramref name="cpuId"/>, <paramref name="tag"/>) for deterministic host verification.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <param name="tag">One-based hardware context tag in [1..<see cref="SlotsPerCore"/>].</param>
        /// <param name="slot">Receives the slot contents when valid.</param>
        /// <returns>True when the requested slot exists.</returns>
        internal static bool TryReadSlot(uint cpuId, ushort tag, out ContextTagSlot slot)
        {
            slot = default;
            if (tag == 0 || tag > _activeMaxTag)
            {
                return false;
            }
            if (!TryGetCoreTable(cpuId, out _, out ContextTagSlot* coreTable))
            {
                return false;
            }
            slot = coreTable[tag - 1];
            return true;
        }
    }
}
