using System.Runtime.InteropServices;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;

namespace Basalt.Kernel.Arch
{
    /// <summary>Caches the last task identity and page-table mutation epoch bound to one hardware PCID or ASID slot on a single CPU core.</summary>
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
    }

    /// <summary>Fixed 3 KB storage providing the BSP's 128-entry <see cref="ContextTagSlot"/> table prior to SMP scaling.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct BspContextTagStorage
    {
        /// <summary>Raw byte backing store holding 128 24-byte <see cref="ContextTagSlot"/> records for CPU 0.</summary>
        internal fixed byte Bytes[ContextTagCache.SlotsPerCore * 24];
    }

    /// <summary>Tracks per-core epoch-checked PCID (x86_64) and ASID (ARM64) allocations across up to 1,024 logical processors.</summary>
    internal static unsafe class ContextTagCache
    {
        /// <summary>Number of user context tags cached per logical processor (tags 1 to 128, reserving tag 0 for the kernel root).</summary>
        internal const int SlotsPerCore = 128;

        /// <summary>Bitmask indexing directly into the power-of-two per-core slot table.</summary>
        internal const uint SlotIndexMask = (uint)(SlotsPerCore - 1);

        /// <summary>PCID bit separating KPTI user-root tags (2049..2176) from kernel-root task tags (1..128) on x86_64.</summary>
        internal const ushort KptiUserPcidBit = 0x0800;

        /// <summary>CR3 bit 63 instructing x86_64 PCID hardware to preserve cached TLB translations for the loaded PCID.</summary>
        internal const ulong X64Cr3NoFlushBit = 1UL << 63;

        /// <summary>Static per-slot table dedicated to logical processor 0.</summary>
        private static BspContextTagStorage _bspSlots;

        /// <summary>Physical base address of the permanently carved AP context-tag array for CPUs 1..CapacityCpuCount-1.</summary>
        private static ulong _apSlotsPhys;

        /// <summary>PhysicalAllocator initialization epoch for which <see cref="_apSlotsPhys"/> was carved.</summary>
        private static ulong _allocatedEpoch;

        /// <summary>Logical CPU capacity currently backed by <see cref="_bspSlots"/> and <see cref="_apSlotsPhys"/>.</summary>
        internal static uint CapacityCpuCount = 1u;

        /// <summary>Computes the deterministic non-zero hardware context tag (1 to <see cref="SlotsPerCore"/>) assigned to <paramref name="taskId"/>.</summary>
        /// <param name="taskId">One-based task identifier.</param>
        /// <returns>Non-zero context tag in [1..128], or 0 when <paramref name="taskId"/> is 0.</returns>
        internal static ushort ComputeTagForTask(uint taskId)
        {
            if (taskId == 0u)
            {
                return 0;
            }
            return (ushort)(((taskId - 1u) & SlotIndexMask) + 1u);
        }

        /// <summary>Derives the paired KPTI user-root PCID from a kernel-root task PCID on x86_64.</summary>
        /// <param name="kernelPcid">Non-zero kernel-root task PCID in [1..128].</param>
        /// <returns>Paired user-root PCID with <see cref="KptiUserPcidBit"/> set, or 0 when <paramref name="kernelPcid"/> is 0.</returns>
        internal static ushort ComputeKptiUserPcid(ushort kernelPcid)
        {
            return kernelPcid == 0 ? (ushort)0 : (ushort)(kernelPcid | KptiUserPcidBit);
        }

        /// <summary>Resets BSP and dynamic AP context-tag caches and clears hit/miss telemetry counters.</summary>
        /// <param name="cpuCount">Total logical processor count to size capacity for.</param>
        internal static void Reset(uint cpuCount = 1u)
        {
            if (_allocatedEpoch != PhysicalAllocator.InitEpoch)
            {
                _apSlotsPhys = 0UL;
                CapacityCpuCount = 1u;
                _allocatedEpoch = PhysicalAllocator.InitEpoch;
            }
            EnsureCapacityForCpus(cpuCount);
            for (uint c = 0u; c < CapacityCpuCount; c++)
            {
                InvalidateAllForCpu(c);
            }
        }

        /// <summary>Permanently carves per-CPU context-tag tables for APs up to <paramref name="totalCpuCount"/>.</summary>
        /// <param name="totalCpuCount">Total logical processors discovered (1 to <see cref="CpuMask.MaxCpus"/>).</param>
        /// <returns>True when tag tables for all processors are ready.</returns>
        internal static bool EnsureCapacityForCpus(uint totalCpuCount)
        {
            if (totalCpuCount <= 1u)
            {
                if (CapacityCpuCount < 1u)
                {
                    CapacityCpuCount = 1u;
                }
                return true;
            }
            if (totalCpuCount > (uint)CpuMask.MaxCpus)
            {
                totalCpuCount = (uint)CpuMask.MaxCpus;
            }
            if (_allocatedEpoch == PhysicalAllocator.InitEpoch && CapacityCpuCount >= totalCpuCount && _apSlotsPhys != 0UL)
            {
                return true;
            }

            uint apCount = totalCpuCount - 1u;
            ulong bytes = (ulong)apCount * (ulong)SlotsPerCore * (ulong)sizeof(ContextTagSlot);
            ulong phys = PhysicalAllocator.CarvePermanentArenaBytes(bytes);
            if (phys == 0UL)
            {
                return false;
            }

            _apSlotsPhys = phys;
            _allocatedEpoch = PhysicalAllocator.InitEpoch;
            CapacityCpuCount = totalCpuCount;
            return true;
        }

        /// <summary>Returns a pointer to the 128-entry <see cref="ContextTagSlot"/> array for logical processor <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <returns>Pointer to slot 0 for <paramref name="cpuId"/>, or null if out of range.</returns>
        private static ContextTagSlot* GetCoreTable(uint cpuId)
        {
            if (cpuId == 0u)
            {
                fixed (BspContextTagStorage* bsp = &_bspSlots)
                {
                    return (ContextTagSlot*)bsp->Bytes;
                }
            }
            if (_apSlotsPhys == 0UL || _allocatedEpoch != PhysicalAllocator.InitEpoch || cpuId >= CapacityCpuCount)
            {
                return null;
            }
            return ((ContextTagSlot*)PhysicalAllocator.PhysToVirt(_apSlotsPhys)) + ((cpuId - 1u) * (uint)SlotsPerCore);
        }

        /// <summary>Validates or updates the per-core context-tag slot for an incoming task dispatch.</summary>
        /// <param name="cpuId">Executing logical processor identifier.</param>
        /// <param name="taskId">One-based task identifier.</param>
        /// <param name="taskGeneration">Task object generation counter.</param>
        /// <param name="pml4Physical">Physical address of the task root page table.</param>
        /// <param name="mutationEpoch">Current <c>Pml4MutationEpoch</c> captured under TaskLock.</param>
        /// <param name="tag">Receives the assigned non-zero hardware PCID or ASID tag in [1..128].</param>
        /// <returns>True when the cached tag matches task identity, root table, and mutation epoch so a TLB flush may be skipped, or false when the caller must flush the tag.</returns>
        internal static bool PrepareDispatch(
            uint cpuId,
            uint taskId,
            uint taskGeneration,
            ulong pml4Physical,
            ulong mutationEpoch,
            out ushort tag)
        {
            tag = ComputeTagForTask(taskId);
            if (tag == 0 || pml4Physical == 0UL || mutationEpoch == 0UL)
            {
                return false;
            }

            ContextTagSlot* coreTable = GetCoreTable(cpuId);
            if (coreTable == null)
            {
                return false;
            }

            ContextTagSlot* slot = coreTable + (tag - 1);
            ulong cachedEpoch = KernelPlatform.AtomicLoadAcquireU64(&slot->MutationEpoch);
            if (slot->TaskId == taskId &&
                slot->TaskGeneration == taskGeneration &&
                slot->Pml4Physical == pml4Physical &&
                cachedEpoch == mutationEpoch)
            {
                return true;
            }

            slot->TaskId = taskId;
            slot->TaskGeneration = taskGeneration;
            slot->Pml4Physical = pml4Physical;
            KernelPlatform.AtomicStoreReleaseU64(&slot->MutationEpoch, mutationEpoch);
            return false;
        }

        /// <summary>Clears every cached context-tag epoch on logical processor <paramref name="cpuId"/> so subsequent dispatches flush cleanly.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        internal static void InvalidateAllForCpu(uint cpuId)
        {
            ContextTagSlot* coreTable = GetCoreTable(cpuId);
            if (coreTable == null)
            {
                return;
            }
            for (int i = 0; i < SlotsPerCore; i++)
            {
                KernelPlatform.AtomicStoreReleaseU64(&coreTable[i].MutationEpoch, 0UL);
            }
        }

        /// <summary>Invalidates the cached context-tag slot for <paramref name="taskId"/> on every logical processor recorded in <paramref name="everLoadedMask"/>.</summary>
        /// <param name="everLoadedMask">Multi-word bitmask of logical processors that have ever loaded this task's page tables.</param>
        /// <param name="taskId">One-based task identifier whose page tables were mutated or torn down.</param>
        /// <param name="onlineCpuCount">Count of online logical processors.</param>
        internal static void InvalidateTaskAcrossMask(CpuMask* everLoadedMask, uint taskId, uint onlineCpuCount)
        {
            ushort tag = ComputeTagForTask(taskId);
            if (everLoadedMask == null || tag == 0)
            {
                return;
            }
            uint limit = onlineCpuCount < CapacityCpuCount ? onlineCpuCount : CapacityCpuCount;
            if (limit > (uint)CpuMask.MaxCpus)
            {
                limit = (uint)CpuMask.MaxCpus;
            }
            int activeWords = CpuMask.ActiveWordCount(limit);
            int slotIdx = tag - 1;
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
                    ContextTagSlot* coreTable = GetCoreTable(cpuId);
                    if (coreTable != null)
                    {
                        KernelPlatform.AtomicStoreReleaseU64(&coreTable[slotIdx].MutationEpoch, 0UL);
                    }
                }
            }
        }

        /// <summary>Reports whether the cached slot on <paramref name="cpuId"/> matches the task identity, root table, and <paramref name="expectedEpoch"/>.</summary>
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
            ushort tag = ComputeTagForTask(taskId);
            if (tag == 0 || expectedEpoch == 0UL)
            {
                return false;
            }
            ContextTagSlot* coreTable = GetCoreTable(cpuId);
            if (coreTable == null)
            {
                return false;
            }
            ContextTagSlot* slot = &coreTable[tag - 1];
            return slot->TaskId == taskId &&
                   slot->TaskGeneration == taskGeneration &&
                   slot->Pml4Physical == pml4Physical &&
                   KernelPlatform.AtomicLoadAcquireU64(&slot->MutationEpoch) == expectedEpoch;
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
            ushort tag = ComputeTagForTask(taskId);
            if (tag == 0 || newEpoch == 0UL)
            {
                return;
            }
            ContextTagSlot* coreTable = GetCoreTable(cpuId);
            if (coreTable == null)
            {
                return;
            }
            ContextTagSlot* slot = &coreTable[tag - 1];
            slot->TaskId = taskId;
            slot->TaskGeneration = taskGeneration;
            slot->Pml4Physical = pml4Physical;
            KernelPlatform.AtomicStoreReleaseU64(&slot->MutationEpoch, newEpoch);
        }

        /// <summary>Reads the cached <see cref="ContextTagSlot"/> snapshot for (<paramref name="cpuId"/>, <paramref name="tag"/>) for deterministic host verification.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <param name="tag">One-based hardware context tag in [1..128].</param>
        /// <param name="slot">Receives the slot contents when valid.</param>
        /// <returns>True when the requested slot exists.</returns>
        internal static bool TryReadSlot(uint cpuId, ushort tag, out ContextTagSlot slot)
        {
            slot = default;
            if (tag == 0 || tag > SlotsPerCore)
            {
                return false;
            }
            ContextTagSlot* coreTable = GetCoreTable(cpuId);
            if (coreTable == null)
            {
                return false;
            }
            slot = coreTable[tag - 1];
            return true;
        }
    }
}
