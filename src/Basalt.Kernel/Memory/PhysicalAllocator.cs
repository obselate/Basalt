using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Basalt.Kernel.Arch;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sync;

namespace Basalt.Kernel.Memory
{
    /// <summary>Represents one 576-byte (9-cache-line) per-core zeroed 4 KB physical frame magazine avoiding global allocator contention.</summary>
    [StructLayout(LayoutKind.Explicit, Size = 576)]
    internal unsafe struct FrameMagazine
    {
        /// <summary>Rank-5 per-core ticket spinlock protecting this magazine on fast paths and during low-memory drains or audits.</summary>
        [FieldOffset(0)]
        internal TicketSpinLock Lock;

        /// <summary>Number of pre-zeroed 4 KB physical frames currently buffered in <see cref="Frames"/> (0..64).</summary>
        [FieldOffset(8)]
        internal uint Count;

        /// <summary>Reserved alignment field.</summary>
        [FieldOffset(12)]
        internal uint Reserved;

        /// <summary>Cumulative count of fast-path 4 KB allocations satisfied directly from this magazine.</summary>
        [FieldOffset(16)]
        internal ulong Hits;

        /// <summary>Cumulative count of half-magazine overflow spills returned to the global bitmap.</summary>
        [FieldOffset(24)]
        internal ulong Spills;

        /// <summary>Cumulative count of low-memory remote drains performed on this magazine.</summary>
        [FieldOffset(32)]
        internal ulong Drains;

        /// <summary>Header cache-line padding word 0.</summary>
        [FieldOffset(40)]
        internal ulong Pad0;

        /// <summary>Header cache-line padding word 1.</summary>
        [FieldOffset(48)]
        internal ulong Pad1;

        /// <summary>Header cache-line padding word 2.</summary>
        [FieldOffset(56)]
        internal ulong Pad2;

        /// <summary>LIFO stack of up to 64 pre-zeroed 4 KB-aligned physical frame addresses.</summary>
        [FieldOffset(64)]
        internal fixed ulong Frames[PhysicalAllocator.MagazineCapacity];
    }

    /// <summary>Fixed 640-byte .bss storage guaranteeing a 64-byte cache-line-aligned BSP <see cref="FrameMagazine"/> during early boot.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct BspMagazineAlignedStorage
    {
        /// <summary>Raw byte backing store holding one 64-byte-aligned 576-byte <see cref="FrameMagazine"/>.</summary>
        internal fixed byte Bytes[576 + 64];
    }

    /// <summary>Describes one sorted, non-overlapping usable physical RAM region mapped to a contiguous slice of the compact allocator bitmaps.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct PhysRamRegion
    {
        /// <summary>Inclusive starting 4 KB physical frame number (address &gt;&gt; 12).</summary>
        internal ulong BaseFrame;

        /// <summary>Number of contiguous 4 KB physical frames in this region.</summary>
        internal ulong FrameCount;

        /// <summary>Starting bit index inside the compact free, seen, quarantined, and allocated bitmaps.</summary>
        internal ulong BitmapBaseBit;
    }

    /// <summary>Manages physical 4 KB, contiguous multi-page, and 2 MB frames with boot-proportional compact bitmaps, sparse region mapping, per-core zeroed magazines, atomic double-free guards, and IRQ-safe locking.</summary>
    internal static unsafe class PhysicalAllocator
    {
        /// <summary>Standard 4 KB page size in bytes.</summary>
        internal const ulong Page4K = 0x1000UL;

        /// <summary>Huge 2 MB page size in bytes.</summary>
        internal const ulong Page2M = 0x20_0000UL;

        /// <summary>Maximum direct-mapped physical memory ceiling supported by 48-bit canonical higher-half addressing (64 TB).</summary>
        internal const ulong MaxSupportedPhysBytes = 0x4000_0000_0000UL;

        /// <summary>Lowest physical address eligible for dynamic allocation (2 MB).</summary>
        internal const ulong MinUsablePhys = 0x20_0000UL;

        /// <summary>Maximum number of pre-zeroed 4 KB frames cached per CPU core magazine.</summary>
        internal const int MagazineCapacity = 64;

        /// <summary>Number of frames spilled back to the global bitmap when a per-core magazine overflows.</summary>
        private const int MagazineSpillBatch = 32;

        /// <summary>First 64-bit bitmap word covering addresses at or above <see cref="MinUsablePhys"/>.</summary>
        private const int MinSearchWord = 8;

        /// <summary>Rank-4 IRQ-safe ticket spinlock protecting the physical frame bitmap and global counters.</summary>
        internal static TicketSpinLock AllocLock;

        /// <summary>Physical base address of the boot-proportional free frame bitmap.</summary>
        internal static ulong FreeBitmapPhys;

        /// <summary>Physical base address of the boot-proportional audit uniqueness bitmap.</summary>
        internal static ulong SeenBitmapPhys;

        /// <summary>Physical base address of the boot-proportional IOMMU quarantined frame bitmap.</summary>
        internal static ulong QuarantinedBitmapPhys;

        /// <summary>Physical base address of the boot-proportional atomic allocated-state bitmap guarding cross-CPU double frees.</summary>
        internal static ulong AllocatedBitmapPhys;

        /// <summary>Physical base address of the boot-proportional 2 MB summary bitmap (1 bit per completely free aligned 8-word / 2 MB block).</summary>
        internal static ulong Summary2MBitmapPhys;

        /// <summary>Number of 64-bit words in <see cref="Summary2MBitmapPhys"/>.</summary>
        internal static int Summary2MWordCount;

        /// <summary>Physical base address of the sorted compact <see cref="PhysRamRegion"/> table, or 0 for identity-mapped contiguous bitmaps.</summary>
        private static ulong _regionsPhys;

        /// <summary>Number of sorted entries in <see cref="_regionsPhys"/>, or 0 for the single identity-mapped fast path.</summary>
        private static uint _regionCount;

        /// <summary>Number of 64-bit words in each dynamic bitmap (always an 8-word multiple covering discovered RAM).</summary>
        internal static int BitmapWordCount;

        /// <summary>Maximum number of 4 KB physical frames tracked by the active dynamic bitmaps.</summary>
        internal static ulong MaxManagedFrames;

        /// <summary>Monotonic initialization epoch bumped on every <see cref="BindDynamicBitmaps(ulong, ulong, ulong, int, ulong)"/> so subsystems carve permanent arenas once per boot or test arena reset.</summary>
        internal static ulong InitEpoch;

        /// <summary>Count of free 4 KB frames reserved exclusively for root tasks and kernel infrastructure.</summary>
        internal static ulong RootEmergencyReserveFrames;

        /// <summary>Exact count of free 4 KB frames currently marked free in the global bitmap (updated strictly under <see cref="AllocLock"/>).</summary>
        internal static ulong BitmapFreeFrameCount;

        /// <summary>Total count of usable 4 KB frames registered at initialization excluding permanently carved boot arenas.</summary>
        internal static ulong TotalFrameCount;

        /// <summary>Highest observed physical byte address across firmware regions.</summary>
        internal static ulong MaxPhysicalAddress;

        /// <summary>Roving bitmap word cursor avoiding repeated scans from word 0 on every 4 KB allocation.</summary>
        private static int _nextSearchWord;

        /// <summary>Roving 8-word-aligned bitmap cursor avoiding repeated scans from word 0 on every 2 MB allocation.</summary>
        private static int _nextSearchWord2M;

        /// <summary>Physical base address of the permanently carved AP <see cref="FrameMagazine"/> array (slots 1..N-1).</summary>
        private static ulong _apMagazinesPhys = 0UL;

        /// <summary>Number of logical processors with active per-core <see cref="FrameMagazine"/> slots (at least 1 for BSP).</summary>
        private static uint _magazineCpuCount = 1u;

        /// <summary>Static 64-byte-aligned BSP <see cref="FrameMagazine"/> backing store active from early boot.</summary>
        private static BspMagazineAlignedStorage _bspMagazineStorage = default;

        /// <summary>Count of detached physical frame releases executing zeroing and magazine/bitmap returns outside TaskLock and VmoLock.</summary>
        private static uint _inFlightDeferredFrees = 0u;

        /// <summary>Marks entry into a detached frame-release region that must never acquire Rank 0..3 locks before <see cref="EndDeferredFree"/>.</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void BeginDeferredFree()
        {
            KernelPlatform.AtomicFetchAddU32((uint*)Unsafe.AsPointer(ref _inFlightDeferredFrees), 1u);
        }

        /// <summary>Marks completion of a detached frame-release region paired with <see cref="BeginDeferredFree"/>.</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void EndDeferredFree()
        {
            KernelPlatform.AtomicFetchAddU32((uint*)Unsafe.AsPointer(ref _inFlightDeferredFrees), 0xFFFF_FFFFu);
        }

        /// <summary>Reports whether any detached physical frame releases are currently in flight outside allocator locks.</summary>
        /// <returns>True when at least one deferred free has not yet completed.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool HasInFlightDeferredFrees()
        {
            return KernelPlatform.AtomicLoadAcquireU32((uint*)Unsafe.AsPointer(ref _inFlightDeferredFrees)) != 0u;
        }

        /// <summary>Waits until all detached physical frame releases finish returning frames to magazines or the global bitmap.</summary>
        internal static void WaitInFlightDeferredFrees()
        {
            uint* ptr = (uint*)Unsafe.AsPointer(ref _inFlightDeferredFrees);
            while (KernelPlatform.AtomicLoadAcquireU32(ptr) != 0u)
            {
                KernelPlatform.PollIpiWhileSpinning();
                KernelPlatform.SpinPause();
            }
        }

        /// <summary>Attempts to pop one pre-zeroed 4 KB physical frame directly from the local CPU magazine using scalar instructions only.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <param name="phys">Receives the pre-zeroed 4 KB-aligned physical address on hit, or 0 on miss.</param>
        /// <returns>True on magazine hit, or false when the caller must fall back to the slow allocator path.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool TryPopMagazineFrameFast(uint cpuId, out ulong phys)
        {
            FrameMagazine* mag = GetMagazineForCpu(cpuId);
            if (mag == null)
            {
                phys = 0UL;
                return false;
            }
            byte prevRank = IrqSpinLock.AcquireWithIrqsDisabled(&mag->Lock, LockRank.FrameMagazine);
            uint count = mag->Count;
            if (count > 0u)
            {
                uint newCount = count - 1u;
                ulong cached = mag->Frames[newCount];
                mag->Frames[newCount] = 0UL;
                KernelPlatform.AtomicStoreReleaseU32(&mag->Count, newCount);
                mag->Hits++;
                IrqSpinLock.ReleaseWithIrqsDisabled(&mag->Lock, prevRank);
                if (TryPhysToCompactBit(cached, out ulong cachedBit))
                {
                    SetAllocatedBitAtomic(cachedBit);
                }
                phys = cached;
                return cached != 0UL;
            }
            IrqSpinLock.ReleaseWithIrqsDisabled(&mag->Lock, prevRank);
            phys = 0UL;
            return false;
        }

        /// <summary>Gets the exact total count of free 4 KB physical frames across both the global bitmap and all per-core magazines.</summary>
        internal static ulong FreeFrameCount
        {
            [MethodImpl(MethodImplOptions.AggressiveInlining)]
            get => KernelPlatform.AtomicLoadAcquireU64((ulong*)Unsafe.AsPointer(ref BitmapFreeFrameCount)) + ReadMagazineFrameCount();
        }

        /// <summary>Gets the number of logical processors backed by per-core <see cref="FrameMagazine"/> storage.</summary>
        internal static uint MagazineCpuCount
        {
            [MethodImpl(MethodImplOptions.AggressiveInlining)]
            get => KernelPlatform.AtomicLoadAcquireU32((uint*)Unsafe.AsPointer(ref _magazineCpuCount));
        }

        /// <summary>Sums the acquire-loaded counts of pre-zeroed 4 KB frames across all active per-core magazines without global cache-line contention.</summary>
        /// <returns>Total count of 4 KB frames held in per-core magazines.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static ulong ReadMagazineFrameCount()
        {
            ulong total = 0UL;
            uint cap = MagazineCpuCount;
            for (uint c = 0u; c < cap; c++)
            {
                FrameMagazine* mag = GetMagazineForCpu(c);
                if (mag != null)
                {
                    total += KernelPlatform.AtomicLoadAcquireU32(&mag->Count);
                }
            }
            return total;
        }

        /// <summary>Returns the 64-byte-aligned pointer to the BSP (CPU 0) <see cref="FrameMagazine"/>.</summary>
        /// <returns>Pointer to CPU 0's <see cref="FrameMagazine"/>.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static FrameMagazine* GetBspMagazinePtr()
        {
            BspMagazineAlignedStorage* storage = (BspMagazineAlignedStorage*)Unsafe.AsPointer(ref _bspMagazineStorage);
            ulong addr = ((ulong)storage->Bytes + 63UL) & ~63UL;
            return (FrameMagazine*)addr;
        }

        /// <summary>Returns a pointer to the <see cref="FrameMagazine"/> belonging to <paramref name="cpuId"/>, or null if not provisioned.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <returns>Pointer to the per-core <see cref="FrameMagazine"/>, or null when <paramref name="cpuId"/> has no magazine.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static FrameMagazine* GetMagazineForCpu(uint cpuId)
        {
            if (cpuId == 0u)
            {
                return GetBspMagazinePtr();
            }
            uint cap = KernelPlatform.AtomicLoadAcquireU32((uint*)Unsafe.AsPointer(ref _magazineCpuCount));
            ulong apPhys = KernelPlatform.AtomicLoadAcquireU64((ulong*)Unsafe.AsPointer(ref _apMagazinesPhys));
            if (apPhys == 0UL || cpuId >= cap)
            {
                return null;
            }
            return ((FrameMagazine*)PhysToVirt(apPhys)) + (cpuId - 1u);
        }

        /// <summary>Permanently carves per-core <see cref="FrameMagazine"/> storage for all <paramref name="totalCpuCount"/> discovered processors.</summary>
        /// <param name="totalCpuCount">Total logical processors (1 to <see cref="CpuMask.MaxCpus"/>).</param>
        /// <returns>True when magazine storage is active for all requested processors.</returns>
        internal static bool EnsureMagazinesForCpus(uint totalCpuCount)
        {
            if (totalCpuCount <= 1u)
            {
                KernelPlatform.AtomicStoreReleaseU32((uint*)Unsafe.AsPointer(ref _magazineCpuCount), 1u);
                return true;
            }
            if (totalCpuCount > (uint)CpuMask.MaxCpus)
            {
                totalCpuCount = (uint)CpuMask.MaxCpus;
            }
            if (MagazineCpuCount >= totalCpuCount && KernelPlatform.AtomicLoadAcquireU64((ulong*)Unsafe.AsPointer(ref _apMagazinesPhys)) != 0UL)
            {
                return true;
            }
            uint apCount = totalCpuCount - 1u;
            ulong bytes = (ulong)apCount * (ulong)sizeof(FrameMagazine);
            ulong phys = CarvePermanentArenaBytes(bytes);
            if (phys == 0UL)
            {
                return false;
            }
            KernelPlatform.AtomicStoreReleaseU64((ulong*)Unsafe.AsPointer(ref _apMagazinesPhys), phys);
            KernelPlatform.AtomicStoreReleaseU32((uint*)Unsafe.AsPointer(ref _magazineCpuCount), totalCpuCount);
            return true;
        }

        /// <summary>Translates a physical address to its active virtual address through <see cref="KernelPlatform"/>.</summary>
        /// <param name="phys">The physical byte address.</param>
        /// <returns>The accessible virtual byte address.</returns>
        internal static ulong PhysToVirt(ulong phys)
        {
            return KernelPlatform.PhysToVirt(phys);
        }

        /// <summary>Returns the accessible virtual pointer to the active free-frame bitmap words.</summary>
        /// <returns>Pointer to <see cref="BitmapWordCount"/> 64-bit words, or null if uninitialized.</returns>
        internal static ulong* GetFreeBitmapWords()
        {
            return FreeBitmapPhys != 0UL ? (ulong*)PhysToVirt(FreeBitmapPhys) : null;
        }

        /// <summary>Returns the accessible virtual pointer to the active audit uniqueness bitmap words.</summary>
        /// <returns>Pointer to <see cref="BitmapWordCount"/> 64-bit words, or null if uninitialized.</returns>
        internal static ulong* GetSeenBitmapWords()
        {
            return SeenBitmapPhys != 0UL ? (ulong*)PhysToVirt(SeenBitmapPhys) : null;
        }

        /// <summary>Returns the accessible virtual pointer to the active IOMMU quarantine bitmap words.</summary>
        /// <returns>Pointer to <see cref="BitmapWordCount"/> 64-bit words, or null if uninitialized.</returns>
        internal static ulong* GetQuarantinedBitmapWords()
        {
            return QuarantinedBitmapPhys != 0UL ? (ulong*)PhysToVirt(QuarantinedBitmapPhys) : null;
        }

        /// <summary>Returns the accessible virtual pointer to the active atomic allocated-state bitmap words.</summary>
        /// <returns>Pointer to <see cref="BitmapWordCount"/> 64-bit words, or null if not bound.</returns>
        internal static uint* GetAllocatedBitmapWords()
        {
            return AllocatedBitmapPhys != 0UL ? (uint*)PhysToVirt(AllocatedBitmapPhys) : null;
        }

        /// <summary>Returns the accessible virtual pointer to the active 2 MB summary bitmap words.</summary>
        /// <returns>Pointer to <see cref="Summary2MWordCount"/> 64-bit words, or null if not bound.</returns>
        internal static ulong* GetSummary2MBitmapWords()
        {
            return Summary2MBitmapPhys != 0UL ? (ulong*)PhysToVirt(Summary2MBitmapPhys) : null;
        }

        /// <summary>Computes the required 64-bit word count for the 2 MB summary bitmap covering <paramref name="bitmapWordCount"/> 4 KB-bitmap words.</summary>
        /// <param name="bitmapWordCount">Word count of the 4 KB free bitmap (multiple of 8).</param>
        /// <returns>Number of 64-bit words in the 2 MB summary bitmap (at least 1).</returns>
        internal static int ComputeSummary2MWordCount(int bitmapWordCount)
        {
            int blocks2M = bitmapWordCount >> 3;
            int words = (blocks2M + 63) >> 6;
            return words > 0 ? words : 1;
        }

        /// <summary>Updates the 2 MB summary bit corresponding to the 8-word block containing <paramref name="wordIdx"/> while holding <see cref="AllocLock"/>.</summary>
        /// <param name="freeWords">Global 4 KB free-frame bitmap words.</param>
        /// <param name="wordIdx">Index of a mutated word in <paramref name="freeWords"/>.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void SyncSummary2MBlockLocked(ulong* freeWords, int wordIdx)
        {
            ulong* summary = GetSummary2MBitmapWords();
            if (summary == null)
            {
                return;
            }
            int blockIdx = wordIdx >> 3;
            int sWord = blockIdx >> 6;
            if (sWord < 0 || sWord >= Summary2MWordCount)
            {
                return;
            }
            int baseW = blockIdx << 3;
            if (baseW + 8 > BitmapWordCount)
            {
                return;
            }
            ulong bit = 1UL << (blockIdx & 63);
            bool allFull = (freeWords[baseW] & freeWords[baseW + 1] & freeWords[baseW + 2] & freeWords[baseW + 3] &
                            freeWords[baseW + 4] & freeWords[baseW + 5] & freeWords[baseW + 6] & freeWords[baseW + 7]) == 0xFFFF_FFFF_FFFF_FFFFUL;
            if (allFull)
            {
                summary[sWord] |= bit;
            }
            else
            {
                summary[sWord] &= ~bit;
            }
        }

        /// <summary>Clears the 2 MB summary bit corresponding to the 8-word block containing <paramref name="wordIdx"/> while holding <see cref="AllocLock"/>.</summary>
        /// <param name="wordIdx">Index of a word in the free bitmap whose bit was just cleared.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void ClearSummary2MBlockLocked(int wordIdx)
        {
            ulong* summary = GetSummary2MBitmapWords();
            if (summary == null)
            {
                return;
            }
            int blockIdx = wordIdx >> 3;
            int sWord = blockIdx >> 6;
            if (sWord >= 0 && sWord < Summary2MWordCount)
            {
                summary[sWord] &= ~(1UL << (blockIdx & 63));
            }
        }

        /// <summary>Reports whether the aligned 2 MB block containing <paramref name="phys"/> is marked completely free in the 2 MB summary bitmap.</summary>
        /// <param name="phys">2 MB-aligned physical address.</param>
        /// <returns>True when the summary bit is set for the block containing <paramref name="phys"/>.</returns>
        internal static bool IsSummary2MBlockFree(ulong phys)
        {
            if ((phys & (Page2M - 1UL)) != 0UL || _regionCount > 0u || Summary2MBitmapPhys == 0UL)
            {
                return false;
            }
            if (!TryPhysToCompactBit(phys, out ulong bitIdx))
            {
                return false;
            }
            int blockIdx = (int)(bitIdx >> 9);
            int sWord = blockIdx >> 6;
            if (sWord < 0 || sWord >= Summary2MWordCount)
            {
                return false;
            }
            ulong* summary = GetSummary2MBitmapWords();
            return (KernelPlatform.AtomicLoadAcquireU64(summary + sWord) & (1UL << (blockIdx & 63))) != 0UL;
        }

        /// <summary>Counts the number of intact 2 MB blocks currently marked free in the 2 MB summary bitmap.</summary>
        /// <returns>Exact count of set bits in <see cref="Summary2MBitmapPhys"/>.</returns>
        internal static ulong CountSummary2MFreeBlocks()
        {
            fixed (TicketSpinLock* lk = &AllocLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                ulong count = 0UL;
                ulong* summary = GetSummary2MBitmapWords();
                if (summary != null)
                {
                    for (int i = 0; i < Summary2MWordCount; i++)
                    {
                        ulong v = summary[i];
                        if (v == 0UL)
                        {
                            continue;
                        }
                        v -= (v >> 1) & 0x5555_5555_5555_5555UL;
                        v = (v & 0x3333_3333_3333_3333UL) + ((v >> 2) & 0x3333_3333_3333_3333UL);
                        v = (v + (v >> 4)) & 0x0F0F_0F0F_0F0F_0F0FUL;
                        count += (v * 0x0101_0101_0101_0101UL) >> 56;
                    }
                }
                IrqSpinLock.Release(lk, tok);
                return count;
            }
        }

        /// <summary>Returns the count of compact sorted RAM regions active (at least 1 when initialized).</summary>
        /// <returns>Active region count.</returns>
        internal static uint GetRamRegionCount()
        {
            return _regionCount > 0u ? _regionCount : 1u;
        }

        /// <summary>Binds a sorted, non-overlapping array of <see cref="PhysRamRegion"/> descriptors for sparse physical address spaces.</summary>
        /// <param name="regionsPhys">4 KB-aligned physical base address of the sorted <see cref="PhysRamRegion"/> array.</param>
        /// <param name="regionCount">Number of valid sorted entries in <paramref name="regionsPhys"/>.</param>
        internal static void BindRamRegions(ulong regionsPhys, uint regionCount)
        {
            fixed (TicketSpinLock* lk = &AllocLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                _regionsPhys = regionsPhys;
                _regionCount = regionCount;
                IrqSpinLock.Release(lk, tok);
            }
        }

        /// <summary>Maps a 4 KB-aligned physical address to its compact bitmap bit index (O(1) single-region fast path, O(log R) for sparse maps).</summary>
        /// <param name="phys">4 KB-aligned physical byte address.</param>
        /// <param name="bitIndex">Receives the compact bitmap bit index on success.</param>
        /// <returns>True when <paramref name="phys"/> lies inside a managed usable RAM region.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool TryPhysToCompactBit(ulong phys, out ulong bitIndex)
        {
            bitIndex = 0UL;
            if ((phys & (Page4K - 1UL)) != 0UL || phys < MinUsablePhys)
            {
                return false;
            }
            ulong frame = phys >> 12;
            uint count = _regionCount;
            ulong regPhys = _regionsPhys;
            if (count == 0u || regPhys == 0UL)
            {
                if (frame >= MaxManagedFrames)
                {
                    return false;
                }
                bitIndex = frame;
                return true;
            }
            PhysRamRegion* regions = (PhysRamRegion*)PhysToVirt(regPhys);
            if (count == 1u)
            {
                ulong baseF = regions[0].BaseFrame;
                if (frame < baseF || (frame - baseF) >= regions[0].FrameCount)
                {
                    return false;
                }
                bitIndex = regions[0].BitmapBaseBit + (frame - baseF);
                return bitIndex < MaxManagedFrames;
            }
            int lo = 0;
            int hi = (int)count - 1;
            while (lo <= hi)
            {
                int mid = lo + ((hi - lo) >> 1);
                ulong baseF = regions[mid].BaseFrame;
                if (frame < baseF)
                {
                    hi = mid - 1;
                }
                else if ((frame - baseF) >= regions[mid].FrameCount)
                {
                    lo = mid + 1;
                }
                else
                {
                    bitIndex = regions[mid].BitmapBaseBit + (frame - baseF);
                    return bitIndex < MaxManagedFrames;
                }
            }
            return false;
        }

        /// <summary>Converts a compact bitmap bit index back to its 4 KB-aligned physical byte address.</summary>
        /// <param name="bitIndex">Compact bitmap bit index.</param>
        /// <returns>4 KB-aligned physical address, or 0 if out of range.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static ulong CompactBitToPhys(ulong bitIndex)
        {
            uint count = _regionCount;
            ulong regPhys = _regionsPhys;
            if (count == 0u || regPhys == 0UL)
            {
                return bitIndex < MaxManagedFrames ? (bitIndex << 12) : 0UL;
            }
            PhysRamRegion* regions = (PhysRamRegion*)PhysToVirt(regPhys);
            if (count == 1u)
            {
                ulong baseB = regions[0].BitmapBaseBit;
                if (bitIndex < baseB || (bitIndex - baseB) >= regions[0].FrameCount)
                {
                    return 0UL;
                }
                return (regions[0].BaseFrame + (bitIndex - baseB)) << 12;
            }
            int lo = 0;
            int hi = (int)count - 1;
            while (lo <= hi)
            {
                int mid = lo + ((hi - lo) >> 1);
                ulong baseB = regions[mid].BitmapBaseBit;
                if (bitIndex < baseB)
                {
                    hi = mid - 1;
                }
                else if ((bitIndex - baseB) >= regions[mid].FrameCount)
                {
                    lo = mid + 1;
                }
                else
                {
                    return (regions[mid].BaseFrame + (bitIndex - baseB)) << 12;
                }
            }
            return 0UL;
        }

        /// <summary>Atomically sets <paramref name="bitIndex"/> in <see cref="AllocatedBitmapPhys"/> using a single locked OR instruction.</summary>
        /// <param name="bitIndex">Compact bitmap bit index.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void SetAllocatedBitAtomic(ulong bitIndex)
        {
            if (AllocatedBitmapPhys != 0UL)
            {
                KernelPlatform.AtomicOrU64(
                    (ulong*)PhysToVirt(AllocatedBitmapPhys) + (bitIndex >> 6),
                    1UL << (int)(bitIndex & 63UL));
            }
        }

        /// <summary>Atomically clears <paramref name="bitIndex"/> in <see cref="AllocatedBitmapPhys"/> when a frame is quarantined so <see cref="FreeFrame4K"/> rejects reuse.</summary>
        /// <param name="bitIndex">Compact bitmap bit index.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void ClearAllocatedBitForQuarantine(ulong bitIndex)
        {
            if (AllocatedBitmapPhys != 0UL)
            {
                KernelPlatform.AtomicAndU64(
                    (ulong*)PhysToVirt(AllocatedBitmapPhys) + (bitIndex >> 6),
                    ~(1UL << (int)(bitIndex & 63UL)));
            }
        }

        /// <summary>Atomically transitions <paramref name="bitIndex"/> from 1 to 0 in <see cref="AllocatedBitmapPhys"/> to reject cross-CPU double frees.</summary>
        /// <param name="bitIndex">Compact bitmap bit index.</param>
        /// <returns>True when this caller exclusively cleared the allocated bit, or false when already free or unowned.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static bool TryAtomicClearAllocatedBit(ulong bitIndex)
        {
            uint* words = GetAllocatedBitmapWords();
            if (words == null)
            {
                return true;
            }
            ulong wIdx = bitIndex >> 5;
            uint mask = 1u << (int)(bitIndex & 31UL);
            uint cur = words[wIdx];
            if ((cur & mask) == 0u)
            {
                cur = KernelPlatform.AtomicLoadAcquireU32(words + wIdx);
                if ((cur & mask) == 0u)
                {
                    return false;
                }
            }
            while (true)
            {
                uint prev = KernelPlatform.AtomicCompareExchangeU32(words + wIdx, cur & ~mask, cur);
                if (prev == cur)
                {
                    return true;
                }
                if ((prev & mask) == 0u)
                {
                    return false;
                }
                cur = prev;
            }
        }

        /// <summary>Computes the required 8-word-aligned bitmap word count for a given number of compact usable frames.</summary>
        /// <param name="totalFrames">Exact count of usable 4 KB physical frames.</param>
        /// <returns>Word count aligned up to a multiple of 8 (at least 16).</returns>
        internal static int ComputeCompactBitmapWordCount(ulong totalFrames)
        {
            ulong words = (totalFrames + 63UL) >> 6;
            words = (words + 7UL) & ~7UL;
            if (words < 16UL)
            {
                words = 16UL;
            }
            return (int)words;
        }

        /// <summary>Returns the lowest searchable bitmap word index for the active region layout.</summary>
        /// <returns>First word index eligible for allocation scans.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static int GetMinSearchWord()
        {
            return (_regionCount > 0u && _regionsPhys != 0UL) ? 0 : MinSearchWord;
        }

        /// <summary>Computes the required 8-word-aligned bitmap word count covering <paramref name="maxRamPhys"/> bytes.</summary>
        /// <param name="maxRamPhys">Highest usable RAM physical byte address.</param>
        /// <returns>Word count aligned up to a multiple of 8 and clamped to <see cref="MaxSupportedPhysBytes"/>.</returns>
        internal static int ComputeBitmapWordCount(ulong maxRamPhys)
        {
            ulong clamped = maxRamPhys;
            if (clamped < MinUsablePhys + Page2M)
            {
                clamped = MinUsablePhys + Page2M;
            }
            if (clamped > MaxSupportedPhysBytes)
            {
                clamped = MaxSupportedPhysBytes;
            }
            ulong aligned2M = (clamped + Page2M - 1UL) & ~(Page2M - 1UL);
            ulong frames = aligned2M >> 12;
            ulong words = (frames + 63UL) >> 6;
            words = (words + 7UL) & ~7UL;
            if (words < 16UL)
            {
                words = 16UL;
            }
            return (int)words;
        }

        /// <summary>Computes the boot-proportional power-of-two thread and waiter pool capacity for the active RAM size.</summary>
        /// <returns>Power-of-two thread capacity in the inclusive range 512 to 32,768.</returns>
        internal static int ComputeScaledThreadCapacity()
        {
            ulong ramMB = (TotalFrameCount + 255UL) >> 8;
            ulong target = ramMB * 4UL;
            int cap = 512;
            while (cap < 32768 && (ulong)(cap * 2) <= target)
            {
                cap *= 2;
            }
            return cap;
        }

        /// <summary>Reports whether an unprivileged non-root allocation of <paramref name="requiredFrames"/> preserves <see cref="RootEmergencyReserveFrames"/>.</summary>
        /// <param name="requiredFrames">Number of 4 KB frames requested by a non-root task.</param>
        /// <returns>True when sufficient free frames remain above the root emergency reserve.</returns>
        internal static bool HasUnprivilegedHeadroom(ulong requiredFrames)
        {
            ulong reserve = RootEmergencyReserveFrames;
            ulong bitmapFree = KernelPlatform.AtomicLoadAcquireU64((ulong*)Unsafe.AsPointer(ref BitmapFreeFrameCount));
            if (bitmapFree > reserve && (bitmapFree - reserve) >= requiredFrames)
            {
                return true;
            }
            ulong free = bitmapFree + ReadMagazineFrameCount();
            if (free <= reserve)
            {
                return false;
            }
            return (free - reserve) >= requiredFrames;
        }

        /// <summary>Clears all active per-core magazines while holding <see cref="AllocLock"/>.</summary>
        /// <param name="resetApArena">True when <see cref="BindDynamicBitmaps(ulong, ulong, ulong, int, ulong)"/> is discarding previous AP magazine storage.</param>
        private static void ClearAllMagazinesLocked(bool resetApArena)
        {
            uint cap = MagazineCpuCount;
            for (uint c = 0u; c < cap; c++)
            {
                FrameMagazine* mag = GetMagazineForCpu(c);
                if (mag == null)
                {
                    continue;
                }
                SpinLockToken mTok = IrqSpinLock.Acquire(&mag->Lock, LockRank.FrameMagazine);
                KernelPlatform.AtomicStoreReleaseU32(&mag->Count, 0u);
                mag->Hits = 0UL;
                mag->Spills = 0UL;
                mag->Drains = 0UL;
                for (int i = 0; i < MagazineCapacity; i++)
                {
                    mag->Frames[i] = 0UL;
                }
                IrqSpinLock.Release(&mag->Lock, mTok);
            }
            if (resetApArena)
            {
                KernelPlatform.AtomicStoreReleaseU64((ulong*)Unsafe.AsPointer(ref _apMagazinesPhys), 0UL);
                KernelPlatform.AtomicStoreReleaseU32((uint*)Unsafe.AsPointer(ref _magazineCpuCount), 1u);
            }
        }

        /// <summary>Returns one validated physical frame bit into <paramref name="words"/> while holding <see cref="AllocLock"/>.</summary>
        /// <param name="words">Pointer to the global free-frame bitmap words.</param>
        /// <param name="phys">4 KB-aligned physical address to return to the bitmap.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void ReturnFrameToBitmapLocked(ulong* words, ulong phys)
        {
            if (!TryPhysToCompactBit(phys, out ulong bitIdx))
            {
                return;
            }
            ulong wordIdx = bitIdx >> 6;
            ulong bit = 1UL << (int)(bitIdx & 63UL);
            if ((words[wordIdx] & bit) == 0UL)
            {
                words[wordIdx] |= bit;
                BitmapFreeFrameCount++;
                if (words[wordIdx] == 0xFFFF_FFFF_FFFF_FFFFUL)
                {
                    SyncSummary2MBlockLocked(words, (int)wordIdx);
                }
                int minWord = GetMinSearchWord();
                if ((int)wordIdx >= minWord && (int)wordIdx < _nextSearchWord)
                {
                    _nextSearchWord = (int)wordIdx;
                }
            }
        }

        /// <summary>Drains all per-core magazines back into the global free bitmap while holding <see cref="AllocLock"/> to defeat idle-core hoarding OOM.</summary>
        /// <returns>Exact number of 4 KB frames reclaimed from per-core magazines.</returns>
        internal static ulong DrainAllMagazinesToBitmapLocked()
        {
            ulong* words = GetFreeBitmapWords();
            if (words == null)
            {
                return 0UL;
            }
            ulong drained = 0UL;
            uint cap = MagazineCpuCount;
            for (uint c = 0u; c < cap; c++)
            {
                FrameMagazine* mag = GetMagazineForCpu(c);
                if (mag == null)
                {
                    continue;
                }
                SpinLockToken mTok = IrqSpinLock.Acquire(&mag->Lock, LockRank.FrameMagazine);
                uint count = mag->Count;
                if (count > 0u)
                {
                    for (uint i = 0u; i < count; i++)
                    {
                        ulong phys = mag->Frames[i];
                        mag->Frames[i] = 0UL;
                        if (phys != 0UL)
                        {
                            ReturnFrameToBitmapLocked(words, phys);
                        }
                    }
                    KernelPlatform.AtomicStoreReleaseU32(&mag->Count, 0u);
                    mag->Drains++;
                    drained += count;
                }
                IrqSpinLock.Release(&mag->Lock, mTok);
            }
            return drained;
        }

        /// <summary>Acquires <see cref="AllocLock"/> and drains every per-core magazine back into the global free bitmap.</summary>
        /// <returns>Exact number of 4 KB frames reclaimed across all cores.</returns>
        internal static ulong DrainAllMagazinesToBitmap()
        {
            fixed (TicketSpinLock* lk = &AllocLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                ulong drained = DrainAllMagazinesToBitmapLocked();
                IrqSpinLock.Release(lk, tok);
                return drained;
            }
        }

        /// <summary>Binds boot-proportional physical backing pages for the free, seen, and quarantined bitmaps and clears all entries.</summary>
        /// <param name="freePhys">4 KB-aligned physical address of the free-frame bitmap.</param>
        /// <param name="seenPhys">4 KB-aligned physical address of the audit seen-frame bitmap.</param>
        /// <param name="quarantinedPhys">4 KB-aligned physical address of the IOMMU quarantine bitmap.</param>
        /// <param name="wordCount">Number of 64-bit words per bitmap (multiple of 8).</param>
        /// <param name="initialMaxPhysicalAddress">Initial upper bound for <see cref="MaxPhysicalAddress"/>.</param>
        internal static void BindDynamicBitmaps(
            ulong freePhys,
            ulong seenPhys,
            ulong quarantinedPhys,
            int wordCount,
            ulong initialMaxPhysicalAddress)
        {
            BindDynamicBitmaps(freePhys, seenPhys, quarantinedPhys, 0UL, wordCount, initialMaxPhysicalAddress);
        }

        /// <summary>Binds boot-proportional physical backing pages for the free, seen, quarantined, and atomic allocated-state bitmaps and clears all entries.</summary>
        /// <param name="freePhys">4 KB-aligned physical address of the free-frame bitmap.</param>
        /// <param name="seenPhys">4 KB-aligned physical address of the audit seen-frame bitmap.</param>
        /// <param name="quarantinedPhys">4 KB-aligned physical address of the IOMMU quarantine bitmap.</param>
        /// <param name="allocatedPhys">4 KB-aligned physical address of the atomic allocated-state bitmap, or 0 if unbound.</param>
        /// <param name="wordCount">Number of 64-bit words per bitmap (multiple of 8).</param>
        /// <param name="initialMaxPhysicalAddress">Initial upper bound for <see cref="MaxPhysicalAddress"/>.</param>
        internal static void BindDynamicBitmaps(
            ulong freePhys,
            ulong seenPhys,
            ulong quarantinedPhys,
            ulong allocatedPhys,
            int wordCount,
            ulong initialMaxPhysicalAddress)
        {
            BindDynamicBitmaps(freePhys, seenPhys, quarantinedPhys, allocatedPhys, 0UL, wordCount, initialMaxPhysicalAddress);
        }

        /// <summary>Binds boot-proportional physical backing pages for the free, seen, quarantined, allocated, and 2 MB summary bitmaps and clears all entries.</summary>
        /// <param name="freePhys">4 KB-aligned physical address of the free-frame bitmap.</param>
        /// <param name="seenPhys">4 KB-aligned physical address of the audit seen-frame bitmap.</param>
        /// <param name="quarantinedPhys">4 KB-aligned physical address of the IOMMU quarantine bitmap.</param>
        /// <param name="allocatedPhys">4 KB-aligned physical address of the atomic allocated-state bitmap, or 0 if unbound.</param>
        /// <param name="summary2MPhys">4 KB-aligned physical address of the 2 MB summary bitmap, or 0 if unbound.</param>
        /// <param name="wordCount">Number of 64-bit words per bitmap (multiple of 8).</param>
        /// <param name="initialMaxPhysicalAddress">Initial upper bound for <see cref="MaxPhysicalAddress"/>.</param>
        internal static void BindDynamicBitmaps(
            ulong freePhys,
            ulong seenPhys,
            ulong quarantinedPhys,
            ulong allocatedPhys,
            ulong summary2MPhys,
            int wordCount,
            ulong initialMaxPhysicalAddress)
        {
            fixed (TicketSpinLock* lk = &AllocLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                ClearAllMagazinesLocked(resetApArena: true);
                FreeBitmapPhys = freePhys;
                SeenBitmapPhys = seenPhys;
                QuarantinedBitmapPhys = quarantinedPhys;
                AllocatedBitmapPhys = allocatedPhys;
                Summary2MBitmapPhys = summary2MPhys;
                Summary2MWordCount = summary2MPhys != 0UL ? ComputeSummary2MWordCount(wordCount) : 0;
                _regionsPhys = 0UL;
                _regionCount = 0u;
                BitmapWordCount = wordCount;
                MaxManagedFrames = (ulong)(uint)wordCount * 64UL;
                BitmapFreeFrameCount = 0;
                TotalFrameCount = 0;
                RootEmergencyReserveFrames = 0;
                MaxPhysicalAddress = initialMaxPhysicalAddress;
                _nextSearchWord = MinSearchWord;
                _nextSearchWord2M = MinSearchWord;
                KernelPlatform.AtomicStoreReleaseU32((uint*)Unsafe.AsPointer(ref _inFlightDeferredFrees), 0u);
                InitEpoch++;

                ulong* freeWords = (ulong*)PhysToVirt(freePhys);
                ulong* seenWords = (ulong*)PhysToVirt(seenPhys);
                ulong* qWords = (ulong*)PhysToVirt(quarantinedPhys);
                ulong* allocWords = allocatedPhys != 0UL ? (ulong*)PhysToVirt(allocatedPhys) : null;
                for (int i = 0; i < wordCount; i++)
                {
                    freeWords[i] = 0;
                    seenWords[i] = 0;
                    qWords[i] = 0;
                    if (allocWords != null)
                    {
                        allocWords[i] = 0;
                    }
                }
                if (summary2MPhys != 0UL)
                {
                    ulong* sWords = (ulong*)PhysToVirt(summary2MPhys);
                    for (int i = 0; i < Summary2MWordCount; i++)
                    {
                        sWords[i] = 0UL;
                    }
                }
                IrqSpinLock.Release(lk, tok);
            }
        }

        /// <summary>Computes and locks in <see cref="RootEmergencyReserveFrames"/> proportionally to <see cref="TotalFrameCount"/>.</summary>
        internal static void FinalizeEmergencyReserve()
        {
            ulong total = TotalFrameCount;
            ulong reserve = total >> 6;
            ulong floor = total >= 16384UL ? 256UL : (total >> 4);
            if (reserve < floor)
            {
                reserve = floor;
            }
            if (reserve > 2048UL)
            {
                reserve = 2048UL;
            }
            RootEmergencyReserveFrames = reserve;
        }

        /// <summary>Clears the active free bitmap, drains magazine metadata, and resets frame accounting counters and roving search cursors.</summary>
        /// <param name="initialMaxPhysicalAddress">Initial upper bound for <see cref="MaxPhysicalAddress"/>.</param>
        internal static void ResetEmpty(ulong initialMaxPhysicalAddress)
        {
            fixed (TicketSpinLock* lk = &AllocLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                ClearAllMagazinesLocked(resetApArena: false);
                BitmapFreeFrameCount = 0;
                TotalFrameCount = 0;
                RootEmergencyReserveFrames = 0;
                MaxPhysicalAddress = initialMaxPhysicalAddress;
                _nextSearchWord = MinSearchWord;
                _nextSearchWord2M = MinSearchWord;
                ulong* words = GetFreeBitmapWords();
                if (words != null)
                {
                    for (int i = 0; i < BitmapWordCount; i++)
                    {
                        words[i] = 0;
                    }
                }
                ulong* summary = GetSummary2MBitmapWords();
                if (summary != null)
                {
                    for (int i = 0; i < Summary2MWordCount; i++)
                    {
                        summary[i] = 0UL;
                    }
                }
                IrqSpinLock.Release(lk, tok);
            }
        }

        /// <summary>Initializes the allocator and its dynamic bitmaps directly from a contiguous physical range for deterministic testing.</summary>
        /// <param name="startPhys">Inclusive start physical address.</param>
        /// <param name="endPhys">Exclusive end physical address.</param>
        internal static void InitializeFromRange(ulong startPhys, ulong endPhys)
        {
            ulong usableStart = startPhys < MinUsablePhys ? MinUsablePhys : ((startPhys + Page4K - 1UL) & ~(Page4K - 1UL));
            ulong usableEnd = endPhys & ~(Page4K - 1UL);
            int wordCount = ComputeBitmapWordCount(endPhys);
            ulong bytesPerBitmap = ((((ulong)(uint)wordCount * 8UL) + Page4K - 1UL) & ~(Page4K - 1UL));
            int summaryWords = ComputeSummary2MWordCount(wordCount);
            ulong summaryBytes = ((((ulong)(uint)summaryWords * 8UL) + Page4K - 1UL) & ~(Page4K - 1UL));
            ulong totalBitmapBytes = (bytesPerBitmap * 4UL) + summaryBytes;

            ulong freePhys = (usableEnd > usableStart + totalBitmapBytes) ? (usableEnd - totalBitmapBytes) : usableStart;
            ulong seenPhys = freePhys + bytesPerBitmap;
            ulong qPhys = seenPhys + bytesPerBitmap;
            ulong allocPhys = qPhys + bytesPerBitmap;
            ulong summaryPhys = allocPhys + bytesPerBitmap;

            BindDynamicBitmaps(freePhys, seenPhys, qPhys, allocPhys, summaryPhys, wordCount, endPhys);
            if (freePhys > usableStart)
            {
                MarkRangeFree(usableStart, freePhys);
            }
            if (BitmapFreeFrameCount >= 256UL)
            {
                EnsureMagazinesForCpus(KernelPlatform.GetOnlineCpuCount());
            }
            FinalizeEmergencyReserve();
        }

        /// <summary>Marks a physical byte range as usable and free, updating both free and total frame counts.</summary>
        /// <param name="startPhys">Inclusive start physical address.</param>
        /// <param name="endPhys">Exclusive end physical address.</param>
        internal static void MarkRangeFree(ulong startPhys, ulong endPhys)
        {
            ulong alignedStart = (startPhys + Page4K - 1UL) & ~(Page4K - 1UL);
            ulong alignedEnd = endPhys & ~(Page4K - 1UL);
            if (alignedStart < MinUsablePhys)
            {
                alignedStart = MinUsablePhys;
            }
            if (alignedStart >= alignedEnd)
            {
                return;
            }
            fixed (TicketSpinLock* lk = &AllocLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                ulong* words = GetFreeBitmapWords();
                if (words != null)
                {
                    if (_regionCount > 0u && _regionsPhys != 0UL)
                    {
                        ulong startF = alignedStart >> 12;
                        ulong endF = alignedEnd >> 12;
                        PhysRamRegion* regions = (PhysRamRegion*)PhysToVirt(_regionsPhys);
                        for (uint r = 0u; r < _regionCount; r++)
                        {
                            ulong rStart = regions[r].BaseFrame;
                            ulong rEnd = rStart + regions[r].FrameCount;
                            if (rEnd <= startF)
                            {
                                continue;
                            }
                            if (rStart >= endF)
                            {
                                break;
                            }
                            ulong lo = startF > rStart ? startF : rStart;
                            ulong hi = endF < rEnd ? endF : rEnd;
                            int lastBlock = -1;
                            for (ulong f = lo; f < hi; f++)
                            {
                                ulong bitIdx = regions[r].BitmapBaseBit + (f - rStart);
                                ulong wordIdx = bitIdx >> 6;
                                ulong bit = 1UL << (int)(bitIdx & 63UL);
                                if ((words[wordIdx] & bit) == 0UL)
                                {
                                    words[wordIdx] |= bit;
                                    BitmapFreeFrameCount++;
                                    TotalFrameCount++;
                                    int blk = (int)(wordIdx >> 3);
                                    if (blk != lastBlock)
                                    {
                                        if (lastBlock >= 0)
                                        {
                                            SyncSummary2MBlockLocked(words, lastBlock << 3);
                                        }
                                        lastBlock = blk;
                                    }
                                }
                            }
                            if (lastBlock >= 0)
                            {
                                SyncSummary2MBlockLocked(words, lastBlock << 3);
                            }
                        }
                    }
                    else
                    {
                        ulong startFrame = alignedStart >> 12;
                        ulong endFrame = alignedEnd >> 12;
                        if (endFrame > MaxManagedFrames)
                        {
                            endFrame = MaxManagedFrames;
                        }
                        int lastBlock = -1;
                        for (ulong f = startFrame; f < endFrame; f++)
                        {
                            ulong wordIdx = f >> 6;
                            ulong bit = 1UL << (int)(f & 63UL);
                            if ((words[wordIdx] & bit) == 0UL)
                            {
                                words[wordIdx] |= bit;
                                BitmapFreeFrameCount++;
                                TotalFrameCount++;
                                int blk = (int)(wordIdx >> 3);
                                if (blk != lastBlock)
                                {
                                    if (lastBlock >= 0)
                                    {
                                        SyncSummary2MBlockLocked(words, lastBlock << 3);
                                    }
                                    lastBlock = blk;
                                }
                            }
                        }
                        if (lastBlock >= 0)
                        {
                            SyncSummary2MBlockLocked(words, lastBlock << 3);
                        }
                    }
                }
                IrqSpinLock.Release(lk, tok);
            }
        }

        /// <summary>Marks a physical byte range as permanently reserved, draining magazines if needed and removing any previously free bits.</summary>
        /// <param name="startPhys">Inclusive start physical address.</param>
        /// <param name="endPhys">Exclusive end physical address.</param>
        internal static void MarkRangeReserved(ulong startPhys, ulong endPhys)
        {
            ulong startFrame = startPhys >> 12;
            ulong endFrame = (endPhys + Page4K - 1UL) >> 12;
            if (startFrame >= endFrame)
            {
                return;
            }
            fixed (TicketSpinLock* lk = &AllocLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                if (ReadMagazineFrameCount() > 0UL)
                {
                    DrainAllMagazinesToBitmapLocked();
                }
                ulong* words = GetFreeBitmapWords();
                if (words != null)
                {
                    if (_regionCount > 0u && _regionsPhys != 0UL)
                    {
                        PhysRamRegion* regions = (PhysRamRegion*)PhysToVirt(_regionsPhys);
                        for (uint r = 0u; r < _regionCount; r++)
                        {
                            ulong rStart = regions[r].BaseFrame;
                            ulong rEnd = rStart + regions[r].FrameCount;
                            if (rEnd <= startFrame)
                            {
                                continue;
                            }
                            if (rStart >= endFrame)
                            {
                                break;
                            }
                            ulong lo = startFrame > rStart ? startFrame : rStart;
                            ulong hi = endFrame < rEnd ? endFrame : rEnd;
                            for (ulong f = lo; f < hi; f++)
                            {
                                ulong bitIdx = regions[r].BitmapBaseBit + (f - rStart);
                                ulong wordIdx = bitIdx >> 6;
                                ulong bit = 1UL << (int)(bitIdx & 63UL);
                                if ((words[wordIdx] & bit) != 0UL)
                                {
                                    words[wordIdx] &= ~bit;
                                    BitmapFreeFrameCount--;
                                    TotalFrameCount--;
                                    ClearSummary2MBlockLocked((int)wordIdx);
                                }
                            }
                        }
                    }
                    else
                    {
                        if (endFrame > MaxManagedFrames)
                        {
                            endFrame = MaxManagedFrames;
                        }
                        for (ulong f = startFrame; f < endFrame; f++)
                        {
                            ulong wordIdx = f >> 6;
                            ulong bit = 1UL << (int)(f & 63UL);
                            if ((words[wordIdx] & bit) != 0UL)
                            {
                                words[wordIdx] &= ~bit;
                                BitmapFreeFrameCount--;
                                TotalFrameCount--;
                                ClearSummary2MBlockLocked((int)wordIdx);
                            }
                        }
                    }
                }
                IrqSpinLock.Release(lk, tok);
            }
        }

        /// <summary>Permanently carves a contiguous zeroed kernel arena of at least <paramref name="byteSize"/> bytes within a single RAM region, removing its frames from both free and total counts.</summary>
        /// <param name="byteSize">Minimum byte size required for the permanent kernel table arena.</param>
        /// <returns>4 KB-aligned physical base address of the carved arena, or 0 if unavailable.</returns>
        internal static ulong CarvePermanentArenaBytes(ulong byteSize)
        {
            ulong frameCount = (byteSize + Page4K - 1UL) >> 12;
            if (frameCount == 0UL)
            {
                frameCount = 1UL;
            }

            ulong phys = 0UL;
            fixed (TicketSpinLock* lk = &AllocLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                ulong* words = GetFreeBitmapWords();
                int minWord = GetMinSearchWord();
                if (words != null && BitmapWordCount > minWord)
                {
                    for (int attempt = 0; attempt < 2 && phys == 0UL; attempt++)
                    {
                        if (_regionCount > 0u && _regionsPhys != 0UL)
                        {
                            PhysRamRegion* regions = (PhysRamRegion*)PhysToVirt(_regionsPhys);
                            for (int r = (int)_regionCount - 1; r >= 0 && phys == 0UL; r--)
                            {
                                if (regions[r].FrameCount < frameCount)
                                {
                                    continue;
                                }
                                ulong rBaseBit = regions[r].BitmapBaseBit;
                                ulong rEndBit = rBaseBit + regions[r].FrameCount;
                                ulong runLen = 0UL;
                                for (ulong b = rEndBit; b > rBaseBit; b--)
                                {
                                    ulong bitIdx = b - 1UL;
                                    if ((words[bitIdx >> 6] & (1UL << (int)(bitIdx & 63UL))) != 0UL)
                                    {
                                        runLen++;
                                        if (runLen == frameCount)
                                        {
                                            for (ulong i = 0UL; i < frameCount; i++)
                                            {
                                                ulong cf = bitIdx + i;
                                                words[cf >> 6] &= ~(1UL << (int)(cf & 63UL));
                                                ClearSummary2MBlockLocked((int)(cf >> 6));
                                            }
                                            BitmapFreeFrameCount -= frameCount;
                                            TotalFrameCount -= frameCount;
                                            phys = (regions[r].BaseFrame + (bitIdx - rBaseBit)) << 12;
                                            break;
                                        }
                                    }
                                    else
                                    {
                                        runLen = 0UL;
                                    }
                                }
                            }
                        }
                        else
                        {
                            ulong runLen = 0UL;
                            ulong foundFrame = 0UL;
                            bool found = false;

                            for (int w = BitmapWordCount - 1; w >= MinSearchWord && !found; w--)
                            {
                                ulong word = words[w];
                                if (word == 0UL)
                                {
                                    runLen = 0UL;
                                    continue;
                                }
                                if (word == 0xFFFF_FFFF_FFFF_FFFFUL)
                                {
                                    runLen += 64UL;
                                    if (runLen >= frameCount)
                                    {
                                        foundFrame = ((ulong)(uint)w << 6) + (runLen - frameCount);
                                        found = true;
                                        break;
                                    }
                                    continue;
                                }
                                for (int b = 63; b >= 0; b--)
                                {
                                    if (((word >> b) & 1UL) != 0UL)
                                    {
                                        runLen++;
                                        if (runLen == frameCount)
                                        {
                                            foundFrame = ((ulong)(uint)w << 6) | (ulong)(uint)b;
                                            found = true;
                                            break;
                                        }
                                    }
                                    else
                                    {
                                        runLen = 0UL;
                                    }
                                }
                            }

                            if (found)
                            {
                                for (ulong i = 0; i < frameCount; i++)
                                {
                                    ulong f = foundFrame + i;
                                    words[f >> 6] &= ~(1UL << (int)(f & 63UL));
                                    ClearSummary2MBlockLocked((int)(f >> 6));
                                }
                                BitmapFreeFrameCount -= frameCount;
                                TotalFrameCount -= frameCount;
                                phys = foundFrame << 12;
                            }
                        }

                        if (phys == 0UL && attempt == 0 && ReadMagazineFrameCount() > 0UL)
                        {
                            DrainAllMagazinesToBitmapLocked();
                        }
                        else
                        {
                            break;
                        }
                    }
                }
                IrqSpinLock.Release(lk, tok);
            }

            if (phys != 0UL)
            {
                ulong baseVirt = PhysToVirt(phys);
                for (ulong i = 0; i < frameCount; i++)
                {
                    KernelPlatform.ZeroPage4K(baseVirt + (i * Page4K));
                }
            }
            return phys;
        }

        /// <summary>Computes the exact population count of all free bits in the global bitmap while holding <see cref="AllocLock"/>.</summary>
        /// <returns>The total number of free 4 KB frames represented in the bitmap.</returns>
        internal static ulong CountBitmapFreeFramesLocked()
        {
            ulong total = 0;
            ulong* words = GetFreeBitmapWords();
            if (words == null || BitmapWordCount <= 0)
            {
                return 0;
            }
            int limitWords = BitmapWordCount;
            for (int i = 0; i < limitWords; i++)
            {
                ulong v = words[i];
                if (v == 0)
                {
                    continue;
                }
                v -= (v >> 1) & 0x5555_5555_5555_5555UL;
                v = (v & 0x3333_3333_3333_3333UL) + ((v >> 2) & 0x3333_3333_3333_3333UL);
                v = (v + (v >> 4)) & 0x0F0F_0F0F_0F0F_0F0FUL;
                total += (v * 0x0101_0101_0101_0101UL) >> 56;
            }
            return total;
        }

        /// <summary>Audits the 2 MB summary bitmap against the global 4 KB free bitmap while holding <see cref="AllocLock"/>.</summary>
        /// <param name="freeWords">Global 4 KB free-frame bitmap words.</param>
        /// <param name="violations">Integrity violation counter incremented on any mismatch.</param>
        private static void AuditSummary2MBitmapLocked(ulong* freeWords, ref ulong violations)
        {
            ulong* summary = GetSummary2MBitmapWords();
            if (summary == null || BitmapWordCount <= 0)
            {
                return;
            }
            int blockCount = BitmapWordCount >> 3;
            for (int b = 0; b < blockCount; b++)
            {
                int baseW = b << 3;
                bool allFull = (freeWords[baseW] & freeWords[baseW + 1] & freeWords[baseW + 2] & freeWords[baseW + 3] &
                                freeWords[baseW + 4] & freeWords[baseW + 5] & freeWords[baseW + 6] & freeWords[baseW + 7]) == 0xFFFF_FFFF_FFFF_FFFFUL;
                bool bitSet = (summary[b >> 6] & (1UL << (b & 63))) != 0UL;
                if (allFull != bitSet)
                {
                    violations++;
                }
            }
        }

        /// <summary>Audits the global bitmap and every per-core magazine in place while holding <see cref="AllocLock"/>, verifying alignment, bounds, zeroing, bitmap disjointness, and uniqueness.</summary>
        /// <param name="seenWords">Cleared uniqueness audit bitmap words updated with every magazine frame.</param>
        /// <param name="freeWords">Global free-frame bitmap words.</param>
        /// <param name="usedWords">Active word count of <paramref name="seenWords"/> and <paramref name="freeWords"/>.</param>
        /// <param name="violations">Integrity violation counter incremented on any mismatch, overlap, or non-zero magazine page.</param>
        /// <returns>Exact total count of free 4 KB frames across both the global bitmap and all per-core magazines.</returns>
        internal static ulong AuditAndCountFreeFramesLocked(
            ulong* seenWords,
            ulong* freeWords,
            int usedWords,
            ref ulong violations)
        {
            ulong bitmapPop = CountBitmapFreeFramesLocked();
            if (bitmapPop != BitmapFreeFrameCount)
            {
                violations++;
            }
            AuditSummary2MBitmapLocked(freeWords, ref violations);

            ulong walkedMagFrames = 0UL;
            uint cap = MagazineCpuCount;
            for (uint c = 0u; c < cap; c++)
            {
                FrameMagazine* mag = GetMagazineForCpu(c);
                if (mag == null)
                {
                    continue;
                }
                SpinLockToken mTok = IrqSpinLock.Acquire(&mag->Lock, LockRank.FrameMagazine);
                uint count = mag->Count;
                if (count > (uint)MagazineCapacity)
                {
                    violations++;
                    count = (uint)MagazineCapacity;
                }
                for (uint i = 0u; i < count; i++)
                {
                    ulong phys = mag->Frames[i];
                    if (phys == 0UL || (phys & (Page4K - 1UL)) != 0UL)
                    {
                        violations++;
                        continue;
                    }
                    if (!TryPhysToCompactBit(phys, out ulong bitIdx))
                    {
                        violations++;
                        continue;
                    }
                    int wordIdx = (int)(bitIdx >> 6);
                    if (wordIdx >= usedWords)
                    {
                        violations++;
                        continue;
                    }
                    ulong bit = 1UL << (int)(bitIdx & 63UL);
                    if ((freeWords[wordIdx] & bit) != 0UL || (seenWords[wordIdx] & bit) != 0UL)
                    {
                        violations++;
                        continue;
                    }
                    uint* allocWords = GetAllocatedBitmapWords();
                    if (allocWords != null && (KernelPlatform.AtomicLoadAcquireU32(allocWords + (bitIdx >> 5)) & (1u << (int)(bitIdx & 31UL))) != 0u)
                    {
                        violations++;
                        continue;
                    }
                    seenWords[wordIdx] |= bit;

                    ulong* pagePtr = (ulong*)PhysToVirt(phys);
                    for (int q = 0; q < 512; q++)
                    {
                        if (pagePtr[q] != 0UL)
                        {
                            violations++;
                            break;
                        }
                    }
                    walkedMagFrames++;
                }
                IrqSpinLock.Release(&mag->Lock, mTok);
            }

            if (walkedMagFrames != ReadMagazineFrameCount())
            {
                violations++;
            }
            return bitmapPop + walkedMagFrames;
        }

        /// <summary>Acquires <see cref="AllocLock"/> and returns the exact population count of all free bits in the global bitmap.</summary>
        /// <returns>The total number of free 4 KB frames represented in the bitmap.</returns>
        internal static ulong CountBitmapFreeFrames()
        {
            fixed (TicketSpinLock* lk = &AllocLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                ulong total = CountBitmapFreeFramesLocked();
                IrqSpinLock.Release(lk, tok);
                return total;
            }
        }

        /// <summary>Scans the global free bitmap using the roving cursor, preferring partially used 2 MB blocks to preserve intact huge blocks while holding <see cref="AllocLock"/>.</summary>
        /// <param name="words">Pointer to the global free-frame bitmap words.</param>
        /// <returns>4 KB-aligned physical address, or 0 if the bitmap has no free frames.</returns>
        private static ulong TryAllocBitmapFrame4KLocked(ulong* words)
        {
            int minWord = GetMinSearchWord();
            int searchableWords = BitmapWordCount - minWord;
            if (words == null || searchableWords <= 0)
            {
                return 0UL;
            }
            int start = _nextSearchWord;
            if (start < minWord || start >= BitmapWordCount)
            {
                start = minWord;
            }
            ulong* summary = GetSummary2MBitmapWords();
            if (summary != null)
            {
                int w = start;
                int scanned = 0;
                while (scanned < searchableWords)
                {
                    if ((w & 7) == 0 && (w + 8) <= BitmapWordCount)
                    {
                        int blk = w >> 3;
                        if ((summary[blk >> 6] & (1UL << (blk & 63))) != 0UL)
                        {
                            w += 8;
                            scanned += 8;
                            if (w >= BitmapWordCount)
                            {
                                w = minWord;
                            }
                            continue;
                        }
                    }
                    ulong word = words[w];
                    if (word != 0UL)
                    {
                        int b = KernelPlatform.TrailingZeroCount64(word);
                        ulong bit = 1UL << b;
                        words[w] = word & ~bit;
                        BitmapFreeFrameCount--;
                        _nextSearchWord = w;
                        ulong bitIdx = ((ulong)(uint)w << 6) | (ulong)(uint)b;
                        SetAllocatedBitAtomic(bitIdx);
                        return CompactBitToPhys(bitIdx);
                    }
                    w++;
                    scanned++;
                    if (w >= BitmapWordCount)
                    {
                        w = minWord;
                    }
                }
            }

            for (int offset = 0; offset < searchableWords; offset++)
            {
                int w = start + offset;
                if (w >= BitmapWordCount)
                {
                    w -= searchableWords;
                }
                ulong word = words[w];
                if (word == 0UL)
                {
                    continue;
                }
                int b = KernelPlatform.TrailingZeroCount64(word);
                ulong bit = 1UL << b;
                words[w] = word & ~bit;
                BitmapFreeFrameCount--;
                ClearSummary2MBlockLocked(w);
                _nextSearchWord = w;
                ulong bitIdx = ((ulong)(uint)w << 6) | (ulong)(uint)b;
                SetAllocatedBitAtomic(bitIdx);
                return CompactBitToPhys(bitIdx);
            }
            return 0UL;
        }

        /// <summary>Zero-fills a single 4 KB physical frame using the Ring-0 zero-FP/SIMD platform helper.</summary>
        /// <param name="phys">4 KB-aligned physical address to zero.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void ZeroFrame4K(ulong phys)
        {
            if (phys != 0UL)
            {
                KernelPlatform.ZeroPage4K(PhysToVirt(phys));
            }
        }

        /// <summary>Zero-fills a contiguous 2 MB physical block (512 pages) using the Ring-0 zero-FP/SIMD platform helper.</summary>
        /// <param name="phys">2 MB-aligned physical address to zero.</param>
        internal static void ZeroFrame2M(ulong phys)
        {
            if (phys == 0UL)
            {
                return;
            }
            ulong baseVirt = PhysToVirt(phys);
            for (uint p = 0u; p < 512u; p++)
            {
                KernelPlatform.ZeroPage4K(baseVirt + ((ulong)p * Page4K));
            }
        }

        /// <summary>Allocates a 4 KB physical frame from the local per-core magazine or global bitmap without zeroing newly allocated bitmap frames.</summary>
        /// <param name="alreadyZeroed">Receives true when popped from a pre-zeroed per-core magazine, or false when freshly claimed from the bitmap.</param>
        /// <returns>The 4 KB-aligned physical address, or 0 if out of memory.</returns>
        internal static ulong AllocRawFrame4K(out bool alreadyZeroed)
        {
            alreadyZeroed = false;
            FrameMagazine* mag = GetMagazineForCpu(KernelPlatform.GetCurrentCpuId());
            if (mag != null)
            {
                SpinLockToken mTok = IrqSpinLock.Acquire(&mag->Lock, LockRank.FrameMagazine);
                uint count = mag->Count;
                if (count > 0u)
                {
                    uint newCount = count - 1u;
                    ulong cached = mag->Frames[newCount];
                    mag->Frames[newCount] = 0UL;
                    KernelPlatform.AtomicStoreReleaseU32(&mag->Count, newCount);
                    mag->Hits++;
                    IrqSpinLock.Release(&mag->Lock, mTok);
                    if (TryPhysToCompactBit(cached, out ulong cachedBit))
                    {
                        SetAllocatedBitAtomic(cachedBit);
                    }
                    alreadyZeroed = true;
                    return cached;
                }
                IrqSpinLock.Release(&mag->Lock, mTok);
            }

            ulong phys = 0UL;
            for (int deferredRetry = 0; deferredRetry < 2; deferredRetry++)
            {
                fixed (TicketSpinLock* lk = &AllocLock)
                {
                    SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                    ulong* words = GetFreeBitmapWords();
                    phys = TryAllocBitmapFrame4KLocked(words);
                    if (phys == 0UL && ReadMagazineFrameCount() > 0UL)
                    {
                        DrainAllMagazinesToBitmapLocked();
                        phys = TryAllocBitmapFrame4KLocked(words);
                    }
                    IrqSpinLock.Release(lk, tok);
                }
                if (phys != 0UL || deferredRetry != 0 || !HasInFlightDeferredFrees())
                {
                    break;
                }
                WaitInFlightDeferredFrees();
            }

            return phys;
        }

        /// <summary>Allocates a pre-zeroed 4 KB physical frame from the local per-core magazine, refilling from the global bitmap or draining remote magazines on miss.</summary>
        /// <returns>The 4 KB-aligned physical address, or 0 if out of memory.</returns>
        internal static ulong AllocZeroFrame4K()
        {
            ulong phys = AllocRawFrame4K(out bool alreadyZeroed);
            if (phys != 0UL && !alreadyZeroed)
            {
                ZeroFrame4K(phys);
            }
            return phys;
        }

        /// <summary>Allocates and zero-fills a physically contiguous run of 1 to 64 4 KB frames across any bitmap word boundary, draining remote magazines on OOM.</summary>
        /// <param name="frameCount">Number of contiguous 4 KB frames requested (1 to 64).</param>
        /// <returns>Base physical address of the contiguous run, or 0 if unavailable.</returns>
        internal static ulong AllocZeroContiguous4K(uint frameCount)
        {
            if (frameCount == 0 || frameCount > 64u)
            {
                return 0;
            }
            if (frameCount == 1u)
            {
                return AllocZeroFrame4K();
            }

            ulong phys = 0;

            for (int deferredRetry = 0; deferredRetry < 2; deferredRetry++)
            {
                fixed (TicketSpinLock* lk = &AllocLock)
                {
                    SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                    ulong* words = GetFreeBitmapWords();
                    int minWord = GetMinSearchWord();
                    if (words != null && BitmapWordCount > minWord)
                    {
                        for (int attempt = 0; attempt < 2 && phys == 0UL; attempt++)
                        {
                            if (_regionCount > 0u && _regionsPhys != 0UL)
                            {
                                PhysRamRegion* regions = (PhysRamRegion*)PhysToVirt(_regionsPhys);
                                for (uint r = 0u; r < _regionCount && phys == 0UL; r++)
                                {
                                    if (regions[r].FrameCount < frameCount)
                                    {
                                        continue;
                                    }
                                    ulong rBase = regions[r].BitmapBaseBit;
                                    ulong rEnd = rBase + regions[r].FrameCount;
                                    ulong runStart = 0UL;
                                    uint runLen = 0u;
                                    for (ulong bitIdx = rBase; bitIdx < rEnd; bitIdx++)
                                    {
                                        if ((words[bitIdx >> 6] & (1UL << (int)(bitIdx & 63UL))) != 0UL)
                                        {
                                            if (runLen == 0u)
                                            {
                                                runStart = bitIdx;
                                            }
                                            runLen++;
                                            if (runLen == frameCount)
                                            {
                                                for (uint i = 0u; i < frameCount; i++)
                                                {
                                                    ulong f = runStart + i;
                                                    words[f >> 6] &= ~(1UL << (int)(f & 63UL));
                                                    ClearSummary2MBlockLocked((int)(f >> 6));
                                                    SetAllocatedBitAtomic(f);
                                                }
                                                BitmapFreeFrameCount -= frameCount;
                                                phys = (regions[r].BaseFrame + (runStart - rBase)) << 12;
                                                break;
                                            }
                                        }
                                        else
                                        {
                                            runLen = 0u;
                                        }
                                    }
                                }
                            }
                            else
                            {
                                int startWord = _nextSearchWord;
                                if (startWord < MinSearchWord || startWord >= BitmapWordCount)
                                {
                                    startWord = MinSearchWord;
                                }

                                ulong foundFrame = 0;
                                bool found = false;

                                for (int pass = 0; pass < 2 && !found; pass++)
                                {
                                    int beginW = pass == 0 ? startWord : MinSearchWord;
                                    int endW = pass == 0 ? BitmapWordCount : (startWord < (BitmapWordCount - 1) ? startWord + 1 : BitmapWordCount);
                                    ulong runStart = 0;
                                    uint runLen = 0;

                                    for (int w = beginW; w < endW; w++)
                                    {
                                        ulong word = words[w];
                                        if (word == 0)
                                        {
                                            runLen = 0;
                                            continue;
                                        }
                                        if (word == 0xFFFF_FFFF_FFFF_FFFFUL)
                                        {
                                            if (runLen == 0)
                                            {
                                                runStart = (ulong)(uint)w << 6;
                                            }
                                            runLen += 64u;
                                            if (runLen >= frameCount)
                                            {
                                                foundFrame = runStart;
                                                found = true;
                                                break;
                                            }
                                            continue;
                                        }
                                        for (int b = 0; b < 64; b++)
                                        {
                                            if (((word >> b) & 1UL) != 0)
                                            {
                                                if (runLen == 0)
                                                {
                                                    runStart = ((ulong)(uint)w << 6) | (ulong)(uint)b;
                                                }
                                                runLen++;
                                                if (runLen == frameCount)
                                                {
                                                    foundFrame = runStart;
                                                    found = true;
                                                    break;
                                                }
                                            }
                                            else
                                            {
                                                runLen = 0;
                                            }
                                        }
                                        if (found)
                                        {
                                            break;
                                        }
                                    }
                                }

                                if (found)
                                {
                                    for (uint i = 0; i < frameCount; i++)
                                    {
                                        ulong f = foundFrame + i;
                                        words[f >> 6] &= ~(1UL << (int)(f & 63UL));
                                        ClearSummary2MBlockLocked((int)(f >> 6));
                                        SetAllocatedBitAtomic(f);
                                    }
                                    BitmapFreeFrameCount -= frameCount;
                                    int nextW = (int)((foundFrame + frameCount) >> 6);
                                    _nextSearchWord = nextW >= MinSearchWord && nextW < BitmapWordCount ? nextW : MinSearchWord;
                                    phys = foundFrame << 12;
                                }
                            }

                            if (phys == 0UL && attempt == 0 && ReadMagazineFrameCount() > 0UL)
                            {
                                DrainAllMagazinesToBitmapLocked();
                            }
                            else
                            {
                                break;
                            }
                        }
                    }
                    IrqSpinLock.Release(lk, tok);
                }
                if (phys != 0UL || deferredRetry != 0 || !HasInFlightDeferredFrees())
                {
                    break;
                }
                WaitInFlightDeferredFrees();
            }

            if (phys != 0)
            {
                ulong baseVirt = PhysToVirt(phys);
                for (uint i = 0; i < frameCount; i++)
                {
                    KernelPlatform.ZeroPage4K(baseVirt + ((ulong)i * Page4K));
                }
            }
            return phys;
        }

        /// <summary>Zeroes and caches a previously allocated 4 KB physical frame in the local per-core magazine, guarding cross-CPU double frees via an atomic allocated-state bit clear.</summary>
        /// <param name="phys">The 4 KB-aligned physical address to release.</param>
        /// <param name="alreadyDeferred">True when the caller already accounted for this batch with <see cref="BeginDeferredFree"/> and will call <see cref="EndDeferredFree"/>.</param>
        internal static void FreeFrame4K(ulong phys, bool alreadyDeferred = false)
        {
            if (!TryPhysToCompactBit(phys, out ulong bitIdx))
            {
                return;
            }
            ulong* words = GetFreeBitmapWords();
            if (words == null)
            {
                return;
            }
            ulong wordIdx = bitIdx >> 6;
            ulong bit = 1UL << (int)(bitIdx & 63UL);
            bool preZeroed = false;
            bool enteredDeferred = false;
            if (AllocatedBitmapPhys != 0UL)
            {
                if (!alreadyDeferred)
                {
                    BeginDeferredFree();
                    enteredDeferred = true;
                }
                if (!TryAtomicClearAllocatedBit(bitIdx))
                {
                    if (enteredDeferred)
                    {
                        EndDeferredFree();
                    }
                    return;
                }
                KernelPlatform.ZeroPage4K(PhysToVirt(phys));
                preZeroed = true;
            }
            else
            {
                if ((KernelPlatform.AtomicLoadAcquireU64(words + wordIdx) & bit) != 0UL)
                {
                    return;
                }
                ulong* qWords = GetQuarantinedBitmapWords();
                if (qWords != null && (KernelPlatform.AtomicLoadAcquireU64(qWords + wordIdx) & bit) != 0UL)
                {
                    return;
                }
            }

            FrameMagazine* mag = GetMagazineForCpu(KernelPlatform.GetCurrentCpuId());
            if (mag != null)
            {
                SpinLockToken mTok = IrqSpinLock.Acquire(&mag->Lock, LockRank.FrameMagazine);
                uint count = mag->Count;
                if (count < (uint)MagazineCapacity)
                {
                    if (!preZeroed)
                    {
                        KernelPlatform.ZeroPage4K(PhysToVirt(phys));
                    }
                    mag->Frames[count] = phys;
                    KernelPlatform.AtomicStoreReleaseU32(&mag->Count, count + 1u);
                    IrqSpinLock.Release(&mag->Lock, mTok);
                    if (enteredDeferred)
                    {
                        EndDeferredFree();
                    }
                    return;
                }
                IrqSpinLock.Release(&mag->Lock, mTok);
            }

            fixed (TicketSpinLock* lk = &AllocLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                words = GetFreeBitmapWords();
                if (words != null && (words[wordIdx] & bit) == 0UL)
                {
                    if (mag != null)
                    {
                        SpinLockToken mTok = IrqSpinLock.Acquire(&mag->Lock, LockRank.FrameMagazine);
                        uint count = mag->Count;
                        if (count >= (uint)MagazineCapacity)
                        {
                            uint spillCount = count >= (uint)MagazineSpillBatch ? (uint)MagazineSpillBatch : count;
                            uint remain = count - spillCount;
                            for (uint i = 0u; i < spillCount; i++)
                            {
                                ulong spilledPhys = mag->Frames[i];
                                if (spilledPhys != 0UL)
                                {
                                    ReturnFrameToBitmapLocked(words, spilledPhys);
                                }
                            }
                            for (uint i = 0u; i < remain; i++)
                            {
                                mag->Frames[i] = mag->Frames[i + spillCount];
                            }
                            for (uint i = remain; i < count; i++)
                            {
                                mag->Frames[i] = 0UL;
                            }
                            KernelPlatform.AtomicStoreReleaseU32(&mag->Count, remain);
                            mag->Spills++;
                            count = remain;
                        }
                        if (!preZeroed)
                        {
                            KernelPlatform.ZeroPage4K(PhysToVirt(phys));
                        }
                        mag->Frames[count] = phys;
                        KernelPlatform.AtomicStoreReleaseU32(&mag->Count, count + 1u);
                        IrqSpinLock.Release(&mag->Lock, mTok);
                    }
                    else
                    {
                        ReturnFrameToBitmapLocked(words, phys);
                    }
                }
                IrqSpinLock.Release(lk, tok);
            }
            if (enteredDeferred)
            {
                EndDeferredFree();
            }
        }

        /// <summary>Allocates a 2 MB-aligned contiguous physical block (512 frames) without zeroing its contents, draining remote magazines on miss.</summary>
        /// <returns>The 2 MB-aligned physical address, or 0 if no contiguous 2 MB block is available.</returns>
        internal static ulong AllocRawFrame2M()
        {
            ulong phys = 0;
            for (int deferredRetry = 0; deferredRetry < 2; deferredRetry++)
            {
                fixed (TicketSpinLock* lk = &AllocLock)
                {
                    SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                    ulong* words = GetFreeBitmapWords();
                    if (words != null)
                    {
                        for (int attempt = 0; attempt < 2 && phys == 0UL; attempt++)
                        {
                            if (_regionCount > 0u && _regionsPhys != 0UL)
                            {
                                PhysRamRegion* regions = (PhysRamRegion*)PhysToVirt(_regionsPhys);
                                for (uint r = 0u; r < _regionCount && phys == 0UL; r++)
                                {
                                    ulong rStartF = regions[r].BaseFrame;
                                    ulong rEndF = rStartF + regions[r].FrameCount;
                                    ulong candF = (rStartF + 511UL) & ~511UL;
                                    while (candF + 512UL <= rEndF)
                                    {
                                        ulong baseBit = regions[r].BitmapBaseBit + (candF - rStartF);
                                        bool allFree = true;
                                        for (ulong k = 0UL; k < 512UL; k++)
                                        {
                                            ulong bi = baseBit + k;
                                            if ((words[bi >> 6] & (1UL << (int)(bi & 63UL))) == 0UL)
                                            {
                                                allFree = false;
                                                break;
                                            }
                                        }
                                        if (allFree)
                                        {
                                            for (ulong k = 0UL; k < 512UL; k++)
                                            {
                                                ulong bi = baseBit + k;
                                                words[bi >> 6] &= ~(1UL << (int)(bi & 63UL));
                                                ClearSummary2MBlockLocked((int)(bi >> 6));
                                                SetAllocatedBitAtomic(bi);
                                            }
                                            BitmapFreeFrameCount -= 512UL;
                                            phys = candF << 12;
                                            break;
                                        }
                                        candF += 512UL;
                                    }
                                }
                            }
                            else
                            {
                                ulong* summary = GetSummary2MBitmapWords();
                                if (summary != null && Summary2MWordCount > 0)
                                {
                                    int startBlock = _nextSearchWord2M >> 3;
                                    if (startBlock < 1 || startBlock >= (BitmapWordCount >> 3))
                                    {
                                        startBlock = 1;
                                    }
                                    int startSw = startBlock >> 6;
                                    for (int swOff = 0; swOff < Summary2MWordCount; swOff++)
                                    {
                                        int sw = startSw + swOff;
                                        if (sw >= Summary2MWordCount)
                                        {
                                            sw -= Summary2MWordCount;
                                        }
                                        ulong sWord = sw == 0 ? (summary[0] & ~1UL) : summary[sw];
                                        if (sWord == 0UL)
                                        {
                                            continue;
                                        }
                                        int sb = KernelPlatform.TrailingZeroCount64(sWord);
                                        int blkIdx = (sw << 6) | sb;
                                        int w = blkIdx << 3;
                                        if (w < MinSearchWord || (w + 8) > BitmapWordCount)
                                        {
                                            summary[sw] &= ~(1UL << sb);
                                            continue;
                                        }
                                        summary[sw] &= ~(1UL << sb);
                                        for (int k = 0; k < 8; k++)
                                        {
                                            words[w + k] = 0UL;
                                        }
                                        ulong baseBit = (ulong)(uint)w << 6;
                                        for (ulong k = 0UL; k < 512UL; k++)
                                        {
                                            SetAllocatedBitAtomic(baseBit + k);
                                        }
                                        BitmapFreeFrameCount -= 512UL;
                                        int nextW = w + 8;
                                        _nextSearchWord2M = nextW < BitmapWordCount ? nextW : MinSearchWord;
                                        phys = baseBit << 12;
                                        break;
                                    }
                                }
                                else
                                {
                                    int slotCount = (BitmapWordCount - MinSearchWord) / 8;
                                    if (slotCount > 0)
                                    {
                                        int startW = _nextSearchWord2M;
                                        if (startW < MinSearchWord || startW > BitmapWordCount - 8 || (startW & 7) != 0)
                                        {
                                            startW = MinSearchWord;
                                        }
                                        for (int idx = 0; idx < slotCount; idx++)
                                        {
                                            int w = startW + (idx * 8);
                                            if (w >= BitmapWordCount)
                                            {
                                                w -= slotCount * 8;
                                            }
                                            bool allFree = true;
                                            for (int k = 0; k < 8; k++)
                                            {
                                                if (words[w + k] != 0xFFFF_FFFF_FFFF_FFFFUL)
                                                {
                                                    allFree = false;
                                                    break;
                                                }
                                            }
                                            if (!allFree)
                                            {
                                                continue;
                                            }
                                            for (int k = 0; k < 8; k++)
                                            {
                                                words[w + k] = 0;
                                            }
                                            ulong baseBit = (ulong)(uint)w << 6;
                                            for (ulong k = 0UL; k < 512UL; k++)
                                            {
                                                SetAllocatedBitAtomic(baseBit + k);
                                            }
                                            BitmapFreeFrameCount -= 512UL;
                                            int nextW = w + 8;
                                            _nextSearchWord2M = nextW < BitmapWordCount ? nextW : MinSearchWord;
                                            phys = baseBit << 12;
                                            break;
                                        }
                                    }
                                }
                            }
                            if (phys == 0UL && attempt == 0 && ReadMagazineFrameCount() > 0UL)
                            {
                                DrainAllMagazinesToBitmapLocked();
                            }
                            else
                            {
                                break;
                            }
                        }
                    }
                    IrqSpinLock.Release(lk, tok);
                }
                if (phys != 0UL || deferredRetry != 0 || !HasInFlightDeferredFrees())
                {
                    break;
                }
                WaitInFlightDeferredFrees();
            }

            return phys;
        }

        /// <summary>Allocates and zero-fills a 2 MB-aligned contiguous physical block (512 frames), draining remote magazines on miss.</summary>
        /// <returns>The 2 MB-aligned physical address, or 0 if no contiguous 2 MB block is available.</returns>
        internal static ulong AllocZeroFrame2M()
        {
            ulong phys = AllocRawFrame2M();
            if (phys != 0UL)
            {
                ZeroFrame2M(phys);
            }
            return phys;
        }

        /// <summary>Returns a 2 MB-aligned contiguous block to the free bitmap safely without double-counting.</summary>
        /// <param name="phys">The 2 MB-aligned physical address to release.</param>
        internal static void FreeFrame2M(ulong phys)
        {
            if ((phys & (Page2M - 1)) != 0)
            {
                return;
            }
            if (!TryPhysToCompactBit(phys, out ulong startBit) || (startBit & 63UL) != 0UL || (startBit + 512UL) > MaxManagedFrames)
            {
                return;
            }
            ulong startWord = startBit >> 6;
            if (AllocatedBitmapPhys != 0UL)
            {
                ulong* allocWords = (ulong*)PhysToVirt(AllocatedBitmapPhys);
                for (ulong k = 0; k < 8; k++)
                {
                    KernelPlatform.AtomicAndU64(allocWords + startWord + k, 0UL);
                }
            }
            fixed (TicketSpinLock* lk = &AllocLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.PhysicalAllocator);
                ulong* words = GetFreeBitmapWords();
                if (words != null)
                {
                    for (ulong k = 0; k < 8; k++)
                    {
                        ulong prev = words[startWord + k];
                        ulong cleared = ~prev;
                        if (cleared != 0)
                        {
                            words[startWord + k] = 0xFFFF_FFFF_FFFF_FFFFUL;
                            ulong v = cleared;
                            v -= (v >> 1) & 0x5555_5555_5555_5555UL;
                            v = (v & 0x3333_3333_3333_3333UL) + ((v >> 2) & 0x3333_3333_3333_3333UL);
                            v = (v + (v >> 4)) & 0x0F0F_0F0F_0F0F_0F0FUL;
                            BitmapFreeFrameCount += (v * 0x0101_0101_0101_0101UL) >> 56;
                        }
                    }
                    SyncSummary2MBlockLocked(words, (int)startWord);
                }
                IrqSpinLock.Release(lk, tok);
            }
        }
    }
}
