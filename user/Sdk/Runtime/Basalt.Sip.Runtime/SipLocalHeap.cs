using System.Runtime;
using System.Runtime.InteropServices;

namespace Basalt.Sip.Runtime
{
    /// <summary>16-byte metadata header stored immediately before every Ring-3 per-SIP heap allocation.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct HeapBlockHeader
    {
        /// <summary>Magic sentinel identifying live (0x53495048) vs freed (0x46524545) heap blocks.</summary>
        internal uint Magic;

        /// <summary>Segregated size class index (0..11), or 0xFF for dedicated large VMOs.</summary>
        internal uint SizeClass;

        /// <summary>Total allocation size in bytes including this 16-byte header.</summary>
        internal ulong BlockSize;
    }

    /// <summary>Fixed 32-byte trailer storing a dedicated large VMO handle alongside the 16-byte block header.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct LargeBlockHeader
    {
        /// <summary>Dedicated VMO capability handle closed on <see cref="SipLocalHeap.Release"/>.</summary>
        internal ulong VmoHandle;

        /// <summary>Reserved alignment word.</summary>
        internal ulong Reserved;

        /// <summary>Standard 16-byte block header immediately preceding the returned payload pointer.</summary>
        internal HeapBlockHeader Common;
    }

    /// <summary>Static array storage for segregated free-list head pointers across 12 power-of-two size classes.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct FreeListHeads12
    {
        /// <summary>Raw pointer slots indexed by size class 0..11 (32 to 65536 bytes).</summary>
        internal fixed ulong Heads[12];
    }

    /// <summary>Free virtual address interval entry tracked in the 4 KB large-VMO VA reuse table.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct LargeVaFreeEntry
    {
        /// <summary>Page-aligned starting virtual address of the free interval.</summary>
        internal ulong Base;

        /// <summary>Page-aligned byte length of the free interval.</summary>
        internal ulong Length;
    }

    /// <summary>Header and sorted free-interval entries packed inside one 4 KB large-VMO metadata page.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct LargeFreeMetaPage
    {
        /// <summary>Virtual address of the next 4 KB metadata page in sorted order, or 0 at the tail.</summary>
        internal ulong NextPage;

        /// <summary>Dedicated VMO capability handle backing this 4 KB metadata page.</summary>
        internal ulong VmoHandle;

        /// <summary>Number of active sorted entries stored inside this page.</summary>
        internal int Count;

        /// <summary>Reserved alignment padding.</summary>
        internal int Reserved;

        /// <summary>Raw storage for 254 sorted non-adjacent virtual address free intervals.</summary>
        internal fixed byte EntryBytes[254 * 16];
    }

    /// <summary>VMO-backed per-SIP arena and segregated free-list allocator with zero background GC threads and O(1) task-restart reclamation.</summary>
    internal static unsafe class SipLocalHeap
    {
        /// <summary>Magic tag marking an active heap allocation.</summary>
        private const uint LiveMagic = 0x5349_5048u;

        /// <summary>Magic tag marking a recycled or freed heap block.</summary>
        private const uint FreeMagic = 0x4652_4545u;

        /// <summary>Number of segregated power-of-two size classes (32..65536 bytes).</summary>
        private const int SegregatedClassCount = 12;

        /// <summary>Size class code for large (&gt; 64 KB) dedicated-VMO blocks.</summary>
        private const uint ClassLargeVmo = 0xFFu;

        /// <summary>Maximum number of coalesced free VA intervals stored in each 4 KB large-VMO metadata page.</summary>
        private const int MaxEntriesPerMetaPage = 254;

        /// <summary>Virtual base address reserved for 256 KB per-SIP heap VMO segments.</summary>
        private const ulong SegmentArenaBase = 0x0000_0040_0000_0000UL;

        /// <summary>Byte size of each lazily mapped heap VMO segment (256 KB = 64 pages).</summary>
        private const ulong SegmentBytes = 256UL * 1024UL;

        /// <summary>Maximum number of lazily mapped 256 KB segments per SIP matching the 16 GB arena (0x40_0000_0000..0x44_0000_0000).</summary>
        private const ulong MaxSegments = 65536UL;

        /// <summary>Virtual base address reserved for the primary 4 KB large-VMO free-interval metadata page.</summary>
        private const ulong LargeMetaBase = 0x0000_0044_0000_0000UL;

        /// <summary>Virtual base address reserved for additional demand-grown 4 KB large-VMO free-interval metadata pages.</summary>
        private const ulong LargeMetaExtraBase = 0x0000_0048_0000_0000UL;

        /// <summary>Exclusive upper virtual address bound for additional large-VMO free-interval metadata pages (16 MB).</summary>
        private const ulong LargeMetaExtraLimit = 0x0000_0049_0000_0000UL;

        /// <summary>Virtual base address reserved for large (&gt; 64 KB) dedicated-VMO heap blocks.</summary>
        private const ulong LargeArenaBase = 0x0000_0044_0000_1000UL;

        /// <summary>Exclusive upper virtual address bound of the large dedicated-VMO heap arena (16 GB).</summary>
        private const ulong LargeArenaLimit = 0x0000_0048_0000_0000UL;

        /// <summary>Standard 4 KB page size.</summary>
        private const ulong Page4K = 4096UL;

        /// <summary>CAS spinlock word serializing multi-thread SIP heap allocations and releases.</summary>
        private static uint _heapLock;

        /// <summary>Number of 256 KB heap VMO segments mapped so far.</summary>
        private static ulong _segmentCount;

        /// <summary>Current bump cursor inside the active 256 KB segment.</summary>
        private static ulong _bumpCursor;

        /// <summary>Exclusive end address of the active 256 KB segment.</summary>
        private static ulong _bumpLimit;

        /// <summary>Next virtual address for large (&gt; 64 KB) dedicated VMO mappings.</summary>
        private static ulong _largeCursor;

        /// <summary>Mapped virtual base address of the head 4 KB large-VMO free-interval page, or 0 when empty.</summary>
        private static ulong _largeFreeTable;

        /// <summary>Total number of active sorted entries across all chained large-VMO free-interval metadata pages.</summary>
        private static int _largeFreeCount;

        /// <summary>True while the primary <see cref="LargeMetaBase"/> virtual page slot is mapped.</summary>
        private static bool _headMetaBaseInUse;

        /// <summary>Current live allocated bytes tracked across active heap blocks.</summary>
        private static ulong _liveBytes;

        /// <summary>Segregated free-list heads for power-of-two block sizes 32 through 65536 bytes.</summary>
        private static FreeListHeads12 _freeLists;

        /// <summary>Direct P/Invoke to the Ring-3 6-argument capability syscall stub in sip_abi.S.</summary>
        /// <param name="callId">Capability syscall identifier (0..14).</param>
        /// <param name="arg0">First argument.</param>
        /// <param name="arg1">Second argument.</param>
        /// <param name="arg2">Third argument.</param>
        /// <param name="arg3">Fourth argument.</param>
        /// <param name="arg4">Fifth argument.</param>
        /// <param name="arg5">Sixth argument.</param>
        /// <param name="out0">Primary output value.</param>
        /// <param name="out1">Secondary output value.</param>
        /// <returns>Signed KernelStatus code.</returns>
        [DllImport("sip_abi", EntryPoint = "SipSyscall6")]
        [SuppressGCTransition]
        private static extern long Syscall6(
            ulong callId,
            ulong arg0,
            ulong arg1,
            ulong arg2,
            ulong arg3,
            ulong arg4,
            ulong arg5,
            out ulong out0,
            out ulong out1);

        /// <summary>Direct P/Invoke to atomic 32-bit compare-exchange in sip_abi.S.</summary>
        /// <param name="addr">Target 32-bit word address.</param>
        /// <param name="expected">Expected prior value.</param>
        /// <param name="desired">Replacement value.</param>
        /// <returns>Prior value observed at <paramref name="addr"/>.</returns>
        [DllImport("sip_abi", EntryPoint = "SipAtomicCmpXchgU32")]
        [SuppressGCTransition]
        private static extern uint AtomicCmpXchgU32(uint* addr, uint expected, uint desired);

        /// <summary>Direct P/Invoke to pause instruction in sip_abi.S.</summary>
        [DllImport("sip_abi", EntryPoint = "SipSpinPause")]
        [SuppressGCTransition]
        private static extern void SpinPause();

        /// <summary>Direct P/Invoke to memory fence in sip_abi.S.</summary>
        [DllImport("sip_abi", EntryPoint = "SipMemoryFence")]
        [SuppressGCTransition]
        internal static extern void MemoryFence();

        /// <summary>Direct P/Invoke to fast REP STOSB memory zeroing in sip_abi.S.</summary>
        /// <param name="dst">Destination virtual address.</param>
        /// <param name="byteLen">Number of bytes to zero.</param>
        [DllImport("sip_abi", EntryPoint = "SipMemZero")]
        [SuppressGCTransition]
        internal static extern void MemZero(void* dst, ulong byteLen);

        /// <summary>Direct P/Invoke to fast REP MOVSB memory copy in sip_abi.S.</summary>
        /// <param name="dst">Destination virtual address.</param>
        /// <param name="src">Source virtual address.</param>
        /// <param name="byteLen">Number of bytes to copy.</param>
        [DllImport("sip_abi", EntryPoint = "SipMemCopy")]
        [SuppressGCTransition]
        internal static extern void MemCopy(void* dst, void* src, ulong byteLen);

        /// <summary>Acquires the per-SIP heap CAS spinlock.</summary>
        private static void AcquireLock()
        {
            fixed (uint* lk = &_heapLock)
            {
                while (AtomicCmpXchgU32(lk, 0u, 1u) != 0u)
                {
                    SpinPause();
                }
            }
        }

        /// <summary>Releases the per-SIP heap CAS spinlock with full memory ordering.</summary>
        private static void ReleaseLock()
        {
            MemoryFence();
            _heapLock = 0u;
        }

        /// <summary>Initializes heap cursors cleanly without eagerly mapping any VMO segments.</summary>
        internal static void Initialize()
        {
            _heapLock = 0u;
            _segmentCount = 0UL;
            _bumpCursor = 0UL;
            _bumpLimit = 0UL;
            _largeCursor = LargeArenaBase;
            _largeFreeTable = 0UL;
            _largeFreeCount = 0;
            _headMetaBaseInUse = false;
            _liveBytes = 0UL;
            fixed (FreeListHeads12* fl = &_freeLists)
            {
                for (int i = 0; i < SegregatedClassCount; i++)
                {
                    fl->Heads[i] = 0UL;
                }
            }
        }

        /// <summary>Allocates a zero-initialized, 8-byte-aligned heap block of at least <paramref name="payloadBytes"/> bytes.</summary>
        /// <param name="payloadBytes">Requested payload length in bytes.</param>
        /// <returns>Pointer to zero-initialized payload storage, or null on out-of-memory.</returns>
        internal static byte* AllocZeroed(ulong payloadBytes)
        {
            if (payloadBytes > (LargeArenaLimit - LargeArenaBase))
            {
                return null;
            }
            if (payloadBytes < 16UL)
            {
                payloadBytes = 16UL;
            }
            ulong alignedPayload = (payloadBytes + 7UL) & ~7UL;
            ulong totalNeeded = alignedPayload + (ulong)sizeof(HeapBlockHeader);
            if (totalNeeded < alignedPayload)
            {
                return null;
            }

            AcquireLock();
            byte* result;
            if (totalNeeded <= 65536UL)
            {
                uint sizeClass = SelectSizeClass(totalNeeded, out ulong classBytes);
                result = AllocFromSizeClassLocked(sizeClass, classBytes);
            }
            else
            {
                result = AllocLargeVmoLocked(alignedPayload);
            }
            ReleaseLock();
            return result;
        }

        /// <summary>Releases a previously allocated heap block back to its segregated free list or unmaps its dedicated large VMO.</summary>
        /// <param name="ptr">Payload pointer returned by <see cref="AllocZeroed"/> (or a frozen static pointer, which is ignored safely).</param>
        internal static void Release(void* ptr)
        {
            if (ptr == null)
            {
                return;
            }
            ulong addr = (ulong)ptr;
            ulong minSegAddr = SegmentArenaBase + (ulong)sizeof(HeapBlockHeader);
            ulong minLargeAddr = LargeArenaBase + (ulong)sizeof(LargeBlockHeader);
            if (!((addr >= minSegAddr && addr < LargeMetaBase) || (addr >= minLargeAddr && addr < LargeArenaLimit)))
            {
                return;
            }

            AcquireLock();
            HeapBlockHeader* hdr = (HeapBlockHeader*)((byte*)ptr - sizeof(HeapBlockHeader));
            if (hdr->Magic != LiveMagic)
            {
                ReleaseLock();
                return;
            }

            hdr->Magic = FreeMagic;
            ulong blockSize = hdr->BlockSize;
            uint sizeClass = hdr->SizeClass;

            if (sizeClass < (uint)SegregatedClassCount)
            {
                DecrementLiveBytesLocked(blockSize);
                fixed (FreeListHeads12* fl = &_freeLists)
                {
                    *(ulong*)ptr = fl->Heads[sizeClass];
                    fl->Heads[sizeClass] = addr;
                }
            }
            else if (sizeClass == ClassLargeVmo)
            {
                LargeBlockHeader* lhdr = (LargeBlockHeader*)((byte*)ptr - sizeof(LargeBlockHeader));
                ulong vmo = lhdr->VmoHandle;
                ulong vaddr = (ulong)lhdr;
                if (vmo != 0UL && blockSize >= Page4K && vaddr >= LargeArenaBase)
                {
                    long unmapSt = Syscall6(1UL, 0UL, vmo, vaddr, 0UL, blockSize, 0UL, out _, out _);
                    if (unmapSt == 0L)
                    {
                        DecrementLiveBytesLocked(blockSize);
                        Syscall6(3UL, vmo, 1UL, 0UL, 0UL, 0UL, 0UL, out _, out _);
                        ReleaseLargeVaIntervalLocked(vaddr, blockSize);
                    }
                }
            }

            ReleaseLock();
        }

        /// <summary>Subtracts <paramref name="blockSize"/> from <see cref="_liveBytes"/> with saturation at zero.</summary>
        /// <param name="blockSize">Byte length released.</param>
        private static void DecrementLiveBytesLocked(ulong blockSize)
        {
            if (_liveBytes >= blockSize)
            {
                _liveBytes -= blockSize;
            }
            else
            {
                _liveBytes = 0UL;
            }
        }

        /// <summary>Returns the current count of live allocated bytes across the per-SIP heap.</summary>
        /// <returns>Current live bytes.</returns>
        [RuntimeExport("SipHeapGetLiveBytes")]
        internal static ulong GetLiveBytes()
        {
            return _liveBytes;
        }

        /// <summary>Returns the number of 256 KB VMO segments currently mapped by the per-SIP heap.</summary>
        /// <returns>Mapped segment count.</returns>
        [RuntimeExport("SipHeapGetSegmentCount")]
        internal static ulong GetSegmentCount()
        {
            return _segmentCount;
        }

        /// <summary>Maps a requested total block size onto segregated size class 0..11 (32..65536 bytes).</summary>
        /// <param name="totalBytes">Total size including the 16-byte header.</param>
        /// <param name="classBytes">Receives the exact power-of-two class byte size.</param>
        /// <returns>Zero-based size class index (0..11).</returns>
        private static uint SelectSizeClass(ulong totalBytes, out ulong classBytes)
        {
            ulong size = 32UL;
            uint cls = 0u;
            while (size < totalBytes && cls < (uint)(SegregatedClassCount - 1))
            {
                size <<= 1;
                cls++;
            }
            classBytes = size;
            return cls;
        }

        /// <summary>Allocates a zeroed block from segregated size class <paramref name="sizeClass"/> while holding <see cref="_heapLock"/>.</summary>
        /// <param name="sizeClass">Size class index (0..11).</param>
        /// <param name="classBytes">Exact byte size of the class including 16-byte header.</param>
        /// <returns>Zeroed payload pointer, or null on OOM.</returns>
        private static byte* AllocFromSizeClassLocked(uint sizeClass, ulong classBytes)
        {
            fixed (FreeListHeads12* fl = &_freeLists)
            {
                ulong head = fl->Heads[sizeClass];
                if (head != 0UL)
                {
                    fl->Heads[sizeClass] = *(ulong*)head;
                    HeapBlockHeader* reused = (HeapBlockHeader*)(head - (ulong)sizeof(HeapBlockHeader));
                    reused->Magic = LiveMagic;
                    reused->SizeClass = sizeClass;
                    reused->BlockSize = classBytes;
                    MemZero((void*)head, classBytes - (ulong)sizeof(HeapBlockHeader));
                    _liveBytes += classBytes;
                    return (byte*)head;
                }
            }

            ulong blockBase = BumpAllocLocked(classBytes);
            if (blockBase == 0UL)
            {
                return null;
            }
            HeapBlockHeader* hdr = (HeapBlockHeader*)blockBase;
            hdr->Magic = LiveMagic;
            hdr->SizeClass = sizeClass;
            hdr->BlockSize = classBytes;
            _liveBytes += classBytes;
            return (byte*)(blockBase + (ulong)sizeof(HeapBlockHeader));
        }

        /// <summary>Returns a typed pointer to the sorted interval entry array inside <paramref name="page"/>.</summary>
        /// <param name="page">Mapped 4 KB large-VMO metadata page.</param>
        /// <returns>Pointer to the first <see cref="LargeVaFreeEntry"/> slot.</returns>
        private static LargeVaFreeEntry* GetMetaEntries(LargeFreeMetaPage* page) => (LargeVaFreeEntry*)page->EntryBytes;

        /// <summary>Checks whether <paramref name="va"/> is currently mapped in the chained metadata page list.</summary>
        /// <param name="va">Candidate page-aligned virtual address.</param>
        /// <returns>True when an active metadata page already owns <paramref name="va"/>.</returns>
        private static bool IsMetaVaInUseLocked(ulong va)
        {
            ulong cur = _largeFreeTable;
            while (cur != 0UL)
            {
                if (cur == va)
                {
                    return true;
                }
                cur = ((LargeFreeMetaPage*)cur)->NextPage;
            }
            return false;
        }

        /// <summary>Allocates and maps one fresh 4 KB large-VMO free-interval metadata page while holding <see cref="_heapLock"/>.</summary>
        /// <returns>Pointer to the initialized metadata page, or null on OOM.</returns>
        private static LargeFreeMetaPage* AllocMetaPageLocked()
        {
            ulong targetVa = 0UL;
            bool useHeadSlot = !_headMetaBaseInUse;
            if (useHeadSlot)
            {
                targetVa = LargeMetaBase;
            }
            else
            {
                ulong cand = LargeMetaExtraBase;
                while (cand < LargeMetaExtraLimit)
                {
                    if (!IsMetaVaInUseLocked(cand))
                    {
                        targetVa = cand;
                        break;
                    }
                    cand += Page4K;
                }
            }
            if (targetVa == 0UL)
            {
                return null;
            }
            if (Syscall6(0UL, Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, out ulong vmoHandle, out _) != 0L || vmoHandle == 0UL)
            {
                return null;
            }
            if (Syscall6(1UL, 0UL, vmoHandle, targetVa, 0UL, Page4K, 3UL, out ulong mapped, out _) != 0L)
            {
                Syscall6(3UL, vmoHandle, 1UL, 0UL, 0UL, 0UL, 0UL, out _, out _);
                return null;
            }
            if (useHeadSlot)
            {
                _headMetaBaseInUse = true;
            }
            LargeFreeMetaPage* page = (LargeFreeMetaPage*)mapped;
            page->NextPage = 0UL;
            page->VmoHandle = vmoHandle;
            page->Count = 0;
            page->Reserved = 0;
            return page;
        }

        /// <summary>Unmaps and releases an empty 4 KB metadata page if unmapping succeeds.</summary>
        /// <param name="prevPage">Preceding page in the linked list, or null when unlinking the head.</param>
        /// <param name="page">Empty metadata page to unlink and release.</param>
        private static void UnlinkAndFreeMetaPageLocked(LargeFreeMetaPage* prevPage, LargeFreeMetaPage* page)
        {
            ulong next = page->NextPage;
            ulong vaddr = (ulong)page;
            ulong vmo = page->VmoHandle;
            if (Syscall6(1UL, 0UL, vmo, vaddr, 0UL, Page4K, 0UL, out _, out _) != 0L)
            {
                return;
            }
            if (prevPage == null)
            {
                _largeFreeTable = next;
            }
            else
            {
                prevPage->NextPage = next;
            }
            Syscall6(3UL, vmo, 1UL, 0UL, 0UL, 0UL, 0UL, out _, out _);
            if (vaddr == LargeMetaBase)
            {
                _headMetaBaseInUse = false;
            }
        }

        /// <summary>Removes entry <paramref name="idx"/> from <paramref name="page"/>, decrementing total count and freeing empty pages.</summary>
        /// <param name="prevPage">Preceding metadata page, or null when <paramref name="page"/> is head.</param>
        /// <param name="page">Target metadata page owning <paramref name="idx"/>.</param>
        /// <param name="idx">Zero-based entry index to remove.</param>
        private static void RemoveMetaEntryLocked(LargeFreeMetaPage* prevPage, LargeFreeMetaPage* page, int idx)
        {
            LargeVaFreeEntry* entries = GetMetaEntries(page);
            page->Count--;
            _largeFreeCount--;
            for (int j = idx; j < page->Count; j++)
            {
                entries[j] = entries[j + 1];
            }
            if (page->Count == 0)
            {
                UnlinkAndFreeMetaPageLocked(prevPage, page);
            }
        }

        /// <summary>Ensures the head 4 KB large-VMO free-interval metadata page is mapped while holding <see cref="_heapLock"/>.</summary>
        /// <returns>True when <see cref="_largeFreeTable"/> is mapped and ready.</returns>
        private static bool EnsureLargeFreeTableLocked()
        {
            if (_largeFreeTable != 0UL)
            {
                return true;
            }
            LargeFreeMetaPage* head = AllocMetaPageLocked();
            if (head == null)
            {
                return false;
            }
            _largeFreeTable = (ulong)head;
            _largeFreeCount = 0;
            return true;
        }

        /// <summary>Inserts one sorted interval into <paramref name="page"/> at <paramref name="idx"/>, splitting the page into two when full.</summary>
        /// <param name="page">Target metadata page.</param>
        /// <param name="idx">Insertion index in [0, page-&gt;Count].</param>
        /// <param name="baseVa">Page-aligned interval start.</param>
        /// <param name="length">Page-aligned interval length.</param>
        /// <returns>True when the interval was inserted without exhausting metadata memory.</returns>
        private static bool InsertMetaEntryLocked(LargeFreeMetaPage* page, int idx, ulong baseVa, ulong length)
        {
            if (page->Count >= MaxEntriesPerMetaPage)
            {
                LargeFreeMetaPage* right = AllocMetaPageLocked();
                if (right == null)
                {
                    return false;
                }
                int half = MaxEntriesPerMetaPage / 2;
                int rightCount = page->Count - half;
                LargeVaFreeEntry* leftEntries = GetMetaEntries(page);
                LargeVaFreeEntry* rightEntries = GetMetaEntries(right);
                for (int j = 0; j < rightCount; j++)
                {
                    rightEntries[j] = leftEntries[half + j];
                }
                page->Count = half;
                right->Count = rightCount;
                right->NextPage = page->NextPage;
                page->NextPage = (ulong)right;
                if (idx > half)
                {
                    page = right;
                    idx -= half;
                }
            }
            LargeVaFreeEntry* entries = GetMetaEntries(page);
            for (int j = page->Count; j > idx; j--)
            {
                entries[j] = entries[j - 1];
            }
            entries[idx].Base = baseVa;
            entries[idx].Length = length;
            page->Count++;
            _largeFreeCount++;
            return true;
        }

        /// <summary>Collapses any trailing free intervals adjacent to <see cref="_largeCursor"/> across chained metadata pages.</summary>
        private static void CollapseTailIntervalsLocked()
        {
            while (_largeFreeTable != 0UL)
            {
                LargeFreeMetaPage* prev = null;
                LargeFreeMetaPage* cur = (LargeFreeMetaPage*)_largeFreeTable;
                while (cur->NextPage != 0UL)
                {
                    prev = cur;
                    cur = (LargeFreeMetaPage*)cur->NextPage;
                }
                if (cur->Count <= 0)
                {
                    UnlinkAndFreeMetaPageLocked(prev, cur);
                    continue;
                }
                LargeVaFreeEntry* entries = GetMetaEntries(cur);
                int last = cur->Count - 1;
                if ((entries[last].Base + entries[last].Length) != _largeCursor)
                {
                    return;
                }
                _largeCursor = entries[last].Base;
                RemoveMetaEntryLocked(prev, cur, last);
            }
        }

        /// <summary>Reserves a page-aligned virtual address window from the coalesced free-interval list or tail cursor.</summary>
        /// <param name="vmoBytes">Page-aligned byte length required.</param>
        /// <returns>Reserved virtual base address, or 0 when the 16 GB arena is exhausted.</returns>
        private static ulong ReserveLargeVaIntervalLocked(ulong vmoBytes)
        {
            LargeFreeMetaPage* prev = null;
            ulong curAddr = _largeFreeTable;
            while (curAddr != 0UL)
            {
                LargeFreeMetaPage* page = (LargeFreeMetaPage*)curAddr;
                LargeVaFreeEntry* entries = GetMetaEntries(page);
                for (int i = 0; i < page->Count; i++)
                {
                    if (entries[i].Length >= vmoBytes)
                    {
                        ulong baseVa = entries[i].Base;
                        if (entries[i].Length == vmoBytes)
                        {
                            RemoveMetaEntryLocked(prev, page, i);
                        }
                        else
                        {
                            entries[i].Base += vmoBytes;
                            entries[i].Length -= vmoBytes;
                        }
                        return baseVa;
                    }
                }
                prev = page;
                curAddr = page->NextPage;
            }

            ulong targetVaddr = _largeCursor;
            if (targetVaddr < LargeArenaBase || vmoBytes > (LargeArenaLimit - targetVaddr))
            {
                return 0UL;
            }
            _largeCursor = targetVaddr + vmoBytes;
            return targetVaddr;
        }

        /// <summary>Returns an unmapped large-VMO virtual address range to the tail cursor or chained coalesced free-interval list.</summary>
        /// <param name="baseVa">Page-aligned starting virtual address.</param>
        /// <param name="length">Page-aligned byte length released.</param>
        private static void ReleaseLargeVaIntervalLocked(ulong baseVa, ulong length)
        {
            if (baseVa < LargeArenaBase || length == 0UL || baseVa > LargeArenaLimit || length > (LargeArenaLimit - baseVa))
            {
                return;
            }
            if ((baseVa + length) == _largeCursor)
            {
                _largeCursor = baseVa;
                CollapseTailIntervalsLocked();
                return;
            }
            if (!EnsureLargeFreeTableLocked())
            {
                return;
            }

            LargeFreeMetaPage* prevPage = null;
            LargeFreeMetaPage* curPage = (LargeFreeMetaPage*)_largeFreeTable;
            while (curPage->NextPage != 0UL)
            {
                LargeFreeMetaPage* nextCandidate = (LargeFreeMetaPage*)curPage->NextPage;
                if (nextCandidate->Count > 0 && GetMetaEntries(nextCandidate)[0].Base > baseVa)
                {
                    break;
                }
                prevPage = curPage;
                curPage = nextCandidate;
            }

            LargeVaFreeEntry* entries = GetMetaEntries(curPage);
            int idx = 0;
            while (idx < curPage->Count && entries[idx].Base < baseVa)
            {
                idx++;
            }

            LargeFreeMetaPage* leftPage = null;
            int leftIdx = -1;
            if (idx > 0)
            {
                leftPage = curPage;
                leftIdx = idx - 1;
            }
            else if (prevPage != null && prevPage->Count > 0)
            {
                leftPage = prevPage;
                leftIdx = prevPage->Count - 1;
            }

            LargeFreeMetaPage* rightPrevPage = null;
            LargeFreeMetaPage* rightPage = null;
            int rightIdx = -1;
            if (idx < curPage->Count)
            {
                rightPrevPage = prevPage;
                rightPage = curPage;
                rightIdx = idx;
            }
            else if (curPage->NextPage != 0UL)
            {
                LargeFreeMetaPage* nextP = (LargeFreeMetaPage*)curPage->NextPage;
                if (nextP->Count > 0)
                {
                    rightPrevPage = curPage;
                    rightPage = nextP;
                    rightIdx = 0;
                }
            }

            bool mergePrev = false;
            if (leftPage != null)
            {
                LargeVaFreeEntry* le = GetMetaEntries(leftPage);
                mergePrev = (le[leftIdx].Base + le[leftIdx].Length) == baseVa;
            }
            bool mergeNext = false;
            if (rightPage != null)
            {
                LargeVaFreeEntry* re = GetMetaEntries(rightPage);
                mergeNext = (baseVa + length) == re[rightIdx].Base;
            }

            if (mergePrev && mergeNext)
            {
                LargeVaFreeEntry* le = GetMetaEntries(leftPage);
                LargeVaFreeEntry* re = GetMetaEntries(rightPage);
                le[leftIdx].Length += length + re[rightIdx].Length;
                RemoveMetaEntryLocked(rightPrevPage, rightPage, rightIdx);
                return;
            }
            if (mergePrev)
            {
                GetMetaEntries(leftPage)[leftIdx].Length += length;
                return;
            }
            if (mergeNext)
            {
                LargeVaFreeEntry* re = GetMetaEntries(rightPage);
                re[rightIdx].Base = baseVa;
                re[rightIdx].Length += length;
                return;
            }
            _ = InsertMetaEntryLocked(curPage, idx, baseVa, length);
        }

        /// <summary>Allocates a large (&gt; 64 KB) zeroed block backed by a dedicated VMO while holding <see cref="_heapLock"/>.</summary>
        /// <param name="alignedPayload">8-byte-aligned payload length.</param>
        /// <returns>Zeroed payload pointer, or null on OOM.</returns>
        private static byte* AllocLargeVmoLocked(ulong alignedPayload)
        {
            ulong rawTotal = alignedPayload + (ulong)sizeof(LargeBlockHeader);
            if (rawTotal < alignedPayload)
            {
                return null;
            }
            ulong vmoBytes = (rawTotal + Page4K - 1UL) & ~(Page4K - 1UL);
            if (vmoBytes < rawTotal || vmoBytes == 0UL)
            {
                return null;
            }

            ulong targetVaddr = ReserveLargeVaIntervalLocked(vmoBytes);
            if (targetVaddr == 0UL)
            {
                return null;
            }

            if (Syscall6(0UL, vmoBytes, 0UL, 0UL, 0UL, 0UL, 0UL, out ulong vmoHandle, out _) != 0L || vmoHandle == 0UL)
            {
                ReleaseLargeVaIntervalLocked(targetVaddr, vmoBytes);
                return null;
            }

            if (Syscall6(1UL, 0UL, vmoHandle, targetVaddr, 0UL, vmoBytes, 3UL, out ulong mappedVaddr, out _) != 0L)
            {
                Syscall6(3UL, vmoHandle, 1UL, 0UL, 0UL, 0UL, 0UL, out _, out _);
                ReleaseLargeVaIntervalLocked(targetVaddr, vmoBytes);
                return null;
            }

            LargeBlockHeader* lhdr = (LargeBlockHeader*)mappedVaddr;
            lhdr->VmoHandle = vmoHandle;
            lhdr->Reserved = 0UL;
            lhdr->Common.Magic = LiveMagic;
            lhdr->Common.SizeClass = ClassLargeVmo;
            lhdr->Common.BlockSize = vmoBytes;
            _liveBytes += vmoBytes;
            return (byte*)(mappedVaddr + (ulong)sizeof(LargeBlockHeader));
        }

        /// <summary>Bump-allocates <paramref name="bytes"/> from the active 256 KB VMO segment, mapping a fresh segment if needed.</summary>
        /// <param name="bytes">8-byte-aligned byte count to carve.</param>
        /// <returns>Base virtual address of the carved zero-initialized block, or 0 on OOM.</returns>
        private static ulong BumpAllocLocked(ulong bytes)
        {
            if (_bumpCursor + bytes > _bumpLimit || _bumpCursor == 0UL)
            {
                if (!MapNextSegmentLocked())
                {
                    return 0UL;
                }
            }
            ulong addr = _bumpCursor;
            _bumpCursor += bytes;
            return addr;
        }

        /// <summary>Allocates and maps one fresh zero-filled 256 KB VMO segment via Calls 0 and 1.</summary>
        /// <returns>True when the new segment was mapped and activated.</returns>
        private static bool MapNextSegmentLocked()
        {
            if (_segmentCount >= MaxSegments)
            {
                return false;
            }
            if (Syscall6(0UL, SegmentBytes, 0UL, 0UL, 0UL, 0UL, 0UL, out ulong vmoHandle, out _) != 0L || vmoHandle == 0UL)
            {
                return false;
            }
            ulong segBase = SegmentArenaBase + (_segmentCount * SegmentBytes);
            if (Syscall6(1UL, 0UL, vmoHandle, segBase, 0UL, SegmentBytes, 3UL, out ulong mapped, out _) != 0L)
            {
                Syscall6(3UL, vmoHandle, 1UL, 0UL, 0UL, 0UL, 0UL, out _, out _);
                return false;
            }
            _segmentCount++;
            _bumpCursor = mapped;
            _bumpLimit = mapped + SegmentBytes;
            return true;
        }
    }
}
