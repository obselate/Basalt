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

        /// <summary>Segregated size class index (0..7), 0xFE for medium arena blocks, or 0xFF for dedicated large VMOs.</summary>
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

    /// <summary>Static array storage for segregated free-list head pointers across 8 power-of-two size classes.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct FreeListHeads8
    {
        /// <summary>Raw pointer slots indexed by size class 0..7 (32 to 4096 bytes).</summary>
        internal fixed ulong Heads[8];
    }

    /// <summary>VMO-backed per-SIP arena and segregated free-list allocator with zero background GC threads and O(1) task-restart reclamation.</summary>
    internal static unsafe class SipLocalHeap
    {
        /// <summary>Magic tag marking an active heap allocation.</summary>
        private const uint LiveMagic = 0x5349_5048u;

        /// <summary>Magic tag marking a recycled or freed heap block.</summary>
        private const uint FreeMagic = 0x4652_4545u;

        /// <summary>Size class code for medium (4 KB..64 KB) bump-allocated blocks.</summary>
        private const uint ClassMedium = 0xFEu;

        /// <summary>Size class code for large (&gt; 64 KB) dedicated-VMO blocks.</summary>
        private const uint ClassLargeVmo = 0xFFu;

        /// <summary>Virtual base address reserved for 256 KB per-SIP heap VMO segments.</summary>
        private const ulong SegmentArenaBase = 0x0000_0040_0000_0000UL;

        /// <summary>Byte size of each lazily mapped heap VMO segment (256 KB = 64 pages).</summary>
        private const ulong SegmentBytes = 256UL * 1024UL;

        /// <summary>Maximum number of lazily mapped 256 KB segments per SIP matching the 16 GB arena (0x40_0000_0000..0x44_0000_0000).</summary>
        private const ulong MaxSegments = 65536UL;

        /// <summary>Virtual base address reserved for large (&gt; 64 KB) dedicated-VMO heap blocks.</summary>
        private const ulong LargeArenaBase = 0x0000_0044_0000_0000UL;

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

        /// <summary>Current live allocated bytes tracked across active heap blocks.</summary>
        private static ulong _liveBytes;

        /// <summary>Segregated free-list heads for block sizes 32, 64, 128, 256, 512, 1024, 2048, and 4096 bytes.</summary>
        private static FreeListHeads8 _freeLists;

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
            _liveBytes = 0UL;
            fixed (FreeListHeads8* fl = &_freeLists)
            {
                for (int i = 0; i < 8; i++)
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
            if (totalNeeded <= 4096UL)
            {
                uint sizeClass = SelectSizeClass(totalNeeded, out ulong classBytes);
                result = AllocFromSizeClassLocked(sizeClass, classBytes);
            }
            else if (totalNeeded <= 65536UL)
            {
                result = AllocMediumLocked(totalNeeded);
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
            if (addr < SegmentArenaBase || addr >= 0x0000_0048_0000_0000UL)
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
            if (_liveBytes >= blockSize)
            {
                _liveBytes -= blockSize;
            }
            else
            {
                _liveBytes = 0UL;
            }

            if (sizeClass < 8u)
            {
                fixed (FreeListHeads8* fl = &_freeLists)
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
                if (vmo != 0UL && blockSize >= Page4K)
                {
                    Syscall6(1UL, 0UL, vmo, vaddr, 0UL, blockSize, 0UL, out _, out _);
                    Syscall6(3UL, vmo, 1UL, 0UL, 0UL, 0UL, 0UL, out _, out _);
                }
            }

            ReleaseLock();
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

        /// <summary>Maps a requested total block size onto segregated size class 0..7 (32..4096 bytes).</summary>
        /// <param name="totalBytes">Total size including the 16-byte header.</param>
        /// <param name="classBytes">Receives the exact power-of-two class byte size.</param>
        /// <returns>Zero-based size class index (0..7).</returns>
        private static uint SelectSizeClass(ulong totalBytes, out ulong classBytes)
        {
            ulong size = 32UL;
            uint cls = 0u;
            while (size < totalBytes && cls < 7u)
            {
                size <<= 1;
                cls++;
            }
            classBytes = size;
            return cls;
        }

        /// <summary>Allocates a zeroed block from segregated size class <paramref name="sizeClass"/> while holding <see cref="_heapLock"/>.</summary>
        /// <param name="sizeClass">Size class index (0..7).</param>
        /// <param name="classBytes">Exact byte size of the class including 16-byte header.</param>
        /// <returns>Zeroed payload pointer, or null on OOM.</returns>
        private static byte* AllocFromSizeClassLocked(uint sizeClass, ulong classBytes)
        {
            fixed (FreeListHeads8* fl = &_freeLists)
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

        /// <summary>Allocates a medium (4 KB..64 KB) zeroed block from the active 256 KB segment while holding <see cref="_heapLock"/>.</summary>
        /// <param name="totalBytes">Total 8-byte-aligned size including 16-byte header.</param>
        /// <returns>Zeroed payload pointer, or null on OOM.</returns>
        private static byte* AllocMediumLocked(ulong totalBytes)
        {
            ulong blockBase = BumpAllocLocked(totalBytes);
            if (blockBase == 0UL)
            {
                return null;
            }
            HeapBlockHeader* hdr = (HeapBlockHeader*)blockBase;
            hdr->Magic = LiveMagic;
            hdr->SizeClass = ClassMedium;
            hdr->BlockSize = totalBytes;
            _liveBytes += totalBytes;
            return (byte*)(blockBase + (ulong)sizeof(HeapBlockHeader));
        }

        /// <summary>Allocates a large (&gt; 64 KB) zeroed block backed by a dedicated VMO while holding <see cref="_heapLock"/>.</summary>
        /// <param name="alignedPayload">8-byte-aligned payload length.</param>
        /// <returns>Zeroed payload pointer, or null on OOM.</returns>
        private static byte* AllocLargeVmoLocked(ulong alignedPayload)
        {
            ulong rawTotal = alignedPayload + (ulong)sizeof(LargeBlockHeader);
            ulong vmoBytes = (rawTotal + Page4K - 1UL) & ~(Page4K - 1UL);
            if (vmoBytes < rawTotal)
            {
                return null;
            }

            if (Syscall6(0UL, vmoBytes, 0UL, 0UL, 0UL, 0UL, 0UL, out ulong vmoHandle, out _) != 0L || vmoHandle == 0UL)
            {
                return null;
            }

            ulong targetVaddr = _largeCursor;
            if (targetVaddr < LargeArenaBase || vmoBytes > (LargeArenaLimit - targetVaddr))
            {
                Syscall6(3UL, vmoHandle, 1UL, 0UL, 0UL, 0UL, 0UL, out _, out _);
                return null;
            }
            if (Syscall6(1UL, 0UL, vmoHandle, targetVaddr, 0UL, vmoBytes, 3UL, out ulong mappedVaddr, out _) != 0L)
            {
                Syscall6(3UL, vmoHandle, 1UL, 0UL, 0UL, 0UL, 0UL, out _, out _);
                return null;
            }

            _largeCursor = targetVaddr + vmoBytes;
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
