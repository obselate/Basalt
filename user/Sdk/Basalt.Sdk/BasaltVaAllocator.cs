using System.Runtime.CompilerServices;
using Basalt.Sdk.Abi;

[assembly: InternalsVisibleTo("Basalt.Kernel.Tests")]

namespace Basalt.Sdk
{
    /// <summary>Thread-safe coalescing Ring-3 virtual address allocator for SDK-managed VMO, ring, and BAR mappings.</summary>
    public static unsafe class BasaltVaAllocator
    {
        /// <summary>Starting virtual address for SDK-managed Ring-3 mappings (disjoint from image, heap, and legacy manual windows).</summary>
        public const ulong WindowBase = 0x0000_0100_0000_0000UL;

        /// <summary>Exclusive upper virtual address bound of the SDK mapping window.</summary>
        public const ulong WindowLimit = 0x0000_0200_0000_0000UL;

        /// <summary>Default alignment granularity for SDK virtual address allocations (64 KB).</summary>
        public const ulong DefaultAlignment = 65536UL;

        /// <summary>Initial capacity of the dynamically growable sorted free-interval arrays.</summary>
        private const int InitialFreeCapacity = 32;

        /// <summary>CAS spinlock word serializing concurrent Ring-3 allocations and releases.</summary>
        private static uint _lock;

        /// <summary>Host-CLR test flag bypassing P/Invoke CAS primitives when sip_abi is absent.</summary>
        private static bool _bypassNativeLock;

        /// <summary>Current monotonic high-water allocation cursor inside <see cref="WindowBase"/>..<see cref="WindowLimit"/>.</summary>
        private static ulong _cursor = WindowBase;

        /// <summary>Sorted starting addresses of freed virtual address intervals.</summary>
        private static ulong[] _freeBases = new ulong[InitialFreeCapacity];

        /// <summary>Byte lengths matching each interval in <see cref="_freeBases"/>.</summary>
        private static ulong[] _freeSizes = new ulong[InitialFreeCapacity];

        /// <summary>Number of active coalesced free intervals.</summary>
        private static int _freeCount;

        /// <summary>Allocates a page-aligned virtual address region of at least <paramref name="byteLength"/> bytes.</summary>
        /// <param name="byteLength">Requested byte length (rounded up to 4 KB pages).</param>
        /// <param name="alignment">Power-of-two virtual address alignment (minimum 4 KB, default 64 KB).</param>
        /// <returns>Allocated virtual base address, or 0 if invalid or exhausted.</returns>
        public static ulong Allocate(ulong byteLength, ulong alignment = DefaultAlignment)
        {
            ulong size = AlignUp(byteLength == 0UL ? 4096UL : byteLength, 4096UL);
            if (size == 0UL)
            {
                return 0UL;
            }
            ulong align = alignment < 4096UL ? 4096UL : alignment;
            if ((align & (align - 1UL)) != 0UL)
            {
                align = DefaultAlignment;
            }
            ulong stride = AlignUp(size, DefaultAlignment);
            if (stride == 0UL)
            {
                return 0UL;
            }

            AcquireLock();
            for (int i = 0; i < _freeCount; i++)
            {
                ulong baseAddr = _freeBases[i];
                ulong intervalSize = _freeSizes[i];
                ulong endAddr = baseAddr + intervalSize;
                ulong alignedStart = AlignUp(baseAddr, align);
                if (alignedStart == 0UL || alignedStart >= endAddr || (endAddr - alignedStart) < stride)
                {
                    continue;
                }
                ulong leading = alignedStart - baseAddr;
                ulong trailing = endAddr - (alignedStart + stride);
                if (leading == 0UL && trailing == 0UL)
                {
                    RemoveFreeAt(i);
                }
                else if (leading == 0UL)
                {
                    _freeBases[i] = alignedStart + stride;
                    _freeSizes[i] = trailing;
                }
                else if (trailing == 0UL)
                {
                    _freeSizes[i] = leading;
                }
                else
                {
                    _freeSizes[i] = leading;
                    InsertFreeAt(i + 1, alignedStart + stride, trailing);
                }
                ReleaseLock();
                return alignedStart;
            }

            ulong cursorStart = AlignUp(_cursor, align);
            if (cursorStart == 0UL || cursorStart < WindowBase || cursorStart > WindowLimit || stride > (WindowLimit - cursorStart))
            {
                ReleaseLock();
                return 0UL;
            }
            if (cursorStart > _cursor)
            {
                InsertCoalesced(_cursor, cursorStart - _cursor);
            }
            _cursor = cursorStart + stride;
            ReleaseLock();
            return cursorStart;
        }

        /// <summary>Returns a previously unmapped virtual address region to the coalescing free-interval table.</summary>
        /// <param name="virtualBase">Base virtual address returned by <see cref="Allocate"/>.</param>
        /// <param name="byteLength">Original mapped byte length.</param>
        public static void Release(ulong virtualBase, ulong byteLength)
        {
            if (virtualBase < WindowBase || virtualBase >= WindowLimit || (virtualBase & 4095UL) != 0UL)
            {
                return;
            }
            ulong rawSize = AlignUp(byteLength == 0UL ? 4096UL : byteLength, 4096UL);
            if (rawSize == 0UL)
            {
                return;
            }
            ulong stride = AlignUp(rawSize, DefaultAlignment);
            if (stride == 0UL || stride > (WindowLimit - virtualBase))
            {
                return;
            }

            AcquireLock();
            if (virtualBase >= _cursor)
            {
                ReleaseLock();
                return;
            }
            if (stride > (_cursor - virtualBase))
            {
                stride = _cursor - virtualBase;
            }
            InsertCoalesced(virtualBase, stride);
            ReleaseLock();
        }

        /// <summary>Rounds <paramref name="value"/> up to the nearest multiple of power-of-two <paramref name="alignment"/> with overflow protection.</summary>
        /// <param name="value">Input unsigned value.</param>
        /// <param name="alignment">Power-of-two alignment boundary.</param>
        /// <returns>Aligned unsigned value, or 0 on overflow or invalid non-power-of-two alignment.</returns>
        public static ulong AlignUp(ulong value, ulong alignment)
        {
            if (alignment <= 1UL)
            {
                return value;
            }
            if ((alignment & (alignment - 1UL)) != 0UL)
            {
                return 0UL;
            }
            ulong mask = alignment - 1UL;
            if (value > (0xFFFF_FFFF_FFFF_FFFFUL - mask))
            {
                return 0UL;
            }
            return (value + mask) & ~mask;
        }

        /// <summary>Resets the allocator cursor, free-interval list, and enables lock bypass for isolated host CLR unit tests.</summary>
        internal static void ResetForHostTest()
        {
            _bypassNativeLock = true;
            _lock = 0U;
            _cursor = WindowBase;
            _freeBases = new ulong[InitialFreeCapacity];
            _freeSizes = new ulong[InitialFreeCapacity];
            _freeCount = 0;
        }

        /// <summary>Gets the current high-water allocation cursor (used by host unit tests).</summary>
        internal static ulong CursorForHostTest => _cursor;

        /// <summary>Acquires the Ring-3 CAS spinlock unless bypassed in host CLR unit tests.</summary>
        private static void AcquireLock()
        {
            if (_bypassNativeLock)
            {
                return;
            }
            AcquireLockNative();
        }

        /// <summary>Acquires the Ring-3 CAS spinlock via `sip_abi` atomic primitives.</summary>
        [MethodImpl(MethodImplOptions.NoInlining)]
        private static void AcquireLockNative()
        {
            fixed (uint* lk = &_lock)
            {
                while (BasaltAbi.AtomicCmpXchgU32((ulong)lk, 0U, 1U) != 0U)
                {
                    BasaltAbi.SpinPause();
                }
            }
        }

        /// <summary>Releases the Ring-3 CAS spinlock with memory fencing unless bypassed in host CLR unit tests.</summary>
        private static void ReleaseLock()
        {
            if (_bypassNativeLock)
            {
                return;
            }
            ReleaseLockNative();
        }

        /// <summary>Releases the Ring-3 CAS spinlock via `sip_abi` memory fencing.</summary>
        [MethodImpl(MethodImplOptions.NoInlining)]
        private static void ReleaseLockNative()
        {
            BasaltAbi.MemoryFence();
            _lock = 0U;
        }

        /// <summary>Inserts a freed interval in sorted order, rejecting duplicates/overlaps, coalescing neighbors, and shrinking <see cref="_cursor"/> when possible.</summary>
        /// <param name="baseAddr">Interval starting virtual address.</param>
        /// <param name="size">Interval length in bytes.</param>
        private static void InsertCoalesced(ulong baseAddr, ulong size)
        {
            ulong endAddr = baseAddr + size;
            int idx = 0;
            while (idx < _freeCount && _freeBases[idx] < baseAddr)
            {
                idx++;
            }
            if (idx > 0)
            {
                ulong prevEnd = _freeBases[idx - 1] + _freeSizes[idx - 1];
                if (baseAddr < prevEnd)
                {
                    return;
                }
            }
            if (idx < _freeCount && endAddr > _freeBases[idx])
            {
                return;
            }

            bool mergeLeft = idx > 0 && (_freeBases[idx - 1] + _freeSizes[idx - 1]) == baseAddr;
            bool mergeRight = idx < _freeCount && endAddr == _freeBases[idx];
            if (mergeLeft && mergeRight)
            {
                _freeSizes[idx - 1] += size + _freeSizes[idx];
                RemoveFreeAt(idx);
                idx--;
            }
            else if (mergeLeft)
            {
                _freeSizes[idx - 1] += size;
                idx--;
            }
            else if (mergeRight)
            {
                _freeBases[idx] = baseAddr;
                _freeSizes[idx] += size;
            }
            else
            {
                InsertFreeAt(idx, baseAddr, size);
            }

            if (_freeCount > 0 && idx == (_freeCount - 1) && (_freeBases[idx] + _freeSizes[idx]) == _cursor)
            {
                _cursor = _freeBases[idx];
                RemoveFreeAt(idx);
            }
        }

        /// <summary>Inserts a free interval entry at <paramref name="index"/>, growing backing arrays if needed.</summary>
        /// <param name="index">Insertion index in [0, _freeCount].</param>
        /// <param name="baseAddr">Interval starting address.</param>
        /// <param name="size">Interval byte length.</param>
        private static void InsertFreeAt(int index, ulong baseAddr, ulong size)
        {
            if (_freeCount >= _freeBases.Length)
            {
                int nextCap = _freeBases.Length * 2;
                ulong[] nextBases = new ulong[nextCap];
                ulong[] nextSizes = new ulong[nextCap];
                for (int i = 0; i < _freeCount; i++)
                {
                    nextBases[i] = _freeBases[i];
                    nextSizes[i] = _freeSizes[i];
                }
                _freeBases = nextBases;
                _freeSizes = nextSizes;
            }
            for (int i = _freeCount; i > index; i--)
            {
                _freeBases[i] = _freeBases[i - 1];
                _freeSizes[i] = _freeSizes[i - 1];
            }
            _freeBases[index] = baseAddr;
            _freeSizes[index] = size;
            _freeCount++;
        }

        /// <summary>Removes the free interval at <paramref name="index"/> while keeping the arrays sorted.</summary>
        /// <param name="index">Valid index in [0, _freeCount - 1].</param>
        private static void RemoveFreeAt(int index)
        {
            _freeCount--;
            for (int i = index; i < _freeCount; i++)
            {
                _freeBases[i] = _freeBases[i + 1];
                _freeSizes[i] = _freeSizes[i + 1];
            }
            _freeBases[_freeCount] = 0UL;
            _freeSizes[_freeCount] = 0UL;
        }
    }
}
