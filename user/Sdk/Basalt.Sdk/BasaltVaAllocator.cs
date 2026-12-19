using Basalt.Sdk.Abi;

namespace Basalt.Sdk
{
    /// <summary>Deterministic Ring-3 virtual address allocator for SDK-managed VMO, ring, and BAR mappings.</summary>
    public static class BasaltVaAllocator
    {
        /// <summary>Starting virtual address for SDK-managed Ring-3 mappings (disjoint from image, heap, and legacy manual windows).</summary>
        public const ulong WindowBase = 0x0000_0100_0000_0000UL;

        /// <summary>Exclusive upper virtual address bound of the SDK mapping window.</summary>
        public const ulong WindowLimit = 0x0000_0200_0000_0000UL;

        /// <summary>Default alignment granularity for SDK virtual address allocations (64 KB).</summary>
        public const ulong DefaultAlignment = 65536UL;

        /// <summary>Number of reusable 64 KB scratch slots cached for short-lived SDK I/O transfers.</summary>
        private const int SmallSlotCount = 16;

        /// <summary>Current monotonic allocation cursor inside <see cref="WindowBase"/>..<see cref="WindowLimit"/>.</summary>
        private static ulong _cursor = WindowBase;

        /// <summary>Cached freed 64 KB virtual address windows available for O(1) reuse.</summary>
        private static readonly ulong[] _freeSmall = new ulong[SmallSlotCount];

        /// <summary>Number of valid cached addresses currently stored in <see cref="_freeSmall"/>.</summary>
        private static int _freeSmallCount;

        /// <summary>Allocates a page-aligned virtual address region of at least <paramref name="byteLength"/> bytes.</summary>
        /// <param name="byteLength">Requested byte length (rounded up to 4 KB pages).</param>
        /// <param name="alignment">Power-of-two virtual address alignment (minimum 4 KB, default 64 KB).</param>
        /// <returns>Allocated virtual base address, or 0 if the SDK window is exhausted.</returns>
        public static ulong Allocate(ulong byteLength, ulong alignment = DefaultAlignment)
        {
            ulong size = AlignUp(byteLength == 0UL ? 4096UL : byteLength, 4096UL);
            ulong align = alignment < 4096UL ? 4096UL : alignment;
            if ((align & (align - 1UL)) != 0UL)
            {
                align = DefaultAlignment;
            }

            if (size <= DefaultAlignment && align <= DefaultAlignment && _freeSmallCount > 0)
            {
                _freeSmallCount--;
                ulong reused = _freeSmall[_freeSmallCount];
                _freeSmall[_freeSmallCount] = 0UL;
                return reused;
            }

            ulong alignedStart = AlignUp(_cursor, align);
            ulong stride = AlignUp(size, align < DefaultAlignment ? DefaultAlignment : align);
            if (alignedStart < WindowBase || stride == 0UL || alignedStart > (WindowLimit - stride))
            {
                return 0UL;
            }
            _cursor = alignedStart + stride;
            return alignedStart;
        }

        /// <summary>Returns a previously unmapped virtual address region to the reusable scratch cache when eligible.</summary>
        /// <param name="virtualBase">Base virtual address returned by <see cref="Allocate"/>.</param>
        /// <param name="byteLength">Original mapped byte length.</param>
        public static void Release(ulong virtualBase, ulong byteLength)
        {
            if (virtualBase < WindowBase || virtualBase >= WindowLimit)
            {
                return;
            }
            ulong size = AlignUp(byteLength == 0UL ? 4096UL : byteLength, 4096UL);
            if (size <= DefaultAlignment && (virtualBase & (DefaultAlignment - 1UL)) == 0UL && _freeSmallCount < SmallSlotCount)
            {
                _freeSmall[_freeSmallCount] = virtualBase;
                _freeSmallCount++;
            }
        }

        /// <summary>Rounds <paramref name="value"/> up to the nearest multiple of power-of-two <paramref name="alignment"/>.</summary>
        /// <param name="value">Input unsigned value.</param>
        /// <param name="alignment">Power-of-two alignment boundary.</param>
        /// <returns>Aligned unsigned value.</returns>
        public static ulong AlignUp(ulong value, ulong alignment)
        {
            if (alignment <= 1UL)
            {
                return value;
            }
            ulong mask = alignment - 1UL;
            return (value + mask) & ~mask;
        }

        /// <summary>Resets the allocator cursor and scratch cache (intended exclusively for isolated host unit tests).</summary>
        internal static void ResetForHostTest()
        {
            _cursor = WindowBase;
            for (int i = 0; i < SmallSlotCount; i++)
            {
                _freeSmall[i] = 0UL;
            }
            _freeSmallCount = 0;
        }
    }
}
