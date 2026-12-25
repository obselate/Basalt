using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Basalt.Kernel.Platform;

namespace Basalt.Kernel.Arch
{
    /// <summary>Represents a multi-word logical processor bitmask supporting up to 1,024 CPUs with zero-XMM integer operations.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct CpuMask
    {
        /// <summary>Maximum number of logical processors representable in one bitmask.</summary>
        internal const int MaxCpus = 1024;

        /// <summary>Number of 64-bit bitmask words backing <see cref="MaxCpus"/> logical processors.</summary>
        internal const int WordCount = MaxCpus / 64;

        /// <summary>Sixteen 64-bit bitmask words covering logical processors 0 through 1023.</summary>
        internal fixed ulong Words[WordCount];

        /// <summary>Computes the active 64-bit word count covering <paramref name="cpuCount"/> logical processors.</summary>
        /// <param name="cpuCount">Online logical processor count.</param>
        /// <returns>Word count in the inclusive range 1 to <see cref="WordCount"/>.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static int ActiveWordCount(uint cpuCount)
        {
            if (cpuCount == 0u)
            {
                return 1;
            }
            int words = (int)((cpuCount + 63u) >> 6);
            if (words < 1)
            {
                return 1;
            }
            return words > WordCount ? WordCount : words;
        }

        /// <summary>Clears <paramref name="wordCount"/> words of <paramref name="mask"/> using an explicit integer loop with zero XMM registers.</summary>
        /// <param name="mask">Target CPU bitmask.</param>
        /// <param name="wordCount">Number of 64-bit words to clear.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void Clear(CpuMask* mask, int wordCount = WordCount)
        {
            int limit = wordCount > WordCount ? WordCount : wordCount;
            for (int i = 0; i < limit; i++)
            {
                mask->Words[i] = 0UL;
            }
        }

        /// <summary>Sets bits 0 through <paramref name="cpuCount"/> minus one in <paramref name="mask"/>.</summary>
        /// <param name="mask">Target CPU bitmask.</param>
        /// <param name="cpuCount">Number of logical processors to mark present.</param>
        internal static void SetAllOnline(CpuMask* mask, uint cpuCount)
        {
            Clear(mask, WordCount);
            uint limit = cpuCount > (uint)MaxCpus ? (uint)MaxCpus : cpuCount;
            int fullWords = (int)(limit >> 6);
            for (int w = 0; w < fullWords; w++)
            {
                mask->Words[w] = 0xFFFF_FFFF_FFFF_FFFFUL;
            }
            uint rem = limit & 63u;
            if (rem != 0u && fullWords < WordCount)
            {
                mask->Words[fullWords] = (1UL << (int)rem) - 1UL;
            }
        }

        /// <summary>Atomically sets the bit corresponding to <paramref name="cpuId"/>.</summary>
        /// <param name="mask">Target CPU bitmask.</param>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void AtomicSet(CpuMask* mask, uint cpuId)
        {
            if (cpuId >= (uint)MaxCpus)
            {
                return;
            }
            KernelPlatform.AtomicOrU64(&mask->Words[(int)(cpuId >> 6)], 1UL << (int)(cpuId & 63u));
        }

        /// <summary>Atomically clears the bit corresponding to <paramref name="cpuId"/>.</summary>
        /// <param name="mask">Target CPU bitmask.</param>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void AtomicClear(CpuMask* mask, uint cpuId)
        {
            if (cpuId >= (uint)MaxCpus)
            {
                return;
            }
            KernelPlatform.AtomicAndU64(&mask->Words[(int)(cpuId >> 6)], ~(1UL << (int)(cpuId & 63u)));
        }

        /// <summary>Atomically tests whether the bit for <paramref name="cpuId"/> is set using acquire semantics.</summary>
        /// <param name="mask">Source CPU bitmask.</param>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <returns>True when the processor bit is set.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool AtomicTest(CpuMask* mask, uint cpuId)
        {
            if (cpuId >= (uint)MaxCpus)
            {
                return false;
            }
            ulong word = KernelPlatform.AtomicLoadAcquireU64(&mask->Words[(int)(cpuId >> 6)]);
            return (word & (1UL << (int)(cpuId & 63u))) != 0UL;
        }

        /// <summary>Tests whether the bit for <paramref name="cpuId"/> is set in a local snapshot.</summary>
        /// <param name="mask">Source CPU bitmask snapshot.</param>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <returns>True when the processor bit is set.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool Test(CpuMask* mask, uint cpuId)
        {
            if (cpuId >= (uint)MaxCpus)
            {
                return false;
            }
            return (mask->Words[(int)(cpuId >> 6)] & (1UL << (int)(cpuId & 63u))) != 0UL;
        }

        /// <summary>Performs a fenced read across <paramref name="wordCount"/> words and returns true when every bit is zero.</summary>
        /// <param name="mask">Source CPU bitmask.</param>
        /// <param name="wordCount">Number of active words to inspect.</param>
        /// <returns>True when no processor bit is set.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool IsEmptyFenced(CpuMask* mask, int wordCount)
        {
            int limit = wordCount > WordCount ? WordCount : wordCount;
            for (int w = 0; w < limit; w++)
            {
                if (KernelPlatform.AtomicReadFencedU64(&mask->Words[w]) != 0UL)
                {
                    return false;
                }
            }
            return true;
        }

        /// <summary>Reports whether any active word in a local snapshot contains a set bit.</summary>
        /// <param name="mask">Source CPU bitmask snapshot.</param>
        /// <param name="wordCount">Number of active words to inspect.</param>
        /// <returns>True when at least one processor bit is set.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool IsAnySet(CpuMask* mask, int wordCount)
        {
            int limit = wordCount > WordCount ? WordCount : wordCount;
            for (int w = 0; w < limit; w++)
            {
                if (mask->Words[w] != 0UL)
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>Fenced-reads <paramref name="src"/> and ORs all active words into <paramref name="dst"/>.</summary>
        /// <param name="dst">Destination cumulative bitmask.</param>
        /// <param name="src">Source atomic bitmask.</param>
        /// <param name="wordCount">Number of active words to merge.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void OrFencedInto(CpuMask* dst, CpuMask* src, int wordCount)
        {
            int limit = wordCount > WordCount ? WordCount : wordCount;
            for (int w = 0; w < limit; w++)
            {
                dst->Words[w] |= KernelPlatform.AtomicReadFencedU64(&src->Words[w]);
            }
        }

        /// <summary>Copies <paramref name="wordCount"/> active words from <paramref name="src"/> into <paramref name="dst"/> using pure scalar loads and stores.</summary>
        /// <param name="dst">Destination CPU bitmask.</param>
        /// <param name="src">Source CPU bitmask.</param>
        /// <param name="wordCount">Number of active 64-bit words to copy.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void Copy(CpuMask* dst, CpuMask* src, int wordCount)
        {
            int limit = wordCount > WordCount ? WordCount : wordCount;
            for (int w = 0; w < limit; w++)
            {
                dst->Words[w] = src->Words[w];
            }
        }

        /// <summary>Reports whether a local snapshot contains any set CPU bit other than <paramref name="localCpu"/>.</summary>
        /// <param name="mask">Source CPU bitmask snapshot.</param>
        /// <param name="localCpu">Logical processor index excluded from the check, or <see cref="MaxCpus"/> to exclude none.</param>
        /// <param name="wordCount">Number of active words to inspect.</param>
        /// <returns>True when at least one other logical processor bit is set.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool HasAnyOtherCpu(CpuMask* mask, uint localCpu, int wordCount)
        {
            int limit = wordCount > WordCount ? WordCount : wordCount;
            int exWord = localCpu < (uint)MaxCpus ? (int)(localCpu >> 6) : -1;
            ulong exBit = localCpu < (uint)MaxCpus ? (1UL << (int)(localCpu & 63u)) : 0UL;
            for (int w = 0; w < limit; w++)
            {
                ulong v = mask->Words[w];
                if (w == exWord)
                {
                    v &= ~exBit;
                }
                if (v != 0UL)
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>Performs a fenced read across <paramref name="wordCount"/> words and reports whether any CPU other than <paramref name="excludeCpuId"/> is set.</summary>
        /// <param name="mask">Source atomic CPU bitmask.</param>
        /// <param name="excludeCpuId">Logical processor index excluded from the check, or <see cref="MaxCpus"/> to exclude none.</param>
        /// <param name="wordCount">Number of active words to inspect.</param>
        /// <returns>True when at least one other logical processor bit is set.</returns>
        internal static bool HasAnyOtherCpuFenced(CpuMask* mask, uint excludeCpuId, int wordCount)
        {
            int limit = wordCount > WordCount ? WordCount : wordCount;
            int exWord = excludeCpuId < (uint)MaxCpus ? (int)(excludeCpuId >> 6) : -1;
            ulong exBit = excludeCpuId < (uint)MaxCpus ? (1UL << (int)(excludeCpuId & 63u)) : 0UL;
            for (int w = 0; w < limit; w++)
            {
                ulong v = KernelPlatform.AtomicReadFencedU64(&mask->Words[w]);
                if (w == exWord)
                {
                    v &= ~exBit;
                }
                if (v != 0UL)
                {
                    return true;
                }
            }
            return false;
        }
    }
}
