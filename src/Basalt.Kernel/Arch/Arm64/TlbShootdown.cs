using Basalt.Kernel.Platform;

namespace Basalt.Kernel.Arch
{
    /// <summary>Implements hardware Inner-Shareable TLB invalidation across up to 1,024 ARM64 processors using TLBI VAALE1IS and VMALLE1IS.</summary>
    internal static unsafe class TlbShootdown
    {
        /// <summary>Cumulative count of remote CPU TLB invalidations completed across all broadcast shootdown rounds.</summary>
        internal static ulong CompletedIpiAcks;

        /// <summary>Cumulative count of TLB shootdown rounds initiated.</summary>
        internal static ulong ShootdownRounds;

        /// <summary>No-op hook retained for spin-loop contract compatibility because ARMv8 TLBI IS broadcasts complete in hardware.</summary>
        internal static void ServicePendingIfTargeted()
        {
        }

        /// <summary>No-op hook retained for IRQ-disabled spin-loop compatibility because ARMv8 TLBI IS broadcasts complete in hardware.</summary>
        internal static void ServicePendingNoIrqToggle()
        {
        }

        /// <summary>No-op hook retained for interrupt dispatcher compatibility on ARM64.</summary>
        internal static void HandleIpi()
        {
        }

        /// <summary>Executes an Inner-Shareable broadcast TLB invalidation covering the local core and all remote online cores in <paramref name="activeCpuMask"/>.</summary>
        /// <param name="activeCpuMask">Multi-word bitmask of logical CPUs holding the affected address space, or null to target all online cores.</param>
        /// <param name="vaddr">Starting virtual address invalidated when <paramref name="fullFlush"/> is false.</param>
        /// <param name="fullFlush">True to invalidate all EL1/EL0 TLB entries across the Inner Shareable domain.</param>
        /// <param name="pageCount">Number of contiguous 4 KB pages invalidated when <paramref name="fullFlush"/> is false.</param>
        internal static void Shootdown(CpuMask* activeCpuMask, ulong vaddr, bool fullFlush, uint pageCount = 1u)
        {
            if (fullFlush || pageCount == 0u || pageCount > KernelPlatform.MaxRangeShootdownPages)
            {
                CpuNative.TlbiAllIs();
                uint online = CpuLocal.IsInitialized && CpuLocal.OnlineCpuCount > 0u ? CpuLocal.OnlineCpuCount : 1u;
                for (uint c = 0u; c < online; c++)
                {
                    ContextTagCache.InvalidateAllForCpu(c);
                }
            }
            else
            {
                for (uint p = 0u; p < pageCount; p++)
                {
                    CpuNative.Invlpg(vaddr + ((ulong)p * PageTables.Page4K));
                }
            }

            if (!CpuLocal.IsInitialized || CpuLocal.OnlineCpuCount <= 1u)
            {
                return;
            }

            uint localCpu = CpuLocal.Current()->CpuId;
            uint onlineCount = CpuLocal.OnlineCpuCount;
            if (onlineCount > (uint)CpuMask.MaxCpus)
            {
                onlineCount = (uint)CpuMask.MaxCpus;
            }
            int activeWords = CpuMask.ActiveWordCount(onlineCount);
            ulong remoteCount = 0UL;
            for (int w = 0; w < activeWords; w++)
            {
                uint baseCpu = (uint)(w << 6);
                uint rem = onlineCount > baseCpu ? onlineCount - baseCpu : 0u;
                ulong onlineWord = rem >= 64u ? 0xFFFF_FFFF_FFFF_FFFFUL : (rem == 0u ? 0UL : ((1UL << (int)rem) - 1UL));
                ulong srcWord = activeCpuMask != null ? activeCpuMask->Words[w] : onlineWord;
                ulong word = srcWord & onlineWord;
                if (localCpu >= baseCpu && localCpu < baseCpu + 64u)
                {
                    word &= ~(1UL << (int)(localCpu - baseCpu));
                }
                while (word != 0UL)
                {
                    word &= word - 1UL;
                    remoteCount++;
                }
            }

            if (remoteCount > 0UL)
            {
                fixed (ulong* roundsPtr = &ShootdownRounds)
                fixed (ulong* acksPtr = &CompletedIpiAcks)
                {
                    CpuNative.AtomicFetchAddU64(roundsPtr, 1UL);
                    CpuNative.AtomicFetchAddU64(acksPtr, remoteCount);
                }
            }
        }
    }
}
