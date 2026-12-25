using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Platform;

namespace Basalt.Kernel.Arch
{
    /// <summary>Implements deadlock-free synchronous cross-core IPI TLB shootdowns across up to 1,024 CPUs.</summary>
    internal static unsafe class TlbShootdown
    {
        /// <summary>Atomic serialization guard ensuring one active cross-core shootdown round at a time.</summary>
        private static uint _busy;

        /// <summary>Multi-word bitmask of logical CPUs that must still flush their local TLB before the current shootdown completes.</summary>
        private static CpuMask _pendingCpuMask;

        /// <summary>Starting virtual page address for range INVLPG or INVPCID shootdowns.</summary>
        private static ulong _targetVaddr;

        /// <summary>Number of contiguous 4 KB pages to invalidate starting at <see cref="_targetVaddr"/>.</summary>
        private static uint _targetPageCount;

        /// <summary>Non-zero when remote cores must reload CR3 rather than executing range invalidations.</summary>
        private static uint _fullFlush;

        /// <summary>Cumulative count of remote CPU acknowledgements completed across all cross-core shootdown rounds.</summary>
        internal static ulong CompletedIpiAcks;

        /// <summary>Cumulative count of cross-core shootdown rounds initiated.</summary>
        internal static ulong ShootdownRounds;

        /// <summary>Flushes local TLB entries on the executing processor honoring PCID, INVPCID, range invalidation, and paired KPTI user roots.</summary>
        /// <param name="cpu">Executing processor's <see cref="CpuLocalData"/> slot, or null during early boot.</param>
        /// <param name="vaddr">Starting virtual address when <paramref name="fullFlush"/> is false.</param>
        /// <param name="pageCount">Number of contiguous 4 KB pages to invalidate when <paramref name="fullFlush"/> is false.</param>
        /// <param name="fullFlush">True to invalidate all non-global contexts on this processor.</param>
        private static void FlushLocalTlbForShootdown(CpuLocalData* cpu, ulong vaddr, uint pageCount, bool fullFlush)
        {
            if (fullFlush || pageCount == 0u || pageCount > KernelPlatform.MaxRangeShootdownPages)
            {
                if (CpuIdFloor.HasInvpcid)
                {
                    CpuNative.Invpcid(2UL, 0UL, 0UL);
                }
                else
                {
                    CpuNative.WriteCr3(CpuNative.ReadCr3());
                    if (cpu != null && cpu->KptiUserCr3 != 0UL)
                    {
                        cpu->KptiUserCr3 &= ~ContextTagCache.X64Cr3NoFlushBit;
                    }
                }
                if (cpu != null)
                {
                    ContextTagCache.InvalidateAllForCpu(cpu->CpuId);
                }
                return;
            }

            if (CpuIdFloor.HasInvpcid && cpu != null)
            {
                ushort kernelPcid = cpu->ActivePcid;
                ushort userPcid = cpu->ActiveUserPcid;
                for (uint p = 0u; p < pageCount; p++)
                {
                    ulong pageVirt = vaddr + ((ulong)p * PageTables.Page4K);
                    if (kernelPcid != 0)
                    {
                        CpuNative.Invpcid(0UL, kernelPcid, pageVirt);
                    }
                    else
                    {
                        CpuNative.Invlpg(pageVirt);
                    }
                    if (userPcid != 0)
                    {
                        CpuNative.Invpcid(0UL, userPcid, pageVirt);
                    }
                }
            }
            else
            {
                for (uint p = 0u; p < pageCount; p++)
                {
                    CpuNative.Invlpg(vaddr + ((ulong)p * PageTables.Page4K));
                }
                if (cpu != null && cpu->KptiUserCr3 != 0UL)
                {
                    cpu->KptiUserCr3 &= ~ContextTagCache.X64Cr3NoFlushBit;
                }
            }
        }

        /// <summary>Services a pending shootdown bit for this core assuming maskable interrupts are already disabled.</summary>
        internal static void ServicePendingNoIrqToggle()
        {
            if (!CpuLocal.IsInitialized)
            {
                return;
            }
            CpuLocalData* cpu = CpuLocal.Current();
            uint cpuId = cpu->CpuId;
            if (cpuId >= (uint)CpuMask.MaxCpus)
            {
                return;
            }
            int wordIdx = (int)(cpuId >> 6);
            ulong bit = 1UL << (int)(cpuId & 63u);
            fixed (CpuMask* pendingPtr = &_pendingCpuMask)
            {
                ulong* wordPtr = &pendingPtr->Words[wordIdx];
                if ((CpuNative.VolatileReadU64(wordPtr) & bit) != 0UL)
                {
                    FlushLocalTlbForShootdown(cpu, _targetVaddr, _targetPageCount, _fullFlush != 0u);
                    CpuNative.AtomicAndU64(wordPtr, ~bit);
                    cpu->TlbShootdownAckCount++;
                }
            }
        }

        /// <summary>Checks whether this core has a pending shootdown bit and immediately flushes its local TLB if targeted.</summary>
        internal static void ServicePendingIfTargeted()
        {
            if (!CpuLocal.IsInitialized)
            {
                return;
            }
            ulong savedFlags = CpuNative.SaveAndDisableIrqs();
            ServicePendingNoIrqToggle();
            CpuNative.RestoreIrqs(savedFlags);
        }

        /// <summary>Handles an incoming <see cref="LocalApic.VectorTlbShootdown"/> IPI on the target core with IF already clear.</summary>
        internal static void HandleIpi()
        {
            if (CpuLocal.IsInitialized)
            {
                ServicePendingNoIrqToggle();
            }
        }

        /// <summary>Flushes the local TLB and synchronously invalidates every remote online core present in <paramref name="activeCpuMask"/>.</summary>
        /// <param name="activeCpuMask">Multi-word bitmask of logical CPUs holding the affected address space, or null to target all online cores.</param>
        /// <param name="vaddr">Starting virtual address invalidated when <paramref name="fullFlush"/> is false.</param>
        /// <param name="fullFlush">True to reload CR3 across all targeted cores.</param>
        /// <param name="pageCount">Number of contiguous 4 KB pages to invalidate when <paramref name="fullFlush"/> is false.</param>
        internal static void Shootdown(CpuMask* activeCpuMask, ulong vaddr, bool fullFlush, uint pageCount = 1u)
        {
            uint localCpu = CpuLocal.IsInitialized ? CpuLocal.Current()->CpuId : 0u;
            bool flushLocal = !CpuLocal.IsInitialized || activeCpuMask == null || CpuMask.Test(activeCpuMask, localCpu);

            if (!CpuLocal.IsInitialized || CpuLocal.OnlineCpuCount <= 1u)
            {
                if (flushLocal)
                {
                    CpuLocalData* localSlot = CpuLocal.IsInitialized ? CpuLocal.Current() : null;
                    FlushLocalTlbForShootdown(localSlot, vaddr, pageCount, fullFlush);
                }
                return;
            }

            uint onlineCount = CpuLocal.OnlineCpuCount;
            if (onlineCount > (uint)CpuMask.MaxCpus)
            {
                onlineCount = (uint)CpuMask.MaxCpus;
            }
            int activeWords = CpuMask.ActiveWordCount(onlineCount);
            CpuMask remoteMask;
            CpuMask.Clear(&remoteMask, activeWords);
            bool anyRemote = false;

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
                remoteMask.Words[w] = word;
                if (word != 0UL)
                {
                    anyRemote = true;
                }
            }

            if (!anyRemote)
            {
                if (flushLocal)
                {
                    FlushLocalTlbForShootdown(CpuLocal.Current(), vaddr, pageCount, fullFlush);
                }
                return;
            }

            ulong savedFlags = CpuNative.SaveAndDisableIrqs();
            fixed (uint* busyPtr = &_busy)
            fixed (CpuMask* pendingPtr = &_pendingCpuMask)
            {
                while (CpuNative.AtomicCompareExchangeU32(busyPtr, 1u, 0u) != 0u)
                {
                    ServicePendingNoIrqToggle();
                    CpuNative.SpinPause();
                }

                _targetVaddr = vaddr;
                _targetPageCount = pageCount;
                _fullFlush = fullFlush ? 1u : 0u;
                for (int w = 0; w < activeWords; w++)
                {
                    CpuNative.VolatileWriteU64(&pendingPtr->Words[w], remoteMask.Words[w]);
                }
                ShootdownRounds++;

                ulong remoteCount = 0;
                for (int w = 0; w < activeWords; w++)
                {
                    ulong bits = remoteMask.Words[w];
                    while (bits != 0UL)
                    {
                        bits &= bits - 1UL;
                        remoteCount++;
                    }
                }

                if (remoteCount > 1UL && remoteCount == (ulong)(onlineCount - 1u))
                {
                    LocalApic.SendIpiAllExcludingSelf(LocalApic.VectorTlbShootdown);
                }
                else
                {
                    for (int w = 0; w < activeWords; w++)
                    {
                        ulong bits = remoteMask.Words[w];
                        uint baseCpu = (uint)(w << 6);
                        while (bits != 0UL)
                        {
                            int tz = CpuNative.Tzcnt64(bits);
                            bits &= bits - 1UL;
                            uint c = baseCpu + (uint)tz;
                            CpuLocalData* target = CpuLocal.GetCpuSlot(c);
                            if (target != null)
                            {
                                LocalApic.SendIpi(target->ApicId, LocalApic.VectorTlbShootdown);
                            }
                        }
                    }
                }

                if (flushLocal)
                {
                    FlushLocalTlbForShootdown(CpuLocal.Current(), vaddr, pageCount, fullFlush);
                }

                while (true)
                {
                    bool done = true;
                    for (int w = 0; w < activeWords; w++)
                    {
                        if (CpuNative.VolatileReadU64(&pendingPtr->Words[w]) != 0UL)
                        {
                            done = false;
                            break;
                        }
                    }
                    if (done)
                    {
                        break;
                    }
                    ServicePendingNoIrqToggle();
                    CpuNative.SpinPause();
                }

                CompletedIpiAcks += remoteCount;
                CpuNative.VolatileWriteU32(busyPtr, 0u);
            }
            CpuNative.RestoreIrqs(savedFlags);
        }
    }
}
