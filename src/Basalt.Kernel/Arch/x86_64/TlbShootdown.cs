using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;

namespace Basalt.Kernel.Arch
{
    /// <summary>Holds one initiator processor's cache-line-isolated TLB shootdown request and pending remote CPU acknowledgement mask.</summary>
    [StructLayout(LayoutKind.Explicit, Size = 192)]
    internal struct ShootdownMailbox
    {
        /// <summary>Starting virtual page address for range INVLPG or INVPCID shootdowns.</summary>
        [FieldOffset(0x00)]
        internal ulong TargetVaddr;

        /// <summary>Number of contiguous 4 KB pages to invalidate starting at <see cref="TargetVaddr"/>.</summary>
        [FieldOffset(0x08)]
        internal uint TargetPageCount;

        /// <summary>Non-zero when remote cores must execute a full non-global TLB flush rather than range invalidations.</summary>
        [FieldOffset(0x0C)]
        internal uint FullFlush;

        /// <summary>Multi-word bitmask of remote logical CPUs that have not yet acknowledged this initiator's shootdown.</summary>
        [FieldOffset(0x40)]
        internal CpuMask PendingCpuMask;
    }

    /// <summary>Implements concurrent deadlock-free synchronous cross-core IPI TLB shootdowns across up to 1,024 CPUs using per-initiator mailboxes.</summary>
    internal static unsafe class TlbShootdown
    {
        /// <summary>Static shootdown mailbox owned by logical processor 0.</summary>
        private static ShootdownMailbox _bspMailbox;

        /// <summary>Physical base address of the permanently carved AP shootdown mailbox array for CPUs 1..CapacityCpuCount-1.</summary>
        private static ulong _apMailboxesPhys;

        /// <summary>Logical CPU capacity currently backed by <see cref="_bspMailbox"/> and <see cref="_apMailboxesPhys"/>.</summary>
        private static uint _capacityCpuCount = 1u;

        /// <summary>Multi-word bitmask of initiator CPUs currently publishing an active TLB shootdown mailbox.</summary>
        private static CpuMask _activeInitiators;

        /// <summary>Cumulative count of remote CPU acknowledgements completed across all cross-core shootdown rounds.</summary>
        internal static ulong CompletedIpiAcks;

        /// <summary>Cumulative count of cross-core shootdown rounds initiated.</summary>
        internal static ulong ShootdownRounds;

        /// <summary>Permanently carves per-initiator shootdown mailboxes for APs up to <paramref name="totalCpuCount"/>.</summary>
        /// <param name="totalCpuCount">Total logical processors discovered (1 to <see cref="CpuMask.MaxCpus"/>).</param>
        /// <returns>True when shootdown mailboxes for all processors are ready.</returns>
        internal static bool EnsureCapacityForCpus(uint totalCpuCount)
        {
            if (totalCpuCount <= 1u)
            {
                if (_capacityCpuCount < 1u)
                {
                    _capacityCpuCount = 1u;
                }
                return true;
            }
            if (totalCpuCount > (uint)CpuMask.MaxCpus)
            {
                totalCpuCount = (uint)CpuMask.MaxCpus;
            }
            if (_capacityCpuCount >= totalCpuCount && _apMailboxesPhys != 0UL)
            {
                return true;
            }
            uint apCount = totalCpuCount - 1u;
            ulong bytes = (ulong)apCount * (ulong)sizeof(ShootdownMailbox);
            ulong phys = PhysicalAllocator.CarvePermanentArenaBytes(bytes);
            if (phys == 0UL)
            {
                return false;
            }
            _apMailboxesPhys = phys;
            _capacityCpuCount = totalCpuCount;
            return true;
        }

        /// <summary>Returns the <see cref="ShootdownMailbox"/> dedicated to initiator processor <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <returns>Pointer to the initiator mailbox, or null if out of range.</returns>
        private static ShootdownMailbox* GetMailbox(uint cpuId)
        {
            if (cpuId == 0u)
            {
                fixed (ShootdownMailbox* bsp = &_bspMailbox)
                {
                    return bsp;
                }
            }
            if (_apMailboxesPhys == 0UL || cpuId >= _capacityCpuCount)
            {
                return null;
            }
            return ((ShootdownMailbox*)PhysicalAllocator.PhysToVirt(_apMailboxesPhys)) + (cpuId - 1u);
        }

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

        /// <summary>Services all pending shootdown mailbox requests targeting this core assuming maskable interrupts are already disabled.</summary>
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
            uint onlineCount = CpuLocal.OnlineCpuCount;
            if (onlineCount > (uint)CpuMask.MaxCpus)
            {
                onlineCount = (uint)CpuMask.MaxCpus;
            }
            int activeWords = CpuMask.ActiveWordCount(onlineCount);
            bool didFullFlush = false;

            fixed (CpuMask* activePtr = &_activeInitiators)
            {
                for (int w = 0; w < activeWords; w++)
                {
                    ulong initiators = CpuNative.VolatileReadU64(&activePtr->Words[w]);
                    uint baseCpu = (uint)(w << 6);
                    while (initiators != 0UL)
                    {
                        int tz = CpuNative.Tzcnt64(initiators);
                        initiators &= initiators - 1UL;
                        uint initiatorCpu = baseCpu + (uint)tz;
                        if (initiatorCpu == cpuId)
                        {
                            continue;
                        }
                        ShootdownMailbox* mbox = GetMailbox(initiatorCpu);
                        if (mbox == null)
                        {
                            continue;
                        }
                        ulong* wordPtr = &mbox->PendingCpuMask.Words[wordIdx];
                        if ((CpuNative.VolatileReadU64(wordPtr) & bit) != 0UL)
                        {
                            ulong vaddr = CpuNative.VolatileReadU64(&mbox->TargetVaddr);
                            uint pages = CpuNative.VolatileReadU32(&mbox->TargetPageCount);
                            bool full = CpuNative.VolatileReadU32(&mbox->FullFlush) != 0u;
                            bool isFull = full || pages == 0u || pages > KernelPlatform.MaxRangeShootdownPages;
                            if (!didFullFlush)
                            {
                                FlushLocalTlbForShootdown(cpu, vaddr, pages, isFull);
                                if (isFull)
                                {
                                    didFullFlush = true;
                                }
                            }
                            CpuNative.AtomicAndU64(wordPtr, ~bit);
                            cpu->TlbShootdownAckCount++;
                        }
                    }
                }
            }
        }

        /// <summary>Checks whether this core has any pending shootdown request and immediately flushes its local TLB if targeted.</summary>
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
            uint initiatorWord = localCpu >> 6;
            ulong initiatorBit = 1UL << (int)(localCpu & 63u);
            ShootdownMailbox* mbox = GetMailbox(localCpu);
            if (mbox == null)
            {
                if (flushLocal)
                {
                    FlushLocalTlbForShootdown(CpuLocal.Current(), vaddr, pageCount, fullFlush);
                }
                CpuNative.RestoreIrqs(savedFlags);
                return;
            }

            CpuNative.VolatileWriteU64(&mbox->TargetVaddr, vaddr);
            CpuNative.VolatileWriteU32(&mbox->TargetPageCount, pageCount);
            CpuNative.VolatileWriteU32(&mbox->FullFlush, fullFlush ? 1u : 0u);
            for (int w = 0; w < activeWords; w++)
            {
                CpuNative.VolatileWriteU64(&mbox->PendingCpuMask.Words[w], remoteMask.Words[w]);
            }

            fixed (CpuMask* activePtr = &_activeInitiators)
            fixed (ulong* roundsPtr = &ShootdownRounds)
            fixed (ulong* acksPtr = &CompletedIpiAcks)
            {
                CpuNative.AtomicOrU64(&activePtr->Words[initiatorWord], initiatorBit);
                CpuNative.AtomicFetchAddU64(roundsPtr, 1UL);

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
                        if (CpuNative.VolatileReadU64(&mbox->PendingCpuMask.Words[w]) != 0UL)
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

                CpuNative.AtomicAndU64(&activePtr->Words[initiatorWord], ~initiatorBit);
                CpuNative.AtomicFetchAddU64(acksPtr, remoteCount);
            }
            CpuNative.RestoreIrqs(savedFlags);
        }
    }
}
