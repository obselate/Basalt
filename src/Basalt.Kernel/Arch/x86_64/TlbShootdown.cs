namespace Basalt.Kernel.Arch.X86_64
{
    /// <summary>Implements deadlock-free synchronous cross-core IPI TLB shootdowns satisfying MEM-05.</summary>
    internal static unsafe class TlbShootdown
    {
        /// <summary>Atomic serialization guard ensuring one active cross-core shootdown round at a time.</summary>
        private static uint _busy;

        /// <summary>Bitmask of logical CPUs that must still flush their local TLB before the current shootdown completes.</summary>
        private static ulong _pendingCpuMask;

        /// <summary>Target virtual page address for single-page INVLPG shootdowns.</summary>
        private static ulong _targetVaddr;

        /// <summary>Non-zero when remote cores must reload CR3 rather than executing single-page INVLPG.</summary>
        private static uint _fullFlush;

        /// <summary>Cumulative count of remote CPU acknowledgements completed across all cross-core shootdown rounds.</summary>
        internal static ulong CompletedIpiAcks;

        /// <summary>Cumulative count of cross-core shootdown rounds initiated.</summary>
        internal static ulong ShootdownRounds;

        /// <summary>Checks whether this core has a pending shootdown bit and immediately flushes its local TLB if targeted.</summary>
        internal static void ServicePendingIfTargeted()
        {
            if (!CpuLocal.IsInitialized)
            {
                return;
            }
            ulong savedFlags = CpuNative.SaveAndDisableIrqs();
            CpuLocalData* cpu = CpuLocal.Current();
            ulong bit = 1UL << (int)cpu->CpuId;
            fixed (ulong* maskPtr = &_pendingCpuMask)
            {
                if ((CpuNative.VolatileReadU64(maskPtr) & bit) != 0)
                {
                    if (_fullFlush != 0)
                    {
                        CpuNative.WriteCr3(CpuNative.ReadCr3());
                    }
                    else
                    {
                        CpuNative.Invlpg(_targetVaddr);
                    }
                    CpuNative.AtomicAndU64(maskPtr, ~bit);
                    cpu->TlbShootdownAckCount++;
                }
            }
            CpuNative.RestoreIrqs(savedFlags);
        }

        /// <summary>Handles an incoming <see cref="LocalApic.VectorTlbShootdown"/> IPI on the target core.</summary>
        internal static void HandleIpi()
        {
            ServicePendingIfTargeted();
        }

        /// <summary>Flushes the local TLB and synchronously invalidates every remote online core present in <paramref name="activeCpuMask"/>.</summary>
        /// <param name="activeCpuMask">Bitmask of logical CPUs holding the affected address space.</param>
        /// <param name="vaddr">Virtual address invalidated when <paramref name="fullFlush"/> is false.</param>
        /// <param name="fullFlush">True to reload CR3 across all targeted cores.</param>
        internal static void Shootdown(ulong activeCpuMask, ulong vaddr, bool fullFlush)
        {
            bool flushLocal = !CpuLocal.IsInitialized || (activeCpuMask & (1UL << (int)CpuLocal.Current()->CpuId)) != 0UL;
            if (flushLocal)
            {
                if (fullFlush)
                {
                    CpuNative.WriteCr3(CpuNative.ReadCr3());
                }
                else
                {
                    CpuNative.Invlpg(vaddr);
                }
            }

            if (!CpuLocal.IsInitialized || CpuLocal.OnlineCpuCount <= 1u)
            {
                return;
            }

            uint localCpu = CpuLocal.Current()->CpuId;
            uint onlineCount = CpuLocal.OnlineCpuCount;
            ulong onlineMask = onlineCount >= 64u ? 0xFFFF_FFFF_FFFF_FFFFUL : ((1UL << (int)onlineCount) - 1UL);
            ulong remoteMask = activeCpuMask & onlineMask & ~(1UL << (int)localCpu);
            if (remoteMask == 0)
            {
                return;
            }

            ulong savedFlags = CpuNative.SaveAndDisableIrqs();
            fixed (uint* busyPtr = &_busy)
            fixed (ulong* maskPtr = &_pendingCpuMask)
            {
                while (CpuNative.AtomicCompareExchangeU32(busyPtr, 1u, 0u) != 0u)
                {
                    ServicePendingIfTargeted();
                    CpuNative.SpinPause();
                }

                _targetVaddr = vaddr;
                _fullFlush = fullFlush ? 1u : 0u;
                CpuNative.VolatileWriteU64(maskPtr, remoteMask);
                ShootdownRounds++;

                ulong remoteCount = 0;
                for (uint c = 0; c < onlineCount; c++)
                {
                    if ((remoteMask & (1UL << (int)c)) != 0)
                    {
                        remoteCount++;
                        LocalApic.SendIpi(CpuLocal.GetCpuSlot(c)->ApicId, LocalApic.VectorTlbShootdown);
                    }
                }

                while (CpuNative.VolatileReadU64(maskPtr) != 0)
                {
                    ServicePendingIfTargeted();
                    CpuNative.SpinPause();
                }

                CompletedIpiAcks += remoteCount;
                CpuNative.VolatileWriteU32(busyPtr, 0u);
            }
            CpuNative.RestoreIrqs(savedFlags);
        }
    }
}
