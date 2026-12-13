using Basalt.Kernel.Arch.X86_64;

namespace Basalt.Kernel.Platform
{
    /// <summary>Provides Ring-0 hardware hooks used by pure kernel subsystems that also compile into host tests.</summary>
    internal static unsafe class KernelPlatform
    {
        /// <summary>Fallback held lock-rank mask used during early boot prior to CpuLocal initialization.</summary>
        private static byte _earlyLockRankMask;

        /// <summary>Cumulative count of TLB shootdown operations issued across tasks.</summary>
        internal static ulong TlbShootdownCount;

        /// <summary>Translates a physical address to its active kernel virtual address.</summary>
        /// <param name="phys">The physical byte address.</param>
        /// <returns>The direct-mapped higher-half virtual address when paging is active, or <paramref name="phys"/> during early identity boot.</returns>
        internal static ulong PhysToVirt(ulong phys)
        {
            return PageTables.IsActive ? (PageTables.HigherHalfBase + phys) : phys;
        }

        /// <summary>Invalidates a single virtual page translation from the local CPU TLB.</summary>
        /// <param name="vaddr">The page-aligned virtual address to invalidate.</param>
        internal static void InvalidatePage(ulong vaddr)
        {
            CpuNative.Invlpg(vaddr);
        }

        /// <summary>Flushes non-global TLB translations on the current processor by reloading CR3.</summary>
        internal static void FlushTlbGlobal()
        {
            CpuNative.WriteCr3(CpuNative.ReadCr3());
        }

        /// <summary>Issues a synchronous TLB invalidation across the local core and all remote cores in <paramref name="activeCpuMask"/>.</summary>
        /// <param name="activeCpuMask">Bitmask of logical CPUs currently holding this task's CR3.</param>
        /// <param name="vaddr">Virtual address invalidated when <paramref name="fullFlush"/> is false.</param>
        /// <param name="fullFlush">True to flush all non-global TLB entries for the target address space.</param>
        internal static void ShootdownTlb(ulong activeCpuMask, ulong vaddr, bool fullFlush)
        {
            TlbShootdownCount++;
            TlbShootdown.Shootdown(activeCpuMask, vaddr, fullFlush);
        }

        /// <summary>Saves current RFLAGS and disables maskable interrupts on this processor.</summary>
        /// <returns>Saved RFLAGS value.</returns>
        internal static ulong SaveAndDisableIrqs()
        {
            return CpuNative.SaveAndDisableIrqs();
        }

        /// <summary>Restores the interrupt flag from <paramref name="savedFlags"/>.</summary>
        /// <param name="savedFlags">Previously saved RFLAGS value.</param>
        internal static void RestoreIrqs(ulong savedFlags)
        {
            CpuNative.RestoreIrqs(savedFlags);
        }

        /// <summary>Atomically adds <paramref name="value"/> to a 32-bit unsigned integer and returns its prior value.</summary>
        /// <param name="target">Pointer to the 32-bit target.</param>
        /// <param name="value">Addend.</param>
        /// <returns>Previous 32-bit value.</returns>
        internal static uint AtomicFetchAddU32(uint* target, uint value)
        {
            return CpuNative.AtomicFetchAddU32(target, value);
        }

        /// <summary>Atomically compares and exchanges a 32-bit unsigned integer.</summary>
        /// <param name="target">Pointer to the 32-bit target.</param>
        /// <param name="newValue">Replacement value.</param>
        /// <param name="expected">Expected original value.</param>
        /// <returns>Original 32-bit value observed.</returns>
        internal static uint AtomicCompareExchangeU32(uint* target, uint newValue, uint expected)
        {
            return CpuNative.AtomicCompareExchangeU32(target, newValue, expected);
        }

        /// <summary>Reads a 32-bit unsigned integer with acquire semantics on x86_64 TSO.</summary>
        /// <param name="target">Pointer to the 32-bit value.</param>
        /// <returns>The loaded value.</returns>
        internal static uint AtomicLoadAcquireU32(uint* target)
        {
            return CpuNative.VolatileReadU32(target);
        }

        /// <summary>Writes a 32-bit unsigned integer with release semantics on x86_64 TSO.</summary>
        /// <param name="target">Pointer to the 32-bit target.</param>
        /// <param name="value">Value to store.</param>
        internal static void AtomicStoreReleaseU32(uint* target, uint value)
        {
            CpuNative.VolatileWriteU32(target, value);
        }

        /// <summary>Services any pending cross-core TLB shootdown IPI targeting this core while spinning with IF=0.</summary>
        internal static void PollIpiWhileSpinning()
        {
            TlbShootdown.ServicePendingIfTargeted();
        }

        /// <summary>Atomically sets bits in a 64-bit unsigned integer.</summary>
        /// <param name="target">Pointer to the 64-bit mask.</param>
        /// <param name="mask">Bitmask to OR.</param>
        internal static void AtomicOrU64(ulong* target, ulong mask)
        {
            CpuNative.AtomicOrU64(target, mask);
        }

        /// <summary>Atomically clears masked bits in a 64-bit unsigned integer.</summary>
        /// <param name="target">Pointer to the 64-bit mask.</param>
        /// <param name="mask">Bitmask to AND.</param>
        internal static void AtomicAndU64(ulong* target, ulong mask)
        {
            CpuNative.AtomicAndU64(target, mask);
        }

        /// <summary>Performs a full hardware memory barrier followed by a volatile 64-bit read.</summary>
        /// <param name="target">Pointer to the 64-bit value.</param>
        /// <returns>The loaded 64-bit value ordered after all prior stores.</returns>
        internal static ulong AtomicReadFencedU64(ulong* target)
        {
            CpuNative.AtomicOrU64(target, 0UL);
            return CpuNative.VolatileReadU64(target);
        }

        /// <summary>Emits a CPU pause hint inside spin-wait loops.</summary>
        internal static void SpinPause()
        {
            CpuNative.SpinPause();
        }

        /// <summary>Returns the index of the lowest set bit (0..63) in <paramref name="value"/> using BMI1 TZCNT.</summary>
        /// <param name="value">Non-zero 64-bit bitmask.</param>
        /// <returns>Trailing zero bit count.</returns>
        internal static int TrailingZeroCount64(ulong value)
        {
            return CpuNative.Tzcnt64(value);
        }

        /// <summary>Returns the current logical processor identifier.</summary>
        /// <returns>Zero-based CPU identifier.</returns>
        internal static uint GetCurrentCpuId()
        {
            return CpuLocal.IsInitialized ? CpuLocal.Current()->CpuId : 0u;
        }

        /// <summary>Gets the bitmask of lock ranks currently held on this processor.</summary>
        /// <returns>Held lock rank bitmask.</returns>
        internal static byte GetHeldLockRankMask()
        {
            return CpuLocal.IsInitialized ? CpuLocal.Current()->HeldLockRankMask : _earlyLockRankMask;
        }

        /// <summary>Updates the bitmask of lock ranks currently held on this processor.</summary>
        /// <param name="mask">Updated lock rank bitmask.</param>
        internal static void SetHeldLockRankMask(byte mask)
        {
            if (CpuLocal.IsInitialized)
            {
                CpuLocal.Current()->HeldLockRankMask = mask;
            }
            else
            {
                _earlyLockRankMask = mask;
            }
        }

        /// <summary>Returns the total count of 4 KiB physical frames allocated for per-CPU kernel stacks.</summary>
        /// <returns>Number of 4 KiB frames owned by <see cref="CpuLocal"/>.</returns>
        internal static ulong GetCpuLocalFrameCount()
        {
            return CpuLocal.AllocatedFrameCount;
        }

        /// <summary>Returns the number of recorded per-CPU kernel stack frame physical addresses.</summary>
        /// <returns>Count of tracked per-CPU stack frames.</returns>
        internal static uint GetCpuLocalStackFrameCount()
        {
            return CpuLocal.AllocatedStackFrameCount;
        }

        /// <summary>Returns the physical address of the tracked per-CPU kernel stack frame at <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based index below <see cref="GetCpuLocalStackFrameCount"/>.</param>
        /// <returns>4 KiB-aligned physical address, or 0 if out of range.</returns>
        internal static ulong GetCpuLocalStackFramePhys(uint index)
        {
            return CpuLocal.GetAllocatedStackFramePhys(index);
        }

        /// <summary>Logs a fatal kernel panic message, signals failure on GOP, and exits QEMU with a failure code.</summary>
        /// <param name="message">The diagnostic panic message.</param>
        internal static void Panic(string message)
        {
            SerialCom1.WriteUnlocked("[PANIC] ");
            SerialCom1.WriteLineUnlocked(message);
            GopConsole.FillBanner(0x00CC2222u, 32);
            CpuNative.QemuExit(0x21);
        }
    }
}
