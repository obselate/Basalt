using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Basalt.Kernel.Arch;
using Basalt.Kernel.Io;

namespace Basalt.Kernel.Platform
{
    /// <summary>Provides Ring-0 hardware hooks used by pure kernel subsystems that also compile into host tests.</summary>
    internal static unsafe class KernelPlatform
    {
        /// <summary>Wraps a 32-bit unsigned integer with C# volatile acquire and release semantics for inline TSO access.</summary>
        [StructLayout(LayoutKind.Sequential)]
        private struct VolatileCellU32
        {
            /// <summary>Volatile 32-bit unsigned integer field.</summary>
            internal volatile uint Value;
        }

        /// <summary>Fallback held lock-rank mask used during early boot prior to CpuLocal initialization.</summary>
        private static byte _earlyLockRankMask;

        /// <summary>Cumulative count of TLB shootdown operations issued across tasks.</summary>
        internal static ulong TlbShootdownCount;

        /// <summary>True when bare-metal halt or panic paths should issue a hardware reset after displaying status.</summary>
        internal static bool RebootOnHalt;

        /// <summary>Translates a physical address to its active kernel virtual address.</summary>
        /// <param name="phys">The physical byte address.</param>
        /// <returns>The direct-mapped higher-half virtual address when paging is active, or <paramref name="phys"/> during early identity boot.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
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

        /// <summary>Zero-fills a 4 KB page at virtual address <paramref name="virtAddr"/> using REP STOSQ.</summary>
        /// <param name="virtAddr">Virtual address of the 4 KB page to clear.</param>
        internal static void ZeroPage4K(ulong virtAddr)
        {
            CpuNative.ZeroPage4K(virtAddr);
        }

        /// <summary>Reports whether <paramref name="pml4Phys"/> is currently active in CR3 on this processor.</summary>
        /// <param name="pml4Phys">Physical address of a task or kernel PML4.</param>
        /// <returns>True when local TLB invalidations apply to <paramref name="pml4Phys"/>.</returns>
        internal static bool IsActiveCr3(ulong pml4Phys)
        {
            return !CpuLocal.IsInitialized || CpuLocal.Current()->ActiveCr3 == pml4Phys;
        }

        /// <summary>Maximum number of contiguous 4 KB pages invalidated individually before escalating to a full non-global TLB flush.</summary>
        internal const uint MaxRangeShootdownPages = 32u;

        /// <summary>Flushes non-global TLB translations on the current processor and invalidates cached context tags.</summary>
        internal static void FlushTlbGlobal()
        {
            ArchHal.FlushTlbLocalAll();
        }

        /// <summary>Reports whether a synchronous local range shootdown leaves the executing CPU's cached context tag coherent.</summary>
        /// <returns>True when local context-tag preservation after a range shootdown is architecturally exact.</returns>
        internal static bool CanPreserveLocalContextTagAfterRangeShootdown()
        {
            return ArchHal.CanPreserveLocalContextTagAfterRangeShootdown();
        }

        /// <summary>Issues a synchronous TLB invalidation across the local core and all remote cores in <paramref name="activeCpuMask"/>.</summary>
        /// <param name="activeCpuMask">Multi-word bitmask of logical CPUs currently holding this task's CR3.</param>
        /// <param name="vaddr">Starting virtual address invalidated when <paramref name="fullFlush"/> is false.</param>
        /// <param name="fullFlush">True to flush all non-global TLB entries for the target address space.</param>
        /// <param name="pageCount">Number of contiguous 4 KB pages invalidated starting at <paramref name="vaddr"/> when <paramref name="fullFlush"/> is false.</param>
        internal static void ShootdownTlb(CpuMask* activeCpuMask, ulong vaddr, bool fullFlush, uint pageCount = 1u)
        {
            TlbShootdownCount++;
            TlbShootdown.Shootdown(activeCpuMask, vaddr, fullFlush, pageCount);
        }

        /// <summary>Returns the number of online logical processors initialized by SMP bring-up (at least 1).</summary>
        /// <returns>Online logical processor count.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static uint GetOnlineCpuCount()
        {
            return CpuLocal.OnlineCpuCount > 0u ? CpuLocal.OnlineCpuCount : 1u;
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
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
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
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static uint AtomicLoadAcquireU32(uint* target)
        {
            return ((VolatileCellU32*)target)->Value;
        }

        /// <summary>Writes a 32-bit unsigned integer with release semantics on x86_64 TSO.</summary>
        /// <param name="target">Pointer to the 32-bit target.</param>
        /// <param name="value">Value to store.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void AtomicStoreReleaseU32(uint* target, uint value)
        {
            ((VolatileCellU32*)target)->Value = value;
        }

        /// <summary>Reads a 64-bit unsigned integer with acquire semantics on x86_64 TSO.</summary>
        /// <param name="target">Pointer to the 64-bit value.</param>
        /// <returns>The loaded 64-bit value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static ulong AtomicLoadAcquireU64(ulong* target)
        {
            return CpuNative.VolatileReadU64(target);
        }

        /// <summary>Writes a 64-bit unsigned integer with release semantics on x86_64 TSO.</summary>
        /// <param name="target">Pointer to the 64-bit target.</param>
        /// <param name="value">Value to store.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void AtomicStoreReleaseU64(ulong* target, ulong value)
        {
            CpuNative.VolatileWriteU64(target, value);
        }

        /// <summary>Services any pending cross-core TLB shootdown IPI targeting this core while spinning.</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void PollIpiWhileSpinning()
        {
            TlbShootdown.ServicePendingIfTargeted();
        }

        /// <summary>Services any pending cross-core TLB shootdown IPI targeting this core while spinning with maskable interrupts already disabled.</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void PollIpiWhileSpinningIrqsDisabled()
        {
            TlbShootdown.ServicePendingNoIrqToggle();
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
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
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

        /// <summary>Returns the total count of 4 KB physical frames allocated for per-CPU kernel stacks.</summary>
        /// <returns>Number of 4 KB frames owned by <see cref="CpuLocal"/>.</returns>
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
        /// <returns>4 KB-aligned physical address, or 0 if out of range.</returns>
        internal static ulong GetCpuLocalStackFramePhys(uint index)
        {
            return CpuLocal.GetAllocatedStackFramePhys(index);
        }

        /// <summary>Reads a volatile 8-bit hardware MMIO register at physical address <paramref name="physAddr"/>.</summary>
        /// <param name="physAddr">Physical byte address.</param>
        /// <returns>The 8-bit register value.</returns>
        internal static byte ReadMmioU8(ulong physAddr)
        {
            return CpuNative.VolatileReadU8((byte*)PhysToVirt(physAddr));
        }

        /// <summary>Reads a volatile 16-bit hardware MMIO register at physical address <paramref name="physAddr"/>.</summary>
        /// <param name="physAddr">2-byte-aligned physical address.</param>
        /// <returns>The 16-bit register value.</returns>
        internal static ushort ReadMmioU16(ulong physAddr)
        {
            return CpuNative.VolatileReadU16((ushort*)PhysToVirt(physAddr));
        }

        /// <summary>Reads a volatile 32-bit hardware MMIO register at physical address <paramref name="physAddr"/>.</summary>
        /// <param name="physAddr">4-byte-aligned physical address.</param>
        /// <returns>The 32-bit register value.</returns>
        internal static uint ReadMmioU32(ulong physAddr)
        {
            return CpuNative.VolatileReadU32((uint*)PhysToVirt(physAddr));
        }

        /// <summary>Reads a volatile 64-bit hardware MMIO register at physical address <paramref name="physAddr"/>.</summary>
        /// <param name="physAddr">8-byte-aligned physical address.</param>
        /// <returns>The 64-bit register value.</returns>
        internal static ulong ReadMmioU64(ulong physAddr)
        {
            return CpuNative.VolatileReadU64((ulong*)PhysToVirt(physAddr));
        }

        /// <summary>Writes a volatile 8-bit hardware MMIO register at physical address <paramref name="physAddr"/>.</summary>
        /// <param name="physAddr">Physical byte address.</param>
        /// <param name="value">8-bit value to store.</param>
        internal static void WriteMmioU8(ulong physAddr, byte value)
        {
            CpuNative.VolatileWriteU8((byte*)PhysToVirt(physAddr), value);
        }

        /// <summary>Writes a volatile 16-bit hardware MMIO register at physical address <paramref name="physAddr"/>.</summary>
        /// <param name="physAddr">2-byte-aligned physical address.</param>
        /// <param name="value">16-bit value to store.</param>
        internal static void WriteMmioU16(ulong physAddr, ushort value)
        {
            CpuNative.VolatileWriteU16((ushort*)PhysToVirt(physAddr), value);
        }

        /// <summary>Writes a volatile 32-bit hardware MMIO register at physical address <paramref name="physAddr"/>.</summary>
        /// <param name="physAddr">4-byte-aligned physical address.</param>
        /// <param name="value">32-bit value to store.</param>
        internal static void WriteMmioU32(ulong physAddr, uint value)
        {
            CpuNative.VolatileWriteU32((uint*)PhysToVirt(physAddr), value);
        }

        /// <summary>Writes a volatile 64-bit hardware MMIO register at physical address <paramref name="physAddr"/>.</summary>
        /// <param name="physAddr">8-byte-aligned physical address.</param>
        /// <param name="value">64-bit value to store.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void WriteMmioU64(ulong physAddr, ulong value)
        {
            CpuNative.VolatileWriteU64((ulong*)PhysToVirt(physAddr), value);
        }

        /// <summary>Flushes a modified IOMMU translation table cache line when hardware page-walk coherency is absent.</summary>
        /// <param name="virtAddr">Virtual address inside the modified table entry.</param>
        /// <param name="coherent">True when hardware IOMMU page walks snoop CPU caches.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void FlushCacheLineIfNeeded(ulong virtAddr, bool coherent)
        {
            ArchHal.FlushIommuTableCacheLine(virtAddr, coherent);
        }

        /// <summary>Updates hardware IOMMU context or device-table entry for <paramref name="bdf"/> and completes synchronous context and IOTLB invalidation.</summary>
        /// <param name="unitIndex">Owning IOMMU hardware unit index.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function requester identifier.</param>
        /// <param name="domainId">Non-zero hardware domain identifier.</param>
        /// <param name="slptRootPhys">4 KB physical root address of the device second-level page table, or 0 when clearing.</param>
        /// <param name="agawCode">VT-d address-width code (1 for 39-bit 3-level, 2 for 48-bit 4-level).</param>
        /// <param name="present">True to install the active domain translation, or false to clear to default-deny.</param>
        /// <returns>True once hardware confirmed completion of context and IOTLB invalidation.</returns>
        internal static bool IommuSyncDomain(
            byte unitIndex,
            ushort bdf,
            ushort domainId,
            ulong slptRootPhys,
            byte agawCode,
            bool present)
        {
            return ArchHal.IommuSyncDomain(unitIndex, bdf, domainId, slptRootPhys, agawCode, present);
        }

        /// <summary>Executes a synchronous hardware IOTLB invalidation for <paramref name="domainId"/> on <paramref name="unitIndex"/>.</summary>
        /// <param name="unitIndex">Owning IOMMU hardware unit index.</param>
        /// <param name="domainId">Non-zero hardware domain identifier.</param>
        /// <returns>True once hardware confirmed IOTLB invalidation completion.</returns>
        internal static bool IommuSyncIotlb(byte unitIndex, ushort domainId)
        {
            return ArchHal.IommuSyncIotlb(unitIndex, domainId);
        }

        /// <summary>Executes a page-selective or domain-selective synchronous IOTLB invalidation for a DMA mapping update.</summary>
        /// <param name="unitIndex">Owning IOMMU hardware unit index.</param>
        /// <param name="domainId">Non-zero hardware domain identifier.</param>
        /// <param name="iova">4 KB-aligned starting I/O virtual address.</param>
        /// <param name="pageCount">Number of contiguous 4 KB pages affected.</param>
        /// <param name="wasPresent">True when removing or replacing an existing mapping, or false for a newly mapped range.</param>
        /// <returns>True once hardware confirmed completion or no flush was required.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool IommuSyncIotlbRange(byte unitIndex, ushort domainId, ulong iova, uint pageCount, bool wasPresent)
        {
            return ArchHal.IommuSyncIotlbRange(unitIndex, domainId, iova, pageCount, wasPresent);
        }

        /// <summary>Programs an IOMMU interrupt-remapping entry, flushes IEC synchronously, and updates the hardware MSI-X table entry.</summary>
        /// <param name="unitIndex">Owning IOMMU hardware unit index.</param>
        /// <param name="irteIndex">Zero-based IRTE slot index.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function requester identifier locked in IRTE SID.</param>
        /// <param name="cpuVector">Target CPU IDT interrupt vector.</param>
        /// <param name="msixEntryPhys">Physical address of the 16-byte PCIe MSI-X table entry.</param>
        /// <param name="enable">True to enable remapped delivery, or false to mask and clear the IRTE.</param>
        /// <returns>True once hardware confirmed IEC invalidation completion.</returns>
        internal static bool IommuProgramIrteAndMsix(
            byte unitIndex,
            uint irteIndex,
            ushort bdf,
            byte cpuVector,
            ulong msixEntryPhys,
            bool enable)
        {
            return ArchHal.IommuProgramIrteAndMsix(unitIndex, irteIndex, bdf, cpuVector, msixEntryPhys, enable);
        }

        /// <summary>Busy-waits for approximately <paramref name="milliseconds"/> milliseconds using the calibrated cycle counter.</summary>
        /// <param name="milliseconds">Elapsed duration to wait in milliseconds.</param>
        internal static void DelayMilliseconds(uint milliseconds)
        {
            if (milliseconds == 0u)
            {
                return;
            }
            ulong hz = ArchHal.CycleFrequencyHz;
            ulong ticks = ((hz * milliseconds) + 999UL) / 1000UL;
            ulong start = ArchHal.ReadCycleCounter();
            while ((ArchHal.ReadCycleCounter() - start) < ticks)
            {
                CpuNative.SpinPause();
            }
        }

        /// <summary>Issues a hardware platform reset and halts.</summary>
        internal static void HardwareReset()
        {
            ArchHal.HardwareReset();
        }

        /// <summary>Halts all other online processors and exits QEMU/VM, reboots on bare metal when configured and <paramref name="exitCode"/> equals 0x10, or halts forever.</summary>
        /// <param name="exitCode">Diagnostic exit code.</param>
        internal static void HaltOrQemuExit(byte exitCode)
        {
            ArchHal.HaltOrPlatformExit(exitCode, RebootOnHalt && exitCode == 0x10);
        }

        /// <summary>Logs a fatal kernel panic message, renders a diagnostic banner on GOP, halts all other cores, and exits QEMU or halts.</summary>
        /// <param name="message">The diagnostic panic message.</param>
        internal static void Panic(string message)
        {
            ArchHal.HaltOtherCpus();
            ArchHal.SerialWriteUnlocked("[PANIC] ");
            ArchHal.SerialWriteLineUnlocked(message);
            GopConsole.FillBanner(0x00CC2222u, 32);
            GopConsole.RenderBootFailureSummary("KERNEL_PANIC", 0xDEADUL, 0UL);
            HaltOrQemuExit(0x21);
        }
    }
}
