using System;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Threading;
using Basalt.Kernel.Arch;

namespace Basalt.Kernel.Platform
{
    /// <summary>Implements the Ring-0 <see cref="KernelPlatform"/> contract over a 128 MB host RAM arena for Linux unit, parallel, and fuzz tests.</summary>
    internal static unsafe class KernelPlatform
    {
        /// <summary>Total simulated physical RAM size in bytes (128 MB).</summary>
        internal const ulong ArenaSize = 128UL * 1024UL * 1024UL;

        /// <summary>Base pointer to the 4 KB-aligned unmanaged host memory arena.</summary>
        private static byte* _arenaBase;

        /// <summary>Thread-local held lock rank bitmask simulating per-CPU lock-order tracking.</summary>
        [ThreadStatic]
        private static byte _heldLockRankMask;

        /// <summary>Atomic counter for <see cref="InvalidatePage"/> calls observed during the current test.</summary>
        private static ulong _invlpgCount;

        /// <summary>Atomic counter for <see cref="FlushTlbGlobal"/> and full shootdown calls observed during the current test.</summary>
        private static ulong _tlbFlushCount;

        /// <summary>Atomic counter for <see cref="ShootdownTlb"/> calls observed during the current test.</summary>
        private static ulong _tlbShootdownCount;

        /// <summary>Atomic counter for <see cref="IommuSyncDomain"/> calls observed during the current test.</summary>
        private static ulong _iommuContextSyncCount;

        /// <summary>Atomic counter for <see cref="IommuSyncIotlb"/> and domain-sync IOTLB flushes observed during the current test.</summary>
        private static ulong _iommuIotlbFlushCount;

        /// <summary>Atomic counter for <see cref="IommuProgramIrteAndMsix"/> IEC flushes observed during the current test.</summary>
        private static ulong _iommuIecFlushCount;

        /// <summary>Most recent domain identifier passed to <see cref="IommuSyncDomain"/>.</summary>
        private static uint _lastSyncedDomainId;

        /// <summary>Non-zero when the most recent <see cref="IommuSyncDomain"/> call installed a present context.</summary>
        private static uint _lastSyncedPresent;

        /// <summary>When true, the next <see cref="IommuSyncDomain"/> call simulates a hardware QI completion timeout.</summary>
        internal static bool FailNextIommuDomainSync;

        /// <summary>When true, the next <see cref="IommuSyncIotlb"/> call simulates a hardware IOTLB flush timeout.</summary>
        internal static bool FailNextIommuIotlbFlush;

        /// <summary>When true, the next <see cref="IommuProgramIrteAndMsix"/> call simulates a hardware IEC flush timeout.</summary>
        internal static bool FailNextIommuIecFlush;

        /// <summary>Optional simulated PCIe ECAM physical base address enabling hardware BAR-sizing mask semantics in <see cref="WriteMmioU32"/>.</summary>
        internal static ulong SimulatedEcamBasePhys;

        /// <summary>Optional simulated PCIe ECAM byte length (0 disables BAR-sizing emulation).</summary>
        internal static ulong SimulatedEcamByteLen;

        /// <summary>Low 32-bit BAR size mask returned when 0xFFFF_FFFF is written to an implemented BAR inside the simulated ECAM range.</summary>
        internal static uint SimulatedBarSizeMaskLow;

        /// <summary>Gets the count of single-page TLB invalidations observed during the current test.</summary>
        internal static ulong InvlpgCount => Volatile.Read(ref _invlpgCount);

        /// <summary>Gets the count of global TLB flushes observed during the current test.</summary>
        internal static ulong TlbFlushCount => Volatile.Read(ref _tlbFlushCount);

        /// <summary>Gets the count of TLB shootdowns observed during the current test.</summary>
        internal static ulong TlbShootdownCount => Volatile.Read(ref _tlbShootdownCount);

        /// <summary>Gets the count of IOMMU context-table synchronization calls observed during the current test.</summary>
        internal static ulong IommuContextSyncCount => Volatile.Read(ref _iommuContextSyncCount);

        /// <summary>Gets the count of synchronous IOMMU IOTLB flushes observed during the current test.</summary>
        internal static ulong IommuIotlbFlushCount => Volatile.Read(ref _iommuIotlbFlushCount);

        /// <summary>Gets the count of synchronous IOMMU Interrupt Entry Cache flushes observed during the current test.</summary>
        internal static ulong IommuIecFlushCount => Volatile.Read(ref _iommuIecFlushCount);

        /// <summary>Gets the most recent hardware domain identifier synchronized in host tests.</summary>
        internal static uint LastSyncedDomainId => Volatile.Read(ref _lastSyncedDomainId);

        /// <summary>Gets whether the most recent <see cref="IommuSyncDomain"/> call set the context present.</summary>
        internal static bool LastSyncedPresent => Volatile.Read(ref _lastSyncedPresent) != 0u;

        /// <summary>Allocates or zeroes the 128 MB host physical RAM arena and resets TLB and IOMMU instrumentation counters.</summary>
        internal static void ResetArena()
        {
            if (_arenaBase == null)
            {
                _arenaBase = (byte*)NativeMemory.AlignedAlloc((nuint)ArenaSize, 4096);
            }
            NativeMemory.Clear(_arenaBase, (nuint)ArenaSize);
            Volatile.Write(ref _invlpgCount, 0UL);
            Volatile.Write(ref _tlbFlushCount, 0UL);
            Volatile.Write(ref _tlbShootdownCount, 0UL);
            Volatile.Write(ref _iommuContextSyncCount, 0UL);
            Volatile.Write(ref _iommuIotlbFlushCount, 0UL);
            Volatile.Write(ref _iommuIecFlushCount, 0UL);
            Volatile.Write(ref _lastSyncedDomainId, 0u);
            Volatile.Write(ref _lastSyncedPresent, 0u);
            FailNextIommuDomainSync = false;
            FailNextIommuIotlbFlush = false;
            FailNextIommuIecFlush = false;
            SimulatedEcamBasePhys = 0UL;
            SimulatedEcamByteLen = 0UL;
            SimulatedBarSizeMaskLow = 0u;
            _heldLockRankMask = 0;
        }

        /// <summary>Releases the unmanaged host physical RAM arena.</summary>
        internal static void DisposeArena()
        {
            if (_arenaBase != null)
            {
                NativeMemory.AlignedFree(_arenaBase);
                _arenaBase = null;
            }
        }

        /// <summary>Translates a simulated physical address within <see cref="ArenaSize"/> to a host virtual address.</summary>
        /// <param name="phys">Simulated physical byte address.</param>
        /// <returns>Host virtual byte address inside the unmanaged arena.</returns>
        internal static ulong PhysToVirt(ulong phys)
        {
            if (_arenaBase == null || phys >= ArenaSize)
            {
                throw new InvalidOperationException($"Physical address 0x{phys:X} outside 128 MB host arena");
            }
            return (ulong)_arenaBase + phys;
        }

        /// <summary>Records a single-page TLB invalidation event atomically.</summary>
        /// <param name="vaddr">Virtual address invalidated.</param>
        internal static void InvalidatePage(ulong vaddr)
        {
            Interlocked.Increment(ref _invlpgCount);
        }

        /// <summary>Zero-fills a 4 KB page at simulated host virtual address <paramref name="virtAddr"/>.</summary>
        /// <param name="virtAddr">Host virtual address of the 4 KB page to clear.</param>
        internal static void ZeroPage4K(ulong virtAddr)
        {
            new Span<byte>((void*)virtAddr, 4096).Clear();
        }

        /// <summary>Reports whether <paramref name="pml4Phys"/> is active in host tests (always true).</summary>
        /// <param name="pml4Phys">Simulated physical address of a task or kernel PML4.</param>
        /// <returns>True in host tests.</returns>
        internal static bool IsActiveCr3(ulong pml4Phys)
        {
            return pml4Phys != 0UL;
        }

        /// <summary>Maximum number of contiguous 4 KB pages invalidated individually before escalating to a full non-global TLB flush.</summary>
        internal const uint MaxRangeShootdownPages = 32u;

        /// <summary>Records a global TLB flush event atomically.</summary>
        internal static void FlushTlbGlobal()
        {
            Interlocked.Increment(ref _tlbFlushCount);
        }

        /// <summary>Reports whether a synchronous local range shootdown leaves the executing CPU's cached context tag coherent.</summary>
        /// <returns>True in host tests.</returns>
        internal static bool CanPreserveLocalContextTagAfterRangeShootdown()
        {
            return true;
        }

        /// <summary>Records a targeted, ranged, or full TLB shootdown event atomically.</summary>
        /// <param name="activeCpuMask">Multi-word bitmask of CPUs holding the target CR3.</param>
        /// <param name="vaddr">Starting virtual address invalidated when <paramref name="fullFlush"/> is false.</param>
        /// <param name="fullFlush">True for a full non-global TLB flush.</param>
        /// <param name="pageCount">Number of contiguous 4 KB pages invalidated when <paramref name="fullFlush"/> is false.</param>
        internal static void ShootdownTlb(CpuMask* activeCpuMask, ulong vaddr, bool fullFlush, uint pageCount = 1u)
        {
            Interlocked.Increment(ref _tlbShootdownCount);
            if (fullFlush || pageCount == 0u || pageCount > MaxRangeShootdownPages)
            {
                Interlocked.Increment(ref _tlbFlushCount);
            }
            else
            {
                Interlocked.Add(ref _invlpgCount, pageCount);
            }
        }

        /// <summary>Returns the simulated online logical processor count for host tests.</summary>
        /// <returns>Simulated online logical processor count (64).</returns>
        internal static uint GetOnlineCpuCount()
        {
            return 64u;
        }

        /// <summary>Simulates saving RFLAGS and disabling local interrupts on the host test thread.</summary>
        /// <returns>Synthetic RFLAGS value with IF=1.</returns>
        internal static ulong SaveAndDisableIrqs()
        {
            return 0x202UL;
        }

        /// <summary>Simulates restoring local interrupt flags on the host test thread.</summary>
        /// <param name="savedFlags">Previously saved RFLAGS value.</param>
        internal static void RestoreIrqs(ulong savedFlags)
        {
        }

        /// <summary>Atomically adds <paramref name="value"/> to a 32-bit unsigned integer and returns its prior value.</summary>
        /// <param name="target">Pointer to the 32-bit target.</param>
        /// <param name="value">Addend.</param>
        /// <returns>Previous 32-bit value.</returns>
        internal static uint AtomicFetchAddU32(uint* target, uint value)
        {
            return Interlocked.Add(ref *target, value) - value;
        }

        /// <summary>Atomically compares and exchanges a 32-bit unsigned integer.</summary>
        /// <param name="target">Pointer to the 32-bit target.</param>
        /// <param name="newValue">Replacement value.</param>
        /// <param name="expected">Expected original value.</param>
        /// <returns>Original 32-bit value observed.</returns>
        internal static uint AtomicCompareExchangeU32(uint* target, uint newValue, uint expected)
        {
            return Interlocked.CompareExchange(ref *target, newValue, expected);
        }

        /// <summary>No-op IPI spin-wait poll hook in host tests.</summary>
        internal static void PollIpiWhileSpinning()
        {
        }

        /// <summary>No-op IRQ-disabled IPI spin-wait poll hook in host tests.</summary>
        internal static void PollIpiWhileSpinningIrqsDisabled()
        {
        }

        /// <summary>Reads a 32-bit unsigned integer with acquire semantics.</summary>
        /// <param name="target">Pointer to the 32-bit value.</param>
        /// <returns>The loaded value.</returns>
        internal static uint AtomicLoadAcquireU32(uint* target)
        {
            return Volatile.Read(ref *target);
        }

        /// <summary>Writes a 32-bit unsigned integer with release semantics.</summary>
        /// <param name="target">Pointer to the 32-bit target.</param>
        /// <param name="value">Value to store.</param>
        internal static void AtomicStoreReleaseU32(uint* target, uint value)
        {
            Volatile.Write(ref *target, value);
        }

        /// <summary>Reads a 64-bit unsigned integer with acquire semantics.</summary>
        /// <param name="target">Pointer to the 64-bit value.</param>
        /// <returns>The loaded 64-bit value.</returns>
        internal static ulong AtomicLoadAcquireU64(ulong* target)
        {
            return Volatile.Read(ref *target);
        }

        /// <summary>Writes a 64-bit unsigned integer with release semantics.</summary>
        /// <param name="target">Pointer to the 64-bit target.</param>
        /// <param name="value">Value to store.</param>
        internal static void AtomicStoreReleaseU64(ulong* target, ulong value)
        {
            Volatile.Write(ref *target, value);
        }

        /// <summary>Atomically ORs <paramref name="mask"/> into a 64-bit unsigned integer.</summary>
        /// <param name="target">Pointer to the 64-bit mask.</param>
        /// <param name="mask">Bitmask to set.</param>
        internal static void AtomicOrU64(ulong* target, ulong mask)
        {
            Interlocked.Or(ref *target, mask);
        }

        /// <summary>Atomically ANDs <paramref name="mask"/> into a 64-bit unsigned integer.</summary>
        /// <param name="target">Pointer to the 64-bit mask.</param>
        /// <param name="mask">Bitmask to retain.</param>
        internal static void AtomicAndU64(ulong* target, ulong mask)
        {
            Interlocked.And(ref *target, mask);
        }

        /// <summary>Performs a full memory barrier followed by a volatile 64-bit read.</summary>
        /// <param name="target">Pointer to the 64-bit value.</param>
        /// <returns>The loaded 64-bit value ordered after all prior stores.</returns>
        internal static ulong AtomicReadFencedU64(ulong* target)
        {
            Thread.MemoryBarrier();
            return Volatile.Read(ref *target);
        }

        /// <summary>Yields briefly inside spin-wait loops on the host OS.</summary>
        internal static void SpinPause()
        {
            Thread.SpinWait(1);
        }

        /// <summary>Returns the trailing zero bit count of <paramref name="value"/>.</summary>
        /// <param name="value">64-bit bitmask.</param>
        /// <returns>Number of trailing zero bits (0..64).</returns>
        internal static int TrailingZeroCount64(ulong value)
        {
            return BitOperations.TrailingZeroCount(value);
        }

        /// <summary>Returns a bounded logical processor identifier derived from the managed thread ID.</summary>
        /// <returns>Zero-based simulated CPU identifier (0..63).</returns>
        internal static uint GetCurrentCpuId()
        {
            return (uint)(Environment.CurrentManagedThreadId & 63);
        }

        /// <summary>Gets the thread-local held lock rank bitmask.</summary>
        /// <returns>Held lock rank bitmask.</returns>
        internal static byte GetHeldLockRankMask()
        {
            return _heldLockRankMask;
        }

        /// <summary>Updates the thread-local held lock rank bitmask.</summary>
        /// <param name="mask">Updated bitmask.</param>
        internal static void SetHeldLockRankMask(byte mask)
        {
            _heldLockRankMask = mask;
        }

        /// <summary>Returns 0 in host tests because per-CPU Ring-0 hardware stacks are not allocated from the host arena.</summary>
        /// <returns>Zero.</returns>
        internal static ulong GetCpuLocalFrameCount()
        {
            return 0UL;
        }

        /// <summary>Returns 0 in host tests because per-CPU Ring-0 hardware stacks are not instantiated.</summary>
        /// <returns>Zero.</returns>
        internal static uint GetCpuLocalStackFrameCount()
        {
            return 0u;
        }

        /// <summary>Returns 0 in host tests because per-CPU Ring-0 hardware stacks are not instantiated.</summary>
        /// <param name="index">Unused frame index.</param>
        /// <returns>Zero.</returns>
        internal static ulong GetCpuLocalStackFramePhys(uint index)
        {
            return 0UL;
        }

        /// <summary>Reads a volatile 8-bit simulated MMIO value from the host arena.</summary>
        /// <param name="physAddr">Simulated physical byte address.</param>
        /// <returns>The 8-bit value loaded from the arena.</returns>
        internal static byte ReadMmioU8(ulong physAddr)
        {
            return Volatile.Read(ref *(byte*)PhysToVirt(physAddr));
        }

        /// <summary>Reads a volatile 16-bit simulated MMIO value from the host arena.</summary>
        /// <param name="physAddr">Simulated physical address.</param>
        /// <returns>The 16-bit value loaded from the arena.</returns>
        internal static ushort ReadMmioU16(ulong physAddr)
        {
            return Volatile.Read(ref *(ushort*)PhysToVirt(physAddr));
        }

        /// <summary>Reads a volatile 32-bit simulated MMIO value from the host arena.</summary>
        /// <param name="physAddr">Simulated physical address.</param>
        /// <returns>The 32-bit value loaded from the arena.</returns>
        internal static uint ReadMmioU32(ulong physAddr)
        {
            return Volatile.Read(ref *(uint*)PhysToVirt(physAddr));
        }

        /// <summary>Reads a volatile 64-bit simulated MMIO value from the host arena.</summary>
        /// <param name="physAddr">Simulated physical address.</param>
        /// <returns>The 64-bit value loaded from the arena.</returns>
        internal static ulong ReadMmioU64(ulong physAddr)
        {
            return Volatile.Read(ref *(ulong*)PhysToVirt(physAddr));
        }

        /// <summary>Writes a volatile 8-bit simulated MMIO value into the host arena.</summary>
        /// <param name="physAddr">Simulated physical byte address.</param>
        /// <param name="value">8-bit value to store.</param>
        internal static void WriteMmioU8(ulong physAddr, byte value)
        {
            Volatile.Write(ref *(byte*)PhysToVirt(physAddr), value);
        }

        /// <summary>Writes a volatile 16-bit simulated MMIO value into the host arena.</summary>
        /// <param name="physAddr">Simulated physical address.</param>
        /// <param name="value">16-bit value to store.</param>
        internal static void WriteMmioU16(ulong physAddr, ushort value)
        {
            Volatile.Write(ref *(ushort*)PhysToVirt(physAddr), value);
        }

        /// <summary>Writes a volatile 32-bit simulated MMIO value into the host arena.</summary>
        /// <param name="physAddr">Simulated physical address.</param>
        /// <param name="value">32-bit value to store.</param>
        internal static void WriteMmioU32(ulong physAddr, uint value)
        {
            if (SimulatedEcamByteLen != 0UL &&
                physAddr >= SimulatedEcamBasePhys &&
                physAddr < SimulatedEcamBasePhys + SimulatedEcamByteLen)
            {
                uint regOff = (uint)(physAddr & 0xFFFu);
                if (regOff >= 0x10u && regOff <= 0x24u && value == 0xFFFF_FFFFu)
                {
                    uint prev = Volatile.Read(ref *(uint*)PhysToVirt(physAddr));
                    if ((regOff & 7u) == 4u && regOff >= 0x14u)
                    {
                        uint prevLow = Volatile.Read(ref *(uint*)PhysToVirt(physAddr - 4UL));
                        value = (((prevLow >> 1) & 3u) == 2u) ? 0xFFFF_FFFFu : 0u;
                    }
                    else if (prev == 0u)
                    {
                        value = 0u;
                    }
                    else
                    {
                        value = (SimulatedBarSizeMaskLow & ~0xFu) | (prev & 0xFu);
                    }
                }
            }
            Volatile.Write(ref *(uint*)PhysToVirt(physAddr), value);
        }

        /// <summary>Writes a volatile 64-bit simulated MMIO value into the host arena.</summary>
        /// <param name="physAddr">Simulated physical address.</param>
        /// <param name="value">64-bit value to store.</param>
        internal static void WriteMmioU64(ulong physAddr, ulong value)
        {
            Volatile.Write(ref *(ulong*)PhysToVirt(physAddr), value);
        }

        /// <summary>Issues a host memory barrier simulating non-coherent IOMMU cache-line flushing.</summary>
        /// <param name="virtAddr">Virtual address of modified entry.</param>
        /// <param name="coherent">Coherency indicator.</param>
        internal static void FlushCacheLineIfNeeded(ulong virtAddr, bool coherent)
        {
            Thread.MemoryBarrier();
        }

        /// <summary>Records a simulated synchronous IOMMU domain context update and IOTLB flush in host tests.</summary>
        /// <param name="unitIndex">Simulated IOMMU unit index.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function identifier.</param>
        /// <param name="domainId">Non-zero domain identifier.</param>
        /// <param name="slptRootPhys">Second-level page-table root physical address.</param>
        /// <param name="agawCode">Address-width code.</param>
        /// <param name="present">True when installing translation, false when clearing.</param>
        /// <returns>True when hardware completion succeeded, or false when simulated failure is armed.</returns>
        internal static bool IommuSyncDomain(
            byte unitIndex,
            ushort bdf,
            ushort domainId,
            ulong slptRootPhys,
            byte agawCode,
            bool present)
        {
            Interlocked.Increment(ref _iommuContextSyncCount);
            Interlocked.Increment(ref _iommuIotlbFlushCount);
            Volatile.Write(ref _lastSyncedDomainId, domainId);
            Volatile.Write(ref _lastSyncedPresent, present ? 1u : 0u);
            if (FailNextIommuDomainSync)
            {
                FailNextIommuDomainSync = false;
                return false;
            }
            return true;
        }

        /// <summary>Records a simulated synchronous IOMMU IOTLB flush in host tests.</summary>
        /// <param name="unitIndex">Simulated IOMMU unit index.</param>
        /// <param name="domainId">Non-zero domain identifier.</param>
        /// <returns>True when hardware completion succeeded, or false when simulated failure is armed.</returns>
        internal static bool IommuSyncIotlb(byte unitIndex, ushort domainId)
        {
            Interlocked.Increment(ref _iommuIotlbFlushCount);
            Volatile.Write(ref _lastSyncedDomainId, domainId);
            if (FailNextIommuIotlbFlush)
            {
                FailNextIommuIotlbFlush = false;
                return false;
            }
            return true;
        }

        /// <summary>Records a simulated page-selective or domain-selective IOMMU IOTLB flush in host tests.</summary>
        /// <param name="unitIndex">Simulated IOMMU unit index.</param>
        /// <param name="domainId">Non-zero domain identifier.</param>
        /// <param name="iova">Starting I/O virtual address.</param>
        /// <param name="pageCount">Count of contiguous 4 KB pages.</param>
        /// <param name="wasPresent">True for unmap or update, false for initial mapping.</param>
        /// <returns>True when hardware completion succeeded, or false when simulated failure is armed.</returns>
        internal static bool IommuSyncIotlbRange(byte unitIndex, ushort domainId, ulong iova, uint pageCount, bool wasPresent)
        {
            return IommuSyncIotlb(unitIndex, domainId);
        }

        /// <summary>Records an IEC flush and writes a VT-d remappable MSI-X entry into the simulated BAR when in range.</summary>
        /// <param name="unitIndex">Simulated IOMMU unit index.</param>
        /// <param name="irteIndex">Zero-based IRTE slot index.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function identifier.</param>
        /// <param name="cpuVector">Target CPU IDT vector.</param>
        /// <param name="msixEntryPhys">Simulated physical address of the 16-byte MSI-X table entry.</param>
        /// <param name="enable">True to unmask remapped delivery, or false to mask.</param>
        /// <returns>True when hardware completion succeeded, or false when simulated failure is armed.</returns>
        internal static bool IommuProgramIrteAndMsix(
            byte unitIndex,
            uint irteIndex,
            ushort bdf,
            byte cpuVector,
            ulong msixEntryPhys,
            bool enable)
        {
            Interlocked.Increment(ref _iommuIecFlushCount);
            if (FailNextIommuIecFlush)
            {
                FailNextIommuIecFlush = false;
                if (msixEntryPhys != 0 && msixEntryPhys + 16UL <= ArenaSize)
                {
                    WriteMmioU32(msixEntryPhys + 12UL, 1u);
                }
                return false;
            }
            bool isLegacyMsi = (msixEntryPhys & 1UL) != 0UL;
            if (isLegacyMsi)
            {
                ulong ecamPhys = msixEntryPhys & 0x0000_FFFF_FFFF_FFFEUL;
                byte msiCapOff = (byte)((msixEntryPhys >> 48) & 0xFFUL);
                if (ecamPhys != 0 && msiCapOff >= 0x40 && ecamPhys + 4096UL <= ArenaSize)
                {
                    uint addrLow = enable ? (0xFEE0_0010u | ((irteIndex & 0x7FFFu) << 5)) : 0u;
                    Basalt.Kernel.Io.PciConfig.ProgramMsiCapability(ecamPhys, msiCapOff, addrLow, 0u, 0, enable);
                }
            }
            else if (msixEntryPhys != 0 && msixEntryPhys + 16UL <= ArenaSize)
            {
                uint addrLow = enable ? (0xFEE0_0010u | ((irteIndex & 0x7FFFu) << 5)) : 0u;
                WriteMmioU32(msixEntryPhys + 0UL, addrLow);
                WriteMmioU32(msixEntryPhys + 4UL, 0u);
                WriteMmioU32(msixEntryPhys + 8UL, 0u);
                WriteMmioU32(msixEntryPhys + 12UL, enable ? 0u : 1u);
            }
            return true;
        }

        /// <summary>No-op millisecond delay stub keeping host unit tests deterministic and fast.</summary>
        /// <param name="milliseconds">Requested delay in milliseconds (unused in host tests).</param>
        internal static void DelayMilliseconds(uint milliseconds)
        {
            _ = milliseconds;
        }

        /// <summary>Throws an exception immediately when a kernel subsystem invokes a fatal panic in host tests.</summary>
        /// <param name="message">The panic diagnostic message.</param>
        internal static void Panic(string message)
        {
            throw new InvalidOperationException($"Kernel panic: {message}");
        }
    }
}
