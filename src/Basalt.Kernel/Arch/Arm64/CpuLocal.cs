using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.Arm64;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;

namespace Basalt.Kernel.Arch
{
    /// <summary>Holds per-processor kernel state addressed directly through TPIDR_EL1 on ARM64 (128 bytes).</summary>
    [StructLayout(LayoutKind.Explicit, Size = 128)]
    internal struct CpuLocalData
    {
        /// <summary>Self-referential higher-half pointer stored in TPIDR_EL1.</summary>
        [FieldOffset(0x00)]
        internal ulong SelfPtr;

        /// <summary>Top of this core's 16 KiB EL1 exception and IRQ stack.</summary>
        [FieldOffset(0x08)]
        internal ulong KernelRsp0;

        /// <summary>Top of this core's 16 KiB EL1 SVC syscall stack.</summary>
        [FieldOffset(0x10)]
        internal ulong SyscallStackTop;

        /// <summary>Scratch slot preserving temporary SP or register state during entry.</summary>
        [FieldOffset(0x18)]
        internal ulong ScratchUserRsp;

        /// <summary>Pointer to the currently running <c>ThreadControlBlock</c> on this core, or 0.</summary>
        [FieldOffset(0x20)]
        internal ulong CurrentThread;

        /// <summary>Pointer to the currently running <c>TaskControlBlock</c> on this core, or 0.</summary>
        [FieldOffset(0x28)]
        internal ulong CurrentTask;

        /// <summary>Saved kernel scheduler stack pointer used by <c>AsmReturnToCpuScheduler</c>.</summary>
        [FieldOffset(0x30)]
        internal ulong KernelSchedulerRsp;

        /// <summary>Zero-based logical processor index assigned by Basalt.</summary>
        [FieldOffset(0x38)]
        internal uint CpuId;

        /// <summary>Compressed hardware affinity or GIC redistributor index for this processor.</summary>
        [FieldOffset(0x3C)]
        internal uint ApicId;

        /// <summary>Physical TTBR0_EL1 root table currently active on this processor.</summary>
        [FieldOffset(0x40)]
        internal ulong ActiveCr3;

        /// <summary>Bitmask of lock ranks currently held on this processor for SMP-03 order enforcement.</summary>
        [FieldOffset(0x48)]
        internal byte HeldLockRankMask;

        /// <summary>Cumulative count of ARM Generic Timer interrupts handled on this core.</summary>
        [FieldOffset(0x50)]
        internal ulong TimerIrqCount;

        /// <summary>Cumulative count of Ring-3 thread preemptions executed on this core.</summary>
        [FieldOffset(0x58)]
        internal ulong PreemptCount;

        /// <summary>Cumulative count of cross-core TLB shootdowns serviced on this core.</summary>
        [FieldOffset(0x60)]
        internal ulong TlbShootdownAckCount;

        /// <summary>Cumulative count of cross-core reschedule SGIs serviced by this core.</summary>
        [FieldOffset(0x68)]
        internal ulong RescheduleIpiCount;

        /// <summary>Full 64-bit canonical MPIDR_EL1 affinity value for this processor.</summary>
        [FieldOffset(0x70)]
        internal ulong MpidrAffinity;

        /// <summary>Physical base address of this processor's GICv3 Redistributor (GICR) frame.</summary>
        [FieldOffset(0x78)]
        internal ulong GicrBasePhys;
    }

    /// <summary>Fixed 192-byte storage providing a 64-byte cache-line-aligned 128-byte BSP <see cref="CpuLocalData"/> slot.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct BspCpuAlignedStorage
    {
        /// <summary>Raw byte backing store guaranteeing a 64-byte-aligned 128-byte window.</summary>
        internal fixed byte Bytes[192];
    }

    /// <summary>Fixed 24-slot early boot ledger holding BSP boot and kernel stack frame physical addresses prior to SMP discovery.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct BspStackFramesStorage
    {
        /// <summary>Physical addresses of BSP boot, EL1 exception, and EL1 syscall stack frames.</summary>
        internal fixed ulong Frames[24];
    }

    /// <summary>Manages per-processor TPIDR_EL1 local state and 16 KiB kernel stacks dynamically scaled up to 1,024 ARM64 CPUs.</summary>
    internal static unsafe class CpuLocal
    {
        /// <summary>Maximum number of logical processors supported across dynamic per-CPU allocations.</summary>
        internal const int MaxCpus = CpuMask.MaxCpus;

        /// <summary>Number of contiguous 4 KiB frames allocated for each 16 KiB per-CPU kernel stack.</summary>
        private const uint StackFrames16KiB = 4u;

        /// <summary>Byte size of each 16 KiB per-CPU kernel stack.</summary>
        private const ulong StackBytes16KiB = 16384UL;

        /// <summary>True once BSP TPIDR_EL1 local state has been initialized.</summary>
        internal static bool IsInitialized;

        /// <summary>Count of online logical processors.</summary>
        internal static uint OnlineCpuCount;

        /// <summary>Allocated per-CPU slot capacity (1 during early BSP boot, expanded to discovered CPU count for SMP).</summary>
        internal static uint CapacityCpuCount = 1u;

        /// <summary>Total count of 4 KiB physical frames allocated for per-CPU metadata and kernel stacks.</summary>
        internal static ulong AllocatedFrameCount;

        /// <summary>Total count of tracked 4 KiB per-CPU physical frames recorded for double-entry auditing.</summary>
        internal static uint AllocatedStackFrameCount;

        /// <summary>Static 64-byte-aligned BSP <see cref="CpuLocalData"/> storage.</summary>
        private static BspCpuAlignedStorage _bspSlotStorage;

        /// <summary>Early BSP frame ledger used before dynamic SMP metadata allocation.</summary>
        private static BspStackFramesStorage _bspStackFrames;

        /// <summary>Dynamic array of <see cref="CpuLocalData"/> slots for secondary CPUs (indices 1..CapacityCpuCount-1).</summary>
        private static CpuLocalData* _dynamicCpuSlots;

        /// <summary>Dynamic array of tracked 4 KiB frame physical addresses for all per-CPU allocations.</summary>
        private static ulong* _dynamicFrameLedger;

        /// <summary>Maximum number of entries in <see cref="_dynamicFrameLedger"/>.</summary>
        private static uint _dynamicFrameLedgerCapacity;

        /// <summary>Returns the 64-byte-aligned pointer to BSP <see cref="CpuLocalData"/>.</summary>
        /// <returns>Aligned pointer to CPU 0 <see cref="CpuLocalData"/>.</returns>
        private static CpuLocalData* GetBspSlotPtr()
        {
            fixed (BspCpuAlignedStorage* s = &_bspSlotStorage)
            {
                ulong addr = ((ulong)s->Bytes + 63UL) & ~63UL;
                return (CpuLocalData*)addr;
            }
        }

        /// <summary>Records one owned 4 KiB per-CPU physical frame in the audit ledger.</summary>
        /// <param name="phys">4 KiB-aligned physical address of the allocated frame.</param>
        private static void RecordOwnedFrame(ulong phys)
        {
            if (_dynamicFrameLedger != null && AllocatedStackFrameCount < _dynamicFrameLedgerCapacity)
            {
                _dynamicFrameLedger[AllocatedStackFrameCount] = phys;
            }
            else if (AllocatedStackFrameCount < 24u)
            {
                fixed (BspStackFramesStorage* s = &_bspStackFrames)
                {
                    s->Frames[AllocatedStackFrameCount] = phys;
                }
            }
            AllocatedStackFrameCount++;
            AllocatedFrameCount++;
        }

        /// <summary>Allocates dynamic per-CPU metadata arrays sized proportionally to <paramref name="totalCpuCount"/>.</summary>
        /// <param name="totalCpuCount">Total logical processors discovered in ACPI MADT (1..1024).</param>
        /// <returns>True when dynamic per-CPU capacity is ready.</returns>
        internal static bool EnsureCapacityForCpus(uint totalCpuCount)
        {
            if (totalCpuCount <= 1u)
            {
                CapacityCpuCount = 1u;
                return true;
            }
            if (totalCpuCount > (uint)MaxCpus)
            {
                totalCpuCount = (uint)MaxCpus;
            }
            if (totalCpuCount <= CapacityCpuCount && _dynamicCpuSlots != null)
            {
                return true;
            }

            uint slotsBytes = totalCpuCount * (uint)sizeof(CpuLocalData);
            uint slotsPages = (slotsBytes + (uint)PageTables.Page4K - 1u) >> 12;
            uint maxTrackedFrames = 24u + (totalCpuCount * 16u) + slotsPages + 16u;
            uint ledgerBytes = maxTrackedFrames * 8u;
            uint ledgerPages = (ledgerBytes + (uint)PageTables.Page4K - 1u) >> 12;

            ulong slotsPhys = PhysicalAllocator.AllocZeroContiguous4K(slotsPages);
            if (slotsPhys == 0UL)
            {
                return false;
            }
            ulong ledgerPhys = PhysicalAllocator.AllocZeroContiguous4K(ledgerPages);
            if (ledgerPhys == 0UL)
            {
                for (uint p = 0; p < slotsPages; p++)
                {
                    PhysicalAllocator.FreeFrame4K(slotsPhys + ((ulong)p * PageTables.Page4K));
                }
                return false;
            }

            ulong* newLedger = (ulong*)PhysicalAllocator.PhysToVirt(ledgerPhys);
            uint existingCount = AllocatedStackFrameCount;
            for (uint i = 0; i < existingCount; i++)
            {
                newLedger[i] = GetAllocatedStackFramePhys(i);
            }

            _dynamicCpuSlots = (CpuLocalData*)PhysicalAllocator.PhysToVirt(slotsPhys);
            _dynamicFrameLedger = newLedger;
            _dynamicFrameLedgerCapacity = maxTrackedFrames;
            CapacityCpuCount = totalCpuCount;

            for (uint p = 0; p < slotsPages; p++)
            {
                RecordOwnedFrame(slotsPhys + ((ulong)p * PageTables.Page4K));
            }
            for (uint p = 0; p < ledgerPages; p++)
            {
                RecordOwnedFrame(ledgerPhys + ((ulong)p * PageTables.Page4K));
            }
            return true;
        }

        /// <summary>Returns the physical address of tracked per-CPU frame <paramref name="index"/> for <c>KernelAudit</c>.</summary>
        /// <param name="index">Zero-based index below <see cref="AllocatedStackFrameCount"/>.</param>
        /// <returns>4 KiB-aligned physical address, or 0 if out of range.</returns>
        internal static ulong GetAllocatedStackFramePhys(uint index)
        {
            if (index >= AllocatedStackFrameCount)
            {
                return 0UL;
            }
            if (_dynamicFrameLedger != null && index < _dynamicFrameLedgerCapacity)
            {
                return _dynamicFrameLedger[index];
            }
            if (index < 24u)
            {
                fixed (BspStackFramesStorage* s = &_bspStackFrames)
                {
                    return s->Frames[index];
                }
            }
            return 0UL;
        }

        /// <summary>Returns a pointer to the <see cref="CpuLocalData"/> slot for zero-based <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <returns>Pointer to <see cref="CpuLocalData"/>, or null if out of range.</returns>
        internal static CpuLocalData* GetCpuSlot(uint cpuId)
        {
            if (cpuId == 0u)
            {
                return GetBspSlotPtr();
            }
            if (_dynamicCpuSlots == null || cpuId >= CapacityCpuCount)
            {
                return null;
            }
            return _dynamicCpuSlots + cpuId;
        }

        /// <summary>Returns the current processor's <see cref="CpuLocalData"/> pointer read from TPIDR_EL1.</summary>
        /// <returns>Pointer to the active CPU's <see cref="CpuLocalData"/>.</returns>
        internal static CpuLocalData* Current()
        {
            return (CpuLocalData*)CpuNative.ReadTpidrEl1();
        }

        /// <summary>Allocates a 16 KiB higher-half kernel stack and records its 4 physical frames.</summary>
        /// <returns>16-byte-aligned higher-half stack top address.</returns>
        private static ulong AllocateKernelStack16KiB()
        {
            ulong phys = PhysicalAllocator.AllocZeroContiguous4K(StackFrames16KiB);
            if (phys == 0UL)
            {
                KernelPlatform.Panic("Out of physical frames allocating ARM64 16 KiB kernel stack");
            }
            for (uint i = 0; i < StackFrames16KiB; i++)
            {
                RecordOwnedFrame(phys + ((ulong)i * PageTables.Page4K));
            }
            return PhysicalAllocator.PhysToVirt(phys) + StackBytes16KiB;
        }

        /// <summary>Allocates the permanent 16 KiB higher-half boot stack for BSP transition.</summary>
        /// <returns>16-byte-aligned higher-half stack top address.</returns>
        internal static ulong AllocateHigherHalfBootStack()
        {
            return AllocateKernelStack16KiB();
        }

        /// <summary>Initializes BSP <see cref="CpuLocalData"/>, installs TPIDR_EL1, and records CPU 0 online.</summary>
        internal static void InitializeBsp()
        {
            CpuLocalData* bsp = GetBspSlotPtr();
            *bsp = default;
            bsp->SelfPtr = (ulong)bsp;
            bsp->KernelRsp0 = AllocateKernelStack16KiB();
            bsp->SyscallStackTop = AllocateKernelStack16KiB();
            bsp->CpuId = 0u;
            bsp->ApicId = 0u;
            bsp->ActiveCr3 = PageTables.Pml4Physical;
            bsp->MpidrAffinity = Arm64Acpi.MaskMpidrAffinity(CpuNative.ReadMpidr());

            CpuNative.WriteTpidrEl1((ulong)bsp);
            OnlineCpuCount = 1u;
            IsInitialized = true;
        }

        /// <summary>Allocates per-CPU stacks and populates <see cref="CpuLocalData"/> for secondary processor <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier (1..CapacityCpuCount-1).</param>
        /// <param name="mpidrAffinity">Canonical 64-bit MPIDR affinity from ACPI MADT.</param>
        /// <param name="apBootSchedStackTop">Receives the 16-byte-aligned higher-half scheduler stack top for this AP.</param>
        internal static void PrepareApStacksAndSlot(uint cpuId, ulong mpidrAffinity, out ulong apBootSchedStackTop)
        {
            CpuLocalData* slot = GetCpuSlot(cpuId);
            *slot = default;
            slot->SelfPtr = (ulong)slot;
            slot->KernelRsp0 = AllocateKernelStack16KiB();
            slot->SyscallStackTop = AllocateKernelStack16KiB();
            slot->CpuId = cpuId;
            slot->ApicId = cpuId;
            slot->ActiveCr3 = PageTables.Pml4Physical;
            slot->MpidrAffinity = mpidrAffinity;
            apBootSchedStackTop = AllocateKernelStack16KiB();
        }

        /// <summary>Activates TPIDR_EL1 on secondary processor <paramref name="cpuId"/> after higher-half entry.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        internal static void ActivateAp(uint cpuId)
        {
            CpuLocalData* slot = GetCpuSlot(cpuId);
            CpuNative.WriteTpidrEl1((ulong)slot);
        }
    }
}
