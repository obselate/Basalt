using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;

namespace Basalt.Kernel.Arch
{
    /// <summary>Holds per-processor kernel state addressed directly through GS base (gs:[0x00..0x6F]) with SWAPGS isolation.</summary>
    [StructLayout(LayoutKind.Explicit, Size = 128)]
    internal struct CpuLocalData
    {
        /// <summary>Self-referential higher-half pointer read by <c>mov rax, gs:[0]</c>.</summary>
        [FieldOffset(0x00)]
        internal ulong SelfPtr;

        /// <summary>Top of this core's 16 KiB Ring-0 privilege-transition stack (TSS RSP0).</summary>
        [FieldOffset(0x08)]
        internal ulong KernelRsp0;

        /// <summary>Top of this core's 16 KiB Ring-0 SYSCALL execution stack.</summary>
        [FieldOffset(0x10)]
        internal ulong SyscallStackTop;

        /// <summary>Scratch slot preserving user RSP across the SYSCALL stack pivot.</summary>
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

        /// <summary>Hardware Local APIC identifier for this processor.</summary>
        [FieldOffset(0x3C)]
        internal uint ApicId;

        /// <summary>Physical PML4 base currently active in CR3 on this processor.</summary>
        [FieldOffset(0x40)]
        internal ulong ActiveCr3;

        /// <summary>Bitmask of lock ranks currently held on this processor for SMP-03 order enforcement.</summary>
        [FieldOffset(0x48)]
        internal byte HeldLockRankMask;

        /// <summary>Cumulative count of Local APIC timer interrupts handled on this core.</summary>
        [FieldOffset(0x50)]
        internal ulong TimerIrqCount;

        /// <summary>Cumulative count of Ring-3 thread preemptions executed on this core.</summary>
        [FieldOffset(0x58)]
        internal ulong PreemptCount;

        /// <summary>Cumulative count of cross-core TLB shootdown IPIs acknowledged by this core.</summary>
        [FieldOffset(0x60)]
        internal ulong TlbShootdownAckCount;

        /// <summary>Cumulative count of cross-core reschedule IPIs serviced by this core.</summary>
        [FieldOffset(0x68)]
        internal ulong RescheduleIpiCount;

        /// <summary>Top of this core's 16 KiB IST1 double-fault stack.</summary>
        [FieldOffset(0x70)]
        internal ulong Ist1Top;

        /// <summary>Top of this core's 16 KiB IST2 NMI stack.</summary>
        [FieldOffset(0x78)]
        internal ulong Ist2Top;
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
        /// <summary>Physical addresses of the 4 BSP boot stack frames plus 16 BSP kernel/IST/SYSCALL stack frames.</summary>
        internal fixed ulong Frames[24];
    }

    /// <summary>Manages per-processor GS-based local state, per-core GDT/TSS instances, SYSCALL MSRs, and kernel stacks dynamically scaled up to 1,024 CPUs.</summary>
    internal static unsafe class CpuLocal
    {
        /// <summary>Maximum number of logical processors supported across dynamic per-CPU allocations.</summary>
        internal const int MaxCpus = CpuMask.MaxCpus;

        /// <summary>Number of contiguous 4 KiB frames allocated for each 16 KiB per-CPU kernel stack.</summary>
        private const uint StackFrames16KiB = 4u;

        /// <summary>Byte size of each 16 KiB per-CPU kernel stack.</summary>
        private const ulong StackBytes16KiB = 16384UL;

        /// <summary>MSR address for IA32_STAR.</summary>
        private const uint MsrStar = 0xC0000081u;

        /// <summary>MSR address for IA32_LSTAR.</summary>
        private const uint MsrLstar = 0xC0000082u;

        /// <summary>MSR address for IA32_FMASK (SFMASK).</summary>
        private const uint MsrSfmask = 0xC0000084u;

        /// <summary>MSR address for IA32_FS_BASE.</summary>
        internal const uint MsrFsBase = 0xC0000100u;

        /// <summary>MSR address for IA32_GS_BASE.</summary>
        private const uint MsrGsBase = 0xC0000101u;

        /// <summary>MSR address for IA32_KERNEL_GS_BASE.</summary>
        internal const uint MsrKernelGsBase = 0xC0000102u;

        /// <summary>Indicates whether the BSP <see cref="CpuLocalData"/> and GS base are active.</summary>
        internal static bool IsInitialized;

        /// <summary>Count of logical processors initialized and online.</summary>
        internal static uint OnlineCpuCount;

        /// <summary>Allocated logical processor capacity across BSP slot 0 and dynamic AP slots.</summary>
        internal static uint CapacityCpuCount = 1u;

        /// <summary>Exact total count of 4 KiB physical frames allocated for boot and per-CPU kernel stacks.</summary>
        internal static ulong AllocatedFrameCount;

        /// <summary>Number of recorded physical stack frame addresses tracked for <see cref="Audit.KernelAudit"/>.</summary>
        internal static uint AllocatedStackFrameCount;

        /// <summary>Dedicated cache-line-aligned BSP <see cref="CpuLocalData"/> storage remaining at a stable address across SMP bring-up.</summary>
        private static BspCpuAlignedStorage _bspCpu;

        /// <summary>Dedicated BSP Global Descriptor Table.</summary>
        private static GdtStorage _bspGdt;

        /// <summary>Dedicated BSP 64-bit Task State Segment.</summary>
        private static Tss64 _bspTss;

        /// <summary>Early BSP stack-frame ledger holding up to 24 physical 4 KiB frame addresses.</summary>
        private static BspStackFramesStorage _bspStackFrames;

        /// <summary>Physical base address of the permanently carved AP <see cref="CpuLocalData"/> array (slots 1..N-1).</summary>
        private static ulong _apCpusPhys;

        /// <summary>Physical base address of the permanently carved AP <see cref="GdtStorage"/> array (slots 1..N-1).</summary>
        private static ulong _apGdtsPhys;

        /// <summary>Physical base address of the permanently carved AP <see cref="Tss64"/> array (slots 1..N-1).</summary>
        private static ulong _apTssesPhys;

        /// <summary>Physical base address of the permanently carved full stack-frame ledger once SMP expands past 1 CPU.</summary>
        private static ulong _stackLedgerPhys;

        /// <summary>Maximum number of physical stack-frame entries stored in <see cref="_stackLedgerPhys"/>.</summary>
        private static uint _stackLedgerCapacity;

        /// <summary>Permanently carves dynamic AP per-CPU tables sized exactly to <paramref name="totalCpuCount"/> discovered processors.</summary>
        /// <param name="totalCpuCount">Total discovered logical processor count (1 to <see cref="MaxCpus"/>).</param>
        /// <returns>True when storage for all processors is ready.</returns>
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
            if (CapacityCpuCount >= totalCpuCount && _apCpusPhys != 0UL)
            {
                return true;
            }

            uint apCount = totalCpuCount - 1u;
            ulong apCpusBytes = (ulong)apCount * (ulong)sizeof(CpuLocalData);
            ulong apGdtsBytes = (ulong)apCount * (ulong)sizeof(GdtStorage);
            ulong apTssesBytes = (ulong)apCount * (ulong)sizeof(Tss64);
            uint ledgerEntries = (totalCpuCount * 20u) + 8u;
            ulong ledgerBytes = (ulong)ledgerEntries * 8UL;

            ulong cpusPhys = PhysicalAllocator.CarvePermanentArenaBytes(apCpusBytes);
            ulong gdtsPhys = PhysicalAllocator.CarvePermanentArenaBytes(apGdtsBytes);
            ulong tssesPhys = PhysicalAllocator.CarvePermanentArenaBytes(apTssesBytes);
            ulong ledgerPhys = PhysicalAllocator.CarvePermanentArenaBytes(ledgerBytes);
            if (cpusPhys == 0UL || gdtsPhys == 0UL || tssesPhys == 0UL || ledgerPhys == 0UL)
            {
                return false;
            }

            ulong* dstLedger = (ulong*)PhysicalAllocator.PhysToVirt(ledgerPhys);
            fixed (BspStackFramesStorage* early = &_bspStackFrames)
            {
                uint copyCount = AllocatedStackFrameCount <= 24u ? AllocatedStackFrameCount : 24u;
                for (uint i = 0; i < copyCount; i++)
                {
                    dstLedger[i] = early->Frames[i];
                }
            }

            _apCpusPhys = cpusPhys;
            _apGdtsPhys = gdtsPhys;
            _apTssesPhys = tssesPhys;
            _stackLedgerPhys = ledgerPhys;
            _stackLedgerCapacity = ledgerEntries;
            CapacityCpuCount = totalCpuCount;
            return true;
        }

        /// <summary>Returns the physical address of recorded per-CPU kernel stack frame <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based index below <see cref="AllocatedStackFrameCount"/>.</param>
        /// <returns>4 KiB-aligned physical address, or 0 if out of range.</returns>
        internal static ulong GetAllocatedStackFramePhys(uint index)
        {
            if (index >= AllocatedStackFrameCount)
            {
                return 0;
            }
            if (_stackLedgerPhys != 0UL)
            {
                return ((ulong*)PhysicalAllocator.PhysToVirt(_stackLedgerPhys))[index];
            }
            if (index >= 24u)
            {
                return 0;
            }
            fixed (BspStackFramesStorage* ledger = &_bspStackFrames)
            {
                return ledger->Frames[index];
            }
        }

        /// <summary>Records contiguous 4 KiB stack frame physical addresses into the active audit ledger.</summary>
        /// <param name="physBase">Base physical address of the allocated stack.</param>
        /// <param name="frameCount">Number of contiguous 4 KiB frames allocated.</param>
        private static void RecordStackFrames(ulong physBase, uint frameCount)
        {
            if (_stackLedgerPhys != 0UL)
            {
                ulong* ledger = (ulong*)PhysicalAllocator.PhysToVirt(_stackLedgerPhys);
                for (uint i = 0; i < frameCount; i++)
                {
                    if (AllocatedStackFrameCount < _stackLedgerCapacity)
                    {
                        ledger[AllocatedStackFrameCount] = physBase + ((ulong)i * PhysicalAllocator.Page4K);
                        AllocatedStackFrameCount++;
                    }
                }
                return;
            }
            fixed (BspStackFramesStorage* early = &_bspStackFrames)
            {
                for (uint i = 0; i < frameCount; i++)
                {
                    if (AllocatedStackFrameCount < 24u)
                    {
                        early->Frames[AllocatedStackFrameCount] = physBase + ((ulong)i * PhysicalAllocator.Page4K);
                        AllocatedStackFrameCount++;
                    }
                }
            }
        }

        /// <summary>Returns a pointer to the 64-byte-aligned <see cref="CpuLocalData"/> slot for <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <returns>Pointer to the requested per-CPU data block, or null if out of range.</returns>
        internal static CpuLocalData* GetCpuSlot(uint cpuId)
        {
            if (cpuId == 0u)
            {
                fixed (BspCpuAlignedStorage* bsp = &_bspCpu)
                {
                    ulong aligned = ((ulong)bsp->Bytes + 63UL) & ~63UL;
                    return (CpuLocalData*)aligned;
                }
            }
            if (_apCpusPhys == 0UL || cpuId >= CapacityCpuCount)
            {
                return null;
            }
            return ((CpuLocalData*)PhysicalAllocator.PhysToVirt(_apCpusPhys)) + (cpuId - 1u);
        }

        /// <summary>Returns a pointer to the <see cref="GdtStorage"/> slot for <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <returns>Pointer to the requested per-CPU GDT storage, or null if out of range.</returns>
        private static GdtStorage* GetGdtSlot(uint cpuId)
        {
            if (cpuId == 0u)
            {
                fixed (GdtStorage* bsp = &_bspGdt)
                {
                    return bsp;
                }
            }
            if (_apGdtsPhys == 0UL || cpuId >= CapacityCpuCount)
            {
                return null;
            }
            return ((GdtStorage*)PhysicalAllocator.PhysToVirt(_apGdtsPhys)) + (cpuId - 1u);
        }

        /// <summary>Returns a pointer to the <see cref="Tss64"/> slot for <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <returns>Pointer to the requested per-CPU TSS storage, or null if out of range.</returns>
        private static Tss64* GetTssSlot(uint cpuId)
        {
            if (cpuId == 0u)
            {
                fixed (Tss64* bsp = &_bspTss)
                {
                    return bsp;
                }
            }
            if (_apTssesPhys == 0UL || cpuId >= CapacityCpuCount)
            {
                return null;
            }
            return ((Tss64*)PhysicalAllocator.PhysToVirt(_apTssesPhys)) + (cpuId - 1u);
        }

        /// <summary>Returns the current processor's <see cref="CpuLocalData"/> directly from gs:[0].</summary>
        /// <returns>Higher-half pointer to the executing processor's <see cref="CpuLocalData"/>.</returns>
        internal static CpuLocalData* Current()
        {
            return CpuNative.GetCurrentCpuLocal();
        }

        /// <summary>Allocates a 16 KiB physically contiguous stack in the higher half for the permanent BSP boot pivot.</summary>
        /// <returns>16-byte-aligned top virtual address of the new higher-half boot stack.</returns>
        internal static ulong AllocateHigherHalfBootStack()
        {
            ulong phys = PhysicalAllocator.AllocZeroContiguous4K(StackFrames16KiB);
            if (phys == 0)
            {
                KernelPlatform.Panic("Higher-half BSP boot stack allocation failed");
                return 0;
            }
            AllocatedFrameCount += StackFrames16KiB;
            RecordStackFrames(phys, StackFrames16KiB);
            return (PhysicalAllocator.PhysToVirt(phys) + StackBytes16KiB) & ~0xFUL;
        }

        /// <summary>Allocates a 16 KiB physically contiguous kernel stack and returns its aligned higher-half top address.</summary>
        /// <returns>16-byte-aligned higher-half stack top address.</returns>
        private static ulong AllocateCoreStack16KiB()
        {
            ulong phys = PhysicalAllocator.AllocZeroContiguous4K(StackFrames16KiB);
            if (phys == 0)
            {
                KernelPlatform.Panic("Per-CPU 16 KiB kernel stack allocation failed");
                return 0;
            }
            AllocatedFrameCount += StackFrames16KiB;
            RecordStackFrames(phys, StackFrames16KiB);
            return (PhysicalAllocator.PhysToVirt(phys) + StackBytes16KiB) & ~0xFUL;
        }

        /// <summary>Reads the initial hardware Local APIC ID using CPUID leaf 0x0B EDX when supported or leaf 1 EBX[31:24].</summary>
        /// <returns>Initial APIC identifier for this processor.</returns>
        private static uint ReadInitialApicId()
        {
            uint* regs = stackalloc uint[4];
            CpuNative.CpuId(0u, 0u, regs);
            if (regs[0] >= 0x0Bu)
            {
                CpuNative.CpuId(0x0Bu, 0u, regs);
                if (regs[1] != 0u || regs[3] != 0u)
                {
                    return regs[3];
                }
            }
            CpuNative.CpuId(1u, 0u, regs);
            return regs[1] >> 24;
        }

        /// <summary>Programs GS_BASE, KERNEL_GS_BASE, and SYSCALL MSRs on the executing processor for <paramref name="cpu"/>.</summary>
        /// <param name="cpu">Pointer to this processor's higher-half <see cref="CpuLocalData"/> block.</param>
        private static void LoadGsAndSyscallMsrs(CpuLocalData* cpu)
        {
            CpuNative.WriteMsr(MsrGsBase, (ulong)cpu);
            CpuNative.WriteMsr(MsrKernelGsBase, 0UL);

            ulong star = (((ulong)DescriptorTables.KernelDataSelector | 3UL) << 48)
                       | ((ulong)DescriptorTables.KernelCodeSelector << 32);
            CpuNative.WriteMsr(MsrStar, star);
            CpuNative.WriteMsr(MsrLstar, CpuNative.GetSyscallEntryAddr());
            CpuNative.WriteMsr(MsrSfmask, 0x0004_4700UL);
        }

        /// <summary>Allocates a 16 KiB physically contiguous IST stack reserving the top 16 bytes for the owning <see cref="CpuLocalData"/> pointer.</summary>
        /// <param name="cpu">Owning processor's higher-half <see cref="CpuLocalData"/> pointer stored at the IST stack top.</param>
        /// <returns>16-byte-aligned higher-half IST stack top address where <c>*(ulong*)istTop == (ulong)cpu</c>.</returns>
        private static ulong AllocateIstStack16KiB(CpuLocalData* cpu)
        {
            ulong phys = PhysicalAllocator.AllocZeroContiguous4K(StackFrames16KiB);
            if (phys == 0)
            {
                KernelPlatform.Panic("Per-CPU 16 KiB IST stack allocation failed");
                return 0;
            }
            AllocatedFrameCount += StackFrames16KiB;
            RecordStackFrames(phys, StackFrames16KiB);
            ulong istTop = (PhysicalAllocator.PhysToVirt(phys) + StackBytes16KiB - 16UL) & ~0xFUL;
            *(ulong*)istTop = (ulong)cpu;
            return istTop;
        }

        /// <summary>Initializes the Bootstrap Processor per-CPU GDT, TSS, IST/RSP0/SYSCALL stacks, GS base, and SYSCALL MSRs.</summary>
        internal static void InitializeBsp()
        {
            CpuLocalData* cpu = GetCpuSlot(0u);
            ulong rsp0Top = AllocateCoreStack16KiB();
            ulong ist1Top = AllocateIstStack16KiB(cpu);
            ulong ist2Top = AllocateIstStack16KiB(cpu);
            ulong syscallTop = AllocateCoreStack16KiB();

            *cpu = default;
            cpu->SelfPtr = (ulong)cpu;
            cpu->KernelRsp0 = rsp0Top;
            cpu->SyscallStackTop = syscallTop;
            cpu->Ist1Top = ist1Top;
            cpu->Ist2Top = ist2Top;
            cpu->CpuId = 0u;
            cpu->ApicId = ReadInitialApicId();
            cpu->ActiveCr3 = PageTables.Pml4Physical;

            DescriptorTables.LoadCoreGdtAndTss(GetGdtSlot(0u), GetTssSlot(0u), rsp0Top, ist1Top, ist2Top);
            LoadGsAndSyscallMsrs(cpu);

            OnlineCpuCount = 1u;
            IsInitialized = true;

            CpuLocalData* check = Current();
            if (check != cpu || (ulong)check < PageTables.HigherHalfBase)
            {
                KernelPlatform.Panic("CpuLocal GS base verification failed");
                return;
            }

            Telemetry.Begin("early_boot", "cpu_local", "pass");
            Telemetry.FieldDec("cpu_id", check->CpuId);
            Telemetry.FieldDec("apic_id", check->ApicId);
            Telemetry.FieldHex("gs_base", (ulong)check);
            Telemetry.FieldDec("frames", AllocatedFrameCount);
            Telemetry.End();

            SerialCom1.Write("[BASALT] Per-CPU CpuLocal active (cpu=0 gs_base=");
            SerialCom1.WriteHex((ulong)check);
            SerialCom1.WriteLine(")");
        }

        /// <summary>Pre-allocates five 16 KiB kernel stacks on the BSP and initializes the <see cref="CpuLocalData"/> slot for an AP.</summary>
        /// <param name="cpuId">Logical processor index (1 to <see cref="MaxCpus"/> - 1).</param>
        /// <param name="apicId">Hardware Local APIC identifier discovered in MADT.</param>
        /// <param name="apBootSchedStackTop">Receives the higher-half 16 KiB scheduler/boot stack top for the AP.</param>
        internal static void PrepareApStacksAndSlot(uint cpuId, uint apicId, out ulong apBootSchedStackTop)
        {
            CpuLocalData* cpu = GetCpuSlot(cpuId);
            apBootSchedStackTop = AllocateCoreStack16KiB();
            ulong rsp0Top = AllocateCoreStack16KiB();
            ulong ist1Top = AllocateIstStack16KiB(cpu);
            ulong ist2Top = AllocateIstStack16KiB(cpu);
            ulong syscallTop = AllocateCoreStack16KiB();

            *cpu = default;
            cpu->SelfPtr = (ulong)cpu;
            cpu->KernelRsp0 = rsp0Top;
            cpu->SyscallStackTop = syscallTop;
            cpu->Ist1Top = ist1Top;
            cpu->Ist2Top = ist2Top;
            cpu->CpuId = cpuId;
            cpu->ApicId = apicId;
            cpu->ActiveCr3 = PageTables.Pml4Physical;
        }

        /// <summary>Loads per-core GDT, TSS, GS_BASE, KERNEL_GS_BASE, and SYSCALL MSRs on an Application Processor.</summary>
        /// <param name="cpuId">Logical processor index assigned to this AP.</param>
        internal static void ActivateAp(uint cpuId)
        {
            CpuLocalData* cpu = GetCpuSlot(cpuId);
            DescriptorTables.LoadCoreGdtAndTss(GetGdtSlot(cpuId), GetTssSlot(cpuId), cpu->KernelRsp0, cpu->Ist1Top, cpu->Ist2Top);
            LoadGsAndSyscallMsrs(cpu);
        }
    }
}
