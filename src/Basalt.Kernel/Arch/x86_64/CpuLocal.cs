using System.Runtime.InteropServices;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;

namespace Basalt.Kernel.Arch.X86_64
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

    /// <summary>Static storage buffer holding up to 64 cache-line-aligned per-CPU <see cref="CpuLocalData"/> control blocks.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct CpuLocalTableStorage
    {
        /// <summary>Raw byte backing store over-allocated by 64 bytes so slot 0 aligns on a 64-byte cache line.</summary>
        internal fixed byte Bytes[(64 * 128) + 64];
    }

    /// <summary>Static storage buffer recording physical addresses of all 4 KiB per-CPU kernel stack frames.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct CpuStackFramesStorage
    {
        /// <summary>Physical addresses of up to 64 CPUs times 20 stack frames plus 4 BSP boot stack frames.</summary>
        internal fixed ulong Frames[(64 * 20) + 4];
    }

    /// <summary>Static storage buffer holding 64 per-CPU 7-slot GDT tables.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct CpuGdtTableStorage
    {
        /// <summary>Raw byte backing store sized for 64 <see cref="GdtStorage"/> tables.</summary>
        internal fixed byte Bytes[64 * 56];
    }

    /// <summary>Static storage buffer holding 64 per-CPU 64-bit TSS instances.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct CpuTssTableStorage
    {
        /// <summary>Raw byte backing store sized for 64 <see cref="Tss64"/> structures.</summary>
        internal fixed byte Bytes[64 * 104];
    }

    /// <summary>Manages per-processor GS-based local state, per-core GDT/TSS instances, SYSCALL MSRs, and kernel stacks for BSP and APs.</summary>
    internal static unsafe class CpuLocal
    {
        /// <summary>Maximum number of logical processors supported in the static per-CPU tables.</summary>
        internal const int MaxCpus = 64;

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

        /// <summary>MSR address for IA32_GS_BASE.</summary>
        private const uint MsrGsBase = 0xC0000101u;

        /// <summary>MSR address for IA32_KERNEL_GS_BASE.</summary>
        internal const uint MsrKernelGsBase = 0xC0000102u;

        /// <summary>Indicates whether the BSP <see cref="CpuLocalData"/> and GS base are active.</summary>
        internal static bool IsInitialized;

        /// <summary>Count of logical processors initialized and online.</summary>
        internal static uint OnlineCpuCount;

        /// <summary>Exact total count of 4 KiB physical frames allocated for boot and per-CPU kernel stacks.</summary>
        internal static ulong AllocatedFrameCount;

        /// <summary>Number of recorded physical stack frame addresses stored in <see cref="_stackFrames"/>.</summary>
        internal static uint AllocatedStackFrameCount;

        /// <summary>Static array of per-CPU local data blocks.</summary>
        private static CpuLocalTableStorage _cpus;

        /// <summary>Static array of per-CPU Global Descriptor Tables.</summary>
        private static CpuGdtTableStorage _gdts;

        /// <summary>Static array of per-CPU 64-bit Task State Segments.</summary>
        private static CpuTssTableStorage _tsses;

        /// <summary>Static ledger of every 4 KiB physical frame allocated for boot and per-CPU kernel stacks.</summary>
        private static CpuStackFramesStorage _stackFrames;

        /// <summary>Returns the physical address of recorded per-CPU kernel stack frame <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based index below <see cref="AllocatedStackFrameCount"/>.</param>
        /// <returns>4 KiB-aligned physical address, or 0 if out of range.</returns>
        internal static ulong GetAllocatedStackFramePhys(uint index)
        {
            if (index >= AllocatedStackFrameCount)
            {
                return 0;
            }
            fixed (CpuStackFramesStorage* ledger = &_stackFrames)
            {
                return ledger->Frames[index];
            }
        }

        /// <summary>Records contiguous 4 KiB stack frame physical addresses into the static audit ledger.</summary>
        /// <param name="physBase">Base physical address of the allocated stack.</param>
        /// <param name="frameCount">Number of contiguous 4 KiB frames allocated.</param>
        private static void RecordStackFrames(ulong physBase, uint frameCount)
        {
            fixed (CpuStackFramesStorage* ledger = &_stackFrames)
            {
                for (uint i = 0; i < frameCount; i++)
                {
                    if (AllocatedStackFrameCount < (uint)((MaxCpus * 20) + 4))
                    {
                        ledger->Frames[AllocatedStackFrameCount] = physBase + ((ulong)i * PhysicalAllocator.Page4K);
                        AllocatedStackFrameCount++;
                    }
                }
            }
        }

        /// <summary>Returns a pointer to the 64-byte-aligned <see cref="CpuLocalData"/> slot for <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <returns>Pointer to the requested per-CPU data block.</returns>
        internal static CpuLocalData* GetCpuSlot(uint cpuId)
        {
            fixed (CpuLocalTableStorage* storage = &_cpus)
            {
                ulong alignedBase = ((ulong)storage->Bytes + 63UL) & ~63UL;
                return ((CpuLocalData*)alignedBase) + cpuId;
            }
        }

        /// <summary>Returns a pointer to the <see cref="GdtStorage"/> slot for <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <returns>Pointer to the requested per-CPU GDT storage.</returns>
        private static GdtStorage* GetGdtSlot(uint cpuId)
        {
            fixed (CpuGdtTableStorage* storage = &_gdts)
            {
                return ((GdtStorage*)storage->Bytes) + cpuId;
            }
        }

        /// <summary>Returns a pointer to the <see cref="Tss64"/> slot for <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <returns>Pointer to the requested per-CPU TSS storage.</returns>
        private static Tss64* GetTssSlot(uint cpuId)
        {
            fixed (CpuTssTableStorage* storage = &_tsses)
            {
                return ((Tss64*)storage->Bytes) + cpuId;
            }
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
