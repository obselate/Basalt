using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;

namespace Basalt.Kernel.Arch
{
    /// <summary>Holds per-processor kernel state addressed directly through GS base (gs:[0x00..0x97]) with SWAPGS and KPTI CR3 isolation.</summary>
    [StructLayout(LayoutKind.Explicit, Size = 192)]
    internal struct CpuLocalData
    {
        /// <summary>Self-referential higher-half pointer read by <c>mov rax, gs:[0]</c>.</summary>
        [FieldOffset(0x00)]
        internal ulong SelfPtr;

        /// <summary>Top of this core's 16 KB Ring-0 privilege-transition stack (TSS RSP0).</summary>
        [FieldOffset(0x08)]
        internal ulong KernelRsp0;

        /// <summary>Top of this core's 16 KB Ring-0 SYSCALL execution stack.</summary>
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

        /// <summary>Bitmask of lock ranks currently held on this processor for lock-rank order enforcement.</summary>
        [FieldOffset(0x48)]
        internal byte HeldLockRankMask;

        /// <summary>Non-zero when a timer or reschedule interrupt arrived while this processor was in Ring 0 and must preempt before returning to Ring 3.</summary>
        [FieldOffset(0x49)]
        internal byte ReschedPending;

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

        /// <summary>Top of this core's 16 KB IST1 double-fault stack.</summary>
        [FieldOffset(0x70)]
        internal ulong Ist1Top;

        /// <summary>Top of this core's 16 KB IST2 NMI stack.</summary>
        [FieldOffset(0x78)]
        internal ulong Ist2Top;

        /// <summary>Full kernel CR3 value (with kernel PCID and NOFLUSH bit) loaded on Ring-3 to Ring-0 KPTI entry, or 0 when KPTI is inactive.</summary>
        [FieldOffset(0x80)]
        internal ulong KptiKernelCr3;

        /// <summary>Paired KPTI user CR3 value (with user PCID and optional NOFLUSH bit) loaded on Ring-0 to Ring-3 exit, or 0 when KPTI is inactive.</summary>
        [FieldOffset(0x88)]
        internal ulong KptiUserCr3;

        /// <summary>Active kernel-side 12-bit PCID loaded on this processor, or 0 when running the kernel root or without PCID.</summary>
        [FieldOffset(0x90)]
        internal ushort ActivePcid;

        /// <summary>Active KPTI user-side 12-bit PCID loaded for Ring-3 execution, or 0 when KPTI or PCID is inactive.</summary>
        [FieldOffset(0x92)]
        internal ushort ActiveUserPcid;

        /// <summary>Reserved alignment padding.</summary>
        [FieldOffset(0x94)]
        internal uint KptiPad;

        /// <summary>Cached absolute TSC deadline currently armed in hardware, or 0 when disarmed.</summary>
        [FieldOffset(0x98)]
        internal ulong ArmedTimerDeadline;

        /// <summary>Cached Ring-3 FS base last observed or written on this logical processor.</summary>
        [FieldOffset(0xA0)]
        internal ulong CachedUserFsBase;

        /// <summary>Cached Ring-3 IA32_KERNEL_GS_BASE last observed or written on this logical processor.</summary>
        [FieldOffset(0xA8)]
        internal ulong CachedUserGsBase;

        /// <summary>Non-zero while <see cref="CachedUserFsBase"/> and <see cref="CachedUserGsBase"/> match live hardware MSRs.</summary>
        [FieldOffset(0xB0)]
        internal byte UserTlsCacheValid;

        /// <summary>Non-zero when Ring-3 exits on this core must execute VERW to overwrite microarchitectural buffers.</summary>
        [FieldOffset(0xB1)]
        internal byte VerwOnReturn;

        /// <summary>Data segment selector operand passed to VERW on Ring-3 return.</summary>
        [FieldOffset(0xB2)]
        internal ushort VerwSelector;

        /// <summary>Identifier of the last task dispatched on this logical processor for Pico IBPB tracking.</summary>
        [FieldOffset(0xB4)]
        internal uint LastTaskId;

        /// <summary>Generation of the last task dispatched on this logical processor for Pico IBPB tracking.</summary>
        [FieldOffset(0xB8)]
        internal uint LastTaskGen;

        /// <summary>Non-zero when the last task dispatched on this logical processor had <c>TaskFlags.PicoProcess</c>.</summary>
        [FieldOffset(0xBC)]
        internal byte LastTaskWasPico;
    }

    /// <summary>Fixed 48-slot early boot ledger holding BSP boot, descriptor, and guarded kernel stack frame physical addresses prior to SMP discovery.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct BspStackFramesStorage
    {
        /// <summary>Physical addresses of the guarded BSP boot, kernel, IST, and SYSCALL stack frames plus descriptor frames.</summary>
        internal fixed ulong Frames[48];
    }

    /// <summary>Manages per-processor GS-based local state, per-core GDT/TSS instances, SYSCALL MSRs, and kernel stacks dynamically scaled up to 1,024 CPUs.</summary>
    internal static unsafe class CpuLocal
    {
        /// <summary>Maximum number of logical processors supported across dynamic per-CPU allocations.</summary>
        internal const int MaxCpus = CpuMask.MaxCpus;

        /// <summary>Capacity of the static early BSP frame ledger before SMP expansion.</summary>
        private const uint EarlyBspLedgerCapacity = 48u;

        /// <summary>Number of contiguous 4 KB frames allocated for each 16 KB per-CPU kernel stack.</summary>
        private const uint StackFrames16KB = 4u;

        /// <summary>Byte size of each 16 KB per-CPU kernel stack.</summary>
        private const ulong StackBytes16KB = 16384UL;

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

        /// <summary>Exact total count of 4 KB physical frames allocated for boot and per-CPU kernel stacks.</summary>
        internal static ulong AllocatedFrameCount;

        /// <summary>Number of recorded physical stack frame addresses tracked for <see cref="Audit.KernelAudit"/>.</summary>
        internal static uint AllocatedStackFrameCount;

        /// <summary>Dedicated 4 KB physical frame holding BSP <see cref="CpuLocalData"/>, <see cref="GdtStorage"/>, and <see cref="Tss64"/> isolated from kernel .bss globals.</summary>
        internal static ulong BspMetaPhys;

        /// <summary>Early BSP stack-frame ledger holding up to 48 physical 4 KB frame addresses.</summary>
        private static BspStackFramesStorage _bspStackFrames;

        /// <summary>Physical base address of the permanently carved AP <see cref="CpuLocalData"/> array (slots 1..N-1).</summary>
        internal static ulong ApCpusPhys;

        /// <summary>Byte length of the carved AP <see cref="CpuLocalData"/> array.</summary>
        internal static ulong ApCpusBytes;

        /// <summary>Physical base address of the permanently carved AP <see cref="GdtStorage"/> array (slots 1..N-1).</summary>
        internal static ulong ApGdtsPhys;

        /// <summary>Byte length of the carved AP <see cref="GdtStorage"/> array.</summary>
        internal static ulong ApGdtsBytes;

        /// <summary>Physical base address of the permanently carved AP <see cref="Tss64"/> array (slots 1..N-1).</summary>
        internal static ulong ApTssesPhys;

        /// <summary>Byte length of the carved AP <see cref="Tss64"/> array.</summary>
        internal static ulong ApTssesBytes;

        /// <summary>Physical base address of the permanently carved full stack-frame ledger once SMP expands past 1 CPU.</summary>
        private static ulong _stackLedgerPhys;

        /// <summary>Maximum number of physical stack-frame entries stored in <see cref="_stackLedgerPhys"/>.</summary>
        private static uint _stackLedgerCapacity;

        /// <summary>Records one dedicated 4 KB core infrastructure frame (such as IDT or BSP metadata) for <see cref="Audit.KernelAudit"/>.</summary>
        /// <param name="phys">4 KB-aligned physical address of the allocated frame.</param>
        internal static void RecordOwnedCoreFrame(ulong phys)
        {
            AllocatedFrameCount++;
            RecordStackFrames(phys, 1u);
        }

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
            if (CapacityCpuCount >= totalCpuCount && ApCpusPhys != 0UL)
            {
                return true;
            }

            uint apCount = totalCpuCount - 1u;
            ulong apCpusBytes = (ulong)apCount * (ulong)sizeof(CpuLocalData);
            ulong apGdtsBytes = (ulong)apCount * (ulong)sizeof(GdtStorage);
            ulong apTssesBytes = (ulong)apCount * (ulong)sizeof(Tss64);
            uint ledgerEntries = (totalCpuCount * 30u) + 16u;
            ulong ledgerBytes = (ulong)ledgerEntries * 8UL;

            ulong cpusPhys = PhysicalAllocator.CarvePermanentArenaBytes(apCpusBytes);
            ulong gdtsPhys = PhysicalAllocator.CarvePermanentArenaBytes(apGdtsBytes);
            ulong tssesPhys = PhysicalAllocator.CarvePermanentArenaBytes(apTssesBytes);
            ulong ledgerPhys = PhysicalAllocator.CarvePermanentArenaBytes(ledgerBytes);
            if (cpusPhys == 0UL || gdtsPhys == 0UL || tssesPhys == 0UL || ledgerPhys == 0UL ||
                !ContextTagCache.EnsureCapacityForCpus(totalCpuCount) ||
                !TlbShootdown.EnsureCapacityForCpus(totalCpuCount) ||
                !PhysicalAllocator.EnsureMagazinesForCpus(totalCpuCount))
            {
                return false;
            }

            ulong* dstLedger = (ulong*)PhysicalAllocator.PhysToVirt(ledgerPhys);
            fixed (BspStackFramesStorage* early = &_bspStackFrames)
            {
                uint copyCount = AllocatedStackFrameCount <= EarlyBspLedgerCapacity ? AllocatedStackFrameCount : EarlyBspLedgerCapacity;
                for (uint i = 0; i < copyCount; i++)
                {
                    dstLedger[i] = early->Frames[i];
                }
            }

            ApCpusPhys = cpusPhys;
            ApCpusBytes = apCpusBytes;
            ApGdtsPhys = gdtsPhys;
            ApGdtsBytes = apGdtsBytes;
            ApTssesPhys = tssesPhys;
            ApTssesBytes = apTssesBytes;
            _stackLedgerPhys = ledgerPhys;
            _stackLedgerCapacity = ledgerEntries;
            CapacityCpuCount = totalCpuCount;
            return true;
        }

        /// <summary>Returns the physical address of recorded per-CPU kernel stack frame <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based index below <see cref="AllocatedStackFrameCount"/>.</param>
        /// <returns>4 KB-aligned physical address, or 0 if out of range.</returns>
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
            if (index >= EarlyBspLedgerCapacity)
            {
                return 0;
            }
            fixed (BspStackFramesStorage* ledger = &_bspStackFrames)
            {
                return ledger->Frames[index];
            }
        }

        /// <summary>Records contiguous 4 KB stack frame physical addresses into the active audit ledger.</summary>
        /// <param name="physBase">Base physical address of the allocated stack.</param>
        /// <param name="frameCount">Number of contiguous 4 KB frames allocated.</param>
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
                    if (AllocatedStackFrameCount < EarlyBspLedgerCapacity)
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
                return BspMetaPhys != 0UL ? (CpuLocalData*)PhysicalAllocator.PhysToVirt(BspMetaPhys) : null;
            }
            if (ApCpusPhys == 0UL || cpuId >= CapacityCpuCount)
            {
                return null;
            }
            return ((CpuLocalData*)PhysicalAllocator.PhysToVirt(ApCpusPhys)) + (cpuId - 1u);
        }

        /// <summary>Returns a pointer to the <see cref="GdtStorage"/> slot for <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <returns>Pointer to the requested per-CPU GDT storage, or null if out of range.</returns>
        private static GdtStorage* GetGdtSlot(uint cpuId)
        {
            if (cpuId == 0u)
            {
                return BspMetaPhys != 0UL ? (GdtStorage*)(PhysicalAllocator.PhysToVirt(BspMetaPhys) + 0x100UL) : null;
            }
            if (ApGdtsPhys == 0UL || cpuId >= CapacityCpuCount)
            {
                return null;
            }
            return ((GdtStorage*)PhysicalAllocator.PhysToVirt(ApGdtsPhys)) + (cpuId - 1u);
        }

        /// <summary>Returns a pointer to the <see cref="Tss64"/> slot for <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <returns>Pointer to the requested per-CPU TSS storage, or null if out of range.</returns>
        private static Tss64* GetTssSlot(uint cpuId)
        {
            if (cpuId == 0u)
            {
                return BspMetaPhys != 0UL ? (Tss64*)(PhysicalAllocator.PhysToVirt(BspMetaPhys) + 0x200UL) : null;
            }
            if (ApTssesPhys == 0UL || cpuId >= CapacityCpuCount)
            {
                return null;
            }
            return ((Tss64*)PhysicalAllocator.PhysToVirt(ApTssesPhys)) + (cpuId - 1u);
        }

        /// <summary>Returns the current processor's <see cref="CpuLocalData"/> directly from gs:[0].</summary>
        /// <returns>Higher-half pointer to the executing processor's <see cref="CpuLocalData"/>.</returns>
        internal static CpuLocalData* Current()
        {
            return CpuNative.GetCurrentCpuLocal();
        }

        /// <summary>Allocates a 16 KB physically contiguous higher-half kernel stack bracketed by unmapped 4 KB lower and upper guard pages.</summary>
        /// <param name="panicReason">Diagnostic message emitted if contiguous frame allocation fails.</param>
        /// <returns>Physical base address of the usable 16 KB stack region above the lower guard page.</returns>
        private static ulong AllocateGuardedStackBase16KB(string panicReason)
        {
            uint totalFrames = StackFrames16KB + 2u;
            ulong phys = PhysicalAllocator.AllocZeroContiguous4K(totalFrames);
            if (phys == 0UL)
            {
                KernelPlatform.Panic(panicReason);
                return 0UL;
            }
            AllocatedFrameCount += totalFrames;
            RecordStackFrames(phys, totalFrames);
            ulong guardLowPhys = phys;
            ulong stackPhys = phys + PageTables.Page4K;
            ulong guardHighPhys = stackPhys + StackBytes16KB;
            if (PageTables.IsActive)
            {
                PageTables.UnmapKernelGuardPage4K(guardLowPhys);
                PageTables.UnmapKernelGuardPage4K(guardHighPhys);
            }
            return stackPhys;
        }

        /// <summary>Allocates a 16 KB physically contiguous guarded stack in the higher half for the permanent BSP boot pivot.</summary>
        /// <returns>16-byte-aligned top virtual address of the new higher-half boot stack.</returns>
        internal static ulong AllocateHigherHalfBootStack()
        {
            ulong stackPhys = AllocateGuardedStackBase16KB("Higher-half BSP boot stack allocation failed");
            return (PhysicalAllocator.PhysToVirt(stackPhys) + StackBytes16KB) & ~0xFUL;
        }

        /// <summary>Allocates a 16 KB physically contiguous guarded kernel stack and returns its aligned higher-half top address.</summary>
        /// <returns>16-byte-aligned higher-half stack top address.</returns>
        private static ulong AllocateCoreStack16KB()
        {
            ulong stackPhys = AllocateGuardedStackBase16KB("Per-CPU 16 KB kernel stack allocation failed");
            return (PhysicalAllocator.PhysToVirt(stackPhys) + StackBytes16KB) & ~0xFUL;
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

        /// <summary>Allocates a 16 KB physically contiguous guarded IST stack reserving the top 16 bytes for the owning <see cref="CpuLocalData"/> pointer.</summary>
        /// <param name="cpu">Owning processor's higher-half <see cref="CpuLocalData"/> pointer stored at the IST stack top.</param>
        /// <returns>16-byte-aligned higher-half IST stack top address where <c>*(ulong*)istTop == (ulong)cpu</c>.</returns>
        private static ulong AllocateIstStack16KB(CpuLocalData* cpu)
        {
            ulong stackPhys = AllocateGuardedStackBase16KB("Per-CPU 16 KB IST stack allocation failed");
            ulong istTop = (PhysicalAllocator.PhysToVirt(stackPhys) + StackBytes16KB - 16UL) & ~0xFUL;
            *(ulong*)istTop = (ulong)cpu;
            return istTop;
        }

        /// <summary>Initializes the Bootstrap Processor per-CPU GDT, TSS, IST/RSP0/SYSCALL stacks, GS base, and SYSCALL MSRs.</summary>
        internal static void InitializeBsp()
        {
            ulong bspMetaPhys = PhysicalAllocator.AllocZeroFrame4K();
            if (bspMetaPhys == 0UL)
            {
                KernelPlatform.Panic("BSP CpuLocal metadata 4 KB frame allocation failed");
                return;
            }
            BspMetaPhys = bspMetaPhys;
            RecordOwnedCoreFrame(bspMetaPhys);

            CpuLocalData* cpu = GetCpuSlot(0u);
            ulong rsp0Top = AllocateCoreStack16KB();
            ulong ist1Top = AllocateIstStack16KB(cpu);
            ulong ist2Top = AllocateIstStack16KB(cpu);
            ulong syscallTop = AllocateCoreStack16KB();

            *cpu = default;
            cpu->SelfPtr = (ulong)cpu;
            cpu->KernelRsp0 = rsp0Top;
            cpu->SyscallStackTop = syscallTop;
            cpu->Ist1Top = ist1Top;
            cpu->Ist2Top = ist2Top;
            cpu->CpuId = 0u;
            cpu->ApicId = ReadInitialApicId();
            cpu->ActiveCr3 = PageTables.Pml4Physical;
            cpu->VerwOnReturn = CpuIdFloor.NeedsVerw ? (byte)1 : (byte)0;
            cpu->VerwSelector = DescriptorTables.KernelDataSelector;

            CpuIdFloor.ConfigureCurrentCoreSpeculationControls();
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

        /// <summary>Pre-allocates five 16 KB kernel stacks on the BSP and initializes the <see cref="CpuLocalData"/> slot for an AP.</summary>
        /// <param name="cpuId">Logical processor index (1 to <see cref="MaxCpus"/> - 1).</param>
        /// <param name="apicId">Hardware Local APIC identifier discovered in MADT.</param>
        /// <param name="apBootSchedStackTop">Receives the higher-half 16 KB scheduler/boot stack top for the AP.</param>
        internal static void PrepareApStacksAndSlot(uint cpuId, uint apicId, out ulong apBootSchedStackTop)
        {
            CpuLocalData* cpu = GetCpuSlot(cpuId);
            apBootSchedStackTop = AllocateCoreStack16KB();
            ulong rsp0Top = AllocateCoreStack16KB();
            ulong ist1Top = AllocateIstStack16KB(cpu);
            ulong ist2Top = AllocateIstStack16KB(cpu);
            ulong syscallTop = AllocateCoreStack16KB();

            *cpu = default;
            cpu->SelfPtr = (ulong)cpu;
            cpu->KernelRsp0 = rsp0Top;
            cpu->SyscallStackTop = syscallTop;
            cpu->Ist1Top = ist1Top;
            cpu->Ist2Top = ist2Top;
            cpu->CpuId = cpuId;
            cpu->ApicId = apicId;
            cpu->ActiveCr3 = PageTables.Pml4Physical;
            cpu->VerwOnReturn = CpuIdFloor.NeedsVerw ? (byte)1 : (byte)0;
            cpu->VerwSelector = DescriptorTables.KernelDataSelector;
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
