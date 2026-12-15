using System.Runtime.InteropServices;

namespace Basalt.Kernel.Arch.X86_64
{
    /// <summary>Declares direct native imports resolved against the x86_64 boot_trap.S assembly object.</summary>
    internal static unsafe class CpuNative
    {
        /// <summary>Writes a byte to an x86 I/O port.</summary>
        /// <param name="port">16-bit I/O port address.</param>
        /// <param name="value">Byte value to emit.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmOutByte")]
        internal static extern void OutByte(ushort port, byte value);

        /// <summary>Reads a byte from an x86 I/O port.</summary>
        /// <param name="port">16-bit I/O port address.</param>
        /// <returns>The byte read from <paramref name="port"/>.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmInByte")]
        internal static extern byte InByte(ushort port);

        /// <summary>Reads a 32-bit unsigned integer from an x86 I/O port such as the ACPI FADT PM timer.</summary>
        /// <param name="port">16-bit I/O port address.</param>
        /// <returns>The 32-bit value read from <paramref name="port"/>.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmInDword")]
        internal static extern uint InDword(ushort port);

        /// <summary>Reads the serialized 64-bit Time Stamp Counter via LFENCE and RDTSC.</summary>
        /// <returns>Current 64-bit TSC tick count.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmRdtsc")]
        internal static extern ulong Rdtsc();

        /// <summary>Executes the CPUID instruction for a leaf and subleaf.</summary>
        /// <param name="leaf">EAX leaf selector.</param>
        /// <param name="subleaf">ECX subleaf selector.</param>
        /// <param name="regs4">Pointer to four 32-bit unsigned integers receiving EAX, EBX, ECX, and EDX.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmCpuId")]
        internal static extern void CpuId(uint leaf, uint subleaf, uint* regs4);

        /// <summary>Reads the current CR0 control register value.</summary>
        /// <returns>The 64-bit CR0 register value.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmReadCr0")]
        internal static extern ulong ReadCr0();

        /// <summary>Writes a new value to the CR0 control register.</summary>
        /// <param name="value">The 64-bit CR0 value to install.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmWriteCr0")]
        internal static extern void WriteCr0(ulong value);

        /// <summary>Reads the CR2 page-fault linear address register.</summary>
        /// <returns>The faulting virtual address stored in CR2.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmReadCr2")]
        internal static extern ulong ReadCr2();

        /// <summary>Reads the current CR3 page-directory base register.</summary>
        /// <returns>The physical PML4 address stored in CR3.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmReadCr3")]
        internal static extern ulong ReadCr3();

        /// <summary>Loads a new PML4 physical base into CR3, flushing non-global TLB entries.</summary>
        /// <param name="value">The 4 KiB-aligned PML4 physical address.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmWriteCr3")]
        internal static extern void WriteCr3(ulong value);

        /// <summary>Reads the current CR4 control register value.</summary>
        /// <returns>The 64-bit CR4 register value.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmReadCr4")]
        internal static extern ulong ReadCr4();

        /// <summary>Writes a new value to the CR4 control register.</summary>
        /// <param name="value">The 64-bit CR4 value to install.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmWriteCr4")]
        internal static extern void WriteCr4(ulong value);

        /// <summary>Reads a 64-bit Model-Specific Register using RDMSR.</summary>
        /// <param name="msr">The 32-bit MSR address.</param>
        /// <returns>The 64-bit value read from the MSR.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmReadMsr")]
        internal static extern ulong ReadMsr(uint msr);

        /// <summary>Writes a 64-bit Model-Specific Register using WRMSR.</summary>
        /// <param name="msr">The 32-bit MSR address.</param>
        /// <param name="value">The 64-bit value to write.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmWriteMsr")]
        internal static extern void WriteMsr(uint msr, ulong value);

        /// <summary>Reads the current stack pointer (RSP).</summary>
        /// <returns>The current RSP value.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmReadRsp")]
        internal static extern ulong ReadRsp();

        /// <summary>Returns the caller instruction pointer (RIP) from the current return slot.</summary>
        /// <returns>The active caller RIP address.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetCurrentRip")]
        internal static extern ulong GetCurrentRip();

        /// <summary>Invalidates a single virtual address from the CPU TLB using INVLPG.</summary>
        /// <param name="vaddr">The virtual address to invalidate.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmInvlpg")]
        internal static extern void Invlpg(ulong vaddr);

        /// <summary>Zero-fills a 4 KiB-aligned page at <paramref name="virtAddr"/> using hardware REP STOSQ.</summary>
        /// <param name="virtAddr">Virtual address of the 4 KiB page to zero.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmZeroPage4K")]
        internal static extern void ZeroPage4K(ulong virtAddr);

        /// <summary>Saves RFLAGS and disables maskable interrupts via CLI.</summary>
        /// <returns>The RFLAGS value prior to CLI.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmSaveAndDisableIrqs")]
        internal static extern ulong SaveAndDisableIrqs();

        /// <summary>Restores the interrupt flag (IF) when set in <paramref name="savedFlags"/>.</summary>
        /// <param name="savedFlags">Previously captured RFLAGS value.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmRestoreIrqs")]
        internal static extern void RestoreIrqs(ulong savedFlags);

        /// <summary>Atomically adds <paramref name="value"/> to a 32-bit unsigned integer via LOCK XADD.</summary>
        /// <param name="target">Pointer to the 32-bit counter.</param>
        /// <param name="value">Addend value.</param>
        /// <returns>The previous 32-bit value prior to addition.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmAtomicFetchAddU32")]
        internal static extern uint AtomicFetchAddU32(uint* target, uint value);

        /// <summary>Atomically compares and exchanges a 32-bit unsigned integer via LOCK CMPXCHG.</summary>
        /// <param name="target">Pointer to the 32-bit memory location.</param>
        /// <param name="newValue">Replacement value stored when equal to <paramref name="expected"/>.</param>
        /// <param name="expected">Expected prior value.</param>
        /// <returns>The original value observed at <paramref name="target"/>.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmAtomicCompareExchangeU32")]
        internal static extern uint AtomicCompareExchangeU32(uint* target, uint newValue, uint expected);

        /// <summary>Performs a non-hoistable volatile 8-bit memory load.</summary>
        /// <param name="target">Pointer to the 8-bit memory location.</param>
        /// <returns>The 8-bit value loaded from memory.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmVolatileReadU8")]
        internal static extern byte VolatileReadU8(byte* target);

        /// <summary>Performs a non-hoistable volatile 8-bit memory store.</summary>
        /// <param name="target">Pointer to the 8-bit memory location.</param>
        /// <param name="value">The 8-bit value to store.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmVolatileWriteU8")]
        internal static extern void VolatileWriteU8(byte* target, byte value);

        /// <summary>Performs a non-hoistable volatile 16-bit memory load.</summary>
        /// <param name="target">Pointer to the 16-bit memory location.</param>
        /// <returns>The 16-bit value loaded from memory.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmVolatileReadU16")]
        internal static extern ushort VolatileReadU16(ushort* target);

        /// <summary>Performs a non-hoistable volatile 16-bit memory store.</summary>
        /// <param name="target">Pointer to the 16-bit memory location.</param>
        /// <param name="value">The 16-bit value to store.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmVolatileWriteU16")]
        internal static extern void VolatileWriteU16(ushort* target, ushort value);

        /// <summary>Performs a non-hoistable volatile 32-bit memory load.</summary>
        /// <param name="target">Pointer to the 32-bit memory location.</param>
        /// <returns>The 32-bit value loaded from memory.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmVolatileReadU32")]
        internal static extern uint VolatileReadU32(uint* target);

        /// <summary>Performs a non-hoistable volatile 32-bit memory store.</summary>
        /// <param name="target">Pointer to the 32-bit memory location.</param>
        /// <param name="value">The 32-bit value to store.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmVolatileWriteU32")]
        internal static extern void VolatileWriteU32(uint* target, uint value);

        /// <summary>Performs a non-hoistable volatile 64-bit memory load.</summary>
        /// <param name="target">Pointer to the 64-bit memory location.</param>
        /// <returns>The 64-bit value loaded from memory.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmVolatileReadU64")]
        internal static extern ulong VolatileReadU64(ulong* target);

        /// <summary>Performs a non-hoistable volatile 64-bit memory store.</summary>
        /// <param name="target">Pointer to the 64-bit memory location.</param>
        /// <param name="value">The 64-bit value to store.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmVolatileWriteU64")]
        internal static extern void VolatileWriteU64(ulong* target, ulong value);

        /// <summary>Flushes a single CPU cache line via CLFLUSHOPT followed by SFENCE for non-coherent IOMMU page tables.</summary>
        /// <param name="virtAddr">Virtual address inside the cache line to flush.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmClflush")]
        internal static extern void Clflush(ulong virtAddr);

        /// <summary>Flushes a single CPU cache line via baseline CLFLUSH followed by SFENCE when CLFLUSHOPT is absent.</summary>
        /// <param name="virtAddr">Virtual address inside the cache line to flush.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmClflushLegacy")]
        internal static extern void ClflushLegacy(ulong virtAddr);

        /// <summary>Enables maskable interrupts, halts for one interrupt wakeup, and clears interrupts on return.</summary>
        [DllImport("boot_trap", EntryPoint = "AsmEnableIrqsAndHaltOnce")]
        internal static extern void EnableIrqsAndHaltOnce();

        /// <summary>Atomically ORs <paramref name="mask"/> into a 64-bit value via LOCK OR.</summary>
        /// <param name="target">Pointer to the 64-bit bitmask.</param>
        /// <param name="mask">Bitmask to set.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmAtomicOrU64")]
        internal static extern void AtomicOrU64(ulong* target, ulong mask);

        /// <summary>Atomically ANDs <paramref name="mask"/> into a 64-bit value via LOCK AND.</summary>
        /// <param name="target">Pointer to the 64-bit bitmask.</param>
        /// <param name="mask">Bitmask to retain.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmAtomicAndU64")]
        internal static extern void AtomicAndU64(ulong* target, ulong mask);

        /// <summary>Emits the x86 PAUSE hint inside spin-wait loops.</summary>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmSpinPause")]
        internal static extern void SpinPause();

        /// <summary>Counts trailing zero bits in a 64-bit unsigned integer using BMI1 TZCNT.</summary>
        /// <param name="value">64-bit bitmask.</param>
        /// <returns>Number of trailing zero bits (0..64).</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmTzcnt64")]
        internal static extern int Tzcnt64(ulong value);

        /// <summary>Programs an Extended Control Register (such as XCR0) via XSETBV.</summary>
        /// <param name="xcr">Extended control register index (0 for XCR0).</param>
        /// <param name="value">Feature bitmask to enable.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmXsetbv")]
        internal static extern void Xsetbv(uint xcr, ulong value);

        /// <summary>Reads the active FS segment base register using RDFSBASE.</summary>
        /// <returns>Current 64-bit FS base address.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmReadFsBase")]
        internal static extern ulong ReadFsBase();

        /// <summary>Writes the active FS segment base register using WRFSBASE.</summary>
        /// <param name="value">Canonical 64-bit FS base address to install.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmWriteFsBase")]
        internal static extern void WriteFsBase(ulong value);

        /// <summary>Restores XMM0..XMM5 low 128-bit lanes from a 96-byte buffer without disturbing upper YMM bits.</summary>
        /// <param name="savedXmm0To5">Pointer to 96 bytes holding saved XMM0..XMM5 lanes.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmRestoreXmm0To5")]
        internal static extern void RestoreXmm0To5(byte* savedXmm0To5);

        /// <summary>Restores XMM0..XMM5 when non-null and immediately executes XSAVE64 into a 64-byte-aligned buffer.</summary>
        /// <param name="area">Pointer to the XSAVE state buffer.</param>
        /// <param name="savedXmm0To5">Optional pointer to 96 bytes holding Ring-3 XMM0..XMM5 lanes.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmXsaveWithXmm")]
        internal static extern void XsaveWithXmm(void* area, byte* savedXmm0To5);

        /// <summary>Restores XMM0..XMM5 when non-null and immediately executes XSAVEOPT64 into a 64-byte-aligned buffer.</summary>
        /// <param name="area">Pointer to the XSAVE state buffer.</param>
        /// <param name="savedXmm0To5">Optional pointer to 96 bytes holding Ring-3 XMM0..XMM5 lanes.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmXsaveOptWithXmm")]
        internal static extern void XsaveOptWithXmm(void* area, byte* savedXmm0To5);

        /// <summary>Saves extended processor state into a 64-byte-aligned buffer using XSAVE64.</summary>
        /// <param name="area">Pointer to the XSAVE state buffer.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmXsave")]
        internal static extern void Xsave(void* area);

        /// <summary>Saves modified extended processor state into a 64-byte-aligned buffer using XSAVEOPT64.</summary>
        /// <param name="area">Pointer to the XSAVE state buffer.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmXsaveOpt")]
        internal static extern void XsaveOpt(void* area);

        /// <summary>Restores extended processor state from a 64-byte-aligned buffer using XRSTOR64.</summary>
        /// <param name="area">Pointer to the XSAVE state buffer.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmXrstor")]
        internal static extern void Xrstor(void* area);

        /// <summary>Reads the active core's CpuLocalData pointer directly from gs:[0].</summary>
        /// <returns>Higher-half pointer to the current core's <see cref="CpuLocalData"/>.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetCurrentCpuLocal")]
        internal static extern CpuLocalData* GetCurrentCpuLocal();

        /// <summary>Switches RSP permanently to a higher-half stack and calls a higher-half continuation without returning.</summary>
        /// <param name="newHigherHalfRsp">Top address of the higher-half boot stack.</param>
        /// <param name="higherHalfEntry">Higher-half function address of the continuation.</param>
        [DllImport("boot_trap", EntryPoint = "AsmJumpToHigherHalf")]
        internal static extern void JumpToHigherHalf(ulong newHigherHalfRsp, ulong higherHalfEntry);

        /// <summary>Loads the GDTR, reloads CS/DS/ES/SS/FS/GS selectors, and activates the 64-bit TSS.</summary>
        /// <param name="gdtr">Pointer to the 10-byte GDT descriptor pointer.</param>
        /// <param name="codeSel">Ring-0 code segment selector.</param>
        /// <param name="dataSel">Ring-0 data segment selector.</param>
        /// <param name="tssSel">64-bit TSS segment selector.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmLoadGdtAndSegments")]
        internal static extern void LoadGdtAndSegments(void* gdtr, ushort codeSel, ushort dataSel, ushort tssSel);

        /// <summary>Loads the IDTR using LIDT.</summary>
        /// <param name="idtr">Pointer to the 10-byte IDT descriptor pointer.</param>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmLoadIdt")]
        internal static extern void LoadIdt(void* idtr);

        /// <summary>Returns the linker-provided PE32+ image base address (__ImageBase).</summary>
        /// <returns>The base address of BOOTX64.EFI in memory.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetImageBase")]
        internal static extern ulong GetImageBase();

        /// <summary>Returns the address of the 256-entry ISR stub pointer table.</summary>
        /// <returns>Pointer to 256 64-bit ISR entry point addresses.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetIsrStubTable")]
        internal static extern ulong* GetIsrStubTable();

        /// <summary>Deliberately writes to an RX kernel code address to trigger a controlled #PF self-test.</summary>
        /// <param name="rxAddress">Virtual address of an executable read-only page.</param>
        [DllImport("boot_trap", EntryPoint = "AsmTriggerWriteRxFault")]
        internal static extern void TriggerWriteRxFault(ulong rxAddress);

        /// <summary>Returns the recovery instruction pointer for the #PF self-test.</summary>
        /// <returns>The RIP address immediately following the faulting store instruction.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetPfResumeRip")]
        internal static extern ulong GetPfResumeRip();

        /// <summary>Deliberately accesses a non-canonical address to trigger a controlled #GP self-test.</summary>
        [DllImport("boot_trap", EntryPoint = "AsmTriggerGpFault")]
        internal static extern void TriggerGpFault();

        /// <summary>Returns the recovery instruction pointer for the #GP self-test.</summary>
        /// <returns>The RIP address immediately following the faulting instruction.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetGpResumeRip")]
        internal static extern ulong GetGpResumeRip();

        /// <summary>Returns the entry point address installed into IA32_LSTAR.</summary>
        /// <returns>The virtual address of the SYSCALL assembly entry stub.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetSyscallEntryAddr")]
        internal static extern ulong GetSyscallEntryAddr();

        /// <summary>Returns the start address of the sealed Ring-3 capability syscall trampoline machine code.</summary>
        /// <returns>Start address of the trampoline bytes.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetCapTrampolineStart")]
        internal static extern ulong GetCapTrampolineStart();

        /// <summary>Returns the exclusive end address of the sealed Ring-3 capability syscall trampoline machine code.</summary>
        /// <returns>End address of the trampoline bytes.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetCapTrampolineEnd")]
        internal static extern ulong GetCapTrampolineEnd();

        /// <summary>Switches CR3, executes SWAPGS, and enters Ring 3 from a full 22-qword <see cref="TrapFrame"/>.</summary>
        /// <param name="frame">Pointer to the thread's saved <see cref="TrapFrame"/>.</param>
        /// <param name="taskCr3">Physical address of the task PML4.</param>
        /// <returns>An integer thread run outcome status value.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmDispatchThread")]
        internal static extern int DispatchThread(TrapFrame* frame, ulong taskCr3);

        /// <summary>Restores the kernel CR3 and per-CPU scheduler stack from gs:[0x30], returning an outcome from <see cref="DispatchThread"/>.</summary>
        /// <param name="outcome">The thread run outcome code to return.</param>
        /// <param name="kernelCr3">Physical address of the kernel root PML4.</param>
        [DllImport("boot_trap", EntryPoint = "AsmReturnToCpuScheduler")]
        internal static extern void ReturnToCpuScheduler(int outcome, ulong kernelCr3);

        /// <summary>Returns the start address of the Stage 2 Task A machine-code payload.</summary>
        /// <returns>Start address of Task A payload bytes.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetTaskAPayloadStart")]
        internal static extern ulong GetTaskAPayloadStart();

        /// <summary>Returns the exclusive end address of the Stage 2 Task A machine-code payload.</summary>
        /// <returns>End address of Task A payload bytes.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetTaskAPayloadEnd")]
        internal static extern ulong GetTaskAPayloadEnd();

        /// <summary>Returns the start address of the Stage 2 Task B write-violation payload.</summary>
        /// <returns>Start address of Task B write-violation payload bytes.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetTaskBWritePayloadStart")]
        internal static extern ulong GetTaskBWritePayloadStart();

        /// <summary>Returns the exclusive end address of the Stage 2 Task B write-violation payload.</summary>
        /// <returns>End address of Task B write-violation payload bytes.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetTaskBWritePayloadEnd")]
        internal static extern ulong GetTaskBWritePayloadEnd();

        /// <summary>Returns the start address of the Stage 2 Task B post-revoke read payload.</summary>
        /// <returns>Start address of Task B revoke payload bytes.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetTaskBRevokePayloadStart")]
        internal static extern ulong GetTaskBRevokePayloadStart();

        /// <summary>Returns the exclusive end address of the Stage 2 Task B post-revoke read payload.</summary>
        /// <returns>End address of Task B revoke payload bytes.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetTaskBRevokePayloadEnd")]
        internal static extern ulong GetTaskBRevokePayloadEnd();

        /// <summary>Returns the byte offset of the faulting load instruction inside the Task B revoke payload.</summary>
        /// <returns>Offset in bytes from the start of the Task B revoke payload.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetTaskBRevokeFaultOffset")]
        internal static extern ulong GetTaskBRevokeFaultOffset();

        /// <summary>Returns the start address of the PE32+ higher-half/PML4[0]/XSAVEOPT test payload machine code.</summary>
        /// <returns>Start address of the PE32+ test payload bytes.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetPeTestCodeStart")]
        internal static extern ulong GetPeTestCodeStart();

        /// <summary>Returns the exclusive end address of the PE32+ higher-half/PML4[0]/XSAVEOPT test payload machine code.</summary>
        /// <returns>End address of the PE32+ test payload bytes.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetPeTestCodeEnd")]
        internal static extern ulong GetPeTestCodeEnd();

        /// <summary>Returns the start address of the 16-bit to 64-bit SMP Application Processor startup trampoline.</summary>
        /// <returns>Start address of the AP trampoline machine code.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetApTrampolineStart")]
        internal static extern ulong GetApTrampolineStart();

        /// <summary>Returns the exclusive end address of the SMP Application Processor startup trampoline.</summary>
        /// <returns>End address of the AP trampoline machine code.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetApTrampolineEnd")]
        internal static extern ulong GetApTrampolineEnd();

        /// <summary>Returns the byte offset of the 32-bit protected-mode entry inside the AP trampoline.</summary>
        /// <returns>Byte offset from <see cref="GetApTrampolineStart"/>.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetApTrampolinePm32Offset")]
        internal static extern ulong GetApTrampolinePm32Offset();

        /// <summary>Returns the byte offset of the 64-bit long-mode entry inside the AP trampoline.</summary>
        /// <returns>Byte offset from <see cref="GetApTrampolineStart"/>.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetApTrampolineLm64Offset")]
        internal static extern ulong GetApTrampolineLm64Offset();

        /// <summary>Returns the start address of the Stage 3A Ring-3 AVX2 preemption stress payload.</summary>
        /// <returns>Start address of the AVX2 stress payload bytes.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetSmpAvx2CodeStart")]
        internal static extern ulong GetSmpAvx2CodeStart();

        /// <summary>Returns the exclusive end address of the Stage 3A Ring-3 AVX2 preemption stress payload.</summary>
        /// <returns>End address of the AVX2 stress payload bytes.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetSmpAvx2CodeEnd")]
        internal static extern ulong GetSmpAvx2CodeEnd();

        /// <summary>Returns the start address of the Stage 3A Ring-3 cross-core TLB shootdown test payload.</summary>
        /// <returns>Start address of the TLB shootdown test payload bytes.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetSmpTlbCodeStart")]
        internal static extern ulong GetSmpTlbCodeStart();

        /// <summary>Returns the exclusive end address of the Stage 3A Ring-3 cross-core TLB shootdown test payload.</summary>
        /// <returns>End address of the TLB shootdown test payload bytes.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetSmpTlbCodeEnd")]
        internal static extern ulong GetSmpTlbCodeEnd();

        /// <summary>Returns the start address of the Stage 3B Ring-3 YMM0..15 and FS/GS preservation stress payload.</summary>
        /// <returns>Start address of the vector and TLS payload bytes.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetVectorTlsCodeStart")]
        internal static extern ulong GetVectorTlsCodeStart();

        /// <summary>Returns the exclusive end address of the Stage 3B Ring-3 YMM0..15 and FS/GS preservation stress payload.</summary>
        /// <returns>End address of the vector and TLS payload bytes.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetVectorTlsCodeEnd")]
        internal static extern ulong GetVectorTlsCodeEnd();

        /// <summary>Returns the start address of the Stage 4 Ring-3 adversarial containment micro-payload.</summary>
        /// <returns>Start address of the Stage 4 adversarial payload bytes.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetStage4AdvCodeStart")]
        internal static extern ulong GetStage4AdvCodeStart();

        /// <summary>Returns the exclusive end address of the Stage 4 Ring-3 adversarial containment micro-payload.</summary>
        /// <returns>End address of the Stage 4 adversarial payload bytes.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetStage4AdvCodeEnd")]
        internal static extern ulong GetStage4AdvCodeEnd();

        /// <summary>Returns the start address of the Stage 5 Ring-3 IOMMU and MSI-X mediation probe micro-payload.</summary>
        /// <returns>Start address of the Stage 5 probe payload bytes.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetStage5ProbeCodeStart")]
        internal static extern ulong GetStage5ProbeCodeStart();

        /// <summary>Returns the exclusive end address of the Stage 5 Ring-3 IOMMU and MSI-X mediation probe micro-payload.</summary>
        /// <returns>End address of the Stage 5 probe payload bytes.</returns>
        [SuppressGCTransition]
        [DllImport("boot_trap", EntryPoint = "AsmGetStage5ProbeCodeEnd")]
        internal static extern ulong GetStage5ProbeCodeEnd();

        /// <summary>Writes an exit code to QEMU isa-debug-exit port 0xF4 and halts.</summary>
        /// <param name="code">Exit code shifted by QEMU to (code &lt;&lt; 1) | 1.</param>
        [DllImport("boot_trap", EntryPoint = "AsmQemuExit")]
        internal static extern void QemuExit(byte code);

        /// <summary>Disables interrupts and executes HLT in an infinite loop.</summary>
        [DllImport("boot_trap", EntryPoint = "AsmHaltLoop")]
        internal static extern void HaltLoop();
    }
}
