using System.Runtime.InteropServices;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Arch.X86_64
{
    /// <summary>Declares direct native imports resolved against the x86_64 boot_trap.S assembly object.</summary>
    internal static unsafe class CpuNative
    {
        /// <summary>Writes a byte to an x86 I/O port.</summary>
        /// <param name="port">16-bit I/O port address.</param>
        /// <param name="value">Byte value to emit.</param>
        [DllImport("boot_trap", EntryPoint = "AsmOutByte")]
        internal static extern void OutByte(ushort port, byte value);

        /// <summary>Reads a byte from an x86 I/O port.</summary>
        /// <param name="port">16-bit I/O port address.</param>
        /// <returns>The byte read from <paramref name="port"/>.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmInByte")]
        internal static extern byte InByte(ushort port);

        /// <summary>Executes the CPUID instruction for a leaf and subleaf.</summary>
        /// <param name="leaf">EAX leaf selector.</param>
        /// <param name="subleaf">ECX subleaf selector.</param>
        /// <param name="regs4">Pointer to four 32-bit unsigned integers receiving EAX, EBX, ECX, and EDX.</param>
        [DllImport("boot_trap", EntryPoint = "AsmCpuId")]
        internal static extern void CpuId(uint leaf, uint subleaf, uint* regs4);

        /// <summary>Reads the current CR0 control register value.</summary>
        /// <returns>The 64-bit CR0 register value.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmReadCr0")]
        internal static extern ulong ReadCr0();

        /// <summary>Writes a new value to the CR0 control register.</summary>
        /// <param name="value">The 64-bit CR0 value to install.</param>
        [DllImport("boot_trap", EntryPoint = "AsmWriteCr0")]
        internal static extern void WriteCr0(ulong value);

        /// <summary>Reads the CR2 page-fault linear address register.</summary>
        /// <returns>The faulting virtual address stored in CR2.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmReadCr2")]
        internal static extern ulong ReadCr2();

        /// <summary>Reads the current CR3 page-directory base register.</summary>
        /// <returns>The physical PML4 address stored in CR3.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmReadCr3")]
        internal static extern ulong ReadCr3();

        /// <summary>Loads a new PML4 physical base into CR3, flushing non-global TLB entries.</summary>
        /// <param name="value">The 4 KiB-aligned PML4 physical address.</param>
        [DllImport("boot_trap", EntryPoint = "AsmWriteCr3")]
        internal static extern void WriteCr3(ulong value);

        /// <summary>Reads the current CR4 control register value.</summary>
        /// <returns>The 64-bit CR4 register value.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmReadCr4")]
        internal static extern ulong ReadCr4();

        /// <summary>Writes a new value to the CR4 control register.</summary>
        /// <param name="value">The 64-bit CR4 value to install.</param>
        [DllImport("boot_trap", EntryPoint = "AsmWriteCr4")]
        internal static extern void WriteCr4(ulong value);

        /// <summary>Reads a 64-bit Model-Specific Register using RDMSR.</summary>
        /// <param name="msr">The 32-bit MSR address.</param>
        /// <returns>The 64-bit value read from the MSR.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmReadMsr")]
        internal static extern ulong ReadMsr(uint msr);

        /// <summary>Writes a 64-bit Model-Specific Register using WRMSR.</summary>
        /// <param name="msr">The 32-bit MSR address.</param>
        /// <param name="value">The 64-bit value to write.</param>
        [DllImport("boot_trap", EntryPoint = "AsmWriteMsr")]
        internal static extern void WriteMsr(uint msr, ulong value);

        /// <summary>Reads the current stack pointer (RSP).</summary>
        /// <returns>The current RSP value.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmReadRsp")]
        internal static extern ulong ReadRsp();

        /// <summary>Invalidates a single virtual address from the CPU TLB using INVLPG.</summary>
        /// <param name="vaddr">The virtual address to invalidate.</param>
        [DllImport("boot_trap", EntryPoint = "AsmInvlpg")]
        internal static extern void Invlpg(ulong vaddr);

        /// <summary>Loads the GDTR, reloads CS/DS/ES/SS/FS/GS selectors, and activates the 64-bit TSS.</summary>
        /// <param name="gdtr">Pointer to the 10-byte GDT descriptor pointer.</param>
        /// <param name="codeSel">Ring-0 code segment selector.</param>
        /// <param name="dataSel">Ring-0 data segment selector.</param>
        /// <param name="tssSel">64-bit TSS segment selector.</param>
        [DllImport("boot_trap", EntryPoint = "AsmLoadGdtAndSegments")]
        internal static extern void LoadGdtAndSegments(void* gdtr, ushort codeSel, ushort dataSel, ushort tssSel);

        /// <summary>Loads the IDTR using LIDT.</summary>
        /// <param name="idtr">Pointer to the 10-byte IDT descriptor pointer.</param>
        [DllImport("boot_trap", EntryPoint = "AsmLoadIdt")]
        internal static extern void LoadIdt(void* idtr);

        /// <summary>Returns the linker-provided PE32+ image base address (__ImageBase).</summary>
        /// <returns>The base address of BOOTX64.EFI in memory.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmGetImageBase")]
        internal static extern ulong GetImageBase();

        /// <summary>Returns the address of the 256-entry ISR stub pointer table.</summary>
        /// <returns>Pointer to 256 64-bit ISR entry point addresses.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmGetIsrStubTable")]
        internal static extern ulong* GetIsrStubTable();

        /// <summary>Deliberately writes to an RX kernel code address to trigger a controlled #PF self-test.</summary>
        /// <param name="rxAddress">Virtual address of an executable read-only page.</param>
        [DllImport("boot_trap", EntryPoint = "AsmTriggerWriteRxFault")]
        internal static extern void TriggerWriteRxFault(ulong rxAddress);

        /// <summary>Returns the recovery instruction pointer for the #PF self-test.</summary>
        /// <returns>The RIP address immediately following the faulting store instruction.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmGetPfResumeRip")]
        internal static extern ulong GetPfResumeRip();

        /// <summary>Deliberately accesses a non-canonical address to trigger a controlled #GP self-test.</summary>
        [DllImport("boot_trap", EntryPoint = "AsmTriggerGpFault")]
        internal static extern void TriggerGpFault();

        /// <summary>Returns the recovery instruction pointer for the #GP self-test.</summary>
        /// <returns>The RIP address immediately following the faulting instruction.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmGetGpResumeRip")]
        internal static extern ulong GetGpResumeRip();

        /// <summary>Configures the Ring-0 kernel stack top used upon SYSCALL entry.</summary>
        /// <param name="top">16-byte aligned top address of the syscall stack.</param>
        [DllImport("boot_trap", EntryPoint = "AsmSetSyscallStackTop")]
        internal static extern void SetSyscallStackTop(ulong top);

        /// <summary>Returns the entry point address installed into IA32_LSTAR.</summary>
        /// <returns>The virtual address of the SYSCALL assembly entry stub.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmGetSyscallEntryAddr")]
        internal static extern ulong GetSyscallEntryAddr();

        /// <summary>Returns the start address of the sealed Ring-3 capability syscall trampoline machine code.</summary>
        /// <returns>Start address of the trampoline bytes.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmGetCapTrampolineStart")]
        internal static extern ulong GetCapTrampolineStart();

        /// <summary>Returns the exclusive end address of the sealed Ring-3 capability syscall trampoline machine code.</summary>
        /// <returns>End address of the trampoline bytes.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmGetCapTrampolineEnd")]
        internal static extern ulong GetCapTrampolineEnd();

        /// <summary>Switches CR3 and transitions via IRETQ into a Ring-3 task until it yields or faults.</summary>
        /// <param name="context">Pointer to the saved <see cref="TaskContext"/>.</param>
        /// <param name="taskCr3">Physical address of the task PML4.</param>
        /// <returns>An integer <see cref="TaskRunOutcome"/> status value.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmEnterRing3")]
        internal static extern int EnterRing3(TaskContext* context, ulong taskCr3);

        /// <summary>Restores the kernel CR3 and saved runner registers, returning an outcome from <see cref="EnterRing3"/>.</summary>
        /// <param name="outcome">The <see cref="TaskRunOutcome"/> code to return.</param>
        /// <param name="kernelCr3">Physical address of the kernel root PML4.</param>
        [DllImport("boot_trap", EntryPoint = "AsmReturnToKernelRunner")]
        internal static extern void ReturnToKernelRunner(int outcome, ulong kernelCr3);

        /// <summary>Returns the start address of the Stage 2 Task A machine-code payload.</summary>
        /// <returns>Start address of Task A payload bytes.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmGetTaskAPayloadStart")]
        internal static extern ulong GetTaskAPayloadStart();

        /// <summary>Returns the exclusive end address of the Stage 2 Task A machine-code payload.</summary>
        /// <returns>End address of Task A payload bytes.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmGetTaskAPayloadEnd")]
        internal static extern ulong GetTaskAPayloadEnd();

        /// <summary>Returns the start address of the Stage 2 Task B write-violation payload.</summary>
        /// <returns>Start address of Task B write-violation payload bytes.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmGetTaskBWritePayloadStart")]
        internal static extern ulong GetTaskBWritePayloadStart();

        /// <summary>Returns the exclusive end address of the Stage 2 Task B write-violation payload.</summary>
        /// <returns>End address of Task B write-violation payload bytes.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmGetTaskBWritePayloadEnd")]
        internal static extern ulong GetTaskBWritePayloadEnd();

        /// <summary>Returns the start address of the Stage 2 Task B post-revoke read payload.</summary>
        /// <returns>Start address of Task B revoke payload bytes.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmGetTaskBRevokePayloadStart")]
        internal static extern ulong GetTaskBRevokePayloadStart();

        /// <summary>Returns the exclusive end address of the Stage 2 Task B post-revoke read payload.</summary>
        /// <returns>End address of Task B revoke payload bytes.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmGetTaskBRevokePayloadEnd")]
        internal static extern ulong GetTaskBRevokePayloadEnd();

        /// <summary>Returns the byte offset of the faulting load instruction inside the Task B revoke payload.</summary>
        /// <returns>Offset in bytes from the start of the Task B revoke payload.</returns>
        [DllImport("boot_trap", EntryPoint = "AsmGetTaskBRevokeFaultOffset")]
        internal static extern ulong GetTaskBRevokeFaultOffset();

        /// <summary>Writes an exit code to QEMU isa-debug-exit port 0xF4 and halts.</summary>
        /// <param name="code">Exit code shifted by QEMU to (code &lt;&lt; 1) | 1.</param>
        [DllImport("boot_trap", EntryPoint = "AsmQemuExit")]
        internal static extern void QemuExit(byte code);

        /// <summary>Disables interrupts and executes HLT in an infinite loop.</summary>
        [DllImport("boot_trap", EntryPoint = "AsmHaltLoop")]
        internal static extern void HaltLoop();
    }
}
