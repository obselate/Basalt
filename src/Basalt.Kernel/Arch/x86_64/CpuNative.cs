using System.Runtime.InteropServices;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Arch.X86_64
{
    internal static unsafe class CpuNative
    {
        [DllImport("boot_trap", EntryPoint = "AsmOutByte")]
        internal static extern void OutByte(ushort port, byte value);

        [DllImport("boot_trap", EntryPoint = "AsmInByte")]
        internal static extern byte InByte(ushort port);

        [DllImport("boot_trap", EntryPoint = "AsmCpuId")]
        internal static extern void CpuId(uint leaf, uint subleaf, uint* regs4);

        [DllImport("boot_trap", EntryPoint = "AsmReadCr0")]
        internal static extern ulong ReadCr0();

        [DllImport("boot_trap", EntryPoint = "AsmWriteCr0")]
        internal static extern void WriteCr0(ulong value);

        [DllImport("boot_trap", EntryPoint = "AsmReadCr2")]
        internal static extern ulong ReadCr2();

        [DllImport("boot_trap", EntryPoint = "AsmReadCr3")]
        internal static extern ulong ReadCr3();

        [DllImport("boot_trap", EntryPoint = "AsmWriteCr3")]
        internal static extern void WriteCr3(ulong value);

        [DllImport("boot_trap", EntryPoint = "AsmReadCr4")]
        internal static extern ulong ReadCr4();

        [DllImport("boot_trap", EntryPoint = "AsmWriteCr4")]
        internal static extern void WriteCr4(ulong value);

        [DllImport("boot_trap", EntryPoint = "AsmReadMsr")]
        internal static extern ulong ReadMsr(uint msr);

        [DllImport("boot_trap", EntryPoint = "AsmWriteMsr")]
        internal static extern void WriteMsr(uint msr, ulong value);

        [DllImport("boot_trap", EntryPoint = "AsmReadRsp")]
        internal static extern ulong ReadRsp();

        [DllImport("boot_trap", EntryPoint = "AsmInvlpg")]
        internal static extern void Invlpg(ulong vaddr);

        [DllImport("boot_trap", EntryPoint = "AsmLoadGdtAndSegments")]
        internal static extern void LoadGdtAndSegments(void* gdtr, ushort codeSel, ushort dataSel, ushort tssSel);

        [DllImport("boot_trap", EntryPoint = "AsmLoadIdt")]
        internal static extern void LoadIdt(void* idtr);

        [DllImport("boot_trap", EntryPoint = "AsmGetImageBase")]
        internal static extern ulong GetImageBase();

        [DllImport("boot_trap", EntryPoint = "AsmGetIsrStubTable")]
        internal static extern ulong* GetIsrStubTable();

        [DllImport("boot_trap", EntryPoint = "AsmTriggerWriteRxFault")]
        internal static extern void TriggerWriteRxFault(ulong rxAddress);

        [DllImport("boot_trap", EntryPoint = "AsmGetPfResumeRip")]
        internal static extern ulong GetPfResumeRip();

        [DllImport("boot_trap", EntryPoint = "AsmTriggerGpFault")]
        internal static extern void TriggerGpFault();

        [DllImport("boot_trap", EntryPoint = "AsmGetGpResumeRip")]
        internal static extern ulong GetGpResumeRip();

        [DllImport("boot_trap", EntryPoint = "AsmSetSyscallStackTop")]
        internal static extern void SetSyscallStackTop(ulong top);

        [DllImport("boot_trap", EntryPoint = "AsmGetSyscallEntryAddr")]
        internal static extern ulong GetSyscallEntryAddr();

        [DllImport("boot_trap", EntryPoint = "AsmGetCapTrampolineStart")]
        internal static extern ulong GetCapTrampolineStart();

        [DllImport("boot_trap", EntryPoint = "AsmGetCapTrampolineEnd")]
        internal static extern ulong GetCapTrampolineEnd();

        [DllImport("boot_trap", EntryPoint = "AsmEnterRing3")]
        internal static extern int EnterRing3(TaskContext* context, ulong taskCr3);

        [DllImport("boot_trap", EntryPoint = "AsmReturnToKernelRunner")]
        internal static extern void ReturnToKernelRunner(int outcome, ulong kernelCr3);

        [DllImport("boot_trap", EntryPoint = "AsmGetTaskAPayloadStart")]
        internal static extern ulong GetTaskAPayloadStart();

        [DllImport("boot_trap", EntryPoint = "AsmGetTaskAPayloadEnd")]
        internal static extern ulong GetTaskAPayloadEnd();

        [DllImport("boot_trap", EntryPoint = "AsmGetTaskBWritePayloadStart")]
        internal static extern ulong GetTaskBWritePayloadStart();

        [DllImport("boot_trap", EntryPoint = "AsmGetTaskBWritePayloadEnd")]
        internal static extern ulong GetTaskBWritePayloadEnd();

        [DllImport("boot_trap", EntryPoint = "AsmGetTaskBRevokePayloadStart")]
        internal static extern ulong GetTaskBRevokePayloadStart();

        [DllImport("boot_trap", EntryPoint = "AsmGetTaskBRevokePayloadEnd")]
        internal static extern ulong GetTaskBRevokePayloadEnd();

        [DllImport("boot_trap", EntryPoint = "AsmGetTaskBRevokeFaultOffset")]
        internal static extern ulong GetTaskBRevokeFaultOffset();

        [DllImport("boot_trap", EntryPoint = "AsmQemuExit")]
        internal static extern void QemuExit(byte code);

        [DllImport("boot_trap", EntryPoint = "AsmHaltLoop")]
        internal static extern void HaltLoop();
    }
}
