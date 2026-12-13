using System.Runtime.InteropServices;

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

        [DllImport("boot_trap", EntryPoint = "AsmQemuExit")]
        internal static extern void QemuExit(byte code);

        [DllImport("boot_trap", EntryPoint = "AsmHaltLoop")]
        internal static extern void HaltLoop();
    }
}
