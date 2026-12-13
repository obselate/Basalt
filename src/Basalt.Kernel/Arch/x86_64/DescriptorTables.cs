using System.Runtime.InteropServices;

namespace Basalt.Kernel.Arch.X86_64
{
    /// <summary>Represents the 10-byte pseudo-descriptor loaded by LGDT and LIDT.</summary>
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal struct DescriptorTablePtr
    {
        /// <summary>Byte length of the descriptor table minus one.</summary>
        internal ushort Limit;

        /// <summary>Linear base address of the descriptor table.</summary>
        internal ulong Base;
    }

    /// <summary>Represents a 16-byte 64-bit Interrupt Descriptor Table gate entry.</summary>
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal struct IdtGate64
    {
        /// <summary>Bits 0..15 of the ISR handler linear address.</summary>
        internal ushort OffsetLow;

        /// <summary>Target code segment selector (Ring 0).</summary>
        internal ushort Selector;

        /// <summary>Interrupt Stack Table index (0 to 7).</summary>
        internal byte Ist;

        /// <summary>Gate type, DPL, and present attribute byte.</summary>
        internal byte TypeAttr;

        /// <summary>Bits 16..31 of the ISR handler linear address.</summary>
        internal ushort OffsetMid;

        /// <summary>Bits 32..63 of the ISR handler linear address.</summary>
        internal uint OffsetHigh;

        /// <summary>Reserved zero 32-bit field.</summary>
        internal uint Reserved;
    }

    /// <summary>Represents the architectural 64-bit Task State Segment containing RSP0 and IST stack pointers.</summary>
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal struct Tss64
    {
        /// <summary>Reserved field at offset 0.</summary>
        internal uint Reserved0;

        /// <summary>Ring-0 stack pointer loaded on privilege transitions from Ring 3.</summary>
        internal ulong Rsp0;

        /// <summary>Ring-1 stack pointer (unused).</summary>
        internal ulong Rsp1;

        /// <summary>Ring-2 stack pointer (unused).</summary>
        internal ulong Rsp2;

        /// <summary>Reserved field at offset 28.</summary>
        internal ulong Reserved1;

        /// <summary>Interrupt Stack Table 1 pointer dedicated to #DF (vector 8).</summary>
        internal ulong Ist1;

        /// <summary>Interrupt Stack Table 2 pointer dedicated to NMI (vector 2).</summary>
        internal ulong Ist2;

        /// <summary>Interrupt Stack Table 3 pointer (unused).</summary>
        internal ulong Ist3;

        /// <summary>Interrupt Stack Table 4 pointer (unused).</summary>
        internal ulong Ist4;

        /// <summary>Interrupt Stack Table 5 pointer (unused).</summary>
        internal ulong Ist5;

        /// <summary>Interrupt Stack Table 6 pointer (unused).</summary>
        internal ulong Ist6;

        /// <summary>Interrupt Stack Table 7 pointer (unused).</summary>
        internal ulong Ist7;

        /// <summary>Reserved field at offset 92.</summary>
        internal ulong Reserved2;

        /// <summary>Reserved field at offset 100.</summary>
        internal ushort Reserved3;

        /// <summary>Byte offset from TSS base to the I/O permission bitmap.</summary>
        internal ushort IoMapBase;
    }

    /// <summary>Static storage for the 7-slot Global Descriptor Table (null, 4 code/data, 16-byte TSS).</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct GdtStorage
    {
        /// <summary>Raw 64-bit GDT descriptor slots.</summary>
        internal fixed ulong Entries[7];
    }

    /// <summary>Static storage for the 256-entry 64-bit Interrupt Descriptor Table.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct IdtStorage
    {
        /// <summary>Raw byte backing store for 256 16-byte IDT gates.</summary>
        internal fixed byte Bytes[256 * 16];
    }

    /// <summary>Static 16 KiB kernel stack allocation used for RSP0, IST1, IST2, and SYSCALL stacks.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct Stack16KiB
    {
        /// <summary>Raw 16 KiB stack byte buffer.</summary>
        internal fixed byte Bytes[16384];
    }

    /// <summary>Configures the x86_64 GDT, 64-bit TSS with dedicated IST stacks, and 256-entry IDT.</summary>
    internal static unsafe class DescriptorTables
    {
        /// <summary>GDT selector for 64-bit Ring-0 kernel code.</summary>
        internal const ushort KernelCodeSelector = 0x08;

        /// <summary>GDT selector for Ring-0 kernel data.</summary>
        internal const ushort KernelDataSelector = 0x10;

        /// <summary>GDT selector for Ring-3 user data (base for SYSRET).</summary>
        internal const ushort UserDataSelector = 0x18;

        /// <summary>GDT selector for 64-bit Ring-3 user code.</summary>
        internal const ushort UserCodeSelector = 0x20;

        /// <summary>GDT selector for the 16-byte 64-bit TSS descriptor.</summary>
        internal const ushort TssSelector = 0x28;

        /// <summary>Static GDT storage.</summary>
        internal static GdtStorage Gdt;

        /// <summary>Static IDT storage.</summary>
        internal static IdtStorage Idt;

        /// <summary>Architectural 64-bit TSS instance.</summary>
        private static Tss64 _tss;

        /// <summary>Dedicated 16 KiB stack for Double Fault (#DF) via IST1.</summary>
        internal static Stack16KiB Ist1Stack;

        /// <summary>Dedicated 16 KiB stack for Non-Maskable Interrupt (NMI) via IST2.</summary>
        internal static Stack16KiB Ist2Stack;

        /// <summary>Dedicated 16 KiB Ring-0 privilege-transition stack stored in TSS RSP0.</summary>
        internal static Stack16KiB Rsp0Stack;

        /// <summary>Masks legacy 8259 PIC IRQs, installs the GDT and TSS, populates all 256 IDT gates, and loads IDTR.</summary>
        internal static void Initialize()
        {
            CpuNative.OutByte(0xA1, 0xFF);
            CpuNative.OutByte(0x21, 0xFF);

            fixed (Stack16KiB* rsp0 = &Rsp0Stack)
            fixed (Stack16KiB* ist1 = &Ist1Stack)
            fixed (Stack16KiB* ist2 = &Ist2Stack)
            {
                _tss.Rsp0 = ((ulong)rsp0->Bytes + 16384UL) & ~0xFUL;
                _tss.Ist1 = ((ulong)ist1->Bytes + 16384UL) & ~0xFUL;
                _tss.Ist2 = ((ulong)ist2->Bytes + 16384UL) & ~0xFUL;
                _tss.IoMapBase = (ushort)sizeof(Tss64);
            }

            fixed (Tss64* tssPtr = &_tss)
            fixed (GdtStorage* gdtStorage = &Gdt)
            {
                ulong* gdtPtr = gdtStorage->Entries;
                ulong tssBase = (ulong)tssPtr;
                ulong tssLimit = (ulong)(sizeof(Tss64) - 1);

                gdtPtr[0] = 0x0000000000000000UL;
                gdtPtr[1] = 0x00AF9A000000FFFFUL;
                gdtPtr[2] = 0x00CF92000000FFFFUL;
                gdtPtr[3] = 0x00CFF2000000FFFFUL;
                gdtPtr[4] = 0x00AFFA000000FFFFUL;
                gdtPtr[5] = (tssLimit & 0xFFFFUL)
                          | ((tssBase & 0xFFFFFFUL) << 16)
                          | (0x89UL << 40)
                          | (((tssLimit >> 16) & 0xFUL) << 48)
                          | (((tssBase >> 24) & 0xFFUL) << 56);
                gdtPtr[6] = tssBase >> 32;

                DescriptorTablePtr gdtr;
                gdtr.Limit = (ushort)(7 * 8 - 1);
                gdtr.Base = (ulong)gdtPtr;

                CpuNative.LoadGdtAndSegments(&gdtr, KernelCodeSelector, KernelDataSelector, TssSelector);
            }

            ulong* stubTable = CpuNative.GetIsrStubTable();
            fixed (IdtStorage* idtStorage = &Idt)
            {
                IdtGate64* gates = (IdtGate64*)idtStorage->Bytes;
                for (int vec = 0; vec < 256; vec++)
                {
                    ulong addr = stubTable[vec];
                    byte ist = vec == 8 ? (byte)1 : (vec == 2 ? (byte)2 : (byte)0);
                    gates[vec].OffsetLow = (ushort)(addr & 0xFFFFUL);
                    gates[vec].Selector = KernelCodeSelector;
                    gates[vec].Ist = ist;
                    gates[vec].TypeAttr = 0x8E;
                    gates[vec].OffsetMid = (ushort)((addr >> 16) & 0xFFFFUL);
                    gates[vec].OffsetHigh = (uint)(addr >> 32);
                    gates[vec].Reserved = 0;
                }

                DescriptorTablePtr idtr;
                idtr.Limit = (ushort)(256 * 16 - 1);
                idtr.Base = (ulong)idtStorage->Bytes;
                CpuNative.LoadIdt(&idtr);
            }

            Telemetry.Begin("stage1", "descriptor_tables", "pass");
            Telemetry.FieldDec("idt_gates", 256);
            Telemetry.End();
            SerialCom1.WriteLine("[BASALT] GDT/TSS/IDT active");
        }
    }
}
