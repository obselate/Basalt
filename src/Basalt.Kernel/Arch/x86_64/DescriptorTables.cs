using System.Runtime.InteropServices;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;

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

    /// <summary>Storage for one per-CPU 7-slot Global Descriptor Table (null, 4 code/data, 16-byte TSS).</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct GdtStorage
    {
        /// <summary>Raw 64-bit GDT descriptor slots.</summary>
        internal fixed ulong Entries[7];
    }

    /// <summary>Static storage for the shared 256-entry 64-bit Interrupt Descriptor Table.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct IdtStorage
    {
        /// <summary>Raw byte backing store for 256 16-byte IDT gates.</summary>
        internal fixed byte Bytes[256 * 16];
    }

    /// <summary>Configures legacy 8259 PIC remapping and masking, per-core GDT/TSS instances, and the shared higher-half 256-entry IDT.</summary>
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

        /// <summary>Dedicated 4 KB physical frame storing the shared higher-half 256-entry IDT isolated from kernel .bss globals for KPTI.</summary>
        internal static ulong IdtPhys;

        /// <summary>Remaps the legacy dual 8259 PIC to vectors 0x20..0x2F and masks all 16 legacy IRQs so spurious IRQ7 cannot alias CPU exceptions.</summary>
        internal static void RemapAndMask8259Pic()
        {
            CpuNative.OutByte(0x20, 0x11);
            CpuNative.OutByte(0xA0, 0x11);
            CpuNative.OutByte(0x21, 0x20);
            CpuNative.OutByte(0xA1, 0x28);
            CpuNative.OutByte(0x21, 0x04);
            CpuNative.OutByte(0xA1, 0x02);
            CpuNative.OutByte(0x21, 0x01);
            CpuNative.OutByte(0xA1, 0x01);
            CpuNative.OutByte(0x21, 0xFF);
            CpuNative.OutByte(0xA1, 0xFF);
        }

        /// <summary>Populates a processor's private GDT and 64-bit TSS and loads GDTR, segment selectors, and TR.</summary>
        /// <param name="gdtStorage">Pointer to this processor's private <see cref="GdtStorage"/>.</param>
        /// <param name="tssPtr">Pointer to this processor's private <see cref="Tss64"/>.</param>
        /// <param name="rsp0Top">16-byte-aligned top address of this core's Ring-0 transition stack.</param>
        /// <param name="ist1Top">16-byte-aligned top address of this core's #DF IST1 stack.</param>
        /// <param name="ist2Top">16-byte-aligned top address of this core's NMI IST2 stack.</param>
        internal static void LoadCoreGdtAndTss(GdtStorage* gdtStorage, Tss64* tssPtr, ulong rsp0Top, ulong ist1Top, ulong ist2Top)
        {
            *tssPtr = default;
            tssPtr->Rsp0 = rsp0Top;
            tssPtr->Ist1 = ist1Top;
            tssPtr->Ist2 = ist2Top;
            tssPtr->IoMapBase = (ushort)sizeof(Tss64);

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

        /// <summary>Loads the shared higher-half 256-entry IDT into IDTR on the calling processor.</summary>
        internal static void LoadSharedIdt()
        {
            DescriptorTablePtr idtr;
            idtr.Limit = (ushort)(256 * 16 - 1);
            idtr.Base = PhysicalAllocator.PhysToVirt(IdtPhys);
            CpuNative.LoadIdt(&idtr);
        }

        /// <summary>Remaps and masks the legacy 8259 PIC, populates all 256 higher-half IDT gates on a dedicated 4 KB frame, and loads IDTR.</summary>
        internal static void InitializeIdt()
        {
            RemapAndMask8259Pic();

            ulong idtPhys = PhysicalAllocator.AllocZeroFrame4K();
            if (idtPhys == 0UL)
            {
                KernelPlatform.Panic("Shared IDT 4 KB frame allocation failed");
                return;
            }
            IdtPhys = idtPhys;
            CpuLocal.RecordOwnedCoreFrame(idtPhys);

            ulong* stubTable = CpuNative.GetIsrStubTable();
            IdtGate64* gates = (IdtGate64*)PhysicalAllocator.PhysToVirt(idtPhys);
            for (int vec = 0; vec < 256; vec++)
            {
                ulong addr = stubTable[vec];
                if (addr < PageTables.HigherHalfBase)
                {
                    KernelPlatform.Panic("IDT ISR stub address is not in higher half");
                    return;
                }
                byte ist = vec == 8 ? (byte)1 : ((vec == 2 || vec == 18) ? (byte)2 : (byte)0);
                gates[vec].OffsetLow = (ushort)(addr & 0xFFFFUL);
                gates[vec].Selector = KernelCodeSelector;
                gates[vec].Ist = ist;
                gates[vec].TypeAttr = 0x8E;
                gates[vec].OffsetMid = (ushort)((addr >> 16) & 0xFFFFUL);
                gates[vec].OffsetHigh = (uint)(addr >> 32);
                gates[vec].Reserved = 0;
            }

            LoadSharedIdt();

            Telemetry.Begin("early_boot", "descriptor_tables", "pass");
            Telemetry.FieldDec("idt_gates", 256);
            Telemetry.FieldDec("pic_remapped", 1);
            Telemetry.End();
            SerialCom1.WriteLine("[BASALT] Higher-half IDT active and 8259 PIC remapped to 0x20..0x2F and masked");
        }
    }
}
