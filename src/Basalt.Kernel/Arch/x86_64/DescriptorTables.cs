using System.Runtime.InteropServices;

namespace Basalt.Kernel.Arch.X86_64
{
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal struct DescriptorTablePtr
    {
        internal ushort Limit;
        internal ulong Base;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal struct IdtGate64
    {
        internal ushort OffsetLow;
        internal ushort Selector;
        internal byte Ist;
        internal byte TypeAttr;
        internal ushort OffsetMid;
        internal uint OffsetHigh;
        internal uint Reserved;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal struct Tss64
    {
        internal uint Reserved0;
        internal ulong Rsp0;
        internal ulong Rsp1;
        internal ulong Rsp2;
        internal ulong Reserved1;
        internal ulong Ist1;
        internal ulong Ist2;
        internal ulong Ist3;
        internal ulong Ist4;
        internal ulong Ist5;
        internal ulong Ist6;
        internal ulong Ist7;
        internal ulong Reserved2;
        internal ushort Reserved3;
        internal ushort IoMapBase;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct GdtStorage
    {
        internal fixed ulong Entries[7];
    }

    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct IdtStorage
    {
        internal fixed byte Bytes[256 * 16];
    }

    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct Stack16KiB
    {
        internal fixed byte Bytes[16384];
    }

    internal static unsafe class DescriptorTables
    {
        internal const ushort KernelCodeSelector = 0x08;
        internal const ushort KernelDataSelector = 0x10;
        internal const ushort UserDataSelector = 0x18;
        internal const ushort UserCodeSelector = 0x20;
        internal const ushort TssSelector = 0x28;

        internal static GdtStorage Gdt;
        internal static IdtStorage Idt;
        private static Tss64 _tss;
        internal static Stack16KiB Ist1Stack;
        internal static Stack16KiB Ist2Stack;
        internal static Stack16KiB Rsp0Stack;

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

            SerialCom1.WriteLine("[BASALT] GDT/TSS/IDT active");
        }
    }
}
