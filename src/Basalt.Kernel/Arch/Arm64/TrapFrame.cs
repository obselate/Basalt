using System.Runtime.InteropServices;

namespace Basalt.Kernel.Arch
{
    /// <summary>Represents the saved ARM64 general-purpose and exception register frame pushed by boot_trap_arm64.S (304 bytes).</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct TrapFrame
    {
        /// <summary>Saved X0 register.</summary>
        internal ulong X0;

        /// <summary>Saved X1 register.</summary>
        internal ulong X1;

        /// <summary>Saved X2 register.</summary>
        internal ulong X2;

        /// <summary>Saved X3 register.</summary>
        internal ulong X3;

        /// <summary>Saved X4 register.</summary>
        internal ulong X4;

        /// <summary>Saved X5 register.</summary>
        internal ulong X5;

        /// <summary>Saved X6 register.</summary>
        internal ulong X6;

        /// <summary>Saved X7 register.</summary>
        internal ulong X7;

        /// <summary>Saved X8 register.</summary>
        internal ulong X8;

        /// <summary>Saved X9 register.</summary>
        internal ulong X9;

        /// <summary>Saved X10 register.</summary>
        internal ulong X10;

        /// <summary>Saved X11 register.</summary>
        internal ulong X11;

        /// <summary>Saved X12 register.</summary>
        internal ulong X12;

        /// <summary>Saved X13 register.</summary>
        internal ulong X13;

        /// <summary>Saved X14 register.</summary>
        internal ulong X14;

        /// <summary>Saved X15 register.</summary>
        internal ulong X15;

        /// <summary>Saved X16 register.</summary>
        internal ulong X16;

        /// <summary>Saved X17 register.</summary>
        internal ulong X17;

        /// <summary>Saved X18 platform register.</summary>
        internal ulong X18;

        /// <summary>Saved X19 callee-saved register.</summary>
        internal ulong X19;

        /// <summary>Saved X20 callee-saved register.</summary>
        internal ulong X20;

        /// <summary>Saved X21 callee-saved register.</summary>
        internal ulong X21;

        /// <summary>Saved X22 callee-saved register.</summary>
        internal ulong X22;

        /// <summary>Saved X23 callee-saved register.</summary>
        internal ulong X23;

        /// <summary>Saved X24 callee-saved register.</summary>
        internal ulong X24;

        /// <summary>Saved X25 callee-saved register.</summary>
        internal ulong X25;

        /// <summary>Saved X26 callee-saved register.</summary>
        internal ulong X26;

        /// <summary>Saved X27 callee-saved register.</summary>
        internal ulong X27;

        /// <summary>Saved X28 callee-saved register.</summary>
        internal ulong X28;

        /// <summary>Saved X29 frame pointer register.</summary>
        internal ulong X29;

        /// <summary>Saved X30 link register.</summary>
        internal ulong X30;

        /// <summary>Saved EL0 stack pointer (SP_EL0).</summary>
        internal ulong SpEl0;

        /// <summary>Saved exception link register (ELR_EL1).</summary>
        internal ulong Elr;

        /// <summary>Saved program status register (SPSR_EL1).</summary>
        internal ulong Spsr;

        /// <summary>Captured exception syndrome register (ESR_EL1).</summary>
        internal ulong Esr;

        /// <summary>Captured fault address register (FAR_EL1).</summary>
        internal ulong Far;

        /// <summary>Normalized trap vector identifier supplied by the vector table entry.</summary>
        internal ulong Vector;

        /// <summary>16-byte alignment padding.</summary>
        internal ulong Padding;
    }
}
