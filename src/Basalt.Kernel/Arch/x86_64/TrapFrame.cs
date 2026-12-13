using System.Runtime.InteropServices;

namespace Basalt.Kernel.Arch.X86_64
{
    /// <summary>Represents the saved general-purpose register and CPU interrupt frame layout pushed by boot_trap.S.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct TrapFrame
    {
        /// <summary>Saved RAX register.</summary>
        internal ulong Rax;

        /// <summary>Saved RCX register.</summary>
        internal ulong Rcx;

        /// <summary>Saved RDX register.</summary>
        internal ulong Rdx;

        /// <summary>Saved RBX register.</summary>
        internal ulong Rbx;

        /// <summary>Saved RBP register.</summary>
        internal ulong Rbp;

        /// <summary>Saved RSI register.</summary>
        internal ulong Rsi;

        /// <summary>Saved RDI register.</summary>
        internal ulong Rdi;

        /// <summary>Saved R8 register.</summary>
        internal ulong R8;

        /// <summary>Saved R9 register.</summary>
        internal ulong R9;

        /// <summary>Saved R10 register.</summary>
        internal ulong R10;

        /// <summary>Saved R11 register.</summary>
        internal ulong R11;

        /// <summary>Saved R12 register.</summary>
        internal ulong R12;

        /// <summary>Saved R13 register.</summary>
        internal ulong R13;

        /// <summary>Saved R14 register.</summary>
        internal ulong R14;

        /// <summary>Saved R15 register.</summary>
        internal ulong R15;

        /// <summary>Hardware interrupt or exception vector number (0..255).</summary>
        internal ulong Vector;

        /// <summary>CPU-pushed hardware error code, or 0 for exceptions without an error code.</summary>
        internal ulong ErrorCode;

        /// <summary>Faulting or interrupted instruction pointer.</summary>
        internal ulong Rip;

        /// <summary>Code segment selector at the time of the trap.</summary>
        internal ulong Cs;

        /// <summary>RFLAGS register saved by the CPU.</summary>
        internal ulong Rflags;

        /// <summary>Stack pointer saved by the CPU.</summary>
        internal ulong Rsp;

        /// <summary>Stack segment selector saved by the CPU.</summary>
        internal ulong Ss;
    }
}
