using Basalt.Kernel.Arch.X86_64;

namespace Basalt.Kernel.Platform
{
    /// <summary>Provides Ring-0 hardware hooks used by pure kernel subsystems that also compile into host tests.</summary>
    internal static unsafe class KernelPlatform
    {
        /// <summary>Translates a physical address to its active kernel virtual address.</summary>
        /// <param name="phys">The physical byte address.</param>
        /// <returns>The direct-mapped higher-half virtual address when paging is active, or <paramref name="phys"/> during early identity boot.</returns>
        internal static ulong PhysToVirt(ulong phys)
        {
            return PageTables.IsActive ? (PageTables.HigherHalfBase + phys) : phys;
        }

        /// <summary>Invalidates a single virtual page translation from the local CPU TLB.</summary>
        /// <param name="vaddr">The page-aligned virtual address to invalidate.</param>
        internal static void InvalidatePage(ulong vaddr)
        {
            CpuNative.Invlpg(vaddr);
        }

        /// <summary>Flushes non-global TLB translations on the current processor by reloading CR3.</summary>
        internal static void FlushTlbGlobal()
        {
            CpuNative.WriteCr3(CpuNative.ReadCr3());
        }

        /// <summary>Logs a fatal kernel panic message, signals failure on GOP, and exits QEMU with a failure code.</summary>
        /// <param name="message">The diagnostic panic message.</param>
        internal static void Panic(string message)
        {
            SerialCom1.Write("[PANIC] ");
            SerialCom1.WriteLine(message);
            GopConsole.FillBanner(0x00CC2222u, 32);
            CpuNative.QemuExit(0x21);
        }
    }
}
