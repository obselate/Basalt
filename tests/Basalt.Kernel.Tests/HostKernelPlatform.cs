using System;
using System.Runtime.InteropServices;

namespace Basalt.Kernel.Platform
{
    /// <summary>Implements the Ring-0 <see cref="KernelPlatform"/> contract over a 32 MiB host RAM arena for Linux unit and fuzz tests.</summary>
    internal static unsafe class KernelPlatform
    {
        /// <summary>Total simulated physical RAM size in bytes (32 MiB).</summary>
        internal const ulong ArenaSize = 32UL * 1024UL * 1024UL;

        /// <summary>Base pointer to the 4 KiB-aligned unmanaged host memory arena.</summary>
        private static byte* _arenaBase;

        /// <summary>Count of <see cref="InvalidatePage"/> calls observed during the current test.</summary>
        internal static ulong InvlpgCount;

        /// <summary>Count of <see cref="FlushTlbGlobal"/> calls observed during the current test.</summary>
        internal static ulong TlbFlushCount;

        /// <summary>Allocates or zeroes the 32 MiB host physical RAM arena and resets TLB instrumentation counters.</summary>
        internal static void ResetArena()
        {
            if (_arenaBase == null)
            {
                _arenaBase = (byte*)NativeMemory.AlignedAlloc((nuint)ArenaSize, 4096);
            }
            NativeMemory.Clear(_arenaBase, (nuint)ArenaSize);
            InvlpgCount = 0;
            TlbFlushCount = 0;
        }

        /// <summary>Releases the unmanaged host physical RAM arena.</summary>
        internal static void DisposeArena()
        {
            if (_arenaBase != null)
            {
                NativeMemory.AlignedFree(_arenaBase);
                _arenaBase = null;
            }
        }

        /// <summary>Translates a simulated physical address within <see cref="ArenaSize"/> to a host virtual address.</summary>
        /// <param name="phys">Simulated physical byte address.</param>
        /// <returns>Host virtual byte address inside the unmanaged arena.</returns>
        internal static ulong PhysToVirt(ulong phys)
        {
            if (_arenaBase == null || phys >= ArenaSize)
            {
                throw new InvalidOperationException($"Physical address 0x{phys:X} outside 32 MiB host arena");
            }
            return (ulong)_arenaBase + phys;
        }

        /// <summary>Records a single-page TLB invalidation event.</summary>
        /// <param name="vaddr">Virtual address invalidated.</param>
        internal static void InvalidatePage(ulong vaddr)
        {
            InvlpgCount++;
        }

        /// <summary>Records a global TLB flush event.</summary>
        internal static void FlushTlbGlobal()
        {
            TlbFlushCount++;
        }

        /// <summary>Throws an exception immediately when a kernel subsystem invokes a fatal panic in host tests.</summary>
        /// <param name="message">The panic diagnostic message.</param>
        internal static void Panic(string message)
        {
            throw new InvalidOperationException($"Kernel panic: {message}");
        }
    }
}
