using System;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Threading;

namespace Basalt.Kernel.Platform
{
    /// <summary>Implements the Ring-0 <see cref="KernelPlatform"/> contract over a 32 MiB host RAM arena for Linux unit, parallel, and fuzz tests.</summary>
    internal static unsafe class KernelPlatform
    {
        /// <summary>Total simulated physical RAM size in bytes (32 MiB).</summary>
        internal const ulong ArenaSize = 32UL * 1024UL * 1024UL;

        /// <summary>Base pointer to the 4 KiB-aligned unmanaged host memory arena.</summary>
        private static byte* _arenaBase;

        /// <summary>Thread-local held lock rank bitmask simulating per-CPU SMP-03 lock order tracking.</summary>
        [ThreadStatic]
        private static byte _heldLockRankMask;

        /// <summary>Atomic counter for <see cref="InvalidatePage"/> calls observed during the current test.</summary>
        private static ulong _invlpgCount;

        /// <summary>Atomic counter for <see cref="FlushTlbGlobal"/> and full shootdown calls observed during the current test.</summary>
        private static ulong _tlbFlushCount;

        /// <summary>Atomic counter for <see cref="ShootdownTlb"/> calls observed during the current test.</summary>
        private static ulong _tlbShootdownCount;

        /// <summary>Gets the count of single-page TLB invalidations observed during the current test.</summary>
        internal static ulong InvlpgCount => Volatile.Read(ref _invlpgCount);

        /// <summary>Gets the count of global TLB flushes observed during the current test.</summary>
        internal static ulong TlbFlushCount => Volatile.Read(ref _tlbFlushCount);

        /// <summary>Gets the count of TLB shootdowns observed during the current test.</summary>
        internal static ulong TlbShootdownCount => Volatile.Read(ref _tlbShootdownCount);

        /// <summary>Allocates or zeroes the 32 MiB host physical RAM arena and resets TLB instrumentation counters.</summary>
        internal static void ResetArena()
        {
            if (_arenaBase == null)
            {
                _arenaBase = (byte*)NativeMemory.AlignedAlloc((nuint)ArenaSize, 4096);
            }
            NativeMemory.Clear(_arenaBase, (nuint)ArenaSize);
            Volatile.Write(ref _invlpgCount, 0UL);
            Volatile.Write(ref _tlbFlushCount, 0UL);
            Volatile.Write(ref _tlbShootdownCount, 0UL);
            _heldLockRankMask = 0;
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

        /// <summary>Records a single-page TLB invalidation event atomically.</summary>
        /// <param name="vaddr">Virtual address invalidated.</param>
        internal static void InvalidatePage(ulong vaddr)
        {
            Interlocked.Increment(ref _invlpgCount);
        }

        /// <summary>Records a global TLB flush event atomically.</summary>
        internal static void FlushTlbGlobal()
        {
            Interlocked.Increment(ref _tlbFlushCount);
        }

        /// <summary>Records a targeted or full TLB shootdown event atomically.</summary>
        /// <param name="activeCpuMask">Bitmask of CPUs holding the target CR3.</param>
        /// <param name="vaddr">Virtual address invalidated when <paramref name="fullFlush"/> is false.</param>
        /// <param name="fullFlush">True for a full non-global TLB flush.</param>
        internal static void ShootdownTlb(ulong activeCpuMask, ulong vaddr, bool fullFlush)
        {
            Interlocked.Increment(ref _tlbShootdownCount);
            if (fullFlush)
            {
                Interlocked.Increment(ref _tlbFlushCount);
            }
            else
            {
                Interlocked.Increment(ref _invlpgCount);
            }
        }

        /// <summary>Simulates saving RFLAGS and disabling local interrupts on the host test thread.</summary>
        /// <returns>Synthetic RFLAGS value with IF=1.</returns>
        internal static ulong SaveAndDisableIrqs()
        {
            return 0x202UL;
        }

        /// <summary>Simulates restoring local interrupt flags on the host test thread.</summary>
        /// <param name="savedFlags">Previously saved RFLAGS value.</param>
        internal static void RestoreIrqs(ulong savedFlags)
        {
        }

        /// <summary>Atomically adds <paramref name="value"/> to a 32-bit unsigned integer and returns its prior value.</summary>
        /// <param name="target">Pointer to the 32-bit target.</param>
        /// <param name="value">Addend.</param>
        /// <returns>Previous 32-bit value.</returns>
        internal static uint AtomicFetchAddU32(uint* target, uint value)
        {
            return Interlocked.Add(ref *target, value) - value;
        }

        /// <summary>Atomically compares and exchanges a 32-bit unsigned integer.</summary>
        /// <param name="target">Pointer to the 32-bit target.</param>
        /// <param name="newValue">Replacement value.</param>
        /// <param name="expected">Expected original value.</param>
        /// <returns>Original 32-bit value observed.</returns>
        internal static uint AtomicCompareExchangeU32(uint* target, uint newValue, uint expected)
        {
            return Interlocked.CompareExchange(ref *target, newValue, expected);
        }

        /// <summary>No-op IPI spin-wait poll hook in host tests.</summary>
        internal static void PollIpiWhileSpinning()
        {
        }

        /// <summary>Reads a 32-bit unsigned integer with acquire semantics.</summary>
        /// <param name="target">Pointer to the 32-bit value.</param>
        /// <returns>The loaded value.</returns>
        internal static uint AtomicLoadAcquireU32(uint* target)
        {
            return Volatile.Read(ref *target);
        }

        /// <summary>Writes a 32-bit unsigned integer with release semantics.</summary>
        /// <param name="target">Pointer to the 32-bit target.</param>
        /// <param name="value">Value to store.</param>
        internal static void AtomicStoreReleaseU32(uint* target, uint value)
        {
            Volatile.Write(ref *target, value);
        }

        /// <summary>Atomically ORs <paramref name="mask"/> into a 64-bit unsigned integer.</summary>
        /// <param name="target">Pointer to the 64-bit mask.</param>
        /// <param name="mask">Bitmask to set.</param>
        internal static void AtomicOrU64(ulong* target, ulong mask)
        {
            Interlocked.Or(ref *target, mask);
        }

        /// <summary>Atomically ANDs <paramref name="mask"/> into a 64-bit unsigned integer.</summary>
        /// <param name="target">Pointer to the 64-bit mask.</param>
        /// <param name="mask">Bitmask to retain.</param>
        internal static void AtomicAndU64(ulong* target, ulong mask)
        {
            Interlocked.And(ref *target, mask);
        }

        /// <summary>Performs a full memory barrier followed by a volatile 64-bit read.</summary>
        /// <param name="target">Pointer to the 64-bit value.</param>
        /// <returns>The loaded 64-bit value ordered after all prior stores.</returns>
        internal static ulong AtomicReadFencedU64(ulong* target)
        {
            Thread.MemoryBarrier();
            return Volatile.Read(ref *target);
        }

        /// <summary>Yields briefly inside spin-wait loops on the host OS.</summary>
        internal static void SpinPause()
        {
            Thread.SpinWait(1);
        }

        /// <summary>Returns the trailing zero bit count of <paramref name="value"/>.</summary>
        /// <param name="value">64-bit bitmask.</param>
        /// <returns>Number of trailing zero bits (0..64).</returns>
        internal static int TrailingZeroCount64(ulong value)
        {
            return BitOperations.TrailingZeroCount(value);
        }

        /// <summary>Returns a bounded logical processor identifier derived from the managed thread ID.</summary>
        /// <returns>Zero-based simulated CPU identifier (0..31).</returns>
        internal static uint GetCurrentCpuId()
        {
            return (uint)(Environment.CurrentManagedThreadId & 31);
        }

        /// <summary>Gets the thread-local held lock rank bitmask.</summary>
        /// <returns>Held lock rank bitmask.</returns>
        internal static byte GetHeldLockRankMask()
        {
            return _heldLockRankMask;
        }

        /// <summary>Updates the thread-local held lock rank bitmask.</summary>
        /// <param name="mask">Updated bitmask.</param>
        internal static void SetHeldLockRankMask(byte mask)
        {
            _heldLockRankMask = mask;
        }

        /// <summary>Returns 0 in host tests because per-CPU Ring-0 hardware stacks are not allocated from the host arena.</summary>
        /// <returns>Zero.</returns>
        internal static ulong GetCpuLocalFrameCount()
        {
            return 0UL;
        }

        /// <summary>Returns 0 in host tests because per-CPU Ring-0 hardware stacks are not instantiated.</summary>
        /// <returns>Zero.</returns>
        internal static uint GetCpuLocalStackFrameCount()
        {
            return 0u;
        }

        /// <summary>Returns 0 in host tests because per-CPU Ring-0 hardware stacks are not instantiated.</summary>
        /// <param name="index">Unused frame index.</param>
        /// <returns>Zero.</returns>
        internal static ulong GetCpuLocalStackFramePhys(uint index)
        {
            return 0UL;
        }

        /// <summary>Throws an exception immediately when a kernel subsystem invokes a fatal panic in host tests.</summary>
        /// <param name="message">The panic diagnostic message.</param>
        internal static void Panic(string message)
        {
            throw new InvalidOperationException($"Kernel panic: {message}");
        }
    }
}
