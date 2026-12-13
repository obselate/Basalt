using System.Runtime.InteropServices;
using Basalt.Kernel.Platform;

namespace Basalt.Kernel.Sync
{
    /// <summary>Defines the strict monotonic lock acquisition rank hierarchy enforcing SMP-03 deadlock freedom.</summary>
    internal enum LockRank : byte
    {
        /// <summary>Outermost lock protecting task, thread, and capability handle tables.</summary>
        TaskTable = 1,

        /// <summary>Second-rank lock protecting per-CPU scheduler runqueues.</summary>
        Scheduler = 2,

        /// <summary>Third-rank lock protecting VMO descriptors, mappings, derived handles, and user page tables.</summary>
        VmoTable = 3,

        /// <summary>Fourth-rank lock protecting physical frame bitmap allocations and frees.</summary>
        PhysicalAllocator = 4,

        /// <summary>Fifth-rank leaf lock protecting hardware IOMMU MMIO queues, context writes, and fault records.</summary>
        IommuHardware = 5,

        /// <summary>Innermost lock serializing diagnostic COM1 and @EVENT line output.</summary>
        SerialTelemetry = 6
    }

    /// <summary>Represents a zero-initializable fair FIFO ticket spinlock residing in .bss with zero on-disk image bloat.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct TicketSpinLock
    {
        /// <summary>Next ticket number dispensed to incoming waiters.</summary>
        internal uint NextTicket;

        /// <summary>Ticket number currently holding the lock.</summary>
        internal uint NowServing;
    }

    /// <summary>Captures saved interrupt flags and prior lock rank state returned by <see cref="IrqSpinLock.Acquire"/>.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct SpinLockToken
    {
        /// <summary>RFLAGS value saved prior to disabling maskable interrupts.</summary>
        internal ulong SavedFlags;

        /// <summary>Held lock rank bitmask prior to acquiring this lock.</summary>
        internal byte PreviousRankMask;

        /// <summary>Explicit alignment padding.</summary>
        internal byte Pad0;

        /// <summary>Explicit alignment padding.</summary>
        internal ushort Pad1;

        /// <summary>Explicit alignment padding.</summary>
        internal uint Pad2;
    }

    /// <summary>Provides IRQ-saving FIFO ticket spinlock acquisition with runtime lock-order verification and IPI shootdown polling.</summary>
    internal static unsafe class IrqSpinLock
    {
        /// <summary>Disables local interrupts, verifies strict <paramref name="rank"/> ordering, and acquires <paramref name="lockObj"/>.</summary>
        /// <param name="lockObj">Pointer to the target <see cref="TicketSpinLock"/>.</param>
        /// <param name="rank">Mandatory acquisition rank checked against currently held locks on this core.</param>
        /// <returns>A <see cref="SpinLockToken"/> that must be passed to <see cref="Release"/>.</returns>
        internal static SpinLockToken Acquire(TicketSpinLock* lockObj, LockRank rank)
        {
            ulong savedFlags = KernelPlatform.SaveAndDisableIrqs();
            byte prevMask = KernelPlatform.GetHeldLockRankMask();
            byte rankBit = (byte)(1 << (int)rank);
            if (prevMask >= rankBit)
            {
                KernelPlatform.RestoreIrqs(savedFlags);
                KernelPlatform.Panic("Lock rank order violation");
            }
            KernelPlatform.SetHeldLockRankMask((byte)(prevMask | rankBit));

            uint myTicket = KernelPlatform.AtomicFetchAddU32(&lockObj->NextTicket, 1u);
            while (KernelPlatform.AtomicLoadAcquireU32(&lockObj->NowServing) != myTicket)
            {
                KernelPlatform.PollIpiWhileSpinning();
                KernelPlatform.SpinPause();
            }

            return new SpinLockToken
            {
                SavedFlags = savedFlags,
                PreviousRankMask = prevMask
            };
        }

        /// <summary>Releases <paramref name="lockObj"/>, restores the prior held rank mask, and restores local interrupts.</summary>
        /// <param name="lockObj">Pointer to the held <see cref="TicketSpinLock"/>.</param>
        /// <param name="token">Token returned by the matching <see cref="Acquire"/> call.</param>
        internal static void Release(TicketSpinLock* lockObj, SpinLockToken token)
        {
            uint nextServing = lockObj->NowServing + 1u;
            KernelPlatform.AtomicStoreReleaseU32(&lockObj->NowServing, nextServing);
            KernelPlatform.SetHeldLockRankMask(token.PreviousRankMask);
            KernelPlatform.RestoreIrqs(token.SavedFlags);
        }
    }
}
