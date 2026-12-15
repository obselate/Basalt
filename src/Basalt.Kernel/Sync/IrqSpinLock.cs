using System.Runtime.CompilerServices;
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
    [StructLayout(LayoutKind.Explicit, Size = 8)]
    internal struct TicketSpinLock
    {
        /// <summary>Packed 64-bit view guaranteeing 8-byte natural alignment.</summary>
        [FieldOffset(0)]
        internal ulong Raw64;

        /// <summary>Next ticket number dispensed to incoming waiters.</summary>
        [FieldOffset(0)]
        internal uint NextTicket;

        /// <summary>Ticket number currently holding the lock.</summary>
        [FieldOffset(4)]
        internal uint NowServing;
    }

    /// <summary>Captures saved interrupt flags and prior lock rank state in a single 64-bit register value.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct SpinLockToken
    {
        /// <summary>Packed bitfield storing saved interrupt flags in bits 16..63, outermost-restore bit 8, and prior held lock rank mask in bits 0..7.</summary>
        internal ulong Packed;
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
            byte prevMask = KernelPlatform.GetHeldLockRankMask();
            bool isOutermost = prevMask == 0;
            ulong savedFlags = isOutermost ? KernelPlatform.SaveAndDisableIrqs() : 0UL;
            if (isOutermost)
            {
                prevMask = KernelPlatform.GetHeldLockRankMask();
            }
            byte rankBit = (byte)(1 << (int)rank);
            if (prevMask >= rankBit)
            {
                if (isOutermost)
                {
                    KernelPlatform.RestoreIrqs(savedFlags);
                }
                KernelPlatform.Panic("Lock rank order violation");
            }
            KernelPlatform.SetHeldLockRankMask((byte)(prevMask | rankBit));

            uint myTicket = KernelPlatform.AtomicFetchAddU32(&lockObj->NextTicket, 1u);
            while (KernelPlatform.AtomicLoadAcquireU32(&lockObj->NowServing) != myTicket)
            {
                KernelPlatform.PollIpiWhileSpinning();
                KernelPlatform.SpinPause();
            }

            SpinLockToken token;
            token.Packed = (isOutermost ? ((savedFlags << 16) | 0x100UL) : 0UL) | prevMask;
            return token;
        }

        /// <summary>Acquires <paramref name="lockObj"/> when local interrupts are already disabled by hardware SYSCALL entry.</summary>
        /// <param name="lockObj">Pointer to the target <see cref="TicketSpinLock"/>.</param>
        /// <param name="rank">Mandatory acquisition rank checked against currently held locks on this core.</param>
        /// <returns>Prior held lock rank mask to pass to <see cref="ReleaseWithIrqsDisabled(TicketSpinLock*, byte)"/>.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static byte AcquireWithIrqsDisabled(TicketSpinLock* lockObj, LockRank rank)
        {
            byte prevMask = KernelPlatform.GetHeldLockRankMask();
            byte rankBit = (byte)(1 << (int)rank);
            if (prevMask >= rankBit)
            {
                KernelPlatform.Panic("Lock rank order violation");
            }
            KernelPlatform.SetHeldLockRankMask((byte)(prevMask | rankBit));

            uint myTicket = KernelPlatform.AtomicFetchAddU32(&lockObj->NextTicket, 1u);
            while (KernelPlatform.AtomicLoadAcquireU32(&lockObj->NowServing) != myTicket)
            {
                KernelPlatform.PollIpiWhileSpinning();
                KernelPlatform.SpinPause();
            }

            return prevMask;
        }

        /// <summary>Acquires <paramref name="lockObj"/> with interrupts already disabled using a direct reference to the current core's rank mask.</summary>
        /// <param name="lockObj">Pointer to the target <see cref="TicketSpinLock"/>.</param>
        /// <param name="rank">Mandatory acquisition rank checked against <paramref name="heldRankMask"/>.</param>
        /// <param name="heldRankMask">Direct reference to the active core's held lock rank mask.</param>
        /// <returns>Prior held lock rank mask to pass to <see cref="ReleaseWithIrqsDisabled(TicketSpinLock*, byte, ref byte)"/>.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static byte AcquireWithIrqsDisabled(TicketSpinLock* lockObj, LockRank rank, ref byte heldRankMask)
        {
            byte prevMask = heldRankMask;
            byte rankBit = (byte)(1 << (int)rank);
            if (prevMask >= rankBit)
            {
                KernelPlatform.Panic("Lock rank order violation");
            }
            heldRankMask = (byte)(prevMask | rankBit);

            uint myTicket = KernelPlatform.AtomicFetchAddU32(&lockObj->NextTicket, 1u);
            while (KernelPlatform.AtomicLoadAcquireU32(&lockObj->NowServing) != myTicket)
            {
                KernelPlatform.PollIpiWhileSpinning();
                KernelPlatform.SpinPause();
            }

            return prevMask;
        }

        /// <summary>Releases <paramref name="lockObj"/> acquired via <see cref="AcquireWithIrqsDisabled(TicketSpinLock*, LockRank)"/> without altering RFLAGS.IF.</summary>
        /// <param name="lockObj">Pointer to the held <see cref="TicketSpinLock"/>.</param>
        /// <param name="previousRankMask">Prior held lock rank mask returned by <see cref="AcquireWithIrqsDisabled(TicketSpinLock*, LockRank)"/>.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void ReleaseWithIrqsDisabled(TicketSpinLock* lockObj, byte previousRankMask)
        {
            uint nextServing = lockObj->NowServing + 1u;
            KernelPlatform.AtomicStoreReleaseU32(&lockObj->NowServing, nextServing);
            KernelPlatform.SetHeldLockRankMask(previousRankMask);
        }

        /// <summary>Releases <paramref name="lockObj"/> acquired via <see cref="AcquireWithIrqsDisabled(TicketSpinLock*, LockRank, ref byte)"/> using a direct rank mask reference.</summary>
        /// <param name="lockObj">Pointer to the held <see cref="TicketSpinLock"/>.</param>
        /// <param name="previousRankMask">Prior held lock rank mask to restore.</param>
        /// <param name="heldRankMask">Direct reference to the active core's held lock rank mask.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void ReleaseWithIrqsDisabled(TicketSpinLock* lockObj, byte previousRankMask, ref byte heldRankMask)
        {
            uint nextServing = lockObj->NowServing + 1u;
            KernelPlatform.AtomicStoreReleaseU32(&lockObj->NowServing, nextServing);
            heldRankMask = previousRankMask;
        }

        /// <summary>Releases <paramref name="lockObj"/>, restores the prior held rank mask, and restores local interrupts.</summary>
        /// <param name="lockObj">Pointer to the held <see cref="TicketSpinLock"/>.</param>
        /// <param name="token">Token returned by the matching <see cref="Acquire"/> call.</param>
        internal static void Release(TicketSpinLock* lockObj, SpinLockToken token)
        {
            uint nextServing = lockObj->NowServing + 1u;
            KernelPlatform.AtomicStoreReleaseU32(&lockObj->NowServing, nextServing);
            KernelPlatform.SetHeldLockRankMask((byte)(token.Packed & 0xFFUL));
            if ((token.Packed & 0x100UL) != 0UL)
            {
                KernelPlatform.RestoreIrqs(token.Packed >> 16);
            }
        }
    }
}
