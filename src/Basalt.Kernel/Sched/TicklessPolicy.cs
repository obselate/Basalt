using System.Runtime.InteropServices;
using Basalt.Kernel.Sync;

namespace Basalt.Kernel.Sched
{
    /// <summary>Fixed 64-entry circular thread-ID queue for one logical processor.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct CoreRunQueue
    {
        /// <summary>Circular array of queued one-based thread identifiers.</summary>
        internal fixed uint ThreadIds[64];

        /// <summary>Index of the next thread ID to pop from the head.</summary>
        internal uint Head;

        /// <summary>Index of the next slot to push at the tail.</summary>
        internal uint Tail;

        /// <summary>Current count of queued runnable thread identifiers.</summary>
        internal uint Count;

        /// <summary>Explicit alignment padding.</summary>
        internal uint Pad;
    }

    /// <summary>Static storage buffer holding 32 per-CPU <see cref="CoreRunQueue"/> rings in .bss.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct AllCoreRunQueuesStorage
    {
        /// <summary>Raw byte backing store sized for 32 per-CPU queues.</summary>
        internal fixed byte Bytes[32 * 272];
    }

    /// <summary>Implements dual-target per-CPU FIFO runqueues, work stealing, and SCHED-01 tickless one-shot deadline math.</summary>
    internal static unsafe class TicklessPolicy
    {
        /// <summary>Maximum number of per-CPU runqueues supported.</summary>
        internal const int MaxCpus = 32;

        /// <summary>Sentinel TSC deadline value indicating no pending wait or slice timer.</summary>
        internal const ulong NoDeadline = 0xFFFF_FFFF_FFFF_FFFFUL;

        /// <summary>Capacity of each per-CPU circular runqueue (power of two).</summary>
        internal const int QueueCapacity = 64;

        /// <summary>Bitmask wrapping circular indices inside <see cref="QueueCapacity"/>.</summary>
        private const uint QueueMask = 63u;

        /// <summary>Rank-2 IRQ-safe ticket spinlock protecting per-CPU runqueue enqueue, pop, work-steal, and purge operations.</summary>
        internal static TicketSpinLock SchedLock;

        /// <summary>Zero-initialized static storage for all 32 per-CPU runqueues.</summary>
        private static AllCoreRunQueuesStorage _queues;

        /// <summary>Returns a pointer to the <see cref="CoreRunQueue"/> belonging to <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <returns>Pointer to the per-CPU queue.</returns>
        private static CoreRunQueue* GetQueuePtr(uint cpuId)
        {
            fixed (AllCoreRunQueuesStorage* storage = &_queues)
            {
                return ((CoreRunQueue*)storage->Bytes) + cpuId;
            }
        }

        /// <summary>Clears every per-CPU runqueue to empty under <see cref="SchedLock"/>.</summary>
        internal static void Reset()
        {
            ClearAllQueues();
        }

        /// <summary>Clears every per-CPU runqueue to empty under <see cref="SchedLock"/>.</summary>
        internal static void ClearAllQueues()
        {
            fixed (TicketSpinLock* lk = &SchedLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.Scheduler);
                fixed (AllCoreRunQueuesStorage* storage = &_queues)
                {
                    int total = MaxCpus * sizeof(CoreRunQueue);
                    for (int i = 0; i < total; i++)
                    {
                        storage->Bytes[i] = 0;
                    }
                }
                IrqSpinLock.Release(lk, tok);
            }
        }

        /// <summary>Enqueues <paramref name="threadId"/> at the tail of <paramref name="cpuId"/>'s runqueue if not already queued.</summary>
        /// <param name="cpuId">Destination logical processor index.</param>
        /// <param name="threadId">One-based runnable thread identifier.</param>
        /// <returns>True if the thread was enqueued.</returns>
        internal static bool Enqueue(uint cpuId, uint threadId)
        {
            if (cpuId >= MaxCpus || threadId == 0)
            {
                return false;
            }
            fixed (TicketSpinLock* lk = &SchedLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.Scheduler);
                CoreRunQueue* q = GetQueuePtr(cpuId);
                if (q->Count >= QueueCapacity)
                {
                    IrqSpinLock.Release(lk, tok);
                    return false;
                }
                for (uint i = 0; i < q->Count; i++)
                {
                    uint idx = (q->Head + i) & QueueMask;
                    if (q->ThreadIds[idx] == threadId)
                    {
                        IrqSpinLock.Release(lk, tok);
                        return false;
                    }
                }
                q->ThreadIds[q->Tail] = threadId;
                q->Tail = (q->Tail + 1u) & QueueMask;
                q->Count++;
                IrqSpinLock.Release(lk, tok);
                return true;
            }
        }

        /// <summary>Pops the next runnable thread from <paramref name="localCpuId"/>, or steals one from the busiest remote CPU.</summary>
        /// <param name="localCpuId">Calling logical processor index.</param>
        /// <param name="onlineCpuCount">Total count of online logical processors.</param>
        /// <param name="threadId">Receives the popped or stolen one-based thread identifier.</param>
        /// <param name="remainingOnLocalCore">Receives the remaining queued thread count on <paramref name="localCpuId"/> after popping.</param>
        /// <returns>True when a runnable thread was obtained.</returns>
        internal static bool TryPopOrSteal(uint localCpuId, uint onlineCpuCount, out uint threadId, out uint remainingOnLocalCore)
        {
            threadId = 0;
            remainingOnLocalCore = 0;
            if (localCpuId >= MaxCpus)
            {
                return false;
            }

            uint cpuLimit = onlineCpuCount > MaxCpus ? (uint)MaxCpus : onlineCpuCount;
            if (cpuLimit == 0)
            {
                cpuLimit = 1u;
            }

            fixed (TicketSpinLock* lk = &SchedLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.Scheduler);
                CoreRunQueue* localQ = GetQueuePtr(localCpuId);
                if (localQ->Count > 0)
                {
                    threadId = localQ->ThreadIds[localQ->Head];
                    localQ->ThreadIds[localQ->Head] = 0;
                    localQ->Head = (localQ->Head + 1u) & QueueMask;
                    localQ->Count--;
                    remainingOnLocalCore = localQ->Count;
                    IrqSpinLock.Release(lk, tok);
                    return true;
                }

                uint victimCpu = localCpuId;
                uint bestCount = 0;
                for (uint c = 0; c < cpuLimit; c++)
                {
                    if (c == localCpuId)
                    {
                        continue;
                    }
                    uint cnt = GetQueuePtr(c)->Count;
                    if (cnt > bestCount)
                    {
                        bestCount = cnt;
                        victimCpu = c;
                    }
                }

                if (bestCount > 0 && victimCpu != localCpuId)
                {
                    CoreRunQueue* victimQ = GetQueuePtr(victimCpu);
                    threadId = victimQ->ThreadIds[victimQ->Head];
                    victimQ->ThreadIds[victimQ->Head] = 0;
                    victimQ->Head = (victimQ->Head + 1u) & QueueMask;
                    victimQ->Count--;
                    remainingOnLocalCore = 0;
                    IrqSpinLock.Release(lk, tok);
                    return true;
                }

                IrqSpinLock.Release(lk, tok);
                return false;
            }
        }

        /// <summary>Returns the current queued runnable thread count on <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor index.</param>
        /// <returns>Number of queued threads on <paramref name="cpuId"/>.</returns>
        internal static uint GetRunnableCount(uint cpuId)
        {
            if (cpuId >= MaxCpus)
            {
                return 0;
            }
            fixed (TicketSpinLock* lk = &SchedLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.Scheduler);
                uint count = GetQueuePtr(cpuId)->Count;
                IrqSpinLock.Release(lk, tok);
                return count;
            }
        }

        /// <summary>Removes <paramref name="threadId"/> from every per-CPU runqueue while preserving FIFO ordering of remaining entries.</summary>
        /// <param name="threadId">One-based thread identifier to purge.</param>
        internal static void RemoveThreadEverywhere(uint threadId)
        {
            if (threadId == 0)
            {
                return;
            }
            fixed (TicketSpinLock* lk = &SchedLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.Scheduler);
                uint* scratch = stackalloc uint[QueueCapacity];
                for (uint c = 0; c < MaxCpus; c++)
                {
                    CoreRunQueue* q = GetQueuePtr(c);
                    if (q->Count == 0)
                    {
                        continue;
                    }
                    uint kept = 0;
                    for (uint i = 0; i < q->Count; i++)
                    {
                        uint id = q->ThreadIds[(q->Head + i) & QueueMask];
                        if (id != threadId && id != 0)
                        {
                            scratch[kept++] = id;
                        }
                    }
                    q->Head = 0;
                    q->Tail = kept & QueueMask;
                    q->Count = kept;
                    for (uint i = 0; i < kept; i++)
                    {
                        q->ThreadIds[i] = scratch[i];
                    }
                }
                IrqSpinLock.Release(lk, tok);
            }
        }

        /// <summary>Computes the next one-shot TSC timer deadline enforcing SCHED-01 tickless disarm when &lt;= 1 thread is runnable in boot mode.</summary>
        /// <param name="totalRunnableOnCore">Total runnable threads on this core (running thread plus queued local contenders).</param>
        /// <param name="nowTsc">Current 64-bit TSC counter reading.</param>
        /// <param name="quantumTscTicks">Contended preemption slice in TSC ticks for production boot mode.</param>
        /// <param name="earliestSleepDeadlineTsc">Earliest waiting thread deadline in TSC ticks, or <see cref="NoDeadline"/> when none.</param>
        /// <param name="verify1kHzMode">True only inside mode=verify preemption stress tests enabling 1 kHz slices.</param>
        /// <param name="verify1kHzTscTicks">1 ms slice duration in TSC ticks used when <paramref name="verify1kHzMode"/> is true.</param>
        /// <param name="armDeadlineTsc">Receives the target absolute TSC deadline when returning true, or 0 when disarmed.</param>
        /// <returns>True when the one-shot Local APIC timer must be armed, or false when the timer must be disarmed.</returns>
        internal static bool ComputeNextTimerDeadline(
            uint totalRunnableOnCore,
            ulong nowTsc,
            ulong quantumTscTicks,
            ulong earliestSleepDeadlineTsc,
            bool verify1kHzMode,
            ulong verify1kHzTscTicks,
            out ulong armDeadlineTsc)
        {
            ulong sliceDeadline = NoDeadline;

            if (verify1kHzMode)
            {
                if (totalRunnableOnCore >= 1u && verify1kHzTscTicks > 0)
                {
                    sliceDeadline = nowTsc + verify1kHzTscTicks;
                }
            }
            else
            {
                if (totalRunnableOnCore > 1u && quantumTscTicks > 0)
                {
                    sliceDeadline = nowTsc + quantumTscTicks;
                }
            }

            ulong chosen = sliceDeadline < earliestSleepDeadlineTsc ? sliceDeadline : earliestSleepDeadlineTsc;
            if (chosen == NoDeadline)
            {
                armDeadlineTsc = 0;
                return false;
            }

            armDeadlineTsc = chosen;
            return true;
        }
    }
}
