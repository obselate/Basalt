using System.Runtime.InteropServices;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sync;

namespace Basalt.Kernel.Sched
{
    /// <summary>Cache-line-padded 512-entry circular thread-ID queue with an O(1) membership bitmap and dedicated per-core ticket spinlock.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct CoreRunQueue
    {
        /// <summary>Circular array of queued one-based thread identifiers.</summary>
        internal fixed uint ThreadIds[512];

        /// <summary>Index of the next thread ID to pop from the head.</summary>
        internal uint Head;

        /// <summary>Index of the next slot to push at the tail.</summary>
        internal uint Tail;

        /// <summary>Current count of queued runnable thread identifiers.</summary>
        internal uint Count;

        /// <summary>Explicit alignment padding.</summary>
        internal uint Pad;

        /// <summary>512-bit membership bitmap indexed by (threadId - 1) enabling O(1) duplicate checks and queue purge skips.</summary>
        internal fixed ulong QueuedBitmap[8];

        /// <summary>Rank-2 IRQ-safe ticket spinlock protecting this logical processor's runqueue exclusively.</summary>
        internal TicketSpinLock Lock;

        /// <summary>Cache-line padding ensuring adjacent per-core queues do not share a 64-byte line (2176 bytes total).</summary>
        internal fixed byte CacheLinePad[40];
    }

    /// <summary>Static storage buffer holding 64 cache-line-aligned per-CPU <see cref="CoreRunQueue"/> rings in .bss.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct AllCoreRunQueuesStorage
    {
        /// <summary>Raw byte backing store over-allocated by 64 bytes so slot 0 aligns on a 64-byte boundary.</summary>
        internal fixed byte Bytes[(64 * 2176) + 64];
    }

    /// <summary>Implements dual-target per-CPU FIFO runqueues with per-core locks, O(1) membership bitmaps, work stealing, and SCHED-01 tickless deadline math.</summary>
    internal static unsafe class TicklessPolicy
    {
        /// <summary>Maximum number of per-CPU runqueues supported.</summary>
        internal const int MaxCpus = 64;

        /// <summary>Sentinel TSC deadline value indicating no pending wait or slice timer.</summary>
        internal const ulong NoDeadline = 0xFFFF_FFFF_FFFF_FFFFUL;

        /// <summary>Capacity of each per-CPU circular runqueue (power of two).</summary>
        internal const int QueueCapacity = 512;

        /// <summary>Bitmask wrapping circular indices inside <see cref="QueueCapacity"/>.</summary>
        private const uint QueueMask = 511u;

        /// <summary>Zero-initialized static storage for all 64 per-CPU runqueues.</summary>
        private static AllCoreRunQueuesStorage _queues;

        /// <summary>Upper bound of active logical CPU queues scanned by <see cref="RemoveThreadEverywhere"/>.</summary>
        private static uint _activeCpuCount = MaxCpus;

        /// <summary>Configures the active logical processor count bounding queue scans.</summary>
        /// <param name="onlineCpuCount">Number of online logical processors (clamped to 1..MaxCpus).</param>
        internal static void SetActiveCpuCount(uint onlineCpuCount)
        {
            if (onlineCpuCount == 0u)
            {
                _activeCpuCount = 1u;
            }
            else if (onlineCpuCount > MaxCpus)
            {
                _activeCpuCount = MaxCpus;
            }
            else
            {
                _activeCpuCount = onlineCpuCount;
            }
        }

        /// <summary>Returns a 64-byte-aligned pointer to the <see cref="CoreRunQueue"/> belonging to <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <returns>Pointer to the per-CPU queue.</returns>
        private static CoreRunQueue* GetQueuePtr(uint cpuId)
        {
            fixed (AllCoreRunQueuesStorage* storage = &_queues)
            {
                ulong alignedBase = ((ulong)storage->Bytes + 63UL) & ~63UL;
                return ((CoreRunQueue*)alignedBase) + cpuId;
            }
        }

        /// <summary>Clears every per-CPU runqueue to empty acquiring one per-core lock at a time.</summary>
        internal static void Reset()
        {
            ClearAllQueues();
        }

        /// <summary>Clears every per-CPU runqueue to empty acquiring one per-core lock at a time.</summary>
        internal static void ClearAllQueues()
        {
            uint scanLimit = _activeCpuCount > MaxCpus ? (uint)MaxCpus : _activeCpuCount;
            for (uint c = 0; c < scanLimit; c++)
            {
                CoreRunQueue* q = GetQueuePtr(c);
                SpinLockToken tok = IrqSpinLock.Acquire(&q->Lock, LockRank.Scheduler);
                q->Head = 0;
                q->Tail = 0;
                q->Count = 0;
                for (int i = 0; i < QueueCapacity; i++)
                {
                    q->ThreadIds[i] = 0;
                }
                for (int w = 0; w < 8; w++)
                {
                    q->QueuedBitmap[w] = 0UL;
                }
                IrqSpinLock.Release(&q->Lock, tok);
            }
        }

        /// <summary>Enqueues <paramref name="threadId"/> at the tail of <paramref name="cpuId"/>'s runqueue if not already queued.</summary>
        /// <param name="cpuId">Destination logical processor index.</param>
        /// <param name="threadId">One-based runnable thread identifier.</param>
        /// <returns>True if the thread was enqueued.</returns>
        internal static bool Enqueue(uint cpuId, uint threadId)
        {
            if (cpuId >= MaxCpus || threadId == 0 || threadId > (uint)QueueCapacity)
            {
                return false;
            }
            int wordIdx = (int)((threadId - 1u) >> 6);
            ulong bit = 1UL << ((int)(threadId - 1u) & 63);
            CoreRunQueue* q = GetQueuePtr(cpuId);
            SpinLockToken tok = IrqSpinLock.Acquire(&q->Lock, LockRank.Scheduler);
            if (q->Count >= QueueCapacity || (q->QueuedBitmap[wordIdx] & bit) != 0UL)
            {
                IrqSpinLock.Release(&q->Lock, tok);
                return false;
            }
            q->QueuedBitmap[wordIdx] |= bit;
            q->ThreadIds[q->Tail] = threadId;
            q->Tail = (q->Tail + 1u) & QueueMask;
            q->Count++;
            IrqSpinLock.Release(&q->Lock, tok);
            return true;
        }

        /// <summary>Pops the next runnable thread from <paramref name="localCpuId"/>, or steals one from the busiest remote CPU holding at most one core lock.</summary>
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

            CoreRunQueue* localQ = GetQueuePtr(localCpuId);
            SpinLockToken localTok = IrqSpinLock.Acquire(&localQ->Lock, LockRank.Scheduler);
            if (localQ->Count > 0)
            {
                threadId = localQ->ThreadIds[localQ->Head];
                localQ->ThreadIds[localQ->Head] = 0;
                localQ->Head = (localQ->Head + 1u) & QueueMask;
                localQ->Count--;
                if (threadId >= 1u && threadId <= (uint)QueueCapacity)
                {
                    localQ->QueuedBitmap[(int)((threadId - 1u) >> 6)] &= ~(1UL << ((int)(threadId - 1u) & 63));
                }
                remainingOnLocalCore = localQ->Count;
                IrqSpinLock.Release(&localQ->Lock, localTok);
                return true;
            }
            IrqSpinLock.Release(&localQ->Lock, localTok);

            uint victimCpu = localCpuId;
            uint bestCount = 0;
            uint startCpu = (localCpuId + 1u) % cpuLimit;
            for (uint step = 0; step < cpuLimit; step++)
            {
                uint c = (startCpu + step) % cpuLimit;
                if (c == localCpuId)
                {
                    continue;
                }
                CoreRunQueue* candQ = GetQueuePtr(c);
                uint cnt = KernelPlatform.AtomicLoadAcquireU32(&candQ->Count);
                if (cnt > bestCount)
                {
                    bestCount = cnt;
                    victimCpu = c;
                }
            }

            if (bestCount > 0 && victimCpu != localCpuId)
            {
                CoreRunQueue* victimQ = GetQueuePtr(victimCpu);
                SpinLockToken vTok = IrqSpinLock.Acquire(&victimQ->Lock, LockRank.Scheduler);
                if (victimQ->Count > 0)
                {
                    threadId = victimQ->ThreadIds[victimQ->Head];
                    victimQ->ThreadIds[victimQ->Head] = 0;
                    victimQ->Head = (victimQ->Head + 1u) & QueueMask;
                    victimQ->Count--;
                    if (threadId >= 1u && threadId <= (uint)QueueCapacity)
                    {
                        victimQ->QueuedBitmap[(int)((threadId - 1u) >> 6)] &= ~(1UL << ((int)(threadId - 1u) & 63));
                    }
                    remainingOnLocalCore = 0;
                    IrqSpinLock.Release(&victimQ->Lock, vTok);
                    return true;
                }
                IrqSpinLock.Release(&victimQ->Lock, vTok);
            }

            for (uint step = 0; step < cpuLimit; step++)
            {
                uint c = (startCpu + step) % cpuLimit;
                if (c == localCpuId || c == victimCpu)
                {
                    continue;
                }
                CoreRunQueue* candQ = GetQueuePtr(c);
                if (KernelPlatform.AtomicLoadAcquireU32(&candQ->Count) == 0)
                {
                    continue;
                }
                SpinLockToken cTok = IrqSpinLock.Acquire(&candQ->Lock, LockRank.Scheduler);
                if (candQ->Count > 0)
                {
                    threadId = candQ->ThreadIds[candQ->Head];
                    candQ->ThreadIds[candQ->Head] = 0;
                    candQ->Head = (candQ->Head + 1u) & QueueMask;
                    candQ->Count--;
                    if (threadId >= 1u && threadId <= (uint)QueueCapacity)
                    {
                        candQ->QueuedBitmap[(int)((threadId - 1u) >> 6)] &= ~(1UL << ((int)(threadId - 1u) & 63));
                    }
                    remainingOnLocalCore = 0;
                    IrqSpinLock.Release(&candQ->Lock, cTok);
                    return true;
                }
                IrqSpinLock.Release(&candQ->Lock, cTok);
            }

            return false;
        }

        /// <summary>Reads the queued runnable thread count on <paramref name="cpuId"/> lock-free using an acquire load.</summary>
        /// <param name="cpuId">Zero-based logical processor index.</param>
        /// <returns>Approximate queued thread count on <paramref name="cpuId"/>.</returns>
        internal static uint PeekRunnableCount(uint cpuId)
        {
            if (cpuId >= MaxCpus)
            {
                return 0;
            }
            CoreRunQueue* q = GetQueuePtr(cpuId);
            return KernelPlatform.AtomicLoadAcquireU32(&q->Count);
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
            CoreRunQueue* q = GetQueuePtr(cpuId);
            SpinLockToken tok = IrqSpinLock.Acquire(&q->Lock, LockRank.Scheduler);
            uint count = q->Count;
            IrqSpinLock.Release(&q->Lock, tok);
            return count;
        }

        /// <summary>Removes <paramref name="threadId"/> from every per-CPU runqueue in-place while preserving FIFO ordering and skipping non-member queues in O(1).</summary>
        /// <param name="threadId">One-based thread identifier to purge.</param>
        internal static void RemoveThreadEverywhere(uint threadId)
        {
            if (threadId == 0 || threadId > (uint)QueueCapacity)
            {
                return;
            }
            int wordIdx = (int)((threadId - 1u) >> 6);
            ulong bit = 1UL << ((int)(threadId - 1u) & 63);
            uint scanLimit = _activeCpuCount > MaxCpus ? (uint)MaxCpus : _activeCpuCount;
            for (uint c = 0; c < scanLimit; c++)
            {
                CoreRunQueue* q = GetQueuePtr(c);
                SpinLockToken tok = IrqSpinLock.Acquire(&q->Lock, LockRank.Scheduler);
                if (q->Count > 0 && (q->QueuedBitmap[wordIdx] & bit) != 0UL)
                {
                    uint kept = 0;
                    uint head = q->Head;
                    uint count = q->Count;
                    for (uint i = 0; i < count; i++)
                    {
                        uint readIdx = (head + i) & QueueMask;
                        uint id = q->ThreadIds[readIdx];
                        q->ThreadIds[readIdx] = 0;
                        if (id != threadId && id != 0)
                        {
                            q->ThreadIds[(head + kept) & QueueMask] = id;
                            kept++;
                        }
                    }
                    q->Tail = (head + kept) & QueueMask;
                    q->Count = kept;
                    q->QueuedBitmap[wordIdx] &= ~bit;
                }
                IrqSpinLock.Release(&q->Lock, tok);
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
