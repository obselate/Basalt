using System.Runtime.InteropServices;
using Basalt.Kernel.Arch;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sync;

namespace Basalt.Kernel.Sched
{
    /// <summary>Cache-line-aligned 64-byte intrusive per-CPU runqueue header protected by a dedicated per-core ticket spinlock.</summary>
    [StructLayout(LayoutKind.Sequential, Size = 64)]
    internal unsafe struct CoreRunQueue
    {
        /// <summary>Rank-2 IRQ-safe ticket spinlock protecting this logical processor's intrusive runqueue.</summary>
        internal TicketSpinLock Lock;

        /// <summary>One-based thread identifier at the FIFO head, or 0 when empty.</summary>
        internal uint HeadThreadId;

        /// <summary>One-based thread identifier at the FIFO tail, or 0 when empty.</summary>
        internal uint TailThreadId;

        /// <summary>Current count of queued runnable threads on this processor.</summary>
        internal uint Count;

        /// <summary>Cache-line padding ensuring adjacent per-core queues never share a 64-byte line.</summary>
        internal fixed uint CacheLinePad[11];
    }

    /// <summary>16-byte per-thread intrusive doubly-linked runqueue node enabling O(1) enqueue, pop, and cross-core removal.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct RunQueueNode
    {
        /// <summary>One-based thread identifier of the next queued thread, or 0 at tail.</summary>
        internal uint NextThreadId;

        /// <summary>One-based thread identifier of the previous queued thread, or 0 at head.</summary>
        internal uint PrevThreadId;

        /// <summary>Zero when not queued, or (cpuId + 1) identifying the owning per-CPU runqueue.</summary>
        internal uint QueuedCpuPlusOne;

        /// <summary>Explicit alignment padding.</summary>
        internal uint Pad;
    }

    /// <summary>Implements dual-target O(1) intrusive per-CPU FIFO runqueues across up to 1,024 CPUs, work stealing, and SCHED-01 tickless deadline math.</summary>
    internal static unsafe class TicklessPolicy
    {
        /// <summary>Maximum number of per-CPU runqueues supported.</summary>
        internal const int MaxCpus = CpuMask.MaxCpus;

        /// <summary>Sentinel TSC deadline value indicating no pending wait or slice timer.</summary>
        internal const ulong NoDeadline = 0xFFFF_FFFF_FFFF_FFFFUL;

        /// <summary>Dynamic per-epoch thread node capacity supported by the intrusive runqueues.</summary>
        internal static int QueueCapacity;

        /// <summary>Physical base address of the permanently carved <see cref="CoreRunQueue"/> array.</summary>
        private static ulong _queuesPhys;

        /// <summary>Physical base address of the permanently carved <see cref="RunQueueNode"/> array (indexed 1..QueueCapacity).</summary>
        private static ulong _nodesPhys;

        /// <summary>PhysicalAllocator initialization epoch for which <see cref="_queuesPhys"/> and <see cref="_nodesPhys"/> were carved.</summary>
        private static ulong _allocatedEpoch;

        /// <summary>Upper bound of active logical CPU queues configured by the scheduler.</summary>
        internal static uint ActiveCpuCount = 64u;

        /// <summary>Ensures the boot-proportional runqueue headers and intrusive thread nodes are carved for the current <see cref="PhysicalAllocator.InitEpoch"/>.</summary>
        internal static void EnsureInitialized()
        {
            ulong epoch = PhysicalAllocator.InitEpoch;
            if (_allocatedEpoch == epoch && _queuesPhys != 0UL && _nodesPhys != 0UL)
            {
                return;
            }
            if (epoch == 0UL || PhysicalAllocator.FreeBitmapPhys == 0UL)
            {
                return;
            }

            ulong desiredThreads = (ulong)(uint)PhysicalAllocator.ComputeScaledThreadCapacity();

            ulong queuesBytes = (ulong)MaxCpus * (ulong)sizeof(CoreRunQueue);
            ulong nodesBytes = (desiredThreads + 1UL) * (ulong)sizeof(RunQueueNode);

            ulong qPhys = PhysicalAllocator.CarvePermanentArenaBytes(queuesBytes);
            ulong nPhys = PhysicalAllocator.CarvePermanentArenaBytes(nodesBytes);
            if (qPhys == 0UL || nPhys == 0UL)
            {
                KernelPlatform.Panic("TicklessPolicy arena carve failed");
                return;
            }

            _queuesPhys = qPhys;
            _nodesPhys = nPhys;
            QueueCapacity = (int)desiredThreads;
            _allocatedEpoch = epoch;
        }

        /// <summary>Configures the active logical processor count bounding queue scans.</summary>
        /// <param name="onlineCpuCount">Number of online logical processors (clamped to 1..MaxCpus).</param>
        internal static void SetActiveCpuCount(uint onlineCpuCount)
        {
            if (onlineCpuCount == 0u)
            {
                ActiveCpuCount = 1u;
            }
            else if (onlineCpuCount > (uint)MaxCpus)
            {
                ActiveCpuCount = (uint)MaxCpus;
            }
            else
            {
                ActiveCpuCount = onlineCpuCount;
            }
        }

        /// <summary>Returns a 64-byte-aligned pointer to the <see cref="CoreRunQueue"/> belonging to <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <returns>Pointer to the per-CPU queue.</returns>
        private static CoreRunQueue* GetQueuePtr(uint cpuId)
        {
            return ((CoreRunQueue*)PhysicalAllocator.PhysToVirt(_queuesPhys)) + cpuId;
        }

        /// <summary>Returns a pointer to the intrusive <see cref="RunQueueNode"/> for one-based <paramref name="threadId"/>.</summary>
        /// <param name="threadId">One-based thread identifier.</param>
        /// <returns>Pointer to the thread's runqueue node.</returns>
        private static RunQueueNode* GetNodePtr(uint threadId)
        {
            return ((RunQueueNode*)PhysicalAllocator.PhysToVirt(_nodesPhys)) + threadId;
        }

        /// <summary>Clears every per-CPU runqueue and intrusive node to empty.</summary>
        internal static void Reset()
        {
            EnsureInitialized();
            ClearAllQueues();
        }

        /// <summary>Clears every per-CPU runqueue and intrusive node to empty acquiring one per-core lock at a time.</summary>
        internal static void ClearAllQueues()
        {
            EnsureInitialized();
            if (_queuesPhys == 0UL || _nodesPhys == 0UL)
            {
                return;
            }
            for (uint c = 0; c < (uint)MaxCpus; c++)
            {
                CoreRunQueue* q = GetQueuePtr(c);
                SpinLockToken tok = IrqSpinLock.Acquire(&q->Lock, LockRank.Scheduler);
                uint cur = q->HeadThreadId;
                while (cur != 0u && cur <= (uint)QueueCapacity)
                {
                    RunQueueNode* node = GetNodePtr(cur);
                    uint next = node->NextThreadId;
                    node->NextThreadId = 0u;
                    node->PrevThreadId = 0u;
                    KernelPlatform.AtomicStoreReleaseU32(&node->QueuedCpuPlusOne, 0u);
                    cur = next;
                }
                q->HeadThreadId = 0u;
                q->TailThreadId = 0u;
                q->Count = 0u;
                IrqSpinLock.Release(&q->Lock, tok);
            }
        }

        /// <summary>Enqueues <paramref name="threadId"/> at the tail of <paramref name="cpuId"/>'s runqueue in O(1) if not already queued on any core.</summary>
        /// <param name="cpuId">Destination logical processor index.</param>
        /// <param name="threadId">One-based runnable thread identifier.</param>
        /// <returns>True if the thread was enqueued.</returns>
        internal static bool Enqueue(uint cpuId, uint threadId)
        {
            EnsureInitialized();
            if (_queuesPhys == 0UL || cpuId >= (uint)MaxCpus || threadId == 0u || threadId > (uint)QueueCapacity)
            {
                return false;
            }
            RunQueueNode* node = GetNodePtr(threadId);
            CoreRunQueue* q = GetQueuePtr(cpuId);
            SpinLockToken tok = IrqSpinLock.Acquire(&q->Lock, LockRank.Scheduler);
            if (KernelPlatform.AtomicCompareExchangeU32(&node->QueuedCpuPlusOne, cpuId + 1u, 0u) != 0u)
            {
                IrqSpinLock.Release(&q->Lock, tok);
                return false;
            }
            node->NextThreadId = 0u;
            node->PrevThreadId = q->TailThreadId;
            if (q->TailThreadId != 0u)
            {
                GetNodePtr(q->TailThreadId)->NextThreadId = threadId;
            }
            else
            {
                q->HeadThreadId = threadId;
            }
            q->TailThreadId = threadId;
            q->Count++;
            IrqSpinLock.Release(&q->Lock, tok);
            return true;
        }

        /// <summary>Pops the head thread from a locked non-empty runqueue in O(1).</summary>
        /// <param name="q">Locked per-CPU runqueue header.</param>
        /// <returns>Popped one-based thread identifier, or 0 if empty.</returns>
        private static uint PopHeadLocked(CoreRunQueue* q)
        {
            uint threadId = q->HeadThreadId;
            if (threadId == 0u)
            {
                return 0u;
            }
            RunQueueNode* node = GetNodePtr(threadId);
            uint next = node->NextThreadId;
            q->HeadThreadId = next;
            if (next != 0u)
            {
                GetNodePtr(next)->PrevThreadId = 0u;
            }
            else
            {
                q->TailThreadId = 0u;
            }
            if (q->Count > 0u)
            {
                q->Count--;
            }
            node->NextThreadId = 0u;
            node->PrevThreadId = 0u;
            KernelPlatform.AtomicStoreReleaseU32(&node->QueuedCpuPlusOne, 0u);
            return threadId;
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
            EnsureInitialized();
            if (_queuesPhys == 0UL || localCpuId >= (uint)MaxCpus)
            {
                return false;
            }

            uint cpuLimit = onlineCpuCount > (uint)MaxCpus ? (uint)MaxCpus : onlineCpuCount;
            if (cpuLimit == 0u)
            {
                cpuLimit = 1u;
            }

            CoreRunQueue* localQ = GetQueuePtr(localCpuId);
            SpinLockToken localTok = IrqSpinLock.Acquire(&localQ->Lock, LockRank.Scheduler);
            if (localQ->Count > 0u)
            {
                threadId = PopHeadLocked(localQ);
                remainingOnLocalCore = localQ->Count;
                IrqSpinLock.Release(&localQ->Lock, localTok);
                return threadId != 0u;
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

            if (bestCount > 0u && victimCpu != localCpuId)
            {
                CoreRunQueue* victimQ = GetQueuePtr(victimCpu);
                SpinLockToken vTok = IrqSpinLock.Acquire(&victimQ->Lock, LockRank.Scheduler);
                if (victimQ->Count > 0u)
                {
                    threadId = PopHeadLocked(victimQ);
                    remainingOnLocalCore = 0u;
                    IrqSpinLock.Release(&victimQ->Lock, vTok);
                    return threadId != 0u;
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
                if (KernelPlatform.AtomicLoadAcquireU32(&candQ->Count) == 0u)
                {
                    continue;
                }
                SpinLockToken cTok = IrqSpinLock.Acquire(&candQ->Lock, LockRank.Scheduler);
                if (candQ->Count > 0u)
                {
                    threadId = PopHeadLocked(candQ);
                    remainingOnLocalCore = 0u;
                    IrqSpinLock.Release(&candQ->Lock, cTok);
                    return threadId != 0u;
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
            EnsureInitialized();
            if (_queuesPhys == 0UL || cpuId >= (uint)MaxCpus)
            {
                return 0u;
            }
            CoreRunQueue* q = GetQueuePtr(cpuId);
            return KernelPlatform.AtomicLoadAcquireU32(&q->Count);
        }

        /// <summary>Returns the current queued runnable thread count on <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor index.</param>
        /// <returns>Number of queued threads on <paramref name="cpuId"/>.</returns>
        internal static uint GetRunnableCount(uint cpuId)
        {
            EnsureInitialized();
            if (_queuesPhys == 0UL || cpuId >= (uint)MaxCpus)
            {
                return 0u;
            }
            CoreRunQueue* q = GetQueuePtr(cpuId);
            SpinLockToken tok = IrqSpinLock.Acquire(&q->Lock, LockRank.Scheduler);
            uint count = q->Count;
            IrqSpinLock.Release(&q->Lock, tok);
            return count;
        }

        /// <summary>Removes <paramref name="threadId"/> from its owning per-CPU runqueue in O(1) while preserving FIFO ordering.</summary>
        /// <param name="threadId">One-based thread identifier to purge.</param>
        internal static void RemoveThreadEverywhere(uint threadId)
        {
            EnsureInitialized();
            if (_queuesPhys == 0UL || threadId == 0u || threadId > (uint)QueueCapacity)
            {
                return;
            }
            RunQueueNode* node = GetNodePtr(threadId);
            while (true)
            {
                uint ownerPlusOne = KernelPlatform.AtomicLoadAcquireU32(&node->QueuedCpuPlusOne);
                if (ownerPlusOne == 0u || ownerPlusOne > (uint)MaxCpus)
                {
                    return;
                }
                uint cpuId = ownerPlusOne - 1u;
                CoreRunQueue* q = GetQueuePtr(cpuId);
                SpinLockToken tok = IrqSpinLock.Acquire(&q->Lock, LockRank.Scheduler);
                if (KernelPlatform.AtomicLoadAcquireU32(&node->QueuedCpuPlusOne) == ownerPlusOne)
                {
                    uint prev = node->PrevThreadId;
                    uint next = node->NextThreadId;
                    if (prev != 0u)
                    {
                        GetNodePtr(prev)->NextThreadId = next;
                    }
                    else
                    {
                        q->HeadThreadId = next;
                    }
                    if (next != 0u)
                    {
                        GetNodePtr(next)->PrevThreadId = prev;
                    }
                    else
                    {
                        q->TailThreadId = prev;
                    }
                    if (q->Count > 0u)
                    {
                        q->Count--;
                    }
                    node->PrevThreadId = 0u;
                    node->NextThreadId = 0u;
                    KernelPlatform.AtomicStoreReleaseU32(&node->QueuedCpuPlusOne, 0u);
                    IrqSpinLock.Release(&q->Lock, tok);
                    return;
                }
                IrqSpinLock.Release(&q->Lock, tok);
            }
        }

        /// <summary>Computes the next one-shot TSC timer deadline enforcing SCHED-01 tickless disarm when &lt;= 1 thread is runnable.</summary>
        /// <param name="totalRunnableOnCore">Total runnable threads on this core (running thread plus queued local contenders).</param>
        /// <param name="nowTsc">Current 64-bit TSC counter reading.</param>
        /// <param name="quantumTscTicks">Contended preemption slice in TSC ticks.</param>
        /// <param name="earliestSleepDeadlineTsc">Earliest waiting thread deadline in TSC ticks, or <see cref="NoDeadline"/> when none.</param>
        /// <param name="armDeadlineTsc">Receives the target absolute TSC deadline when returning true, or 0 when disarmed.</param>
        /// <returns>True when the one-shot Local APIC timer must be armed, or false when the timer must be disarmed.</returns>
        internal static bool ComputeNextTimerDeadline(
            uint totalRunnableOnCore,
            ulong nowTsc,
            ulong quantumTscTicks,
            ulong earliestSleepDeadlineTsc,
            out ulong armDeadlineTsc)
        {
            ulong sliceDeadline = NoDeadline;
            if (totalRunnableOnCore > 1u && quantumTscTicks > 0)
            {
                sliceDeadline = nowTsc + quantumTscTicks;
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
