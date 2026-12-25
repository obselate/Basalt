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

        /// <summary>Count of consecutive front-enqueued wakeups bypassing older tail-queued threads on this core.</summary>
        internal uint ConsecutiveFrontEnqueues;

        /// <summary>Non-zero while a sleep-credit-boosted woken thread sits at the head of this core's runqueue.</summary>
        internal uint BoostWakePending;

        /// <summary>One-based thread identifier of the caller that recorded a same-core direct handoff hint via Call 5, or 0.</summary>
        internal uint PendingHandoffSourceThreadId;

        /// <summary>One-based thread identifier of the single blocked peer woken by Call 5 for same-core direct handoff, or 0.</summary>
        internal uint PendingHandoffTargetThreadId;

        /// <summary>Expected thread object generation of <see cref="PendingHandoffTargetThreadId"/>.</summary>
        internal uint PendingHandoffTargetGen;

        /// <summary>Cache-line padding ensuring adjacent per-core queues never share a 64-byte line.</summary>
        internal fixed uint CacheLinePad[6];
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

        /// <summary>Non-zero while this queued node carries a sleep-credit-boosted front wakeup.</summary>
        internal uint BoostedWake;
    }

    /// <summary>Implements dual-target O(1) intrusive per-CPU FIFO runqueues across up to 1,024 CPUs, work stealing, and tickless deadline math.</summary>
    internal static unsafe class TicklessPolicy
    {
        /// <summary>Maximum number of per-CPU runqueues supported.</summary>
        internal const int MaxCpus = CpuMask.MaxCpus;

        /// <summary>Sentinel TSC deadline value indicating no pending wait or slice timer.</summary>
        internal const ulong NoDeadline = 0xFFFF_FFFF_FFFF_FFFFUL;

        /// <summary>Maximum accumulated sleep credit units permitted per thread.</summary>
        internal const uint MaxSleepCredit = 4u;

        /// <summary>Initial sleep credit units granted to every newly created thread.</summary>
        internal const uint InitialSleepCredit = 2u;

        /// <summary>Maximum consecutive front-enqueued wakeups permitted before forcing a tail enqueue to prevent starvation.</summary>
        internal const uint MaxConsecutiveFrontEnqueues = 8u;

        /// <summary>Maximum chained same-core direct thread handoffs permitted within one donated slice before returning to the scheduler.</summary>
        internal const uint MaxDirectHandoffHops = 4u;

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
                q->ConsecutiveFrontEnqueues = 0u;
                q->PendingHandoffSourceThreadId = 0u;
                q->PendingHandoffTargetThreadId = 0u;
                q->PendingHandoffTargetGen = 0u;
                KernelPlatform.AtomicStoreReleaseU32(&q->BoostWakePending, 0u);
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
            node->BoostedWake = 0u;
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

        /// <summary>Enqueues <paramref name="threadId"/> at the head of <paramref name="cpuId"/>'s runqueue when within the bounded anti-starvation cap, or at the tail otherwise.</summary>
        /// <param name="cpuId">Destination logical processor index.</param>
        /// <param name="threadId">One-based runnable thread identifier.</param>
        /// <param name="setBoostWake">True to flag a pending boosted wakeup for immediate preemption of exhausted threads.</param>
        /// <returns>True if the thread was enqueued.</returns>
        internal static bool EnqueueFront(uint cpuId, uint threadId, bool setBoostWake)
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
            bool placedAtHead = q->Count == 0u || q->ConsecutiveFrontEnqueues < MaxConsecutiveFrontEnqueues;
            if (placedAtHead)
            {
                node->PrevThreadId = 0u;
                node->NextThreadId = q->HeadThreadId;
                if (q->HeadThreadId != 0u)
                {
                    GetNodePtr(q->HeadThreadId)->PrevThreadId = threadId;
                }
                else
                {
                    q->TailThreadId = threadId;
                }
                q->HeadThreadId = threadId;
                if (q->Count > 0u)
                {
                    q->ConsecutiveFrontEnqueues++;
                }
            }
            else
            {
                q->ConsecutiveFrontEnqueues = 0u;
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
            }
            node->BoostedWake = (setBoostWake && placedAtHead) ? 1u : 0u;
            q->Count++;
            uint headBoost = (q->HeadThreadId != 0u && GetNodePtr(q->HeadThreadId)->BoostedWake != 0u) ? 1u : 0u;
            KernelPlatform.AtomicStoreReleaseU32(&q->BoostWakePending, headBoost);
            IrqSpinLock.Release(&q->Lock, tok);
            return true;
        }

        /// <summary>Reports lock-free whether <paramref name="cpuId"/> has a sleep-credit-boosted woken thread awaiting immediate dispatch.</summary>
        /// <param name="cpuId">Zero-based logical processor index.</param>
        /// <returns>True when a boosted wakeup is queued on <paramref name="cpuId"/>.</returns>
        internal static bool HasBoostWakePending(uint cpuId)
        {
            EnsureInitialized();
            if (_queuesPhys == 0UL || cpuId >= (uint)MaxCpus)
            {
                return false;
            }
            CoreRunQueue* q = GetQueuePtr(cpuId);
            return KernelPlatform.AtomicLoadAcquireU32(&q->BoostWakePending) != 0u;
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
            uint wasBoosted = node->BoostedWake;
            if (q->Count == 0u || wasBoosted == 0u)
            {
                q->ConsecutiveFrontEnqueues = 0u;
            }
            node->BoostedWake = 0u;
            uint headBoost = (next != 0u && GetNodePtr(next)->BoostedWake != 0u) ? 1u : 0u;
            KernelPlatform.AtomicStoreReleaseU32(&q->BoostWakePending, headBoost);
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

        /// <summary>Removes <paramref name="node"/> from locked queue <paramref name="q"/> in O(1), optionally refunding one consecutive front-enqueue slot when a boosted wakeup is claimed via direct handoff.</summary>
        /// <param name="q">Locked per-CPU runqueue header.</param>
        /// <param name="node">Intrusive runqueue node owned by <paramref name="q"/>.</param>
        /// <param name="refundFrontCredit">True when a direct slice-donation handoff claims a boosted node without bypassing queued work.</param>
        private static void UnlinkNodeLocked(CoreRunQueue* q, RunQueueNode* node, bool refundFrontCredit)
        {
            uint prev = node->PrevThreadId;
            uint next = node->NextThreadId;
            uint wasBoosted = node->BoostedWake;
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
            if (q->Count == 0u)
            {
                q->ConsecutiveFrontEnqueues = 0u;
            }
            else if (refundFrontCredit && wasBoosted != 0u && q->ConsecutiveFrontEnqueues > 0u)
            {
                q->ConsecutiveFrontEnqueues--;
            }
            node->BoostedWake = 0u;
            uint headBoost = (q->HeadThreadId != 0u && GetNodePtr(q->HeadThreadId)->BoostedWake != 0u) ? 1u : 0u;
            KernelPlatform.AtomicStoreReleaseU32(&q->BoostWakePending, headBoost);
            node->PrevThreadId = 0u;
            node->NextThreadId = 0u;
            KernelPlatform.AtomicStoreReleaseU32(&node->QueuedCpuPlusOne, 0u);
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
                    UnlinkNodeLocked(q, node, refundFrontCredit: false);
                    IrqSpinLock.Release(&q->Lock, tok);
                    return;
                }
                IrqSpinLock.Release(&q->Lock, tok);
            }
        }

        /// <summary>Computes the next one-shot TSC timer deadline enforcing tickless disarm when &lt;= 1 thread is runnable.</summary>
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

        /// <summary>Charges one completed Ring-3 CPU execution burst against a thread's sleep credit and partial sleep accumulator.</summary>
        /// <param name="elapsedCycles">Observed architectural cycle delta executed by the thread.</param>
        /// <param name="quantumTicks">Contended scheduler slice duration in architectural cycles.</param>
        /// <param name="sleepCredit">Thread sleep credit counter decremented once per full consumed quantum.</param>
        /// <param name="consumedSliceCycles">Sub-quantum cycle accumulator carried across short bursts.</param>
        /// <param name="accumulatedSleepCycles">Partial sleep cycle accumulator drained at the 4-to-1 ratio when burning CPU at zero credit.</param>
        internal static void AccountCpuBurst(
            ulong elapsedCycles,
            ulong quantumTicks,
            ref uint sleepCredit,
            ref ulong consumedSliceCycles,
            ref ulong accumulatedSleepCycles)
        {
            if (quantumTicks == 0UL)
            {
                return;
            }
            ulong maxCarry = quantumTicks * ((ulong)MaxSleepCredit + 1UL);
            ulong clampedElapsed = elapsedCycles > maxCarry ? maxCarry : elapsedCycles;
            if (sleepCredit > 0u)
            {
                ulong total = consumedSliceCycles + clampedElapsed;
                if (total < consumedSliceCycles || total > maxCarry)
                {
                    total = maxCarry;
                }
                while (total >= quantumTicks && sleepCredit > 0u)
                {
                    total -= quantumTicks;
                    sleepCredit--;
                }
                if (sleepCredit > 0u)
                {
                    consumedSliceCycles = total;
                    return;
                }
                consumedSliceCycles = 0UL;
                clampedElapsed = total;
            }
            else
            {
                consumedSliceCycles = 0UL;
            }

            if (accumulatedSleepCycles > 0UL && clampedElapsed > 0UL)
            {
                const ulong MaxU64 = 0xFFFF_FFFF_FFFF_FFFFUL;
                ulong sleepPenalty = clampedElapsed > (MaxU64 / 4UL) ? MaxU64 : (clampedElapsed * 4UL);
                accumulatedSleepCycles = accumulatedSleepCycles > sleepPenalty
                    ? (accumulatedSleepCycles - sleepPenalty)
                    : 0UL;
            }
        }

        /// <summary>Replenishes thread sleep credit on wait completion using a 4-to-1 sleep-to-burn ratio that rejects micro-sleep and colluding ping-pong gaming.</summary>
        /// <param name="sleptCycles">Observed architectural cycles spent blocked in WaitSetWait.</param>
        /// <param name="quantumTicks">Contended scheduler slice duration in architectural cycles.</param>
        /// <param name="externalWake">True for external channel, IRQ, or thread-exit wakeups, false for self-timed timeouts.</param>
        /// <param name="sleepCredit">Thread sleep credit counter updated up to <see cref="MaxSleepCredit"/>.</param>
        /// <param name="accumulatedSleepCycles">Accumulated qualifying blocked cycles toward the next credit unit.</param>
        /// <returns>True when the woken thread retains positive sleep credit and qualifies for front-queue boost.</returns>
        internal static bool AccountWakeupSleep(
            ulong sleptCycles,
            ulong quantumTicks,
            bool externalWake,
            ref uint sleepCredit,
            ref ulong accumulatedSleepCycles)
        {
            if (quantumTicks == 0UL)
            {
                return sleepCredit > 0u;
            }
            ulong minQualifyingSleep = externalWake
                ? (quantumTicks >= 1024UL ? (quantumTicks >> 10) : 1UL)
                : quantumTicks;
            if (sleptCycles >= minQualifyingSleep && sleepCredit < MaxSleepCredit)
            {
                ulong maxSleepCap = quantumTicks * 16UL;
                ulong clampedSleep = sleptCycles > maxSleepCap ? maxSleepCap : sleptCycles;
                ulong total = accumulatedSleepCycles + clampedSleep;
                if (total < accumulatedSleepCycles || total > maxSleepCap)
                {
                    total = maxSleepCap;
                }
                ulong refillCost = quantumTicks * 4UL;
                while (total >= refillCost && sleepCredit < MaxSleepCredit)
                {
                    total -= refillCost;
                    sleepCredit++;
                }
                accumulatedSleepCycles = sleepCredit >= MaxSleepCredit ? 0UL : total;
            }
            else if (sleepCredit >= MaxSleepCredit)
            {
                sleepCredit = MaxSleepCredit;
                accumulatedSleepCycles = 0UL;
            }
            return sleepCredit > 0u;
        }

        /// <summary>Determines whether a currently running thread has exhausted its sleep credit including its live in-flight Ring-3 burst.</summary>
        /// <param name="savedSleepCredit">Sleep credit stored before the current dispatch.</param>
        /// <param name="consumedSliceCycles">Previously accumulated sub-quantum CPU cycles.</param>
        /// <param name="lastDispatchTsc">Cycle counter captured when the thread entered Ring 3.</param>
        /// <param name="nowTsc">Current monotonic cycle counter reading.</param>
        /// <param name="quantumTicks">Contended scheduler slice duration in architectural cycles.</param>
        /// <returns>True when saved plus live cycles have exhausted all sleep credit.</returns>
        internal static bool IsEffectiveSleepCreditExhausted(
            uint savedSleepCredit,
            ulong consumedSliceCycles,
            ulong lastDispatchTsc,
            ulong nowTsc,
            ulong quantumTicks)
        {
            if (savedSleepCredit == 0u)
            {
                return true;
            }
            if (quantumTicks == 0UL || lastDispatchTsc == 0UL || nowTsc <= lastDispatchTsc)
            {
                return false;
            }
            ulong threshold = (ulong)savedSleepCredit * quantumTicks;
            ulong liveDelta = nowTsc - lastDispatchTsc;
            if (liveDelta >= threshold)
            {
                return true;
            }
            ulong combined = liveDelta + consumedSliceCycles;
            return combined < liveDelta || combined >= threshold;
        }

        /// <summary>Records a single-waiter direct handoff candidate on <paramref name="cpuId"/> after Call 5 wakes a blocked peer.</summary>
        /// <param name="cpuId">Executing logical processor index.</param>
        /// <param name="sourceThreadId">One-based thread identifier of the signaling caller.</param>
        /// <param name="targetThreadId">One-based thread identifier of the woken peer.</param>
        /// <param name="targetGen">Object generation of <paramref name="targetThreadId"/> captured at wakeup.</param>
        internal static void SetDirectHandoffHint(uint cpuId, uint sourceThreadId, uint targetThreadId, uint targetGen)
        {
            EnsureInitialized();
            if (_queuesPhys == 0UL || cpuId >= (uint)MaxCpus || sourceThreadId == 0u || targetThreadId == 0u || targetGen == 0u)
            {
                return;
            }
            CoreRunQueue* q = GetQueuePtr(cpuId);
            q->PendingHandoffSourceThreadId = sourceThreadId;
            q->PendingHandoffTargetThreadId = targetThreadId;
            q->PendingHandoffTargetGen = targetGen;
        }

        /// <summary>Clears any pending direct handoff hint recorded on <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Executing logical processor index.</param>
        internal static void ClearDirectHandoffHint(uint cpuId)
        {
            EnsureInitialized();
            if (_queuesPhys == 0UL || cpuId >= (uint)MaxCpus)
            {
                return;
            }
            CoreRunQueue* q = GetQueuePtr(cpuId);
            q->PendingHandoffSourceThreadId = 0u;
            q->PendingHandoffTargetThreadId = 0u;
            q->PendingHandoffTargetGen = 0u;
        }

        /// <summary>Consumes and clears a pending direct handoff hint on <paramref name="cpuId"/> if it belongs to <paramref name="sourceThreadId"/>.</summary>
        /// <param name="cpuId">Executing logical processor index.</param>
        /// <param name="sourceThreadId">One-based thread identifier that just blocked in WaitSetWait.</param>
        /// <param name="targetThreadId">Receives the candidate peer thread identifier on success.</param>
        /// <param name="targetGen">Receives the expected object generation of <paramref name="targetThreadId"/>.</param>
        /// <returns>True when a valid handoff candidate was recorded by <paramref name="sourceThreadId"/>.</returns>
        internal static bool TryConsumeDirectHandoffHint(uint cpuId, uint sourceThreadId, out uint targetThreadId, out uint targetGen)
        {
            targetThreadId = 0u;
            targetGen = 0u;
            EnsureInitialized();
            if (_queuesPhys == 0UL || cpuId >= (uint)MaxCpus || sourceThreadId == 0u)
            {
                return false;
            }
            CoreRunQueue* q = GetQueuePtr(cpuId);
            uint src = q->PendingHandoffSourceThreadId;
            uint tgt = q->PendingHandoffTargetThreadId;
            uint gen = q->PendingHandoffTargetGen;
            q->PendingHandoffSourceThreadId = 0u;
            q->PendingHandoffTargetThreadId = 0u;
            q->PendingHandoffTargetGen = 0u;
            if (src != sourceThreadId || tgt == 0u || gen == 0u)
            {
                return false;
            }
            targetThreadId = tgt;
            targetGen = gen;
            return true;
        }

        /// <summary>Evaluates whether a direct handoff chain may continue under the 4-hop cap and remaining donated slice deadline.</summary>
        /// <param name="hopsCompleted">Number of chained handoffs already completed in the current slice.</param>
        /// <param name="nowTsc">Current monotonic cycle counter reading.</param>
        /// <param name="chainDeadlineTsc">Fixed slice expiration deadline captured when the root thread began running.</param>
        /// <param name="quantumTscTicks">Contended scheduler slice duration in architectural cycles.</param>
        /// <returns>True when another bounded direct handoff is permitted.</returns>
        internal static bool CanContinueDirectHandoff(uint hopsCompleted, ulong nowTsc, ulong chainDeadlineTsc, ulong quantumTscTicks)
        {
            if (hopsCompleted >= MaxDirectHandoffHops)
            {
                return false;
            }
            if (chainDeadlineTsc <= nowTsc)
            {
                return false;
            }
            ulong minRemaining = quantumTscTicks >= 16UL ? (quantumTscTicks >> 4) : 1UL;
            return (chainDeadlineTsc - nowTsc) >= minRemaining;
        }

        /// <summary>Atomically claims <paramref name="targetThreadId"/> for same-core direct slice-donation handoff without starving older or boosted waiters.</summary>
        /// <param name="localCpuId">Executing logical processor index.</param>
        /// <param name="targetThreadId">One-based woken peer thread identifier to claim.</param>
        /// <param name="donorHasCredit">True when the blocking donor retains positive sleep credit and may donate its remaining slice to a non-boosted peer.</param>
        /// <returns>True when <paramref name="targetThreadId"/> was claimed cleanly.</returns>
        internal static bool TryClaimDirectHandoff(uint localCpuId, uint targetThreadId, bool donorHasCredit = false)
        {
            EnsureInitialized();
            if (_queuesPhys == 0UL || localCpuId >= (uint)MaxCpus || targetThreadId == 0u || targetThreadId > (uint)QueueCapacity)
            {
                return false;
            }

            RunQueueNode* node = GetNodePtr(targetThreadId);
            CoreRunQueue* localQ = GetQueuePtr(localCpuId);
            SpinLockToken localTok = IrqSpinLock.Acquire(&localQ->Lock, LockRank.Scheduler);
            if (KernelPlatform.AtomicLoadAcquireU32(&node->QueuedCpuPlusOne) == (localCpuId + 1u))
            {
                bool atHead = localQ->HeadThreadId == targetThreadId;
                bool canClaimLocal = (atHead && (localQ->Count == 1u || node->BoostedWake != 0u)) ||
                                     (donorHasCredit && (atHead || localQ->BoostWakePending == 0u));
                if (canClaimLocal)
                {
                    UnlinkNodeLocked(localQ, node, refundFrontCredit: true);
                    IrqSpinLock.Release(&localQ->Lock, localTok);
                    return true;
                }
                IrqSpinLock.Release(&localQ->Lock, localTok);
                return false;
            }
            bool localEmpty = localQ->Count == 0u;
            bool localHasOtherBoost = localQ->BoostWakePending != 0u;
            IrqSpinLock.Release(&localQ->Lock, localTok);
            if (localHasOtherBoost)
            {
                return false;
            }

            uint qPlusOne = KernelPlatform.AtomicLoadAcquireU32(&node->QueuedCpuPlusOne);
            if (qPlusOne == 0u)
            {
                return false;
            }
            uint remoteCpu = qPlusOne - 1u;
            if (remoteCpu == localCpuId || remoteCpu >= (uint)MaxCpus)
            {
                return false;
            }
            CoreRunQueue* remoteQ = GetQueuePtr(remoteCpu);
            SpinLockToken remoteTok = IrqSpinLock.Acquire(&remoteQ->Lock, LockRank.Scheduler);
            if (KernelPlatform.AtomicLoadAcquireU32(&node->QueuedCpuPlusOne) == qPlusOne)
            {
                bool atRemoteHead = remoteQ->HeadThreadId == targetThreadId;
                bool canClaimRemote = (atRemoteHead && ((localEmpty && remoteQ->Count == 1u) || node->BoostedWake != 0u)) ||
                                      donorHasCredit;
                if (canClaimRemote)
                {
                    UnlinkNodeLocked(remoteQ, node, refundFrontCredit: true);
                    IrqSpinLock.Release(&remoteQ->Lock, remoteTok);
                    return true;
                }
            }
            IrqSpinLock.Release(&remoteQ->Lock, remoteTok);
            return false;
        }

        /// <summary>Raw <c>ThreadState.Free</c> numeric value mirrored for dual-target lifecycle guards.</summary>
        internal const uint ThreadStateFree = 0u;

        /// <summary>Raw <c>ThreadState.Ready</c> numeric value mirrored for dual-target lifecycle guards.</summary>
        internal const uint ThreadStateReady = 1u;

        /// <summary>Raw <c>ThreadState.Running</c> numeric value mirrored for dual-target lifecycle guards.</summary>
        internal const uint ThreadStateRunning = 2u;

        /// <summary>Raw <c>ThreadState.Frozen</c> numeric value mirrored for dual-target lifecycle guards.</summary>
        internal const uint ThreadStateFrozen = 3u;

        /// <summary>Raw <c>ThreadRunOutcome.Yielded</c> numeric value mirrored for dual-target lifecycle guards.</summary>
        internal const int RunOutcomeYielded = 0;

        /// <summary>Raw <c>ThreadRunOutcome.KilledOnFault</c> numeric value mirrored for dual-target lifecycle guards.</summary>
        internal const int RunOutcomeKilledOnFault = 1;

        /// <summary>Raw <c>ThreadRunOutcome.FrozenOnFault</c> numeric value mirrored for dual-target lifecycle guards.</summary>
        internal const int RunOutcomeFrozenOnFault = 2;

        /// <summary>Raw <c>ThreadRunOutcome.Preempted</c> numeric value mirrored for dual-target lifecycle guards.</summary>
        internal const int RunOutcomePreempted = 3;

        /// <summary>Reports whether <c>FinalizeExitedThread</c> may tear down a thread slot that just unwound from <c>Call 8 (ThreadExitMagic)</c>.</summary>
        /// <param name="currentState">Current <c>ThreadState</c> value observed under TaskLock.</param>
        /// <param name="currentGeneration">Current <c>ThreadControlBlock.ObjectGeneration</c> observed under TaskLock.</param>
        /// <param name="expectedGeneration">Non-zero object generation captured when the thread actually ran.</param>
        /// <param name="ownerTaskAlive">True when the owning task is still in Ready or Running state.</param>
        /// <returns>True only when <paramref name="expectedGeneration"/> is non-zero, matches <paramref name="currentGeneration"/>, the thread is still in Running state awaiting exit transition, and its owning task is alive.</returns>
        internal static bool ShouldFinalizeExitedThread(
            uint currentState,
            uint currentGeneration,
            uint expectedGeneration,
            bool ownerTaskAlive)
        {
            return expectedGeneration != 0u &&
                   currentGeneration == expectedGeneration &&
                   currentState == ThreadStateRunning &&
                   ownerTaskAlive;
        }

        /// <summary>Reports whether a yielded or preempted thread slot may be re-enqueued after returning from <c>RunThread</c>.</summary>
        /// <param name="runOutcome">Completed <c>ThreadRunOutcome</c> numeric value.</param>
        /// <param name="currentState">Current <c>ThreadState</c> value observed under TaskLock.</param>
        /// <param name="currentGeneration">Current <c>ThreadControlBlock.ObjectGeneration</c> observed under TaskLock.</param>
        /// <param name="executedGeneration">Non-zero object generation captured before dispatching the thread.</param>
        /// <param name="ownerTaskAlive">True when the owning task is still in Ready or Running state.</param>
        /// <returns>True only when the outcome is Yielded or Preempted, the generation still matches, the thread is Ready, and its task is alive.</returns>
        internal static bool ShouldRequeueAfterDispatch(
            int runOutcome,
            uint currentState,
            uint currentGeneration,
            uint executedGeneration,
            bool ownerTaskAlive)
        {
            return (runOutcome == RunOutcomeYielded || runOutcome == RunOutcomePreempted) &&
                   executedGeneration != 0u &&
                   currentGeneration == executedGeneration &&
                   currentState == ThreadStateReady &&
                   ownerTaskAlive;
        }

        /// <summary>Reports whether <c>RunThread</c> may still access the thread and task pointers after <c>DispatchThread</c> returns.</summary>
        /// <param name="currentThreadPtr">Executing core's <c>CpuLocalData.CurrentThread</c> value.</param>
        /// <param name="currentTaskPtr">Executing core's <c>CpuLocalData.CurrentTask</c> value.</param>
        /// <returns>True when the CPU is still attached to the task and thread, or false when <c>HandleRing3Exception</c> already detached and tore down or froze the task.</returns>
        internal static bool ShouldTouchThreadAfterDispatch(ulong currentThreadPtr, ulong currentTaskPtr)
        {
            return currentThreadPtr != 0UL && currentTaskPtr != 0UL;
        }

        /// <summary>Reports whether <c>RunThread</c> should record CPU burst accounting and transition an idle task from Running back to Ready.</summary>
        /// <param name="runOutcome">Completed <c>ThreadRunOutcome</c> numeric value.</param>
        /// <returns>True for normal outcomes, or false for fault kill or freeze unwinds.</returns>
        internal static bool ShouldAccountBurstAfterDispatch(int runOutcome)
        {
            return runOutcome != RunOutcomeKilledOnFault && runOutcome != RunOutcomeFrozenOnFault;
        }
    }
}
