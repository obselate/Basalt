using Basalt.Kernel.Arch;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Sched
{
    /// <summary>Coordinates multicore preemptive scheduling, tickless one-shot timers, and AP worker loops.</summary>
    internal static unsafe class Scheduler
    {
        /// <summary>Multi-word bitmask of logical CPUs currently executing a Ring-3 thread dispatched by the scheduler.</summary>
        internal static CpuMask ActiveRunningCpuMask;

        /// <summary>Contended quantum slice length in cycle ticks (4 ms).</summary>
        internal static ulong QuantumTscTicks;

        /// <summary>Cumulative count of timer interrupts observed across all online cores.</summary>
        internal static uint TotalTimerIrqs;

        /// <summary>Cumulative count of Ring-3 hardware timer preemptions observed across all online cores.</summary>
        internal static uint TotalTimerPreemptions;

        /// <summary>Cumulative count of bounded same-core direct thread handoffs executed across all online cores.</summary>
        internal static uint TotalDirectHandoffs;

        /// <summary>Resets all per-CPU runqueues, timers, and calibrated slice durations after SMP bring-up.</summary>
        internal static void Initialize()
        {
            TicklessPolicy.Reset();
            TicklessPolicy.SetActiveCpuCount(ArchHal.OnlineCpuCount);
            fixed (uint* t = &TotalTimerIrqs)
            fixed (uint* p = &TotalTimerPreemptions)
            fixed (uint* h = &TotalDirectHandoffs)
            fixed (CpuMask* m = &ActiveRunningCpuMask)
            {
                CpuNative.VolatileWriteU32(t, 0u);
                CpuNative.VolatileWriteU32(p, 0u);
                CpuNative.VolatileWriteU32(h, 0u);
                CpuMask.Clear(m, CpuMask.WordCount);
            }

            ulong hz = ArchHal.CycleFrequencyHz;
            QuantumTscTicks = hz / 250UL;
            if (QuantumTscTicks < 10_000UL)
            {
                QuantumTscTicks = 10_000UL;
            }
            ArchHal.ConfigureCurrentCoreAutonomousIdle();
        }

        /// <summary>Records one timer interrupt on the executing processor.</summary>
        /// <param name="fromRing3">True when the timer interrupt preempted a Ring-3 thread.</param>
        internal static void OnTimerInterrupt(bool fromRing3)
        {
            if (CpuLocal.IsInitialized)
            {
                CpuLocal.Current()->TimerIrqCount++;
            }
            fixed (uint* t = &TotalTimerIrqs)
            {
                CpuNative.AtomicFetchAddU32(t, 1u);
            }
            if (fromRing3)
            {
                fixed (uint* p = &TotalTimerPreemptions)
                {
                    CpuNative.AtomicFetchAddU32(p, 1u);
                }
            }
        }

        /// <summary>Reports whether <paramref name="cpuId"/> is currently executing a Ring-3 thread whose effective sleep credit is exhausted.</summary>
        /// <param name="cpuId">Zero-based logical processor index.</param>
        /// <param name="nowTsc">Current monotonic cycle counter reading.</param>
        /// <returns>True when the executing thread has zero effective sleep credit.</returns>
        private static bool IsCoreRunningExhaustedThread(uint cpuId, ulong nowTsc)
        {
            CpuLocalData* slot = CpuLocal.GetCpuSlot(cpuId);
            if (slot == null)
            {
                return false;
            }
            ulong curPtr = KernelPlatform.AtomicLoadAcquireU64(&slot->CurrentThread);
            if (curPtr == 0UL)
            {
                return false;
            }
            ThreadControlBlock* cur = (ThreadControlBlock*)curPtr;
            return TicklessPolicy.IsEffectiveSleepCreditExhausted(
                cur->SleepCredit,
                cur->ConsumedSliceCycles,
                cur->LastDispatchTsc,
                nowTsc,
                QuantumTscTicks);
        }

        /// <summary>Evaluates a reschedule IPI arriving while Ring 3 executes, preempting on root command, task stop/freeze, or boosted wakeup over an exhausted thread, or arming a contended quantum slice.</summary>
        /// <returns>True when the current Ring-3 thread must be preempted immediately.</returns>
        internal static bool OnRescheduleInterruptInRing3()
        {
            if (!CpuLocal.IsInitialized)
            {
                return false;
            }
            CpuLocalData* cpu = CpuLocal.Current();
            if (cpu->CpuId == 0u && RootBootHandoff.HasPendingSystemCommand())
            {
                return true;
            }
            TaskControlBlock* task = (TaskControlBlock*)cpu->CurrentTask;
            if (task != null &&
                (task->State == TaskState.Killed || task->State == TaskState.Stopping || task->State == TaskState.Frozen))
            {
                return true;
            }
            ulong now = ArchHal.ReadCycleCounter();
            ThreadControlBlock* cur = (ThreadControlBlock*)cpu->CurrentThread;
            if (cur != null &&
                TicklessPolicy.HasBoostWakePending(cpu->CpuId) &&
                TicklessPolicy.IsEffectiveSleepCreditExhausted(
                    cur->SleepCredit,
                    cur->ConsumedSliceCycles,
                    cur->LastDispatchTsc,
                    now,
                    QuantumTscTicks))
            {
                return true;
            }
            ulong nextWaitDeadline = cpu->CpuId == 0u
                ? ChannelStore.PeekEarliestTimedDeadline()
                : TicklessPolicy.NoDeadline;
            if (nextWaitDeadline != TicklessPolicy.NoDeadline && nextWaitDeadline <= now)
            {
                return true;
            }
            uint runnable = TicklessPolicy.GetRunnableCount(cpu->CpuId);
            if (runnable > 0u && cur != null && cur->LastDispatchTsc != 0UL)
            {
                ulong sliceEnd = cur->LastDispatchTsc + QuantumTscTicks;
                if (sliceEnd < cur->LastDispatchTsc)
                {
                    sliceEnd = TicklessPolicy.NoDeadline - 1UL;
                }
                if (sliceEnd <= now)
                {
                    return true;
                }
                if (nextWaitDeadline == TicklessPolicy.NoDeadline || sliceEnd < nextWaitDeadline)
                {
                    nextWaitDeadline = sliceEnd;
                }
            }
            if (TicklessPolicy.ComputeNextTimerDeadline(runnable + 1u, now, QuantumTscTicks, nextWaitDeadline, out ulong deadlineTsc))
            {
                ArchHal.ArmOneShotDeadline(deadlineTsc);
            }
            return false;
        }

        /// <summary>Reports whether any online logical processor currently has at least one queued runnable thread.</summary>
        /// <returns>True when any online core runqueue is non-empty.</returns>
        internal static bool HasAnyQueuedRunnableThreads()
        {
            uint online = ArchHal.OnlineCpuCount;
            for (uint c = 0; c < online; c++)
            {
                if (TicklessPolicy.PeekRunnableCount(c) != 0u)
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>Enqueues <paramref name="thread"/> onto <paramref name="targetCpuId"/> and sends a reschedule IPI if targeting a remote core.</summary>
        /// <param name="thread">Ready thread control block to schedule.</param>
        /// <param name="targetCpuId">Preferred logical processor index.</param>
        internal static void SubmitThread(ThreadControlBlock* thread, uint targetCpuId)
        {
            if (thread == null || thread->ThreadId == 0)
            {
                return;
            }
            uint online = ArchHal.OnlineCpuCount;
            uint cpu = targetCpuId % online;
            uint currentCpu = CpuLocal.IsInitialized ? CpuLocal.Current()->CpuId : 0u;
            bool boost = thread->WakeBoostPending != 0;
            thread->WakeBoostPending = 0;
            ulong now = CpuLocal.IsInitialized ? ArchHal.ReadCycleCounter() : 0UL;
            bool preferredBusy;
            bool currentBusy;
            fixed (CpuMask* activePtr = &ActiveRunningCpuMask)
            {
                preferredBusy = CpuMask.AtomicTest(activePtr, cpu);
                currentBusy = CpuMask.AtomicTest(activePtr, currentCpu);
                if (online > 1u && (preferredBusy || TicklessPolicy.PeekRunnableCount(cpu) > 0u))
                {
                    uint fallbackIdle = online;
                    for (uint step = 1u; step < online; step++)
                    {
                        uint cand = (cpu + step) % online;
                        if (!CpuMask.AtomicTest(activePtr, cand))
                        {
                            if (TicklessPolicy.PeekRunnableCount(cand) == 0u)
                            {
                                cpu = cand;
                                fallbackIdle = online;
                                break;
                            }
                            if (fallbackIdle == online)
                            {
                                fallbackIdle = cand;
                            }
                        }
                    }
                    if (fallbackIdle < online)
                    {
                        cpu = fallbackIdle;
                    }
                }
                if (boost && online > 1u && CpuMask.AtomicTest(activePtr, cpu) &&
                    (!IsCoreRunningExhaustedThread(cpu, now) || cpu == currentCpu))
                {
                    uint fallbackExhausted = online;
                    for (uint step = 1u; step < online; step++)
                    {
                        uint cand = (cpu + step) % online;
                        if (cand == currentCpu)
                        {
                            continue;
                        }
                        if (CpuMask.AtomicTest(activePtr, cand) && IsCoreRunningExhaustedThread(cand, now))
                        {
                            if (!TicklessPolicy.HasBoostWakePending(cand))
                            {
                                cpu = cand;
                                fallbackExhausted = online;
                                break;
                            }
                            if (fallbackExhausted == online)
                            {
                                fallbackExhausted = cand;
                            }
                        }
                    }
                    if (fallbackExhausted < online)
                    {
                        cpu = fallbackExhausted;
                    }
                }
            }
            if (boost)
            {
                TicklessPolicy.EnqueueFront(cpu, thread->ThreadId, setBoostWake: true);
            }
            else
            {
                TicklessPolicy.Enqueue(cpu, thread->ThreadId);
            }

            if (CpuLocal.IsInitialized)
            {
                if (cpu != currentCpu)
                {
                    ArchHal.SendRescheduleIpi(cpu);
                }
                else if (currentBusy)
                {
                    ulong armNow = ArchHal.ReadCycleCounter();
                    ulong quarterQuantum = QuantumTscTicks >> 2;
                    if (quarterQuantum < 2048UL)
                    {
                        quarterQuantum = 2048UL;
                    }
                    ulong deadline = (boost && IsCoreRunningExhaustedThread(currentCpu, armNow))
                        ? (armNow + quarterQuantum)
                        : (armNow + QuantumTscTicks);
                    CpuLocalData* curSlot = CpuLocal.GetCpuSlot(currentCpu);
                    if (curSlot != null)
                    {
                        ulong curPtr = KernelPlatform.AtomicLoadAcquireU64(&curSlot->CurrentThread);
                        if (curPtr != 0UL)
                        {
                            ulong lastDisp = ((ThreadControlBlock*)curPtr)->LastDispatchTsc;
                            if (lastDisp != 0UL)
                            {
                                ulong sliceEnd = lastDisp + QuantumTscTicks;
                                if (sliceEnd <= armNow)
                                {
                                    deadline = armNow + quarterQuantum;
                                }
                                else if (sliceEnd < deadline)
                                {
                                    deadline = sliceEnd;
                                }
                            }
                        }
                    }
                    if (currentCpu == 0u)
                    {
                        ulong earliestWait = ChannelStore.PeekEarliestTimedDeadline();
                        if (earliestWait != TicklessPolicy.NoDeadline && earliestWait < deadline)
                        {
                            deadline = earliestWait;
                        }
                    }
                    ArchHal.ArmOneShotDeadline(deadline);
                }
            }
        }

        /// <summary>Attempts to pop or steal one runnable thread, arm or disarm the one-shot timer, and dispatch it on this core.</summary>
        /// <returns>True if a thread was popped and dispatched (or skipped), or false when no runnable work is available.</returns>
        internal static bool TryRunNextOnCurrentCore()
        {
            ulong savedIrqs = CpuNative.SaveAndDisableIrqs();
            ArchHal.DrainPendingIommuFaults();
            ulong nextWaitDeadline = ChannelStore.WakeExpiredWaitersAndGetEarliestDeadline(ArchHal.ReadCycleCounter());

            uint cpuId = CpuLocal.Current()->CpuId;
            fixed (CpuMask* activePtr = &ActiveRunningCpuMask)
            {
                CpuMask.AtomicSet(activePtr, cpuId);
            }

            if (!TicklessPolicy.TryPopOrSteal(cpuId, ArchHal.OnlineCpuCount, out uint threadId, out uint remainingLocal))
            {
                fixed (CpuMask* activePtr = &ActiveRunningCpuMask)
                {
                    CpuMask.AtomicClear(activePtr, cpuId);
                }
                CpuNative.RestoreIrqs(savedIrqs);
                return false;
            }

            ThreadControlBlock* thread = ThreadManager.GetThreadById(threadId);
            if (thread == null || thread->State != ThreadState.Ready)
            {
                fixed (CpuMask* activePtr = &ActiveRunningCpuMask)
                {
                    CpuMask.AtomicClear(activePtr, cpuId);
                }
                CpuNative.RestoreIrqs(savedIrqs);
                return true;
            }

            ulong now = ArchHal.ReadCycleCounter();
            if (nextWaitDeadline != TicklessPolicy.NoDeadline && now >= nextWaitDeadline)
            {
                nextWaitDeadline = ChannelStore.WakeExpiredWaitersAndGetEarliestDeadline(now);
            }
            if (remainingLocal == 0u)
            {
                remainingLocal = TicklessPolicy.GetRunnableCount(cpuId);
            }
            ulong chainDeadlineTsc = now + QuantumTscTicks;
            if (chainDeadlineTsc < now)
            {
                chainDeadlineTsc = TicklessPolicy.NoDeadline - 1UL;
            }
            ulong coreWaitDeadline = cpuId == 0u ? nextWaitDeadline : TicklessPolicy.NoDeadline;
            if (TicklessPolicy.ComputeNextTimerDeadline(
                remainingLocal + 1u,
                now,
                QuantumTscTicks,
                coreWaitDeadline,
                out ulong deadlineTsc))
            {
                ulong curArmed = CpuLocal.Current()->ArmedTimerDeadline;
                ulong reuseSlack = QuantumTscTicks >> 4;
                if (!(curArmed != 0UL && curArmed > now && curArmed <= deadlineTsc && (deadlineTsc - curArmed) <= reuseSlack))
                {
                    ArchHal.ArmOneShotDeadline(deadlineTsc);
                }
            }
            else
            {
                ArchHal.DisarmTimer();
            }

            uint handoffHops = 0u;
            int activeCpuWords = CpuMask.ActiveWordCount(KernelPlatform.GetOnlineCpuCount());
            ThreadRunOutcome outcome = ThreadManager.RunThread(
                thread,
                expectedGeneration: 0u,
                deferActiveCpuClear: true,
                out uint executedGen,
                out TaskControlBlock* activeTask);

            while (outcome == ThreadRunOutcome.Blocked)
            {
                if (!TicklessPolicy.TryConsumeDirectHandoffHint(cpuId, thread->ThreadId, out uint nextTid, out uint nextGen) ||
                    nextTid == 0u ||
                    nextTid == thread->ThreadId)
                {
                    break;
                }
                if (cpuId == 0u && RootBootHandoff.HasPendingSystemCommand())
                {
                    break;
                }
                ulong handoffNow = ArchHal.ReadCycleCounter();
                if (handoffHops == 0u &&
                    remainingLocal == 0u &&
                    thread->SleepCredit > 0u &&
                    !HasAnyQueuedRunnableThreads())
                {
                    chainDeadlineTsc = handoffNow + QuantumTscTicks;
                    if (chainDeadlineTsc < handoffNow)
                    {
                        chainDeadlineTsc = TicklessPolicy.NoDeadline - 1UL;
                    }
                }
                if (!TicklessPolicy.CanContinueDirectHandoff(handoffHops, handoffNow, chainDeadlineTsc, QuantumTscTicks))
                {
                    break;
                }
                if (nextWaitDeadline != TicklessPolicy.NoDeadline && handoffNow >= nextWaitDeadline)
                {
                    break;
                }
                ThreadControlBlock* nextThread = ThreadManager.GetThreadById(nextTid);
                if (nextThread == null || nextThread->State != ThreadState.Ready || nextThread->ObjectGeneration != nextGen)
                {
                    break;
                }
                bool donorHasCredit = thread->SleepCredit > 0u;
                if (!TicklessPolicy.TryClaimDirectHandoff(cpuId, nextTid, donorHasCredit))
                {
                    break;
                }
                if (nextThread->State != ThreadState.Ready || nextThread->ObjectGeneration != nextGen)
                {
                    if (nextThread->State == ThreadState.Ready)
                    {
                        TicklessPolicy.Enqueue(cpuId, nextThread->ThreadId);
                    }
                    break;
                }

                handoffHops++;
                fixed (uint* dh = &TotalDirectHandoffs)
                {
                    CpuNative.AtomicFetchAddU32(dh, 1u);
                }

                ulong handoffWaitDeadline = cpuId == 0u
                    ? ChannelStore.PeekEarliestTimedDeadline()
                    : TicklessPolicy.NoDeadline;
                ulong targetDeadline = chainDeadlineTsc;
                if (handoffWaitDeadline != TicklessPolicy.NoDeadline && handoffWaitDeadline < targetDeadline)
                {
                    targetDeadline = handoffWaitDeadline;
                }
                if (HasAnyQueuedRunnableThreads() || handoffWaitDeadline != TicklessPolicy.NoDeadline)
                {
                    ulong curArmed = CpuLocal.Current()->ArmedTimerDeadline;
                    ulong reuseSlack = QuantumTscTicks >> 4;
                    if (!(curArmed != 0UL && curArmed > handoffNow && curArmed <= targetDeadline && (targetDeadline - curArmed) <= reuseSlack))
                    {
                        ArchHal.ArmOneShotDeadline(targetDeadline);
                    }
                }
                else
                {
                    ArchHal.DisarmTimer();
                }

                TaskControlBlock* prevTask = activeTask;
                thread = nextThread;
                outcome = ThreadManager.RunThread(
                    thread,
                    expectedGeneration: nextGen,
                    deferActiveCpuClear: true,
                    out executedGen,
                    out activeTask,
                    previousActiveTask: prevTask);
            }
            TicklessPolicy.ClearDirectHandoffHint(cpuId);

            if (outcome == ThreadRunOutcome.Exited && executedGen != 0u)
            {
                ThreadManager.ReleaseTaskActiveCpu(activeTask, cpuId, activeCpuWords);
                fixed (CpuMask* activePtr = &ActiveRunningCpuMask)
                {
                    CpuMask.AtomicClear(activePtr, cpuId);
                }
                ThreadManager.FinalizeExitedThread(thread, executedGen);
            }
            else
            {
                if (outcome == ThreadRunOutcome.Preempted || outcome == ThreadRunOutcome.Yielded)
                {
                    ThreadManager.RequeueAndReleaseActiveCpu(thread, activeTask, outcome, executedGen, cpuId, activeCpuWords);
                }
                else
                {
                    ThreadManager.ReleaseTaskActiveCpu(activeTask, cpuId, activeCpuWords);
                }

                fixed (CpuMask* activePtr = &ActiveRunningCpuMask)
                {
                    CpuMask.AtomicClear(activePtr, cpuId);
                }
            }

            CpuNative.RestoreIrqs(savedIrqs);
            return true;
        }

        /// <summary>Permanent scheduler and tickless idle HLT loop executed by every online Application Processor.</summary>
        internal static void ApWorkerLoop()
        {
            while (true)
            {
                CpuNative.SaveAndDisableIrqs();
                ArchHal.DrainPendingIommuFaults();
                _ = ChannelStore.WakeExpiredWaitersAndGetEarliestDeadline(ArchHal.ReadCycleCounter());
                if (TryRunNextOnCurrentCore())
                {
                    continue;
                }
                ArchHal.DisarmTimer();
                ArchHal.EnableIrqsAndHaltOnce();
            }
        }

        /// <summary>Reads the total timer interrupt count atomically across all cores.</summary>
        /// <returns>Current global timer interrupt count.</returns>
        internal static uint ReadTotalTimerIrqs()
        {
            fixed (uint* t = &TotalTimerIrqs)
            {
                return CpuNative.VolatileReadU32(t);
            }
        }

        /// <summary>Reads the total Ring-3 hardware timer preemption count atomically across all cores.</summary>
        /// <returns>Current global Ring-3 preemption count.</returns>
        internal static uint ReadTotalTimerPreemptions()
        {
            fixed (uint* p = &TotalTimerPreemptions)
            {
                return CpuNative.VolatileReadU32(p);
            }
        }

        /// <summary>Reads the total bounded same-core direct thread handoff count atomically across all cores.</summary>
        /// <returns>Current global direct thread handoff count.</returns>
        internal static uint ReadTotalDirectHandoffs()
        {
            fixed (uint* h = &TotalDirectHandoffs)
            {
                return CpuNative.VolatileReadU32(h);
            }
        }
    }
}
