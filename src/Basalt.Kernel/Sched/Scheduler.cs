using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Sched
{
    /// <summary>Coordinates multicore preemptive scheduling, tickless one-shot Local APIC timers, and AP worker loops.</summary>
    internal static unsafe class Scheduler
    {
        /// <summary>True only inside mode=verify preemption stress runs enabling 1 kHz time slices.</summary>
        internal static bool VerifyPreemption1kHz;

        /// <summary>Controls whether CPU 0 accepts scheduled Ring 3 threads when dedicated AP cores are online.</summary>
        internal static bool BspParticipatesInScheduling = true;

        /// <summary>Non-zero while draining all cores back to quiescent idle state.</summary>
        internal static uint DrainStop;

        /// <summary>Bitmask of logical CPUs currently executing a Ring-3 thread dispatched by the scheduler.</summary>
        internal static ulong ActiveRunningCpuMask;

        /// <summary>Contended quantum slice length in TSC ticks used in production boot mode (4 ms).</summary>
        internal static ulong QuantumTscTicks;

        /// <summary>Verify-mode preemption slice length in TSC ticks (1 ms = 1 kHz).</summary>
        internal static ulong Verify1kHzTscTicks;

        /// <summary>Cumulative count of Local APIC timer interrupts observed across all online cores.</summary>
        internal static uint TotalTimerIrqs;

        /// <summary>Cumulative count of Ring-3 hardware timer preemptions observed across all online cores.</summary>
        internal static uint TotalTimerPreemptions;

        /// <summary>Resets all per-CPU runqueues, timers, and calibrated slice durations after SMP bring-up.</summary>
        internal static void Initialize()
        {
            TicklessPolicy.Reset();
            TicklessPolicy.SetActiveCpuCount(CpuLocal.OnlineCpuCount > 0u ? CpuLocal.OnlineCpuCount : 1u);
            VerifyPreemption1kHz = false;
            BspParticipatesInScheduling = true;
            fixed (uint* d = &DrainStop)
            fixed (uint* t = &TotalTimerIrqs)
            fixed (uint* p = &TotalTimerPreemptions)
            fixed (ulong* m = &ActiveRunningCpuMask)
            {
                CpuNative.VolatileWriteU32(d, 0u);
                CpuNative.VolatileWriteU32(t, 0u);
                CpuNative.VolatileWriteU32(p, 0u);
                CpuNative.VolatileWriteU64(m, 0UL);
            }

            ulong hz = LocalApic.TscHz != 0 ? LocalApic.TscHz : 2_000_000_000UL;
            QuantumTscTicks = hz / 250UL;
            Verify1kHzTscTicks = hz / 1000UL;
            if (QuantumTscTicks < 10_000UL)
            {
                QuantumTscTicks = 10_000UL;
            }
            if (Verify1kHzTscTicks < 5_000UL)
            {
                Verify1kHzTscTicks = 5_000UL;
            }
        }

        /// <summary>Records one Local APIC timer interrupt on the executing processor.</summary>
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

        /// <summary>Evaluates a reschedule IPI arriving while Ring 3 executes, preempting on drain/stop/freeze or arming a contended quantum slice.</summary>
        /// <returns>True when the current Ring-3 thread must be preempted immediately.</returns>
        internal static bool OnRescheduleInterruptInRing3()
        {
            fixed (uint* d = &DrainStop)
            {
                if (CpuNative.VolatileReadU32(d) != 0u)
                {
                    return true;
                }
            }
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
            if (!VerifyPreemption1kHz && TicklessPolicy.GetRunnableCount(cpu->CpuId) >= 1u)
            {
                LocalApic.ArmOneShotTscDeadline(CpuNative.Rdtsc() + QuantumTscTicks);
            }
            return false;
        }

        /// <summary>Reports whether any online logical processor currently has at least one queued runnable thread.</summary>
        /// <returns>True when any online core runqueue is non-empty.</returns>
        internal static bool HasAnyQueuedRunnableThreads()
        {
            uint online = CpuLocal.OnlineCpuCount > 0 ? CpuLocal.OnlineCpuCount : 1u;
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
            uint online = CpuLocal.OnlineCpuCount > 0 ? CpuLocal.OnlineCpuCount : 1u;
            uint cpu = targetCpuId % online;
            bool avoidBsp = !BspParticipatesInScheduling && online > 1u;
            if (avoidBsp && cpu == 0u)
            {
                cpu = 1u;
            }
            uint currentCpu = CpuLocal.IsInitialized ? CpuLocal.Current()->CpuId : 0u;
            ulong activeMask;
            fixed (ulong* activePtr = &ActiveRunningCpuMask)
            {
                activeMask = CpuNative.VolatileReadU64(activePtr);
            }
            if (online > 1u && ((activeMask & (1UL << (int)cpu)) != 0UL || TicklessPolicy.PeekRunnableCount(cpu) > 0u))
            {
                uint fallbackIdle = online;
                for (uint step = 1u; step < online; step++)
                {
                    uint cand = (cpu + step) % online;
                    if (avoidBsp && cand == 0u)
                    {
                        continue;
                    }
                    if ((activeMask & (1UL << (int)cand)) == 0UL)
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
            TicklessPolicy.Enqueue(cpu, thread->ThreadId);

            if (CpuLocal.IsInitialized)
            {
                if (cpu != currentCpu)
                {
                    LocalApic.SendIpi(CpuLocal.GetCpuSlot(cpu)->ApicId, LocalApic.VectorReschedule);
                }
                else if ((activeMask & (1UL << (int)cpu)) != 0UL && !VerifyPreemption1kHz)
                {
                    LocalApic.ArmOneShotTscDeadline(CpuNative.Rdtsc() + QuantumTscTicks);
                }
            }
        }

        /// <summary>Attempts to pop or steal one runnable thread, arm or disarm the one-shot APIC timer, and dispatch it on this core.</summary>
        /// <returns>True if a thread was popped and dispatched (or skipped), or false when no runnable work is available.</returns>
        internal static bool TryRunNextOnCurrentCore()
        {
            ulong savedIrqs = CpuNative.SaveAndDisableIrqs();
            IommuHardware.DrainPendingFaults();
            ulong nextWaitDeadline = ChannelStore.WakeExpiredWaitersAndGetEarliestDeadline(CpuNative.Rdtsc());

            uint cpuId = CpuLocal.Current()->CpuId;
            ulong cpuBit = 1UL << (int)cpuId;
            fixed (ulong* activePtr = &ActiveRunningCpuMask)
            {
                CpuNative.AtomicOrU64(activePtr, cpuBit);
            }

            fixed (uint* d = &DrainStop)
            {
                if (CpuNative.VolatileReadU32(d) != 0u)
                {
                    fixed (ulong* activePtr = &ActiveRunningCpuMask)
                    {
                        CpuNative.AtomicAndU64(activePtr, ~cpuBit);
                    }
                    CpuNative.RestoreIrqs(savedIrqs);
                    return false;
                }
            }

            if (!TicklessPolicy.TryPopOrSteal(cpuId, CpuLocal.OnlineCpuCount, out uint threadId, out uint remainingLocal))
            {
                fixed (ulong* activePtr = &ActiveRunningCpuMask)
                {
                    CpuNative.AtomicAndU64(activePtr, ~cpuBit);
                }
                CpuNative.RestoreIrqs(savedIrqs);
                return false;
            }

            ThreadControlBlock* thread = ThreadManager.GetThreadById(threadId);
            if (thread == null || thread->State != ThreadState.Ready)
            {
                fixed (ulong* activePtr = &ActiveRunningCpuMask)
                {
                    CpuNative.AtomicAndU64(activePtr, ~cpuBit);
                }
                CpuNative.RestoreIrqs(savedIrqs);
                return true;
            }

            if (remainingLocal == 0u)
            {
                remainingLocal = TicklessPolicy.GetRunnableCount(cpuId);
            }

            ulong now = CpuNative.Rdtsc();
            if (nextWaitDeadline != TicklessPolicy.NoDeadline && now >= nextWaitDeadline)
            {
                nextWaitDeadline = ChannelStore.WakeExpiredWaitersAndGetEarliestDeadline(now);
            }
            if (TicklessPolicy.ComputeNextTimerDeadline(
                remainingLocal + 1u,
                now,
                QuantumTscTicks,
                nextWaitDeadline,
                VerifyPreemption1kHz,
                Verify1kHzTscTicks,
                out ulong deadlineTsc))
            {
                LocalApic.ArmOneShotTscDeadline(deadlineTsc);
            }
            else
            {
                LocalApic.DisarmTimer();
            }

            ThreadRunOutcome outcome = ThreadManager.RunThread(thread, out uint executedGen);
            LocalApic.DisarmTimer();

            bool draining;
            fixed (uint* d = &DrainStop)
            {
                draining = CpuNative.VolatileReadU32(d) != 0u;
            }

            if (outcome == ThreadRunOutcome.Exited)
            {
                ThreadManager.FinalizeExitedThread(thread, executedGen);
            }
            else if (outcome == ThreadRunOutcome.Yielded && thread->ParkOnYield != 0)
            {
                ThreadManager.FinalizeExitedThread(thread, executedGen);
            }
            else if ((outcome == ThreadRunOutcome.Preempted || outcome == ThreadRunOutcome.Yielded) &&
                !draining &&
                thread->State == ThreadState.Ready)
            {
                TicklessPolicy.Enqueue(cpuId, thread->ThreadId);
            }

            fixed (ulong* activePtr = &ActiveRunningCpuMask)
            {
                CpuNative.AtomicAndU64(activePtr, ~cpuBit);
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
                IommuHardware.DrainPendingFaults();
                ulong nextWaitDeadline = ChannelStore.WakeExpiredWaitersAndGetEarliestDeadline(CpuNative.Rdtsc());
                if (TryRunNextOnCurrentCore())
                {
                    continue;
                }
                if (nextWaitDeadline != TicklessPolicy.NoDeadline)
                {
                    LocalApic.ArmOneShotTscDeadline(nextWaitDeadline);
                }
                else
                {
                    LocalApic.DisarmTimer();
                }
                CpuNative.EnableIrqsAndHaltOnce();
            }
        }

        /// <summary>Stops all scheduled Ring-3 work across online cores, waits for every core to reach idle, and clears runqueues.</summary>
        internal static void DrainAndReset()
        {
            fixed (uint* d = &DrainStop)
            fixed (ulong* activePtr = &ActiveRunningCpuMask)
            {
                CpuNative.VolatileWriteU32(d, 1u);

                uint localCpu = CpuLocal.Current()->CpuId;
                uint online = CpuLocal.OnlineCpuCount;
                for (uint c = 0; c < online; c++)
                {
                    if (c != localCpu)
                    {
                        LocalApic.SendIpi(CpuLocal.GetCpuSlot(c)->ApicId, LocalApic.VectorReschedule);
                    }
                }

                while (KernelPlatform.AtomicReadFencedU64(activePtr) != 0UL)
                {
                    TlbShootdown.ServicePendingIfTargeted();
                    CpuNative.SpinPause();
                }

                TicklessPolicy.ClearAllQueues();
                CpuNative.VolatileWriteU32(d, 0u);
            }
        }

        /// <summary>Reads the total Local APIC timer interrupt count atomically across all cores.</summary>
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

        /// <summary>Verifies that all idle online cores incur zero periodic timer interrupts over <paramref name="durationMicros"/>.</summary>
        /// <param name="durationMicros">Observation window in microseconds.</param>
        /// <param name="observedIrqs">Receives the delta of timer interrupts observed during the window.</param>
        /// <returns>True when zero timer interrupts fired during the idle observation window.</returns>
        internal static bool VerifyIdleZeroTicks(ulong durationMicros, out uint observedIrqs)
        {
            VerifyPreemption1kHz = false;
            LocalApic.DisarmTimer();
            uint before = ReadTotalTimerIrqs();
            ulong saved = CpuNative.SaveAndDisableIrqs();
            CpuNative.RestoreIrqs(0x202UL);
            LocalApic.DelayMicroseconds(durationMicros);
            CpuNative.SaveAndDisableIrqs();
            CpuNative.RestoreIrqs(saved);
            uint after = ReadTotalTimerIrqs();
            observedIrqs = after - before;
            return observedIrqs == 0u;
        }
    }
}
