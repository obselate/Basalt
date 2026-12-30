using System.Runtime.InteropServices;
using Basalt.Kernel.Arch;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sched;
using Basalt.Kernel.Sync;

namespace Basalt.Kernel.Tasks
{
    /// <summary>Represents the scheduling lifecycle state of a kernel-managed Ring-3 thread.</summary>
    internal enum ThreadState : uint
    {
        /// <summary>Slot is unused and available for allocation.</summary>
        Free = 0,

        /// <summary>Thread is ready to be dispatched to Ring 3 on any processor.</summary>
        Ready = 1,

        /// <summary>Thread is currently executing in Ring 3 on a processor.</summary>
        Running = 2,

        /// <summary>Thread faulted in a FreezeOnFault task and is preserved for inspection.</summary>
        Frozen = 3,

        /// <summary>Thread terminated and awaits handle closure or task teardown.</summary>
        Exited = 4,

        /// <summary>Thread is blocked in WaitSetWait awaiting a channel signal, thread exit, or one-shot deadline.</summary>
        Blocked = 5
    }

    /// <summary>Identifies how a Ring-3 thread dispatch returned control to the kernel scheduler.</summary>
    internal enum ThreadRunOutcome : int
    {
        /// <summary>Thread voluntarily yielded via Call 8 (ThreadYield).</summary>
        Yielded = 0,

        /// <summary>Thread triggered a Ring-3 CPU exception and its task was killed and reclaimed.</summary>
        KilledOnFault = 1,

        /// <summary>Thread triggered a Ring-3 CPU exception with FreezeOnFault set and was suspended.</summary>
        FrozenOnFault = 2,

        /// <summary>Thread was preempted asynchronously by a Local APIC timer or reschedule interrupt.</summary>
        Preempted = 3,

        /// <summary>Thread parked in WaitSetWait until signaled or timed out.</summary>
        Blocked = 4,

        /// <summary>Thread exited cleanly via Call 8 with <see cref="ThreadManager.ThreadExitMagic"/>.</summary>
        Exited = 5,

        /// <summary>Thread was no longer Ready when inspected under TaskLock and was not dispatched.</summary>
        Skipped = 6
    }

    /// <summary>Stores full preemptive TrapFrame, XSAVEOPT buffer address, TLS bases, and guard-paged stack metadata for one thread.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct ThreadControlBlock
    {
        /// <summary>One-based thread identifier (0 when free).</summary>
        internal uint ThreadId;

        /// <summary>One-based identifier of the owning <see cref="TaskControlBlock"/>.</summary>
        internal uint OwnerTaskId;

        /// <summary>Current execution state of the thread.</summary>
        internal ThreadState State;

        /// <summary>One-based <see cref="TaskQuotaGroup"/> identifier charged for this thread slot and its XSAVE frame, or 0 if unconstrained.</summary>
        internal uint ChargedQuotaGroupId;

        /// <summary>Monotonically incremented generation counter preventing stale Thread handle aliasing across slot reuse.</summary>
        internal uint ObjectGeneration;

        /// <summary>Zero-based internal VMO identifier backing the kernel-allocated 16 KB stack, or <see cref="ThreadManager.NoStackVmo"/>.</summary>
        internal uint StackVmoId;

        /// <summary>Count of open <see cref="ObjectKind.Thread"/> capability handles currently referencing this thread.</summary>
        internal uint HandleRefCount;

        /// <summary>Current cycle-accounted scheduler sleep credit (0 to <see cref="TicklessPolicy.MaxSleepCredit"/>).</summary>
        internal ushort SleepCredit;

        /// <summary>Non-zero when this thread just woke with positive sleep credit and should enqueue at head.</summary>
        internal byte WakeBoostPending;

        /// <summary>Per-task bitmap stack slot index (0..63), or <see cref="ThreadManager.NoBitmapStackSlot"/> when caller-supplied or overflow.</summary>
        internal byte StackSlotIndex;

        /// <summary>Physical address of this thread's 4 KB 64-byte-aligned XSAVE/XSAVEOPT state buffer.</summary>
        internal ulong XsaveAreaPhys;

        /// <summary>Virtual address of the permanently unmapped 4 KB lower stack-overflow guard page.</summary>
        internal ulong StackGuardBottomVirt;

        /// <summary>Virtual base address of the mapped 16 KB RW+NX user stack.</summary>
        internal ulong StackBaseVirt;

        /// <summary>Exclusive virtual top address of the mapped 16 KB RW+NX user stack.</summary>
        internal ulong StackTopVirt;

        /// <summary>Saved Ring-3 FS segment base register preserved via RDFSBASE and WRFSBASE.</summary>
        internal ulong UserFsBase;

        /// <summary>Saved Ring-3 GS segment base register preserved via IA32_KERNEL_GS_BASE.</summary>
        internal ulong UserGsBase;

        /// <summary>Registered Ring-3 Pico-process trap handler RIP configured via Call 11, or 0 when unregistered.</summary>
        internal ulong PicoTrapHandlerRip;

        /// <summary>Registered Ring-3 <see cref="PicoTrapFrame"/> virtual address configured via Call 11, or 0 when unregistered.</summary>
        internal ulong PicoTrapFrameVaddr;

        /// <summary>Registered Ring-3 synchronous Pico fault handler RIP configured via Call 11 Arg2, or 0 when disabled.</summary>
        internal ulong PicoFaultHandlerRip;

        /// <summary>Registered Ring-3 <see cref="PicoFaultFrame"/> virtual address configured via Call 11 Arg3, or 0 when disabled.</summary>
        internal ulong PicoFaultFrameVaddr;

        /// <summary>Bitmask of synchronous exceptions reflected into <see cref="PicoFaultHandlerRip"/> configured via Call 11 Arg4.</summary>
        internal ulong PicoFaultMask;

        /// <summary>Cached <see cref="TaskControlBlock.Pml4MutationEpoch"/> validating <see cref="CachedPicoFramePhys"/> and <see cref="CachedPicoStackPage"/>.</summary>
        internal ulong CachedPicoEpoch;

        /// <summary>Cached physical address of <see cref="PicoTrapFrame"/> validated under <see cref="CachedPicoEpoch"/>.</summary>
        internal ulong CachedPicoFramePhys;

        /// <summary>Cached user-writable 4 KB page index of the Pico handler stack validated under <see cref="CachedPicoEpoch"/>.</summary>
        internal ulong CachedPicoStackPage;

        /// <summary>Full 22-qword saved architectural TrapFrame restored by <c>AsmDispatchThread</c>.</summary>
        internal TrapFrame Context;

        /// <summary>Cycle counter snapshot captured when this thread most recently entered Ring 3, or 0 when not executing.</summary>
        internal ulong LastDispatchTsc;

        /// <summary>Cycle counter snapshot captured when this thread entered Blocked state in WaitSetWait.</summary>
        internal ulong LastBlockTsc;

        /// <summary>Sub-quantum Ring-3 CPU cycles accumulated toward the next sleep credit decrement.</summary>
        internal ulong ConsumedSliceCycles;

        /// <summary>Qualifying blocked WaitSetWait cycles accumulated toward the next sleep credit refill.</summary>
        internal ulong AccumulatedSleepCycles;
    }

    /// <summary>Manages preemptive Ring-3 threads with IF=1, XSAVE/FXSAVE preservation, guard-paged internal stacks, and thread reaping.</summary>
    internal static unsafe class ThreadManager
    {
        /// <summary>Dynamic boot-proportional power-of-two capacity of concurrent threads.</summary>
        internal static int MaxThreads;

        /// <summary>Sentinel <see cref="ThreadControlBlock.StackVmoId"/> value when no kernel-allocated stack VMO is owned.</summary>
        internal const uint NoStackVmo = 0xFFFF_FFFFu;

        /// <summary>Sentinel <see cref="ThreadControlBlock.StackSlotIndex"/> value when not occupying a per-task bitmap stack slot.</summary>
        internal const byte NoBitmapStackSlot = 0xFF;

        /// <summary>Initial Ring-3 RFLAGS value enabling maskable hardware interrupts (IF=1, reserved bit 1 set).</summary>
        internal const ulong InitialUserRflags = 0x202UL;

        /// <summary>Byte size of each thread's mapped user stack VMO (16 KB, 4 pages).</summary>
        internal const ulong ThreadStackBytes = 16384UL;

        /// <summary>Virtual window base where per-thread guard-paged stacks are placed (4 GB - 64 KB window below the sealed trampoline).</summary>
        internal const ulong StackWindowBase = VmoStore.UserMapMax;

        /// <summary>Virtual address stride per thread stack slot (64 KB, including lower and upper unmapped guard pages).</summary>
        internal const ulong StackSlotStride = 0x1_0000UL;

        /// <summary>Explicit Call 8 sentinel passed in RDI by Ring-3 thread stubs to terminate the current thread cleanly.</summary>
        internal const ulong ThreadExitMagic = 0xBA5A_1708_E817_0001UL;

        /// <summary>Maximum downward scan depth (64 pages = 256 KB) to verify an unmapped guard page below caller-supplied stacks.</summary>
        private const uint CallerStackGuardScanPages = 64u;

        /// <summary>Round-robin cursor distributing spawned Ring-3 threads across all online SMP cores.</summary>
        private static uint _nextSpawnCpuCursor;

        /// <summary>Roving cursor locating the next free thread control block slot under TaskLock.</summary>
        private static int _nextFreeThreadSlot;

        /// <summary>Physical base address of the permanently carved <see cref="ThreadControlBlock"/> array.</summary>
        private static ulong _threadsPhys;

        /// <summary>PhysicalAllocator initialization epoch for which <see cref="_threadsPhys"/> was carved.</summary>
        private static ulong _allocatedEpoch;

        /// <summary>Ensures the boot-proportional thread control block table is carved for the active <see cref="PhysicalAllocator.InitEpoch"/>.</summary>
        private static void EnsureInitialized()
        {
            ulong epoch = PhysicalAllocator.InitEpoch;
            if (_allocatedEpoch == epoch && _threadsPhys != 0UL)
            {
                return;
            }
            int cap = PhysicalAllocator.ComputeScaledThreadCapacity();
            ulong bytes = (ulong)(uint)cap * (ulong)sizeof(ThreadControlBlock);
            ulong phys = PhysicalAllocator.CarvePermanentArenaBytes(bytes);
            if (phys == 0UL)
            {
                KernelPlatform.Panic("ThreadControlBlock arena carve failed");
                return;
            }
            _threadsPhys = phys;
            MaxThreads = cap;
            _allocatedEpoch = epoch;
        }

        /// <summary>Clears all thread control blocks to the free state and initializes object generations to 1.</summary>
        internal static void Reset()
        {
            EnsureInitialized();
            ulong* words = (ulong*)PhysicalAllocator.PhysToVirt(_threadsPhys);
            int totalWords = (MaxThreads * sizeof(ThreadControlBlock)) / 8;
            for (int i = 0; i < totalWords; i++)
            {
                words[i] = 0UL;
            }
            for (int i = 0; i < MaxThreads; i++)
            {
                ThreadControlBlock* th = GetThreadSlot(i);
                th->ObjectGeneration = 1u;
                th->StackVmoId = NoStackVmo;
                th->StackSlotIndex = NoBitmapStackSlot;
            }
            _nextSpawnCpuCursor = 0;
            _nextFreeThreadSlot = 0;
        }

        /// <summary>Returns a pointer to the thread control block at zero-based slot <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based thread slot index (0 to <see cref="MaxThreads"/> - 1).</param>
        /// <returns>Pointer to the <see cref="ThreadControlBlock"/> slot.</returns>
        internal static ThreadControlBlock* GetThreadSlot(int index)
        {
            return ((ThreadControlBlock*)PhysicalAllocator.PhysToVirt(_threadsPhys)) + index;
        }

        /// <summary>Looks up an active thread control block by its one-based thread identifier.</summary>
        /// <param name="threadId">One-based thread identifier.</param>
        /// <returns>Pointer to the matching <see cref="ThreadControlBlock"/>, or null if invalid or free.</returns>
        internal static ThreadControlBlock* GetThreadById(uint threadId)
        {
            if (threadId == 0 || threadId > MaxThreads)
            {
                return null;
            }
            ThreadControlBlock* th = GetThreadSlot((int)(threadId - 1u));
            return th->ThreadId == threadId && th->State != ThreadState.Free ? th : null;
        }

        /// <summary>Purges every thread belonging to <paramref name="taskId"/> from all per-CPU scheduler runqueues.</summary>
        /// <param name="taskId">One-based owning task identifier.</param>
        internal static void PurgeTaskThreadsFromQueuesLocked(uint taskId)
        {
            for (int i = 0; i < MaxThreads; i++)
            {
                ThreadControlBlock* th = GetThreadSlot(i);
                if (th->State != ThreadState.Free && th->OwnerTaskId == taskId)
                {
                    TicklessPolicy.RemoveThreadEverywhere(th->ThreadId);
                }
            }
        }

        /// <summary>Transitions all non-free threads belonging to <paramref name="taskId"/> to Frozen and cancels pending waits while holding TaskLock.</summary>
        /// <param name="taskId">One-based owning task identifier.</param>
        /// <returns>Exact count of threads transitioned to or verified in Frozen state.</returns>
        internal static uint FreezeTaskThreadsLocked(uint taskId)
        {
            uint count = 0;
            for (int i = 0; i < MaxThreads; i++)
            {
                ThreadControlBlock* th = GetThreadSlot(i);
                if (th->State != ThreadState.Free && th->OwnerTaskId == taskId)
                {
                    ChannelStore.CancelThreadWaitLocked(th->ThreadId);
                    EventPortStore.NotifyThreadExitedLocked(th->ThreadId, th->ObjectGeneration);
                    th->State = ThreadState.Frozen;
                    count++;
                }
            }
            return count;
        }

        /// <summary>Counts all 4 KB XSAVE physical frames currently owned by live threads while holding TaskLock.</summary>
        /// <returns>Exact number of active thread XSAVE frames.</returns>
        internal static ulong CountActiveXsaveFramesLocked()
        {
            ulong count = 0;
            for (int i = 0; i < MaxThreads; i++)
            {
                ThreadControlBlock* th = GetThreadSlot(i);
                if (th->State != ThreadState.Free && th->XsaveAreaPhys != 0)
                {
                    count++;
                }
            }
            return count;
        }

        /// <summary>Creates a preemptive Ring-3 thread with IF=1, an initialized 4 KB XSAVE buffer, and a guard-paged internal 16 KB stack VMO.</summary>
        /// <param name="task">Owning Ring-3 task.</param>
        /// <param name="entryRip">Initial Ring-3 instruction pointer.</param>
        /// <param name="arg0">Initial RDI register value.</param>
        /// <param name="arg1">Initial RSI register value.</param>
        /// <param name="argR14">Initial R14 register value.</param>
        /// <returns>Pointer to the initialized <see cref="ThreadControlBlock"/>, or null on allocation failure.</returns>
        internal static ThreadControlBlock* CreateThread(
            TaskControlBlock* task,
            ulong entryRip,
            ulong arg0 = 0,
            ulong arg1 = 0,
            ulong argR14 = 0)
        {
            if (task == null ||
                task->State == TaskState.Free ||
                task->State == TaskState.Killed ||
                task->State == TaskState.Stopping ||
                task->State == TaskState.Frozen)
            {
                return null;
            }

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                ThreadControlBlock* result = CreateThreadLocked(task, entryRip, 0UL, arg0, arg1, argR14);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return result;
            }
        }

        /// <summary>Allocates a thread slot, XSAVE frame, and optional internal 16 KB stack VMO while holding TaskLock and VmoLock.</summary>
        /// <param name="task">Owning Ring-3 task.</param>
        /// <param name="entryRip">Initial Ring-3 instruction pointer.</param>
        /// <param name="callerStackRsp">Caller-supplied stack pointer, or 0 to allocate a kernel-managed 16 KB guard-paged stack VMO.</param>
        /// <param name="arg0">Initial RDI register value.</param>
        /// <param name="arg1">Initial RSI register value.</param>
        /// <param name="argR14">Initial R14 register value.</param>
        /// <returns>Pointer to the initialized <see cref="ThreadControlBlock"/>, or null on failure.</returns>
        private static ThreadControlBlock* CreateThreadLocked(
            TaskControlBlock* task,
            ulong entryRip,
            ulong callerStackRsp,
            ulong arg0,
            ulong arg1,
            ulong argR14)
        {
            int slot = -1;
            int startSlot = _nextFreeThreadSlot;
            for (int step = 0; step < MaxThreads; step++)
            {
                int i = (startSlot + step) & (MaxThreads - 1);
                if (GetThreadSlot(i)->State == ThreadState.Free)
                {
                    slot = i;
                    _nextFreeThreadSlot = (i + 1) & (MaxThreads - 1);
                    break;
                }
            }
            if (slot < 0)
            {
                return null;
            }

            if (task->IsRootTask == 0u && !PhysicalAllocator.HasUnprivilegedHeadroom(callerStackRsp == 0UL ? 8UL : 2UL))
            {
                return null;
            }

            uint quotaGroupId = task->QuotaGroupId;
            if (!TaskQuotaStore.TryChargeThreadsLocked(quotaGroupId, 1u))
            {
                return null;
            }
            if (!TaskQuotaStore.TryChargeFramesLocked(quotaGroupId, 1UL))
            {
                TaskQuotaStore.RefundThreadsLocked(quotaGroupId, 1u);
                return null;
            }
            if (!TaskQuotaStore.AddReferenceLocked(quotaGroupId))
            {
                TaskQuotaStore.RefundFramesLocked(quotaGroupId, 1UL);
                TaskQuotaStore.RefundThreadsLocked(quotaGroupId, 1u);
                return null;
            }

            ulong xsavePhys = PhysicalAllocator.AllocZeroFrame4K();
            if (xsavePhys == 0)
            {
                TaskQuotaStore.RefundFramesLocked(quotaGroupId, 1UL);
                TaskQuotaStore.RefundThreadsLocked(quotaGroupId, 1u);
                TaskQuotaStore.ReleaseReferenceLocked(quotaGroupId);
                return null;
            }

            byte* xsaveVirt = (byte*)PhysicalAllocator.PhysToVirt(xsavePhys);
            ArchHal.InitializeThreadExtendedState(xsaveVirt);

            uint stackVmoId = NoStackVmo;
            byte stackSlotIndex = NoBitmapStackSlot;
            ulong guardBottom = 0;
            ulong stackBase = 0;
            ulong stackTop = 0;
            ulong initialRsp = callerStackRsp;

            if (callerStackRsp == 0UL)
            {
                KernelStatus vmoStatus = VmoStore.CreateInternalLocked(task->TaskId, ThreadStackBytes, out stackVmoId);
                if (vmoStatus != KernelStatus.Ok)
                {
                    PhysicalAllocator.FreeFrame4K(xsavePhys);
                    TaskQuotaStore.RefundFramesLocked(quotaGroupId, 1UL);
                    TaskQuotaStore.RefundThreadsLocked(quotaGroupId, 1u);
                    TaskQuotaStore.ReleaseReferenceLocked(quotaGroupId);
                    return null;
                }

                ulong stackSlotOffset;
                ulong freeMask = ~task->StackSlotMask;
                if (freeMask != 0UL)
                {
                    int bit = KernelPlatform.TrailingZeroCount64(freeMask);
                    task->StackSlotMask |= 1UL << bit;
                    stackSlotIndex = (byte)bit;
                    stackSlotOffset = (ulong)(uint)bit;
                }
                else
                {
                    stackSlotOffset = 64UL + (ulong)(uint)slot;
                }

                guardBottom = StackWindowBase + (stackSlotOffset * StackSlotStride);
                stackBase = guardBottom + PageTables.Page4K;
                stackTop = stackBase + ThreadStackBytes;

                KernelStatus mapStatus = VmoStore.MapInternalByIdLocked(
                    task,
                    stackVmoId,
                    stackBase,
                    0,
                    ThreadStackBytes,
                    MapProt.Read | MapProt.Write,
                    allowSystemUserRange: true,
                    out _);
                if (mapStatus != KernelStatus.Ok)
                {
                    if (stackSlotIndex != NoBitmapStackSlot)
                    {
                        task->StackSlotMask &= ~(1UL << stackSlotIndex);
                    }
                    VmoStore.DestroyVmoByIdLocked(stackVmoId);
                    PhysicalAllocator.FreeFrame4K(xsavePhys);
                    TaskQuotaStore.RefundFramesLocked(quotaGroupId, 1UL);
                    TaskQuotaStore.RefundThreadsLocked(quotaGroupId, 1u);
                    TaskQuotaStore.ReleaseReferenceLocked(quotaGroupId);
                    return null;
                }
                initialRsp = ArchHal.ComputeInitialUserStackPointer(stackTop);
            }

            ThreadControlBlock* thread = GetThreadSlot(slot);
            uint nextGen = thread->ObjectGeneration + 1u;
            if (nextGen == 0u)
            {
                nextGen = 1u;
            }
            *thread = default;
            thread->ThreadId = (uint)(slot + 1);
            thread->OwnerTaskId = task->TaskId;
            thread->State = ThreadState.Ready;
            thread->ChargedQuotaGroupId = quotaGroupId;
            thread->ObjectGeneration = nextGen;
            thread->StackVmoId = stackVmoId;
            thread->HandleRefCount = 0;
            thread->SleepCredit = (ushort)TicklessPolicy.InitialSleepCredit;
            thread->WakeBoostPending = 0;
            thread->StackSlotIndex = stackSlotIndex;
            thread->XsaveAreaPhys = xsavePhys;
            thread->StackGuardBottomVirt = guardBottom;
            thread->StackBaseVirt = stackBase;
            thread->StackTopVirt = stackTop;
            thread->UserFsBase = 0;
            thread->UserGsBase = 0;
            ArchHal.InitializeThreadUserContext(&thread->Context, entryRip, initialRsp, arg0, arg1, argR14);

            task->ThreadCount++;
            return thread;
        }

        /// <summary>Reaps an exited thread slot whose handle reference count has reached zero while holding TaskLock.</summary>
        /// <param name="thread">Exited thread control block to return to the free pool.</param>
        private static void ReapThreadSlotLocked(ThreadControlBlock* thread)
        {
            uint quotaGroupId = thread->ChargedQuotaGroupId;
            TaskControlBlock* owner = TaskManager.GetTaskById(thread->OwnerTaskId);
            if (owner != null && owner->ThreadCount > 0)
            {
                owner->ThreadCount--;
            }
            uint bumpedGen = thread->ObjectGeneration + 1u;
            if (bumpedGen == 0u)
            {
                bumpedGen = 1u;
            }
            *thread = default;
            thread->ObjectGeneration = bumpedGen;
            thread->StackVmoId = NoStackVmo;
            thread->StackSlotIndex = NoBitmapStackSlot;
            if (quotaGroupId != 0u)
            {
                TaskQuotaStore.RefundThreadsLocked(quotaGroupId, 1u);
                TaskQuotaStore.ReleaseReferenceLocked(quotaGroupId);
            }
        }

        /// <summary>Marks <paramref name="thread"/> Exited, frees XSAVE and stack VMO frames, wakes thread waiters, and reaps immediately when unreferenced.</summary>
        /// <param name="thread">Thread that just unwound cleanly from <see cref="RunThread(ThreadControlBlock*, out uint)"/>.</param>
        /// <param name="expectedGeneration">Captured non-zero object generation preventing ABA corruption if destroyed or reused concurrently.</param>
        internal static void FinalizeExitedThread(ThreadControlBlock* thread, uint expectedGeneration)
        {
            if (thread == null || expectedGeneration == 0u)
            {
                return;
            }
            DeferredVmoRelease deferred = default;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                bool didExit = false;
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);

                TaskControlBlock* owner = thread->OwnerTaskId != 0u ? TaskManager.GetTaskById(thread->OwnerTaskId) : null;
                if (TicklessPolicy.ShouldFinalizeExitedThread(
                    (uint)thread->State,
                    thread->ObjectGeneration,
                    expectedGeneration,
                    TaskManager.IsTaskAliveLocked(owner)))
                {
                    uint tid = thread->ThreadId;
                    uint thGen = thread->ObjectGeneration;
                    thread->State = ThreadState.Exited;
                    if (thread->XsaveAreaPhys != 0)
                    {
                        VmoStore.EnqueueDeferredFrame(ref deferred, thread->XsaveAreaPhys);
                        thread->XsaveAreaPhys = 0;
                        TaskQuotaStore.RefundFramesLocked(thread->ChargedQuotaGroupId, 1UL);
                    }
                    if (thread->StackVmoId != NoStackVmo)
                    {
                        uint vmoId = thread->StackVmoId;
                        thread->StackVmoId = NoStackVmo;
                        VmoStore.DestroyVmoByIdLocked(vmoId, &deferred);
                    }
                    ReleaseStackSlotLocked(thread);
                    ChannelStore.CancelThreadWaitLocked(tid);
                    EventPortStore.NotifyThreadExitedVmoHeldLocked(tid, thGen);
                    if (thread->HandleRefCount == 0u)
                    {
                        ReapThreadSlotLocked(thread);
                    }
                    didExit = true;
                }

                IrqSpinLock.Release(vlk, vTok);
                if (didExit)
                {
                    ChannelStore.WakeSatisfiedWaitersLocked(CpuNative.Rdtsc());
                }
                IrqSpinLock.Release(tlk, tTok);
            }
            VmoStore.ExecuteDeferredRelease(ref deferred);
        }

        /// <summary>Decrements a thread's handle reference count when a Thread capability handle is closed, reaping exited slots immediately.</summary>
        /// <param name="threadId">One-based thread identifier.</param>
        /// <param name="targetGeneration">Expected thread object generation captured by the handle slot.</param>
        internal static void OnThreadHandleClosedLocked(uint threadId, uint targetGeneration)
        {
            ThreadControlBlock* th = GetThreadById(threadId);
            if (th == null || (targetGeneration != 0u && th->ObjectGeneration != targetGeneration))
            {
                return;
            }
            if (th->HandleRefCount > 0u)
            {
                th->HandleRefCount--;
            }
            if (th->HandleRefCount == 0u && th->State == ThreadState.Exited)
            {
                ReapThreadSlotLocked(th);
            }
        }

        /// <summary>Frees every thread control block and XSAVE buffer owned by <paramref name="taskId"/> while holding TaskLock.</summary>
        /// <param name="taskId">One-based identifier of the task being destroyed.</param>
        internal static void DestroyTaskThreadsLocked(uint taskId)
        {
            for (int i = 0; i < MaxThreads; i++)
            {
                ThreadControlBlock* th = GetThreadSlot(i);
                if (th->State != ThreadState.Free && th->OwnerTaskId == taskId)
                {
                    uint quotaGroupId = th->ChargedQuotaGroupId;
                    ChannelStore.CancelThreadWaitLocked(th->ThreadId);
                    EventPortStore.NotifyThreadExitedLocked(th->ThreadId, th->ObjectGeneration);
                    if (th->XsaveAreaPhys != 0)
                    {
                        PhysicalAllocator.FreeFrame4K(th->XsaveAreaPhys);
                        th->XsaveAreaPhys = 0;
                        TaskQuotaStore.RefundFramesLocked(quotaGroupId, 1UL);
                    }
                    uint bumpedGen = th->ObjectGeneration + 1u;
                    if (bumpedGen == 0u)
                    {
                        bumpedGen = 1u;
                    }
                    *th = default;
                    th->ObjectGeneration = bumpedGen;
                    th->StackVmoId = NoStackVmo;
                    th->StackSlotIndex = NoBitmapStackSlot;
                    if (quotaGroupId != 0u)
                    {
                        TaskQuotaStore.RefundThreadsLocked(quotaGroupId, 1u);
                        TaskQuotaStore.ReleaseReferenceLocked(quotaGroupId);
                    }
                }
            }
            TaskControlBlock* ownerTask = TaskManager.GetTaskById(taskId);
            if (ownerTask != null)
            {
                ownerTask->StackSlotMask = 0UL;
            }
        }

        /// <summary>Returns a thread's per-task bitmap stack slot to its owning task while holding TaskLock.</summary>
        /// <param name="thread">Thread whose kernel-allocated stack has already been destroyed.</param>
        private static void ReleaseStackSlotLocked(ThreadControlBlock* thread)
        {
            byte idx = thread->StackSlotIndex;
            if (idx != NoBitmapStackSlot)
            {
                TaskControlBlock* owner = TaskManager.GetTaskById(thread->OwnerTaskId);
                if (owner != null)
                {
                    owner->StackSlotMask &= ~(1UL << idx);
                }
                thread->StackSlotIndex = NoBitmapStackSlot;
            }
        }

        /// <summary>Verifies that a caller-supplied Ring-3 stack has a writable top page and an unmapped lower guard page within 256 KB.</summary>
        /// <param name="taskPml4Phys">Physical address of the target task PML4.</param>
        /// <param name="stackRsp">Caller-supplied initial Ring-3 RSP.</param>
        /// <returns>True when the stack is writable and bounded below by an unmapped guard page.</returns>
        private static bool HasValidCallerStackAndGuard(ulong taskPml4Phys, ulong stackRsp)
        {
            ulong topAddr = stackRsp - 8UL;
            if (!PageTables.IsUserWritableAddress(taskPml4Phys, topAddr))
            {
                return false;
            }
            ulong pageAddr = topAddr & ~(PageTables.Page4K - 1UL);
            for (uint i = 1u; i <= CallerStackGuardScanPages; i++)
            {
                if (pageAddr < PageTables.UserVirtMin + PageTables.Page4K)
                {
                    return true;
                }
                pageAddr -= PageTables.Page4K;
                if (!PageTables.TryLookupUserPte(taskPml4Phys, pageAddr, out _))
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>Spawns a new preemptive Ring-3 thread in <paramref name="taskHandle"/> (or <paramref name="caller"/> when 0) and schedules it across SMP cores (Call 7).</summary>
        /// <param name="caller">Task invoking ThreadSpawn.</param>
        /// <param name="taskHandle">Target task handle with Manage rights, or 0 for <paramref name="caller"/> itself.</param>
        /// <param name="entryRip">Ring-3 entry instruction pointer mapped executable in the target address space.</param>
        /// <param name="stackRsp">Optional explicit Ring-3 stack pointer, or 0 to use the kernel-allocated guard-paged 16 KB stack VMO.</param>
        /// <param name="arg0">Initial RDI argument delivered to the spawned thread.</param>
        /// <param name="outThreadHandle">Receives the packed capability handle to the newly spawned thread.</param>
        /// <param name="extraArg4">Reserved argument 4 (must be zero).</param>
        /// <param name="extraArg5">Reserved argument 5 (must be zero).</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus SpawnUserThread(
            TaskControlBlock* caller,
            ulong taskHandle,
            ulong entryRip,
            ulong stackRsp,
            ulong arg0,
            out ulong outThreadHandle,
            ulong extraArg4 = 0UL,
            ulong extraArg5 = 0UL)
        {
            if (extraArg4 != 0UL || extraArg5 != 0UL)
            {
                outThreadHandle = 0;
                return KernelStatus.InvalidArgument;
            }
            return SpawnUserThread(caller, taskHandle, entryRip, stackRsp, arg0, out outThreadHandle, out _, out _);
        }

        /// <summary>Spawns a new preemptive Ring-3 thread in <paramref name="taskHandle"/> (or <paramref name="caller"/> when 0), returning its thread identifier and generation for direct-handoff scheduling.</summary>
        /// <param name="caller">Task invoking ThreadSpawn.</param>
        /// <param name="taskHandle">Target task handle with Manage rights, or 0 for <paramref name="caller"/> itself.</param>
        /// <param name="entryRip">Ring-3 entry instruction pointer mapped executable in the target address space.</param>
        /// <param name="stackRsp">Optional explicit Ring-3 stack pointer, or 0 to use the kernel-allocated guard-paged 16 KB stack VMO.</param>
        /// <param name="arg0">Initial RDI argument delivered to the spawned thread.</param>
        /// <param name="outThreadHandle">Receives the packed capability handle to the newly spawned thread.</param>
        /// <param name="spawnedThreadId">Receives the one-based thread identifier on success, or 0.</param>
        /// <param name="spawnedThreadGen">Receives the thread object generation on success, or 0.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus SpawnUserThread(
            TaskControlBlock* caller,
            ulong taskHandle,
            ulong entryRip,
            ulong stackRsp,
            ulong arg0,
            out ulong outThreadHandle,
            out uint spawnedThreadId,
            out uint spawnedThreadGen)
        {
            outThreadHandle = 0;
            spawnedThreadId = 0u;
            spawnedThreadGen = 0u;
            if (caller == null || entryRip < PageTables.UserVirtMin || entryRip >= VmoStore.UserMapMax)
            {
                return KernelStatus.InvalidArgument;
            }
            if (stackRsp != 0 && ((stackRsp & 7UL) != 0UL || stackRsp < PageTables.UserVirtMin + 64UL || stackRsp >= VmoStore.SystemUserMapMax))
            {
                return KernelStatus.InvalidArgument;
            }

            ThreadControlBlock* spawned = null;
            uint targetCpu = 0;

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);

                if (!TaskManager.IsTaskAliveLocked(caller))
                {
                    IrqSpinLock.Release(vlk, vTok);
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.InvalidHandle;
                }

                TaskControlBlock* targetTask = caller;
                if (taskHandle != 0)
                {
                    if (!TaskManager.TryResolveHandleLocked(caller, taskHandle, ObjectKind.Task, out CapabilitySlot* tSlot))
                    {
                        IrqSpinLock.Release(vlk, vTok);
                        IrqSpinLock.Release(tlk, tTok);
                        return KernelStatus.InvalidHandle;
                    }
                    if ((tSlot->Rights & RightsMask.Manage) == 0)
                    {
                        IrqSpinLock.Release(vlk, vTok);
                        IrqSpinLock.Release(tlk, tTok);
                        return KernelStatus.AccessDenied;
                    }
                    targetTask = TaskManager.GetTaskById(tSlot->ObjectId);
                    if (!TaskManager.IsTaskAliveLocked(targetTask) ||
                        targetTask->ObjectGeneration != tSlot->TargetGeneration)
                    {
                        IrqSpinLock.Release(vlk, vTok);
                        IrqSpinLock.Release(tlk, tTok);
                        return KernelStatus.InvalidHandle;
                    }
                }

                if (!PageTables.IsUserExecutableAddress(targetTask->Pml4Physical, entryRip))
                {
                    IrqSpinLock.Release(vlk, vTok);
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.InvalidArgument;
                }
                if (stackRsp != 0 && !HasValidCallerStackAndGuard(targetTask->Pml4Physical, stackRsp))
                {
                    IrqSpinLock.Release(vlk, vTok);
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.InvalidArgument;
                }

                spawned = CreateThreadLocked(targetTask, entryRip, stackRsp, arg0, 0, 0);
                if (spawned == null)
                {
                    IrqSpinLock.Release(vlk, vTok);
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.OutOfMemory;
                }

                if (!TaskManager.TryInsertHandleWithTargetGenLocked(
                    caller,
                    ObjectKind.Thread,
                    RightsMask.AllThread,
                    spawned->ThreadId,
                    spawned->ObjectGeneration,
                    0,
                    incrementThreadRef: true,
                    out outThreadHandle,
                    out _))
                {
                    if (spawned->XsaveAreaPhys != 0)
                    {
                        PhysicalAllocator.FreeFrame4K(spawned->XsaveAreaPhys);
                        spawned->XsaveAreaPhys = 0;
                        TaskQuotaStore.RefundFramesLocked(spawned->ChargedQuotaGroupId, 1UL);
                    }
                    if (spawned->StackVmoId != NoStackVmo)
                    {
                        uint vmoId = spawned->StackVmoId;
                        spawned->StackVmoId = NoStackVmo;
                        VmoStore.DestroyVmoByIdLocked(vmoId);
                    }
                    ReleaseStackSlotLocked(spawned);
                    ReapThreadSlotLocked(spawned);
                    IrqSpinLock.Release(vlk, vTok);
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.OutOfMemory;
                }

                uint online = CpuLocal.OnlineCpuCount > 0 ? CpuLocal.OnlineCpuCount : 1u;
                targetCpu = _nextSpawnCpuCursor % online;
                _nextSpawnCpuCursor++;
                spawnedThreadId = spawned->ThreadId;
                spawnedThreadGen = spawned->ObjectGeneration;

                if (CpuLocal.IsInitialized)
                {
                    ThreadControlBlock* callerThread = (ThreadControlBlock*)CpuLocal.Current()->CurrentThread;
                    if (callerThread == null ||
                        !TicklessPolicy.IsEffectiveSleepCreditExhausted(
                            callerThread->SleepCredit,
                            callerThread->ConsumedSliceCycles,
                            callerThread->LastDispatchTsc,
                            ArchHal.ReadCycleCounter(),
                            Scheduler.QuantumTscTicks))
                    {
                        spawned->WakeBoostPending = 1;
                    }
                }

                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
            }

            Scheduler.SubmitThread(spawned, targetCpu);
            return KernelStatus.Ok;
        }

        /// <summary>Saves extended SIMD and TLS state into <paramref name="thread"/>.</summary>
        /// <param name="thread">Target thread receiving saved hardware state.</param>
        /// <param name="savedXmm0To5">Optional pointer to volatile SIMD lanes saved on kernel entry.</param>
        internal static void SaveThreadExtendedState(ThreadControlBlock* thread, byte* savedXmm0To5)
        {
            ArchHal.SaveThreadExtendedState(thread, savedXmm0To5);
        }

        /// <summary>Restores extended SIMD and TLS state from <paramref name="thread"/> prior to Ring-3 dispatch.</summary>
        /// <param name="thread">Target thread whose saved SIMD and TLS state is loaded into the processor.</param>
        private static void RestoreThreadExtendedState(ThreadControlBlock* thread)
        {
            ArchHal.RestoreThreadExtendedState(thread);
        }

        /// <summary>Dispatches <paramref name="thread"/> into Ring 3 on the current processor with atomic ActiveCpuMask admission and post-CR3 teardown.</summary>
        /// <param name="thread">The ready thread to execute.</param>
        /// <returns>A <see cref="ThreadRunOutcome"/> describing why execution returned to the kernel scheduler.</returns>
        internal static ThreadRunOutcome RunThread(ThreadControlBlock* thread)
        {
            return RunThread(thread, out _);
        }

        /// <summary>Dispatches <paramref name="thread"/> into Ring 3 on the current processor and returns its captured generation counter.</summary>
        /// <param name="thread">The ready thread to execute.</param>
        /// <param name="executedGeneration">Receives the thread's <see cref="ThreadControlBlock.ObjectGeneration"/> captured under TaskLock.</param>
        /// <returns>A <see cref="ThreadRunOutcome"/> describing why execution returned to the kernel scheduler.</returns>
        internal static ThreadRunOutcome RunThread(ThreadControlBlock* thread, out uint executedGeneration)
        {
            ThreadRunOutcome outcome = RunThread(thread, expectedGeneration: 0u, deferActiveCpuClear: false, out executedGeneration, out _);
            return outcome;
        }

        /// <summary>Dispatches <paramref name="thread"/> into Ring 3 with optional generation verification and deferred ActiveCpuMask release.</summary>
        /// <param name="thread">The ready thread to execute.</param>
        /// <param name="expectedGeneration">Non-zero expected <see cref="ThreadControlBlock.ObjectGeneration"/> validated under TaskLock, or 0 to skip.</param>
        /// <param name="deferActiveCpuClear">True to leave <see cref="TaskControlBlock.ActiveCpuMask"/> set on return so the scheduler can close enqueue TOCTOU windows.</param>
        /// <param name="executedGeneration">Receives the thread's <see cref="ThreadControlBlock.ObjectGeneration"/> captured under TaskLock.</param>
        /// <param name="activeTask">Receives the owning <see cref="TaskControlBlock"/> when <paramref name="deferActiveCpuClear"/> leaves ActiveCpuMask set, or null otherwise.</param>
        /// <param name="previousActiveTask">Optional previous task whose ActiveCpuMask bit is still held on this core during direct handoff.</param>
        /// <returns>A <see cref="ThreadRunOutcome"/> describing why execution returned to the kernel scheduler.</returns>
        internal static ThreadRunOutcome RunThread(
            ThreadControlBlock* thread,
            uint expectedGeneration,
            bool deferActiveCpuClear,
            out uint executedGeneration,
            out TaskControlBlock* activeTask,
            TaskControlBlock* previousActiveTask = null)
        {
            executedGeneration = 0u;
            activeTask = null;
            CpuLocalData* cpu = CpuLocal.Current();
            uint cpuId = cpu->CpuId;
            int activeCpuWords = CpuMask.ActiveWordCount(KernelPlatform.GetOnlineCpuCount());
            TaskControlBlock* task;
            uint taskId;
            uint taskGen;
            ulong taskCr3;
            ulong taskEpoch;
            bool isPicoTask;

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                if (thread == null || thread->State != ThreadState.Ready ||
                    (expectedGeneration != 0u && thread->ObjectGeneration != expectedGeneration))
                {
                    if (previousActiveTask != null)
                    {
                        ReleaseTaskActiveCpuWhileTaskLocked(previousActiveTask, cpuId, activeCpuWords);
                    }
                    IrqSpinLock.Release(tlk, tok);
                    return ThreadRunOutcome.Skipped;
                }
                task = TaskManager.GetTaskById(thread->OwnerTaskId);
                if (task == null || (task->State != TaskState.Ready && task->State != TaskState.Running))
                {
                    if (previousActiveTask != null)
                    {
                        ReleaseTaskActiveCpuWhileTaskLocked(previousActiveTask, cpuId, activeCpuWords);
                    }
                    ThreadRunOutcome rejected = task != null && task->State == TaskState.Frozen
                        ? ThreadRunOutcome.FrozenOnFault
                        : ThreadRunOutcome.KilledOnFault;
                    IrqSpinLock.Release(tlk, tok);
                    return rejected;
                }

                if (previousActiveTask != null && previousActiveTask != task)
                {
                    ReleaseTaskActiveCpuWhileTaskLocked(previousActiveTask, cpuId, activeCpuWords);
                }

                executedGeneration = thread->ObjectGeneration;
                if (previousActiveTask != task)
                {
                    CpuMask.AtomicSet(&task->ActiveCpuMask, cpuId);
                }
                CpuMask.AtomicSet(&task->EverLoadedCpuMask, cpuId);
                task->State = TaskState.Running;
                thread->State = ThreadState.Running;
                taskId = task->TaskId;
                taskGen = task->ObjectGeneration;
                taskCr3 = task->Pml4Physical;
                taskEpoch = task->Pml4MutationEpoch;
                isPicoTask = (task->Flags & TaskFlags.PicoProcess) != 0;
                IrqSpinLock.Release(tlk, tok);
            }

            cpu->CurrentThread = (ulong)thread;
            cpu->CurrentTask = (ulong)task;
            cpu->ActiveCr3 = taskCr3;
            cpu->ReschedPending = 0;
            ulong dispatchCr3 = ArchHal.PrepareTaskDispatchCr3(cpu, taskId, taskGen, taskCr3, taskEpoch, isPicoTask);

            RestoreThreadExtendedState(thread);
            thread->WakeBoostPending = 0;
            ulong dispatchStartTsc = ArchHal.ReadCycleCounter();
            thread->LastDispatchTsc = dispatchStartTsc;
            int outcome = CpuNative.DispatchThread(&thread->Context, dispatchCr3);
            ulong dispatchEndTsc = ArchHal.ReadCycleCounter();
            cpu->ReschedPending = 0;

            if (!TicklessPolicy.ShouldTouchThreadAfterDispatch(cpu->CurrentThread, cpu->CurrentTask))
            {
                cpu->UserTlsCacheValid = 0;
                return (ThreadRunOutcome)outcome;
            }
            if (outcome == (int)ThreadRunOutcome.Exited || outcome == (int)ThreadRunOutcome.KilledOnFault)
            {
                cpu->UserTlsCacheValid = 0;
            }

            thread->LastDispatchTsc = 0UL;
            bool accountBurst = TicklessPolicy.ShouldAccountBurstAfterDispatch(outcome);
            if (accountBurst)
            {
                ulong elapsedCycles = dispatchEndTsc >= dispatchStartTsc ? (dispatchEndTsc - dispatchStartTsc) : 0UL;
                uint credit = thread->SleepCredit;
                ulong consumed = thread->ConsumedSliceCycles;
                ulong accumSleep = thread->AccumulatedSleepCycles;
                TicklessPolicy.AccountCpuBurst(elapsedCycles, Scheduler.QuantumTscTicks, ref credit, ref consumed, ref accumSleep);
                thread->SleepCredit = (ushort)credit;
                thread->ConsumedSliceCycles = consumed;
                thread->AccumulatedSleepCycles = accumSleep;
            }

            ArchHal.ClearTaskDispatchCr3(cpu);
            cpu->CurrentThread = 0;
            cpu->CurrentTask = 0;
            cpu->ActiveCr3 = PageTables.Pml4Physical;

            if (accountBurst && deferActiveCpuClear)
            {
                activeTask = task;
            }
            else if (accountBurst)
            {
                ReleaseTaskActiveCpu(task, cpuId, activeCpuWords);
            }
            else
            {
                CpuMask.AtomicClear(&task->ActiveCpuMask, cpuId);
            }

            return (ThreadRunOutcome)outcome;
        }

        /// <summary>Clears <paramref name="cpuId"/> from <paramref name="task"/> ActiveCpuMask and transitions Running to Ready when empty while TaskLock is already held.</summary>
        /// <param name="task">Task whose ActiveCpuMask entry is released.</param>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <param name="activeCpuWords">Active CPU mask word count.</param>
        private static void ReleaseTaskActiveCpuWhileTaskLocked(TaskControlBlock* task, uint cpuId, int activeCpuWords)
        {
            if (task == null)
            {
                return;
            }
            CpuMask.AtomicClear(&task->ActiveCpuMask, cpuId);
            if (task->State == TaskState.Running && CpuMask.IsEmptyFenced(&task->ActiveCpuMask, activeCpuWords))
            {
                task->State = TaskState.Ready;
            }
        }

        /// <summary>Re-enqueues a yielded or preempted thread and releases <paramref name="activeTask"/>'s ActiveCpuMask bit under a single TaskLock acquisition.</summary>
        /// <param name="thread">Thread control block returning from dispatch.</param>
        /// <param name="activeTask">Task whose ActiveCpuMask entry is released.</param>
        /// <param name="outcome">Completed <see cref="ThreadRunOutcome"/>.</param>
        /// <param name="executedGeneration">Non-zero object generation captured before dispatching <paramref name="thread"/>.</param>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <param name="activeCpuWords">Active CPU mask word count.</param>
        internal static void RequeueAndReleaseActiveCpu(
            ThreadControlBlock* thread,
            TaskControlBlock* activeTask,
            ThreadRunOutcome outcome,
            uint executedGeneration,
            uint cpuId,
            int activeCpuWords)
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                if (thread != null && executedGeneration != 0u)
                {
                    TaskControlBlock* owner = thread->OwnerTaskId != 0u ? TaskManager.GetTaskById(thread->OwnerTaskId) : null;
                    if (thread->ThreadId != 0u &&
                        TicklessPolicy.ShouldRequeueAfterDispatch(
                            (int)outcome,
                            (uint)thread->State,
                            thread->ObjectGeneration,
                            executedGeneration,
                            TaskManager.IsTaskAliveLocked(owner)))
                    {
                        TicklessPolicy.Enqueue(cpuId, thread->ThreadId);
                    }
                }
                if (activeTask != null)
                {
                    ReleaseTaskActiveCpuWhileTaskLocked(activeTask, cpuId, activeCpuWords);
                }
                IrqSpinLock.Release(tlk, tok);
            }
        }

        /// <summary>Clears <paramref name="cpuId"/> from <paramref name="task"/> ActiveCpuMask and transitions Running to Ready when empty.</summary>
        /// <param name="task">Task whose ActiveCpuMask entry is released.</param>
        /// <param name="cpuId">Zero-based logical processor identifier.</param>
        /// <param name="activeCpuWords">Active CPU mask word count.</param>
        internal static void ReleaseTaskActiveCpu(TaskControlBlock* task, uint cpuId, int activeCpuWords)
        {
            if (task == null)
            {
                return;
            }
            uint taskGen = task->ObjectGeneration;
            CpuMask.AtomicClear(&task->ActiveCpuMask, cpuId);
            if (task->State == TaskState.Running && CpuMask.IsEmptyFenced(&task->ActiveCpuMask, activeCpuWords))
            {
                fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
                {
                    SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                    if (task->ObjectGeneration == taskGen &&
                        task->State == TaskState.Running &&
                        CpuMask.IsEmptyFenced(&task->ActiveCpuMask, activeCpuWords))
                    {
                        task->State = TaskState.Ready;
                    }
                    IrqSpinLock.Release(tlk, tok);
                }
            }
        }

        /// <summary>Re-enqueues a yielded or preempted thread onto <paramref name="cpuId"/> atomically under TaskLock only when its generation and live task state still match.</summary>
        /// <param name="thread">Thread control block that just returned from <see cref="RunThread(ThreadControlBlock*, out uint)"/>.</param>
        /// <param name="outcome">Completed <see cref="ThreadRunOutcome"/>.</param>
        /// <param name="executedGeneration">Non-zero object generation captured before dispatching <paramref name="thread"/>.</param>
        /// <param name="cpuId">Destination logical processor runqueue index.</param>
        internal static void RequeueIfStillReady(ThreadControlBlock* thread, ThreadRunOutcome outcome, uint executedGeneration, uint cpuId)
        {
            if (thread == null || executedGeneration == 0u)
            {
                return;
            }
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                TaskControlBlock* owner = thread->OwnerTaskId != 0u ? TaskManager.GetTaskById(thread->OwnerTaskId) : null;
                if (thread->ThreadId != 0u &&
                    TicklessPolicy.ShouldRequeueAfterDispatch(
                        (int)outcome,
                        (uint)thread->State,
                        thread->ObjectGeneration,
                        executedGeneration,
                        TaskManager.IsTaskAliveLocked(owner)))
                {
                    TicklessPolicy.Enqueue(cpuId, thread->ThreadId);
                }
                IrqSpinLock.Release(tlk, tok);
            }
        }

        /// <summary>Preempts the currently running Ring-3 thread from a Local APIC timer or reschedule ISR, preserving XSAVEOPT, FS/GS, and TrapFrame state.</summary>
        /// <param name="frame">Pointer to the full 22-qword hardware <see cref="TrapFrame"/> pushed by boot_trap.S.</param>
        /// <param name="savedXmm0To5">Pointer to 96 bytes holding caller XMM0..XMM5 lanes saved on ISR entry.</param>
        internal static void PreemptFromInterrupt(TrapFrame* frame, byte* savedXmm0To5)
        {
            CpuLocalData* cpu = CpuLocal.Current();
            ThreadControlBlock* thread = (ThreadControlBlock*)cpu->CurrentThread;
            TaskControlBlock* task = (TaskControlBlock*)cpu->CurrentTask;
            if (thread == null || task == null)
            {
                return;
            }

            SaveThreadExtendedState(thread, savedXmm0To5);
            thread->Context = *frame;
            cpu->PreemptCount++;

            if (task->State == TaskState.Killed || task->State == TaskState.Stopping)
            {
                thread->State = ThreadState.Exited;
                CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.KilledOnFault, ArchHal.GetKernelSchedulerCr3());
                return;
            }
            if (task->State == TaskState.Frozen)
            {
                thread->State = ThreadState.Frozen;
                CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.FrozenOnFault, ArchHal.GetKernelSchedulerCr3());
                return;
            }

            thread->State = ThreadState.Ready;
            CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.Preempted, ArchHal.GetKernelSchedulerCr3());
        }

        /// <summary>Handles a synchronous Ring-3 CPU exception (vector &lt; 32) by switching off the task CR3 and freezing or killing the task safely.</summary>
        /// <param name="frame">Pointer to the saved hardware <see cref="TrapFrame"/>.</param>
        /// <param name="savedXmm0To5">Pointer to 96 bytes holding caller XMM0..XMM5 lanes saved on ISR entry.</param>
        internal static void HandleRing3Exception(TrapFrame* frame, byte* savedXmm0To5)
        {
            CpuLocalData* cpu = CpuLocal.Current();
            ThreadControlBlock* thread = (ThreadControlBlock*)cpu->CurrentThread;
            TaskControlBlock* task = (TaskControlBlock*)cpu->CurrentTask;
            if (thread == null || task == null)
            {
                KernelPlatform.Panic("Ring-3 exception with null CpuLocal CurrentThread or CurrentTask");
                return;
            }

            if (ArchHal.TryHandleArchUserException(task, thread, frame))
            {
                return;
            }

            if ((task->Flags & TaskFlags.PicoProcess) != 0 &&
                thread->PicoFaultHandlerRip != 0UL)
            {
                ArchHal.ExtractUserFaultInfo(frame, out _, out _, out _, out ulong reflectFaultAddr);
                if (PicoTrap.TryReflectException(
                    task,
                    thread->PicoFaultHandlerRip,
                    thread->PicoFaultFrameVaddr,
                    thread->PicoFaultMask,
                    reflectFaultAddr,
                    frame))
                {
                    return;
                }
            }

            SaveThreadExtendedState(thread, savedXmm0To5);
            TrapFrame localFrame = *frame;
            thread->Context = localFrame;

            ArchHal.ExtractUserFaultInfo(&localFrame, out uint faultKind, out uint extraCode, out ulong faultRip, out ulong faultAddr);
            uint faultingThreadId = thread->ThreadId;
            bool freeze = (task->Flags & TaskFlags.FreezeOnFault) != 0;
            uint expectedTaskGen = task->ObjectGeneration;
            FaultRecord localFault = new FaultRecord
            {
                FaultingTask = task->FaultCorrelationId != 0 ? task->FaultCorrelationId : task->TaskId,
                FaultKind = faultKind,
                ExtraCode = extraCode,
                FaultRip = faultRip,
                FaultAddress = faultAddr,
                FrozenStateHandle = 0
            };

            ArchHal.ClearTaskDispatchCr3(cpu);
            CpuNative.WriteCr3(ArchHal.GetKernelSchedulerCr3());
            cpu->ActiveCr3 = PageTables.Pml4Physical;
            cpu->CurrentThread = 0;
            cpu->CurrentTask = 0;
            CpuMask.AtomicClear(&task->ActiveCpuMask, cpu->CpuId);

            TaskManager.StopOrFreezeTask(task, expectedTaskGen, freeze, &localFrame, faultingThreadId, in localFault);

            ThreadRunOutcome outcome = freeze ? ThreadRunOutcome.FrozenOnFault : ThreadRunOutcome.KilledOnFault;
            CpuNative.ReturnToCpuScheduler((int)outcome, ArchHal.GetKernelSchedulerCr3());
        }

        /// <summary>Validates and binds a per-thread Pico-process trap handler and VMO trap-frame address (Call 11).</summary>
        /// <param name="caller">Calling Ring-3 task requiring <see cref="TaskFlags.PicoProcess"/>.</param>
        /// <param name="thread">Active thread registering its trap reflection target.</param>
        /// <param name="trapHandlerRip">User-executable Ring-3 trap handler instruction pointer.</param>
        /// <param name="trapFrameVaddr">8-byte-aligned single-page user-writable <see cref="PicoTrapFrame"/> virtual address.</param>
        /// <param name="extraArg2">Optional Ring-3 executable synchronous fault handler RIP, or 0 to disable.</param>
        /// <param name="extraArg3">Optional single-page user-writable <see cref="PicoFaultFrame"/> virtual address, or 0 to disable.</param>
        /// <param name="extraArg4">Optional bitmask of reflectable synchronous faults, or 0 to disable.</param>
        /// <param name="extraArg5">Reserved argument 5 (must be zero).</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus RegisterPicoTrap(
            TaskControlBlock* caller,
            ThreadControlBlock* thread,
            ulong trapHandlerRip,
            ulong trapFrameVaddr,
            ulong extraArg2,
            ulong extraArg3,
            ulong extraArg4,
            ulong extraArg5)
        {
            if (caller == null || thread == null || extraArg5 != 0UL)
            {
                return KernelStatus.InvalidArgument;
            }

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);

                KernelStatus status;
                if (!TaskManager.IsTaskAliveLocked(caller) ||
                    thread->OwnerTaskId != caller->TaskId)
                {
                    status = KernelStatus.InvalidHandle;
                }
                else
                {
                    status = PicoTrap.ValidateRegistrationAndResolve(caller->Flags, caller->Pml4Physical, trapHandlerRip, trapFrameVaddr, out ulong framePhys);
                    if (status == KernelStatus.Ok)
                    {
                        status = PicoTrap.ValidateFaultRegistration(
                            caller->Flags,
                            caller->Pml4Physical,
                            trapFrameVaddr,
                            extraArg2,
                            extraArg3,
                            extraArg4,
                            extraArg5);
                    }
                    if (status == KernelStatus.Ok)
                    {
                        thread->PicoTrapHandlerRip = trapHandlerRip;
                        thread->PicoTrapFrameVaddr = trapFrameVaddr;
                        thread->PicoFaultHandlerRip = extraArg2;
                        thread->PicoFaultFrameVaddr = extraArg3;
                        thread->PicoFaultMask = extraArg4;
                        thread->CachedPicoEpoch = caller->Pml4MutationEpoch;
                        thread->CachedPicoFramePhys = framePhys;
                        thread->CachedPicoStackPage = 0UL;
                    }
                }

                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Populates a thread's resume <see cref="TrapFrame"/> from a Ring-3 <see cref="SyscallFrame"/> prior to yielding or blocking.</summary>
        /// <param name="thread">Thread control block receiving the saved register snapshot.</param>
        /// <param name="frame">Active syscall register frame.</param>
        /// <param name="returnStatus">Default status stored in the primary return register when resumed.</param>
        internal static void PopulateSyscallResumeContext(ThreadControlBlock* thread, SyscallFrame* frame, KernelStatus returnStatus)
        {
            ArchHal.PopulateSyscallResumeContext(&thread->Context, frame, returnStatus);
        }
    }
}
