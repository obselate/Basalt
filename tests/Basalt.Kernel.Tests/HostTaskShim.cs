using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Sync;

namespace Basalt.Kernel.Tasks
{
    /// <summary>Host-test mirror of the Ring-0 task lifecycle states.</summary>
    internal enum TaskState : uint
    {
        /// <summary>Slot is unused and available for allocation.</summary>
        Free = 0,

        /// <summary>Task is ready for execution.</summary>
        Ready = 1,

        /// <summary>Task is active.</summary>
        Running = 2,

        /// <summary>Task is frozen after a fault.</summary>
        Frozen = 3,

        /// <summary>Task was killed on fault.</summary>
        Killed = 4,

        /// <summary>Task is draining remote cores prior to reclamation.</summary>
        Stopping = 5
    }

    /// <summary>Host-test task control block layout matching the fields accessed by VmoStore, PeImageLoader, ChannelStore, and KernelAudit.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct TaskControlBlock
    {
        /// <summary>One-based task identifier (0 when free).</summary>
        internal uint TaskId;

        /// <summary>Current task lifecycle state.</summary>
        internal TaskState State;

        /// <summary>Policy flags for fault handling and isolation mode.</summary>
        internal TaskFlags Flags;

        /// <summary>Count of live threads attached to this task.</summary>
        internal uint ThreadCount;

        /// <summary>Monotonically incremented generation counter preventing stale Task handle aliasing across slot reuse.</summary>
        internal uint ObjectGeneration;

        /// <summary>Optional one-based IPC channel endpoint receiving FaultRecords on unhandled exceptions.</summary>
        internal uint SupervisorFaultEndpointId;

        /// <summary>Expected endpoint generation binding <see cref="SupervisorFaultEndpointId"/> to its lifetime.</summary>
        internal uint SupervisorFaultEndpointGen;

        /// <summary>Non-zero for root tasks not requiring an external parent management capability handle.</summary>
        internal uint IsRootTask;

        /// <summary>Count of active close or destroy callers pinned to this generation until teardown completes.</summary>
        internal uint PendingCloseWaiters;

        /// <summary>Task object generation of the active or most recently completed two-phase teardown.</summary>
        internal uint TeardownGeneration;

        /// <summary>Managed thread identifier currently executing two-phase teardown on this slot.</summary>
        internal uint TeardownOwnerId;

        /// <summary>Bitmask tracking active teardown and hardware failure state.</summary>
        internal uint TeardownFlags;

        /// <summary>Stable 64-bit launch correlation identifier emitted in <see cref="FaultRecord.FaultingTask"/>.</summary>
        internal ulong FaultCorrelationId;

        /// <summary>Bitmask of logical CPUs currently holding this task's CR3.</summary>
        internal ulong ActiveCpuMask;

        /// <summary>Physical address of the task private PML4 table.</summary>
        internal ulong Pml4Physical;

        /// <summary>Simulated physical address of the task trampoline frame.</summary>
        internal ulong TrampolinePhys;

        /// <summary>Simulated physical address of an optional single-page raw code frame, or 0.</summary>
        internal ulong CodePhys;

        /// <summary>Fixed array of 128 16-byte <see cref="CapabilitySlot"/> records.</summary>
        internal fixed byte HandleSlots[128 * 16];
    }

    /// <summary>Static storage buffer holding up to 32 host-test <see cref="TaskControlBlock"/> entries.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct TaskTableStorage
    {
        /// <summary>Raw byte backing store sized for 32 task control blocks.</summary>
        internal fixed byte Bytes[32 * 2240];
    }

    /// <summary>Provides the host-test task and capability-table harness delegating slot logic to shared <see cref="CapabilityTableOps"/>.</summary>
    internal static unsafe class TaskManager
    {
        /// <summary>Maximum number of concurrent tasks supported.</summary>
        internal const int MaxTasks = 32;

        /// <summary>Maximum number of capability handle slots per task.</summary>
        internal const int MaxHandlesPerTask = 128;

        /// <summary>Teardown flag bit indicating two-phase teardown is currently executing for <see cref="TaskControlBlock.TeardownGeneration"/>.</summary>
        internal const uint FlagTeardownInProgress = 1u;

        /// <summary>Teardown flag bit recording that a hardware IOMMU invalidation timed out during teardown.</summary>
        internal const uint FlagTeardownFailed = 2u;

        /// <summary>Optional test callback invoked outside <see cref="TaskLock"/> during the two-phase Stopping drain window.</summary>
        internal static System.Action OnStoppingDrainWindow;

        /// <summary>Rank-1 IRQ-safe ticket spinlock protecting host-test task and capability handle tables.</summary>
        internal static TicketSpinLock TaskLock;

        /// <summary>Rank-2 ticket spinlock exercised in <see cref="DeliverWaitWakeup"/> to enforce Ring-0 scheduler lock order in host tests.</summary>
        private static TicketSpinLock _hostSchedulerLock;

        /// <summary>Static storage for host-test task control blocks.</summary>
        internal static TaskTableStorage Tasks;

        /// <summary>Bitmask of simulated thread IDs (1..64) marked exited for host WaitSetWait tests.</summary>
        internal static ulong HostExitedThreadMask;

        /// <summary>Simulated generation counters for host thread IDs (1..128) used to verify K08 generation checks.</summary>
        internal static readonly uint[] HostThreadGenerations = new uint[128];

        /// <summary>Most recent thread ID woken by <see cref="DeliverWaitWakeup"/> during host tests.</summary>
        internal static uint LastWokenThreadId;

        /// <summary>Most recent wait completion status recorded by <see cref="DeliverWaitWakeup"/> during host tests.</summary>
        internal static KernelStatus LastWokenStatus;

        /// <summary>Most recent signaled handle index recorded by <see cref="DeliverWaitWakeup"/> during host tests.</summary>
        internal static ulong LastWokenIndex;

        /// <summary>Most recent Ring-3 ABI RDX output value computed by <see cref="DeliverWaitWakeup"/> (guaranteed 0 on negative status).</summary>
        internal static ulong LastWokenAbiRdx;

        /// <summary>Total count of wait wakeups delivered during the current host test.</summary>
        internal static uint TotalWakeupCount;

        /// <summary>Resets all task slots, initializes generation counters to 1, and clears VMO and channel tables.</summary>
        internal static void Reset()
        {
            IommuDomainStore.ResetAllForTests();
            VmoStore.Reset();
            ChannelStore.Reset();
            OnStoppingDrainWindow = null;
            HostExitedThreadMask = 0;
            for (int i = 0; i < HostThreadGenerations.Length; i++)
            {
                HostThreadGenerations[i] = 1u;
            }
            LastWokenThreadId = 0;
            LastWokenStatus = KernelStatus.Ok;
            LastWokenIndex = 0;
            LastWokenAbiRdx = 0;
            TotalWakeupCount = 0;
            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                fixed (TaskTableStorage* storage = &Tasks)
                {
                    int total = MaxTasks * sizeof(TaskControlBlock);
                    for (int i = 0; i < total; i++)
                    {
                        storage->Bytes[i] = 0;
                    }
                    for (int i = 0; i < MaxTasks; i++)
                    {
                        TaskControlBlock* t = GetTaskSlot(i);
                        t->ObjectGeneration = 1u;
                        CapabilityTableOps.ResetSlots((CapabilitySlot*)t->HandleSlots, MaxHandlesPerTask);
                    }
                }
                IrqSpinLock.Release(tlk, tok);
            }
        }

        /// <summary>Returns 0 in host tests where Ring-3 XSAVE thread buffers are not instantiated.</summary>
        /// <returns>Zero.</returns>
        internal static ulong CountActiveThreadFramesLocked()
        {
            return 0UL;
        }

        /// <summary>Returns 0 in host tests because Ring-3 XSAVE thread buffers are not instantiated.</summary>
        /// <param name="slotIndex">Unused thread slot index.</param>
        /// <returns>Zero.</returns>
        internal static ulong GetActiveThreadXsaveFramePhysLocked(int slotIndex)
        {
            return 0UL;
        }

        /// <summary>Returns a pointer to the task control block at zero-based slot <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based slot index.</param>
        /// <returns>Pointer to the <see cref="TaskControlBlock"/> slot.</returns>
        internal static TaskControlBlock* GetTaskSlot(int index)
        {
            fixed (TaskTableStorage* storage = &Tasks)
            {
                return ((TaskControlBlock*)storage->Bytes) + index;
            }
        }

        /// <summary>Looks up a task control block by its one-based task identifier.</summary>
        /// <param name="taskId">One-based task identifier.</param>
        /// <returns>Pointer to the matching task, or null if inactive or out of range.</returns>
        internal static TaskControlBlock* GetTaskById(uint taskId)
        {
            if (taskId == 0 || taskId > MaxTasks)
            {
                return null;
            }
            TaskControlBlock* t = GetTaskSlot((int)(taskId - 1));
            return t->TaskId == taskId ? t : null;
        }

        /// <summary>Allocates a simulated Ring-3 task with its own PML4 and trampoline frame under <see cref="TaskLock"/>.</summary>
        /// <param name="flags">Fault policy flags.</param>
        /// <returns>Pointer to the newly created task, or null when slots or physical memory are exhausted.</returns>
        internal static TaskControlBlock* CreateHostTask(TaskFlags flags)
        {
            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                TaskControlBlock* task = CreateTaskInternalLocked(flags, 0, 0);
                IrqSpinLock.Release(tlk, tok);
                return task;
            }
        }

        /// <summary>Allocates a simulated Ring-3 task while the caller holds <see cref="TaskLock"/>.</summary>
        /// <param name="flags">Fault and isolation policy flags.</param>
        /// <param name="unusedPayloadStart">Unused raw payload start address matching Ring-0 signature.</param>
        /// <param name="unusedPayloadLength">Unused raw payload length matching Ring-0 signature.</param>
        /// <returns>Pointer to the initialized task, or null on failure.</returns>
        internal static TaskControlBlock* CreateTaskInternalLocked(TaskFlags flags, ulong unusedPayloadStart, ulong unusedPayloadLength)
        {
            int slot = -1;
            for (int i = 0; i < MaxTasks; i++)
            {
                if (GetTaskSlot(i)->State == TaskState.Free)
                {
                    slot = i;
                    break;
                }
            }
            if (slot < 0)
            {
                return null;
            }

            ulong pml4 = PageTables.CreateTaskPml4();
            ulong tramp = PhysicalAllocator.AllocZeroFrame4K();
            if (pml4 == 0 || tramp == 0)
            {
                if (tramp != 0) PhysicalAllocator.FreeFrame4K(tramp);
                if (pml4 != 0) PageTables.DestroyTaskPml4(pml4);
                return null;
            }

            TaskControlBlock* task = GetTaskSlot(slot);
            uint nextGen = task->ObjectGeneration + 1u;
            if (nextGen == 0u)
            {
                nextGen = 1u;
            }
            task->TaskId = (uint)(slot + 1);
            task->State = TaskState.Ready;
            task->Flags = flags;
            task->ThreadCount = 0;
            task->ObjectGeneration = nextGen;
            task->SupervisorFaultEndpointId = 0;
            task->SupervisorFaultEndpointGen = 0;
            task->IsRootTask = 1u;
            task->PendingCloseWaiters = 0;
            task->TeardownGeneration = 0;
            task->TeardownOwnerId = 0;
            task->TeardownFlags = 0;
            task->FaultCorrelationId = task->TaskId;
            task->ActiveCpuMask = 0;
            task->Pml4Physical = pml4;
            task->TrampolinePhys = tramp;
            task->CodePhys = 0;

            CapabilityTableOps.PrepareTaskSlots((CapabilitySlot*)task->HandleSlots, MaxHandlesPerTask);
            return task;
        }

        /// <summary>Reports whether any live task holds a Manage capability handle targeting <paramref name="targetTaskId"/> and <paramref name="targetGeneration"/>.</summary>
        /// <param name="targetTaskId">One-based target task identifier.</param>
        /// <param name="targetGeneration">Expected target task object generation.</param>
        /// <returns>True when a live owner Manage handle exists for the task.</returns>
        internal static bool HasLiveManageHandleLocked(uint targetTaskId, uint targetGeneration)
        {
            if (targetTaskId == 0 || targetGeneration == 0)
            {
                return false;
            }
            for (int p = 0; p < MaxTasks; p++)
            {
                TaskControlBlock* holder = GetTaskSlot(p);
                if (holder->State == TaskState.Free)
                {
                    continue;
                }
                CapabilitySlot* hSlots = (CapabilitySlot*)holder->HandleSlots;
                for (int s = 0; s < MaxHandlesPerTask; s++)
                {
                    if (hSlots[s].Kind == ObjectKind.Task &&
                        (hSlots[s].Rights & RightsMask.Manage) != 0 &&
                        hSlots[s].ObjectId == targetTaskId &&
                        hSlots[s].TargetGeneration == targetGeneration)
                    {
                        return true;
                    }
                }
            }
            return false;
        }

        /// <summary>Transitions a stopped host task slot to Killed or Free once active teardown and close waiters complete under <see cref="TaskLock"/>.</summary>
        /// <param name="task">Task control block being finalized.</param>
        /// <param name="retainTombstoneIfManaged">True on simulated fault kill to keep <see cref="TaskState.Killed"/> while an owner Manage handle remains open.</param>
        internal static void FinalizeStoppedTaskSlotLocked(TaskControlBlock* task, bool retainTombstoneIfManaged)
        {
            if (task == null || task->State == TaskState.Free)
            {
                return;
            }
            if ((task->TeardownFlags & FlagTeardownInProgress) != 0u || task->PendingCloseWaiters != 0u)
            {
                task->State = TaskState.Stopping;
                return;
            }
            if (retainTombstoneIfManaged && task->IsRootTask == 0u && HasLiveManageHandleLocked(task->TaskId, task->ObjectGeneration))
            {
                task->State = TaskState.Killed;
                return;
            }
            task->State = TaskState.Free;
            task->TaskId = 0;
            task->IsRootTask = 0;
            task->TeardownGeneration = 0;
            task->TeardownOwnerId = 0;
            task->TeardownFlags = 0;
        }

        /// <summary>Finalizes a <see cref="TaskState.Killed"/> tombstone slot back to <see cref="TaskState.Free"/> once its owner Manage handle closes.</summary>
        /// <param name="task">Task control block in <see cref="TaskState.Killed"/> state.</param>
        /// <param name="expectedGeneration">Expected object generation, or 0 to match any live generation.</param>
        internal static void ReleaseKilledTombstoneLocked(TaskControlBlock* task, uint expectedGeneration)
        {
            if (task == null ||
                task->State != TaskState.Killed ||
                (task->TeardownFlags & FlagTeardownInProgress) != 0u ||
                task->PendingCloseWaiters != 0u)
            {
                return;
            }
            if (expectedGeneration != 0u && task->ObjectGeneration != expectedGeneration)
            {
                return;
            }
            task->State = TaskState.Free;
            task->TaskId = 0;
            task->IsRootTask = 0;
            task->TeardownGeneration = 0;
            task->TeardownOwnerId = 0;
            task->TeardownFlags = 0;
        }

        /// <summary>Releases a completed <see cref="TaskState.Killed"/> tombstone immediately or pins a live or stopping task for post-lock close completion.</summary>
        /// <param name="childId">One-based target task identifier.</param>
        /// <param name="childGen">Expected target task object generation, or 0 to match any generation.</param>
        /// <param name="stopIds">Buffer receiving one-based task IDs requiring post-lock completion.</param>
        /// <param name="stopGens">Buffer receiving expected object generations for queued tasks.</param>
        /// <param name="stopCount">Running count of queued close completions.</param>
        /// <param name="maxStops">Capacity of <paramref name="stopIds"/> and <paramref name="stopGens"/>.</param>
        internal static void QueueManagedTaskCloseLocked(
            uint childId,
            uint childGen,
            uint* stopIds,
            uint* stopGens,
            ref int stopCount,
            int maxStops)
        {
            TaskControlBlock* child = GetTaskById(childId);
            if (child == null || child->State == TaskState.Free)
            {
                return;
            }
            if (childGen != 0u && child->ObjectGeneration != childGen)
            {
                return;
            }
            uint liveGen = child->ObjectGeneration;
            if (child->State == TaskState.Killed && (child->TeardownFlags & FlagTeardownInProgress) == 0u)
            {
                if (!HasLiveManageHandleLocked(childId, liveGen) && child->PendingCloseWaiters == 0u)
                {
                    ReleaseKilledTombstoneLocked(child, liveGen);
                }
                return;
            }
            if (stopIds == null || stopGens == null)
            {
                return;
            }
            for (int d = 0; d < stopCount; d++)
            {
                if (stopIds[d] == childId && stopGens[d] == liveGen)
                {
                    return;
                }
            }
            if (stopCount < maxStops)
            {
                child->PendingCloseWaiters++;
                stopIds[stopCount] = childId;
                stopGens[stopCount] = liveGen;
                stopCount++;
            }
        }

        /// <summary>No-op hook invoked when an unread queued thread handle is closed during host channel inbox cleanup.</summary>
        /// <param name="threadId">One-based simulated thread identifier.</param>
        /// <param name="targetGeneration">Expected thread object generation.</param>
        internal static void OnQueuedThreadHandleClosedLocked(uint threadId, uint targetGeneration)
        {
        }

        /// <summary>Simulates a Ring-3 two-phase KillAndNotify fault teardown, releasing TaskLock across the drain window before reclaiming frames.</summary>
        /// <param name="task">Faulting task control block.</param>
        /// <returns>True when all hardware IOMMU invalidations during fault teardown succeeded, or false on timeout.</returns>
        internal static bool SimulateFaultKill(TaskControlBlock* task)
        {
            return StopHostTaskCore(task, expectedGeneration: 0u, retainTombstoneIfManaged: true, isFaultOrigin: true, closeAlreadyRegistered: false);
        }

        /// <summary>Destroys a simulated task with optional generation check and joins any overlapping two-phase teardown.</summary>
        /// <param name="task">Task control block to tear down.</param>
        /// <param name="expectedGeneration">Expected task generation, or 0 to match any live generation.</param>
        /// <param name="closeAlreadyRegistered">True when <see cref="TaskControlBlock.PendingCloseWaiters"/> was already incremented under TaskLock.</param>
        /// <returns>True when every hardware IOMMU invalidation across this task and its destroyed descendants succeeded, or false on timeout.</returns>
        internal static bool DestroyTask(TaskControlBlock* task, uint expectedGeneration = 0u, bool closeAlreadyRegistered = false)
        {
            return StopHostTaskCore(task, expectedGeneration, retainTombstoneIfManaged: false, isFaultOrigin: false, closeAlreadyRegistered);
        }

        /// <summary>Destroys a simulated task, cascades to owned child tasks, and reclaims every owned VMO, handle, page table, and private frame.</summary>
        /// <param name="task">Task control block to tear down.</param>
        /// <returns>True when every hardware IOMMU invalidation succeeded, or false on timeout.</returns>
        internal static bool DestroyHostTask(TaskControlBlock* task)
        {
            return StopHostTaskCore(task, expectedGeneration: 0u, retainTombstoneIfManaged: false, isFaultOrigin: false, closeAlreadyRegistered: false);
        }

        /// <summary>Executes host two-phase task teardown and synchronous close joining mirroring Ring-0 <c>StopOrFreezeTaskCore</c>.</summary>
        /// <param name="task">Task control block to tear down.</param>
        /// <param name="expectedGeneration">Expected task object generation, or 0 to match any live generation.</param>
        /// <param name="retainTombstoneIfManaged">True on simulated fault kill to keep <see cref="TaskState.Killed"/> while an owner Manage handle remains open.</param>
        /// <param name="isFaultOrigin">True when invoked from simulated fault teardown rather than explicit close or destroy.</param>
        /// <param name="closeAlreadyRegistered">True when <see cref="TaskControlBlock.PendingCloseWaiters"/> was already incremented under TaskLock.</param>
        /// <returns>True when all hardware IOMMU invalidations across this task and its destroyed descendants succeeded, or false on timeout.</returns>
        private static bool StopHostTaskCore(
            TaskControlBlock* task,
            uint expectedGeneration,
            bool retainTombstoneIfManaged,
            bool isFaultOrigin,
            bool closeAlreadyRegistered)
        {
            if (task == null)
            {
                return true;
            }

            uint currentOwnerId = (uint)System.Environment.CurrentManagedThreadId;
            bool allSynced = true;
            uint taskId = 0;
            uint taskGen = 0;
            uint* childIds = stackalloc uint[MaxTasks];
            uint* childGens = stackalloc uint[MaxTasks];
            int childCount = 0;

            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);

                if (!closeAlreadyRegistered)
                {
                    if (task->State == TaskState.Free ||
                        (expectedGeneration != 0u && task->ObjectGeneration != expectedGeneration))
                    {
                        IrqSpinLock.Release(tlk, tok);
                        return true;
                    }
                    if (task->State == TaskState.Killed && (task->TeardownFlags & FlagTeardownInProgress) == 0u)
                    {
                        if (!HasLiveManageHandleLocked(task->TaskId, task->ObjectGeneration) && task->PendingCloseWaiters == 0u)
                        {
                            ReleaseKilledTombstoneLocked(task, task->ObjectGeneration);
                        }
                        IrqSpinLock.Release(tlk, tok);
                        return true;
                    }
                    if (isFaultOrigin && (task->State == TaskState.Stopping || (task->TeardownFlags & FlagTeardownInProgress) != 0u))
                    {
                        IrqSpinLock.Release(tlk, tok);
                        return true;
                    }
                    task->PendingCloseWaiters++;
                }
                else if (expectedGeneration != 0u && task->ObjectGeneration != expectedGeneration)
                {
                    IrqSpinLock.Release(tlk, tok);
                    return true;
                }

                uint waitGen = task->ObjectGeneration;
                if (task->State == TaskState.Stopping ||
                    task->State == TaskState.Killed ||
                    task->TeardownGeneration == waitGen)
                {
                    if ((task->TeardownFlags & FlagTeardownInProgress) != 0u && task->TeardownOwnerId == currentOwnerId)
                    {
                        if (task->PendingCloseWaiters > 0u)
                        {
                            task->PendingCloseWaiters--;
                        }
                        IrqSpinLock.Release(tlk, tok);
                        return true;
                    }
                    while ((task->TeardownFlags & FlagTeardownInProgress) != 0u)
                    {
                        IrqSpinLock.Release(tlk, tok);
                        System.Threading.Thread.SpinWait(16);
                        tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                    }
                    bool joinSynced = !((task->TeardownGeneration == waitGen) && ((task->TeardownFlags & FlagTeardownFailed) != 0u));
                    if (task->PendingCloseWaiters > 0u)
                    {
                        task->PendingCloseWaiters--;
                    }
                    FinalizeStoppedTaskSlotLocked(task, retainTombstoneIfManaged: false);
                    IrqSpinLock.Release(tlk, tok);
                    return joinSynced;
                }

                taskId = task->TaskId;
                taskGen = waitGen;
                task->State = TaskState.Stopping;
                task->TeardownGeneration = taskGen;
                task->TeardownOwnerId = currentOwnerId;
                task->TeardownFlags = (task->TeardownFlags & ~FlagTeardownFailed) | FlagTeardownInProgress;
                IrqSpinLock.Release(tlk, tok);
            }

            System.Action drainHook = OnStoppingDrainWindow;
            if (drainHook != null)
            {
                drainHook();
            }

            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                if (task->ObjectGeneration == taskGen && task->State == TaskState.Stopping)
                {
                    CapabilitySlot* slots = (CapabilitySlot*)task->HandleSlots;
                    fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
                    {
                        SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                        if (!IommuDomainStore.OnTaskDestroyedLocked(taskId))
                        {
                            allSynced = false;
                        }
                        if (!VmoStore.DestroyOwnedByTaskLocked(taskId))
                        {
                            allSynced = false;
                        }
                        VmoStore.RemoveTaskReferencesLocked(taskId);

                        for (uint s = 0; s < MaxHandlesPerTask; s++)
                        {
                            if (slots[s].Kind != ObjectKind.None)
                            {
                                if (!InvalidateHandleSlotLocked(task, s, childIds, childGens, ref childCount, MaxTasks))
                                {
                                    allSynced = false;
                                }
                            }
                        }

                        IrqSpinLock.Release(vlk, vTok);
                    }

                    ChannelStore.WakeSatisfiedWaitersLocked(0UL);

                    if (task->Pml4Physical != 0)
                    {
                        PageTables.DestroyTaskPml4(task->Pml4Physical);
                        task->Pml4Physical = 0;
                    }
                    if (task->CodePhys != 0)
                    {
                        PhysicalAllocator.FreeFrame4K(task->CodePhys);
                        task->CodePhys = 0;
                    }
                    if (task->TrampolinePhys != 0)
                    {
                        PhysicalAllocator.FreeFrame4K(task->TrampolinePhys);
                        task->TrampolinePhys = 0;
                    }

                    task->ActiveCpuMask = 0;
                    task->SupervisorFaultEndpointId = 0;
                    task->SupervisorFaultEndpointGen = 0;
                    task->FaultCorrelationId = 0;
                }
                IrqSpinLock.Release(tlk, tok);
            }

            for (int i = 0; i < childCount; i++)
            {
                TaskControlBlock* child = GetTaskById(childIds[i]);
                if (!DestroyTask(child, childGens[i], closeAlreadyRegistered: true))
                {
                    allSynced = false;
                }
            }

            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                if (!allSynced)
                {
                    task->TeardownFlags |= FlagTeardownFailed;
                }
                task->TeardownFlags &= ~FlagTeardownInProgress;
                task->TeardownOwnerId = 0u;
                if (task->PendingCloseWaiters > 0u)
                {
                    task->PendingCloseWaiters--;
                }
                FinalizeStoppedTaskSlotLocked(task, retainTombstoneIfManaged);
                IrqSpinLock.Release(tlk, tok);
            }
            return allSynced;
        }

        /// <summary>Acquires <see cref="TaskLock"/> and inserts a capability binding into <paramref name="task"/>.</summary>
        /// <param name="task">Target task.</param>
        /// <param name="kind">Kernel object kind.</param>
        /// <param name="rights">Permission bitmask.</param>
        /// <param name="objectId">Kernel object identifier.</param>
        /// <param name="isDerivedGrant">Non-zero for derived grants.</param>
        /// <param name="handle">Receives the encoded 64-bit capability handle.</param>
        /// <param name="slotIndex">Receives the zero-based slot index.</param>
        /// <returns>True if a free handle slot was available.</returns>
        internal static bool TryInsertHandle(
            TaskControlBlock* task,
            ObjectKind kind,
            RightsMask rights,
            uint objectId,
            byte isDerivedGrant,
            out ulong handle,
            out uint slotIndex)
        {
            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                bool ok = TryInsertHandleLocked(task, kind, rights, objectId, isDerivedGrant, out handle, out slotIndex);
                IrqSpinLock.Release(tlk, tok);
                return ok;
            }
        }

        /// <summary>Inserts a capability binding while the caller holds <see cref="TaskLock"/>, capturing target generation automatically.</summary>
        /// <param name="task">Target task.</param>
        /// <param name="kind">Kernel object kind.</param>
        /// <param name="rights">Permission bitmask.</param>
        /// <param name="objectId">Kernel object identifier.</param>
        /// <param name="isDerivedGrant">Non-zero for derived grants.</param>
        /// <param name="handle">Receives the encoded 64-bit capability handle.</param>
        /// <param name="slotIndex">Receives the zero-based slot index.</param>
        /// <returns>True if a free handle slot was available.</returns>
        internal static bool TryInsertHandleLocked(
            TaskControlBlock* task,
            ObjectKind kind,
            RightsMask rights,
            uint objectId,
            byte isDerivedGrant,
            out ulong handle,
            out uint slotIndex)
        {
            uint targetGen = 0;
            if (kind == ObjectKind.Task)
            {
                TaskControlBlock* targetTask = GetTaskById(objectId);
                targetGen = targetTask != null ? targetTask->ObjectGeneration : 0u;
            }
            else if (kind == ObjectKind.Thread && objectId >= 1u && objectId <= (uint)HostThreadGenerations.Length)
            {
                targetGen = HostThreadGenerations[objectId - 1u];
            }
            else if (kind == ObjectKind.DeviceCap)
            {
                targetGen = IommuDomainStore.GetDeviceGenerationLocked(objectId);
            }
            else if (kind == ObjectKind.IrqEvent)
            {
                targetGen = IommuDomainStore.GetIrqEventGenerationLocked(objectId);
            }
            return TryInsertHandleWithTargetGenLocked(task, kind, rights, objectId, targetGen, isDerivedGrant, incrementThreadRef: true, out handle, out slotIndex);
        }

        /// <summary>Inserts a capability binding with an explicit <paramref name="targetGeneration"/> while holding <see cref="TaskLock"/>.</summary>
        /// <param name="task">Target task.</param>
        /// <param name="kind">Kernel object kind.</param>
        /// <param name="rights">Permission bitmask.</param>
        /// <param name="objectId">Kernel object identifier.</param>
        /// <param name="targetGeneration">Target object generation counter.</param>
        /// <param name="isDerivedGrant">Non-zero for derived grants.</param>
        /// <param name="incrementThreadRef">Unused in host tests.</param>
        /// <param name="handle">Receives the encoded 64-bit capability handle.</param>
        /// <param name="slotIndex">Receives the zero-based slot index.</param>
        /// <returns>True if a free handle slot was available.</returns>
        internal static bool TryInsertHandleWithTargetGenLocked(
            TaskControlBlock* task,
            ObjectKind kind,
            RightsMask rights,
            uint objectId,
            uint targetGeneration,
            byte isDerivedGrant,
            bool incrementThreadRef,
            out ulong handle,
            out uint slotIndex)
        {
            return CapabilityTableOps.TryInsertSlot(
                (CapabilitySlot*)task->HandleSlots,
                MaxHandlesPerTask,
                kind,
                rights,
                objectId,
                targetGeneration,
                isDerivedGrant,
                out handle,
                out slotIndex);
        }

        /// <summary>Acquires <see cref="TaskLock"/> and validates a packed 64-bit capability handle.</summary>
        /// <param name="task">Presenting task.</param>
        /// <param name="handle">Packed 64-bit handle.</param>
        /// <param name="expectedKind">Expected object kind.</param>
        /// <param name="outSlot">Receives the validated slot pointer.</param>
        /// <returns>True when slot index, kind, generation, and rights match.</returns>
        internal static bool TryResolveHandle(
            TaskControlBlock* task,
            ulong handle,
            ObjectKind expectedKind,
            out CapabilitySlot* outSlot)
        {
            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                bool ok = TryResolveHandleLocked(task, handle, expectedKind, out outSlot);
                IrqSpinLock.Release(tlk, tok);
                return ok;
            }
        }

        /// <summary>Validates a packed 64-bit capability handle while the caller holds <see cref="TaskLock"/>.</summary>
        /// <param name="task">Presenting task.</param>
        /// <param name="handle">Packed 64-bit handle.</param>
        /// <param name="expectedKind">Expected object kind.</param>
        /// <param name="outSlot">Receives the validated slot pointer.</param>
        /// <returns>True when slot index, kind, generation, and rights match.</returns>
        internal static bool TryResolveHandleLocked(
            TaskControlBlock* task,
            ulong handle,
            ObjectKind expectedKind,
            out CapabilitySlot* outSlot)
        {
            return CapabilityTableOps.TryResolveSlot((CapabilitySlot*)task->HandleSlots, MaxHandlesPerTask, handle, expectedKind, out outSlot);
        }

        /// <summary>Acquires <see cref="TaskLock"/> and invalidates a capability slot, reclaiming any unread managed child tasks.</summary>
        /// <param name="task">Owning task.</param>
        /// <param name="slotIndex">Zero-based slot index to invalidate.</param>
        internal static void InvalidateHandleSlot(TaskControlBlock* task, uint slotIndex)
        {
            uint* orphanIds = stackalloc uint[MaxTasks];
            uint* orphanGens = stackalloc uint[MaxTasks];
            int orphanCount = 0;

            fixed (TicketSpinLock* tlk = &TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                InvalidateHandleSlotLocked(task, slotIndex, orphanIds, orphanGens, ref orphanCount, MaxTasks);
                IrqSpinLock.Release(vlk, vTok);
                ChannelStore.WakeSatisfiedWaitersLocked(0UL);
                IrqSpinLock.Release(tlk, tok);
            }

            for (int i = 0; i < orphanCount; i++)
            {
                TaskControlBlock* child = GetTaskById(orphanIds[i]);
                DestroyTask(child, orphanGens[i], closeAlreadyRegistered: true);
            }
        }

        /// <summary>Validates a packed 64-bit handle of any object kind against <paramref name="task"/> while holding <see cref="TaskLock"/>.</summary>
        /// <param name="task">Task presenting the handle.</param>
        /// <param name="handle">Packed 64-bit capability handle.</param>
        /// <param name="outSlot">Receives the validated slot pointer.</param>
        /// <returns>True when the handle matches an active slot.</returns>
        internal static bool TryResolveAnyHandleLocked(
            TaskControlBlock* task,
            ulong handle,
            out CapabilitySlot* outSlot)
        {
            return CapabilityTableOps.TryResolveAnySlot((CapabilitySlot*)task->HandleSlots, MaxHandlesPerTask, handle, out outSlot);
        }

        /// <summary>Clears a capability slot during a linear HandleTransfer move without closing the transferred kernel object.</summary>
        /// <param name="task">Sending task.</param>
        /// <param name="slotIndex">Zero-based slot index to clear.</param>
        internal static void ClearSlotForLinearMoveLocked(TaskControlBlock* task, uint slotIndex)
        {
            CapabilityTableOps.ClearSlotAndBumpGeneration((CapabilitySlot*)task->HandleSlots, MaxHandlesPerTask, slotIndex);
        }

        /// <summary>Clears a capability slot, closes owned channel endpoints, and bumps its generation counter while holding <see cref="TaskLock"/>.</summary>
        /// <param name="task">Owning task.</param>
        /// <param name="slotIndex">Zero-based slot index to invalidate.</param>
        /// <returns>True when all hardware IOMMU operations triggered by closure succeeded, or false on timeout.</returns>
        internal static bool InvalidateHandleSlotLocked(TaskControlBlock* task, uint slotIndex)
        {
            int ignored = 0;
            return InvalidateHandleSlotLocked(task, slotIndex, orphanTaskIds: null, orphanTaskGens: null, ref ignored, maxOrphans: 0);
        }

        /// <summary>Clears a capability slot, closes owned endpoints, and collects any unread managed Task handles while holding <see cref="TaskLock"/> and <see cref="VmoStore.VmoLock"/>.</summary>
        /// <param name="task">Owning task.</param>
        /// <param name="slotIndex">Zero-based slot index to invalidate.</param>
        /// <param name="orphanTaskIds">Optional buffer receiving one-based IDs of unread managed child tasks.</param>
        /// <param name="orphanTaskGens">Optional buffer receiving expected generations of unread managed child tasks.</param>
        /// <param name="orphanTaskCount">Running count of collected unread child tasks.</param>
        /// <param name="maxOrphans">Capacity of the orphan buffers.</param>
        /// <returns>True when all hardware IOMMU operations triggered by closure succeeded, or false on timeout.</returns>
        internal static bool InvalidateHandleSlotLocked(
            TaskControlBlock* task,
            uint slotIndex,
            uint* orphanTaskIds,
            uint* orphanTaskGens,
            ref int orphanTaskCount,
            int maxOrphans)
        {
            if (slotIndex >= MaxHandlesPerTask)
            {
                return true;
            }
            CapabilitySlot* slots = (CapabilitySlot*)task->HandleSlots;
            ObjectKind prevKind = slots[slotIndex].Kind;
            RightsMask prevRights = slots[slotIndex].Rights;
            uint prevObjId = slots[slotIndex].ObjectId;
            uint prevTargetGen = slots[slotIndex].TargetGeneration;
            CapabilityTableOps.ClearSlotAndBumpGeneration(slots, MaxHandlesPerTask, slotIndex);
            if (prevKind == ObjectKind.Task &&
                (prevRights & RightsMask.Manage) != 0 &&
                prevObjId != 0 &&
                prevObjId != task->TaskId &&
                orphanTaskIds != null &&
                orphanTaskGens != null)
            {
                QueueManagedTaskCloseLocked(prevObjId, prevTargetGen, orphanTaskIds, orphanTaskGens, ref orphanTaskCount, maxOrphans);
                return true;
            }
            if (prevKind == ObjectKind.Channel && prevObjId != 0)
            {
                return ChannelStore.OnEndpointHandleClosedLocked(prevObjId, 0UL, orphanTaskIds, orphanTaskGens, ref orphanTaskCount, maxOrphans);
            }
            if (prevKind == ObjectKind.IrqEvent && prevObjId != 0)
            {
                return IommuDomainStore.OnIrqEventClosedLocked(prevObjId, prevTargetGen, 0UL);
            }
            return true;
        }

        /// <summary>Checks whether simulated <paramref name="threadId"/> exited or its generation changed relative to <paramref name="targetGeneration"/>.</summary>
        /// <param name="threadId">One-based simulated thread identifier.</param>
        /// <param name="targetGeneration">Expected thread object generation.</param>
        /// <returns>True when the simulated thread is exited or has been reallocated under a newer generation.</returns>
        internal static bool IsThreadSatisfiedForWaitLocked(uint threadId, uint targetGeneration)
        {
            if (threadId == 0 || threadId > (uint)HostThreadGenerations.Length)
            {
                return true;
            }
            if (targetGeneration != 0u && HostThreadGenerations[threadId - 1u] != targetGeneration)
            {
                return true;
            }
            if (threadId > 64u)
            {
                return false;
            }
            return (HostExitedThreadMask & (1UL << (int)(threadId - 1u))) != 0UL;
        }

        /// <summary>No-op hook invoked when a simulated host thread enters Blocked state inside ChannelStore.BeginWait.</summary>
        /// <param name="threadId">One-based simulated thread identifier.</param>
        internal static void MarkThreadBlockedLocked(uint threadId)
        {
        }

        /// <summary>Records a wait-set wakeup event for deterministic assertions in host tests.</summary>
        /// <param name="threadId">Woken thread identifier.</param>
        /// <param name="targetCpuId">Preferred logical processor index.</param>
        /// <param name="status">Wait completion status.</param>
        /// <param name="signaledIndex">Index of the satisfied handle.</param>
        internal static void DeliverWaitWakeup(uint threadId, uint targetCpuId, KernelStatus status, ulong signaledIndex)
        {
            fixed (TicketSpinLock* slk = &_hostSchedulerLock)
            {
                SpinLockToken sTok = IrqSpinLock.Acquire(slk, LockRank.Scheduler);
                LastWokenThreadId = threadId;
                LastWokenStatus = status;
                LastWokenIndex = signaledIndex;
                LastWokenAbiRdx = (long)status < 0L ? 0UL : signaledIndex;
                TotalWakeupCount++;
                IrqSpinLock.Release(slk, sTok);
            }
        }
    }
}
