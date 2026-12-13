using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Capabilities;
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
        Killed = 4
    }

    /// <summary>Host-test task control block layout matching the fields accessed by VmoStore, PeImageLoader, and KernelAudit.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct TaskControlBlock
    {
        /// <summary>One-based task identifier (0 when free).</summary>
        internal uint TaskId;

        /// <summary>Current task lifecycle state.</summary>
        internal TaskState State;

        /// <summary>Policy flags for fault handling.</summary>
        internal TaskFlags Flags;

        /// <summary>Count of live threads attached to this task.</summary>
        internal uint ThreadCount;

        /// <summary>Bitmask of logical CPUs currently holding this task's CR3.</summary>
        internal ulong ActiveCpuMask;

        /// <summary>Physical address of the task private PML4 table.</summary>
        internal ulong Pml4Physical;

        /// <summary>Simulated physical address of the task trampoline frame.</summary>
        internal ulong TrampolinePhys;

        /// <summary>Simulated physical address of an optional single-page raw code frame, or 0.</summary>
        internal ulong CodePhys;

        /// <summary>Optional one-based IPC channel endpoint receiving FaultRecords on unhandled exceptions.</summary>
        internal uint SupervisorFaultEndpointId;

        /// <summary>Explicit alignment padding.</summary>
        internal uint FaultEndpointPad;

        /// <summary>Fixed array of 64 16-byte <see cref="CapabilitySlot"/> records.</summary>
        internal fixed byte HandleSlots[64 * 16];
    }

    /// <summary>Static storage buffer holding up to 16 host-test <see cref="TaskControlBlock"/> entries.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct TaskTableStorage
    {
        /// <summary>Raw byte backing store sized for 16 task control blocks.</summary>
        internal fixed byte Bytes[16 * 1200];
    }

    /// <summary>Provides the host-test task and capability-table harness matching Ring-0 TaskManager contracts and lock ranks.</summary>
    internal static unsafe class TaskManager
    {
        /// <summary>Maximum number of concurrent tasks supported.</summary>
        internal const int MaxTasks = 16;

        /// <summary>Maximum number of capability handle slots per task.</summary>
        internal const int MaxHandlesPerTask = 64;

        /// <summary>Rank-1 IRQ-safe ticket spinlock protecting host-test task and capability handle tables.</summary>
        internal static TicketSpinLock TaskLock;

        /// <summary>Static storage for host-test task control blocks.</summary>
        internal static TaskTableStorage Tasks;

        /// <summary>Bitmask of simulated thread IDs marked exited for host WaitSetWait tests.</summary>
        internal static ulong HostExitedThreadMask;

        /// <summary>Most recent thread ID woken by <see cref="DeliverWaitWakeup"/> during host tests.</summary>
        internal static uint LastWokenThreadId;

        /// <summary>Most recent wait completion status recorded by <see cref="DeliverWaitWakeup"/> during host tests.</summary>
        internal static KernelStatus LastWokenStatus;

        /// <summary>Most recent signaled handle index recorded by <see cref="DeliverWaitWakeup"/> during host tests.</summary>
        internal static ulong LastWokenIndex;

        /// <summary>Total count of wait wakeups delivered during the current host test.</summary>
        internal static uint TotalWakeupCount;

        /// <summary>Resets all task slots, initializes generation counters to 1, and clears VMO and channel tables.</summary>
        internal static void Reset()
        {
            VmoStore.Reset();
            ChannelStore.Reset();
            HostExitedThreadMask = 0;
            LastWokenThreadId = 0;
            LastWokenStatus = KernelStatus.Ok;
            LastWokenIndex = 0;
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
                        CapabilitySlot* slots = (CapabilitySlot*)t->HandleSlots;
                        for (int s = 0; s < MaxHandlesPerTask; s++)
                        {
                            slots[s].Generation = 1;
                        }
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
                    IrqSpinLock.Release(tlk, tok);
                    return null;
                }

                ulong pml4 = PageTables.CreateTaskPml4();
                ulong tramp = PhysicalAllocator.AllocZeroFrame4K();
                if (pml4 == 0 || tramp == 0)
                {
                    if (tramp != 0) PhysicalAllocator.FreeFrame4K(tramp);
                    if (pml4 != 0) PageTables.DestroyTaskPml4(pml4);
                    IrqSpinLock.Release(tlk, tok);
                    return null;
                }

                TaskControlBlock* task = GetTaskSlot(slot);
                task->TaskId = (uint)(slot + 1);
                task->State = TaskState.Ready;
                task->Flags = flags;
                task->ThreadCount = 0;
                task->ActiveCpuMask = 0;
                task->Pml4Physical = pml4;
                task->TrampolinePhys = tramp;
                task->CodePhys = 0;

                CapabilitySlot* slots = (CapabilitySlot*)task->HandleSlots;
                for (int s = 0; s < MaxHandlesPerTask; s++)
                {
                    if (slots[s].Generation == 0)
                    {
                        slots[s].Generation = 1;
                    }
                    slots[s].Kind = ObjectKind.None;
                    slots[s].Rights = RightsMask.None;
                    slots[s].ObjectId = 0;
                    slots[s].IsDerivedGrant = 0;
                }
                IrqSpinLock.Release(tlk, tok);
                return task;
            }
        }

        /// <summary>Destroys a simulated task and reclaims every owned VMO, handle, page table, and private frame.</summary>
        /// <param name="task">Task control block to tear down.</param>
        internal static void DestroyHostTask(TaskControlBlock* task)
        {
            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                if (task == null || task->State == TaskState.Free)
                {
                    IrqSpinLock.Release(tlk, tok);
                    return;
                }
                uint id = task->TaskId;
                fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
                {
                    SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                    VmoStore.DestroyOwnedByTaskLocked(id);
                    VmoStore.RemoveTaskReferencesLocked(id);
                    IrqSpinLock.Release(vlk, vTok);
                }

                CapabilitySlot* slots = (CapabilitySlot*)task->HandleSlots;
                for (uint s = 0; s < MaxHandlesPerTask; s++)
                {
                    if (slots[s].Kind != ObjectKind.None)
                    {
                        InvalidateHandleSlotLocked(task, s);
                    }
                }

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

                task->State = TaskState.Free;
                task->TaskId = 0;
                task->ActiveCpuMask = 0;
                IrqSpinLock.Release(tlk, tok);
            }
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

        /// <summary>Inserts a capability binding while the caller holds <see cref="TaskLock"/>.</summary>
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
            handle = 0;
            slotIndex = 0;
            CapabilitySlot* slots = (CapabilitySlot*)task->HandleSlots;
            for (uint i = 0; i < MaxHandlesPerTask; i++)
            {
                if (slots[i].Kind == ObjectKind.None)
                {
                    if (slots[i].Generation == 0)
                    {
                        slots[i].Generation = 1;
                    }
                    slots[i].ObjectId = objectId;
                    slots[i].Kind = kind;
                    slots[i].Rights = rights;
                    slots[i].IsDerivedGrant = isDerivedGrant;
                    slotIndex = i;
                    handle = HandleCodec.Pack(slots[i].Generation, rights, kind, i);
                    return true;
                }
            }
            return false;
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
            outSlot = null;
            if (handle == 0)
            {
                return false;
            }
            uint slotIdx = HandleCodec.GetSlotIndex(handle);
            if (slotIdx >= MaxHandlesPerTask)
            {
                return false;
            }
            CapabilitySlot* slots = (CapabilitySlot*)task->HandleSlots;
            CapabilitySlot* slot = slots + slotIdx;
            if (slot->Kind != expectedKind ||
                slot->Generation != HandleCodec.GetGeneration(handle) ||
                slot->Rights != HandleCodec.GetRights(handle))
            {
                return false;
            }
            outSlot = slot;
            return true;
        }

        /// <summary>Acquires <see cref="TaskLock"/> and invalidates a capability slot.</summary>
        /// <param name="task">Owning task.</param>
        /// <param name="slotIndex">Zero-based slot index to invalidate.</param>
        internal static void InvalidateHandleSlot(TaskControlBlock* task, uint slotIndex)
        {
            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                InvalidateHandleSlotLocked(task, slotIndex);
                IrqSpinLock.Release(tlk, tok);
            }
        }

        /// <summary>Clears a capability slot during a linear HandleTransfer move without closing the transferred kernel object.</summary>
        /// <param name="task">Sending task.</param>
        /// <param name="slotIndex">Zero-based slot index to clear.</param>
        internal static void ClearSlotForLinearMoveLocked(TaskControlBlock* task, uint slotIndex)
        {
            if (slotIndex >= MaxHandlesPerTask)
            {
                return;
            }
            CapabilitySlot* slots = (CapabilitySlot*)task->HandleSlots;
            slots[slotIndex].Kind = ObjectKind.None;
            slots[slotIndex].Rights = RightsMask.None;
            slots[slotIndex].ObjectId = 0;
            slots[slotIndex].IsDerivedGrant = 0;
            slots[slotIndex].Generation++;
            if (slots[slotIndex].Generation == 0)
            {
                slots[slotIndex].Generation = 1;
            }
        }

        /// <summary>Clears a capability slot, closes owned channel endpoints, and bumps its generation counter while holding <see cref="TaskLock"/>.</summary>
        /// <param name="task">Owning task.</param>
        /// <param name="slotIndex">Zero-based slot index to invalidate.</param>
        internal static void InvalidateHandleSlotLocked(TaskControlBlock* task, uint slotIndex)
        {
            if (slotIndex >= MaxHandlesPerTask)
            {
                return;
            }
            CapabilitySlot* slots = (CapabilitySlot*)task->HandleSlots;
            ObjectKind prevKind = slots[slotIndex].Kind;
            uint prevObjId = slots[slotIndex].ObjectId;
            ClearSlotForLinearMoveLocked(task, slotIndex);
            if (prevKind == ObjectKind.Channel && prevObjId != 0)
            {
                ChannelStore.OnEndpointHandleClosedLocked(prevObjId, 0UL);
            }
        }

        /// <summary>Checks whether simulated <paramref name="threadId"/> is marked exited in <see cref="HostExitedThreadMask"/>.</summary>
        /// <param name="threadId">One-based simulated thread identifier.</param>
        /// <returns>True when the simulated thread is marked exited.</returns>
        internal static bool IsThreadSatisfiedForWaitLocked(uint threadId)
        {
            if (threadId == 0 || threadId > 64u)
            {
                return true;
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
            LastWokenThreadId = threadId;
            LastWokenStatus = status;
            LastWokenIndex = signaledIndex;
            TotalWakeupCount++;
        }
    }
}
