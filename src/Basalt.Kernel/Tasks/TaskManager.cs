using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sched;
using Basalt.Kernel.Sync;

namespace Basalt.Kernel.Tasks
{
    /// <summary>Represents the lifecycle state of a kernel-managed Ring-3 task address space.</summary>
    internal enum TaskState : uint
    {
        /// <summary>Slot is unused and available for allocation.</summary>
        Free = 0,

        /// <summary>Task is initialized and owns an isolated PML4 and capability table.</summary>
        Ready = 1,

        /// <summary>At least one thread in this task is currently executing in Ring 3.</summary>
        Running = 2,

        /// <summary>Task faulted with FreezeOnFault enabled and is preserved for inspection.</summary>
        Frozen = 3,

        /// <summary>Task was terminated on an unhandled fault and is being reclaimed.</summary>
        Killed = 4,

        /// <summary>Task is draining remote processors outside TaskLock prior to final reclamation.</summary>
        Stopping = 5
    }

    /// <summary>Holds address space, active-CPU TLB mask, object generation, fault snapshot, and capability slots for one Ring-3 task.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct TaskControlBlock
    {
        /// <summary>One-based task identifier (0 when free).</summary>
        internal uint TaskId;

        /// <summary>Current lifecycle state of the task.</summary>
        internal TaskState State;

        /// <summary>Policy flags controlling fault handling and isolation mode.</summary>
        internal TaskFlags Flags;

        /// <summary>Count of live threads currently attached to this task.</summary>
        internal uint ThreadCount;

        /// <summary>Monotonically incremented generation counter preventing stale Task handle aliasing across slot reuse.</summary>
        internal uint ObjectGeneration;

        /// <summary>Optional one-based IPC channel endpoint receiving FaultRecords on unhandled Ring-3 exceptions.</summary>
        internal uint SupervisorFaultEndpointId;

        /// <summary>Expected endpoint generation binding <see cref="SupervisorFaultEndpointId"/> to its exact lifetime.</summary>
        internal uint SupervisorFaultEndpointGen;

        /// <summary>Non-zero for boot or proof root tasks not requiring an external parent management capability handle.</summary>
        internal uint IsRootTask;

        /// <summary>Stable 64-bit launch correlation identifier emitted in <see cref="FaultRecord.FaultingTask"/>.</summary>
        internal ulong FaultCorrelationId;

        /// <summary>Bitmask of logical CPUs currently holding this task's CR3 for targeted TLB shootdowns.</summary>
        internal ulong ActiveCpuMask;

        /// <summary>Physical address of the task private PML4 table.</summary>
        internal ulong Pml4Physical;

        /// <summary>Physical address of the sealed Ring-3 syscall trampoline page.</summary>
        internal ulong TrampolinePhys;

        /// <summary>Physical address of an optional single-page raw payload, or 0 for PE32+ VMO-loaded tasks.</summary>
        internal ulong CodePhys;

        /// <summary>Inspector handle token assigned when frozen on fault.</summary>
        internal ulong FrozenInspectorToken;

        /// <summary>Captured CPU trap frame when <see cref="State"/> is <see cref="TaskState.Frozen"/>.</summary>
        internal TrapFrame FrozenTrapFrame;

        /// <summary>Fixed array of 128 16-byte <see cref="CapabilitySlot"/> entries.</summary>
        internal fixed byte HandleSlots[128 * 16];
    }

    /// <summary>Static storage buffer holding up to 32 <see cref="TaskControlBlock"/> instances.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct TaskTableStorage
    {
        /// <summary>Raw byte backing store sized for 32 task control blocks.</summary>
        internal fixed byte Bytes[32 * 2368];
    }

    /// <summary>Manages isolated Ring-3 task address spaces, capability handle tables, and two-phase deadlock-free teardown.</summary>
    internal static unsafe class TaskManager
    {
        /// <summary>Maximum number of concurrent tasks supported in the static kernel table.</summary>
        internal const int MaxTasks = 32;

        /// <summary>Maximum number of capability handle slots per task.</summary>
        internal const int MaxHandlesPerTask = 128;

        /// <summary>Fixed Ring-3 virtual address where raw Stage 2 payload code is mapped RX.</summary>
        internal const ulong UserCodeVirtAddr = 0x0000_0080_0000_0000UL;

        /// <summary>Fixed Ring-3 virtual address of the sealed capability syscall trampoline page.</summary>
        internal const ulong TrampolineVirtAddr = 0x0000_7FFF_FFFF_0000UL;

        /// <summary>Exact return RIP immediately after the 2-byte SYSCALL opcode in the sealed trampoline.</summary>
        internal const ulong TrampolineReturnRip = 0x0000_7FFF_FFFF_0002UL;

        /// <summary>Rank-1 IRQ-safe ticket spinlock protecting task, thread, and capability handle tables.</summary>
        internal static TicketSpinLock TaskLock;

        /// <summary>Static array of task control blocks.</summary>
        internal static TaskTableStorage Tasks;

        /// <summary>Fault telemetry captured for the most recent Ring-3 hardware exception.</summary>
        internal static FaultRecord LastFault;

        /// <summary>Cumulative count of FaultRecords dropped due to full, closed, or mismatched fault ring endpoints.</summary>
        internal static ulong TotalDroppedFaultRecords;

        /// <summary>Monotonic counter generating unique inspector tokens for frozen tasks under <see cref="TaskLock"/>.</summary>
        private static ulong _nextFrozenToken;

        /// <summary>Resets all task, thread, channel, and VMO tables prior to starting Ring-3 execution.</summary>
        internal static void Initialize()
        {
            IommuDomainStore.ResetRuntimeBindings();
            VmoStore.Reset();
            ChannelStore.Reset();
            ThreadManager.Reset();
            LastFault = default;
            TotalDroppedFaultRecords = 0;

            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                _nextFrozenToken = 0;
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

        /// <summary>Returns the next unique inspector token for a frozen task while holding <see cref="TaskLock"/>.</summary>
        /// <returns>Monotonically incremented non-zero frozen inspector token.</returns>
        internal static ulong NextFrozenTokenLocked()
        {
            if (_nextFrozenToken == 0)
            {
                _nextFrozenToken = 0xF000_0001UL;
            }
            return _nextFrozenToken++;
        }

        /// <summary>Returns the count of active thread XSAVE physical frames while holding <see cref="TaskLock"/>.</summary>
        /// <returns>Count of 4 KiB frames currently allocated to live thread XSAVE areas.</returns>
        internal static ulong CountActiveThreadFramesLocked()
        {
            return ThreadManager.CountActiveXsaveFramesLocked();
        }

        /// <summary>Returns the XSAVE frame physical address for thread slot <paramref name="slotIndex"/> if active while holding <see cref="TaskLock"/>.</summary>
        /// <param name="slotIndex">Zero-based thread slot index.</param>
        /// <returns>4 KiB physical address or 0 when inactive.</returns>
        internal static ulong GetActiveThreadXsaveFramePhysLocked(int slotIndex)
        {
            if (slotIndex < 0 || slotIndex >= ThreadManager.MaxThreads)
            {
                return 0;
            }
            ThreadControlBlock* th = ThreadManager.GetThreadSlot(slotIndex);
            return th->State != ThreadState.Free ? th->XsaveAreaPhys : 0;
        }

        /// <summary>Returns a pointer to the task control block at zero-based slot <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based slot index (0 to <see cref="MaxTasks"/> - 1).</param>
        /// <returns>Pointer to the <see cref="TaskControlBlock"/> slot.</returns>
        internal static TaskControlBlock* GetTaskSlot(int index)
        {
            fixed (TaskTableStorage* storage = &Tasks)
            {
                return ((TaskControlBlock*)storage->Bytes) + index;
            }
        }

        /// <summary>Looks up an active task control block by its one-based task identifier.</summary>
        /// <param name="taskId">One-based task identifier.</param>
        /// <returns>Pointer to the matching <see cref="TaskControlBlock"/>, or null if invalid or inactive.</returns>
        internal static TaskControlBlock* GetTaskById(uint taskId)
        {
            if (taskId == 0 || taskId > MaxTasks)
            {
                return null;
            }
            TaskControlBlock* t = GetTaskSlot((int)(taskId - 1));
            return t->TaskId == taskId ? t : null;
        }

        /// <summary>Creates an empty isolated Ring-3 task with its own PML4 and sealed syscall trampoline, ready for PE32+ VMO loading.</summary>
        /// <param name="flags">Fault and isolation policy flags for the new task.</param>
        /// <returns>Pointer to the newly initialized <see cref="TaskControlBlock"/>, or null on failure.</returns>
        internal static TaskControlBlock* CreateEmptyTask(TaskFlags flags)
        {
            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                TaskControlBlock* task = CreateTaskInternalLocked(flags, 0, 0);
                IrqSpinLock.Release(tlk, tok);
                return task;
            }
        }

        /// <summary>Creates an isolated Ring-3 task pre-mapped with a single RX raw machine-code page at <see cref="UserCodeVirtAddr"/>.</summary>
        /// <param name="flags">Fault policy flags for the new task.</param>
        /// <param name="payloadStart">Start address of machine-code bytes to copy into the user code page.</param>
        /// <param name="payloadLength">Byte length of the machine-code payload (1 to 4096 bytes).</param>
        /// <returns>Pointer to the newly initialized <see cref="TaskControlBlock"/>, or null on failure.</returns>
        internal static TaskControlBlock* CreateRawPayloadTask(TaskFlags flags, ulong payloadStart, ulong payloadLength)
        {
            if (payloadLength == 0 || payloadLength > 4096)
            {
                return null;
            }
            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                TaskControlBlock* task = CreateTaskInternalLocked(flags, payloadStart, payloadLength);
                IrqSpinLock.Release(tlk, tok);
                return task;
            }
        }

        /// <summary>Allocates a task slot, PML4, sealed trampoline, and optional raw payload page while holding <see cref="TaskLock"/>.</summary>
        /// <param name="flags">Fault and isolation policy flags.</param>
        /// <param name="payloadStart">Optional raw payload start address, or 0 for PE-loaded tasks.</param>
        /// <param name="payloadLength">Optional raw payload byte length, or 0 for PE-loaded tasks.</param>
        /// <returns>Pointer to the initialized <see cref="TaskControlBlock"/>, or null on failure.</returns>
        internal static TaskControlBlock* CreateTaskInternalLocked(TaskFlags flags, ulong payloadStart, ulong payloadLength)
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
            ulong trampPhys = PhysicalAllocator.AllocZeroFrame4K();
            ulong codePhys = payloadLength > 0 ? PhysicalAllocator.AllocZeroFrame4K() : 0;

            if (pml4 == 0 || trampPhys == 0 || (payloadLength > 0 && codePhys == 0))
            {
                if (codePhys != 0) PhysicalAllocator.FreeFrame4K(codePhys);
                if (trampPhys != 0) PhysicalAllocator.FreeFrame4K(trampPhys);
                if (pml4 != 0) PageTables.DestroyTaskPml4(pml4);
                return null;
            }

            ulong trampSrc = CpuNative.GetCapTrampolineStart();
            ulong trampLen = CpuNative.GetCapTrampolineEnd() - trampSrc;
            byte* trampDst = (byte*)PhysicalAllocator.PhysToVirt(trampPhys);
            byte* trampSrcPtr = (byte*)trampSrc;
            for (ulong i = 0; i < trampLen; i++)
            {
                trampDst[i] = trampSrcPtr[i];
            }

            bool mapped = PageTables.MapUser4K(pml4, TrampolineVirtAddr, trampPhys, writable: false, executable: true);
            if (mapped && payloadLength > 0)
            {
                byte* codeDst = (byte*)PhysicalAllocator.PhysToVirt(codePhys);
                byte* codeSrc = (byte*)payloadStart;
                for (ulong i = 0; i < payloadLength; i++)
                {
                    codeDst[i] = codeSrc[i];
                }
                mapped = PageTables.MapUser4K(pml4, UserCodeVirtAddr, codePhys, writable: false, executable: true);
            }

            if (!mapped)
            {
                if (codePhys != 0) PhysicalAllocator.FreeFrame4K(codePhys);
                PhysicalAllocator.FreeFrame4K(trampPhys);
                PageTables.DestroyTaskPml4(pml4);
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
            task->FaultCorrelationId = task->TaskId;
            task->ActiveCpuMask = 0;
            task->Pml4Physical = pml4;
            task->TrampolinePhys = trampPhys;
            task->CodePhys = codePhys;
            task->FrozenInspectorToken = 0;
            task->FrozenTrapFrame = default;

            CapabilityTableOps.PrepareTaskSlots((CapabilitySlot*)task->HandleSlots, MaxHandlesPerTask);
            return task;
        }

        /// <summary>Acquires <see cref="TaskLock"/> and inserts a new capability handle into <paramref name="task"/>.</summary>
        /// <param name="task">Target task whose handle table receives the slot.</param>
        /// <param name="kind">Kernel object type bound to the handle.</param>
        /// <param name="rights">Permission bitmask authorized by the handle.</param>
        /// <param name="objectId">Kernel object identifier.</param>
        /// <param name="isDerivedGrant">Non-zero if the handle was derived via attenuation.</param>
        /// <param name="handle">Receives the packed 64-bit capability handle.</param>
        /// <param name="slotIndex">Receives the zero-based handle table slot index.</param>
        /// <returns>True if a free handle slot was allocated.</returns>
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

        /// <summary>Allocates a free capability slot in <paramref name="task"/> while holding <see cref="TaskLock"/>, capturing target generation automatically.</summary>
        /// <param name="task">Target task whose handle table receives the slot.</param>
        /// <param name="kind">Kernel object type bound to the handle.</param>
        /// <param name="rights">Permission bitmask authorized by the handle.</param>
        /// <param name="objectId">Kernel object identifier.</param>
        /// <param name="isDerivedGrant">Non-zero if the handle was derived via attenuation.</param>
        /// <param name="handle">Receives the packed 64-bit capability handle.</param>
        /// <param name="slotIndex">Receives the zero-based handle table slot index.</param>
        /// <returns>True if a free handle slot was allocated.</returns>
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
            else if (kind == ObjectKind.Thread)
            {
                ThreadControlBlock* th = ThreadManager.GetThreadById(objectId);
                targetGen = th != null ? th->ObjectGeneration : 0u;
            }
            else if (kind == ObjectKind.DeviceCap)
            {
                targetGen = IommuDomainStore.GetDeviceGenerationLocked(objectId);
            }
            else if (kind == ObjectKind.IrqEvent)
            {
                targetGen = IommuDomainStore.GetIrqEventGenerationLocked(objectId);
            }
            return TryInsertHandleWithTargetGenLocked(
                task,
                kind,
                rights,
                objectId,
                targetGen,
                isDerivedGrant,
                incrementThreadRef: true,
                out handle,
                out slotIndex);
        }

        /// <summary>Allocates a free capability slot with an explicit <paramref name="targetGeneration"/> while holding <see cref="TaskLock"/>.</summary>
        /// <param name="task">Target task receiving the capability slot.</param>
        /// <param name="kind">Kernel object kind.</param>
        /// <param name="rights">Effective rights bitmask.</param>
        /// <param name="objectId">Kernel object identifier.</param>
        /// <param name="targetGeneration">Target object generation counter.</param>
        /// <param name="isDerivedGrant">Non-zero for attenuated derived grants.</param>
        /// <param name="incrementThreadRef">True to increment thread HandleRefCount for new thread handles, false for linear moves.</param>
        /// <param name="handle">Receives the packed 64-bit capability handle.</param>
        /// <param name="slotIndex">Receives the allocated zero-based slot index.</param>
        /// <returns>True when a free handle slot was populated.</returns>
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
            bool ok = CapabilityTableOps.TryInsertSlot(
                (CapabilitySlot*)task->HandleSlots,
                MaxHandlesPerTask,
                kind,
                rights,
                objectId,
                targetGeneration,
                isDerivedGrant,
                out handle,
                out slotIndex);
            if (ok && kind == ObjectKind.Thread && incrementThreadRef)
            {
                ThreadControlBlock* th = ThreadManager.GetThreadById(objectId);
                if (th != null && th->ObjectGeneration == targetGeneration)
                {
                    th->HandleRefCount++;
                }
            }
            return ok;
        }

        /// <summary>Validates a packed 64-bit handle of any object kind against <paramref name="task"/> while holding <see cref="TaskLock"/>.</summary>
        /// <param name="task">Task presenting the capability handle.</param>
        /// <param name="handle">Packed 64-bit capability handle.</param>
        /// <param name="outSlot">Receives the validated <see cref="CapabilitySlot"/> pointer.</param>
        /// <returns>True if slot index, kind, generation, and rights match an occupied slot.</returns>
        internal static bool TryResolveAnyHandleLocked(
            TaskControlBlock* task,
            ulong handle,
            out CapabilitySlot* outSlot)
        {
            return CapabilityTableOps.TryResolveAnySlot((CapabilitySlot*)task->HandleSlots, MaxHandlesPerTask, handle, out outSlot);
        }

        /// <summary>Validates a packed 64-bit handle against <paramref name="task"/> while holding <see cref="TaskLock"/>.</summary>
        /// <param name="task">Task presenting the capability handle.</param>
        /// <param name="handle">Packed 64-bit capability handle.</param>
        /// <param name="expectedKind">Expected object kind for the operation.</param>
        /// <param name="outSlot">Receives the validated <see cref="CapabilitySlot"/> pointer.</param>
        /// <returns>True if slot index, kind, generation, and rights match exactly.</returns>
        internal static bool TryResolveHandleLocked(
            TaskControlBlock* task,
            ulong handle,
            ObjectKind expectedKind,
            out CapabilitySlot* outSlot)
        {
            return CapabilityTableOps.TryResolveSlot((CapabilitySlot*)task->HandleSlots, MaxHandlesPerTask, handle, expectedKind, out outSlot);
        }

        /// <summary>Clears a capability slot during a linear HandleTransfer move without closing the transferred kernel object.</summary>
        /// <param name="task">Sending task whose slot is revoked atomically.</param>
        /// <param name="slotIndex">Zero-based slot index to clear.</param>
        internal static void ClearSlotForLinearMoveLocked(TaskControlBlock* task, uint slotIndex)
        {
            CapabilityTableOps.ClearSlotAndBumpGeneration((CapabilitySlot*)task->HandleSlots, MaxHandlesPerTask, slotIndex);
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

        /// <summary>Finalizes a <see cref="TaskState.Killed"/> tombstone slot back to <see cref="TaskState.Free"/> once its owner Manage handle closes.</summary>
        /// <param name="task">Task control block in <see cref="TaskState.Killed"/> state.</param>
        /// <param name="expectedGeneration">Expected object generation, or 0 to match any live generation.</param>
        internal static void ReleaseKilledTombstoneLocked(TaskControlBlock* task, uint expectedGeneration)
        {
            if (task == null || task->State != TaskState.Killed)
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
        }

        /// <summary>Notifies <see cref="ThreadManager"/> when an unread queued thread handle is closed during channel inbox cleanup.</summary>
        /// <param name="threadId">One-based thread identifier.</param>
        /// <param name="targetGeneration">Expected thread object generation.</param>
        internal static void OnQueuedThreadHandleClosedLocked(uint threadId, uint targetGeneration)
        {
            if (threadId != 0)
            {
                ThreadManager.OnThreadHandleClosedLocked(threadId, targetGeneration);
            }
        }

        /// <summary>Clears a capability slot, closes owned channel endpoints or reaps thread refs, and bumps generation while holding <see cref="TaskLock"/>.</summary>
        /// <param name="task">Task owning the handle table.</param>
        /// <param name="slotIndex">Zero-based slot index to invalidate.</param>
        /// <returns>True when all hardware IOMMU operations triggered by closure succeeded, or false on timeout.</returns>
        internal static bool InvalidateHandleSlotLocked(TaskControlBlock* task, uint slotIndex)
        {
            int ignored = 0;
            return InvalidateHandleSlotLocked(task, slotIndex, orphanTaskIds: null, orphanTaskGens: null, ref ignored, maxOrphans: 0);
        }

        /// <summary>Clears a capability slot, closes owned endpoints, and collects any unread managed Task handles while holding <see cref="TaskLock"/> and <see cref="VmoStore.VmoLock"/>.</summary>
        /// <param name="task">Task owning the handle table.</param>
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
            uint prevObjectId = slots[slotIndex].ObjectId;
            uint prevTargetGen = slots[slotIndex].TargetGeneration;
            CapabilityTableOps.ClearSlotAndBumpGeneration(slots, MaxHandlesPerTask, slotIndex);
            if (prevKind == ObjectKind.Channel && prevObjectId != 0)
            {
                return ChannelStore.OnEndpointHandleClosedLocked(prevObjectId, CpuNative.Rdtsc(), orphanTaskIds, orphanTaskGens, ref orphanTaskCount, maxOrphans);
            }
            if (prevKind == ObjectKind.Thread && prevObjectId != 0)
            {
                ThreadManager.OnThreadHandleClosedLocked(prevObjectId, prevTargetGen);
            }
            else if (prevKind == ObjectKind.IrqEvent && prevObjectId != 0)
            {
                return IommuDomainStore.OnIrqEventClosedLocked(prevObjectId, prevTargetGen, CpuNative.Rdtsc());
            }
            return true;
        }

        /// <summary>Checks whether a thread object satisfies a WaitSetWait predicate matching <paramref name="targetGeneration"/> while holding TaskLock.</summary>
        /// <param name="threadId">One-based thread identifier.</param>
        /// <param name="targetGeneration">Expected thread object generation captured at handle insertion.</param>
        /// <returns>True if the thread exited, froze, or was reaped/reused under a newer generation.</returns>
        internal static bool IsThreadSatisfiedForWaitLocked(uint threadId, uint targetGeneration)
        {
            ThreadControlBlock* th = ThreadManager.GetThreadById(threadId);
            if (th == null || th->State == ThreadState.Free)
            {
                return true;
            }
            if (targetGeneration != 0u && th->ObjectGeneration != targetGeneration)
            {
                return true;
            }
            return th->State == ThreadState.Exited || th->State == ThreadState.Frozen;
        }

        /// <summary>Marks <paramref name="threadId"/> Blocked atomically while holding TaskLock prior to unwinding into the scheduler.</summary>
        /// <param name="threadId">One-based thread identifier.</param>
        internal static void MarkThreadBlockedLocked(uint threadId)
        {
            ThreadControlBlock* th = ThreadManager.GetThreadById(threadId);
            if (th != null)
            {
                th->State = ThreadState.Blocked;
            }
        }

        /// <summary>Wakes a blocked thread with <paramref name="status"/> and <paramref name="signaledIndex"/> and re-enqueues it on <paramref name="targetCpuId"/>.</summary>
        /// <param name="threadId">One-based identifier of the blocked thread.</param>
        /// <param name="targetCpuId">Preferred logical processor index.</param>
        /// <param name="status">WaitSetWait return status written into RAX.</param>
        /// <param name="signaledIndex">Signaled handle index written into RDX.</param>
        internal static void DeliverWaitWakeup(uint threadId, uint targetCpuId, KernelStatus status, ulong signaledIndex)
        {
            ThreadControlBlock* th = ThreadManager.GetThreadById(threadId);
            if (th == null || th->State != ThreadState.Blocked)
            {
                return;
            }
            TaskControlBlock* owner = GetTaskById(th->OwnerTaskId);
            if (owner == null ||
                owner->State == TaskState.Free ||
                owner->State == TaskState.Killed ||
                owner->State == TaskState.Stopping ||
                owner->State == TaskState.Frozen)
            {
                return;
            }
            th->Context.Rax = (ulong)(long)status;
            th->Context.Rdx = (long)status < 0L ? 0UL : signaledIndex;
            th->State = ThreadState.Ready;
            Scheduler.SubmitThread(th, targetCpuId);
        }

        /// <summary>Destroys <paramref name="task"/> via the two-phase deadlock-free stop and reclaim sequence with optional generation check.</summary>
        /// <param name="task">Task control block to tear down.</param>
        /// <param name="expectedGeneration">Expected task object generation, or 0 to match the current instance.</param>
        /// <returns>True when every hardware IOMMU invalidation across this task and its destroyed descendants succeeded, or false if any timed out.</returns>
        internal static bool DestroyTask(TaskControlBlock* task, uint expectedGeneration = 0u)
        {
            FaultRecord empty = default;
            return StopOrFreezeTask(task, expectedGeneration, freeze: false, faultFrame: null, faultingThreadId: 0u, in empty);
        }

        /// <summary>Executes unified two-phase multicore task freeze or teardown without ever spinning on remote CPUs under <see cref="TaskLock"/>.</summary>
        /// <param name="task">Target task control block.</param>
        /// <param name="expectedGeneration">Expected task object generation preventing ABA reuse races, or 0 to skip check.</param>
        /// <param name="freeze">True to freeze all threads and preserve inspection state, or false to stop and reclaim all resources.</param>
        /// <param name="faultFrame">Optional faulting thread <see cref="TrapFrame"/> saved when freezing.</param>
        /// <param name="faultingThreadId">Optional one-based identifier of the faulting thread to notify waiters.</param>
        /// <param name="faultRecord">Optional fault record published to the supervisor fault channel.</param>
        /// <returns>True when all hardware IOMMU invalidations performed during freeze or teardown succeeded, or false on timeout.</returns>
        internal static bool StopOrFreezeTask(
            TaskControlBlock* task,
            uint expectedGeneration,
            bool freeze,
            TrapFrame* faultFrame,
            uint faultingThreadId,
            in FaultRecord faultRecord)
        {
            if (task == null)
            {
                return true;
            }

            uint taskId;
            uint taskGen;
            uint faultEpId;
            uint faultEpGen;
            uint frozenThreadCount = 0;
            ulong remoteActive;
            FaultRecord localFault = faultRecord;
            ulong localBit = CpuLocal.IsInitialized ? (1UL << (int)CpuLocal.Current()->CpuId) : 0UL;
            bool allSynced = true;

            uint* childIds = stackalloc uint[MaxTasks];
            uint* childGens = stackalloc uint[MaxTasks];
            int childCount = 0;

            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);

                if (task->State == TaskState.Killed)
                {
                    if (!freeze &&
                        (expectedGeneration == 0u || task->ObjectGeneration == expectedGeneration) &&
                        !HasLiveManageHandleLocked(task->TaskId, task->ObjectGeneration))
                    {
                        ReleaseKilledTombstoneLocked(task, expectedGeneration);
                    }
                    IrqSpinLock.Release(tlk, tok);
                    return true;
                }
                if (task->State == TaskState.Free ||
                    task->State == TaskState.Stopping)
                {
                    IrqSpinLock.Release(tlk, tok);
                    return true;
                }
                if (expectedGeneration != 0u && task->ObjectGeneration != expectedGeneration)
                {
                    IrqSpinLock.Release(tlk, tok);
                    return true;
                }
                if (freeze && task->State == TaskState.Frozen)
                {
                    IrqSpinLock.Release(tlk, tok);
                    return true;
                }

                taskId = task->TaskId;
                taskGen = task->ObjectGeneration;
                faultEpId = task->SupervisorFaultEndpointId;
                faultEpGen = task->SupervisorFaultEndpointGen;

                task->State = freeze ? TaskState.Frozen : TaskState.Stopping;
                if (freeze)
                {
                    ulong token = NextFrozenTokenLocked();
                    task->FrozenInspectorToken = token;
                    if (faultFrame != null)
                    {
                        task->FrozenTrapFrame = *faultFrame;
                    }
                    localFault.FrozenStateHandle = token;
                    LastFault = localFault;
                }
                else if (localFault.FaultingTask != 0)
                {
                    LastFault = localFault;
                }

                ThreadManager.PurgeTaskThreadsFromQueuesLocked(taskId);
                remoteActive = KernelPlatform.AtomicReadFencedU64(&task->ActiveCpuMask) & ~localBit;

                IrqSpinLock.Release(tlk, tok);
            }

            if (CpuLocal.IsInitialized && CpuLocal.OnlineCpuCount > 1u)
            {
                uint onlineCount = CpuLocal.OnlineCpuCount;
                ulong waitTicks = 0;
                while ((remoteActive = KernelPlatform.AtomicReadFencedU64(&task->ActiveCpuMask) & ~localBit) != 0UL)
                {
                    if ((waitTicks & 0xFFUL) == 0UL)
                    {
                        for (uint c = 0; c < onlineCount; c++)
                        {
                            if ((remoteActive & (1UL << (int)c)) != 0UL)
                            {
                                LocalApic.SendIpi(CpuLocal.GetCpuSlot(c)->ApicId, LocalApic.VectorReschedule);
                            }
                        }
                    }
                    TlbShootdown.ServicePendingIfTargeted();
                    CpuNative.SpinPause();
                    waitTicks++;
                }
            }

            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);

                if (task->ObjectGeneration == taskGen)
                {
                    if (freeze)
                    {
                        frozenThreadCount = ThreadManager.FreezeTaskThreadsLocked(taskId);
                        fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
                        {
                            SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                            IommuDomainStore.RevokeTaskDmaOnFreezeLocked(taskId);
                            IrqSpinLock.Release(vlk, vTok);
                        }
                        ChannelStore.WakeSatisfiedWaitersLocked(CpuNative.Rdtsc());
                    }
                    else if (task->State == TaskState.Stopping)
                    {
                        if (!DestroyTaskReclaimLocked(task, childIds, childGens, ref childCount))
                        {
                            allSynced = false;
                        }
                    }
                }

                IrqSpinLock.Release(tlk, tok);
            }

            if (faultEpId != 0 && localFault.FaultingTask != 0)
            {
                if (!ChannelStore.PostFaultRecord(
                    faultEpId,
                    faultEpGen,
                    in localFault,
                    freeze ? faultFrame : null,
                    faultingThreadId,
                    frozenThreadCount,
                    CpuNative.Rdtsc()))
                {
                    TotalDroppedFaultRecords++;
                }
            }
            if (faultingThreadId != 0)
            {
                ChannelStore.NotifyThreadExited(faultingThreadId, CpuNative.Rdtsc());
            }

            for (int i = 0; i < childCount; i++)
            {
                TaskControlBlock* child = GetTaskById(childIds[i]);
                if (child != null && child->State != TaskState.Free && child->ObjectGeneration == childGens[i])
                {
                    if (!DestroyTask(child, childGens[i]))
                    {
                        allSynced = false;
                    }
                }
            }
            return allSynced;
        }

        /// <summary>Reclaims all threads, VMOs, handles, page tables, and private frames for a quiescent task while holding <see cref="TaskLock"/>.</summary>
        /// <param name="task">Quiescent task control block with zero remote active cores.</param>
        /// <param name="childIds">Output worklist receiving one-based IDs of owned child tasks to stop after releasing locks.</param>
        /// <param name="childGens">Output worklist receiving expected object generations of owned child tasks.</param>
        /// <param name="childCount">Running count of queued child tasks.</param>
        /// <returns>True when every hardware IOMMU invalidation during reclamation succeeded, or false if any timed out.</returns>
        private static bool DestroyTaskReclaimLocked(TaskControlBlock* task, uint* childIds, uint* childGens, ref int childCount)
        {
            bool allSynced = true;
            uint id = task->TaskId;
            task->State = TaskState.Killed;

            ThreadManager.DestroyTaskThreadsLocked(id);

            CapabilitySlot* slots = (CapabilitySlot*)task->HandleSlots;
            for (uint s = 0; s < MaxHandlesPerTask; s++)
            {
                if (slots[s].Kind == ObjectKind.Task &&
                    (slots[s].Rights & RightsMask.Manage) != 0 &&
                    slots[s].ObjectId != 0 &&
                    slots[s].ObjectId != id &&
                    childCount < MaxTasks)
                {
                    childIds[childCount] = slots[s].ObjectId;
                    childGens[childCount] = slots[s].TargetGeneration;
                    childCount++;
                }
            }

            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                if (!IommuDomainStore.OnTaskDestroyedLocked(id))
                {
                    allSynced = false;
                }
                if (!VmoStore.DestroyOwnedByTaskLocked(id))
                {
                    allSynced = false;
                }
                VmoStore.RemoveTaskReferencesLocked(id);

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

            ChannelStore.WakeSatisfiedWaitersLocked(CpuNative.Rdtsc());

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

            task->ThreadCount = 0;
            task->ActiveCpuMask = 0;
            task->FrozenInspectorToken = 0;
            task->SupervisorFaultEndpointId = 0;
            task->SupervisorFaultEndpointGen = 0;
            task->FaultCorrelationId = 0;

            if (task->IsRootTask == 0u && HasLiveManageHandleLocked(id, task->ObjectGeneration))
            {
                task->State = TaskState.Killed;
                task->TaskId = id;
            }
            else
            {
                task->State = TaskState.Free;
                task->TaskId = 0;
                task->IsRootTask = 0;
            }
            return allSynced;
        }
    }
}
