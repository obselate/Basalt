using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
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
        Killed = 4
    }

    /// <summary>Represents the register frame populated by the SYSCALL entry stub in boot_trap.S.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct SyscallFrame
    {
        /// <summary>Capability syscall number passed in RAX.</summary>
        internal ulong CallId;

        /// <summary>Syscall argument 0 passed in RDI.</summary>
        internal ulong Arg0;

        /// <summary>Syscall argument 1 passed in RSI.</summary>
        internal ulong Arg1;

        /// <summary>Syscall argument 2 passed in RDX.</summary>
        internal ulong Arg2;

        /// <summary>Syscall argument 3 passed in R10.</summary>
        internal ulong Arg3;

        /// <summary>Syscall argument 4 passed in R8.</summary>
        internal ulong Arg4;

        /// <summary>Syscall argument 5 passed in R9.</summary>
        internal ulong Arg5;

        /// <summary>User return RIP captured in RCX by SYSCALL.</summary>
        internal ulong UserRip;

        /// <summary>User RFLAGS captured in R11 by SYSCALL.</summary>
        internal ulong UserRflags;

        /// <summary>User stack pointer captured prior to switching to the kernel syscall stack.</summary>
        internal ulong UserRsp;

        /// <summary>Saved Ring-3 RBX register.</summary>
        internal ulong Rbx;

        /// <summary>Saved Ring-3 RBP register.</summary>
        internal ulong Rbp;

        /// <summary>Saved Ring-3 R12 register.</summary>
        internal ulong R12;

        /// <summary>Saved Ring-3 R13 register.</summary>
        internal ulong R13;

        /// <summary>Saved Ring-3 R14 register.</summary>
        internal ulong R14;

        /// <summary>Saved Ring-3 R15 register.</summary>
        internal ulong R15;

        /// <summary>Signed <see cref="KernelStatus"/> value returned to Ring 3 in RAX.</summary>
        internal long ReturnStatus;

        /// <summary>First output payload value returned to Ring 3 in RDX.</summary>
        internal ulong OutValue0;

        /// <summary>Second output payload value returned to Ring 3 in R8.</summary>
        internal ulong OutValue1;

        /// <summary>16-byte stack alignment padding.</summary>
        internal ulong Padding;
    }

    /// <summary>Holds address space, active-CPU TLB mask, fault snapshot, and capability slots for one Ring-3 task.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct TaskControlBlock
    {
        /// <summary>One-based task identifier (0 when free).</summary>
        internal uint TaskId;

        /// <summary>Current lifecycle state of the task.</summary>
        internal TaskState State;

        /// <summary>Policy flags controlling fault handling.</summary>
        internal TaskFlags Flags;

        /// <summary>Count of live threads currently attached to this task.</summary>
        internal uint ThreadCount;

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

        /// <summary>Optional one-based IPC channel endpoint receiving FaultRecords on unhandled Ring-3 exceptions.</summary>
        internal uint SupervisorFaultEndpointId;

        /// <summary>Explicit alignment padding.</summary>
        internal uint FaultEndpointPad;

        /// <summary>Captured CPU trap frame when <see cref="State"/> is <see cref="TaskState.Frozen"/>.</summary>
        internal TrapFrame FrozenTrapFrame;

        /// <summary>Fixed array of 64 16-byte <see cref="CapabilitySlot"/> entries.</summary>
        internal fixed byte HandleSlots[64 * 16];
    }

    /// <summary>Static storage buffer holding up to 16 <see cref="TaskControlBlock"/> instances.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct TaskTableStorage
    {
        /// <summary>Raw byte backing store sized for 16 task control blocks.</summary>
        internal fixed byte Bytes[16 * 1536];
    }

    /// <summary>Manages isolated Ring-3 task address spaces, capability handle tables, and deterministic resource teardown.</summary>
    internal static unsafe class TaskManager
    {
        /// <summary>Maximum number of concurrent tasks supported in the static kernel table.</summary>
        internal const int MaxTasks = 16;

        /// <summary>Maximum number of capability handle slots per task.</summary>
        internal const int MaxHandlesPerTask = 64;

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

        /// <summary>Monotonic counter generating unique inspector tokens for frozen tasks.</summary>
        private static ulong _nextFrozenToken;

        /// <summary>Resets all task, thread, and VMO tables prior to starting Ring-3 execution.</summary>
        internal static void Initialize()
        {
            VmoStore.Reset();
            ChannelStore.Reset();
            ThreadManager.Reset();
            LastFault = default;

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

        /// <summary>Returns the next unique inspector token for a frozen task.</summary>
        /// <returns>Monotonically incremented non-zero frozen inspector token.</returns>
        internal static ulong NextFrozenToken()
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
        /// <param name="flags">Fault policy flags for the new task.</param>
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
        /// <param name="flags">Fault policy flags.</param>
        /// <param name="payloadStart">Optional raw payload start address, or 0 for PE-loaded tasks.</param>
        /// <param name="payloadLength">Optional raw payload byte length, or 0 for PE-loaded tasks.</param>
        /// <returns>Pointer to the initialized <see cref="TaskControlBlock"/>, or null on failure.</returns>
        private static TaskControlBlock* CreateTaskInternalLocked(TaskFlags flags, ulong payloadStart, ulong payloadLength)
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
            task->TaskId = (uint)(slot + 1);
            task->State = TaskState.Ready;
            task->Flags = flags;
            task->ThreadCount = 0;
            task->ActiveCpuMask = 0;
            task->Pml4Physical = pml4;
            task->TrampolinePhys = trampPhys;
            task->CodePhys = codePhys;
            task->FrozenInspectorToken = 0;
            task->SupervisorFaultEndpointId = 0;
            task->FaultEndpointPad = 0;
            task->FrozenTrapFrame = default;

            CapabilitySlot* slots = (CapabilitySlot*)task->HandleSlots;
            for (int s = 0; s < MaxHandlesPerTask; s++)
            {
                uint gen = slots[s].Generation;
                if (gen == 0)
                {
                    gen = 1;
                }
                slots[s].Generation = gen;
                slots[s].ObjectId = 0;
                slots[s].Kind = ObjectKind.None;
                slots[s].Rights = RightsMask.None;
                slots[s].IsDerivedGrant = 0;
            }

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

        /// <summary>Allocates a free capability slot in <paramref name="task"/> while holding <see cref="TaskLock"/>.</summary>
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
            if (slot->Kind != expectedKind)
            {
                return false;
            }
            if (slot->Generation != HandleCodec.GetGeneration(handle))
            {
                return false;
            }
            if (slot->Rights != HandleCodec.GetRights(handle))
            {
                return false;
            }
            outSlot = slot;
            return true;
        }

        /// <summary>Clears a capability slot during a linear HandleTransfer move without closing the transferred kernel object.</summary>
        /// <param name="task">Sending task whose slot is revoked atomically.</param>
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

        /// <summary>Clears a capability slot, closes owned channel endpoints, and increments its generation counter while holding <see cref="TaskLock"/>.</summary>
        /// <param name="task">Task owning the handle table.</param>
        /// <param name="slotIndex">Zero-based slot index to invalidate.</param>
        internal static void InvalidateHandleSlotLocked(TaskControlBlock* task, uint slotIndex)
        {
            if (slotIndex >= MaxHandlesPerTask)
            {
                return;
            }
            CapabilitySlot* slots = (CapabilitySlot*)task->HandleSlots;
            ObjectKind prevKind = slots[slotIndex].Kind;
            uint prevObjectId = slots[slotIndex].ObjectId;
            ClearSlotForLinearMoveLocked(task, slotIndex);
            if (prevKind == ObjectKind.Channel && prevObjectId != 0)
            {
                ChannelStore.OnEndpointHandleClosedLocked(prevObjectId, CpuNative.Rdtsc());
            }
        }

        /// <summary>Checks whether a thread object satisfies a WaitSetWait predicate (exited, frozen, or already freed) while holding TaskLock.</summary>
        /// <param name="threadId">One-based thread identifier.</param>
        /// <returns>True if the thread is no longer running or ready.</returns>
        internal static bool IsThreadSatisfiedForWaitLocked(uint threadId)
        {
            ThreadControlBlock* th = ThreadManager.GetThreadById(threadId);
            return th == null || th->State == ThreadState.Free || th->State == ThreadState.Exited || th->State == ThreadState.Frozen;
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
            if (owner == null || owner->State == TaskState.Free || owner->State == TaskState.Killed)
            {
                return;
            }
            th->Context.Rax = (ulong)(long)status;
            th->Context.Rdx = signaledIndex;
            th->State = ThreadState.Ready;
            Scheduler.SubmitThread(th, targetCpuId);
        }

        /// <summary>Reclaims all threads, VMOs, handle slots, user page tables, and private physical frames owned by <paramref name="task"/>.</summary>
        /// <param name="task">Task control block to tear down.</param>
        internal static void DestroyTask(TaskControlBlock* task)
        {
            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                DestroyTaskLocked(task);
                IrqSpinLock.Release(tlk, tok);
            }
        }

        /// <summary>Reclaims all resources owned by <paramref name="task"/> while the caller holds <see cref="TaskLock"/>.</summary>
        /// <param name="task">Task control block to tear down.</param>
        internal static void DestroyTaskLocked(TaskControlBlock* task)
        {
            if (task == null || task->State == TaskState.Free)
            {
                return;
            }

            uint id = task->TaskId;
            task->State = TaskState.Killed;
            ThreadManager.PurgeTaskThreadsFromQueuesLocked(id);

            if (CpuLocal.IsInitialized && CpuLocal.OnlineCpuCount > 1u)
            {
                ulong localBit = 1UL << (int)CpuLocal.Current()->CpuId;
                ulong remoteActive = CpuNative.VolatileReadU64(&task->ActiveCpuMask) & ~localBit;
                if (remoteActive != 0)
                {
                    uint onlineCount = CpuLocal.OnlineCpuCount;
                    for (uint c = 0; c < onlineCount; c++)
                    {
                        if ((remoteActive & (1UL << (int)c)) != 0)
                        {
                            LocalApic.SendIpi(CpuLocal.GetCpuSlot(c)->ApicId, LocalApic.VectorReschedule);
                        }
                    }
                    while ((CpuNative.VolatileReadU64(&task->ActiveCpuMask) & ~localBit) != 0)
                    {
                        TlbShootdown.ServicePendingIfTargeted();
                        CpuNative.SpinPause();
                    }
                }
            }

            ThreadManager.DestroyTaskThreadsLocked(id);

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
            task->ThreadCount = 0;
            task->ActiveCpuMask = 0;
            task->FrozenInspectorToken = 0;
            task->SupervisorFaultEndpointId = 0;
            task->FaultEndpointPad = 0;
        }
    }
}
