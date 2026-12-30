using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Basalt.Kernel.Arch;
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

        /// <summary>Task object generation of the active or most recently completed two-phase teardown.</summary>
        internal uint TeardownGeneration;

        /// <summary>One-based logical CPU identifier currently executing two-phase teardown on this slot.</summary>
        internal uint TeardownOwnerId;

        /// <summary>Bitmask tracking active teardown, teardown hardware failure, active freeze progress, and stopping-caller adopted failures.</summary>
        internal uint TeardownFlags;

        /// <summary>Stable 64-bit launch correlation identifier emitted in <see cref="FaultRecord.FaultingTask"/>.</summary>
        internal ulong FaultCorrelationId;

        /// <summary>Multi-word bitmask of logical CPUs currently holding this task's CR3 for targeted TLB shootdowns.</summary>
        internal CpuMask ActiveCpuMask;

        /// <summary>Multi-word bitmask of logical CPUs that have ever loaded this task's page tables into a PCID or ASID slot.</summary>
        internal CpuMask EverLoadedCpuMask;

        /// <summary>Physical address of the task private PML4 table.</summary>
        internal ulong Pml4Physical;

        /// <summary>Per-task monotonically incremented epoch bumped strictly under VmoLock whenever this task's PML4 changes.</summary>
        internal ulong Pml4MutationEpoch;

        /// <summary>Count of allocated intermediate user page-table frames (PDPT, PD, PT) in this task's PML4.</summary>
        internal uint UserTableFrameCount;

        /// <summary>One-based identifier of the parent task holding the linear Manage capability for this task, or 0 for root tasks.</summary>
        internal uint ParentTaskId;

        /// <summary>Physical address of the sealed Ring-3 syscall trampoline page.</summary>
        internal ulong TrampolinePhys;

        /// <summary>Inspector handle token assigned when frozen on fault.</summary>
        internal ulong FrozenInspectorToken;

        /// <summary>Per-task 64-bit occupancy bitmap for lowest-slot kernel-allocated thread stack windows (slots 0..63).</summary>
        internal ulong StackSlotMask;

        /// <summary>Lower-bound hint of the first unoccupied capability handle slot.</summary>
        internal uint FirstFreeSlot;

        /// <summary>Count of currently occupied capability handle slots in this task.</summary>
        internal uint LiveHandleCount;

        /// <summary>Count of active external Task Manage capability handles targeting this task generation.</summary>
        internal uint ManageHandleRefCount;

        /// <summary>Count of active VMOs currently owned by this task.</summary>
        internal uint OwnedVmoCount;

        /// <summary>Count of active virtual mappings and derived VMO handles referencing this task.</summary>
        internal uint VmoRefCount;

        /// <summary>One-based hierarchical <see cref="TaskQuotaGroup"/> identifier bounding this task subtree, or 0 if unconstrained.</summary>
        internal uint QuotaGroupId;

        /// <summary>Count of synchronous TLB shootdowns currently executing outside locks against this task address space.</summary>
        internal uint InFlightShootdowns;

        /// <summary>Count of lock-free Pico fast-path syscall reflections currently executing against this task's cached trap frame.</summary>
        internal uint InFlightPicoReflect;

        /// <summary>Non-zero when handle slots require a full reset before task slot reuse.</summary>
        internal byte SlotsDirty;

        /// <summary>Non-zero while the task PML4 contains only the sealed syscall trampoline mapping.</summary>
        internal byte TrampolineOnlyPt;

        /// <summary>Explicit alignment padding.</summary>
        internal ushort TaskMetaPad;

        /// <summary>Captured CPU trap frame when <see cref="State"/> is <see cref="TaskState.Frozen"/>.</summary>
        internal TrapFrame FrozenTrapFrame;

        /// <summary>Demand-paged 2-level capability handle table scaling from 256 direct slots up to 1,048,576 handles.</summary>
        internal TaskHandleTable Handles;
    }

    /// <summary>Tracks ownership, completion, and hardware teardown status for one consumed task management close across task generations.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct CloseRegistration
    {
        /// <summary>One-based identifier of the target task being closed.</summary>
        internal uint TargetTaskId;

        /// <summary>Expected object generation of the target task.</summary>
        internal uint TargetGeneration;

        /// <summary>One-based identifier of the supervisor task currently responsible for completing this close, or 0 for kernel or fault origins.</summary>
        internal uint OwnerTaskId;

        /// <summary>Expected object generation of <see cref="OwnerTaskId"/>, or 0 when unowned.</summary>
        internal uint OwnerGeneration;

        /// <summary>Non-zero while this registration slot is allocated.</summary>
        internal byte Active;

        /// <summary>Non-zero once teardown for the target task generation has completed.</summary>
        internal byte Completed;

        /// <summary>Non-zero when any hardware IOMMU flush timed out across the target task or its descendants.</summary>
        internal byte HardwareFailed;

        /// <summary>Reserved alignment byte set to 0.</summary>
        internal byte Reserved;
    }

    /// <summary>Manages isolated Ring-3 task address spaces, demand-paged capability handle tables, and two-phase deadlock-free teardown.</summary>
    internal static unsafe class TaskManager
    {
        /// <summary>Dynamic boot-proportional capacity of concurrent tasks.</summary>
        internal static int MaxTasks;

        /// <summary>Dynamic boot-proportional capacity of concurrent task close registrations.</summary>
        internal static int MaxCloseRegistrations;

        /// <summary>Maximum number of child task close registrations queued in a single stack worklist batch.</summary>
        internal const int MaxWorklistRegs = 128;

        /// <summary>Maximum number of capability handle slots per task (2^20 = 1,048,576).</summary>
        internal const int MaxHandlesPerTask = CapabilityTableOps.MaxHandlesPerTask;

        /// <summary>Fixed Ring-3 virtual address where raw user payload code is mapped RX.</summary>
        internal const ulong UserCodeVirtAddr = 0x0000_0080_0000_0000UL;

        /// <summary>Fixed Ring-3 virtual address of the sealed capability syscall trampoline page.</summary>
        internal const ulong TrampolineVirtAddr = 0x0000_7FFF_FFFF_0000UL;

        /// <summary>Exact return instruction pointer immediately after the sealed trampoline system-call instruction.</summary>
        internal static ulong TrampolineReturnRip => TrampolineVirtAddr + ArchHal.TrampolineSyscallInstructionBytes;

        /// <summary>Teardown flag bit indicating two-phase teardown is currently executing for <see cref="TaskControlBlock.TeardownGeneration"/>.</summary>
        internal const uint FlagTeardownInProgress = 1u;

        /// <summary>Teardown flag bit recording that a hardware IOMMU invalidation timed out during teardown.</summary>
        internal const uint FlagTeardownFailed = 2u;

        /// <summary>Teardown flag bit indicating a FreezeOnFault drain and snapshot sequence is in progress.</summary>
        internal const uint FlagFreezeInProgress = 4u;

        /// <summary>Teardown flag bit recording that a stopping supervisor unwound with an unobserved child hardware timeout.</summary>
        internal const uint FlagAdoptedChildFailed = 8u;

        /// <summary>Rank-1 IRQ-safe ticket spinlock protecting task, thread, and capability handle tables.</summary>
        internal static TicketSpinLock TaskLock;

        /// <summary>Physical base address of the permanently carved <see cref="TaskControlBlock"/> array.</summary>
        private static ulong _tasksPhys;

        /// <summary>Physical base address of the permanently carved <see cref="CloseRegistration"/> array.</summary>
        private static ulong _closeRegsPhys;

        /// <summary>PhysicalAllocator initialization epoch for which task and close-registration arenas were carved.</summary>
        private static ulong _allocatedEpoch;

        /// <summary>Roving allocation hint locating the next free task slot under <see cref="TaskLock"/>.</summary>
        private static int _nextFreeTaskSlot;

        /// <summary>Cumulative count of FaultRecords dropped due to full, closed, or mismatched fault ring endpoints.</summary>
        internal static ulong TotalDroppedFaultRecords;

        /// <summary>Monotonic counter generating unique inspector tokens for frozen tasks under <see cref="TaskLock"/>.</summary>
        private static ulong _nextFrozenToken;

        /// <summary>Count of active entries in the close registration table maintained under <see cref="TaskLock"/>.</summary>
        private static uint _activeCloseRegCount;

        /// <summary>Ensures boot-proportional task and close-registration tables are carved for the active <see cref="PhysicalAllocator.InitEpoch"/>.</summary>
        private static void EnsureInitialized()
        {
            ulong epoch = PhysicalAllocator.InitEpoch;
            if (_allocatedEpoch == epoch && _tasksPhys != 0UL && _closeRegsPhys != 0UL)
            {
                return;
            }
            ulong ramMB = (PhysicalAllocator.TotalFrameCount + 255UL) >> 8;
            int tasks = 64;
            while (tasks < 4096 && (ulong)(tasks * 2) <= ramMB)
            {
                tasks *= 2;
            }
            int closeRegs = tasks * 4;
            if (closeRegs < 512)
            {
                closeRegs = 512;
            }
            ulong tasksPhys = PhysicalAllocator.CarvePermanentArenaBytes((ulong)(uint)tasks * (ulong)sizeof(TaskControlBlock));
            ulong regsPhys = PhysicalAllocator.CarvePermanentArenaBytes((ulong)(uint)closeRegs * (ulong)sizeof(CloseRegistration));
            if (tasksPhys == 0UL || regsPhys == 0UL)
            {
                KernelPlatform.Panic("TaskManager arena carve failed");
                return;
            }
            _tasksPhys = tasksPhys;
            _closeRegsPhys = regsPhys;
            MaxTasks = tasks;
            MaxCloseRegistrations = closeRegs;
            _allocatedEpoch = epoch;
        }

        /// <summary>Resets all task, thread, channel, and VMO tables prior to starting Ring-3 execution.</summary>
        internal static void Initialize()
        {
            EnsureInitialized();
            IommuDomainStore.ResetRuntimeBindings();
            VmoStore.Reset();
            ChannelStore.Reset();
            TaskQuotaStore.Reset();
            ThreadManager.Reset();
            TotalDroppedFaultRecords = 0;

            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                _nextFrozenToken = 0;
                _activeCloseRegCount = 0;
                _nextFreeTaskSlot = 0;
                ulong* words = (ulong*)PhysicalAllocator.PhysToVirt(_tasksPhys);
                int totalWords = (MaxTasks * sizeof(TaskControlBlock)) / 8;
                for (int i = 0; i < totalWords; i++)
                {
                    words[i] = 0UL;
                }
                for (int i = 0; i < MaxTasks; i++)
                {
                    TaskControlBlock* t = GetTaskSlot(i);
                    t->ObjectGeneration = 1u;
                    t->Pml4MutationEpoch = 1UL;
                }
                byte* regBytes = (byte*)PhysicalAllocator.PhysToVirt(_closeRegsPhys);
                int totalRegs = MaxCloseRegistrations * sizeof(CloseRegistration);
                for (int i = 0; i < totalRegs; i++)
                {
                    regBytes[i] = 0;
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
        /// <returns>Count of 4 KB frames currently allocated to live thread XSAVE areas.</returns>
        internal static ulong CountActiveThreadFramesLocked()
        {
            return ThreadManager.CountActiveXsaveFramesLocked();
        }

        /// <summary>Returns the XSAVE frame physical address for thread slot <paramref name="slotIndex"/> if active while holding <see cref="TaskLock"/>.</summary>
        /// <param name="slotIndex">Zero-based thread slot index.</param>
        /// <returns>4 KB physical address or 0 when inactive.</returns>
        internal static ulong GetActiveThreadXsaveFramePhysLocked(int slotIndex)
        {
            if (slotIndex < 0 || slotIndex >= ThreadManager.MaxThreads)
            {
                return 0;
            }
            ThreadControlBlock* th = ThreadManager.GetThreadSlot(slotIndex);
            return th->State != ThreadState.Free ? th->XsaveAreaPhys : 0;
        }

        /// <summary>Returns the charged quota group identifier for active thread slot <paramref name="slotIndex"/> while holding <see cref="TaskLock"/>.</summary>
        /// <param name="slotIndex">Zero-based thread slot index.</param>
        /// <returns>One-based quota group identifier, or 0 when inactive or unconstrained.</returns>
        internal static uint GetActiveThreadQuotaGroupIdLocked(int slotIndex)
        {
            if (slotIndex < 0 || slotIndex >= ThreadManager.MaxThreads)
            {
                return 0u;
            }
            ThreadControlBlock* th = ThreadManager.GetThreadSlot(slotIndex);
            return th->State != ThreadState.Free ? th->ChargedQuotaGroupId : 0u;
        }

        /// <summary>Reports whether active thread slot <paramref name="slotIndex"/> still owns an allocated 4 KB XSAVE physical frame while holding <see cref="TaskLock"/>.</summary>
        /// <param name="slotIndex">Zero-based thread slot index.</param>
        /// <returns>True when the thread is active and owns a non-zero XSAVE frame.</returns>
        internal static bool HasActiveThreadXsaveFrameLocked(int slotIndex)
        {
            return GetActiveThreadXsaveFramePhysLocked(slotIndex) != 0UL;
        }

        /// <summary>Returns a pointer to the task control block at zero-based slot <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based slot index (0 to <see cref="MaxTasks"/> - 1).</param>
        /// <returns>Pointer to the <see cref="TaskControlBlock"/> slot.</returns>
        internal static TaskControlBlock* GetTaskSlot(int index)
        {
            return ((TaskControlBlock*)PhysicalAllocator.PhysToVirt(_tasksPhys)) + index;
        }

        /// <summary>Returns a pointer to the backing <see cref="CapabilitySlot"/> at <paramref name="slotIndex"/> in <paramref name="task"/> while holding <see cref="TaskLock"/>.</summary>
        /// <param name="task">Task owning the handle table.</param>
        /// <param name="slotIndex">Zero-based slot index.</param>
        /// <returns>Pointer to the allocated capability slot, or null if out of range or unallocated.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static CapabilitySlot* TryGetHandleSlotLocked(TaskControlBlock* task, uint slotIndex)
        {
            return task != null ? CapabilityTableOps.TryGetSlotPtr(&task->Handles, slotIndex) : null;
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

        /// <summary>Reports whether <paramref name="task"/> is live (Ready or Running) and eligible to execute syscalls while holding <see cref="TaskLock"/>.</summary>
        /// <param name="task">Task control block to test.</param>
        /// <returns>True when <paramref name="task"/> is non-null and in <see cref="TaskState.Ready"/> or <see cref="TaskState.Running"/> state.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool IsTaskAliveLocked(TaskControlBlock* task)
        {
            return task != null && (task->State == TaskState.Ready || task->State == TaskState.Running);
        }

        /// <summary>Waits until all lock-free Pico fast-path syscall reflections targeting <paramref name="task"/> have drained after a <see cref="TaskControlBlock.Pml4MutationEpoch"/> update.</summary>
        /// <param name="task">Target task control block whose page tables were just mutated.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void WaitInFlightPicoReflect(TaskControlBlock* task)
        {
            if (task == null || (task->Flags & TaskFlags.PicoProcess) == 0)
            {
                return;
            }
            if (KernelPlatform.AtomicFetchAddU32(&task->InFlightPicoReflect, 0u) == 0u)
            {
                return;
            }
            while (KernelPlatform.AtomicLoadAcquireU32(&task->InFlightPicoReflect) != 0u)
            {
                KernelPlatform.PollIpiWhileSpinningIrqsDisabled();
                KernelPlatform.SpinPause();
            }
        }

        /// <summary>Creates an empty isolated Ring-3 task with its own PML4 and sealed syscall trampoline, ready for PE32+ VMO loading.</summary>
        /// <param name="flags">Fault and isolation policy flags for the new task.</param>
        /// <returns>Pointer to the newly initialized <see cref="TaskControlBlock"/>, or null on failure.</returns>
        internal static TaskControlBlock* CreateEmptyTask(TaskFlags flags)
        {
            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                TaskControlBlock* task = CreateTaskInternalLocked(flags);
                IrqSpinLock.Release(tlk, tok);
                return task;
            }
        }

        /// <summary>Allocates a task slot, PML4, and sealed syscall trampoline page while holding <see cref="TaskLock"/>.</summary>
        /// <param name="flags">Fault and isolation policy flags.</param>
        /// <returns>Pointer to the initialized <see cref="TaskControlBlock"/>, or null on failure.</returns>
        internal static TaskControlBlock* CreateTaskInternalLocked(TaskFlags flags)
        {
            int slot = -1;
            int start = _nextFreeTaskSlot;
            if (start < 0 || start >= MaxTasks)
            {
                start = 0;
            }
            for (int off = 0; off < MaxTasks; off++)
            {
                int i = start + off;
                if (i >= MaxTasks)
                {
                    i -= MaxTasks;
                }
                if (GetTaskSlot(i)->State == TaskState.Free)
                {
                    slot = i;
                    _nextFreeTaskSlot = (i + 1) < MaxTasks ? (i + 1) : 0;
                    break;
                }
            }
            if (slot < 0)
            {
                return null;
            }

            ulong pml4 = PageTables.CreateTaskPml4();
            ulong trampPhys = PhysicalAllocator.AllocZeroFrame4K();

            if (pml4 == 0 || trampPhys == 0)
            {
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

            uint userTableFrames = 0u;
            bool mapped = PageTables.MapUser4K(pml4, TrampolineVirtAddr, trampPhys, writable: false, executable: true, flushLocalTlb: false, mutationEpoch: null, userTableFrameCount: &userTableFrames);
            if (!mapped)
            {
                PhysicalAllocator.FreeFrame4K(trampPhys);
                PageTables.DestroyTaskPml4(pml4);
                return null;
            }

            TaskControlBlock* task = GetTaskSlot(slot);
            if (!CapabilityTableOps.InitializeTable(&task->Handles, allowEmergencyReserve: true))
            {
                PhysicalAllocator.FreeFrame4K(trampPhys);
                PageTables.DestroyTaskPml4(pml4);
                return null;
            }

            uint nextGen = task->ObjectGeneration + 1u;
            if (nextGen == 0u)
            {
                nextGen = 1u;
            }
            ulong nextEpoch = task->Pml4MutationEpoch + 1UL;
            if (nextEpoch == 0UL)
            {
                nextEpoch = 1UL;
            }
            task->TaskId = (uint)(slot + 1);
            task->State = TaskState.Ready;
            task->Flags = flags;
            task->ThreadCount = 0;
            task->ObjectGeneration = nextGen;
            task->SupervisorFaultEndpointId = 0;
            task->SupervisorFaultEndpointGen = 0;
            task->IsRootTask = 1u;
            task->TeardownGeneration = 0;
            task->TeardownOwnerId = 0;
            task->TeardownFlags = 0;
            task->FaultCorrelationId = task->TaskId;
            CpuMask.Clear(&task->ActiveCpuMask);
            CpuMask.Clear(&task->EverLoadedCpuMask);
            task->Pml4Physical = pml4;
            task->Pml4MutationEpoch = nextEpoch;
            task->UserTableFrameCount = userTableFrames;
            task->ParentTaskId = 0u;
            task->TrampolinePhys = trampPhys;
            task->FrozenInspectorToken = 0;
            task->StackSlotMask = 0UL;
            task->FirstFreeSlot = 0;
            task->LiveHandleCount = 0;
            task->ManageHandleRefCount = 0;
            task->OwnedVmoCount = 0;
            task->VmoRefCount = 0;
            task->QuotaGroupId = 0;
            task->InFlightShootdowns = 0;
            task->InFlightPicoReflect = 0;
            task->SlotsDirty = 0;
            task->TrampolineOnlyPt = 1;
            task->TaskMetaPad = 0;
            task->FrozenTrapFrame = default;
            return task;
        }

        /// <summary>Atomically attenuates a capability slot's rights in-place to a strict subset of its current rights and returns the repacked handle.</summary>
        /// <param name="task">Owning task holding <paramref name="handle"/>.</param>
        /// <param name="handle">Existing packed 64-bit capability handle.</param>
        /// <param name="expectedKind">Expected object kind.</param>
        /// <param name="newRights">Subset rights bitmask to install.</param>
        /// <param name="outAttenuatedHandle">Receives the repacked 64-bit handle reflecting <paramref name="newRights"/>.</param>
        /// <returns>True when the handle resolved and rights were attenuated in-place.</returns>
        internal static bool TryAttenuateHandleRights(
            TaskControlBlock* task,
            ulong handle,
            ObjectKind expectedKind,
            RightsMask newRights,
            out ulong outAttenuatedHandle)
        {
            outAttenuatedHandle = 0UL;
            if (task == null)
            {
                return false;
            }
            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                bool ok = false;
                if (TryResolveHandleLocked(task, handle, expectedKind, out CapabilitySlot* slot) &&
                    (newRights & ~slot->Rights) == 0)
                {
                    uint slotIdx = HandleCodec.GetSlotIndex(handle);
                    slot->Rights = newRights;
                    outAttenuatedHandle = HandleCodec.Pack(slot->Generation, newRights, slot->Kind, slotIdx);
                    ok = true;
                }
                IrqSpinLock.Release(tlk, tok);
                return ok;
            }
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
            handle = 0;
            slotIndex = 0;
            uint qg = task->QuotaGroupId;
            if (qg != 0u && !TaskQuotaStore.TryChargeHandlesLocked(qg, 1u))
            {
                return false;
            }
            bool ok = CapabilityTableOps.TryInsertSlot(
                &task->Handles,
                ref task->FirstFreeSlot,
                allowEmergencyReserve: task->IsRootTask != 0u,
                kind,
                rights,
                objectId,
                targetGeneration,
                isDerivedGrant,
                out handle,
                out slotIndex,
                quotaGroupId: qg);
            if (!ok)
            {
                if (qg != 0u)
                {
                    TaskQuotaStore.RefundHandlesLocked(qg, 1u);
                }
                return false;
            }
            if (ok)
            {
                task->LiveHandleCount++;
                if (kind == ObjectKind.Task && (rights & RightsMask.Manage) != 0 && objectId != 0)
                {
                    TaskControlBlock* targetTask = GetTaskById(objectId);
                    if (targetTask != null && targetTask->ObjectGeneration == targetGeneration)
                    {
                        targetTask->ManageHandleRefCount++;
                    }
                }
                else if (kind == ObjectKind.Thread && incrementThreadRef)
                {
                    ThreadControlBlock* th = ThreadManager.GetThreadById(objectId);
                    if (th != null && th->ObjectGeneration == targetGeneration)
                    {
                        th->HandleRefCount++;
                    }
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
            return CapabilityTableOps.TryResolveAnySlot(&task->Handles, handle, out outSlot);
        }

        /// <summary>Validates a packed 64-bit handle against <paramref name="task"/> while holding <see cref="TaskLock"/>.</summary>
        /// <param name="task">Task presenting the capability handle.</param>
        /// <param name="handle">Packed 64-bit capability handle.</param>
        /// <param name="expectedKind">Expected object kind for the operation.</param>
        /// <param name="outSlot">Receives the validated <see cref="CapabilitySlot"/> pointer.</param>
        /// <returns>True if slot index, kind, generation, and rights match exactly.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool TryResolveHandleLocked(
            TaskControlBlock* task,
            ulong handle,
            ObjectKind expectedKind,
            out CapabilitySlot* outSlot)
        {
            return CapabilityTableOps.TryResolveSlot(&task->Handles, handle, expectedKind, out outSlot);
        }

        /// <summary>Updates slot handle counts, target Manage reference counts, generation, and free-slot hint for a cleared capability slot while holding <see cref="TaskLock"/>.</summary>
        /// <param name="task">Task owning the capability table.</param>
        /// <param name="slotIndex">Zero-based slot index to clear.</param>
        /// <param name="skipHandleQuotaRefund">True when the caller already refunded the handle count during an atomic linear move.</param>
        private static void ClearSlotBookkeepingLocked(TaskControlBlock* task, uint slotIndex, bool skipHandleQuotaRefund = false)
        {
            if (task == null || slotIndex >= (uint)MaxHandlesPerTask)
            {
                return;
            }
            CapabilitySlot* slot = CapabilityTableOps.TryGetSlotPtr(&task->Handles, slotIndex);
            if (slot == null)
            {
                return;
            }
            ObjectKind prevKind = slot->Kind;
            RightsMask prevRights = slot->Rights;
            uint prevObjId = slot->ObjectId;
            uint prevTargetGen = slot->TargetGeneration;
            uint qg = task->QuotaGroupId;
            if (prevKind != ObjectKind.None)
            {
                if (task->LiveHandleCount > 0u)
                {
                    task->LiveHandleCount--;
                }
                if (!skipHandleQuotaRefund && qg != 0u)
                {
                    TaskQuotaStore.RefundHandlesLocked(qg, 1u);
                }
                if (prevKind == ObjectKind.Task && (prevRights & RightsMask.Manage) != 0 && prevObjId != 0)
                {
                    TaskControlBlock* targetTask = GetTaskById(prevObjId);
                    if (targetTask != null && targetTask->ObjectGeneration == prevTargetGen && targetTask->ManageHandleRefCount > 0u)
                    {
                        targetTask->ManageHandleRefCount--;
                    }
                }
            }
            CapabilityTableOps.ClearSlotAndBumpGeneration(&task->Handles, slotIndex, quotaGroupId: qg);
            if (slotIndex < task->FirstFreeSlot)
            {
                task->FirstFreeSlot = slotIndex;
            }
        }

        /// <summary>Clears a capability slot during a linear HandleTransfer move without closing the transferred kernel object.</summary>
        /// <param name="task">Sending task whose slot is revoked atomically.</param>
        /// <param name="slotIndex">Zero-based slot index to clear.</param>
        /// <param name="skipHandleQuotaRefund">True when the handle quota count was already refunded before destination insertion.</param>
        internal static void ClearSlotForLinearMoveLocked(TaskControlBlock* task, uint slotIndex, bool skipHandleQuotaRefund = false)
        {
            ClearSlotBookkeepingLocked(task, slotIndex, skipHandleQuotaRefund);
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
            TaskControlBlock* target = GetTaskById(targetTaskId);
            return target != null &&
                   target->State != TaskState.Free &&
                   target->ObjectGeneration == targetGeneration &&
                   target->ManageHandleRefCount > 0u;
        }

        /// <summary>Returns a pointer to the close registration entry at zero-based <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based registration index (0 to <see cref="MaxCloseRegistrations"/> - 1).</param>
        /// <returns>Pointer to the <see cref="CloseRegistration"/> entry.</returns>
        private static CloseRegistration* GetCloseRegistrationPtr(int index)
        {
            return ((CloseRegistration*)PhysicalAllocator.PhysToVirt(_closeRegsPhys)) + index;
        }

        /// <summary>Clears an active <see cref="CloseRegistration"/> entry and decrements <see cref="_activeCloseRegCount"/> while holding <see cref="TaskLock"/>.</summary>
        /// <param name="reg">Pointer to the close registration to clear.</param>
        private static void ReleaseCloseRegistrationLocked(CloseRegistration* reg)
        {
            if (reg->Active != 0)
            {
                if (_activeCloseRegCount > 0u)
                {
                    _activeCloseRegCount--;
                }
                *reg = default;
            }
        }

        /// <summary>Reports whether any uncompleted close registration currently targets <paramref name="targetTaskId"/> and <paramref name="targetGeneration"/> while holding <see cref="TaskLock"/>.</summary>
        /// <param name="targetTaskId">One-based target task identifier.</param>
        /// <param name="targetGeneration">Expected target task object generation.</param>
        /// <returns>True when an active uncompleted close registration exists for that task generation.</returns>
        [MethodImpl(MethodImplOptions.NoInlining)]
        internal static bool HasUncompletedCloseRegistrationLocked(uint targetTaskId, uint targetGeneration)
        {
            if (targetTaskId == 0u || targetGeneration == 0u || _activeCloseRegCount == 0u)
            {
                return false;
            }
            uint seen = 0u;
            for (int r = 0; r < MaxCloseRegistrations && seen < _activeCloseRegCount; r++)
            {
                CloseRegistration* reg = GetCloseRegistrationPtr(r);
                if (reg->Active != 0)
                {
                    seen++;
                    if (reg->Completed == 0 &&
                        reg->TargetTaskId == targetTaskId &&
                        reg->TargetGeneration == targetGeneration)
                    {
                        return true;
                    }
                }
            }
            return false;
        }

        /// <summary>Reports whether <paramref name="candidateAncestorId"/> equals <paramref name="taskId"/> or lies on its parent-ownership ancestor chain while holding <see cref="TaskLock"/>.</summary>
        /// <param name="candidateAncestorId">One-based task identifier being checked as a potential cycle ancestor.</param>
        /// <param name="taskId">One-based receiving task identifier.</param>
        /// <returns>True when transferring management of <paramref name="candidateAncestorId"/> to <paramref name="taskId"/> would create an ownership cycle.</returns>
        internal static bool IsAncestorOrSelfLocked(uint candidateAncestorId, uint taskId)
        {
            if (candidateAncestorId == 0u || taskId == 0u)
            {
                return false;
            }
            uint cursor = taskId;
            for (int depth = 0; depth < MaxTasks && cursor != 0u; depth++)
            {
                if (cursor == candidateAncestorId)
                {
                    return true;
                }
                TaskControlBlock* cur = GetTaskById(cursor);
                if (cur == null || cur->State == TaskState.Free)
                {
                    return false;
                }
                cursor = cur->ParentTaskId;
            }
            return false;
        }

        /// <summary>Allocates a close registration entry pinned to <paramref name="targetTaskId"/> and <paramref name="targetGeneration"/> while holding <see cref="TaskLock"/>.</summary>
        /// <param name="targetTaskId">One-based target task identifier.</param>
        /// <param name="targetGeneration">Expected target task object generation.</param>
        /// <param name="ownerTask">Optional closing supervisor task owning this registration until completion.</param>
        /// <returns>Zero-based registration index, or -1 if the registration table is full.</returns>
        [MethodImpl(MethodImplOptions.NoInlining)]
        private static int AllocateCloseRegistrationLocked(uint targetTaskId, uint targetGeneration, TaskControlBlock* ownerTask)
        {
            for (int r = 0; r < MaxCloseRegistrations; r++)
            {
                CloseRegistration* reg = GetCloseRegistrationPtr(r);
                if (reg->Active == 0)
                {
                    reg->TargetTaskId = targetTaskId;
                    reg->TargetGeneration = targetGeneration;
                    reg->OwnerTaskId = ownerTask != null ? ownerTask->TaskId : 0u;
                    reg->OwnerGeneration = ownerTask != null ? ownerTask->ObjectGeneration : 0u;
                    reg->Active = 1;
                    reg->Completed = 0;
                    reg->HardwareFailed = 0;
                    reg->Reserved = 0;
                    _activeCloseRegCount++;
                    return r;
                }
            }
            return -1;
        }

        /// <summary>Marks every active close registration targeting <paramref name="targetTaskId"/> and <paramref name="targetGeneration"/> completed with <paramref name="allSynced"/> while holding <see cref="TaskLock"/>.</summary>
        /// <param name="targetTaskId">One-based target task identifier.</param>
        /// <param name="targetGeneration">Completed target task object generation.</param>
        /// <param name="allSynced">True when all hardware IOMMU operations across the task and descendants succeeded.</param>
        private static void CompleteTargetRegistrationsLocked(uint targetTaskId, uint targetGeneration, bool allSynced)
        {
            if (_activeCloseRegCount == 0u)
            {
                return;
            }
            byte failed = allSynced ? (byte)0 : (byte)1;
            uint seen = 0u;
            for (int r = 0; r < MaxCloseRegistrations && seen < _activeCloseRegCount; r++)
            {
                CloseRegistration* reg = GetCloseRegistrationPtr(r);
                if (reg->Active != 0)
                {
                    seen++;
                    if (reg->TargetTaskId == targetTaskId && reg->TargetGeneration == targetGeneration)
                    {
                        reg->HardwareFailed = failed;
                        reg->Completed = 1;
                    }
                }
            }
        }

        /// <summary>Audits active close registrations for dangling owner tasks or uncollected kernel registrations while holding <see cref="TaskLock"/>.</summary>
        /// <returns>Count of close registration integrity violations detected.</returns>
        internal static ulong AuditCloseRegistrationsLocked()
        {
            ulong violations = 0;
            for (int r = 0; r < MaxCloseRegistrations; r++)
            {
                CloseRegistration* reg = GetCloseRegistrationPtr(r);
                if (reg->Active == 0)
                {
                    continue;
                }
                if (reg->TargetTaskId == 0u || reg->TargetTaskId > MaxTasks || reg->TargetGeneration == 0u)
                {
                    violations++;
                    continue;
                }
                if (reg->OwnerTaskId != 0u)
                {
                    TaskControlBlock* owner = GetTaskById(reg->OwnerTaskId);
                    if (owner == null || owner->State == TaskState.Free || owner->ObjectGeneration != reg->OwnerGeneration)
                    {
                        violations++;
                    }
                }
                else if (reg->Completed != 0)
                {
                    violations++;
                }
            }
            return violations;
        }

        /// <summary>Validates that <paramref name="caller"/> is eligible to execute a CapRevoke syscall.</summary>
        /// <param name="caller">Task invoking CapRevoke.</param>
        /// <returns>True when the caller is active and not frozen or stopping.</returns>
        internal static bool TryEnterCallerRevoke(TaskControlBlock* caller)
        {
            return IsTaskAliveLocked(caller);
        }

        /// <summary>Records an unobserved hardware timeout on a stopping supervisor task so its outer closer propagates <see cref="KernelStatus.HardwareError"/>.</summary>
        /// <param name="caller">Supervisor task unwinding in <see cref="TaskState.Stopping"/>.</param>
        [MethodImpl(MethodImplOptions.NoInlining)]
        internal static void RecordStoppingCallerHardwareError(TaskControlBlock* caller)
        {
            if (caller == null)
            {
                return;
            }
            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                if (caller->State == TaskState.Stopping)
                {
                    caller->TeardownFlags |= FlagAdoptedChildFailed;
                }
                IrqSpinLock.Release(tlk, tok);
            }
        }

        /// <summary>Completes a caller CapRevoke invocation, recording hardware timeout propagation if the caller entered <see cref="TaskState.Stopping"/>.</summary>
        /// <param name="caller">Task completing CapRevoke.</param>
        /// <param name="status">Status computed by CapRevoke.</param>
        internal static void ExitCallerRevoke(TaskControlBlock* caller, KernelStatus status)
        {
            if (status == KernelStatus.HardwareError && caller != null && caller->State == TaskState.Stopping)
            {
                RecordStoppingCallerHardwareError(caller);
            }
        }

        /// <summary>Completes or joins one previously registered task close without dropping ownership if <paramref name="closerTask"/> stops.</summary>
        /// <param name="regIndex">Zero-based index in <see cref="_closeRegsPhys"/>.</param>
        /// <param name="closerTask">Optional supervisor task executing the close.</param>
        /// <param name="leaveCompletedForBatch">True to keep the completed registration until batch finalization under <see cref="TaskLock"/>.</param>
        /// <returns>True when hardware IOMMU invalidations across the target task and its descendants succeeded, or false on timeout.</returns>
        [MethodImpl(MethodImplOptions.NoInlining)]
        internal static bool CompleteRegisteredTaskClose(uint regIndex, TaskControlBlock* closerTask, bool leaveCompletedForBatch)
        {
            FaultRecord empty = default;
            return StopOrFreezeTask(
                task: null,
                expectedGeneration: 0u,
                freeze: false,
                faultFrame: null,
                faultingThreadId: 0u,
                in empty,
                isFaultOrigin: false,
                regIndex: (int)regIndex,
                closerTask: closerTask,
                leaveCompletedForBatch: leaveCompletedForBatch);
        }

        /// <summary>Collects hardware status and releases a caller's close registration batch, or preserves it for adoption if <paramref name="caller"/> is stopping.</summary>
        /// <param name="caller">Supervisor task that queued <paramref name="regIndices"/>.</param>
        /// <param name="regIndices">Buffer of close registration indices queued by <paramref name="caller"/>.</param>
        /// <param name="regCount">Number of entries in <paramref name="regIndices"/>.</param>
        /// <returns>True when all completed registrations in the batch succeeded, or false if any experienced a hardware timeout.</returns>
        [MethodImpl(MethodImplOptions.NoInlining)]
        internal static bool FinalizeCallerCloseBatch(TaskControlBlock* caller, uint* regIndices, int regCount)
        {
            if (regCount <= 0 || regIndices == null)
            {
                return true;
            }
            bool allSynced = true;
            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                if (caller != null && caller->State == TaskState.Stopping)
                {
                    IrqSpinLock.Release(tlk, tok);
                    return true;
                }
                for (int i = 0; i < regCount; i++)
                {
                    CloseRegistration* reg = GetCloseRegistrationPtr((int)regIndices[i]);
                    if (reg->Active != 0)
                    {
                        if (reg->HardwareFailed != 0)
                        {
                            allSynced = false;
                        }
                        ReleaseCloseRegistrationLocked(reg);
                    }
                }
                IrqSpinLock.Release(tlk, tok);
            }
            return allSynced;
        }

        /// <summary>Completes, finalizes, and iteratively drains any overflow close registrations owned by <paramref name="caller"/>.</summary>
        /// <param name="caller">Supervisor task executing CapRevoke.</param>
        /// <param name="regIndices">Initial stack worklist buffer populated under <see cref="TaskLock"/>.</param>
        /// <param name="regCount">Initial count of entries in <paramref name="regIndices"/>.</param>
        /// <param name="batchCapacity">Capacity of <paramref name="regIndices"/> governing overflow refill iterations.</param>
        /// <returns>True when all completed registrations across all batches succeeded, or false if any experienced a hardware timeout.</returns>
        [MethodImpl(MethodImplOptions.NoInlining)]
        internal static bool DrainCallerCloseBatch(TaskControlBlock* caller, uint* regIndices, int regCount, int batchCapacity = MaxWorklistRegs)
        {
            if (regCount <= 0 || regIndices == null || batchCapacity <= 0)
            {
                return true;
            }
            bool allSynced = true;
            while (regCount > 0)
            {
                for (int i = 0; i < regCount; i++)
                {
                    if (caller != null && caller->State == TaskState.Stopping)
                    {
                        return allSynced;
                    }
                    if (!CompleteRegisteredTaskClose(regIndices[i], caller, leaveCompletedForBatch: true))
                    {
                        allSynced = false;
                    }
                }
                if (!FinalizeCallerCloseBatch(caller, regIndices, regCount))
                {
                    allSynced = false;
                }
                if (caller == null || caller->State == TaskState.Stopping || regCount < batchCapacity)
                {
                    break;
                }
                regCount = 0;
                fixed (TicketSpinLock* tlk = &TaskLock)
                {
                    SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                    if (caller->State != TaskState.Stopping && _activeCloseRegCount > 0u)
                    {
                        uint ownerId = caller->TaskId;
                        uint ownerGen = caller->ObjectGeneration;
                        for (int r = 0; r < MaxCloseRegistrations && regCount < batchCapacity; r++)
                        {
                            CloseRegistration* reg = GetCloseRegistrationPtr(r);
                            if (reg->Active != 0 &&
                                reg->Completed == 0 &&
                                reg->OwnerTaskId == ownerId &&
                                reg->OwnerGeneration == ownerGen)
                            {
                                regIndices[regCount++] = (uint)r;
                            }
                        }
                    }
                    IrqSpinLock.Release(tlk, tok);
                }
            }
            return allSynced;
        }

        /// <summary>Finalizes a <see cref="TaskState.Killed"/> tombstone slot back to <see cref="TaskState.Free"/> once its owner Manage handle closes.</summary>
        /// <param name="task">Task control block in <see cref="TaskState.Killed"/> state.</param>
        /// <param name="expectedGeneration">Expected object generation, or 0 to match any live generation.</param>
        [MethodImpl(MethodImplOptions.NoInlining)]
        internal static void ReleaseKilledTombstoneLocked(TaskControlBlock* task, uint expectedGeneration)
        {
            if (task == null ||
                task->State != TaskState.Killed ||
                (task->TeardownFlags & FlagTeardownInProgress) != 0u ||
                HasUncompletedCloseRegistrationLocked(task->TaskId, task->ObjectGeneration))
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

        /// <summary>Releases a completed <see cref="TaskState.Killed"/> tombstone immediately or records an owned close registration for post-lock completion.</summary>
        /// <param name="childId">One-based target task identifier.</param>
        /// <param name="childGen">Expected target task object generation, or 0 to match any generation.</param>
        /// <param name="ownerTask">Optional supervisor task taking ownership of the pending close.</param>
        /// <param name="regIndices">Buffer receiving allocated close registration indices.</param>
        /// <param name="regCount">Running count of queued close registrations.</param>
        /// <param name="maxRegs">Capacity of <paramref name="regIndices"/>.</param>
        /// <returns>True when the target required no registration, reused an existing registration owned by <paramref name="ownerTask"/>, or allocated a new registration, or false when the close registration table is exhausted.</returns>
        [MethodImpl(MethodImplOptions.NoInlining)]
        internal static bool QueueManagedTaskCloseLocked(
            uint childId,
            uint childGen,
            TaskControlBlock* ownerTask,
            uint* regIndices,
            ref int regCount,
            int maxRegs)
        {
            TaskControlBlock* child = GetTaskById(childId);
            if (child == null || child->State == TaskState.Free)
            {
                return true;
            }
            if (childGen != 0u && child->ObjectGeneration != childGen)
            {
                return true;
            }
            uint liveGen = child->ObjectGeneration;
            if (child->State == TaskState.Killed && (child->TeardownFlags & FlagTeardownInProgress) == 0u)
            {
                if (!HasLiveManageHandleLocked(childId, liveGen) && !HasUncompletedCloseRegistrationLocked(childId, liveGen))
                {
                    ReleaseKilledTombstoneLocked(child, liveGen);
                }
                return true;
            }
            if (regIndices == null)
            {
                return false;
            }
            for (int d = 0; d < regCount; d++)
            {
                CloseRegistration* existing = GetCloseRegistrationPtr((int)regIndices[d]);
                if (existing->Active != 0 && existing->TargetTaskId == childId && existing->TargetGeneration == liveGen)
                {
                    return true;
                }
            }
            uint expectedOwnerId = ownerTask != null ? ownerTask->TaskId : 0u;
            uint expectedOwnerGen = ownerTask != null ? ownerTask->ObjectGeneration : 0u;
            if (_activeCloseRegCount > 0u)
            {
                uint seen = 0u;
                for (int r = 0; r < MaxCloseRegistrations && seen < _activeCloseRegCount; r++)
                {
                    CloseRegistration* existing = GetCloseRegistrationPtr(r);
                    if (existing->Active == 0)
                    {
                        continue;
                    }
                    seen++;
                    if (existing->Completed == 0 &&
                        existing->TargetTaskId == childId &&
                        existing->TargetGeneration == liveGen &&
                        existing->OwnerTaskId == expectedOwnerId &&
                        existing->OwnerGeneration == expectedOwnerGen)
                    {
                        if (regCount < maxRegs)
                        {
                            regIndices[regCount++] = (uint)r;
                        }
                        return true;
                    }
                }
            }
            int rIdx = AllocateCloseRegistrationLocked(childId, liveGen, ownerTask);
            if (rIdx < 0)
            {
                return false;
            }
            if (regCount < maxRegs)
            {
                regIndices[regCount++] = (uint)rIdx;
            }
            return true;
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
            return InvalidateHandleSlotLocked(task, slotIndex, closeOwnerTask: null, orphanRegIndices: null, ref ignored, maxOrphans: 0);
        }

        /// <summary>Clears a capability slot, closes owned endpoints, and registers any unread managed Task closes while holding <see cref="TaskLock"/> and <see cref="VmoStore.VmoLock"/>.</summary>
        /// <param name="task">Task owning the handle table.</param>
        /// <param name="slotIndex">Zero-based slot index to invalidate.</param>
        /// <param name="closeOwnerTask">Optional supervisor task taking ownership of queued child task closes.</param>
        /// <param name="orphanRegIndices">Optional buffer receiving close registration indices for unread managed child tasks.</param>
        /// <param name="orphanRegCount">Running count of registered unread child tasks.</param>
        /// <param name="maxOrphans">Capacity of <paramref name="orphanRegIndices"/>.</param>
        /// <returns>True when all hardware IOMMU operations triggered by closure succeeded, or false on timeout.</returns>
        internal static bool InvalidateHandleSlotLocked(
            TaskControlBlock* task,
            uint slotIndex,
            TaskControlBlock* closeOwnerTask,
            uint* orphanRegIndices,
            ref int orphanRegCount,
            int maxOrphans)
        {
            if (slotIndex >= (uint)MaxHandlesPerTask)
            {
                return true;
            }
            CapabilitySlot* slot = CapabilityTableOps.TryGetSlotPtr(&task->Handles, slotIndex);
            if (slot == null)
            {
                return true;
            }
            ObjectKind prevKind = slot->Kind;
            RightsMask prevRights = slot->Rights;
            uint prevObjectId = slot->ObjectId;
            uint prevTargetGen = slot->TargetGeneration;
            ClearSlotBookkeepingLocked(task, slotIndex);
            if (prevKind == ObjectKind.Task &&
                (prevRights & RightsMask.Manage) != 0 &&
                prevObjectId != 0 &&
                prevObjectId != task->TaskId &&
                orphanRegIndices != null)
            {
                QueueManagedTaskCloseLocked(prevObjectId, prevTargetGen, closeOwnerTask, orphanRegIndices, ref orphanRegCount, maxOrphans);
                return true;
            }
            if (prevKind == ObjectKind.Channel && prevObjectId != 0)
            {
                ulong wakeNow = ChannelStore.HasActiveWaiters ? CpuNative.Rdtsc() : 0UL;
                return ChannelStore.OnEndpointHandleClosedLocked(prevObjectId, wakeNow, closeOwnerTask, orphanRegIndices, ref orphanRegCount, maxOrphans);
            }
            if (prevKind == ObjectKind.Thread && prevObjectId != 0)
            {
                EventPortStore.OnThreadHandleClosedForTaskLocked(task->TaskId, prevObjectId, prevTargetGen);
                ThreadManager.OnThreadHandleClosedLocked(prevObjectId, prevTargetGen);
            }
            else if (prevKind == ObjectKind.IrqEvent && prevObjectId != 0)
            {
                ulong wakeNow = ChannelStore.HasActiveWaiters ? CpuNative.Rdtsc() : 0UL;
                return IommuDomainStore.OnIrqEventClosedLocked(prevObjectId, prevTargetGen, wakeNow);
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
        /// <param name="nowTsc">Optional monotonic cycle counter reading when entering Blocked state.</param>
        internal static void MarkThreadBlockedLocked(uint threadId, ulong nowTsc = 0UL)
        {
            ThreadControlBlock* th = ThreadManager.GetThreadById(threadId);
            if (th != null)
            {
                th->State = ThreadState.Blocked;
                th->LastBlockTsc = nowTsc != 0UL ? nowTsc : ArchHal.ReadCycleCounter();
            }
        }

        /// <summary>Wakes a blocked thread with <paramref name="status"/> and <paramref name="signaledIndex"/> and re-enqueues it on <paramref name="targetCpuId"/>.</summary>
        /// <param name="threadId">One-based identifier of the blocked thread.</param>
        /// <param name="targetCpuId">Preferred logical processor index.</param>
        /// <param name="status">WaitSetWait return status written into RAX.</param>
        /// <param name="signaledIndex">Signaled handle index written into RDX.</param>
        /// <param name="nowTsc">Optional monotonic cycle counter reading at wakeup delivery.</param>
        /// <param name="isHardwareIrqWake">True when the wakeup was satisfied by a hardware IOMMU-mediated IrqEvent interrupt.</param>
        /// <returns>The woken thread's <see cref="ThreadControlBlock.ObjectGeneration"/> when transitioned to Ready, or 0 if not woken.</returns>
        internal static uint DeliverWaitWakeup(
            uint threadId,
            uint targetCpuId,
            KernelStatus status,
            ulong signaledIndex,
            ulong nowTsc = 0UL,
            bool isHardwareIrqWake = false)
        {
            ThreadControlBlock* th = ThreadManager.GetThreadById(threadId);
            if (th == null || th->State != ThreadState.Blocked)
            {
                return 0u;
            }
            TaskControlBlock* owner = GetTaskById(th->OwnerTaskId);
            if (owner == null ||
                owner->State == TaskState.Free ||
                owner->State == TaskState.Killed ||
                owner->State == TaskState.Stopping ||
                owner->State == TaskState.Frozen)
            {
                return 0u;
            }
            ulong wakeTsc = nowTsc != 0UL ? nowTsc : ArchHal.ReadCycleCounter();
            ulong sleptCycles = (th->LastBlockTsc != 0UL && wakeTsc > th->LastBlockTsc)
                ? (wakeTsc - th->LastBlockTsc)
                : 0UL;
            th->LastBlockTsc = 0UL;
            bool externalWake = status == KernelStatus.Ok || status == KernelStatus.PeerClosed;
            uint credit = th->SleepCredit;
            ulong accumSleep = th->AccumulatedSleepCycles;
            bool boost = TicklessPolicy.AccountWakeupSleep(
                sleptCycles,
                Scheduler.QuantumTscTicks,
                externalWake,
                ref credit,
                ref accumSleep);
            th->SleepCredit = (ushort)credit;
            th->AccumulatedSleepCycles = accumSleep;
            th->WakeBoostPending = (boost || isHardwareIrqWake) ? (byte)1 : (byte)0;

            uint wokenGen = th->ObjectGeneration;
            ArchHal.SetThreadWakeupResult(&th->Context, status, signaledIndex);
            th->State = ThreadState.Ready;
            Scheduler.SubmitThread(th, targetCpuId);
            return wokenGen;
        }

        /// <summary>Destroys <paramref name="task"/> via the two-phase deadlock-free stop and reclaim sequence or joins an overlapping teardown.</summary>
        /// <param name="task">Task control block to tear down.</param>
        /// <param name="expectedGeneration">Expected task object generation, or 0 to match the current instance.</param>
        /// <returns>True when every hardware IOMMU invalidation across this task and its destroyed descendants succeeded, or false if any timed out.</returns>
        [MethodImpl(MethodImplOptions.NoInlining)]
        internal static bool DestroyTask(TaskControlBlock* task, uint expectedGeneration = 0u)
        {
            FaultRecord empty = default;
            return StopOrFreezeTask(task, expectedGeneration, freeze: false, faultFrame: null, faultingThreadId: 0u, in empty, isFaultOrigin: false, regIndex: -1, closerTask: null, leaveCompletedForBatch: false);
        }

        /// <summary>Executes unified two-phase multicore task freeze, teardown initiation, or synchronous overlapping close join without spinning under <see cref="TaskLock"/>.</summary>
        /// <param name="task">Target task control block, or null when resolved from <paramref name="regIndex"/>.</param>
        /// <param name="expectedGeneration">Expected task object generation preventing ABA reuse races, or 0 to skip check.</param>
        /// <param name="freeze">True to freeze all threads and preserve inspection state, or false to stop and reclaim all resources.</param>
        /// <param name="faultFrame">Optional faulting thread <see cref="TrapFrame"/> saved when freezing.</param>
        /// <param name="faultingThreadId">Optional one-based identifier of the faulting thread to notify waiters.</param>
        /// <param name="faultRecord">Optional fault record published to the supervisor fault channel.</param>
        /// <param name="isFaultOrigin">True when invoked from CPU or IOMMU fault containment rather than explicit close or destroy.</param>
        /// <param name="regIndex">Optional zero-based index into <see cref="_closeRegsPhys"/>, or -1 for direct invocation.</param>
        /// <param name="closerTask">Optional supervisor task executing a close syscall, enabling ownership transfer if it enters <see cref="TaskState.Stopping"/>.</param>
        /// <param name="leaveCompletedForBatch">True to retain completed close registrations until batch finalization under <see cref="TaskLock"/>.</param>
        /// <returns>True when all hardware IOMMU invalidations performed during freeze or teardown succeeded, or false on timeout.</returns>
        internal static bool StopOrFreezeTask(
            TaskControlBlock* task,
            uint expectedGeneration,
            bool freeze,
            TrapFrame* faultFrame,
            uint faultingThreadId,
            in FaultRecord faultRecord,
            bool isFaultOrigin = true,
            int regIndex = -1,
            TaskControlBlock* closerTask = null,
            bool leaveCompletedForBatch = false)
        {
            if (task == null && regIndex < 0)
            {
                return true;
            }

            uint taskId = 0;
            uint taskGen = 0;
            uint faultEpId = 0;
            uint faultEpGen = 0;
            uint frozenThreadCount = 0;
            bool remoteActive;
            FaultRecord localFault = faultRecord;
            uint currentOwnerId = CpuLocal.IsInitialized ? (CpuLocal.Current()->CpuId + 1u) : 1u;
            uint localCpuId = CpuLocal.IsInitialized ? CpuLocal.Current()->CpuId : (uint)CpuMask.MaxCpus;
            int activeCpuWords = CpuMask.ActiveWordCount(KernelPlatform.GetOnlineCpuCount());
            bool allSynced = true;
            bool publishFault = false;

            uint* childRegIndices = stackalloc uint[MaxWorklistRegs];
            int childRegCount = 0;

            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);

                if (freeze)
                {
                    if (task == null ||
                        (task->State != TaskState.Ready && task->State != TaskState.Running) ||
                        (expectedGeneration != 0u && task->ObjectGeneration != expectedGeneration))
                    {
                        IrqSpinLock.Release(tlk, tok);
                        return true;
                    }
                    taskId = task->TaskId;
                    taskGen = task->ObjectGeneration;
                    faultEpId = task->SupervisorFaultEndpointId;
                    faultEpGen = task->SupervisorFaultEndpointGen;
                    task->State = TaskState.Frozen;
                    task->TeardownFlags |= FlagFreezeInProgress;
                    ulong token = NextFrozenTokenLocked();
                    task->FrozenInspectorToken = token;
                    if (faultFrame != null)
                    {
                        task->FrozenTrapFrame = *faultFrame;
                    }
                    localFault.FrozenStateHandle = token;
                }
                else
                {
                    if (regIndex < 0)
                    {
                        if (task == null ||
                            task->State == TaskState.Free ||
                            (expectedGeneration != 0u && task->ObjectGeneration != expectedGeneration))
                        {
                            IrqSpinLock.Release(tlk, tok);
                            return true;
                        }
                        if (task->State == TaskState.Killed && (task->TeardownFlags & FlagTeardownInProgress) == 0u)
                        {
                            if (!HasLiveManageHandleLocked(task->TaskId, task->ObjectGeneration) &&
                                !HasUncompletedCloseRegistrationLocked(task->TaskId, task->ObjectGeneration))
                            {
                                ReleaseKilledTombstoneLocked(task, task->ObjectGeneration);
                            }
                            IrqSpinLock.Release(tlk, tok);
                            return true;
                        }
                        if (isFaultOrigin)
                        {
                            if (task->State >= TaskState.Frozen || (task->TeardownFlags & FlagTeardownInProgress) != 0u)
                            {
                                IrqSpinLock.Release(tlk, tok);
                                return true;
                            }
                        }
                        else
                        {
                            regIndex = AllocateCloseRegistrationLocked(task->TaskId, task->ObjectGeneration, closerTask);
                            leaveCompletedForBatch = false;
                        }
                    }

                    if (regIndex >= 0)
                    {
                        CloseRegistration* reg = GetCloseRegistrationPtr(regIndex);
                        if (reg->Active == 0)
                        {
                            IrqSpinLock.Release(tlk, tok);
                            return true;
                        }
                        if (closerTask != null && closerTask->State == TaskState.Stopping)
                        {
                            IrqSpinLock.Release(tlk, tok);
                            return true;
                        }

                        while (reg->Completed == 0)
                        {
                            TaskControlBlock* cur = GetTaskById(reg->TargetTaskId);
                            if (cur == null || cur->ObjectGeneration != reg->TargetGeneration || (cur->TeardownFlags & FlagFreezeInProgress) == 0u)
                            {
                                break;
                            }
                            if (closerTask != null && closerTask->State == TaskState.Stopping)
                            {
                                IrqSpinLock.Release(tlk, tok);
                                return true;
                            }
                            IrqSpinLock.Release(tlk, tok);
                            TlbShootdown.ServicePendingIfTargeted();
                            CpuNative.SpinPause();
                            tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                        }

                        if (closerTask != null && closerTask->State == TaskState.Stopping)
                        {
                            IrqSpinLock.Release(tlk, tok);
                            return true;
                        }
                        if (reg->Completed != 0)
                        {
                            bool preDoneOk = reg->HardwareFailed == 0;
                            if (!leaveCompletedForBatch)
                            {
                                ReleaseCloseRegistrationLocked(reg);
                            }
                            IrqSpinLock.Release(tlk, tok);
                            return preDoneOk;
                        }

                        task = GetTaskById(reg->TargetTaskId);
                        if (task == null || task->State == TaskState.Free || task->ObjectGeneration != reg->TargetGeneration)
                        {
                            reg->Completed = 1;
                            bool goneOk = reg->HardwareFailed == 0;
                            if (!leaveCompletedForBatch)
                            {
                                ReleaseCloseRegistrationLocked(reg);
                            }
                            IrqSpinLock.Release(tlk, tok);
                            return goneOk;
                        }

                        if (task->State == TaskState.Killed && (task->TeardownFlags & FlagTeardownInProgress) == 0u)
                        {
                            reg->Completed = 1;
                            if (!HasLiveManageHandleLocked(reg->TargetTaskId, reg->TargetGeneration) &&
                                !HasUncompletedCloseRegistrationLocked(reg->TargetTaskId, reg->TargetGeneration))
                            {
                                ReleaseKilledTombstoneLocked(task, reg->TargetGeneration);
                            }
                            bool tombOk = reg->HardwareFailed == 0;
                            if (!leaveCompletedForBatch)
                            {
                                ReleaseCloseRegistrationLocked(reg);
                            }
                            IrqSpinLock.Release(tlk, tok);
                            return tombOk;
                        }

                        if (task->State == TaskState.Stopping || (task->TeardownFlags & FlagTeardownInProgress) != 0u)
                        {
                            if ((task->TeardownFlags & FlagTeardownInProgress) != 0u && task->TeardownOwnerId == currentOwnerId)
                            {
                                reg->Completed = 1;
                                if (!leaveCompletedForBatch)
                                {
                                    ReleaseCloseRegistrationLocked(reg);
                                }
                                IrqSpinLock.Release(tlk, tok);
                                return true;
                            }
                            while (reg->Completed == 0)
                            {
                                TaskControlBlock* cur = GetTaskById(reg->TargetTaskId);
                                if (cur == null || cur->ObjectGeneration != reg->TargetGeneration || (cur->TeardownFlags & FlagTeardownInProgress) == 0u)
                                {
                                    break;
                                }
                                if (closerTask != null && closerTask->State == TaskState.Stopping)
                                {
                                    IrqSpinLock.Release(tlk, tok);
                                    return true;
                                }
                                IrqSpinLock.Release(tlk, tok);
                                TlbShootdown.ServicePendingIfTargeted();
                                CpuNative.SpinPause();
                                tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                            }
                            if (closerTask != null && closerTask->State == TaskState.Stopping && reg->Completed == 0)
                            {
                                IrqSpinLock.Release(tlk, tok);
                                return true;
                            }
                            reg->Completed = 1;
                            bool joinSynced = reg->HardwareFailed == 0;
                            if (!leaveCompletedForBatch)
                            {
                                ReleaseCloseRegistrationLocked(reg);
                            }
                            IrqSpinLock.Release(tlk, tok);
                            return joinSynced;
                        }
                    }

                    taskId = task->TaskId;
                    taskGen = task->ObjectGeneration;
                    faultEpId = task->SupervisorFaultEndpointId;
                    faultEpGen = task->SupervisorFaultEndpointGen;
                    task->State = TaskState.Stopping;
                    task->TeardownGeneration = taskGen;
                    task->TeardownOwnerId = currentOwnerId;
                    task->TeardownFlags = (task->TeardownFlags & ~FlagTeardownFailed) | FlagTeardownInProgress;
                }

                if (task->ThreadCount != 0u)
                {
                    ThreadManager.PurgeTaskThreadsFromQueuesLocked(taskId);
                }
                remoteActive = CpuMask.HasAnyOtherCpuFenced(&task->ActiveCpuMask, localCpuId, activeCpuWords);
                IrqSpinLock.Release(tlk, tok);
            }

            if (remoteActive && CpuLocal.IsInitialized && CpuLocal.OnlineCpuCount > 1u)
            {
                uint onlineCount = CpuLocal.OnlineCpuCount;
                ulong waitTicks = 0;
                while (CpuMask.HasAnyOtherCpuFenced(&task->ActiveCpuMask, localCpuId, activeCpuWords))
                {
                    if ((waitTicks & 0xFFUL) == 0UL)
                    {
                        for (uint c = 0; c < onlineCount; c++)
                        {
                            if (c != localCpuId && CpuMask.AtomicTest(&task->ActiveCpuMask, c))
                            {
                                ArchHal.SendRescheduleIpi(c);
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
                        if (task->State == TaskState.Frozen)
                        {
                            frozenThreadCount = ThreadManager.FreezeTaskThreadsLocked(taskId);
                            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
                            {
                                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                                IommuDomainStore.RevokeTaskDmaOnFreezeLocked(taskId);
                                IrqSpinLock.Release(vlk, vTok);
                            }
                            if (ChannelStore.HasActiveWaiters)
                            {
                                ChannelStore.WakeSatisfiedWaitersLocked(CpuNative.Rdtsc());
                            }
                            publishFault = true;
                        }
                        task->TeardownFlags &= ~FlagFreezeInProgress;
                    }
                    else if (task->State == TaskState.Stopping)
                    {
                        if (!DestroyTaskReclaimLocked(task, closerTask, childRegIndices, ref childRegCount))
                        {
                            allSynced = false;
                        }
                        publishFault = true;
                    }
                }
                IrqSpinLock.Release(tlk, tok);
            }

            if (!freeze)
            {
                while (true)
                {
                    for (int head = 0; head < childRegCount; head++)
                    {
                        if (closerTask != null && closerTask->State == TaskState.Stopping)
                        {
                            break;
                        }
                        if (!StopSingleRegisteredChild(childRegIndices[head], closerTask, leaveCompletedForBatch: closerTask != null, childRegIndices, ref childRegCount))
                        {
                            allSynced = false;
                        }
                    }

                    bool hasMoreOverflow = false;
                    fixed (TicketSpinLock* tlk = &TaskLock)
                    {
                        SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                        bool closerStoppedNow = closerTask != null && closerTask->State == TaskState.Stopping;
                        if (closerTask != null && !closerStoppedNow)
                        {
                            for (int i = 0; i < childRegCount; i++)
                            {
                                CloseRegistration* cReg = GetCloseRegistrationPtr((int)childRegIndices[i]);
                                if (cReg->Active != 0 && cReg->Completed != 0)
                                {
                                    if (cReg->HardwareFailed != 0)
                                    {
                                        allSynced = false;
                                    }
                                    ReleaseCloseRegistrationLocked(cReg);
                                }
                            }
                        }
                        if (!closerStoppedNow && childRegCount >= MaxWorklistRegs)
                        {
                            uint expectedOwnerId = closerTask != null ? closerTask->TaskId : 0u;
                            uint expectedOwnerGen = closerTask != null ? closerTask->ObjectGeneration : 0u;
                            childRegCount = 0;
                            for (int r = 0; r < MaxCloseRegistrations && childRegCount < MaxWorklistRegs; r++)
                            {
                                CloseRegistration* cReg = GetCloseRegistrationPtr(r);
                                if (cReg->Active != 0 &&
                                    cReg->Completed == 0 &&
                                    r != regIndex &&
                                    cReg->OwnerTaskId == expectedOwnerId &&
                                    cReg->OwnerGeneration == expectedOwnerGen)
                                {
                                    childRegIndices[childRegCount++] = (uint)r;
                                }
                            }
                            hasMoreOverflow = childRegCount > 0;
                        }
                        IrqSpinLock.Release(tlk, tok);
                    }
                    if (!hasMoreOverflow)
                    {
                        break;
                    }
                }

                fixed (TicketSpinLock* tlk = &TaskLock)
                {
                    SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                    bool closerStopped = closerTask != null && closerTask->State == TaskState.Stopping;
                    if (closerTask != null && !closerStopped)
                    {
                        for (int i = 0; i < childRegCount; i++)
                        {
                            CloseRegistration* cReg = GetCloseRegistrationPtr((int)childRegIndices[i]);
                            if (cReg->Active != 0)
                            {
                                if (cReg->HardwareFailed != 0)
                                {
                                    allSynced = false;
                                }
                                ReleaseCloseRegistrationLocked(cReg);
                            }
                        }
                    }
                    CompleteTargetRegistrationsLocked(taskId, taskGen, allSynced);
                    task->TeardownFlags &= ~FlagTeardownInProgress;
                    task->TeardownOwnerId = 0u;
                    if (task->IsRootTask == 0u && HasLiveManageHandleLocked(taskId, taskGen))
                    {
                        task->State = TaskState.Killed;
                    }
                    else
                    {
                        task->State = TaskState.Free;
                        task->TaskId = 0;
                        task->IsRootTask = 0;
                        task->TeardownGeneration = 0;
                        task->TeardownOwnerId = 0;
                        task->TeardownFlags = 0;
                    }
                    if (regIndex >= 0 && !leaveCompletedForBatch && !closerStopped)
                    {
                        ReleaseCloseRegistrationLocked(GetCloseRegistrationPtr(regIndex));
                    }
                    IrqSpinLock.Release(tlk, tok);
                }
            }

            if (publishFault)
            {
                if (faultEpId != 0 && localFault.FaultingTask != 0)
                {
                    FrozenRegisterState snapRegs = default;
                    FrozenRegisterState* snapPtr = null;
                    if (freeze && faultFrame != null)
                    {
                        ArchHal.PopulateFrozenSnapshotRegisters(faultFrame, &snapRegs);
                        snapPtr = &snapRegs;
                    }
                    if (!ChannelStore.PostFaultRecord(
                        faultEpId,
                        faultEpGen,
                        in localFault,
                        snapPtr,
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
            }
            return allSynced;
        }

        /// <summary>Executes one non-recursive child task teardown step, appending any nested child registrations to <paramref name="workRegs"/>.</summary>
        /// <param name="regIndex">Zero-based close registration index for the child task.</param>
        /// <param name="closerTask">Optional supervisor task owning this close batch.</param>
        /// <param name="leaveCompletedForBatch">True to retain completed registration entries for outer batch cleanup.</param>
        /// <param name="workRegs">Flat iterative worklist buffer shared across the entire teardown subtree.</param>
        /// <param name="workTail">Running count of entries in <paramref name="workRegs"/>.</param>
        /// <returns>True when all hardware IOMMU operations for this child succeeded, or false on timeout.</returns>
        [MethodImpl(MethodImplOptions.NoInlining)]
        private static bool StopSingleRegisteredChild(
            uint regIndex,
            TaskControlBlock* closerTask,
            bool leaveCompletedForBatch,
            uint* workRegs,
            ref int workTail)
        {
            uint currentOwnerId = CpuLocal.IsInitialized ? (CpuLocal.Current()->CpuId + 1u) : 1u;
            uint localCpuId = CpuLocal.IsInitialized ? CpuLocal.Current()->CpuId : (uint)CpuMask.MaxCpus;
            int activeCpuWords = CpuMask.ActiveWordCount(KernelPlatform.GetOnlineCpuCount());
            TaskControlBlock* task;
            uint taskId;
            uint taskGen;
            bool remoteActive;
            bool allSynced = true;

            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                CloseRegistration* reg = GetCloseRegistrationPtr((int)regIndex);
                if (reg->Active == 0)
                {
                    IrqSpinLock.Release(tlk, tok);
                    return true;
                }
                if (closerTask != null && closerTask->State == TaskState.Stopping)
                {
                    IrqSpinLock.Release(tlk, tok);
                    return true;
                }

                while (reg->Completed == 0)
                {
                    TaskControlBlock* cur = GetTaskById(reg->TargetTaskId);
                    if (cur == null || cur->ObjectGeneration != reg->TargetGeneration || (cur->TeardownFlags & FlagFreezeInProgress) == 0u)
                    {
                        break;
                    }
                    if (closerTask != null && closerTask->State == TaskState.Stopping)
                    {
                        IrqSpinLock.Release(tlk, tok);
                        return true;
                    }
                    IrqSpinLock.Release(tlk, tok);
                    TlbShootdown.ServicePendingIfTargeted();
                    CpuNative.SpinPause();
                    tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                }

                if (closerTask != null && closerTask->State == TaskState.Stopping)
                {
                    IrqSpinLock.Release(tlk, tok);
                    return true;
                }
                if (reg->Completed != 0)
                {
                    bool preDoneOk = reg->HardwareFailed == 0;
                    if (!leaveCompletedForBatch)
                    {
                        ReleaseCloseRegistrationLocked(reg);
                    }
                    IrqSpinLock.Release(tlk, tok);
                    return preDoneOk;
                }

                task = GetTaskById(reg->TargetTaskId);
                if (task == null || task->State == TaskState.Free || task->ObjectGeneration != reg->TargetGeneration)
                {
                    reg->Completed = 1;
                    bool goneOk = reg->HardwareFailed == 0;
                    if (!leaveCompletedForBatch)
                    {
                        ReleaseCloseRegistrationLocked(reg);
                    }
                    IrqSpinLock.Release(tlk, tok);
                    return goneOk;
                }

                if (task->State == TaskState.Killed && (task->TeardownFlags & FlagTeardownInProgress) == 0u)
                {
                    reg->Completed = 1;
                    if (!HasLiveManageHandleLocked(reg->TargetTaskId, reg->TargetGeneration) &&
                        !HasUncompletedCloseRegistrationLocked(reg->TargetTaskId, reg->TargetGeneration))
                    {
                        ReleaseKilledTombstoneLocked(task, reg->TargetGeneration);
                    }
                    bool tombOk = reg->HardwareFailed == 0;
                    if (!leaveCompletedForBatch)
                    {
                        ReleaseCloseRegistrationLocked(reg);
                    }
                    IrqSpinLock.Release(tlk, tok);
                    return tombOk;
                }

                if (task->State == TaskState.Stopping || (task->TeardownFlags & FlagTeardownInProgress) != 0u)
                {
                    if ((task->TeardownFlags & FlagTeardownInProgress) != 0u && task->TeardownOwnerId == currentOwnerId)
                    {
                        reg->Completed = 1;
                        if (!leaveCompletedForBatch)
                        {
                            ReleaseCloseRegistrationLocked(reg);
                        }
                        IrqSpinLock.Release(tlk, tok);
                        return true;
                    }
                    while (reg->Completed == 0)
                    {
                        TaskControlBlock* cur = GetTaskById(reg->TargetTaskId);
                        if (cur == null || cur->ObjectGeneration != reg->TargetGeneration || (cur->TeardownFlags & FlagTeardownInProgress) == 0u)
                        {
                            break;
                        }
                        if (closerTask != null && closerTask->State == TaskState.Stopping)
                        {
                            IrqSpinLock.Release(tlk, tok);
                            return true;
                        }
                        IrqSpinLock.Release(tlk, tok);
                        TlbShootdown.ServicePendingIfTargeted();
                        CpuNative.SpinPause();
                        tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                    }
                    if (closerTask != null && closerTask->State == TaskState.Stopping && reg->Completed == 0)
                    {
                        IrqSpinLock.Release(tlk, tok);
                        return true;
                    }
                    reg->Completed = 1;
                    bool joinSynced = reg->HardwareFailed == 0;
                    if (!leaveCompletedForBatch)
                    {
                        ReleaseCloseRegistrationLocked(reg);
                    }
                    IrqSpinLock.Release(tlk, tok);
                    return joinSynced;
                }

                taskId = task->TaskId;
                taskGen = task->ObjectGeneration;
                task->State = TaskState.Stopping;
                task->TeardownGeneration = taskGen;
                task->TeardownOwnerId = currentOwnerId;
                task->TeardownFlags = (task->TeardownFlags & ~FlagTeardownFailed) | FlagTeardownInProgress;
                if (task->ThreadCount != 0u)
                {
                    ThreadManager.PurgeTaskThreadsFromQueuesLocked(taskId);
                }
                remoteActive = CpuMask.HasAnyOtherCpuFenced(&task->ActiveCpuMask, localCpuId, activeCpuWords);
                IrqSpinLock.Release(tlk, tok);
            }

            if (remoteActive && CpuLocal.IsInitialized && CpuLocal.OnlineCpuCount > 1u)
            {
                uint onlineCount = CpuLocal.OnlineCpuCount;
                ulong waitTicks = 0;
                while (CpuMask.HasAnyOtherCpuFenced(&task->ActiveCpuMask, localCpuId, activeCpuWords))
                {
                    if ((waitTicks & 0xFFUL) == 0UL)
                    {
                        for (uint c = 0; c < onlineCount; c++)
                        {
                            if (c != localCpuId && CpuMask.AtomicTest(&task->ActiveCpuMask, c))
                            {
                                ArchHal.SendRescheduleIpi(c);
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
                if (task->ObjectGeneration == taskGen && task->State == TaskState.Stopping)
                {
                    if (!DestroyTaskReclaimLocked(task, closerTask, workRegs, ref workTail))
                    {
                        allSynced = false;
                    }
                }
                CompleteTargetRegistrationsLocked(taskId, taskGen, allSynced);
                task->TeardownFlags &= ~FlagTeardownInProgress;
                task->TeardownOwnerId = 0u;
                if (task->IsRootTask == 0u && HasLiveManageHandleLocked(taskId, taskGen))
                {
                    task->State = TaskState.Killed;
                }
                else
                {
                    task->State = TaskState.Free;
                    task->TaskId = 0;
                    task->IsRootTask = 0;
                    task->TeardownGeneration = 0;
                    task->TeardownOwnerId = 0;
                    task->TeardownFlags = 0;
                }
                bool closerStopped = closerTask != null && closerTask->State == TaskState.Stopping;
                if (!leaveCompletedForBatch && !closerStopped)
                {
                    ReleaseCloseRegistrationLocked(GetCloseRegistrationPtr((int)regIndex));
                }
                IrqSpinLock.Release(tlk, tok);
            }
            return allSynced;
        }

        /// <summary>Reclaims all threads, VMOs, handles, page tables, and private frames for a quiescent task while holding <see cref="TaskLock"/>.</summary>
        /// <param name="task">Quiescent task control block with zero remote active cores.</param>
        /// <param name="closerTask">Optional supervisor task taking ownership of adopted and queued child task closes.</param>
        /// <param name="childRegIndices">Output worklist receiving close registration indices of owned child tasks to stop after releasing locks.</param>
        /// <param name="childRegCount">Running count of queued child task close registrations.</param>
        /// <returns>True when every hardware IOMMU invalidation during reclamation succeeded, or false if any timed out.</returns>
        private static bool DestroyTaskReclaimLocked(TaskControlBlock* task, TaskControlBlock* closerTask, uint* childRegIndices, ref int childRegCount)
        {
            bool allSynced = (task->TeardownFlags & FlagAdoptedChildFailed) == 0u;
            uint id = task->TaskId;
            uint taskGen = task->ObjectGeneration;
            task->State = TaskState.Stopping;

            if (_activeCloseRegCount > 0u)
            {
                uint seen = 0u;
                uint snapshotCount = _activeCloseRegCount;
                for (int r = 0; r < MaxCloseRegistrations && seen < snapshotCount; r++)
                {
                    CloseRegistration* reg = GetCloseRegistrationPtr(r);
                    if (reg->Active == 0)
                    {
                        continue;
                    }
                    seen++;
                    if (reg->OwnerTaskId == id && reg->OwnerGeneration == taskGen)
                    {
                        if (reg->Completed != 0)
                        {
                            if (reg->HardwareFailed != 0)
                            {
                                allSynced = false;
                            }
                            ReleaseCloseRegistrationLocked(reg);
                        }
                        else
                        {
                            reg->OwnerTaskId = closerTask != null ? closerTask->TaskId : 0u;
                            reg->OwnerGeneration = closerTask != null ? closerTask->ObjectGeneration : 0u;
                            bool alreadyQueued = false;
                            for (int q = 0; q < childRegCount; q++)
                            {
                                if (childRegIndices[q] == (uint)r)
                                {
                                    alreadyQueued = true;
                                    break;
                                }
                            }
                            if (!alreadyQueued && childRegCount < MaxWorklistRegs)
                            {
                                childRegIndices[childRegCount++] = (uint)r;
                            }
                        }
                    }
                }
            }

            if (task->ThreadCount != 0u)
            {
                ThreadManager.DestroyTaskThreadsLocked(id);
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

                if (task->LiveHandleCount > 0u)
                {
                    uint nextSlot = 0u;
                    while (task->LiveHandleCount > 0u && CapabilityTableOps.TryFindNextOccupiedSlot(&task->Handles, nextSlot, out uint s))
                    {
                        nextSlot = s + 1u;
                        if (!InvalidateHandleSlotLocked(task, s, closerTask, childRegIndices, ref childRegCount, MaxWorklistRegs))
                        {
                            allSynced = false;
                        }
                    }
                }

                ulong nextEpoch = task->Pml4MutationEpoch + 1UL;
                task->Pml4MutationEpoch = nextEpoch == 0UL ? 1UL : nextEpoch;
                ContextTagCache.InvalidateTaskAcrossMask(&task->EverLoadedCpuMask, id, KernelPlatform.GetOnlineCpuCount());
                IrqSpinLock.Release(vlk, vTok);
            }

            if (ChannelStore.HasActiveWaiters)
            {
                ChannelStore.WakeSatisfiedWaitersLocked(CpuNative.Rdtsc());
            }

            if (task->QuotaGroupId != 0u)
            {
                uint qg = task->QuotaGroupId;
                ulong finalTaskFrames = (task->Pml4Physical != 0UL ? PageTables.TaskRootFrameCount : 0UL) +
                                        task->UserTableFrameCount +
                                        (task->TrampolinePhys != 0UL ? 1UL : 0UL) +
                                        task->Handles.OwnedPageCount;
                TaskQuotaStore.RefundFramesLocked(qg, finalTaskFrames);
                TaskQuotaStore.ReleaseReferenceLocked(qg);
                task->QuotaGroupId = 0u;
            }

            if (task->Pml4Physical != 0)
            {
                WaitInFlightPicoReflect(task);
                while (KernelPlatform.AtomicLoadAcquireU32(&task->InFlightShootdowns) != 0u)
                {
                    KernelPlatform.PollIpiWhileSpinningIrqsDisabled();
                    KernelPlatform.SpinPause();
                }
                if (task->TrampolineOnlyPt != 0)
                {
                    PageTables.DestroyTrampolineOnlyPml4(task->Pml4Physical, TrampolineVirtAddr);
                }
                else
                {
                    PageTables.DestroyTaskPml4(task->Pml4Physical);
                }
                task->Pml4Physical = 0;
            }
            if (task->TrampolinePhys != 0)
            {
                PhysicalAllocator.FreeFrame4K(task->TrampolinePhys);
                task->TrampolinePhys = 0;
            }
            CapabilityTableOps.DestroyTable(&task->Handles);

            task->ThreadCount = 0;
            task->InFlightShootdowns = 0;
            task->InFlightPicoReflect = 0;
            CpuMask.Clear(&task->ActiveCpuMask);
            CpuMask.Clear(&task->EverLoadedCpuMask);
            task->FrozenInspectorToken = 0;
            task->SupervisorFaultEndpointId = 0;
            task->SupervisorFaultEndpointGen = 0;
            task->FaultCorrelationId = 0;
            task->FirstFreeSlot = 0;
            task->LiveHandleCount = 0;
            task->OwnedVmoCount = 0;
            task->VmoRefCount = 0;
            task->UserTableFrameCount = 0;
            task->ParentTaskId = 0;
            task->TrampolineOnlyPt = 0;
            task->StackSlotMask = 0UL;
            return allSynced;
        }
    }
}
