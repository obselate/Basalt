using System.Runtime.InteropServices;
using Basalt.Kernel.Arch;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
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

        /// <summary>Task object generation of the active or most recently completed two-phase teardown.</summary>
        internal uint TeardownGeneration;

        /// <summary>Managed thread identifier currently executing two-phase teardown on this slot.</summary>
        internal uint TeardownOwnerId;

        /// <summary>Bitmask tracking active teardown, hardware failure, freeze progress, and stopping-caller adopted failures.</summary>
        internal uint TeardownFlags;

        /// <summary>Stable 64-bit launch correlation identifier emitted in <see cref="FaultRecord.FaultingTask"/>.</summary>
        internal ulong FaultCorrelationId;

        /// <summary>Multi-word bitmask of logical CPUs currently holding this task's CR3.</summary>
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

        /// <summary>Simulated physical address of the task trampoline frame.</summary>
        internal ulong TrampolinePhys;

        /// <summary>Inspector handle token assigned when frozen on fault.</summary>
        internal ulong FrozenInspectorToken;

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

        /// <summary>Demand-paged 2-level capability handle table scaling from 256 direct slots up to 1,048,576 handles.</summary>
        internal TaskHandleTable Handles;
    }

    /// <summary>Tracks ownership, completion, and hardware teardown status for one consumed task management close in host tests.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct CloseRegistration
    {
        /// <summary>One-based identifier of the target task being closed.</summary>
        internal uint TargetTaskId;

        /// <summary>Expected object generation of the target task.</summary>
        internal uint TargetGeneration;

        /// <summary>One-based identifier of the supervisor task currently responsible for completing this close, or 0.</summary>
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

    /// <summary>Provides the host-test task and capability-table harness delegating slot logic to shared <see cref="CapabilityTableOps"/>.</summary>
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

        /// <summary>Maximum wall-clock milliseconds allowed for any host teardown spin wait before failing fast.</summary>
        private const long MaxHostSpinMs = 5000L;

        /// <summary>Teardown flag bit indicating two-phase teardown is currently executing for <see cref="TaskControlBlock.TeardownGeneration"/>.</summary>
        internal const uint FlagTeardownInProgress = 1u;

        /// <summary>Teardown flag bit recording that a hardware IOMMU invalidation timed out during teardown.</summary>
        internal const uint FlagTeardownFailed = 2u;

        /// <summary>Teardown flag bit indicating a FreezeOnFault drain and snapshot sequence is in progress.</summary>
        internal const uint FlagFreezeInProgress = 4u;

        /// <summary>Teardown flag bit recording that a stopping supervisor unwound with an unobserved child hardware timeout.</summary>
        internal const uint FlagAdoptedChildFailed = 8u;

        /// <summary>Optional test callback invoked outside <see cref="TaskLock"/> during the two-phase Stopping drain window.</summary>
        internal static System.Action OnStoppingDrainWindow;

        /// <summary>Optional task-filtered test callback invoked outside <see cref="TaskLock"/> during the two-phase Stopping drain window.</summary>
        internal static System.Action<uint> OnTaskStoppingDrainWindow;

        /// <summary>Optional test callback invoked outside <see cref="TaskLock"/> during the two-phase FreezeOnFault drain window.</summary>
        internal static System.Action OnFreezeDrainWindow;

        /// <summary>Optional test callback invoked immediately after simulated fault teardown publishes its FaultRecord.</summary>
        internal static System.Action OnAfterFaultPublish;

        /// <summary>Rank-1 IRQ-safe ticket spinlock protecting host-test task and capability handle tables.</summary>
        internal static TicketSpinLock TaskLock;

        /// <summary>Rank-2 ticket spinlock exercised in <see cref="DeliverWaitWakeup"/> to enforce Ring-0 scheduler lock order in host tests.</summary>
        private static TicketSpinLock _hostSchedulerLock;

        /// <summary>Physical base address of the permanently carved <see cref="TaskControlBlock"/> array.</summary>
        private static ulong _tasksPhys;

        /// <summary>Physical base address of the permanently carved <see cref="CloseRegistration"/> array.</summary>
        private static ulong _closeRegsPhys;

        /// <summary>PhysicalAllocator initialization epoch for which host task arenas were carved.</summary>
        private static ulong _allocatedEpoch;

        /// <summary>Monotonic counter generating unique inspector tokens for frozen tasks in host tests.</summary>
        private static ulong _nextFrozenToken;

        /// <summary>Count of active entries in the close registration table maintained under <see cref="TaskLock"/>.</summary>
        private static uint _activeCloseRegCount;

        /// <summary>Bitmask of simulated thread IDs (1..64) marked exited for host WaitSetWait tests.</summary>
        internal static ulong HostExitedThreadMask;

        /// <summary>Simulated generation counters for host thread IDs (1..512) used to verify handle generation checks.</summary>
        internal static readonly uint[] HostThreadGenerations = new uint[512];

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

        /// <summary>Ensures boot-proportional task and close-registration tables are carved for the current <see cref="PhysicalAllocator.InitEpoch"/>.</summary>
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
                KernelPlatform.Panic("HostTaskShim arena carve failed");
                return;
            }
            _tasksPhys = tasksPhys;
            _closeRegsPhys = regsPhys;
            MaxTasks = tasks;
            MaxCloseRegistrations = closeRegs;
            _allocatedEpoch = epoch;
        }

        /// <summary>Resets all task slots, initializes generation counters to 1, and clears VMO and channel tables.</summary>
        internal static void Reset()
        {
            EnsureInitialized();
            IommuDomainStore.ResetAllForTests();
            VmoStore.Reset();
            ChannelStore.Reset();
            TaskQuotaStore.Reset();
            ContextTagCache.Reset(64u);
            OnStoppingDrainWindow = null;
            OnTaskStoppingDrainWindow = null;
            OnFreezeDrainWindow = null;
            OnAfterFaultPublish = null;
            _nextFrozenToken = 0;
            _activeCloseRegCount = 0;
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
                byte* taskBytes = (byte*)PhysicalAllocator.PhysToVirt(_tasksPhys);
                int total = MaxTasks * sizeof(TaskControlBlock);
                for (int i = 0; i < total; i++)
                {
                    taskBytes[i] = 0;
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

        /// <summary>Returns 0 in host tests because Ring-3 threads are not instantiated.</summary>
        /// <param name="slotIndex">Unused thread slot index.</param>
        /// <returns>Zero.</returns>
        internal static uint GetActiveThreadQuotaGroupIdLocked(int slotIndex)
        {
            return 0u;
        }

        /// <summary>Returns false in host tests because Ring-3 XSAVE thread buffers are not instantiated.</summary>
        /// <param name="slotIndex">Unused thread slot index.</param>
        /// <returns>False.</returns>
        internal static bool HasActiveThreadXsaveFrameLocked(int slotIndex)
        {
            return false;
        }

        /// <summary>Returns a pointer to the task control block at zero-based slot <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based slot index.</param>
        /// <returns>Pointer to the <see cref="TaskControlBlock"/> slot.</returns>
        internal static TaskControlBlock* GetTaskSlot(int index)
        {
            return ((TaskControlBlock*)PhysicalAllocator.PhysToVirt(_tasksPhys)) + index;
        }

        /// <summary>Returns a pointer to the backing <see cref="CapabilitySlot"/> at <paramref name="slotIndex"/> in <paramref name="task"/> while holding <see cref="TaskLock"/>.</summary>
        /// <param name="task">Task owning the handle table.</param>
        /// <param name="slotIndex">Zero-based slot index.</param>
        /// <returns>Pointer to the allocated capability slot, or null if out of range or unallocated.</returns>
        internal static CapabilitySlot* TryGetHandleSlotLocked(TaskControlBlock* task, uint slotIndex)
        {
            return task != null ? CapabilityTableOps.TryGetSlotPtr(&task->Handles, slotIndex) : null;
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

        /// <summary>Reports whether <paramref name="task"/> is live (Ready or Running) and eligible to execute syscalls while holding <see cref="TaskLock"/>.</summary>
        /// <param name="task">Task control block to test.</param>
        /// <returns>True when <paramref name="task"/> is non-null and in <see cref="TaskState.Ready"/> or <see cref="TaskState.Running"/> state.</returns>
        internal static bool IsTaskAliveLocked(TaskControlBlock* task)
        {
            return task != null && (task->State == TaskState.Ready || task->State == TaskState.Running);
        }

        /// <summary>Waits until all lock-free Pico fast-path syscall reflections targeting <paramref name="task"/> have drained after a <see cref="TaskControlBlock.Pml4MutationEpoch"/> update.</summary>
        /// <param name="task">Target task control block whose page tables were just mutated.</param>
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

        /// <summary>Allocates a simulated Ring-3 task with its own PML4 and trampoline frame under <see cref="TaskLock"/>.</summary>
        /// <param name="flags">Fault policy flags.</param>
        /// <returns>Pointer to the newly created task, or null when slots or physical memory are exhausted.</returns>
        internal static TaskControlBlock* CreateHostTask(TaskFlags flags)
        {
            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                TaskControlBlock* task = CreateTaskInternalLocked(flags);
                IrqSpinLock.Release(tlk, tok);
                return task;
            }
        }

        /// <summary>Allocates a simulated Ring-3 task while the caller holds <see cref="TaskLock"/>.</summary>
        /// <param name="flags">Fault and isolation policy flags.</param>
        /// <returns>Pointer to the initialized task, or null on failure.</returns>
        internal static TaskControlBlock* CreateTaskInternalLocked(TaskFlags flags)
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
            if (!CapabilityTableOps.InitializeTable(&task->Handles, allowEmergencyReserve: true))
            {
                PhysicalAllocator.FreeFrame4K(tramp);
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
            task->UserTableFrameCount = 0u;
            task->ParentTaskId = 0u;
            task->TrampolinePhys = tramp;
            task->FrozenInspectorToken = 0;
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
            TaskControlBlock* target = GetTaskById(targetTaskId);
            return target != null &&
                   target->State != TaskState.Free &&
                   target->ObjectGeneration == targetGeneration &&
                   target->ManageHandleRefCount > 0u;
        }

        /// <summary>Returns a pointer to the close registration entry at zero-based <paramref name="index"/>.</summary>
        /// <param name="index">Zero-based registration index.</param>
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

        /// <summary>Acquires <see cref="TaskLock"/> and reports whether an uncompleted close registration exists for <paramref name="targetTaskId"/> and <paramref name="targetGeneration"/>.</summary>
        /// <param name="targetTaskId">One-based target task identifier.</param>
        /// <param name="targetGeneration">Expected target task object generation.</param>
        /// <returns>True when an active uncompleted close registration exists.</returns>
        internal static bool HasUncompletedCloseRegistration(uint targetTaskId, uint targetGeneration)
        {
            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                bool found = HasUncompletedCloseRegistrationLocked(targetTaskId, targetGeneration);
                IrqSpinLock.Release(tlk, tok);
                return found;
            }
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

        /// <summary>Audits active host close registrations for dangling owner tasks or uncollected kernel registrations while holding <see cref="TaskLock"/>.</summary>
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

        /// <summary>Marks <paramref name="caller"/> as actively executing a host CapRevoke call while holding <see cref="TaskLock"/>.</summary>
        /// <param name="caller">Task invoking CapRevoke.</param>
        /// <returns>True when the caller is active and not frozen or stopping.</returns>
        internal static bool TryEnterCallerRevoke(TaskControlBlock* caller)
        {
            if (caller == null)
            {
                return false;
            }
            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                if (!IsTaskAliveLocked(caller))
                {
                    IrqSpinLock.Release(tlk, tok);
                    return false;
                }
                caller->ThreadCount++;
                IrqSpinLock.Release(tlk, tok);
                return true;
            }
        }

        /// <summary>Records an unobserved hardware timeout on a stopping host supervisor task so its outer closer propagates <see cref="KernelStatus.HardwareError"/>.</summary>
        /// <param name="caller">Supervisor task unwinding in <see cref="TaskState.Stopping"/>.</param>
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

        /// <summary>Completes a host caller CapRevoke invocation, recording hardware timeout propagation if stopping and decrementing its active syscall count.</summary>
        /// <param name="caller">Task completing CapRevoke.</param>
        /// <param name="status">Status computed by CapRevoke.</param>
        internal static void ExitCallerRevoke(TaskControlBlock* caller, KernelStatus status)
        {
            if (caller == null)
            {
                return;
            }
            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                if (status == KernelStatus.HardwareError && caller->State == TaskState.Stopping)
                {
                    caller->TeardownFlags |= FlagAdoptedChildFailed;
                }
                if (caller->ThreadCount > 0u)
                {
                    caller->ThreadCount--;
                }
                IrqSpinLock.Release(tlk, tok);
            }
        }

        /// <summary>Completes or joins one previously registered host task close without dropping ownership if <paramref name="closerTask"/> stops.</summary>
        /// <param name="regIndex">Zero-based index in <see cref="_closeRegsPhys"/>.</param>
        /// <param name="closerTask">Optional supervisor task executing the close.</param>
        /// <param name="leaveCompletedForBatch">True to retain the completed registration until batch finalization under <see cref="TaskLock"/>.</param>
        /// <returns>True when hardware IOMMU invalidations across the target task and its descendants succeeded, or false on timeout.</returns>
        internal static bool CompleteRegisteredTaskClose(uint regIndex, TaskControlBlock* closerTask, bool leaveCompletedForBatch)
        {
            return StopHostTaskCore(
                task: null,
                expectedGeneration: 0u,
                isFaultOrigin: false,
                regIndex: (int)regIndex,
                closerTask: closerTask,
                leaveCompletedForBatch: leaveCompletedForBatch);
        }

        /// <summary>Collects hardware status and releases a host caller's close registration batch, or preserves it for adoption if <paramref name="caller"/> is stopping.</summary>
        /// <param name="caller">Supervisor task that queued <paramref name="regIndices"/>.</param>
        /// <param name="regIndices">Buffer of close registration indices queued by <paramref name="caller"/>.</param>
        /// <param name="regCount">Number of entries in <paramref name="regIndices"/>.</param>
        /// <returns>True when all completed registrations in the batch succeeded, or false if any experienced a hardware timeout.</returns>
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

        /// <summary>Completes, finalizes, and iteratively drains any overflow host close registrations owned by <paramref name="caller"/>.</summary>
        /// <param name="caller">Supervisor task executing CapRevoke.</param>
        /// <param name="regIndices">Initial stack worklist buffer populated under <see cref="TaskLock"/>.</param>
        /// <param name="regCount">Initial count of entries in <paramref name="regIndices"/>.</param>
        /// <param name="batchCapacity">Capacity of <paramref name="regIndices"/> governing overflow refill iterations.</param>
        /// <returns>True when all completed registrations across all batches succeeded, or false if any experienced a hardware timeout.</returns>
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

        /// <summary>Temporarily reserves dummy close registration slots in host tests to verify full-table handling deterministically.</summary>
        /// <param name="targetTaskId">Synthetic target task identifier to pin into free slots.</param>
        /// <param name="ownerTask">Owner task recorded on reserved slots.</param>
        /// <param name="leaveFreeSlots">Number of free close registration slots to leave unallocated.</param>
        /// <returns>Count of synthetic registrations reserved.</returns>
        internal static int ReserveDummyCloseRegistrationsForHostTest(uint targetTaskId, TaskControlBlock* ownerTask, int leaveFreeSlots)
        {
            int reserved = 0;
            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                int freeCount = 0;
                for (int r = 0; r < MaxCloseRegistrations; r++)
                {
                    if (GetCloseRegistrationPtr(r)->Active == 0)
                    {
                        freeCount++;
                    }
                }
                int toReserve = freeCount - leaveFreeSlots;
                for (int i = 0; i < toReserve; i++)
                {
                    if (AllocateCloseRegistrationLocked(targetTaskId, 1u, ownerTask) >= 0)
                    {
                        reserved++;
                    }
                }
                IrqSpinLock.Release(tlk, tok);
            }
            return reserved;
        }

        /// <summary>Releases all synthetic host-test close registrations matching <paramref name="targetTaskId"/>.</summary>
        /// <param name="targetTaskId">Synthetic target task identifier previously reserved.</param>
        internal static void ReleaseDummyCloseRegistrationsForHostTest(uint targetTaskId)
        {
            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                for (int r = 0; r < MaxCloseRegistrations; r++)
                {
                    CloseRegistration* reg = GetCloseRegistrationPtr(r);
                    if (reg->Active != 0 && reg->TargetTaskId == targetTaskId)
                    {
                        ReleaseCloseRegistrationLocked(reg);
                    }
                }
                IrqSpinLock.Release(tlk, tok);
            }
        }

        /// <summary>No-op hook invoked when an unread queued thread handle is closed during host channel inbox cleanup.</summary>
        /// <param name="threadId">One-based simulated thread identifier.</param>
        /// <param name="targetGeneration">Expected thread object generation.</param>
        internal static void OnQueuedThreadHandleClosedLocked(uint threadId, uint targetGeneration)
        {
        }

        /// <summary>Simulates a Ring-3 two-phase FreezeOnFault transition with drain window, DMA revocation, and fault publication.</summary>
        /// <param name="task">Faulting task control block carrying <see cref="TaskFlags.FreezeOnFault"/>.</param>
        internal static void SimulateFreezeFault(TaskControlBlock* task)
        {
            if (task == null)
            {
                return;
            }

            uint taskId = 0;
            uint taskGen = 0;
            uint faultEpId = 0;
            uint faultEpGen = 0;
            FaultRecord localFault = default;

            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                if (task->State != TaskState.Ready && task->State != TaskState.Running)
                {
                    IrqSpinLock.Release(tlk, tok);
                    return;
                }
                taskId = task->TaskId;
                taskGen = task->ObjectGeneration;
                faultEpId = task->SupervisorFaultEndpointId;
                faultEpGen = task->SupervisorFaultEndpointGen;
                task->State = TaskState.Frozen;
                task->TeardownFlags |= FlagFreezeInProgress;
                if (_nextFrozenToken == 0UL)
                {
                    _nextFrozenToken = 0xF000_0001UL;
                }
                ulong token = _nextFrozenToken++;
                task->FrozenInspectorToken = token;
                localFault = new FaultRecord
                {
                    FaultingTask = task->FaultCorrelationId != 0UL ? task->FaultCorrelationId : taskId,
                    FaultKind = 14u,
                    ExtraCode = 0u,
                    FaultRip = 0x0000_0080_0000_1000UL,
                    FaultAddress = 0x0000_0000_0000_0040UL,
                    FrozenStateHandle = token
                };
                IrqSpinLock.Release(tlk, tok);
            }

            System.Action freezeHook = OnFreezeDrainWindow;
            if (freezeHook != null)
            {
                freezeHook();
            }

            long drainDeadline = System.Environment.TickCount64 + MaxHostSpinMs;
            while (System.Threading.Volatile.Read(ref task->ThreadCount) != 0u)
            {
                if (System.Environment.TickCount64 >= drainDeadline)
                {
                    throw new System.InvalidOperationException("HostTaskShim freeze active-syscall drain timed out");
                }
                System.Threading.Thread.SpinWait(16);
            }

            bool publishFault = false;
            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                if (task->ObjectGeneration == taskGen)
                {
                    if (task->State == TaskState.Frozen)
                    {
                        fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
                        {
                            SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                            IommuDomainStore.RevokeTaskDmaOnFreezeLocked(taskId);
                            IrqSpinLock.Release(vlk, vTok);
                        }
                        ChannelStore.WakeSatisfiedWaitersLocked(0UL);
                        publishFault = true;
                    }
                    task->TeardownFlags &= ~FlagFreezeInProgress;
                }
                IrqSpinLock.Release(tlk, tok);
            }

            if (publishFault && faultEpId != 0u)
            {
                ChannelStore.PostFaultRecord(faultEpId, faultEpGen, in localFault, frozenFrame: null, faultingThreadId: 1u, frozenThreadCount: 1u, nowTsc: 0UL);
                System.Action afterHook = OnAfterFaultPublish;
                if (afterHook != null)
                {
                    afterHook();
                }
            }
        }

        /// <summary>Simulates a Ring-3 two-phase KillAndNotify fault teardown, releasing TaskLock across the drain window before reclaiming frames and publishing a FaultRecord.</summary>
        /// <param name="task">Faulting task control block.</param>
        /// <returns>True when all hardware IOMMU invalidations during fault teardown succeeded, or false on timeout.</returns>
        internal static bool SimulateFaultKill(TaskControlBlock* task)
        {
            return StopHostTaskCore(task, expectedGeneration: 0u, isFaultOrigin: true, regIndex: -1, closerTask: null, leaveCompletedForBatch: false);
        }

        /// <summary>Destroys a simulated task with optional generation check and joins any overlapping two-phase teardown.</summary>
        /// <param name="task">Task control block to tear down.</param>
        /// <param name="expectedGeneration">Expected task generation, or 0 to match any live generation.</param>
        /// <returns>True when every hardware IOMMU invalidation across this task and its destroyed descendants succeeded, or false on timeout.</returns>
        internal static bool DestroyTask(TaskControlBlock* task, uint expectedGeneration = 0u)
        {
            return StopHostTaskCore(task, expectedGeneration, isFaultOrigin: false, regIndex: -1, closerTask: null, leaveCompletedForBatch: false);
        }

        /// <summary>Destroys a simulated task, cascades to owned child tasks, and reclaims every owned VMO, handle, page table, and private frame.</summary>
        /// <param name="task">Task control block to tear down.</param>
        /// <returns>True when every hardware IOMMU invalidation succeeded, or false on timeout.</returns>
        internal static bool DestroyHostTask(TaskControlBlock* task)
        {
            return StopHostTaskCore(task, expectedGeneration: 0u, isFaultOrigin: false, regIndex: -1, closerTask: null, leaveCompletedForBatch: false);
        }

        /// <summary>Executes host two-phase task teardown and synchronous close joining mirroring Ring-0 <c>StopOrFreezeTask</c>.</summary>
        /// <param name="task">Task control block to tear down, or null when resolved from <paramref name="regIndex"/>.</param>
        /// <param name="expectedGeneration">Expected task object generation, or 0 to match any live generation.</param>
        /// <param name="isFaultOrigin">True when invoked from simulated fault teardown rather than explicit close or destroy.</param>
        /// <param name="regIndex">Optional zero-based close registration index, or -1 for direct calls.</param>
        /// <param name="closerTask">Optional supervisor task executing a close syscall.</param>
        /// <param name="leaveCompletedForBatch">True to retain completed close registrations until batch finalization.</param>
        /// <returns>True when all hardware IOMMU invalidations across this task and its destroyed descendants succeeded, or false on timeout.</returns>
        private static bool StopHostTaskCore(
            TaskControlBlock* task,
            uint expectedGeneration,
            bool isFaultOrigin,
            int regIndex,
            TaskControlBlock* closerTask,
            bool leaveCompletedForBatch)
        {
            if (task == null && regIndex < 0)
            {
                return true;
            }

            uint currentOwnerId = (uint)System.Environment.CurrentManagedThreadId;
            bool allSynced = true;
            uint taskId = 0;
            uint taskGen = 0;
            uint faultEpId = 0;
            uint faultEpGen = 0;
            FaultRecord localFault = default;
            uint* childRegIndices = stackalloc uint[MaxWorklistRegs];
            int childRegCount = 0;

            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);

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

                    long freezeDeadline = System.Environment.TickCount64 + MaxHostSpinMs;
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
                        if (System.Environment.TickCount64 >= freezeDeadline)
                        {
                            IrqSpinLock.Release(tlk, tok);
                            throw new System.InvalidOperationException("HostTaskShim freeze wait timed out");
                        }
                        IrqSpinLock.Release(tlk, tok);
                        System.Threading.Thread.SpinWait(16);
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
                        long joinDeadline = System.Environment.TickCount64 + MaxHostSpinMs;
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
                            if (System.Environment.TickCount64 >= joinDeadline)
                            {
                                IrqSpinLock.Release(tlk, tok);
                                throw new System.InvalidOperationException("HostTaskShim teardown join wait timed out");
                            }
                            IrqSpinLock.Release(tlk, tok);
                            System.Threading.Thread.SpinWait(16);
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
                if (isFaultOrigin)
                {
                    localFault = new FaultRecord
                    {
                        FaultingTask = task->FaultCorrelationId != 0UL ? task->FaultCorrelationId : taskId,
                        FaultKind = 14u,
                        ExtraCode = 0u,
                        FaultRip = 0x0000_0080_0000_2000UL,
                        FaultAddress = 0x0000_0000_0000_0080UL,
                        FrozenStateHandle = 0UL
                    };
                }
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
            System.Action<uint> taskDrainHook = OnTaskStoppingDrainWindow;
            if (taskDrainHook != null)
            {
                taskDrainHook(taskId);
            }

            long callerDrainDeadline = System.Environment.TickCount64 + MaxHostSpinMs;
            while (System.Threading.Volatile.Read(ref task->ThreadCount) != 0u)
            {
                if (System.Environment.TickCount64 >= callerDrainDeadline)
                {
                    throw new System.InvalidOperationException("HostTaskShim stopping active-syscall drain timed out");
                }
                System.Threading.Thread.SpinWait(16);
            }

            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                if (task->ObjectGeneration == taskGen && task->State == TaskState.Stopping)
                {
                    if (!ReclaimHostTaskLocked(task, closerTask, childRegIndices, ref childRegCount))
                    {
                        allSynced = false;
                    }
                }
                IrqSpinLock.Release(tlk, tok);
            }

            while (true)
            {
                for (int head = 0; head < childRegCount; head++)
                {
                    if (closerTask != null && closerTask->State == TaskState.Stopping)
                    {
                        break;
                    }
                    if (!StopSingleHostChild(childRegIndices[head], closerTask, leaveCompletedForBatch: closerTask != null, childRegIndices, ref childRegCount))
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

            if (isFaultOrigin && faultEpId != 0u && localFault.FaultingTask != 0UL)
            {
                ChannelStore.PostFaultRecord(faultEpId, faultEpGen, in localFault, frozenFrame: null, faultingThreadId: 0u, frozenThreadCount: 0u, nowTsc: 0UL);
                System.Action afterHook = OnAfterFaultPublish;
                if (afterHook != null)
                {
                    afterHook();
                }
            }
            return allSynced;
        }

        /// <summary>Reclaims VMOs, handles, page tables, and close registrations for a quiescent host task while holding <see cref="TaskLock"/>.</summary>
        /// <param name="task">Quiescent host task control block.</param>
        /// <param name="closerTask">Optional supervisor task taking ownership of queued child closes.</param>
        /// <param name="childRegIndices">Output worklist receiving queued child registration indices.</param>
        /// <param name="childRegCount">Running count of entries in <paramref name="childRegIndices"/>.</param>
        /// <returns>True when every hardware IOMMU operation succeeded, or false on timeout.</returns>
        private static bool ReclaimHostTaskLocked(TaskControlBlock* task, TaskControlBlock* closerTask, uint* childRegIndices, ref int childRegCount)
        {
            bool allSynced = (task->TeardownFlags & FlagAdoptedChildFailed) == 0u;
            uint taskId = task->TaskId;
            uint taskGen = task->ObjectGeneration;
            if (_activeCloseRegCount > 0u)
            {
                uint seen = 0u;
                uint snapshotCount = _activeCloseRegCount;
                for (int r = 0; r < MaxCloseRegistrations && seen < snapshotCount; r++)
                {
                    CloseRegistration* aReg = GetCloseRegistrationPtr(r);
                    if (aReg->Active == 0)
                    {
                        continue;
                    }
                    seen++;
                    if (aReg->OwnerTaskId == taskId && aReg->OwnerGeneration == taskGen)
                    {
                        if (aReg->Completed != 0)
                        {
                            if (aReg->HardwareFailed != 0)
                            {
                                allSynced = false;
                            }
                            ReleaseCloseRegistrationLocked(aReg);
                        }
                        else
                        {
                            aReg->OwnerTaskId = closerTask != null ? closerTask->TaskId : 0u;
                            aReg->OwnerGeneration = closerTask != null ? closerTask->ObjectGeneration : 0u;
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
                IrqSpinLock.Release(vlk, vTok);
            }

            if (ChannelStore.HasActiveWaiters)
            {
                ChannelStore.WakeSatisfiedWaitersLocked(0UL);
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
                while (KernelPlatform.AtomicLoadAcquireU32(&task->InFlightShootdowns) != 0u)
                {
                    KernelPlatform.PollIpiWhileSpinningIrqsDisabled();
                    KernelPlatform.SpinPause();
                }
                if (task->TrampolineOnlyPt != 0)
                {
                    PageTables.DestroyTrampolineOnlyPml4(task->Pml4Physical, 0x0000_7FFF_FFFF_0000UL);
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

            ContextTagCache.InvalidateTaskAcrossMask(&task->EverLoadedCpuMask, task->TaskId, KernelPlatform.GetOnlineCpuCount());
            CpuMask.Clear(&task->ActiveCpuMask);
            CpuMask.Clear(&task->EverLoadedCpuMask);
            task->FrozenInspectorToken = 0;
            task->SupervisorFaultEndpointId = 0;
            task->SupervisorFaultEndpointGen = 0;
            task->FaultCorrelationId = 0;
            task->FirstFreeSlot = 0;
            task->LiveHandleCount = 0;
            task->UserTableFrameCount = 0;
            task->ParentTaskId = 0;
            task->OwnedVmoCount = 0;
            task->VmoRefCount = 0;
            task->TrampolineOnlyPt = 0;
            return allSynced;
        }

        /// <summary>Executes one non-recursive host child task teardown step, appending any nested child registrations to <paramref name="workRegs"/>.</summary>
        /// <param name="regIndex">Zero-based close registration index for the child task.</param>
        /// <param name="closerTask">Optional supervisor task owning this close batch.</param>
        /// <param name="leaveCompletedForBatch">True to retain completed registration entries for outer batch cleanup.</param>
        /// <param name="workRegs">Flat iterative worklist buffer shared across the entire teardown subtree.</param>
        /// <param name="workTail">Running count of entries in <paramref name="workRegs"/>.</param>
        /// <returns>True when all hardware IOMMU operations for this child succeeded, or false on timeout.</returns>
        private static bool StopSingleHostChild(
            uint regIndex,
            TaskControlBlock* closerTask,
            bool leaveCompletedForBatch,
            uint* workRegs,
            ref int workTail)
        {
            uint currentOwnerId = (uint)System.Environment.CurrentManagedThreadId;
            TaskControlBlock* task;
            uint taskId;
            uint taskGen;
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

                long freezeDeadline = System.Environment.TickCount64 + MaxHostSpinMs;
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
                    if (System.Environment.TickCount64 >= freezeDeadline)
                    {
                        IrqSpinLock.Release(tlk, tok);
                        throw new System.InvalidOperationException("HostTaskShim freeze wait timed out");
                    }
                    IrqSpinLock.Release(tlk, tok);
                    System.Threading.Thread.SpinWait(16);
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
                    long joinDeadline = System.Environment.TickCount64 + MaxHostSpinMs;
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
                        if (System.Environment.TickCount64 >= joinDeadline)
                        {
                            IrqSpinLock.Release(tlk, tok);
                            throw new System.InvalidOperationException("HostTaskShim teardown join wait timed out");
                        }
                        IrqSpinLock.Release(tlk, tok);
                        System.Threading.Thread.SpinWait(16);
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
                IrqSpinLock.Release(tlk, tok);
            }

            System.Action drainHook = OnStoppingDrainWindow;
            if (drainHook != null)
            {
                drainHook();
            }
            System.Action<uint> taskDrainHook = OnTaskStoppingDrainWindow;
            if (taskDrainHook != null)
            {
                taskDrainHook(taskId);
            }

            long callerDrainDeadline = System.Environment.TickCount64 + MaxHostSpinMs;
            while (System.Threading.Volatile.Read(ref task->ThreadCount) != 0u)
            {
                if (System.Environment.TickCount64 >= callerDrainDeadline)
                {
                    throw new System.InvalidOperationException("HostTaskShim stopping active-syscall drain timed out");
                }
                System.Threading.Thread.SpinWait(16);
            }

            fixed (TicketSpinLock* tlk = &TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                if (task->ObjectGeneration == taskGen && task->State == TaskState.Stopping)
                {
                    if (!ReclaimHostTaskLocked(task, closerTask, workRegs, ref workTail))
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
            }
            return ok;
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
            return CapabilityTableOps.TryResolveSlot(&task->Handles, handle, expectedKind, out outSlot);
        }

        /// <summary>Acquires <see cref="TaskLock"/> and invalidates a capability slot, reclaiming any unread managed child tasks.</summary>
        /// <param name="task">Owning task.</param>
        /// <param name="slotIndex">Zero-based slot index to invalidate.</param>
        internal static void InvalidateHandleSlot(TaskControlBlock* task, uint slotIndex)
        {
            uint* orphanRegIndices = stackalloc uint[MaxWorklistRegs];
            int orphanCount = 0;

            fixed (TicketSpinLock* tlk = &TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                InvalidateHandleSlotLocked(task, slotIndex, closeOwnerTask: null, orphanRegIndices, ref orphanCount, MaxWorklistRegs);
                IrqSpinLock.Release(vlk, vTok);
                ChannelStore.WakeSatisfiedWaitersLocked(0UL);
                IrqSpinLock.Release(tlk, tok);
            }

            for (int i = 0; i < orphanCount; i++)
            {
                CompleteRegisteredTaskClose(orphanRegIndices[i], closerTask: null, leaveCompletedForBatch: false);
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
            return CapabilityTableOps.TryResolveAnySlot(&task->Handles, handle, out outSlot);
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
        /// <param name="task">Sending task.</param>
        /// <param name="slotIndex">Zero-based slot index to clear.</param>
        /// <param name="skipHandleQuotaRefund">True when the handle quota count was already refunded before destination insertion.</param>
        internal static void ClearSlotForLinearMoveLocked(TaskControlBlock* task, uint slotIndex, bool skipHandleQuotaRefund = false)
        {
            ClearSlotBookkeepingLocked(task, slotIndex, skipHandleQuotaRefund);
        }

        /// <summary>Clears a capability slot, closes owned channel endpoints, and bumps its generation counter while holding <see cref="TaskLock"/>.</summary>
        /// <param name="task">Owning task.</param>
        /// <param name="slotIndex">Zero-based slot index to invalidate.</param>
        /// <returns>True when all hardware IOMMU operations triggered by closure succeeded, or false on timeout.</returns>
        internal static bool InvalidateHandleSlotLocked(TaskControlBlock* task, uint slotIndex)
        {
            int ignored = 0;
            return InvalidateHandleSlotLocked(task, slotIndex, closeOwnerTask: null, orphanRegIndices: null, ref ignored, maxOrphans: 0);
        }

        /// <summary>Clears a capability slot, closes owned endpoints, and registers any unread managed Task closes while holding <see cref="TaskLock"/> and <see cref="VmoStore.VmoLock"/>.</summary>
        /// <param name="task">Owning task.</param>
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
            uint prevObjId = slot->ObjectId;
            uint prevTargetGen = slot->TargetGeneration;
            ClearSlotBookkeepingLocked(task, slotIndex);
            if (prevKind == ObjectKind.Task &&
                (prevRights & RightsMask.Manage) != 0 &&
                prevObjId != 0 &&
                prevObjId != task->TaskId &&
                orphanRegIndices != null)
            {
                QueueManagedTaskCloseLocked(prevObjId, prevTargetGen, closeOwnerTask, orphanRegIndices, ref orphanRegCount, maxOrphans);
                return true;
            }
            if (prevKind == ObjectKind.Channel && prevObjId != 0)
            {
                return ChannelStore.OnEndpointHandleClosedLocked(prevObjId, 0UL, closeOwnerTask, orphanRegIndices, ref orphanRegCount, maxOrphans);
            }
            if (prevKind == ObjectKind.IrqEvent && prevObjId != 0)
            {
                return IommuDomainStore.OnIrqEventClosedLocked(prevObjId, prevTargetGen, 0UL);
            }
            if (prevKind == ObjectKind.Thread && prevObjId != 0)
            {
                EventPortStore.OnThreadHandleClosedForTaskLocked(task->TaskId, prevObjId, prevTargetGen);
                return true;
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
        /// <param name="nowTsc">Optional monotonic cycle counter reading when blocking.</param>
        internal static void MarkThreadBlockedLocked(uint threadId, ulong nowTsc = 0UL)
        {
        }

        /// <summary>Records a wait-set wakeup event for deterministic assertions in host tests.</summary>
        /// <param name="threadId">Woken thread identifier.</param>
        /// <param name="targetCpuId">Preferred logical processor index.</param>
        /// <param name="status">Wait completion status.</param>
        /// <param name="signaledIndex">Index of the satisfied handle.</param>
        /// <param name="nowTsc">Optional monotonic cycle counter reading at wakeup delivery.</param>
        /// <param name="isHardwareIrqWake">True when woken by a hardware IOMMU IrqEvent.</param>
        /// <returns>Synthetic object generation 1 for woken threads in host tests.</returns>
        internal static uint DeliverWaitWakeup(
            uint threadId,
            uint targetCpuId,
            KernelStatus status,
            ulong signaledIndex,
            ulong nowTsc = 0UL,
            bool isHardwareIrqWake = false)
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
            return threadId != 0u ? 1u : 0u;
        }
    }
}
