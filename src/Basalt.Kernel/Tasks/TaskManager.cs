using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Memory;

namespace Basalt.Kernel.Tasks
{
    /// <summary>Represents the lifecycle state of a kernel-managed Ring-3 task slot.</summary>
    internal enum TaskState : uint
    {
        /// <summary>Slot is unused and available for allocation.</summary>
        Free = 0,

        /// <summary>Task is initialized and eligible to enter Ring 3.</summary>
        Ready = 1,

        /// <summary>Task is currently executing in Ring 3 on this processor.</summary>
        Running = 2,

        /// <summary>Task faulted with FreezeOnFault enabled and is preserved for inspection.</summary>
        Frozen = 3,

        /// <summary>Task was terminated on an unhandled fault and is being reclaimed.</summary>
        Killed = 4
    }

    /// <summary>Identifies how a Ring-3 task invocation returned control to the kernel runner.</summary>
    internal enum TaskRunOutcome : int
    {
        /// <summary>Task voluntarily yielded via Call 8 (ThreadYield).</summary>
        Yielded = 0,

        /// <summary>Task triggered a hardware fault and was killed and reclaimed.</summary>
        KilledOnFault = 1,

        /// <summary>Task triggered a hardware fault with FreezeOnFault set and was suspended.</summary>
        FrozenOnFault = 2
    }

    /// <summary>Stores callee-saved and control registers used to enter and resume a Ring-3 task.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct TaskContext
    {
        /// <summary>Ring-3 instruction pointer.</summary>
        internal ulong Rip;

        /// <summary>Ring-3 stack pointer.</summary>
        internal ulong Rsp;

        /// <summary>Ring-3 RFLAGS register.</summary>
        internal ulong Rflags;

        /// <summary>Argument register RDI.</summary>
        internal ulong Rdi;

        /// <summary>Argument register RSI.</summary>
        internal ulong Rsi;

        /// <summary>Callee-saved RBX register.</summary>
        internal ulong Rbx;

        /// <summary>Callee-saved RBP register.</summary>
        internal ulong Rbp;

        /// <summary>Callee-saved R12 register.</summary>
        internal ulong R12;

        /// <summary>Callee-saved R13 register.</summary>
        internal ulong R13;

        /// <summary>Callee-saved R14 register.</summary>
        internal ulong R14;

        /// <summary>Callee-saved R15 register.</summary>
        internal ulong R15;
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

    /// <summary>Holds all kernel-owned address space, execution context, fault state, and capability slots for one task.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct TaskControlBlock
    {
        /// <summary>One-based task identifier (0 when free).</summary>
        internal uint TaskId;

        /// <summary>Current lifecycle state of the task.</summary>
        internal TaskState State;

        /// <summary>Policy flags controlling fault handling.</summary>
        internal TaskFlags Flags;

        /// <summary>Reserved alignment padding.</summary>
        internal uint Reserved;

        /// <summary>Physical address of the task private PML4 table.</summary>
        internal ulong Pml4Physical;

        /// <summary>Physical address of the sealed Ring-3 syscall trampoline page.</summary>
        internal ulong TrampolinePhys;

        /// <summary>Physical address of the Ring-3 RX code payload page.</summary>
        internal ulong CodePhys;

        /// <summary>Physical address of the Ring-3 RW stack page.</summary>
        internal ulong StackPhys;

        /// <summary>Inspector handle token assigned when frozen on fault.</summary>
        internal ulong FrozenInspectorToken;

        /// <summary>Saved Ring-3 execution register context.</summary>
        internal TaskContext Context;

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

    /// <summary>Manages isolated Ring-3 tasks, capability handle tables, SYSCALL MSR setup, and fault enforcement.</summary>
    internal static unsafe class TaskManager
    {
        /// <summary>Maximum number of concurrent tasks supported in the static kernel table.</summary>
        internal const int MaxTasks = 16;

        /// <summary>Maximum number of capability handle slots per task.</summary>
        internal const int MaxHandlesPerTask = 64;

        /// <summary>Fixed Ring-3 virtual address where task code is mapped RX.</summary>
        internal const ulong UserCodeVirtAddr = 0x0000_0080_0000_0000UL;

        /// <summary>Fixed Ring-3 virtual base address where the 4 KiB user stack is mapped RW+NX.</summary>
        internal const ulong UserStackBaseVirt = 0x0000_7FFF_FFFE_0000UL;

        /// <summary>Initial 8-mod-16 user RSP inside the stack page.</summary>
        internal const ulong UserStackInitRsp = 0x0000_7FFF_FFFE_0FF8UL;

        /// <summary>Fixed Ring-3 virtual address of the sealed capability syscall trampoline page.</summary>
        internal const ulong TrampolineVirtAddr = 0x0000_7FFF_FFFF_0000UL;

        /// <summary>Exact return RIP immediately after the 2-byte SYSCALL opcode in the sealed trampoline.</summary>
        internal const ulong TrampolineReturnRip = 0x0000_7FFF_FFFF_0002UL;

        /// <summary>MSR address for IA32_STAR.</summary>
        private const uint MsrStar = 0xC0000081u;

        /// <summary>MSR address for IA32_LSTAR.</summary>
        private const uint MsrLstar = 0xC0000082u;

        /// <summary>MSR address for IA32_FMASK (SFMASK).</summary>
        private const uint MsrSfmask = 0xC0000084u;

        /// <summary>Static array of task control blocks.</summary>
        internal static TaskTableStorage Tasks;

        /// <summary>Dedicated 16 KiB Ring-0 stack used during SYSCALL execution.</summary>
        internal static Stack16KiB SyscallStack;

        /// <summary>Pointer to the currently executing Ring-3 task, or null while running in the kernel runner.</summary>
        internal static TaskControlBlock* CurrentTask;

        /// <summary>Fault telemetry captured for the most recent Ring-3 hardware exception.</summary>
        internal static FaultRecord LastFault;

        /// <summary>Monotonic counter generating unique inspector tokens for frozen tasks.</summary>
        private static ulong _nextFrozenToken = 0xF000_0001UL;

        /// <summary>Resets all task and VMO tables and programs STAR, LSTAR, SFMASK, and the kernel syscall stack.</summary>
        internal static void Initialize()
        {
            VmoStore.Reset();
            CurrentTask = null;
            LastFault = default;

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

            fixed (Stack16KiB* stack = &SyscallStack)
            {
                ulong top = ((ulong)stack->Bytes + 16384UL) & ~0xFUL;
                CpuNative.SetSyscallStackTop(top);
            }

            ulong star = ((ulong)DescriptorTables.KernelDataSelector << 48)
                       | ((ulong)DescriptorTables.KernelCodeSelector << 32);
            CpuNative.WriteMsr(MsrStar, star);
            CpuNative.WriteMsr(MsrLstar, CpuNative.GetSyscallEntryAddr());
            CpuNative.WriteMsr(MsrSfmask, 0x0004_4700UL);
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

        /// <summary>Creates a new isolated Ring-3 task with its own PML4, sealed trampoline, RX code page, and RW stack page.</summary>
        /// <param name="flags">Fault policy flags for the new task.</param>
        /// <param name="payloadStart">Start address of machine-code bytes to copy into the user code page.</param>
        /// <param name="payloadLength">Byte length of the machine-code payload (1 to 4096 bytes).</param>
        /// <returns>Pointer to the newly initialized <see cref="TaskControlBlock"/>, or null on failure.</returns>
        internal static TaskControlBlock* CreateRing3Task(TaskFlags flags, ulong payloadStart, ulong payloadLength)
        {
            if (payloadLength == 0 || payloadLength > 4096)
            {
                return null;
            }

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
            ulong codePhys = PhysicalAllocator.AllocZeroFrame4K();
            ulong stackPhys = PhysicalAllocator.AllocZeroFrame4K();

            if (pml4 == 0 || trampPhys == 0 || codePhys == 0 || stackPhys == 0)
            {
                if (stackPhys != 0) PhysicalAllocator.FreeFrame4K(stackPhys);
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

            byte* codeDst = (byte*)PhysicalAllocator.PhysToVirt(codePhys);
            byte* codeSrc = (byte*)payloadStart;
            for (ulong i = 0; i < payloadLength; i++)
            {
                codeDst[i] = codeSrc[i];
            }

            bool mapped = PageTables.MapUser4K(pml4, TrampolineVirtAddr, trampPhys, writable: false, executable: true)
                       && PageTables.MapUser4K(pml4, UserCodeVirtAddr, codePhys, writable: false, executable: true)
                       && PageTables.MapUser4K(pml4, UserStackBaseVirt, stackPhys, writable: true, executable: false);

            if (!mapped)
            {
                PhysicalAllocator.FreeFrame4K(stackPhys);
                PhysicalAllocator.FreeFrame4K(codePhys);
                PhysicalAllocator.FreeFrame4K(trampPhys);
                PageTables.DestroyTaskPml4(pml4);
                return null;
            }

            TaskControlBlock* task = GetTaskSlot(slot);
            task->TaskId = (uint)(slot + 1);
            task->State = TaskState.Ready;
            task->Flags = flags;
            task->Pml4Physical = pml4;
            task->TrampolinePhys = trampPhys;
            task->CodePhys = codePhys;
            task->StackPhys = stackPhys;
            task->FrozenInspectorToken = 0;
            task->Context = default;
            task->Context.Rip = UserCodeVirtAddr;
            task->Context.Rsp = UserStackInitRsp;
            task->Context.Rflags = 0x002UL;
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

        /// <summary>Allocates a free capability slot in <paramref name="task"/> and encodes its 64-bit generational handle.</summary>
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

        /// <summary>Validates a packed 64-bit handle against <paramref name="task"/> and returns its authoritative slot pointer.</summary>
        /// <param name="task">Task presenting the capability handle.</param>
        /// <param name="handle">Packed 64-bit capability handle.</param>
        /// <param name="expectedKind">Expected object kind for the operation.</param>
        /// <param name="outSlot">Receives the validated <see cref="CapabilitySlot"/> pointer.</param>
        /// <returns>True if slot index, kind, generation, and rights match exactly.</returns>
        internal static bool TryResolveHandle(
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

        /// <summary>Clears a capability slot and increments its generation counter to prevent stale handle reuse.</summary>
        /// <param name="task">Task owning the handle table.</param>
        /// <param name="slotIndex">Zero-based slot index to invalidate.</param>
        internal static void InvalidateHandleSlot(TaskControlBlock* task, uint slotIndex)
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

        /// <summary>Enters Ring 3 for <paramref name="task"/> and runs until it yields or faults.</summary>
        /// <param name="task">The ready task to execute.</param>
        /// <returns>A <see cref="TaskRunOutcome"/> describing why execution returned to Ring 0.</returns>
        internal static TaskRunOutcome RunTask(TaskControlBlock* task)
        {
            CurrentTask = task;
            task->State = TaskState.Running;
            int outcome = CpuNative.EnterRing3(&task->Context, task->Pml4Physical);
            CurrentTask = null;
            return (TaskRunOutcome)outcome;
        }

        /// <summary>Reclaims all VMOs, handle slots, user page tables, and private physical frames owned by <paramref name="task"/>.</summary>
        /// <param name="task">Task control block to tear down.</param>
        internal static void DestroyTask(TaskControlBlock* task)
        {
            if (task == null || task->State == TaskState.Free)
            {
                return;
            }

            uint id = task->TaskId;
            VmoStore.DestroyOwnedByTask(id);
            VmoStore.RemoveTaskReferences(id);

            CapabilitySlot* slots = (CapabilitySlot*)task->HandleSlots;
            for (uint s = 0; s < MaxHandlesPerTask; s++)
            {
                if (slots[s].Kind != ObjectKind.None)
                {
                    InvalidateHandleSlot(task, s);
                }
            }

            if (task->Pml4Physical != 0)
            {
                PageTables.DestroyTaskPml4(task->Pml4Physical);
                task->Pml4Physical = 0;
            }
            if (task->StackPhys != 0)
            {
                PhysicalAllocator.FreeFrame4K(task->StackPhys);
                task->StackPhys = 0;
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
            task->FrozenInspectorToken = 0;
        }

        /// <summary>Handles a hardware exception originating in Ring 3 by freezing or killing the faulting task.</summary>
        /// <param name="frame">Pointer to the saved hardware <see cref="TrapFrame"/>.</param>
        internal static void HandleRing3Fault(TrapFrame* frame)
        {
            TaskControlBlock* task = CurrentTask;
            if (task == null)
            {
                SerialCom1.WriteLine("[PANIC] Ring-3 fault with null CurrentTask");
                CpuNative.QemuExit(0x21);
            }

            ulong faultAddr = frame->Vector == 14 ? CpuNative.ReadCr2() : 0;
            LastFault = new FaultRecord
            {
                FaultingTask = task->TaskId,
                FaultKind = (uint)frame->Vector,
                ExtraCode = (uint)frame->ErrorCode,
                FaultRip = frame->Rip,
                FaultAddress = faultAddr,
                FrozenStateHandle = 0
            };

            if ((task->Flags & TaskFlags.FreezeOnFault) != 0)
            {
                task->State = TaskState.Frozen;
                task->FrozenTrapFrame = *frame;
                ulong token = _nextFrozenToken++;
                task->FrozenInspectorToken = token;
                LastFault.FrozenStateHandle = token;
                CurrentTask = null;
                CpuNative.ReturnToKernelRunner((int)TaskRunOutcome.FrozenOnFault, PageTables.Pml4Physical);
            }

            task->State = TaskState.Killed;
            CurrentTask = null;
            DestroyTask(task);
            CpuNative.ReturnToKernelRunner((int)TaskRunOutcome.KilledOnFault, PageTables.Pml4Physical);
        }

        /// <summary>Native entry point invoked from boot_trap.S on every Ring-3 SYSCALL instruction.</summary>
        /// <param name="frame">Pointer to the saved <see cref="SyscallFrame"/> on the kernel syscall stack.</param>
        [UnmanagedCallersOnly(EntryPoint = "BasaltSyscallDispatch")]
        internal static void SyscallDispatch(SyscallFrame* frame)
        {
            frame->OutValue0 = 0;
            frame->OutValue1 = 0;

            TaskControlBlock* caller = CurrentTask;
            if (caller == null)
            {
                frame->ReturnStatus = (long)KernelStatus.InvalidHandle;
                return;
            }

            if (frame->UserRip != TrampolineReturnRip)
            {
                frame->ReturnStatus = (long)KernelStatus.InvalidSyscallOrigin;
                return;
            }

            if (frame->UserRip >= PageTables.UserVirtMax || frame->UserRsp >= PageTables.UserVirtMax)
            {
                frame->ReturnStatus = (long)KernelStatus.InvalidArgument;
                return;
            }

            switch (frame->CallId)
            {
                case 0:
                    frame->ReturnStatus = (long)VmoStore.Create(caller, frame->Arg0, frame->Arg1, out frame->OutValue0);
                    return;

                case 1:
                    frame->ReturnStatus = (long)VmoStore.Map(
                        caller,
                        frame->Arg0,
                        frame->Arg1,
                        frame->Arg2,
                        frame->Arg3,
                        frame->Arg4,
                        (MapProt)(uint)frame->Arg5,
                        out frame->OutValue0);
                    return;

                case 2:
                    frame->ReturnStatus = (long)VmoStore.Grant(
                        caller,
                        frame->Arg0,
                        (RightsMask)(byte)frame->Arg1,
                        out frame->OutValue0);
                    return;

                case 3:
                    frame->ReturnStatus = (long)VmoStore.Revoke(caller, frame->Arg0);
                    return;

                case 8:
                    caller->Context.Rip = frame->UserRip;
                    caller->Context.Rsp = frame->UserRsp;
                    caller->Context.Rflags = (frame->UserRflags & ~0x200UL) | 0x002UL;
                    caller->Context.Rdi = frame->Arg0;
                    caller->Context.Rsi = frame->Arg1;
                    caller->Context.Rbx = frame->Rbx;
                    caller->Context.Rbp = frame->Rbp;
                    caller->Context.R12 = frame->R12;
                    caller->Context.R13 = frame->R13;
                    caller->Context.R14 = frame->R14;
                    caller->Context.R15 = frame->R15;
                    caller->State = TaskState.Ready;
                    CurrentTask = null;
                    CpuNative.ReturnToKernelRunner((int)TaskRunOutcome.Yielded, PageTables.Pml4Physical);
                    return;

                default:
                    frame->ReturnStatus = (long)KernelStatus.InvalidArgument;
                    return;
            }
        }
    }
}
