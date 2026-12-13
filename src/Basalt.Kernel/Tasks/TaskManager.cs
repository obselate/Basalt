using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Memory;

namespace Basalt.Kernel.Tasks
{
    internal enum TaskState : uint
    {
        Free = 0,
        Ready = 1,
        Running = 2,
        Frozen = 3,
        Killed = 4
    }

    internal enum TaskRunOutcome : int
    {
        Yielded = 0,
        KilledOnFault = 1,
        FrozenOnFault = 2
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct TaskContext
    {
        internal ulong Rip;
        internal ulong Rsp;
        internal ulong Rflags;
        internal ulong Rdi;
        internal ulong Rsi;
        internal ulong Rbx;
        internal ulong Rbp;
        internal ulong R12;
        internal ulong R13;
        internal ulong R14;
        internal ulong R15;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct SyscallFrame
    {
        internal ulong CallId;
        internal ulong Arg0;
        internal ulong Arg1;
        internal ulong Arg2;
        internal ulong Arg3;
        internal ulong Arg4;
        internal ulong Arg5;
        internal ulong UserRip;
        internal ulong UserRflags;
        internal ulong UserRsp;
        internal ulong Rbx;
        internal ulong Rbp;
        internal ulong R12;
        internal ulong R13;
        internal ulong R14;
        internal ulong R15;
        internal long ReturnStatus;
        internal ulong OutValue0;
        internal ulong OutValue1;
        internal ulong Padding;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct TaskControlBlock
    {
        internal uint TaskId;
        internal TaskState State;
        internal TaskFlags Flags;
        internal uint Reserved;
        internal ulong Pml4Physical;
        internal ulong TrampolinePhys;
        internal ulong CodePhys;
        internal ulong StackPhys;
        internal ulong FrozenInspectorToken;
        internal TaskContext Context;
        internal TrapFrame FrozenTrapFrame;
        internal fixed byte HandleSlots[64 * 16];
    }

    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct TaskTableStorage
    {
        internal fixed byte Bytes[16 * 1536];
    }

    internal static unsafe class TaskManager
    {
        internal const int MaxTasks = 16;
        internal const int MaxHandlesPerTask = 64;

        internal const ulong UserCodeVirtAddr = 0x0000_0080_0000_0000UL;
        internal const ulong UserStackBaseVirt = 0x0000_7FFF_FFFE_0000UL;
        internal const ulong UserStackInitRsp = 0x0000_7FFF_FFFE_0FF8UL;
        internal const ulong TrampolineVirtAddr = 0x0000_7FFF_FFFF_0000UL;
        internal const ulong TrampolineReturnRip = 0x0000_7FFF_FFFF_0002UL;

        private const uint MsrStar = 0xC0000081u;
        private const uint MsrLstar = 0xC0000082u;
        private const uint MsrSfmask = 0xC0000084u;

        internal static TaskTableStorage Tasks;
        internal static Stack16KiB SyscallStack;
        internal static TaskControlBlock* CurrentTask;
        internal static FaultRecord LastFault;
        private static ulong _nextFrozenToken = 0xF000_0001UL;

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

        private static TaskControlBlock* GetTaskSlot(int index)
        {
            fixed (TaskTableStorage* storage = &Tasks)
            {
                return ((TaskControlBlock*)storage->Bytes) + index;
            }
        }

        internal static TaskControlBlock* GetTaskById(uint taskId)
        {
            if (taskId == 0 || taskId > MaxTasks)
            {
                return null;
            }
            TaskControlBlock* t = GetTaskSlot((int)(taskId - 1));
            return t->TaskId == taskId ? t : null;
        }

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

        internal static TaskRunOutcome RunTask(TaskControlBlock* task)
        {
            CurrentTask = task;
            task->State = TaskState.Running;
            int outcome = CpuNative.EnterRing3(&task->Context, task->Pml4Physical);
            CurrentTask = null;
            return (TaskRunOutcome)outcome;
        }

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
