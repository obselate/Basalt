using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sync;

namespace Basalt.Kernel.Tasks
{
    /// <summary>Dispatches the sealed Ring-3 15-call capability ABI with origin checks, lifecycle teardown, and stop/freeze gating.</summary>
    internal static unsafe class SyscallDispatcher
    {
        /// <summary>Validates <paramref name="caller"/> state before returning to Ring 3, unwinding immediately if stopped or frozen.</summary>
        /// <param name="caller">Active task control block.</param>
        /// <param name="thread">Active thread control block.</param>
        /// <param name="frame">Active syscall register frame.</param>
        private static void UnwindIfTaskStoppedOrFrozen(TaskControlBlock* caller, ThreadControlBlock* thread, SyscallFrame* frame)
        {
            if (caller->State == TaskState.Frozen)
            {
                ThreadManager.SaveThreadExtendedState(thread, frame->SavedXmm0To5);
                ThreadManager.PopulateSyscallResumeContext(thread, frame, (KernelStatus)(int)frame->ReturnStatus);
                thread->State = ThreadState.Frozen;
                CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.FrozenOnFault, PageTables.Pml4Physical);
            }
            else if (caller->State == TaskState.Stopping || caller->State == TaskState.Killed || caller->State == TaskState.Free)
            {
                thread->State = ThreadState.Exited;
                CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.KilledOnFault, PageTables.Pml4Physical);
            }
        }

        /// <summary>Implements generalized Call 3 (CapRevoke) for VMO revocation/close, channel/thread close, and task termination.</summary>
        /// <param name="caller">Task invoking CapRevoke.</param>
        /// <param name="handle">Packed 64-bit capability handle to revoke or close.</param>
        /// <param name="flags">0 for VMO derived revocation or handle close, or 1 to close and destroy a root VMO handle.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        private static KernelStatus DispatchCapRevoke(TaskControlBlock* caller, ulong handle, ulong flags)
        {
            if (flags > 1UL)
            {
                return KernelStatus.InvalidArgument;
            }

            TaskControlBlock* taskToStop = null;
            uint taskToStopGen = 0u;
            bool needWake = false;
            KernelStatus status;

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);

                if (!TaskManager.TryResolveAnyHandleLocked(caller, handle, out CapabilitySlot* slot))
                {
                    status = KernelStatus.InvalidHandle;
                }
                else
                {
                    uint slotIdx = HandleCodec.GetSlotIndex(handle);
                    switch (slot->Kind)
                    {
                        case ObjectKind.Vmo:
                            status = flags == 0UL
                                ? VmoStore.RevokeLocked(caller, handle)
                                : VmoStore.CloseVmoHandleLocked(caller, slot, slotIdx);
                            break;

                        case ObjectKind.Channel:
                        case ObjectKind.Thread:
                        case ObjectKind.IrqEvent:
                            TaskManager.InvalidateHandleSlotLocked(caller, slotIdx);
                            needWake = true;
                            status = KernelStatus.Ok;
                            break;

                        case ObjectKind.DeviceCap:
                            IommuDomainStore.OnDeviceCapClosedLocked(caller, slot->ObjectId, slot->TargetGeneration);
                            TaskManager.ClearSlotForLinearMoveLocked(caller, slotIdx);
                            needWake = true;
                            status = KernelStatus.Ok;
                            break;

                        case ObjectKind.Task:
                            if ((slot->Rights & RightsMask.Manage) == 0)
                            {
                                status = KernelStatus.AccessDenied;
                                break;
                            }
                            TaskControlBlock* targetTask = TaskManager.GetTaskById(slot->ObjectId);
                            uint expectedGen = slot->TargetGeneration;
                            TaskManager.ClearSlotForLinearMoveLocked(caller, slotIdx);
                            if (targetTask == null ||
                                targetTask->ObjectGeneration != expectedGen ||
                                targetTask->State == TaskState.Free)
                            {
                                status = KernelStatus.InvalidHandle;
                                break;
                            }
                            if (targetTask == caller)
                            {
                                status = KernelStatus.InvalidArgument;
                                break;
                            }
                            taskToStop = targetTask;
                            taskToStopGen = expectedGen;
                            status = KernelStatus.Ok;
                            break;

                        default:
                            status = KernelStatus.InvalidHandle;
                            break;
                    }
                }

                IrqSpinLock.Release(vlk, vTok);
                if (needWake)
                {
                    ChannelStore.WakeSatisfiedWaitersLocked(CpuNative.Rdtsc());
                }
                IrqSpinLock.Release(tlk, tTok);
            }

            if (taskToStop != null)
            {
                TaskManager.DestroyTask(taskToStop, taskToStopGen);
            }
            return status;
        }

        /// <summary>Implements generalized Call 10 (TaskCreate) creating an isolated Ring-3 SIP or Pico-process task.</summary>
        /// <param name="caller">Supervisor or parent task invoking TaskCreate.</param>
        /// <param name="flagsRaw">Bitmask of <see cref="TaskFlags"/>.</param>
        /// <param name="faultEndpointHandle">Optional IPC channel endpoint handle held by <paramref name="caller"/> to receive FaultRecords, or 0.</param>
        /// <param name="outTaskHandle">Receives the newly created Task capability handle on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        private static KernelStatus DispatchTaskCreate(
            TaskControlBlock* caller,
            ulong flagsRaw,
            ulong faultEndpointHandle,
            out ulong outTaskHandle)
        {
            outTaskHandle = 0;
            const ulong AllowedFlags = (ulong)(TaskFlags.FreezeOnFault | TaskFlags.PicoProcess);
            if ((flagsRaw & ~AllowedFlags) != 0UL)
            {
                return KernelStatus.InvalidArgument;
            }

            TaskControlBlock* createdToCleanup = null;
            KernelStatus status;

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);

                uint faultEpId = 0;
                if (faultEndpointHandle != 0UL)
                {
                    if (!TaskManager.TryResolveHandleLocked(caller, faultEndpointHandle, ObjectKind.Channel, out CapabilitySlot* epSlot))
                    {
                        IrqSpinLock.Release(tlk, tTok);
                        return KernelStatus.InvalidHandle;
                    }
                    if ((epSlot->Rights & RightsMask.Read) == 0)
                    {
                        IrqSpinLock.Release(tlk, tTok);
                        return KernelStatus.AccessDenied;
                    }
                    if (!ChannelStore.TryGetEndpointIdLocked(caller, faultEndpointHandle, out faultEpId))
                    {
                        IrqSpinLock.Release(tlk, tTok);
                        return KernelStatus.InvalidHandle;
                    }
                }

                TaskControlBlock* newTask = TaskManager.CreateTaskInternalLocked((TaskFlags)(uint)flagsRaw, 0, 0);
                if (newTask == null)
                {
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.OutOfMemory;
                }
                newTask->SupervisorFaultEndpointId = faultEpId;

                if (!TaskManager.TryInsertHandleWithTargetGenLocked(
                    caller,
                    ObjectKind.Task,
                    RightsMask.AllTask,
                    newTask->TaskId,
                    newTask->ObjectGeneration,
                    0,
                    incrementThreadRef: false,
                    out outTaskHandle,
                    out _))
                {
                    createdToCleanup = newTask;
                    status = KernelStatus.OutOfMemory;
                }
                else
                {
                    status = KernelStatus.Ok;
                }

                IrqSpinLock.Release(tlk, tTok);
            }

            if (createdToCleanup != null)
            {
                TaskManager.DestroyTask(createdToCleanup);
            }
            return status;
        }

        /// <summary>Native entry point invoked from boot_trap.S on every Ring-3 SYSCALL instruction.</summary>
        /// <param name="frame">Pointer to the saved <see cref="SyscallFrame"/> on this core's kernel syscall stack.</param>
        [UnmanagedCallersOnly(EntryPoint = "BasaltSyscallDispatch")]
        internal static void SyscallDispatch(SyscallFrame* frame)
        {
            frame->OutValue0 = 0;
            frame->OutValue1 = 0;

            CpuLocalData* cpu = CpuLocal.Current();
            ThreadControlBlock* thread = (ThreadControlBlock*)cpu->CurrentThread;
            TaskControlBlock* caller = (TaskControlBlock*)cpu->CurrentTask;
            if (thread == null || caller == null)
            {
                frame->ReturnStatus = (long)KernelStatus.InvalidHandle;
                return;
            }

            if (caller->State >= TaskState.Frozen)
            {
                UnwindIfTaskStoppedOrFrozen(caller, thread, frame);
                return;
            }

            if (frame->UserRip != TaskManager.TrampolineReturnRip)
            {
                if ((caller->Flags & TaskFlags.PicoProcess) != 0)
                {
                    fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
                    {
                        SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                        PicoTrap.TryReflectSyscallCached(
                            caller->Flags,
                            caller->Pml4Physical,
                            thread->PicoTrapHandlerRip,
                            thread->PicoTrapFrameVaddr,
                            frame,
                            ref thread->CachedPicoEpoch,
                            ref thread->CachedPicoFramePhys,
                            ref thread->CachedPicoStackPage);
                        IrqSpinLock.Release(vlk, vTok);
                    }
                    UnwindIfTaskStoppedOrFrozen(caller, thread, frame);
                    return;
                }
                frame->ReturnStatus = (long)KernelStatus.InvalidSyscallOrigin;
                return;
            }

            if (frame->UserRip >= PageTables.UserVirtMax ||
                frame->UserRsp < PageTables.UserVirtMin ||
                frame->UserRsp >= PageTables.UserVirtMax)
            {
                frame->ReturnStatus = (long)KernelStatus.InvalidArgument;
                return;
            }

            if (frame->CallId == 8UL)
            {
                if (frame->Arg0 == ThreadManager.ThreadExitMagic)
                {
                    CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.Exited, PageTables.Pml4Physical);
                    return;
                }
                ThreadManager.SaveThreadExtendedState(thread, frame->SavedXmm0To5);
                ThreadManager.PopulateSyscallResumeContext(thread, frame, KernelStatus.Ok);
                if (caller->State >= TaskState.Frozen)
                {
                    UnwindIfTaskStoppedOrFrozen(caller, thread, frame);
                    return;
                }
                thread->State = ThreadState.Ready;
                CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.Yielded, PageTables.Pml4Physical);
                return;
            }

            if (frame->CallId == 9UL)
            {
                if (frame->Arg2 > ChannelStore.MaxWaitHandles || frame->Arg3 > (ulong)WaitMode.WaitAll)
                {
                    frame->ReturnStatus = (long)KernelStatus.InvalidArgument;
                    UnwindIfTaskStoppedOrFrozen(caller, thread, frame);
                    return;
                }
                if (frame->Arg4 != 0UL)
                {
                    ThreadManager.SaveThreadExtendedState(thread, frame->SavedXmm0To5);
                    ThreadManager.PopulateSyscallResumeContext(thread, frame, KernelStatus.Ok);
                }
                ulong waitNowTsc = (frame->Arg4 == 0UL || frame->Arg4 == Sched.TicklessPolicy.NoDeadline) ? 0UL : CpuNative.Rdtsc();
                ChannelStore.BeginWait(
                    caller,
                    thread->ThreadId,
                    cpu->CpuId,
                    frame->Arg0,
                    frame->Arg1,
                    (uint)frame->Arg2,
                    (WaitMode)(uint)frame->Arg3,
                    frame->Arg4,
                    waitNowTsc,
                    out KernelStatus waitStatus,
                    out ulong signaledIndex,
                    out bool shouldBlock);
                if (shouldBlock)
                {
                    CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.Blocked, PageTables.Pml4Physical);
                    return;
                }
                frame->ReturnStatus = (long)waitStatus;
                frame->OutValue0 = signaledIndex;
                UnwindIfTaskStoppedOrFrozen(caller, thread, frame);
                return;
            }

            switch (frame->CallId)
            {
                case 0:
                    frame->ReturnStatus = (long)VmoStore.Create(caller, frame->Arg0, frame->Arg1, out frame->OutValue0);
                    break;

                case 1:
                    if ((frame->Arg5 & (ulong)(MapProt.Write | MapProt.Execute)) == (ulong)(MapProt.Write | MapProt.Execute))
                    {
                        frame->ReturnStatus = (long)KernelStatus.WxViolation;
                    }
                    else if ((frame->Arg5 & ~(ulong)(MapProt.Read | MapProt.Write | MapProt.Execute)) != 0UL)
                    {
                        frame->ReturnStatus = (long)KernelStatus.InvalidArgument;
                    }
                    else
                    {
                        frame->ReturnStatus = (long)VmoStore.Map(
                            caller,
                            frame->Arg0,
                            frame->Arg1,
                            frame->Arg2,
                            frame->Arg3,
                            frame->Arg4,
                            (MapProt)(uint)frame->Arg5,
                            out frame->OutValue0);
                    }
                    break;

                case 2:
                    if ((frame->Arg1 & ~0xFFUL) != 0UL)
                    {
                        frame->ReturnStatus = (long)KernelStatus.AccessDenied;
                    }
                    else
                    {
                        frame->ReturnStatus = (long)VmoStore.Grant(
                            caller,
                            frame->Arg0,
                            (RightsMask)(byte)frame->Arg1,
                            out frame->OutValue0);
                    }
                    break;

                case 3:
                    frame->ReturnStatus = (long)DispatchCapRevoke(caller, frame->Arg0, frame->Arg1);
                    break;

                case 4:
                    if (frame->Arg1 > 0xFFFF_FFFFUL)
                    {
                        frame->ReturnStatus = (long)KernelStatus.InvalidArgument;
                    }
                    else
                    {
                        frame->ReturnStatus = (long)ChannelStore.CreateChannel(
                            caller,
                            frame->Arg0,
                            (uint)frame->Arg1,
                            out frame->OutValue0,
                            out frame->OutValue1);
                    }
                    break;

                case 5:
                    frame->ReturnStatus = (long)ChannelStore.Signal(
                        caller,
                        frame->Arg0,
                        ChannelStore.HasActiveWaiters ? CpuNative.Rdtsc() : 0UL);
                    break;

                case 6:
                    frame->ReturnStatus = (long)ChannelStore.TransferHandle(
                        caller,
                        frame->Arg0,
                        frame->Arg1,
                        CpuNative.Rdtsc(),
                        out frame->OutValue0);
                    break;

                case 7:
                    frame->ReturnStatus = (long)ThreadManager.SpawnUserThread(
                        caller,
                        frame->Arg0,
                        frame->Arg1,
                        frame->Arg2,
                        frame->Arg3,
                        out frame->OutValue0);
                    break;

                case 10:
                    frame->ReturnStatus = (long)DispatchTaskCreate(
                        caller,
                        frame->Arg0,
                        frame->Arg1,
                        out frame->OutValue0);
                    break;

                case 11:
                    frame->ReturnStatus = (long)ThreadManager.RegisterPicoTrap(
                        caller,
                        thread,
                        frame->Arg0,
                        frame->Arg1,
                        frame->Arg2,
                        frame->Arg3,
                        frame->Arg4,
                        frame->Arg5);
                    break;

                case 12:
                    if (!IommuDomainStore.IsHardwareActive)
                    {
                        frame->ReturnStatus = (long)KernelStatus.IommuRequired;
                    }
                    else if (frame->Arg3 > (ulong)DmaRights.ReadWrite)
                    {
                        frame->ReturnStatus = (long)KernelStatus.InvalidArgument;
                    }
                    else
                    {
                        frame->ReturnStatus = (long)IommuDomainStore.BindVmo(
                            caller,
                            frame->Arg0,
                            frame->Arg1,
                            frame->Arg2,
                            (DmaRights)(uint)frame->Arg3);
                    }
                    break;

                case 13:
                    if (!IommuDomainStore.IsHardwareActive)
                    {
                        frame->ReturnStatus = (long)KernelStatus.IommuRequired;
                    }
                    else if (frame->Arg1 >= 6UL)
                    {
                        frame->ReturnStatus = (long)KernelStatus.InvalidArgument;
                    }
                    else
                    {
                        frame->ReturnStatus = (long)IommuDomainStore.MapMmioBar(
                            caller,
                            frame->Arg0,
                            (uint)frame->Arg1,
                            frame->Arg2,
                            out frame->OutValue0);
                    }
                    break;

                case 14:
                    if (!IommuDomainStore.IsHardwareActive)
                    {
                        frame->ReturnStatus = (long)KernelStatus.IommuRequired;
                    }
                    else if (frame->Arg1 > 0xFFFF_FFFFUL)
                    {
                        frame->ReturnStatus = (long)KernelStatus.InvalidArgument;
                    }
                    else
                    {
                        frame->ReturnStatus = (long)IommuDomainStore.BindIrqEvent(
                            caller,
                            frame->Arg0,
                            (uint)frame->Arg1,
                            out frame->OutValue0);
                    }
                    break;

                default:
                    frame->ReturnStatus = (long)KernelStatus.InvalidArgument;
                    break;
            }

            UnwindIfTaskStoppedOrFrozen(caller, thread, frame);
        }
    }
}
