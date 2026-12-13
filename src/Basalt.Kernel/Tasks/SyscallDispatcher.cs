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
                if (frame->ReturnStatus == (long)KernelStatus.HardwareError)
                {
                    TaskManager.RecordStoppingCallerHardwareError(caller);
                }
                thread->State = ThreadState.Exited;
                CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.KilledOnFault, PageTables.Pml4Physical);
            }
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
                frame->OutValue0 = (long)waitStatus < 0L ? 0UL : signaledIndex;
                UnwindIfTaskStoppedOrFrozen(caller, thread, frame);
                return;
            }

            switch (frame->CallId)
            {
                case 0:
                    frame->ReturnStatus = (long)VmoStore.Create(caller, frame->Arg0, frame->Arg1, out frame->OutValue0);
                    break;

                case 1:
                    frame->ReturnStatus = (long)SyscallContractCore.DispatchVmoMap(
                        caller,
                        frame->Arg0,
                        frame->Arg1,
                        frame->Arg2,
                        frame->Arg3,
                        frame->Arg4,
                        frame->Arg5,
                        out frame->OutValue0);
                    break;

                case 2:
                    frame->ReturnStatus = (long)SyscallContractCore.DispatchCapGrant(
                        caller,
                        frame->Arg0,
                        frame->Arg1,
                        out frame->OutValue0);
                    break;

                case 3:
                    frame->ReturnStatus = (long)SyscallContractCore.DispatchCapRevoke(caller, frame->Arg0, frame->Arg1, CpuNative.Rdtsc());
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
                    frame->ReturnStatus = (long)SyscallContractCore.DispatchTaskCreate(
                        caller,
                        frame->Arg0,
                        frame->Arg1,
                        frame->Arg2,
                        frame->Arg3,
                        out frame->OutValue0,
                        out frame->OutValue1);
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
                    frame->ReturnStatus = (long)SyscallContractCore.DispatchIommuBindVmo(
                        caller,
                        frame->Arg0,
                        frame->Arg1,
                        frame->Arg2,
                        frame->Arg3);
                    break;

                case 13:
                    frame->ReturnStatus = (long)SyscallContractCore.DispatchMmioMapBar(
                        caller,
                        frame->Arg0,
                        frame->Arg1,
                        frame->Arg2,
                        out frame->OutValue0);
                    break;

                case 14:
                    frame->ReturnStatus = (long)SyscallContractCore.DispatchIrqBindEvent(
                        caller,
                        frame->Arg0,
                        frame->Arg1,
                        out frame->OutValue0);
                    break;

                default:
                    frame->ReturnStatus = (long)KernelStatus.InvalidArgument;
                    break;
            }

            if (frame->ReturnStatus < 0L)
            {
                frame->OutValue0 = 0;
                frame->OutValue1 = 0;
            }

            UnwindIfTaskStoppedOrFrozen(caller, thread, frame);
        }
    }
}
