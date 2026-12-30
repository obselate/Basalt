using System.Runtime;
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
    /// <summary>Dispatches the sealed Ring-3 15-call capability ABI with origin checks, lifecycle teardown, and stop/freeze gating.</summary>
    internal static unsafe class SyscallDispatcher
    {
        /// <summary>Validates <paramref name="caller"/> state and deferred Ring-0 preemption before returning to Ring 3, unwinding immediately if stopped, frozen, or preempted.</summary>
        /// <param name="caller">Active task control block.</param>
        /// <param name="thread">Active thread control block.</param>
        /// <param name="frame">Active syscall register frame.</param>
        /// <param name="allowResched">True to honor deferred timer or reschedule preemption before returning to Ring 3.</param>
        private static void UnwindIfTaskStoppedOrFrozen(
            TaskControlBlock* caller,
            ThreadControlBlock* thread,
            SyscallFrame* frame,
            bool allowResched = true)
        {
            if (caller->State == TaskState.Frozen)
            {
                ThreadManager.SaveThreadExtendedState(thread, frame->SavedXmm0To5);
                ThreadManager.PopulateSyscallResumeContext(thread, frame, (KernelStatus)(int)frame->ReturnStatus);
                thread->State = ThreadState.Frozen;
                CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.FrozenOnFault, ArchHal.GetKernelSchedulerCr3());
            }
            else if (caller->State == TaskState.Stopping || caller->State == TaskState.Killed || caller->State == TaskState.Free)
            {
                if (frame->ReturnStatus == (long)KernelStatus.HardwareError)
                {
                    TaskManager.RecordStoppingCallerHardwareError(caller);
                }
                thread->State = ThreadState.Exited;
                CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.KilledOnFault, ArchHal.GetKernelSchedulerCr3());
            }
            else if (allowResched && CpuLocal.IsInitialized)
            {
                CpuLocalData* cpu = CpuLocal.Current();
                if (cpu->ReschedPending != 0)
                {
                    cpu->ReschedPending = 0;
                    TicklessPolicy.ClearDirectHandoffHint(cpu->CpuId);
                    ThreadManager.SaveThreadExtendedState(thread, frame->SavedXmm0To5);
                    ThreadManager.PopulateSyscallResumeContext(thread, frame, (KernelStatus)(int)frame->ReturnStatus);
                    thread->State = ThreadState.Ready;
                    CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.Preempted, ArchHal.GetKernelSchedulerCr3());
                }
            }
        }

        /// <summary>Zero-XMM native fast-path entry point invoked by boot_trap.S before saving caller XMM0..XMM5 lanes.</summary>
        /// <param name="frame">Pointer to the saved GPR <see cref="SyscallFrame"/> on this core's kernel syscall stack.</param>
        /// <param name="cpu">Pointer to this core's <see cref="CpuLocalData"/> loaded directly from gs:[0x00].</param>
        /// <returns>1 when the syscall completed cleanly and boot_trap.S may SYSRETQ immediately without touching XMM0..XMM5, or 0 to fall back to <see cref="SyscallDispatch"/>.</returns>
        [SkipLocalsInit]
        [RuntimeExport("BasaltSyscallFastDispatch")]
        internal static int SyscallFastDispatch(SyscallFrame* frame, CpuLocalData* cpu)
        {
            if (cpu == null)
            {
                return 0;
            }
            ThreadControlBlock* thread = (ThreadControlBlock*)cpu->CurrentThread;
            TaskControlBlock* caller = (TaskControlBlock*)cpu->CurrentTask;
            if (thread == null || caller == null || caller->State >= TaskState.Frozen || cpu->ReschedPending != 0)
            {
                return 0;
            }

            if (frame->UserRip != TaskManager.TrampolineReturnRip)
            {
                if ((caller->Flags & TaskFlags.PicoProcess) == 0 ||
                    thread->PicoTrapHandlerRip == 0UL ||
                    thread->PicoTrapFrameVaddr == 0UL ||
                    thread->CachedPicoEpoch == 0UL)
                {
                    return 0;
                }

                KernelPlatform.AtomicFetchAddU32(&caller->InFlightPicoReflect, 1u);
                TaskState curState = (TaskState)KernelPlatform.AtomicLoadAcquireU32((uint*)&caller->State);
                ulong curEpoch = KernelPlatform.AtomicLoadAcquireU64(&caller->Pml4MutationEpoch);
                bool reflected = curState < TaskState.Frozen &&
                                 curEpoch == thread->CachedPicoEpoch &&
                                 PicoTrap.TryReflectSyscallFast(
                                     caller->Flags,
                                     caller->Pml4Physical,
                                     curEpoch,
                                     thread->PicoTrapHandlerRip,
                                     thread->PicoTrapFrameVaddr,
                                     frame,
                                     thread->CachedPicoEpoch,
                                     thread->CachedPicoFramePhys,
                                     thread->CachedPicoStackPage);
                KernelPlatform.AtomicFetchAddU32(&caller->InFlightPicoReflect, 0xFFFF_FFFFu);
                return reflected ? 1 : 0;
            }

            if (frame->UserRip >= PageTables.UserVirtMax ||
                frame->UserRsp < PageTables.UserVirtMin ||
                frame->UserRsp >= PageTables.UserVirtMax)
            {
                return 0;
            }

            switch (frame->CallId)
            {
                case 0UL:
                {
                    if (frame->Arg1 != 0UL || frame->Arg0 == 0UL || frame->Arg0 > PageTables.Page4K)
                    {
                        return 0;
                    }
                    TicketSpinLock* tlk = (TicketSpinLock*)Unsafe.AsPointer(ref TaskManager.TaskLock);
                    TicketSpinLock* vlk = (TicketSpinLock*)Unsafe.AsPointer(ref VmoStore.VmoLock);
                    byte prevTaskRank = IrqSpinLock.AcquireWithIrqsDisabled(tlk, LockRank.TaskTable, ref cpu->HeldLockRankMask);
                    byte prevVmoRank = IrqSpinLock.AcquireWithIrqsDisabled(vlk, LockRank.VmoTable, ref cpu->HeldLockRankMask);
                    ulong newVmo = 0UL;
                    bool ok = caller->State < TaskState.Frozen &&
                              VmoStore.TryCreateSinglePageFromMagazineFastLocked(caller, cpu->CpuId, out newVmo);
                    ulong createdHandle = ok ? newVmo : 0UL;
                    IrqSpinLock.ReleaseWithIrqsDisabled(vlk, prevVmoRank, ref cpu->HeldLockRankMask);
                    IrqSpinLock.ReleaseWithIrqsDisabled(tlk, prevTaskRank, ref cpu->HeldLockRankMask);
                    if (!ok)
                    {
                        return 0;
                    }
                    frame->ReturnStatus = 0L;
                    frame->OutValue0 = createdHandle;
                    frame->OutValue1 = 0;
                    return 1;
                }

                case 2UL:
                {
                    if ((frame->Arg1 & ~0xFFUL) != 0UL || HandleCodec.GetKind(frame->Arg0) != ObjectKind.Vmo)
                    {
                        return 0;
                    }
                    TicketSpinLock* tlk = (TicketSpinLock*)Unsafe.AsPointer(ref TaskManager.TaskLock);
                    TicketSpinLock* vlk = (TicketSpinLock*)Unsafe.AsPointer(ref VmoStore.VmoLock);
                    byte prevTaskRank = IrqSpinLock.AcquireWithIrqsDisabled(tlk, LockRank.TaskTable, ref cpu->HeldLockRankMask);
                    byte prevVmoRank = IrqSpinLock.AcquireWithIrqsDisabled(vlk, LockRank.VmoTable, ref cpu->HeldLockRankMask);
                    if (caller->State >= TaskState.Frozen)
                    {
                        IrqSpinLock.ReleaseWithIrqsDisabled(vlk, prevVmoRank, ref cpu->HeldLockRankMask);
                        IrqSpinLock.ReleaseWithIrqsDisabled(tlk, prevTaskRank, ref cpu->HeldLockRankMask);
                        return 0;
                    }
                    KernelStatus st = VmoStore.GrantLocked(caller, frame->Arg0, (RightsMask)(byte)frame->Arg1, out ulong derivedHandle);
                    IrqSpinLock.ReleaseWithIrqsDisabled(vlk, prevVmoRank, ref cpu->HeldLockRankMask);
                    IrqSpinLock.ReleaseWithIrqsDisabled(tlk, prevTaskRank, ref cpu->HeldLockRankMask);
                    frame->ReturnStatus = (long)st;
                    frame->OutValue0 = st == KernelStatus.Ok ? derivedHandle : 0UL;
                    frame->OutValue1 = 0;
                    return 1;
                }

                case 3UL:
                {
                    if (frame->Arg1 != 1UL || HandleCodec.GetKind(frame->Arg0) != ObjectKind.Vmo)
                    {
                        return 0;
                    }
                    TicketSpinLock* tlk = (TicketSpinLock*)Unsafe.AsPointer(ref TaskManager.TaskLock);
                    TicketSpinLock* vlk = (TicketSpinLock*)Unsafe.AsPointer(ref VmoStore.VmoLock);
                    byte prevTaskRank = IrqSpinLock.AcquireWithIrqsDisabled(tlk, LockRank.TaskTable, ref cpu->HeldLockRankMask);
                    byte prevVmoRank = IrqSpinLock.AcquireWithIrqsDisabled(vlk, LockRank.VmoTable, ref cpu->HeldLockRankMask);
                    ulong deferredFramePhys = 0UL;
                    bool ok = caller->State < TaskState.Frozen &&
                              VmoStore.TryFastCloseSimpleVmoLocked(caller, frame->Arg0, out deferredFramePhys);
                    IrqSpinLock.ReleaseWithIrqsDisabled(vlk, prevVmoRank, ref cpu->HeldLockRankMask);
                    IrqSpinLock.ReleaseWithIrqsDisabled(tlk, prevTaskRank, ref cpu->HeldLockRankMask);
                    if (!ok)
                    {
                        return 0;
                    }
                    if (deferredFramePhys != 0UL)
                    {
                        KernelPlatform.PollIpiWhileSpinningIrqsDisabled();
                        PhysicalAllocator.FreeFrame4K(deferredFramePhys, alreadyDeferred: true);
                        PhysicalAllocator.EndDeferredFree();
                        KernelPlatform.PollIpiWhileSpinningIrqsDisabled();
                    }
                    frame->ReturnStatus = 0L;
                    frame->OutValue0 = 0;
                    frame->OutValue1 = 0;
                    return 1;
                }

                case 4UL:
                {
                    if (frame->Arg1 > 0xFFFF_FFFFUL)
                    {
                        return 0;
                    }
                    TicketSpinLock* tlk = (TicketSpinLock*)Unsafe.AsPointer(ref TaskManager.TaskLock);
                    TicketSpinLock* vlk = (TicketSpinLock*)Unsafe.AsPointer(ref VmoStore.VmoLock);
                    byte prevTaskRank = IrqSpinLock.AcquireWithIrqsDisabled(tlk, LockRank.TaskTable, ref cpu->HeldLockRankMask);
                    byte prevVmoRank = IrqSpinLock.AcquireWithIrqsDisabled(vlk, LockRank.VmoTable, ref cpu->HeldLockRankMask);
                    if (caller->State >= TaskState.Frozen)
                    {
                        IrqSpinLock.ReleaseWithIrqsDisabled(vlk, prevVmoRank, ref cpu->HeldLockRankMask);
                        IrqSpinLock.ReleaseWithIrqsDisabled(tlk, prevTaskRank, ref cpu->HeldLockRankMask);
                        return 0;
                    }
                    KernelStatus st = ChannelStore.CreateChannelLocked(caller, frame->Arg0, (uint)frame->Arg1, out ulong epA, out ulong epB);
                    IrqSpinLock.ReleaseWithIrqsDisabled(vlk, prevVmoRank, ref cpu->HeldLockRankMask);
                    IrqSpinLock.ReleaseWithIrqsDisabled(tlk, prevTaskRank, ref cpu->HeldLockRankMask);
                    frame->ReturnStatus = (long)st;
                    frame->OutValue0 = st == KernelStatus.Ok ? epA : 0UL;
                    frame->OutValue1 = st == KernelStatus.Ok ? epB : 0UL;
                    return 1;
                }

                case 5UL:
                {
                    TicketSpinLock* tlk = (TicketSpinLock*)Unsafe.AsPointer(ref TaskManager.TaskLock);
                    byte prevRank = IrqSpinLock.AcquireWithIrqsDisabled(tlk, LockRank.TaskTable, ref cpu->HeldLockRankMask);
                    if (caller->State >= TaskState.Frozen)
                    {
                        IrqSpinLock.ReleaseWithIrqsDisabled(tlk, prevRank, ref cpu->HeldLockRankMask);
                        return 0;
                    }
                    bool handled = ChannelStore.TryFastRingSignalLocked(caller, frame->Arg0, out KernelStatus st);
                    IrqSpinLock.ReleaseWithIrqsDisabled(tlk, prevRank, ref cpu->HeldLockRankMask);
                    if (!handled)
                    {
                        return 0;
                    }
                    frame->ReturnStatus = (long)st;
                    frame->OutValue0 = 0;
                    frame->OutValue1 = 0;
                    return 1;
                }

                case 6UL:
                {
                    if (!ShardedLockTable.TryEnterTransferReadGuardNonBlocking())
                    {
                        return 0;
                    }
                    TicketSpinLock* tlk = (TicketSpinLock*)Unsafe.AsPointer(ref TaskManager.TaskLock);
                    byte prevRank = IrqSpinLock.AcquireWithIrqsDisabled(tlk, LockRank.TaskTable, ref cpu->HeldLockRankMask);
                    if (caller->State >= TaskState.Frozen)
                    {
                        IrqSpinLock.ReleaseWithIrqsDisabled(tlk, prevRank, ref cpu->HeldLockRankMask);
                        ShardedLockTable.ExitTransferReadGuard();
                        return 0;
                    }
                    KernelStatus st;
                    ulong outVal;
                    if (frame->Arg1 == 0UL)
                    {
                        st = ChannelStore.ReceiveTransferredHandleLocked(caller, frame->Arg0, out outVal);
                    }
                    else if (!ChannelStore.TryFastSendLinearHandleMoveLocked(caller, frame->Arg0, frame->Arg1, out st, out outVal))
                    {
                        IrqSpinLock.ReleaseWithIrqsDisabled(tlk, prevRank, ref cpu->HeldLockRankMask);
                        ShardedLockTable.ExitTransferReadGuard();
                        return 0;
                    }
                    IrqSpinLock.ReleaseWithIrqsDisabled(tlk, prevRank, ref cpu->HeldLockRankMask);
                    ShardedLockTable.ExitTransferReadGuard();
                    frame->ReturnStatus = (long)st;
                    frame->OutValue0 = st == KernelStatus.Ok ? outVal : 0UL;
                    frame->OutValue1 = 0;
                    return 1;
                }

                case 8UL:
                {
                    if (frame->Arg0 == ThreadManager.ThreadExitMagic ||
                        (cpu->CpuId == 0u && RootBootHandoff.HasPendingSystemCommand()) ||
                        ChannelStore.HasTimedWaitersOnCpu(cpu->CpuId))
                    {
                        return 0;
                    }
                    if (Scheduler.HasAnyQueuedRunnableThreads())
                    {
                        return 0;
                    }
                    frame->ReturnStatus = 0L;
                    frame->OutValue0 = 0;
                    frame->OutValue1 = 0;
                    return caller->State < TaskState.Frozen ? 1 : 0;
                }

                case 9UL:
                {
                    if (frame->Arg3 == (ulong)WaitMode.FutexWake)
                    {
                        if (!FutexStore.TryFastFutexWake(caller, frame->Arg0, frame->Arg1, frame->Arg2, frame->Arg4, frame->Arg5, out KernelStatus fSt))
                        {
                            return 0;
                        }
                        frame->ReturnStatus = (long)fSt;
                        frame->OutValue0 = 0;
                        frame->OutValue1 = 0;
                        return 1;
                    }
                    if (frame->Arg0 != 0UL ||
                        frame->Arg2 != 1UL ||
                        frame->Arg3 != 0UL ||
                        frame->Arg4 != 0UL)
                    {
                        return 0;
                    }
                    if (frame->Arg1 == 0UL)
                    {
                        frame->ReturnStatus = (long)KernelStatus.InvalidHandle;
                        frame->OutValue0 = 0;
                        frame->OutValue1 = 0;
                        return 1;
                    }
                    if (HandleCodec.GetKind(frame->Arg1) != ObjectKind.Channel)
                    {
                        return 0;
                    }
                    TicketSpinLock* tlk = (TicketSpinLock*)Unsafe.AsPointer(ref TaskManager.TaskLock);
                    byte prevRank = IrqSpinLock.AcquireWithIrqsDisabled(tlk, LockRank.TaskTable, ref cpu->HeldLockRankMask);
                    if (caller->State >= TaskState.Frozen)
                    {
                        IrqSpinLock.ReleaseWithIrqsDisabled(tlk, prevRank, ref cpu->HeldLockRankMask);
                        return 0;
                    }
                    KernelStatus st = ChannelStore.PollSingleChannelLocked(caller, frame->Arg1);
                    IrqSpinLock.ReleaseWithIrqsDisabled(tlk, prevRank, ref cpu->HeldLockRankMask);
                    frame->ReturnStatus = (long)st;
                    frame->OutValue0 = 0;
                    frame->OutValue1 = 0;
                    return 1;
                }

                case 11UL:
                {
                    if (frame->Arg2 != 0UL ||
                        frame->Arg3 != 0UL ||
                        frame->Arg4 != 0UL ||
                        frame->Arg5 != 0UL ||
                        (caller->Flags & TaskFlags.PicoProcess) == 0 ||
                        thread->PicoTrapHandlerRip != frame->Arg0 ||
                        thread->PicoTrapFrameVaddr != frame->Arg1 ||
                        thread->CachedPicoEpoch == 0UL)
                    {
                        return 0;
                    }
                    TicketSpinLock* vlk = (TicketSpinLock*)Unsafe.AsPointer(ref VmoStore.VmoLock);
                    byte prevRank = IrqSpinLock.AcquireWithIrqsDisabled(vlk, LockRank.VmoTable, ref cpu->HeldLockRankMask);
                    bool epochMatched = TaskManager.IsTaskAliveLocked(caller) &&
                                        thread->OwnerTaskId == caller->TaskId &&
                                        thread->CachedPicoEpoch == caller->Pml4MutationEpoch;
                    IrqSpinLock.ReleaseWithIrqsDisabled(vlk, prevRank, ref cpu->HeldLockRankMask);
                    if (!epochMatched)
                    {
                        return 0;
                    }
                    frame->ReturnStatus = 0L;
                    frame->OutValue0 = 0;
                    frame->OutValue1 = 0;
                    return 1;
                }

                case 12UL:
                {
                    if (frame->Arg3 != 0UL ||
                        !IommuDomainStore.IsHardwareActive ||
                        frame->Arg2 < PageTables.Page4K ||
                        (frame->Arg2 & (PageTables.Page4K - 1UL)) != 0UL ||
                        frame->Arg2 >= IommuDomainStore.MaxIovaAddress)
                    {
                        return 0;
                    }
                    TicketSpinLock* tlk = (TicketSpinLock*)Unsafe.AsPointer(ref TaskManager.TaskLock);
                    TicketSpinLock* vlk = (TicketSpinLock*)Unsafe.AsPointer(ref VmoStore.VmoLock);
                    byte prevTaskRank = IrqSpinLock.AcquireWithIrqsDisabled(tlk, LockRank.TaskTable, ref cpu->HeldLockRankMask);
                    byte prevVmoRank = IrqSpinLock.AcquireWithIrqsDisabled(vlk, LockRank.VmoTable, ref cpu->HeldLockRankMask);
                    if (caller->State >= TaskState.Frozen)
                    {
                        IrqSpinLock.ReleaseWithIrqsDisabled(vlk, prevVmoRank, ref cpu->HeldLockRankMask);
                        IrqSpinLock.ReleaseWithIrqsDisabled(tlk, prevTaskRank, ref cpu->HeldLockRankMask);
                        return 0;
                    }
                    bool needsFlush = IommuDomainStore.TryBeginUnbindLocked(
                        caller,
                        frame->Arg0,
                        frame->Arg1,
                        frame->Arg2,
                        allowLeafReclaim: false,
                        out PendingIotlbOp pendingOp,
                        out KernelStatus st);
                    IrqSpinLock.ReleaseWithIrqsDisabled(vlk, prevVmoRank, ref cpu->HeldLockRankMask);
                    IrqSpinLock.ReleaseWithIrqsDisabled(tlk, prevTaskRank, ref cpu->HeldLockRankMask);
                    if (!needsFlush)
                    {
                        if (st == KernelStatus.Ok)
                        {
                            return 0;
                        }
                        frame->ReturnStatus = (long)st;
                        frame->OutValue0 = 0;
                        frame->OutValue1 = 0;
                        return 1;
                    }
                    bool synced = IommuDomainStore.ExecutePendingIotlbOp(in pendingOp);
                    prevTaskRank = IrqSpinLock.AcquireWithIrqsDisabled(tlk, LockRank.TaskTable, ref cpu->HeldLockRankMask);
                    prevVmoRank = IrqSpinLock.AcquireWithIrqsDisabled(vlk, LockRank.VmoTable, ref cpu->HeldLockRankMask);
                    st = IommuDomainStore.CompleteUnbindLocked(in pendingOp, synced);
                    IrqSpinLock.ReleaseWithIrqsDisabled(vlk, prevVmoRank, ref cpu->HeldLockRankMask);
                    IrqSpinLock.ReleaseWithIrqsDisabled(tlk, prevTaskRank, ref cpu->HeldLockRankMask);
                    frame->ReturnStatus = (long)st;
                    frame->OutValue0 = 0;
                    frame->OutValue1 = 0;
                    return 1;
                }

                default:
                    return 0;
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
                            caller->Pml4MutationEpoch,
                            thread->PicoTrapHandlerRip,
                            thread->PicoTrapFrameVaddr,
                            frame,
                            ref thread->CachedPicoEpoch,
                            ref thread->CachedPicoFramePhys,
                            ref thread->CachedPicoStackPage);
                        IrqSpinLock.Release(vlk, vTok);
                    }
                    UnwindIfTaskStoppedOrFrozen(caller, thread, frame, allowResched: false);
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
                    TicklessPolicy.ClearDirectHandoffHint(cpu->CpuId);
                    CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.Exited, ArchHal.GetKernelSchedulerCr3());
                    return;
                }
                TicklessPolicy.ClearDirectHandoffHint(cpu->CpuId);
                ThreadManager.SaveThreadExtendedState(thread, frame->SavedXmm0To5);
                ThreadManager.PopulateSyscallResumeContext(thread, frame, KernelStatus.Ok);
                if (caller->State >= TaskState.Frozen)
                {
                    UnwindIfTaskStoppedOrFrozen(caller, thread, frame, allowResched: false);
                    return;
                }
                thread->State = ThreadState.Ready;
                CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.Yielded, ArchHal.GetKernelSchedulerCr3());
                return;
            }

            if (frame->CallId == 9UL)
            {
                if (frame->Arg3 == (ulong)WaitMode.FutexWake)
                {
                    frame->ReturnStatus = (long)FutexStore.Wake(
                        caller,
                        frame->Arg0,
                        frame->Arg1,
                        frame->Arg2,
                        frame->Arg4,
                        frame->Arg5,
                        ChannelStore.HasActiveWaiters ? CpuNative.Rdtsc() : 0UL,
                        out ulong wokenCount,
                        out uint handoffTid,
                        out uint handoffGen);
                    frame->OutValue0 = frame->ReturnStatus == 0L ? wokenCount : 0UL;
                    if (frame->ReturnStatus == 0L && handoffTid != 0u && handoffTid != thread->ThreadId)
                    {
                        TicklessPolicy.SetDirectHandoffHint(cpu->CpuId, thread->ThreadId, handoffTid, handoffGen);
                    }
                    else
                    {
                        TicklessPolicy.ClearDirectHandoffHint(cpu->CpuId);
                    }
                    UnwindIfTaskStoppedOrFrozen(caller, thread, frame);
                    return;
                }
                if (frame->Arg3 == (ulong)WaitMode.FutexWait)
                {
                    if (frame->Arg4 != 0UL)
                    {
                        ThreadManager.SaveThreadExtendedState(thread, frame->SavedXmm0To5);
                        ThreadManager.PopulateSyscallResumeContext(thread, frame, KernelStatus.Ok);
                    }
                    ulong futexNowTsc = (frame->Arg4 == 0UL || frame->Arg4 == Sched.TicklessPolicy.NoDeadline) ? 0UL : CpuNative.Rdtsc();
                    FutexStore.BeginWait(
                        caller,
                        thread->ThreadId,
                        cpu->CpuId,
                        frame->Arg0,
                        frame->Arg1,
                        frame->Arg2,
                        frame->Arg4,
                        frame->Arg5,
                        futexNowTsc,
                        out KernelStatus futexStatus,
                        out bool futexBlock);
                    if (futexBlock)
                    {
                        RootBootHandoff.NotifyBspIfSystemCommandPending(caller);
                        CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.Blocked, ArchHal.GetKernelSchedulerCr3());
                        return;
                    }
                    TicklessPolicy.ClearDirectHandoffHint(cpu->CpuId);
                    frame->ReturnStatus = (long)futexStatus;
                    frame->OutValue0 = 0UL;
                    UnwindIfTaskStoppedOrFrozen(caller, thread, frame);
                    return;
                }
                if (frame->Arg3 == (ulong)WaitMode.PortBind || frame->Arg3 == (ulong)WaitMode.PortUnbind)
                {
                    frame->ReturnStatus = (long)EventPortStore.DispatchPortControl(
                        caller,
                        frame->Arg0,
                        frame->Arg1,
                        frame->Arg2,
                        (WaitMode)(uint)frame->Arg3,
                        frame->Arg4,
                        frame->Arg5,
                        ChannelStore.HasActiveWaiters ? CpuNative.Rdtsc() : 0UL);
                    frame->OutValue0 = 0UL;
                    UnwindIfTaskStoppedOrFrozen(caller, thread, frame);
                    return;
                }
                if (frame->Arg2 > ChannelStore.MaxWaitHandles || frame->Arg3 > (ulong)WaitMode.WaitAll)
                {
                    frame->ReturnStatus = (long)KernelStatus.InvalidArgument;
                    UnwindIfTaskStoppedOrFrozen(caller, thread, frame);
                    return;
                }
                if (frame->Arg4 != 0UL &&
                    ChannelStore.TrySatisfySingleWaitImmediate(
                        caller,
                        frame->Arg0,
                        frame->Arg1,
                        (uint)frame->Arg2,
                        (WaitMode)(uint)frame->Arg3,
                        out KernelStatus fastWaitStatus))
                {
                    TicklessPolicy.ClearDirectHandoffHint(cpu->CpuId);
                    frame->ReturnStatus = (long)fastWaitStatus;
                    frame->OutValue0 = 0UL;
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
                    RootBootHandoff.NotifyBspIfSystemCommandPending(caller);
                    CpuNative.ReturnToCpuScheduler((int)ThreadRunOutcome.Blocked, ArchHal.GetKernelSchedulerCr3());
                    return;
                }
                TicklessPolicy.ClearDirectHandoffHint(cpu->CpuId);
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
                    frame->ReturnStatus = (long)SyscallContractCore.DispatchCapRevoke(
                        caller,
                        frame->Arg0,
                        frame->Arg1,
                        ChannelStore.HasActiveWaiters ? CpuNative.Rdtsc() : 0UL);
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
                        ChannelStore.HasActiveWaiters ? CpuNative.Rdtsc() : 0UL,
                        out uint handoffTid,
                        out uint handoffGen);
                    if (frame->ReturnStatus == 0L && handoffTid != 0u && handoffTid != thread->ThreadId)
                    {
                        TicklessPolicy.SetDirectHandoffHint(cpu->CpuId, thread->ThreadId, handoffTid, handoffGen);
                    }
                    else
                    {
                        TicklessPolicy.ClearDirectHandoffHint(cpu->CpuId);
                    }
                    break;

                case 6:
                    frame->ReturnStatus = (long)ChannelStore.TransferHandle(
                        caller,
                        frame->Arg0,
                        frame->Arg1,
                        (frame->Arg1 != 0UL && ChannelStore.HasActiveWaiters) ? CpuNative.Rdtsc() : 0UL,
                        out frame->OutValue0);
                    break;

                case 7:
                    if (frame->Arg4 != 0UL || frame->Arg5 != 0UL)
                    {
                        TicklessPolicy.ClearDirectHandoffHint(cpu->CpuId);
                        frame->ReturnStatus = (long)KernelStatus.InvalidArgument;
                        break;
                    }
                    frame->ReturnStatus = (long)ThreadManager.SpawnUserThread(
                        caller,
                        frame->Arg0,
                        frame->Arg1,
                        frame->Arg2,
                        frame->Arg3,
                        out frame->OutValue0,
                        out uint spawnedTid,
                        out uint spawnedGen);
                    if (frame->ReturnStatus == 0L && spawnedTid != 0u && spawnedTid != thread->ThreadId)
                    {
                        TicklessPolicy.SetDirectHandoffHint(cpu->CpuId, thread->ThreadId, spawnedTid, spawnedGen);
                    }
                    else
                    {
                        TicklessPolicy.ClearDirectHandoffHint(cpu->CpuId);
                    }
                    break;

                case 10:
                    frame->ReturnStatus = (long)SyscallContractCore.DispatchTaskCreate(
                        caller,
                        frame->Arg0,
                        frame->Arg1,
                        frame->Arg2,
                        frame->Arg3,
                        out frame->OutValue0,
                        out frame->OutValue1,
                        frame->Arg4,
                        frame->Arg5);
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
