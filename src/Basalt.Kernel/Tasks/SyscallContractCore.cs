using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Sync;

namespace Basalt.Kernel.Tasks
{
    /// <summary>Implements dual-target Ring-0 capability syscall validation and dispatch shared between live SyscallDispatcher and host tests.</summary>
    internal static unsafe class SyscallContractCore
    {
        /// <summary>Executes generalized Call 2 (CapGrant) deriving an attenuated VMO handle or an exclusive revocable DeviceCap lease.</summary>
        /// <param name="caller">Task invoking CapGrant.</param>
        /// <param name="sourceHandle">Root VMO or root DeviceCap handle possessing <see cref="RightsMask.Grant"/>.</param>
        /// <param name="restrictedRightsRaw">Requested 8-bit attenuated rights bitmask.</param>
        /// <param name="outDerivedHandle">Receives the derived capability handle on success, or 0 on error.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus DispatchCapGrant(
            TaskControlBlock* caller,
            ulong sourceHandle,
            ulong restrictedRightsRaw,
            out ulong outDerivedHandle)
        {
            outDerivedHandle = 0;
            if (caller == null)
            {
                return KernelStatus.InvalidArgument;
            }
            if ((restrictedRightsRaw & ~0xFFUL) != 0UL)
            {
                return KernelStatus.AccessDenied;
            }
            ObjectKind kind = HandleCodec.GetKind(sourceHandle);
            if (kind == ObjectKind.DeviceCap)
            {
                return IommuDomainStore.GrantLease(caller, sourceHandle, (RightsMask)(byte)restrictedRightsRaw, out outDerivedHandle);
            }
            return VmoStore.Grant(caller, sourceHandle, (RightsMask)(byte)restrictedRightsRaw, out outDerivedHandle);
        }

        /// <summary>Executes generalized Call 3 (CapRevoke) for VMO, DeviceCap, Channel, Thread, IrqEvent, and Task capabilities.</summary>
        /// <param name="caller">Task invoking CapRevoke.</param>
        /// <param name="handle">Packed 64-bit capability handle to revoke or close.</param>
        /// <param name="flags">0 for derived revocation or standard close, or 1 to close a VMO or root DeviceCap handle.</param>
        /// <param name="nowTsc">Current monotonic TSC reading for waking satisfied waiters.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus DispatchCapRevoke(TaskControlBlock* caller, ulong handle, ulong flags, ulong nowTsc)
        {
            if (caller == null || flags > 1UL)
            {
                return KernelStatus.InvalidArgument;
            }
            if (!TaskManager.TryEnterCallerRevoke(caller))
            {
                return KernelStatus.InvalidHandle;
            }

            uint* closeRegIndices = stackalloc uint[TaskManager.MaxWorklistRegs];
            int closeRegCount = 0;
            bool needWake = false;
            DeferredVmoRelease deferred = default;
            KernelStatus status = KernelStatus.InvalidHandle;
            ObjectKind handleKind = HandleCodec.GetKind(handle);
            bool needBarrier = !((handleKind == ObjectKind.Vmo && flags == 1UL) ||
                                 handleKind == ObjectKind.Channel ||
                                 handleKind == ObjectKind.Thread ||
                                 handleKind == ObjectKind.IrqEvent);
            bool retryWithBarrier = false;

            if (!needBarrier)
            {
                fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
                fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
                {
                    SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                    SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                    if (!TaskManager.IsTaskAliveLocked(caller) || !TaskManager.TryResolveAnyHandleLocked(caller, handle, out CapabilitySlot* slot))
                    {
                        status = KernelStatus.InvalidHandle;
                    }
                    else if (slot->Kind == ObjectKind.Vmo && flags == 1UL)
                    {
                        VmoObject* vmo = slot->ObjectId < (uint)VmoStore.MaxVmos ? VmoStore.GetVmoPtr(slot->ObjectId) : null;
                        if (slot->IsDerivedGrant != 0 || vmo == null || vmo->Active == 0 || vmo->ActiveDerivedCount == 0u)
                        {
                            uint slotIdx = HandleCodec.GetSlotIndex(handle);
                            status = VmoStore.CloseVmoHandleLocked(caller, slot, slotIdx, &deferred);
                        }
                        else
                        {
                            retryWithBarrier = true;
                        }
                    }
                    else if (slot->Kind == ObjectKind.Channel)
                    {
                        ChannelEndpoint* ep = slot->ObjectId >= 1u && slot->ObjectId <= (uint)ChannelStore.MaxEndpoints
                            ? ChannelStore.GetEndpointPtr(slot->ObjectId)
                            : null;
                        if (ep == null || ep->Active == 0u || ep->TransferCount == 0u)
                        {
                            uint slotIdx = HandleCodec.GetSlotIndex(handle);
                            bool chSynced = TaskManager.InvalidateHandleSlotLocked(caller, slotIdx);
                            needWake = true;
                            status = chSynced ? KernelStatus.Ok : KernelStatus.HardwareError;
                        }
                        else
                        {
                            retryWithBarrier = true;
                        }
                    }
                    else if (slot->Kind == ObjectKind.Thread || slot->Kind == ObjectKind.IrqEvent)
                    {
                        uint slotIdx = HandleCodec.GetSlotIndex(handle);
                        bool slotSynced = TaskManager.InvalidateHandleSlotLocked(caller, slotIdx);
                        needWake = true;
                        status = slotSynced ? KernelStatus.Ok : KernelStatus.HardwareError;
                    }
                    else
                    {
                        retryWithBarrier = true;
                    }
                    IrqSpinLock.Release(vlk, vTok);
                    if (needWake && !retryWithBarrier)
                    {
                        ChannelStore.WakeSatisfiedWaitersLocked(nowTsc);
                    }
                    IrqSpinLock.Release(tlk, tTok);
                }
            }

            if (needBarrier || retryWithBarrier)
            {
                needWake = false;
                ShardedLockTable.AcquireSubtreeRevokeBarrier();
                fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
                fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
                {
                    SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                    SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);

                    if (!TaskManager.IsTaskAliveLocked(caller) || !TaskManager.TryResolveAnyHandleLocked(caller, handle, out CapabilitySlot* slot))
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
                                    ? VmoStore.RevokeLocked(caller, handle, &deferred)
                                    : VmoStore.CloseVmoHandleLocked(caller, slot, slotIdx, &deferred);
                                break;

                            case ObjectKind.Channel:
                                bool chSynced = TaskManager.InvalidateHandleSlotLocked(
                                    caller,
                                    slotIdx,
                                    caller,
                                    closeRegIndices,
                                    ref closeRegCount,
                                    TaskManager.MaxWorklistRegs);
                                needWake = true;
                                status = chSynced ? KernelStatus.Ok : KernelStatus.HardwareError;
                                break;

                            case ObjectKind.Thread:
                            case ObjectKind.IrqEvent:
                                bool slotSynced = TaskManager.InvalidateHandleSlotLocked(caller, slotIdx);
                                needWake = true;
                                status = slotSynced ? KernelStatus.Ok : KernelStatus.HardwareError;
                                break;

                            case ObjectKind.DeviceCap:
                                if (slot->IsDerivedGrant == 0 && flags == 0UL)
                                {
                                    status = IommuDomainStore.RevokeDeviceLeaseLocked(caller, slot->ObjectId, slot->TargetGeneration);
                                    needWake = true;
                                }
                                else
                                {
                                    bool devSynced = IommuDomainStore.OnDeviceCapClosedLocked(caller, slot->ObjectId, slot->TargetGeneration, slot->IsDerivedGrant);
                                    TaskManager.ClearSlotForLinearMoveLocked(caller, slotIdx);
                                    needWake = true;
                                    status = devSynced ? KernelStatus.Ok : KernelStatus.HardwareError;
                                }
                                break;

                            case ObjectKind.Task:
                                if ((slot->Rights & RightsMask.Manage) == 0)
                                {
                                    status = KernelStatus.AccessDenied;
                                    break;
                                }
                                TaskControlBlock* targetTask = TaskManager.GetTaskById(slot->ObjectId);
                                uint expectedGen = slot->TargetGeneration;
                                if (targetTask == null ||
                                    targetTask->ObjectGeneration != expectedGen ||
                                    targetTask->State == TaskState.Free)
                                {
                                    TaskManager.ClearSlotForLinearMoveLocked(caller, slotIdx);
                                    status = KernelStatus.InvalidHandle;
                                    break;
                                }
                                if (targetTask == caller)
                                {
                                    status = KernelStatus.InvalidArgument;
                                    break;
                                }
                                if (targetTask->State == TaskState.Killed &&
                                    (targetTask->TeardownFlags & TaskManager.FlagTeardownInProgress) == 0u)
                                {
                                    TaskManager.ClearSlotForLinearMoveLocked(caller, slotIdx);
                                    if (!TaskManager.HasLiveManageHandleLocked(targetTask->TaskId, expectedGen) &&
                                        !TaskManager.HasUncompletedCloseRegistrationLocked(targetTask->TaskId, expectedGen))
                                    {
                                        TaskManager.ReleaseKilledTombstoneLocked(targetTask, expectedGen);
                                    }
                                    status = KernelStatus.Ok;
                                    break;
                                }
                                if (!TaskManager.QueueManagedTaskCloseLocked(
                                    targetTask->TaskId,
                                    expectedGen,
                                    caller,
                                    closeRegIndices,
                                    ref closeRegCount,
                                    TaskManager.MaxWorklistRegs))
                                {
                                    status = KernelStatus.OutOfMemory;
                                    break;
                                }
                                TaskManager.ClearSlotForLinearMoveLocked(caller, slotIdx);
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
                        ChannelStore.WakeSatisfiedWaitersLocked(nowTsc);
                    }
                    IrqSpinLock.Release(tlk, tTok);
                }
                ShardedLockTable.ReleaseSubtreeRevokeBarrier();
            }

            VmoStore.ExecuteDeferredRelease(ref deferred);
            bool tasksSynced = TaskManager.DrainCallerCloseBatch(caller, closeRegIndices, closeRegCount);
            if (!tasksSynced && status == KernelStatus.Ok)
            {
                status = KernelStatus.HardwareError;
            }
            TaskManager.ExitCallerRevoke(caller, status);
            return status;
        }

        /// <summary>Executes generalized Call 10 (TaskCreate) with validated fault endpoint binding, optional atomic bootstrap channel handoff, optional launch correlation tag, and inescapable hierarchical resource quotas.</summary>
        /// <param name="caller">Supervisor or parent task invoking TaskCreate.</param>
        /// <param name="flagsRaw">Bitmask of <see cref="TaskFlags"/>.</param>
        /// <param name="faultEndpointHandle">Optional fault channel endpoint handle held by <paramref name="caller"/>, or 0.</param>
        /// <param name="bootstrapEndpointHandle">Optional channel endpoint moved atomically into child slot 0 when <see cref="TaskFlags.BootstrapChannel"/> is set.</param>
        /// <param name="faultTag">Optional non-zero 64-bit launch correlation tag when <see cref="TaskFlags.FaultTag"/> is set.</param>
        /// <param name="outTaskHandle">Receives the parent's packed Task capability handle on success, or 0 on failure.</param>
        /// <param name="outChildBootstrapHandle">Receives the child-local packed Channel handle at slot 0 when <see cref="TaskFlags.BootstrapChannel"/> is set, or 0.</param>
        /// <param name="quotaMaxFrames">Optional 4 KB physical frame ceiling when <see cref="TaskFlags.ResourceQuota"/> is set.</param>
        /// <param name="quotaHandlesThreads">Optional packed ceiling (upper 32 bits max threads, lower 32 bits max handles) when <see cref="TaskFlags.ResourceQuota"/> is set.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus DispatchTaskCreate(
            TaskControlBlock* caller,
            ulong flagsRaw,
            ulong faultEndpointHandle,
            ulong bootstrapEndpointHandle,
            ulong faultTag,
            out ulong outTaskHandle,
            out ulong outChildBootstrapHandle,
            ulong quotaMaxFrames = 0UL,
            ulong quotaHandlesThreads = 0UL)
        {
            outTaskHandle = 0;
            outChildBootstrapHandle = 0;
            if (caller == null)
            {
                return KernelStatus.InvalidArgument;
            }

            const ulong AllowedFlags = (ulong)(TaskFlags.FreezeOnFault | TaskFlags.PicoProcess | TaskFlags.BootstrapChannel | TaskFlags.FaultTag | TaskFlags.ResourceQuota);
            if ((flagsRaw & ~AllowedFlags) != 0UL)
            {
                return KernelStatus.InvalidArgument;
            }

            TaskFlags flags = (TaskFlags)(uint)flagsRaw;
            bool wantBootstrap = (flags & TaskFlags.BootstrapChannel) != 0;
            bool wantFaultTag = (flags & TaskFlags.FaultTag) != 0;
            bool wantQuota = (flags & TaskFlags.ResourceQuota) != 0;
            if ((wantBootstrap && bootstrapEndpointHandle == 0UL) ||
                (wantFaultTag && faultTag == 0UL) ||
                (wantQuota && quotaMaxFrames == 0UL))
            {
                return KernelStatus.InvalidArgument;
            }

            TaskControlBlock* createdToCleanup = null;
            KernelStatus status;

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);

                if (!TaskManager.IsTaskAliveLocked(caller))
                {
                    IrqSpinLock.Release(vlk, vTok);
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.InvalidHandle;
                }

                uint faultEpId = 0;
                uint faultEpGen = 0;
                if (faultEndpointHandle != 0UL)
                {
                    KernelStatus faultSt = ChannelStore.ValidateFaultEndpointLocked(caller, faultEndpointHandle, out faultEpId, out faultEpGen);
                    if (faultSt != KernelStatus.Ok)
                    {
                        IrqSpinLock.Release(vlk, vTok);
                        IrqSpinLock.Release(tlk, tTok);
                        return faultSt;
                    }
                }

                uint bootSlotIdx = 0;
                uint bootEpId = 0;
                if (wantBootstrap)
                {
                    KernelStatus bootSt = ChannelStore.ValidateBootstrapEndpointLocked(caller, bootstrapEndpointHandle, faultEpId, out bootSlotIdx, out bootEpId);
                    if (bootSt != KernelStatus.Ok)
                    {
                        IrqSpinLock.Release(vlk, vTok);
                        IrqSpinLock.Release(tlk, tTok);
                        return bootSt;
                    }
                }

                if (caller->IsRootTask == 0u && !PhysicalAllocator.HasUnprivilegedHeadroom(8UL))
                {
                    IrqSpinLock.Release(vlk, vTok);
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.OutOfMemory;
                }

                TaskControlBlock* newTask = TaskManager.CreateTaskInternalLocked(flags & (TaskFlags.FreezeOnFault | TaskFlags.PicoProcess));
                if (newTask == null)
                {
                    IrqSpinLock.Release(vlk, vTok);
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.OutOfMemory;
                }
                newTask->IsRootTask = 0u;
                newTask->ParentTaskId = caller->TaskId;
                newTask->SupervisorFaultEndpointId = faultEpId;
                newTask->SupervisorFaultEndpointGen = faultEpGen;
                newTask->FaultCorrelationId = wantFaultTag ? faultTag : newTask->TaskId;

                uint reqMaxHandles = wantQuota ? (uint)(quotaHandlesThreads & 0xFFFF_FFFFUL) : 0u;
                uint reqMaxThreads = wantQuota ? (uint)(quotaHandlesThreads >> 32) : 0u;
                if (!TaskQuotaStore.TryBindChildGroupLocked(
                    caller->QuotaGroupId,
                    wantQuota,
                    wantQuota ? quotaMaxFrames : 0UL,
                    reqMaxHandles,
                    reqMaxThreads,
                    out uint childGroupId))
                {
                    createdToCleanup = newTask;
                    status = KernelStatus.OutOfMemory;
                    IrqSpinLock.Release(vlk, vTok);
                }
                else
                {
                    ulong initTaskFrames = (newTask->Pml4Physical != 0UL ? Basalt.Kernel.Arch.PageTables.TaskRootFrameCount : 0UL) +
                                           newTask->UserTableFrameCount +
                                           (newTask->TrampolinePhys != 0UL ? 1UL : 0UL) +
                                           newTask->Handles.OwnedPageCount;
                    if (childGroupId != 0u && !TaskQuotaStore.TryChargeFramesLocked(childGroupId, initTaskFrames))
                    {
                        TaskQuotaStore.ReleaseReferenceLocked(childGroupId);
                        createdToCleanup = newTask;
                        status = KernelStatus.OutOfMemory;
                        IrqSpinLock.Release(vlk, vTok);
                    }
                    else
                    {
                        newTask->QuotaGroupId = childGroupId;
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
                            IrqSpinLock.Release(vlk, vTok);
                        }
                        else
                        {
                            IrqSpinLock.Release(vlk, vTok);
                            if (wantBootstrap)
                            {
                                ChannelStore.CommitBootstrapEndpointMoveLocked(caller, bootSlotIdx, bootEpId, newTask, out outChildBootstrapHandle);
                            }
                            status = KernelStatus.Ok;
                        }
                    }
                }

                IrqSpinLock.Release(tlk, tTok);
            }

            if (createdToCleanup != null)
            {
                TaskManager.DestroyTask(createdToCleanup);
            }
            return status;
        }

        /// <summary>Executes Call 1 (VmoMap, selective unmap via MapProt.None, and in-place W^X reprotect via MapProt.Replace).</summary>
        /// <param name="caller">Task invoking VmoMap.</param>
        /// <param name="taskHandle">Target task handle or 0 for caller.</param>
        /// <param name="vmoHandle">VMO capability handle.</param>
        /// <param name="vaddrHint">4 KB-aligned Ring-3 virtual base address.</param>
        /// <param name="offset">4 KB-aligned VMO byte offset.</param>
        /// <param name="length">4 KB-aligned byte length.</param>
        /// <param name="protRaw">Requested 64-bit MapProt bitmask.</param>
        /// <param name="outMappedVaddr">Receives mapped, unmapped, or reprotected virtual base address on success, or 0 on error.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus DispatchVmoMap(
            TaskControlBlock* caller,
            ulong taskHandle,
            ulong vmoHandle,
            ulong vaddrHint,
            ulong offset,
            ulong length,
            ulong protRaw,
            out ulong outMappedVaddr)
        {
            outMappedVaddr = 0;
            if ((protRaw & (ulong)(MapProt.Write | MapProt.Execute)) == (ulong)(MapProt.Write | MapProt.Execute))
            {
                return KernelStatus.WxViolation;
            }
            if ((protRaw & ~(ulong)(MapProt.Read | MapProt.Write | MapProt.Execute | MapProt.Replace)) != 0UL)
            {
                return KernelStatus.InvalidArgument;
            }
            return VmoStore.Map(caller, taskHandle, vmoHandle, vaddrHint, offset, length, (MapProt)(uint)protRaw, out outMappedVaddr);
        }

        /// <summary>Executes Call 12 (IommuBindVmo or selective single-IOVA unbind via DmaRights.None).</summary>
        /// <param name="caller">Task invoking IommuBindVmo.</param>
        /// <param name="deviceCapHandle">DeviceCap capability handle.</param>
        /// <param name="vmoHandle">VMO capability handle.</param>
        /// <param name="iova">4 KB-aligned I/O virtual address.</param>
        /// <param name="rightsRaw">Requested 64-bit DmaRights bitmask (0 to unbind this IOVA).</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus DispatchIommuBindVmo(
            TaskControlBlock* caller,
            ulong deviceCapHandle,
            ulong vmoHandle,
            ulong iova,
            ulong rightsRaw)
        {
            if (!IommuDomainStore.IsHardwareActive)
            {
                return KernelStatus.IommuRequired;
            }
            if (rightsRaw > (ulong)DmaRights.ReadWrite)
            {
                return KernelStatus.InvalidArgument;
            }
            return IommuDomainStore.BindVmo(caller, deviceCapHandle, vmoHandle, iova, (DmaRights)(uint)rightsRaw);
        }

        /// <summary>Executes Call 13 (MmioMapBar) with argument validation.</summary>
        /// <param name="caller">Task invoking MmioMapBar.</param>
        /// <param name="deviceCapHandle">DeviceCap capability handle.</param>
        /// <param name="barIndexRaw">PCI BAR index (0..5).</param>
        /// <param name="targetVaddr">4 KB-aligned Ring-3 virtual destination address.</param>
        /// <param name="outMappedVaddr">Receives mapped BAR virtual base address on success, or 0 on error.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus DispatchMmioMapBar(
            TaskControlBlock* caller,
            ulong deviceCapHandle,
            ulong barIndexRaw,
            ulong targetVaddr,
            out ulong outMappedVaddr)
        {
            outMappedVaddr = 0;
            if (!IommuDomainStore.IsHardwareActive)
            {
                return KernelStatus.IommuRequired;
            }
            if (barIndexRaw >= 6UL && barIndexRaw != IommuDomainStore.EcamConfigBarSelect)
            {
                return KernelStatus.InvalidArgument;
            }
            return IommuDomainStore.MapMmioBar(caller, deviceCapHandle, (uint)barIndexRaw, targetVaddr, out outMappedVaddr);
        }

        /// <summary>Executes Call 14 (IrqBindEvent) with argument validation.</summary>
        /// <param name="caller">Task invoking IrqBindEvent.</param>
        /// <param name="deviceCapHandle">DeviceCap capability handle.</param>
        /// <param name="vectorIndexRaw">Zero-based MSI-X vector index.</param>
        /// <param name="outIrqHandle">Receives packed IrqEvent capability handle on success, or 0 on error.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus DispatchIrqBindEvent(
            TaskControlBlock* caller,
            ulong deviceCapHandle,
            ulong vectorIndexRaw,
            out ulong outIrqHandle)
        {
            outIrqHandle = 0;
            if (!IommuDomainStore.IsHardwareActive)
            {
                return KernelStatus.IommuRequired;
            }
            if (vectorIndexRaw > 0xFFFF_FFFFUL)
            {
                return KernelStatus.InvalidArgument;
            }
            return IommuDomainStore.BindIrqEvent(caller, deviceCapHandle, (uint)vectorIndexRaw, out outIrqHandle);
        }

        /// <summary>Dispatches any dual-target non-scheduler-unwinding syscall (Calls 0..6, 10, 12..14, and unknown IDs) for host tests.</summary>
        /// <param name="caller">Calling task control block.</param>
        /// <param name="callId">Syscall identifier.</param>
        /// <param name="arg0">First syscall argument.</param>
        /// <param name="arg1">Second syscall argument.</param>
        /// <param name="arg2">Third syscall argument.</param>
        /// <param name="arg3">Fourth syscall argument.</param>
        /// <param name="arg4">Fifth syscall argument.</param>
        /// <param name="arg5">Sixth syscall argument.</param>
        /// <param name="nowTsc">Monotonic timestamp value.</param>
        /// <param name="out0">Receives primary output value (guaranteed 0 on error).</param>
        /// <param name="out1">Receives secondary output value (guaranteed 0 on error).</param>
        /// <returns>Signed <see cref="KernelStatus"/> code.</returns>
        internal static KernelStatus DispatchDualTargetCall(
            TaskControlBlock* caller,
            ulong callId,
            ulong arg0,
            ulong arg1,
            ulong arg2,
            ulong arg3,
            ulong arg4,
            ulong arg5,
            ulong nowTsc,
            out ulong out0,
            out ulong out1)
        {
            out0 = 0;
            out1 = 0;
            KernelStatus status;
            switch (callId)
            {
                case 0:
                    status = VmoStore.Create(caller, arg0, arg1, out out0);
                    break;
                case 1:
                    status = DispatchVmoMap(caller, arg0, arg1, arg2, arg3, arg4, arg5, out out0);
                    break;
                case 2:
                    status = DispatchCapGrant(caller, arg0, arg1, out out0);
                    break;
                case 3:
                    status = DispatchCapRevoke(caller, arg0, arg1, nowTsc);
                    break;
                case 4:
                    status = arg1 > 0xFFFF_FFFFUL
                        ? KernelStatus.InvalidArgument
                        : ChannelStore.CreateChannel(caller, arg0, (uint)arg1, out out0, out out1);
                    break;
                case 5:
                    status = ChannelStore.Signal(caller, arg0, nowTsc);
                    break;
                case 6:
                    status = ChannelStore.TransferHandle(caller, arg0, arg1, nowTsc, out out0);
                    break;
                case 9:
                    if (arg3 == (ulong)WaitMode.FutexWake)
                    {
                        status = FutexStore.Wake(caller, arg0, arg1, arg2, arg4, arg5, nowTsc, out out0, out _, out _);
                    }
                    else if (arg3 == (ulong)WaitMode.FutexWait)
                    {
                        FutexStore.BeginWait(caller, 1u, 0u, arg0, arg1, arg2, arg4, arg5, nowTsc, out status, out _);
                    }
                    else if (arg3 == (ulong)WaitMode.PortBind || arg3 == (ulong)WaitMode.PortUnbind)
                    {
                        status = EventPortStore.DispatchPortControl(
                            caller,
                            arg0,
                            arg1,
                            arg2,
                            (WaitMode)(uint)arg3,
                            arg4,
                            arg5,
                            nowTsc);
                    }
                    else if (arg2 > ChannelStore.MaxWaitHandles || arg3 > (ulong)WaitMode.WaitAll)
                    {
                        status = KernelStatus.InvalidArgument;
                    }
                    else
                    {
                        ChannelStore.BeginWait(
                            caller,
                            1u,
                            0u,
                            arg0,
                            arg1,
                            (uint)arg2,
                            (WaitMode)(uint)arg3,
                            0UL,
                            nowTsc,
                            out status,
                            out out0,
                            out _);
                    }
                    break;
                case 10:
                    status = DispatchTaskCreate(caller, arg0, arg1, arg2, arg3, out out0, out out1, arg4, arg5);
                    break;
                case 12:
                    status = DispatchIommuBindVmo(caller, arg0, arg1, arg2, arg3);
                    break;
                case 13:
                    status = DispatchMmioMapBar(caller, arg0, arg1, arg2, out out0);
                    break;
                case 14:
                    status = DispatchIrqBindEvent(caller, arg0, arg1, out out0);
                    break;
                default:
                    status = KernelStatus.InvalidArgument;
                    break;
            }

            if (status != KernelStatus.Ok)
            {
                out0 = 0;
                out1 = 0;
            }
            return status;
        }
    }
}
