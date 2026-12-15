using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Io
{
    /// <summary>Implements kernel-mediated PCIe MSI-X and legacy MSI IRQ event bindings (Call 14), ISR signaling, and teardown.</summary>
    internal static unsafe partial class IommuDomainStore
    {
        /// <summary>Maximum concurrent kernel-mediated MSI-X IRQ event bindings.</summary>
        internal const int MaxIrqEvents = 64;

        /// <summary>First CPU IDT interrupt vector reserved for remapped PCIe MSI-X device events (0x40..0x7F).</summary>
        internal const byte VectorDeviceIrqBase = 0x40;

        /// <summary>Static table of active MSI-X IRQ event bindings.</summary>
        private static IrqEventStorage _irqEvents;

        /// <summary>Returns a pointer to the <see cref="IrqEventEntry"/> for one-based <paramref name="irqEventId"/>.</summary>
        /// <param name="irqEventId">One-based IRQ event identifier (1..64).</param>
        /// <returns>Pointer to the IRQ event entry, or null if out of range.</returns>
        internal static IrqEventEntry* GetIrqEventPtr(uint irqEventId)
        {
            if (irqEventId == 0 || irqEventId > MaxIrqEvents)
            {
                return null;
            }
            fixed (IrqEventStorage* s = &_irqEvents)
            {
                return ((IrqEventEntry*)s->Bytes) + (irqEventId - 1u);
            }
        }

        /// <summary>Resets all IRQ event slots and initializes object generations during boot or host test reset.</summary>
        private static void ResetIrqEventTable()
        {
            fixed (IrqEventStorage* q = &_irqEvents)
            {
                for (int i = 0; i < sizeof(IrqEventStorage); i++)
                {
                    q->Bytes[i] = 0;
                }
            }
            for (uint id = 1u; id <= MaxIrqEvents; id++)
            {
                IrqEventEntry* ev = GetIrqEventPtr(id);
                ev->ObjectGeneration = 1u;
            }
        }

        /// <summary>Returns the current object generation counter for <paramref name="irqEventId"/> while holding TaskLock.</summary>
        /// <param name="irqEventId">One-based IRQ event identifier.</param>
        /// <returns>Current generation counter, or 0 if invalid.</returns>
        internal static uint GetIrqEventGenerationLocked(uint irqEventId)
        {
            IrqEventEntry* ev = GetIrqEventPtr(irqEventId);
            return ev != null && ev->Active != 0 ? ev->ObjectGeneration : 0u;
        }

        /// <summary>Allocates an IOMMU IRTE slot, programs the kernel-mediated MSI-X table entry, and returns an IrqEvent handle (Call 14).</summary>
        /// <param name="caller">Task invoking IrqBindEvent.</param>
        /// <param name="deviceCapHandle">Exclusive DeviceCap handle with Manage rights.</param>
        /// <param name="vectorIndex">Zero-based PCIe MSI-X vector index.</param>
        /// <param name="outIrqHandle">Receives the packed 64-bit IrqEvent capability handle on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, <see cref="KernelStatus.IommuRequired"/> when no IOMMU is active, or another error code.</returns>
        internal static KernelStatus BindIrqEvent(
            TaskControlBlock* caller,
            ulong deviceCapHandle,
            uint vectorIndex,
            out ulong outIrqHandle)
        {
            outIrqHandle = 0;
            if (!IsHardwareActive)
            {
                return KernelStatus.IommuRequired;
            }
            if (caller == null)
            {
                return KernelStatus.InvalidArgument;
            }

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                KernelStatus status = BindIrqEventLocked(caller, deviceCapHandle, vectorIndex, out outIrqHandle);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Allocates an IRTE and programs MSI-X while holding TaskLock and VmoLock.</summary>
        /// <param name="caller">Calling task.</param>
        /// <param name="deviceCapHandle">Device capability handle.</param>
        /// <param name="vectorIndex">Zero-based MSI-X vector index.</param>
        /// <param name="outIrqHandle">Receives the IrqEvent capability handle.</param>
        /// <returns><see cref="KernelStatus.Ok"/> or an error code.</returns>
        private static KernelStatus BindIrqEventLocked(
            TaskControlBlock* caller,
            ulong deviceCapHandle,
            uint vectorIndex,
            out ulong outIrqHandle)
        {
            outIrqHandle = 0;
            KernelStatus devSt = ResolveActiveDeviceOwnerLocked(caller, deviceCapHandle, RightsMask.Manage, out CapabilitySlot* devSlot, out DeviceDescriptor* dev);
            if (devSt != KernelStatus.Ok)
            {
                return devSt;
            }
            bool useLegacyMsi = dev->MsixCapOffset == 0 && dev->MsiCapOffset >= 0x40 && vectorIndex == 0u && dev->EcamPhys != 0;
            ulong msixEntryPhys = 0;
            if (useLegacyMsi)
            {
                msixEntryPhys = dev->EcamPhys | ((ulong)dev->MsiCapOffset << 48) | 1UL;
            }
            else
            {
                if (dev->MsixCapOffset == 0 || vectorIndex >= dev->MsixTableCount || dev->MsixTableBir >= 6)
                {
                    return KernelStatus.InvalidArgument;
                }
                ulong tableBarPhys = dev->BarBasePhys[dev->MsixTableBir];
                ulong tableBarSize = dev->BarByteSize[dev->MsixTableBir];
                ulong entryOffset = (ulong)dev->MsixTableOffset + ((ulong)vectorIndex * 16UL);
                if (tableBarPhys == 0 || entryOffset + 16UL > tableBarSize)
                {
                    return KernelStatus.InvalidArgument;
                }
                msixEntryPhys = tableBarPhys + entryOffset;
            }

            uint freeIrqId = 0;
            uint remainingDevIrqs = dev->ActiveIrqCount;
            for (uint id = 1u; id <= MaxIrqEvents; id++)
            {
                if (freeIrqId != 0u && remainingDevIrqs == 0u)
                {
                    break;
                }
                IrqEventEntry* existing = GetIrqEventPtr(id);
                if (existing->Active != 0)
                {
                    if (existing->DeviceId == devSlot->ObjectId)
                    {
                        if (existing->MsixVectorIndex == vectorIndex)
                        {
                            return KernelStatus.Busy;
                        }
                        if (remainingDevIrqs > 0u)
                        {
                            remainingDevIrqs--;
                        }
                    }
                }
                else if (freeIrqId == 0)
                {
                    freeIrqId = id;
                }
            }
            if (freeIrqId == 0)
            {
                return KernelStatus.OutOfMemory;
            }

            IrqEventEntry* ev = GetIrqEventPtr(freeIrqId);
            uint nextGen = ev->ObjectGeneration + 1u;
            if (nextGen == 0u)
            {
                nextGen = 1u;
            }
            if (!TaskManager.TryInsertHandleWithTargetGenLocked(
                caller,
                ObjectKind.IrqEvent,
                RightsMask.AllIrqEvent,
                freeIrqId,
                nextGen,
                0,
                incrementThreadRef: false,
                out outIrqHandle,
                out uint slotIdx))
            {
                return KernelStatus.OutOfMemory;
            }

            uint irteIdx = freeIrqId - 1u;
            byte cpuVec = (byte)(VectorDeviceIrqBase + irteIdx);
            ev->Active = 1u;
            ev->IrqEventId = freeIrqId;
            ev->DeviceId = devSlot->ObjectId;
            ev->MsixVectorIndex = vectorIndex;
            ev->IrteIndex = irteIdx;
            ev->HolderTaskId = caller->TaskId;
            ev->HolderSlotIndex = slotIdx;
            ev->ObjectGeneration = nextGen;
            ev->SignalPending = 0;
            ev->InterruptCount = 0;
            ev->CpuVector = cpuVec;

            if (!useLegacyMsi && (dev->CachedCommandState & 0x30) != 0x30)
            {
                PciConfig.ArmMsixFunctionMasked(dev->EcamPhys, dev->MsixCapOffset, dev->MsiCapOffset);
                dev->CachedCommandState = (byte)(dev->CachedCommandState & 0xCF);
            }

            if (!KernelPlatform.IommuProgramIrteAndMsix(dev->UnitIndex, irteIdx, dev->Bdf, cpuVec, msixEntryPhys, enable: true))
            {
                SyncDeviceCommandFlagsLocked(dev, enableMemory: true, enableBusMaster: false, disableIntx: true);
                if (!useLegacyMsi)
                {
                    SyncDeviceMsixStateLocked(dev, enable: false);
                }
                TaskManager.ClearSlotForLinearMoveLocked(caller, slotIdx);
                ev->Active = 0;
                ev->DeviceId = 0;
                ev->HolderTaskId = 0;
                ev->HolderSlotIndex = 0;
                dev->Quarantined = 1u;
                dev->PermanentlyQuarantined = 1u;
                outIrqHandle = 0;
                return KernelStatus.HardwareError;
            }
            dev->ActiveIrqCount++;
            if (!useLegacyMsi)
            {
                SyncDeviceMsixStateLocked(dev, enable: true);
            }
            return KernelStatus.Ok;
        }

        /// <summary>Signals an active <see cref="IrqEventEntry"/> from a hardware MSI-X interrupt vector and wakes blocked waiters.</summary>
        /// <param name="irqEventId">One-based IRQ event identifier decoded from IDT vector.</param>
        /// <param name="nowTsc">Current monotonic TSC value.</param>
        internal static void SignalIrqEventFromIsr(uint irqEventId, ulong nowTsc)
        {
            if (irqEventId == 0 || irqEventId > MaxIrqEvents)
            {
                return;
            }
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                IrqEventEntry* ev = GetIrqEventPtr(irqEventId);
                if (ev != null && ev->Active != 0)
                {
                    ev->SignalPending = 1u;
                    ev->InterruptCount++;
                    ChannelStore.WakeSatisfiedWaitersLocked(nowTsc);
                }
                IrqSpinLock.Release(tlk, tTok);
            }
        }

        /// <summary>Checks whether <paramref name="irqEventId"/> is active and matches <paramref name="targetGen"/> while holding TaskLock.</summary>
        /// <param name="irqEventId">One-based IRQ event identifier.</param>
        /// <param name="targetGen">Captured object generation counter.</param>
        /// <returns>True when the IRQ event is live and valid for WaitSetWait.</returns>
        internal static bool IsIrqEventActiveLocked(uint irqEventId, uint targetGen)
        {
            IrqEventEntry* ev = GetIrqEventPtr(irqEventId);
            return ev != null && ev->Active != 0 && (targetGen == 0u || ev->ObjectGeneration == targetGen);
        }

        /// <summary>Reports whether <paramref name="irqEventId"/> currently has a pending interrupt signal while holding TaskLock.</summary>
        /// <param name="irqEventId">One-based IRQ event identifier.</param>
        /// <returns>True when <see cref="IrqEventEntry.SignalPending"/> is non-zero.</returns>
        internal static bool IsIrqSignaledLocked(uint irqEventId)
        {
            IrqEventEntry* ev = GetIrqEventPtr(irqEventId);
            return ev != null && ev->Active != 0 && ev->SignalPending != 0;
        }

        /// <summary>Clears the auto-reset signal flag on <paramref name="irqEventId"/> when consumed by WaitSetWait.</summary>
        /// <param name="irqEventId">One-based IRQ event identifier.</param>
        internal static void ConsumeIrqSignalLocked(uint irqEventId)
        {
            IrqEventEntry* ev = GetIrqEventPtr(irqEventId);
            if (ev != null && ev->Active != 0)
            {
                ev->SignalPending = 0;
            }
        }

        /// <summary>Reads the total hardware interrupts observed on <paramref name="irqEventId"/> for telemetry.</summary>
        /// <param name="irqEventId">One-based IRQ event identifier.</param>
        /// <returns>Cumulative interrupt count.</returns>
        internal static ulong GetIrqInterruptCount(uint irqEventId)
        {
            IrqEventEntry* ev = GetIrqEventPtr(irqEventId);
            return ev != null ? ev->InterruptCount : 0UL;
        }

        /// <summary>Handles explicit CapRevoke or handle-slot closure for an IrqEvent handle while holding TaskLock.</summary>
        /// <param name="irqEventId">One-based IRQ event identifier.</param>
        /// <param name="expectedGen">Expected IRQ event object generation.</param>
        /// <param name="nowTsc">Current monotonic TSC value for waking any cancelled waiters.</param>
        /// <returns>True when IEC invalidation completed cleanly, or false on hardware timeout.</returns>
        internal static bool OnIrqEventClosedLocked(uint irqEventId, uint expectedGen, ulong nowTsc)
        {
            IrqEventEntry* ev = GetIrqEventPtr(irqEventId);
            if (ev == null || ev->Active == 0 || (expectedGen != 0u && ev->ObjectGeneration != expectedGen))
            {
                return true;
            }
            return DisableIrqEventLocked(ev);
        }

        /// <summary>Masks the hardware MSI-X entry, clears the IRTE, flushes IEC, and deactivates <paramref name="ev"/>.</summary>
        /// <param name="ev">Active IRQ event descriptor to disable.</param>
        /// <returns>True when hardware IEC invalidation confirmed cleanly.</returns>
        private static bool DisableIrqEventLocked(IrqEventEntry* ev)
        {
            bool synced = true;
            DeviceDescriptor* dev = GetDevicePtr(ev->DeviceId);
            if (dev != null && dev->Active != 0 && IsHardwareActive)
            {
                ulong msixEntryPhys = 0UL;
                if (dev->MsixCapOffset == 0 && dev->MsiCapOffset >= 0x40 && ev->MsixVectorIndex == 0u && dev->EcamPhys != 0)
                {
                    msixEntryPhys = dev->EcamPhys | ((ulong)dev->MsiCapOffset << 48) | 1UL;
                }
                else if (dev->MsixCapOffset != 0 && dev->MsixTableBir < 6)
                {
                    ulong tableBarPhys = dev->BarBasePhys[dev->MsixTableBir];
                    msixEntryPhys = tableBarPhys != 0
                        ? (tableBarPhys + dev->MsixTableOffset + ((ulong)ev->MsixVectorIndex * 16UL))
                        : 0UL;
                }
                if (msixEntryPhys != 0UL || dev->MsixCapOffset != 0)
                {
                    synced = KernelPlatform.IommuProgramIrteAndMsix(dev->UnitIndex, ev->IrteIndex, dev->Bdf, ev->CpuVector, msixEntryPhys, enable: false);
                }
                if (!synced)
                {
                    dev->Quarantined = 1u;
                    dev->PermanentlyQuarantined = 1u;
                }
            }

            if (dev != null && dev->ActiveIrqCount > 0)
            {
                dev->ActiveIrqCount--;
            }

            uint nextGen = ev->ObjectGeneration + 1u;
            if (nextGen == 0u)
            {
                nextGen = 1u;
            }
            ev->Active = 0;
            ev->DeviceId = 0;
            ev->HolderTaskId = 0;
            ev->HolderSlotIndex = 0;
            ev->SignalPending = 0;
            ev->ObjectGeneration = nextGen;
            return synced;
        }

        /// <summary>Verifies that an IrqEvent handle slot is back-referenced by an active IRQ event descriptor.</summary>
        /// <param name="irqEventId">One-based IRQ event identifier.</param>
        /// <param name="taskId">Expected holding task identifier.</param>
        /// <param name="slotIndex">Expected handle slot index.</param>
        /// <param name="targetGen">Expected IRQ event object generation.</param>
        /// <returns>True when the IRQ event descriptor matches the slot exactly.</returns>
        internal static bool IsIrqEventHeldByLocked(uint irqEventId, uint taskId, uint slotIndex, uint targetGen)
        {
            IrqEventEntry* ev = GetIrqEventPtr(irqEventId);
            return ev != null &&
                ev->Active != 0 &&
                ev->HolderTaskId == taskId &&
                ev->HolderSlotIndex == slotIndex &&
                ev->ObjectGeneration == targetGen;
        }
    }
}
