using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Ipc
{
    /// <summary>Fixed 16-byte event notification record written into an Event Port ring VMO.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct EventPortPacket
    {
        /// <summary>Caller-supplied 64-bit correlation key registered during <see cref="WaitMode.PortBind"/>.</summary>
        internal ulong UserKey;

        /// <summary>Bitmask of triggered <see cref="PortEvents"/> flags.</summary>
        internal uint Events;

        /// <summary>Reserved zero padding preserving 16-byte alignment.</summary>
        internal uint Reserved;
    }

    /// <summary>Tracks one intrusive O(1) binding linking a watched kernel object to a Channel-backed Event Port.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct PortBinding
    {
        /// <summary>Non-zero while this binding slot is live.</summary>
        internal uint Active;

        /// <summary>One-based task identifier that created this binding.</summary>
        internal uint OwnerTaskId;

        /// <summary>One-based channel endpoint identifier acting as the destination Event Port.</summary>
        internal uint PortEndpointId;

        /// <summary>Captured endpoint generation preventing stale notifications after port reuse.</summary>
        internal uint PortEndpointGen;

        /// <summary>Encoded <see cref="ObjectKind"/> of the watched capability handle.</summary>
        internal byte WatchedKind;

        /// <summary>Subscribed <see cref="PortEvents"/> bitmask for this binding.</summary>
        internal byte EventMask;

        /// <summary>Non-zero when <see cref="LastWriteSeq"/> tracks a previously emitted packet for coalescing.</summary>
        internal byte HasLastSeq;

        /// <summary>Explicit alignment padding.</summary>
        internal byte Pad0;

        /// <summary>One-based object identifier of the watched Channel, IrqEvent, or Thread.</summary>
        internal uint WatchedObjectId;

        /// <summary>Captured generation counter for watched IrqEvent or Thread objects, or 0 for Channel.</summary>
        internal uint WatchedTargetGen;

        /// <summary>Ring write sequence index of the most recently written packet for O(1) duplicate coalescing.</summary>
        internal uint LastWriteSeq;

        /// <summary>Caller-supplied 64-bit correlation key emitted with every notification packet.</summary>
        internal ulong UserKey;

        /// <summary>Previous one-based binding index on the watched object list, or 0 at head.</summary>
        internal uint PrevOnObject;

        /// <summary>Next one-based binding index on the watched object list (or free list when inactive), or 0 at tail.</summary>
        internal uint NextOnObject;

        /// <summary>Previous one-based binding index on the destination port list, or 0 at head.</summary>
        internal uint PrevOnPort;

        /// <summary>Next one-based binding index on the destination port list, or 0 at tail.</summary>
        internal uint NextOnPort;

        /// <summary>Explicit alignment padding keeping each binding slot 64 bytes.</summary>
        internal uint Pad1;

        /// <summary>Explicit alignment padding keeping each binding slot 64 bytes.</summary>
        internal uint Pad2;
    }

    /// <summary>Implements O(1) Event Port multiplexing over standard Channel endpoints and ring VMOs via frozen Call 9.</summary>
    internal static unsafe class EventPortStore
    {
        /// <summary>Byte offset inside an Event Port ring VMO where packet slot 0 begins.</summary>
        internal const ulong RingHeaderBytes = 0x40UL;

        /// <summary>Byte stride of one <see cref="EventPortPacket"/> slot inside an Event Port ring VMO.</summary>
        internal const ulong PacketStride = 16UL;

        /// <summary>Maximum number of live port bindings carved for the active boot epoch.</summary>
        internal static int MaxPortBindings;

        /// <summary>Physical base address of the permanently carved <see cref="PortBinding"/> pool.</summary>
        private static ulong _bindingsPhys;

        /// <summary>Physical base address of the power-of-two open-addressed binding lookup hash table (stores 1-based binding IDs, 0 empty).</summary>
        private static ulong _bindingHashPhys;

        /// <summary>Power-of-two slot capacity of <see cref="_bindingHashPhys"/> (at least 2x <see cref="MaxPortBindings"/>).</summary>
        private static int _bindingHashCap;

        /// <summary>Bitmask (<see cref="_bindingHashCap"/> - 1) for fast modulo indexing into <see cref="_bindingHashPhys"/>.</summary>
        private static uint _bindingHashMask;

        /// <summary>Physical base address of per-endpoint watched-object binding list heads.</summary>
        private static ulong _epObjHeadsPhys;

        /// <summary>Physical base address of per-endpoint destination-port binding list heads.</summary>
        private static ulong _epPortHeadsPhys;

        /// <summary>Physical base address of per-IrqEvent watched-object binding list heads.</summary>
        private static ulong _irqObjHeadsPhys;

        /// <summary>Physical base address of per-Thread watched-object binding list heads.</summary>
        private static ulong _threadObjHeadsPhys;

        /// <summary>Allocated channel endpoint capacity mirrored by head arrays.</summary>
        private static int _endpointCap;

        /// <summary>Allocated IRQ event capacity mirrored by <see cref="_irqObjHeadsPhys"/>.</summary>
        private static int _irqCap;

        /// <summary>Allocated thread capacity mirrored by <see cref="_threadObjHeadsPhys"/>.</summary>
        private static int _threadCap;

        /// <summary>One-based head of the intrusive free <see cref="PortBinding"/> stack, or 0 when exhausted.</summary>
        private static uint _freeHead;

        /// <summary>Count of currently active <see cref="PortBinding"/> entries for O(1) audits and checks.</summary>
        private static uint _activeBindingCount;

        /// <summary>PhysicalAllocator initialization epoch for which Event Port tables were carved.</summary>
        private static ulong _allocatedEpoch;

        /// <summary>Computes the minimum backing VMO byte length required for an Event Port ring of <paramref name="capacityPow2"/> packets.</summary>
        /// <param name="capacityPow2">Power-of-two packet slot count in [4, 65536].</param>
        /// <returns>Required VMO byte length, or 0xFFFFFFFFFFFFFFFF on invalid capacity.</returns>
        internal static ulong GetRequiredRingBytes(uint capacityPow2)
        {
            if (capacityPow2 < ChannelStore.MinRingCapacity ||
                capacityPow2 > ChannelStore.MaxRingCapacity ||
                (capacityPow2 & (capacityPow2 - 1u)) != 0u)
            {
                return 0xFFFF_FFFF_FFFF_FFFFUL;
            }
            return RingHeaderBytes + ((ulong)capacityPow2 * PacketStride);
        }

        /// <summary>Ensures boot-proportional Event Port tables are carved for the current <see cref="PhysicalAllocator.InitEpoch"/>.</summary>
        private static void EnsureInitialized()
        {
            ulong epoch = PhysicalAllocator.InitEpoch;
            int epCap = ChannelStore.MaxEndpoints;
            int thCap = ChannelStore.MaxWaiters;
            ulong ramMB = (PhysicalAllocator.TotalFrameCount + 255UL) >> 8;
            int irqCap = IommuDomainStore.MaxIrqEvents > 0
                ? IommuDomainStore.MaxIrqEvents
                : (ramMB >= 8192UL ? 1024 : (ramMB >= 2048UL ? 512 : 256));

            if (_allocatedEpoch == epoch &&
                _bindingsPhys != 0UL &&
                _bindingHashPhys != 0UL &&
                _epObjHeadsPhys != 0UL &&
                _epPortHeadsPhys != 0UL &&
                _irqObjHeadsPhys != 0UL &&
                _threadObjHeadsPhys != 0UL &&
                _endpointCap == epCap &&
                _irqCap >= irqCap &&
                _threadCap == thCap)
            {
                return;
            }

            int maxBindings = epCap * 2;
            if (maxBindings < 512)
            {
                maxBindings = 512;
            }
            int hashCap = 1024;
            while (hashCap < maxBindings * 2)
            {
                hashCap *= 2;
            }

            ulong bindingsPhys = PhysicalAllocator.CarvePermanentArenaBytes((ulong)(uint)maxBindings * (ulong)sizeof(PortBinding));
            ulong hashPhys = PhysicalAllocator.CarvePermanentArenaBytes((ulong)(uint)hashCap * 4UL);
            ulong epObjPhys = PhysicalAllocator.CarvePermanentArenaBytes((ulong)(uint)(epCap + 1) * 4UL);
            ulong epPortPhys = PhysicalAllocator.CarvePermanentArenaBytes((ulong)(uint)(epCap + 1) * 4UL);
            ulong irqObjPhys = PhysicalAllocator.CarvePermanentArenaBytes((ulong)(uint)(irqCap + 1) * 4UL);
            ulong thObjPhys = PhysicalAllocator.CarvePermanentArenaBytes((ulong)(uint)(thCap + 1) * 4UL);
            if (bindingsPhys == 0UL || hashPhys == 0UL || epObjPhys == 0UL || epPortPhys == 0UL || irqObjPhys == 0UL || thObjPhys == 0UL)
            {
                KernelPlatform.Panic("EventPortStore arena carve failed");
                return;
            }

            _bindingsPhys = bindingsPhys;
            _bindingHashPhys = hashPhys;
            _bindingHashCap = hashCap;
            _bindingHashMask = (uint)(hashCap - 1);
            _epObjHeadsPhys = epObjPhys;
            _epPortHeadsPhys = epPortPhys;
            _irqObjHeadsPhys = irqObjPhys;
            _threadObjHeadsPhys = thObjPhys;
            _endpointCap = epCap;
            _irqCap = irqCap;
            _threadCap = thCap;
            MaxPortBindings = maxBindings;
            _allocatedEpoch = epoch;
        }

        /// <summary>Zeroes all binding pools, hash lookup table, and intrusive head lists and rebuilds the O(1) free stack.</summary>
        internal static void Reset()
        {
            EnsureInitialized();
            ZeroUintArray(_bindingHashPhys, _bindingHashCap);
            ZeroUintArray(_epObjHeadsPhys, _endpointCap + 1);
            ZeroUintArray(_epPortHeadsPhys, _endpointCap + 1);
            ZeroUintArray(_irqObjHeadsPhys, _irqCap + 1);
            ZeroUintArray(_threadObjHeadsPhys, _threadCap + 1);
            ulong* bWords = (ulong*)PhysicalAllocator.PhysToVirt(_bindingsPhys);
            int totalWords = (MaxPortBindings * sizeof(PortBinding)) / 8;
            for (int i = 0; i < totalWords; i++)
            {
                bWords[i] = 0UL;
            }
            for (int i = 1; i < MaxPortBindings; i++)
            {
                GetBindingPtr((uint)i)->NextOnObject = (uint)(i + 1);
            }
            _freeHead = MaxPortBindings > 0 ? 1u : 0u;
            _activeBindingCount = 0u;
        }

        /// <summary>Returns a pointer to the binding descriptor for one-based <paramref name="bindingId"/>.</summary>
        /// <param name="bindingId">One-based binding identifier (1 to <see cref="MaxPortBindings"/>).</param>
        /// <returns>Pointer to the <see cref="PortBinding"/> entry.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static PortBinding* GetBindingPtr(uint bindingId)
        {
            return ((PortBinding*)PhysicalAllocator.PhysToVirt(_bindingsPhys)) + (bindingId - 1u);
        }

        /// <summary>Zeroes a contiguous uint32 head array in permanent kernel memory.</summary>
        /// <param name="phys">Physical base address of the array.</param>
        /// <param name="count">Number of uint32 elements to clear.</param>
        private static void ZeroUintArray(ulong phys, int count)
        {
            uint* ptr = (uint*)PhysicalAllocator.PhysToVirt(phys);
            for (int i = 0; i < count; i++)
            {
                ptr[i] = 0u;
            }
        }

        /// <summary>Returns the pointer to the object-list head slot for a watched object, or null if out of range.</summary>
        /// <param name="kind">Watched kernel object kind.</param>
        /// <param name="objectId">One-based watched object identifier.</param>
        /// <returns>Pointer to the list head slot, or null when unsupported or out of bounds.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static uint* TryGetObjectHeadPtr(ObjectKind kind, uint objectId)
        {
            if (objectId == 0u)
            {
                return null;
            }
            if (kind == ObjectKind.Channel && _epObjHeadsPhys != 0UL && objectId <= (uint)_endpointCap)
            {
                return ((uint*)PhysicalAllocator.PhysToVirt(_epObjHeadsPhys)) + objectId;
            }
            if (kind == ObjectKind.IrqEvent && _irqObjHeadsPhys != 0UL && objectId <= (uint)_irqCap)
            {
                return ((uint*)PhysicalAllocator.PhysToVirt(_irqObjHeadsPhys)) + objectId;
            }
            if (kind == ObjectKind.Thread && _threadObjHeadsPhys != 0UL && objectId <= (uint)_threadCap)
            {
                return ((uint*)PhysicalAllocator.PhysToVirt(_threadObjHeadsPhys)) + objectId;
            }
            return null;
        }

        /// <summary>Returns the pointer to the destination-port binding list head slot for <paramref name="portEpId"/>.</summary>
        /// <param name="portEpId">One-based port channel endpoint identifier.</param>
        /// <returns>Pointer to the port head slot, or null if out of range.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static uint* TryGetPortHeadPtr(uint portEpId)
        {
            if (portEpId == 0u || _epPortHeadsPhys == 0UL || portEpId > (uint)_endpointCap)
            {
                return null;
            }
            return ((uint*)PhysicalAllocator.PhysToVirt(_epPortHeadsPhys)) + portEpId;
        }

        /// <summary>Reports whether any Event Port binding currently watches channel endpoint <paramref name="epId"/>.</summary>
        /// <param name="epId">One-based channel endpoint identifier.</param>
        /// <returns>True when at least one active binding watches <paramref name="epId"/>.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool HasEndpointBindings(uint epId)
        {
            uint* head = TryGetObjectHeadPtr(ObjectKind.Channel, epId);
            return head != null && *head != 0u;
        }

        /// <summary>Reports whether channel endpoint <paramref name="epId"/> currently owns any Event Port bindings as a destination port.</summary>
        /// <param name="epId">One-based channel endpoint identifier.</param>
        /// <returns>True when at least one active binding targets <paramref name="epId"/>.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool HasPortBindings(uint epId)
        {
            uint* head = TryGetPortHeadPtr(epId);
            return head != null && *head != 0u;
        }

        /// <summary>Reports whether any Event Port binding currently watches IRQ event <paramref name="irqId"/>.</summary>
        /// <param name="irqId">One-based IRQ event identifier.</param>
        /// <returns>True when at least one active binding watches <paramref name="irqId"/>.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool HasIrqBindings(uint irqId)
        {
            uint* head = TryGetObjectHeadPtr(ObjectKind.IrqEvent, irqId);
            return head != null && *head != 0u;
        }

        /// <summary>Handles Call 9 <see cref="WaitMode.PortBind"/> and <see cref="WaitMode.PortUnbind"/> control operations.</summary>
        /// <param name="caller">Task invoking Call 9.</param>
        /// <param name="portEpHandle">Channel capability handle serving as the destination Event Port.</param>
        /// <param name="watchedHandle">Watched Channel, IrqEvent, or Thread handle (or 0 to unbind all on <see cref="WaitMode.PortUnbind"/>).</param>
        /// <param name="eventMaskArg">Requested <see cref="PortEvents"/> mask (0 selects kind defaults on bind, must be 0 on unbind).</param>
        /// <param name="mode">Control mode (<see cref="WaitMode.PortBind"/> or <see cref="WaitMode.PortUnbind"/>).</param>
        /// <param name="userKey">Caller correlation key emitted in packets (must be 0 on unbind).</param>
        /// <param name="reservedArg5">Reserved ABI word that must be 0.</param>
        /// <param name="nowTsc">Current monotonic TSC timestamp for immediate waiter wakeups.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus DispatchPortControl(
            TaskControlBlock* caller,
            ulong portEpHandle,
            ulong watchedHandle,
            ulong eventMaskArg,
            WaitMode mode,
            ulong userKey,
            ulong reservedArg5,
            ulong nowTsc)
        {
            if (caller == null || reservedArg5 != 0UL || (mode != WaitMode.PortBind && mode != WaitMode.PortUnbind))
            {
                return KernelStatus.InvalidArgument;
            }
            if (mode == WaitMode.PortUnbind && (eventMaskArg != 0UL || userKey != 0UL))
            {
                return KernelStatus.InvalidArgument;
            }
            if (mode == WaitMode.PortBind && (eventMaskArg & ~(ulong)PortEvents.ValidSubscribeMask) != 0UL)
            {
                return KernelStatus.InvalidArgument;
            }

            bool needWake = false;
            KernelStatus status = KernelStatus.InvalidHandle;

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                if (!TaskManager.IsTaskAliveLocked(caller))
                {
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.InvalidHandle;
                }
                if (!TaskManager.TryResolveHandleLocked(caller, portEpHandle, ObjectKind.Channel, out CapabilitySlot* portSlot))
                {
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.InvalidHandle;
                }
                RightsMask portReq = RightsMask.Read | RightsMask.Write;
                if ((portSlot->Rights & portReq) != portReq)
                {
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.AccessDenied;
                }
                uint portEpId = portSlot->ObjectId;
                if (portEpId == 0u || portEpId > (uint)ChannelStore.MaxEndpoints)
                {
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.InvalidHandle;
                }
                ChannelEndpoint* portEp = ChannelStore.GetEndpointPtr(portEpId);
                if (portEp == null || portEp->Active == 0)
                {
                    IrqSpinLock.Release(tlk, tTok);
                    return KernelStatus.InvalidHandle;
                }

                fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
                {
                    SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                    if (mode == WaitMode.PortUnbind)
                    {
                        status = UnbindLocked(caller, portEpId, watchedHandle);
                    }
                    else
                    {
                        status = BindVmoHeldLocked(caller, portEpId, portEp, watchedHandle, (PortEvents)(uint)eventMaskArg, userKey, out needWake);
                    }
                    IrqSpinLock.Release(vlk, vTok);
                }

                if (needWake)
                {
                    ChannelStore.WakeSatisfiedWaitersLocked(nowTsc);
                }
                IrqSpinLock.Release(tlk, tTok);
            }
            return status;
        }

        /// <summary>Unbinds one watched handle or every binding targeting <paramref name="portEpId"/> while holding TaskLock and VmoLock.</summary>
        /// <param name="caller">Task owning the port endpoint.</param>
        /// <param name="portEpId">One-based destination port endpoint identifier.</param>
        /// <param name="watchedHandle">Handle to unbind, or 0 to unbind all handles on <paramref name="portEpId"/>.</param>
        /// <returns><see cref="KernelStatus.Ok"/> when completed (idempotent when unbound), or an explicit error code.</returns>
        private static KernelStatus UnbindLocked(TaskControlBlock* caller, uint portEpId, ulong watchedHandle)
        {
            if (watchedHandle == 0UL)
            {
                UnlinkAllForPortLocked(portEpId);
                return KernelStatus.Ok;
            }
            ObjectKind kind = HandleCodec.GetKind(watchedHandle);
            if (kind != ObjectKind.Channel && kind != ObjectKind.IrqEvent && kind != ObjectKind.Thread)
            {
                return KernelStatus.InvalidHandle;
            }
            if (!TaskManager.TryResolveHandleLocked(caller, watchedHandle, kind, out CapabilitySlot* watchedSlot))
            {
                return KernelStatus.InvalidHandle;
            }
            uint bindingId = FindBindingLocked(portEpId, kind, watchedSlot->ObjectId);
            if (bindingId != 0u)
            {
                UnlinkAndFreeBindingLocked(bindingId);
            }
            return KernelStatus.Ok;
        }

        /// <summary>Binds or updates a watched handle on <paramref name="portEpId"/> and emits immediate readiness packets while holding TaskLock and VmoLock.</summary>
        /// <param name="caller">Task creating the binding.</param>
        /// <param name="portEpId">One-based port endpoint identifier.</param>
        /// <param name="portEp">Active port endpoint descriptor.</param>
        /// <param name="watchedHandle">Target Channel, IrqEvent, or Thread handle.</param>
        /// <param name="requestedMask">Requested <see cref="PortEvents"/> mask, or 0 for default kind events.</param>
        /// <param name="userKey">Caller correlation key.</param>
        /// <param name="pushedAny">Receives true if an initial readiness packet was queued onto the port ring.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        private static KernelStatus BindVmoHeldLocked(
            TaskControlBlock* caller,
            uint portEpId,
            ChannelEndpoint* portEp,
            ulong watchedHandle,
            PortEvents requestedMask,
            ulong userKey,
            out bool pushedAny)
        {
            pushedAny = false;
            uint liveVmoGen = VmoStore.GetVmoGenerationLocked(portEp->RingVmoId);
            if (liveVmoGen == 0u || (portEp->RingVmoGeneration != 0u && liveVmoGen != portEp->RingVmoGeneration))
            {
                return KernelStatus.InvalidHandle;
            }
            ulong requiredBytes = GetRequiredRingBytes(portEp->CapacityPow2);
            if (VmoStore.GetVmoByteSizeLocked(portEp->RingVmoId) < requiredBytes)
            {
                return KernelStatus.InvalidArgument;
            }

            ObjectKind kind = HandleCodec.GetKind(watchedHandle);
            if (kind != ObjectKind.Channel && kind != ObjectKind.IrqEvent && kind != ObjectKind.Thread)
            {
                return KernelStatus.InvalidHandle;
            }
            if (!TaskManager.TryResolveHandleLocked(caller, watchedHandle, kind, out CapabilitySlot* watchedSlot))
            {
                return KernelStatus.InvalidHandle;
            }
            if ((watchedSlot->Rights & RightsMask.Read) == 0)
            {
                return KernelStatus.AccessDenied;
            }

            uint objId = watchedSlot->ObjectId;
            uint targetGen = watchedSlot->TargetGeneration;
            if (kind == ObjectKind.Channel)
            {
                if (objId == 0u || objId > (uint)ChannelStore.MaxEndpoints || ChannelStore.GetEndpointPtr(objId) == null || ChannelStore.GetEndpointPtr(objId)->Active == 0)
                {
                    return KernelStatus.InvalidHandle;
                }
                if (objId == portEpId)
                {
                    return KernelStatus.InvalidArgument;
                }
            }
            else if (kind == ObjectKind.IrqEvent)
            {
                if (!IommuDomainStore.IsIrqEventActiveLocked(objId, targetGen))
                {
                    return KernelStatus.InvalidHandle;
                }
            }
            else if (objId == 0u || objId > (uint)_threadCap)
            {
                return KernelStatus.InvalidHandle;
            }

            PortEvents effectiveMask = requestedMask;
            if (effectiveMask == PortEvents.None)
            {
                if (kind == ObjectKind.Channel)
                {
                    effectiveMask = PortEvents.Readable | PortEvents.PeerClosed;
                }
                else if (kind == ObjectKind.IrqEvent)
                {
                    effectiveMask = PortEvents.Irq | PortEvents.PeerClosed;
                }
                else
                {
                    effectiveMask = PortEvents.ThreadExited;
                }
            }

            uint bindingId = FindBindingLocked(portEpId, kind, objId);
            PortBinding* b;
            if (bindingId != 0u)
            {
                b = GetBindingPtr(bindingId);
                b->OwnerTaskId = caller->TaskId;
                b->PortEndpointGen = portEp->EndpointGeneration;
                b->EventMask = (byte)effectiveMask;
                b->WatchedTargetGen = targetGen;
                b->UserKey = userKey;
                b->HasLastSeq = 0;
            }
            else
            {
                bindingId = AllocAndLinkBindingLocked(caller->TaskId, portEpId, portEp->EndpointGeneration, kind, objId, targetGen, effectiveMask, userKey);
                if (bindingId == 0u)
                {
                    return KernelStatus.OutOfMemory;
                }
                b = GetBindingPtr(bindingId);
            }

            if (kind == ObjectKind.Channel)
            {
                ChannelEndpoint* watchedEp = ChannelStore.GetEndpointPtr(objId);
                if ((effectiveMask & PortEvents.Readable) != 0 &&
                    (watchedEp->SignalPending != 0 || watchedEp->TransferCount > 0))
                {
                    if (PushPacketVmoHeldLocked(b, PortEvents.Readable))
                    {
                        pushedAny = true;
                        if (watchedEp->WaiterRefCount == 0u)
                        {
                            watchedEp->SignalPending = 0u;
                        }
                    }
                }
                if ((effectiveMask & PortEvents.PeerClosed) != 0 &&
                    (ChannelStore.GetEndpointPtr(ChannelStore.GetPeerEndpointId(objId)) == null ||
                     ChannelStore.GetEndpointPtr(ChannelStore.GetPeerEndpointId(objId))->Active == 0))
                {
                    if (PushPacketVmoHeldLocked(b, PortEvents.PeerClosed))
                    {
                        pushedAny = true;
                    }
                }
            }
            else if (kind == ObjectKind.IrqEvent)
            {
                if ((effectiveMask & PortEvents.Irq) != 0 && IommuDomainStore.IsIrqSignaledLocked(objId))
                {
                    if (PushPacketVmoHeldLocked(b, PortEvents.Irq))
                    {
                        pushedAny = true;
                        if (!ChannelStore.HasDirectWaiterOnIrqLocked(objId))
                        {
                            IommuDomainStore.ConsumeIrqSignalLocked(objId);
                        }
                    }
                }
            }
            else if ((effectiveMask & PortEvents.ThreadExited) != 0 &&
                     TaskManager.IsThreadSatisfiedForWaitLocked(objId, targetGen))
            {
                if (PushPacketVmoHeldLocked(b, PortEvents.ThreadExited))
                {
                    pushedAny = true;
                }
                UnlinkAndFreeBindingLocked(bindingId);
            }

            return KernelStatus.Ok;
        }

        /// <summary>Notifies every Event Port watching channel endpoint <paramref name="epId"/> while holding TaskLock (acquiring VmoLock only if bindings exist).</summary>
        /// <param name="epId">One-based watched channel endpoint identifier.</param>
        /// <param name="events">Triggered event flags.</param>
        /// <param name="clearSignalIfDelivered">True to clear <see cref="ChannelEndpoint.SignalPending"/> when delivered and no WaitSlot monitors <paramref name="epId"/>.</param>
        internal static void NotifyEndpointEventLocked(uint epId, PortEvents events, bool clearSignalIfDelivered)
        {
            uint* objHead = TryGetObjectHeadPtr(ObjectKind.Channel, epId);
            if (objHead == null || *objHead == 0u)
            {
                return;
            }
            bool delivered = false;
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                delivered = NotifyEndpointEventVmoHeldLocked(epId, events);
                IrqSpinLock.Release(vlk, vTok);
            }
            if (clearSignalIfDelivered && delivered)
            {
                ChannelEndpoint* ep = ChannelStore.GetEndpointPtr(epId);
                if (ep != null && ep->WaiterRefCount == 0u)
                {
                    ep->SignalPending = 0u;
                }
            }
        }

        /// <summary>Notifies every Event Port watching channel endpoint <paramref name="epId"/> while holding TaskLock and VmoLock.</summary>
        /// <param name="epId">One-based watched channel endpoint identifier.</param>
        /// <param name="events">Triggered event flags.</param>
        /// <returns>True when at least one notification packet or overflow update was delivered.</returns>
        internal static bool NotifyEndpointEventVmoHeldLocked(uint epId, PortEvents events)
        {
            uint* objHead = TryGetObjectHeadPtr(ObjectKind.Channel, epId);
            if (objHead == null)
            {
                return false;
            }
            bool delivered = false;
            uint cur = *objHead;
            while (cur != 0u)
            {
                PortBinding* b = GetBindingPtr(cur);
                uint next = b->NextOnObject;
                if ((b->EventMask & (byte)events) != 0)
                {
                    if (PushPacketVmoHeldLocked(b, events))
                    {
                        delivered = true;
                    }
                }
                cur = next;
            }
            return delivered;
        }

        /// <summary>Notifies every Event Port watching IRQ event <paramref name="irqEventId"/> while holding TaskLock.</summary>
        /// <param name="irqEventId">One-based IRQ event identifier.</param>
        /// <param name="delivered">Receives true if at least one Event Port accepted the notification.</param>
        internal static void NotifyIrqEventLocked(uint irqEventId, out bool delivered)
        {
            delivered = false;
            uint* objHead = TryGetObjectHeadPtr(ObjectKind.IrqEvent, irqEventId);
            if (objHead == null || *objHead == 0u)
            {
                return;
            }
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                uint cur = *objHead;
                while (cur != 0u)
                {
                    PortBinding* b = GetBindingPtr(cur);
                    uint next = b->NextOnObject;
                    if ((b->EventMask & (byte)PortEvents.Irq) != 0)
                    {
                        if (PushPacketVmoHeldLocked(b, PortEvents.Irq))
                        {
                            delivered = true;
                        }
                    }
                    cur = next;
                }
                IrqSpinLock.Release(vlk, vTok);
            }
            if (delivered && !ChannelStore.HasDirectWaiterOnIrqLocked(irqEventId))
            {
                IommuDomainStore.ConsumeIrqSignalLocked(irqEventId);
            }
        }

        /// <summary>Notifies and auto-unbinds Event Ports watching thread <paramref name="threadId"/> while holding TaskLock.</summary>
        /// <param name="threadId">One-based thread identifier.</param>
        /// <param name="threadGen">Exited or frozen thread generation, or 0 to match any generation.</param>
        internal static void NotifyThreadExitedLocked(uint threadId, uint threadGen)
        {
            uint* objHead = TryGetObjectHeadPtr(ObjectKind.Thread, threadId);
            if (objHead == null || *objHead == 0u)
            {
                return;
            }
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                NotifyThreadExitedVmoHeldLocked(threadId, threadGen);
                IrqSpinLock.Release(vlk, vTok);
            }
        }

        /// <summary>Notifies and auto-unbinds Event Ports watching thread <paramref name="threadId"/> while holding TaskLock and VmoLock.</summary>
        /// <param name="threadId">One-based thread identifier.</param>
        /// <param name="threadGen">Exited or frozen thread generation, or 0 to match any generation.</param>
        internal static void NotifyThreadExitedVmoHeldLocked(uint threadId, uint threadGen)
        {
            uint* objHead = TryGetObjectHeadPtr(ObjectKind.Thread, threadId);
            if (objHead == null)
            {
                return;
            }
            uint cur = *objHead;
            while (cur != 0u)
            {
                PortBinding* b = GetBindingPtr(cur);
                uint next = b->NextOnObject;
                if (threadGen == 0u || b->WatchedTargetGen == 0u || b->WatchedTargetGen == threadGen)
                {
                    if ((b->EventMask & (byte)PortEvents.ThreadExited) != 0)
                    {
                        _ = PushPacketVmoHeldLocked(b, PortEvents.ThreadExited);
                    }
                    UnlinkAndFreeBindingLocked(cur);
                }
                cur = next;
            }
        }

        /// <summary>Unlinks port bindings owned by <paramref name="epId"/>, notifies revoked watchers of <paramref name="epId"/>, and notifies peer <see cref="PortEvents.PeerClosed"/> watchers.</summary>
        /// <param name="epId">One-based channel endpoint identifier that just closed.</param>
        internal static void OnEndpointClosedVmoHeldLocked(uint epId)
        {
            UnlinkAllForPortLocked(epId);
            uint* objHead = TryGetObjectHeadPtr(ObjectKind.Channel, epId);
            if (objHead != null)
            {
                uint cur = *objHead;
                while (cur != 0u)
                {
                    PortBinding* b = GetBindingPtr(cur);
                    uint next = b->NextOnObject;
                    _ = PushPacketVmoHeldLocked(b, PortEvents.Revoked);
                    UnlinkAndFreeBindingLocked(cur);
                    cur = next;
                }
            }
            uint peerId = ChannelStore.GetPeerEndpointId(epId);
            if (peerId != 0u && peerId <= (uint)ChannelStore.MaxEndpoints && ChannelStore.GetEndpointPtr(peerId) != null && ChannelStore.GetEndpointPtr(peerId)->Active != 0)
            {
                _ = NotifyEndpointEventVmoHeldLocked(peerId, PortEvents.PeerClosed);
            }
        }

        /// <summary>Unlinks destination-port bindings on <paramref name="epId"/> and notifies/unlinks watched bindings owned by <paramref name="ownerTaskId"/> during linear handle transfer.</summary>
        /// <param name="ownerTaskId">Task transferring endpoint <paramref name="epId"/> away.</param>
        /// <param name="epId">One-based channel endpoint identifier being moved.</param>
        internal static void OnEndpointTransferredLocked(uint ownerTaskId, uint epId)
        {
            uint* portHead = TryGetPortHeadPtr(epId);
            uint* objHead = TryGetObjectHeadPtr(ObjectKind.Channel, epId);
            bool hasPort = portHead != null && *portHead != 0u;
            bool hasObj = objHead != null && *objHead != 0u;
            if (!hasPort && !hasObj)
            {
                return;
            }
            if (hasPort)
            {
                UnlinkAllForPortLocked(epId);
            }
            if (!hasObj)
            {
                return;
            }
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                uint cur = *objHead;
                while (cur != 0u)
                {
                    PortBinding* b = GetBindingPtr(cur);
                    uint next = b->NextOnObject;
                    if (b->OwnerTaskId == ownerTaskId)
                    {
                        _ = PushPacketVmoHeldLocked(b, PortEvents.HandleMoved);
                        UnlinkAndFreeBindingLocked(cur);
                    }
                    cur = next;
                }
                IrqSpinLock.Release(vlk, vTok);
            }
        }

        /// <summary>Notifies <see cref="PortEvents.PeerClosed"/> (when VmoLock can be acquired safely or is already held) and unlinks all bindings watching <paramref name="irqEventId"/>.</summary>
        /// <param name="irqEventId">One-based IRQ event identifier being disabled.</param>
        internal static void OnIrqEventClosedLocked(uint irqEventId)
        {
            uint* objHead = TryGetObjectHeadPtr(ObjectKind.IrqEvent, irqEventId);
            if (objHead == null || *objHead == 0u)
            {
                return;
            }
            byte held = KernelPlatform.GetHeldLockRankMask();
            byte vmoBit = (byte)(1 << (int)LockRank.VmoTable);
            if ((held & vmoBit) != 0)
            {
                NotifyAndUnlinkIrqClosedVmoHeldLocked(objHead);
                return;
            }
            if (held < vmoBit)
            {
                fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
                {
                    SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                    NotifyAndUnlinkIrqClosedVmoHeldLocked(objHead);
                    IrqSpinLock.Release(vlk, vTok);
                }
                return;
            }
            while (*objHead != 0u)
            {
                UnlinkAndFreeBindingLocked(*objHead);
            }
        }

        /// <summary>Notifies <see cref="PortEvents.PeerClosed"/> and unlinks every binding on <paramref name="objHead"/> while holding TaskLock and VmoLock.</summary>
        /// <param name="objHead">Pointer to the IRQ event binding list head.</param>
        private static void NotifyAndUnlinkIrqClosedVmoHeldLocked(uint* objHead)
        {
            uint cur = *objHead;
            while (cur != 0u)
            {
                PortBinding* b = GetBindingPtr(cur);
                uint next = b->NextOnObject;
                if ((b->EventMask & (byte)PortEvents.PeerClosed) != 0)
                {
                    _ = PushPacketVmoHeldLocked(b, PortEvents.PeerClosed);
                }
                UnlinkAndFreeBindingLocked(cur);
                cur = next;
            }
        }

        /// <summary>Notifies <see cref="PortEvents.HandleMoved"/> and unlinks bindings owned by <paramref name="ownerTaskId"/> watching transferred IRQ event <paramref name="irqEventId"/>.</summary>
        /// <param name="ownerTaskId">Task transferring the IRQ event away.</param>
        /// <param name="irqEventId">One-based IRQ event identifier being moved.</param>
        internal static void OnIrqEventTransferredLocked(uint ownerTaskId, uint irqEventId)
        {
            uint* objHead = TryGetObjectHeadPtr(ObjectKind.IrqEvent, irqEventId);
            if (objHead == null || *objHead == 0u)
            {
                return;
            }
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                uint cur = *objHead;
                while (cur != 0u)
                {
                    PortBinding* b = GetBindingPtr(cur);
                    uint next = b->NextOnObject;
                    if (b->OwnerTaskId == ownerTaskId)
                    {
                        _ = PushPacketVmoHeldLocked(b, PortEvents.HandleMoved);
                        UnlinkAndFreeBindingLocked(cur);
                    }
                    cur = next;
                }
                IrqSpinLock.Release(vlk, vTok);
            }
        }

        /// <summary>Unlinks any binding created by <paramref name="ownerTaskId"/> watching thread <paramref name="threadId"/> when its handle closes.</summary>
        /// <param name="ownerTaskId">Task closing the thread handle.</param>
        /// <param name="threadId">One-based thread identifier.</param>
        /// <param name="targetGen">Expected thread object generation captured in the handle slot.</param>
        internal static void OnThreadHandleClosedForTaskLocked(uint ownerTaskId, uint threadId, uint targetGen)
        {
            uint* objHead = TryGetObjectHeadPtr(ObjectKind.Thread, threadId);
            if (objHead == null || *objHead == 0u)
            {
                return;
            }
            uint cur = *objHead;
            while (cur != 0u)
            {
                PortBinding* b = GetBindingPtr(cur);
                uint next = b->NextOnObject;
                if (b->OwnerTaskId == ownerTaskId &&
                    (targetGen == 0u || b->WatchedTargetGen == 0u || b->WatchedTargetGen == targetGen))
                {
                    UnlinkAndFreeBindingLocked(cur);
                }
                cur = next;
            }
        }

        /// <summary>Writes one <see cref="EventPortPacket"/> into the destination port's ring VMO via SMAP-clean VmoStore helpers with O(1) duplicate coalescing.</summary>
        /// <param name="b">Active binding whose port receives the notification.</param>
        /// <param name="events">Triggered event flags.</param>
        /// <returns>True when the packet was written, coalesced, or recorded as an overflow.</returns>
        private static bool PushPacketVmoHeldLocked(PortBinding* b, PortEvents events)
        {
            uint portEpId = b->PortEndpointId;
            if (portEpId == 0u || portEpId > (uint)ChannelStore.MaxEndpoints)
            {
                return false;
            }
            ChannelEndpoint* portEp = ChannelStore.GetEndpointPtr(portEpId);
            if (portEp == null || portEp->Active == 0 || portEp->EndpointGeneration != b->PortEndpointGen)
            {
                return false;
            }
            uint capacity = portEp->CapacityPow2;
            ulong requiredBytes = GetRequiredRingBytes(capacity);
            byte* hdr = VmoStore.TryGetPageZeroVirtLocked(portEp->RingVmoId, portEp->RingVmoGeneration, requiredBytes);
            if (hdr == null)
            {
                return false;
            }

            uint capMask = capacity - 1u;
            uint* writeSeqPtr = (uint*)(hdr + 0x00);
            uint* readSeqPtr = (uint*)(hdr + 0x04);
            uint* capMaskPtr = (uint*)(hdr + 0x08);
            uint* overflowPtr = (uint*)(hdr + 0x0C);

            uint writeSeq = KernelPlatform.AtomicLoadAcquireU32(writeSeqPtr);
            uint readSeq = KernelPlatform.AtomicLoadAcquireU32(readSeqPtr);
            uint pending = writeSeq - readSeq;

            ulong* pktWords = stackalloc ulong[2];
            if (b->HasLastSeq != 0 && pending > 0u && pending <= capacity)
            {
                uint age = writeSeq - b->LastWriteSeq;
                if (age > 0u && age <= pending)
                {
                    ulong prevOff = RingHeaderBytes + ((ulong)(b->LastWriteSeq & capMask) * PacketStride);
                    if (VmoStore.ReadBytesByIdLocked(portEp->RingVmoId, prevOff, (byte*)pktWords, PacketStride) == KernelStatus.Ok &&
                        pktWords[0] == b->UserKey &&
                        ((uint)pktWords[1] & (uint)events) == (uint)events)
                    {
                        portEp->SignalPending = 1u;
                        return true;
                    }
                }
            }

            if (pending >= capacity)
            {
                uint overflow = KernelPlatform.AtomicLoadAcquireU32(overflowPtr) + 1u;
                KernelPlatform.AtomicStoreReleaseU32(capMaskPtr, capMask);
                KernelPlatform.AtomicStoreReleaseU32(overflowPtr, overflow);
                portEp->SignalPending = 1u;
                return true;
            }

            pktWords[0] = b->UserKey;
            pktWords[1] = (ulong)(uint)events;
            ulong slotOff = RingHeaderBytes + ((ulong)(writeSeq & capMask) * PacketStride);
            if (VmoStore.WriteBytesByIdLocked(portEp->RingVmoId, slotOff, (byte*)pktWords, PacketStride) != KernelStatus.Ok)
            {
                return false;
            }
            KernelPlatform.AtomicStoreReleaseU32(capMaskPtr, capMask);
            KernelPlatform.AtomicStoreReleaseU32(writeSeqPtr, writeSeq + 1u);
            b->HasLastSeq = 1;
            b->LastWriteSeq = writeSeq;
            portEp->SignalPending = 1u;
            return true;
        }

        /// <summary>Computes the open-addressed hash slot index for a (<paramref name="portEpId"/>, <paramref name="kind"/>, <paramref name="objectId"/>) binding key.</summary>
        /// <param name="portEpId">One-based destination port endpoint identifier.</param>
        /// <param name="kind">Watched object kind.</param>
        /// <param name="objectId">One-based watched object identifier.</param>
        /// <returns>Zero-based starting slot index masked to <see cref="_bindingHashMask"/>.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static uint HashBindingKey(uint portEpId, ObjectKind kind, uint objectId)
        {
            ulong h = ((ulong)portEpId * 0x9E37_79B9_7F4A_7C15UL)
                ^ ((ulong)objectId * 0xBF58_476D_1CE4_E5B9UL)
                ^ ((ulong)(byte)kind * 0x94D0_49BB_1331_11EBUL);
            h ^= h >> 30;
            h *= 0xBF58_476D_1CE4_E5B9UL;
            h ^= h >> 27;
            return (uint)h & _bindingHashMask;
        }

        /// <summary>Inserts an active binding ID into the open-addressed lookup hash table in O(1) expected time.</summary>
        /// <param name="bindingId">One-based binding identifier.</param>
        /// <param name="b">Pointer to the populated active binding descriptor.</param>
        private static void HashInsertLocked(uint bindingId, PortBinding* b)
        {
            uint* table = (uint*)PhysicalAllocator.PhysToVirt(_bindingHashPhys);
            uint slot = HashBindingKey(b->PortEndpointId, (ObjectKind)b->WatchedKind, b->WatchedObjectId);
            while (table[slot] != 0u)
            {
                slot = (slot + 1u) & _bindingHashMask;
            }
            table[slot] = bindingId;
        }

        /// <summary>Removes <paramref name="bindingId"/> from the open-addressed hash table using tombstone-free backward-shift deletion.</summary>
        /// <param name="bindingId">One-based binding identifier.</param>
        /// <param name="b">Pointer to the active binding descriptor prior to clearing its key fields.</param>
        private static void HashRemoveLocked(uint bindingId, PortBinding* b)
        {
            uint* table = (uint*)PhysicalAllocator.PhysToVirt(_bindingHashPhys);
            uint slot = HashBindingKey(b->PortEndpointId, (ObjectKind)b->WatchedKind, b->WatchedObjectId);
            while (table[slot] != 0u)
            {
                if (table[slot] == bindingId)
                {
                    break;
                }
                slot = (slot + 1u) & _bindingHashMask;
            }
            if (table[slot] != bindingId)
            {
                return;
            }

            uint hole = slot;
            uint cur = (hole + 1u) & _bindingHashMask;
            while (table[cur] != 0u)
            {
                uint candId = table[cur];
                PortBinding* cand = GetBindingPtr(candId);
                uint ideal = HashBindingKey(cand->PortEndpointId, (ObjectKind)cand->WatchedKind, cand->WatchedObjectId);
                bool shouldShift = hole < cur
                    ? (ideal <= hole || ideal > cur)
                    : (ideal <= hole && ideal > cur);
                if (shouldShift)
                {
                    table[hole] = candId;
                    hole = cur;
                }
                cur = (cur + 1u) & _bindingHashMask;
            }
            table[hole] = 0u;
        }

        /// <summary>Looks up an existing binding matching (<paramref name="portEpId"/>, <paramref name="kind"/>, <paramref name="objectId"/>) in O(1) expected time.</summary>
        /// <param name="portEpId">One-based destination port endpoint identifier.</param>
        /// <param name="kind">Watched object kind.</param>
        /// <param name="objectId">One-based watched object identifier.</param>
        /// <returns>One-based binding identifier, or 0 if not bound.</returns>
        private static uint FindBindingLocked(uint portEpId, ObjectKind kind, uint objectId)
        {
            if (_bindingHashPhys == 0UL || _bindingHashCap == 0)
            {
                return 0u;
            }
            uint* table = (uint*)PhysicalAllocator.PhysToVirt(_bindingHashPhys);
            uint slot = HashBindingKey(portEpId, kind, objectId);
            while (true)
            {
                uint candId = table[slot];
                if (candId == 0u)
                {
                    return 0u;
                }
                PortBinding* b = GetBindingPtr(candId);
                if (b->Active != 0u &&
                    b->PortEndpointId == portEpId &&
                    (ObjectKind)b->WatchedKind == kind &&
                    b->WatchedObjectId == objectId)
                {
                    return candId;
                }
                slot = (slot + 1u) & _bindingHashMask;
            }
        }

        /// <summary>Pops one binding slot from the free stack and links it into both the watched-object list and the port list.</summary>
        /// <param name="ownerTaskId">One-based task identifier owning the binding.</param>
        /// <param name="portEpId">One-based port endpoint identifier.</param>
        /// <param name="portEpGen">Port endpoint generation.</param>
        /// <param name="kind">Watched object kind.</param>
        /// <param name="objectId">One-based watched object identifier.</param>
        /// <param name="targetGen">Watched object generation.</param>
        /// <param name="eventMask">Effective <see cref="PortEvents"/> mask.</param>
        /// <param name="userKey">Caller correlation key.</param>
        /// <returns>One-based binding identifier, or 0 if the pool is exhausted.</returns>
        private static uint AllocAndLinkBindingLocked(
            uint ownerTaskId,
            uint portEpId,
            uint portEpGen,
            ObjectKind kind,
            uint objectId,
            uint targetGen,
            PortEvents eventMask,
            ulong userKey)
        {
            uint id = _freeHead;
            if (id == 0u || id > (uint)MaxPortBindings)
            {
                return 0u;
            }
            uint* objHead = TryGetObjectHeadPtr(kind, objectId);
            uint* portHead = TryGetPortHeadPtr(portEpId);
            if (objHead == null || portHead == null)
            {
                return 0u;
            }
            PortBinding* b = GetBindingPtr(id);
            _freeHead = b->NextOnObject;
            b->Active = 1u;
            b->OwnerTaskId = ownerTaskId;
            b->PortEndpointId = portEpId;
            b->PortEndpointGen = portEpGen;
            b->WatchedKind = (byte)kind;
            b->EventMask = (byte)eventMask;
            b->HasLastSeq = 0;
            b->Pad0 = 0;
            b->WatchedObjectId = objectId;
            b->WatchedTargetGen = targetGen;
            b->LastWriteSeq = 0u;
            b->UserKey = userKey;
            b->PrevOnObject = 0u;
            b->PrevOnPort = 0u;
            b->Pad1 = 0u;
            b->Pad2 = 0u;

            uint oldObjHead = *objHead;
            b->NextOnObject = oldObjHead;
            if (oldObjHead != 0u)
            {
                GetBindingPtr(oldObjHead)->PrevOnObject = id;
            }
            *objHead = id;

            uint oldPortHead = *portHead;
            b->NextOnPort = oldPortHead;
            if (oldPortHead != 0u)
            {
                GetBindingPtr(oldPortHead)->PrevOnPort = id;
            }
            *portHead = id;
            HashInsertLocked(id, b);

            _activeBindingCount++;
            return id;
        }

        /// <summary>Unlinks every binding targeting destination port <paramref name="portEpId"/>.</summary>
        /// <param name="portEpId">One-based destination port endpoint identifier.</param>
        private static void UnlinkAllForPortLocked(uint portEpId)
        {
            uint* portHead = TryGetPortHeadPtr(portEpId);
            if (portHead == null)
            {
                return;
            }
            while (*portHead != 0u)
            {
                UnlinkAndFreeBindingLocked(*portHead);
            }
        }

        /// <summary>Removes <paramref name="bindingId"/> from both intrusive lists and returns it to the free stack.</summary>
        /// <param name="bindingId">One-based binding identifier.</param>
        private static void UnlinkAndFreeBindingLocked(uint bindingId)
        {
            if (bindingId == 0u || bindingId > (uint)MaxPortBindings)
            {
                return;
            }
            PortBinding* b = GetBindingPtr(bindingId);
            if (b->Active == 0u)
            {
                return;
            }

            uint* objHead = TryGetObjectHeadPtr((ObjectKind)b->WatchedKind, b->WatchedObjectId);
            if (b->PrevOnObject != 0u)
            {
                GetBindingPtr(b->PrevOnObject)->NextOnObject = b->NextOnObject;
            }
            else if (objHead != null && *objHead == bindingId)
            {
                *objHead = b->NextOnObject;
            }
            if (b->NextOnObject != 0u)
            {
                GetBindingPtr(b->NextOnObject)->PrevOnObject = b->PrevOnObject;
            }

            uint* portHead = TryGetPortHeadPtr(b->PortEndpointId);
            if (b->PrevOnPort != 0u)
            {
                GetBindingPtr(b->PrevOnPort)->NextOnPort = b->NextOnPort;
            }
            else if (portHead != null && *portHead == bindingId)
            {
                *portHead = b->NextOnPort;
            }
            if (b->NextOnPort != 0u)
            {
                GetBindingPtr(b->NextOnPort)->PrevOnPort = b->PrevOnPort;
            }

            HashRemoveLocked(bindingId, b);

            b->Active = 0u;
            b->OwnerTaskId = 0u;
            b->PortEndpointId = 0u;
            b->PortEndpointGen = 0u;
            b->WatchedKind = 0;
            b->EventMask = 0;
            b->HasLastSeq = 0;
            b->Pad0 = 0;
            b->WatchedObjectId = 0u;
            b->WatchedTargetGen = 0u;
            b->LastWriteSeq = 0u;
            b->UserKey = 0ul;
            b->PrevOnObject = 0u;
            b->NextOnObject = _freeHead;
            b->PrevOnPort = 0u;
            b->NextOnPort = 0u;
            b->Pad1 = 0u;
            b->Pad2 = 0u;
            _freeHead = bindingId;
            if (_activeBindingCount > 0u)
            {
                _activeBindingCount--;
            }
        }

        /// <summary>Audits intrusive Event Port list consistency, live owner tasks, and port endpoint generations while holding TaskLock.</summary>
        /// <returns>Count of integrity violations detected.</returns>
        internal static ulong AuditBindingsLocked()
        {
            if (_bindingsPhys == 0UL)
            {
                return 0UL;
            }
            ulong violations = 0UL;
            ulong portNodes = 0UL;
            for (uint epId = 1u; epId <= (uint)_endpointCap; epId++)
            {
                uint* head = TryGetPortHeadPtr(epId);
                uint cur = head != null ? *head : 0u;
                uint prev = 0u;
                while (cur != 0u)
                {
                    if (cur > (uint)MaxPortBindings)
                    {
                        violations++;
                        break;
                    }
                    PortBinding* b = GetBindingPtr(cur);
                    if (b->Active == 0u || b->PortEndpointId != epId || b->PrevOnPort != prev)
                    {
                        violations++;
                        break;
                    }
                    ChannelEndpoint* portEp = ChannelStore.GetEndpointPtr(epId);
                    TaskControlBlock* owner = TaskManager.GetTaskById(b->OwnerTaskId);
                    if (portEp == null || portEp->Active == 0 || portEp->EndpointGeneration != b->PortEndpointGen || owner == null || owner->State == TaskState.Free)
                    {
                        violations++;
                    }
                    portNodes++;
                    if (portNodes > (ulong)MaxPortBindings)
                    {
                        violations++;
                        break;
                    }
                    prev = cur;
                    cur = b->NextOnPort;
                }
            }

            ulong objNodes = 0UL;
            objNodes += AuditObjectHeadArrayLocked(ObjectKind.Channel, _endpointCap, ref violations);
            objNodes += AuditObjectHeadArrayLocked(ObjectKind.IrqEvent, _irqCap, ref violations);
            objNodes += AuditObjectHeadArrayLocked(ObjectKind.Thread, _threadCap, ref violations);
            if (portNodes != _activeBindingCount || objNodes != _activeBindingCount)
            {
                violations++;
            }
            return violations;
        }

        /// <summary>Walks one watched-object head array validating doubly linked list integrity and ownership.</summary>
        /// <param name="kind">Object kind associated with the head array.</param>
        /// <param name="cap">Maximum one-based object identifier.</param>
        /// <param name="violations">Running violation accumulator.</param>
        /// <returns>Count of active bindings visited across this array.</returns>
        private static ulong AuditObjectHeadArrayLocked(ObjectKind kind, int cap, ref ulong violations)
        {
            ulong visited = 0UL;
            for (uint objId = 1u; objId <= (uint)cap; objId++)
            {
                uint* head = TryGetObjectHeadPtr(kind, objId);
                uint cur = head != null ? *head : 0u;
                uint prev = 0u;
                while (cur != 0u)
                {
                    if (cur > (uint)MaxPortBindings)
                    {
                        violations++;
                        break;
                    }
                    PortBinding* b = GetBindingPtr(cur);
                    if (b->Active == 0u || (ObjectKind)b->WatchedKind != kind || b->WatchedObjectId != objId || b->PrevOnObject != prev)
                    {
                        violations++;
                        break;
                    }
                    visited++;
                    if (visited > (ulong)MaxPortBindings)
                    {
                        violations++;
                        break;
                    }
                    prev = cur;
                    cur = b->NextOnObject;
                }
            }
            return visited;
        }
    }
}
