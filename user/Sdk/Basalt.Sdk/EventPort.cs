using System;
using System.Runtime.CompilerServices;
using Basalt.Sdk.Abi;

namespace Basalt.Sdk
{
    /// <summary>Safe Ring-3 O(1) Event Port multiplexer built over a Channel endpoint, ring VMO, and frozen Call 9.</summary>
    public sealed class EventPort : IDisposable
    {
        /// <summary>Default packet capacity of an Event Port ring VMO.</summary>
        public const uint DefaultCapacityPow2 = 256U;

        /// <summary>Consumer-side Channel endpoint handle waited on during <see cref="Wait"/>.</summary>
        private ulong _portEp;

        /// <summary>Peer-side Channel endpoint handle used exclusively by <see cref="PostWake"/>.</summary>
        private ulong _wakePeerEp;

        /// <summary>Mapped shared Event Port ring VMO wrapper.</summary>
        private VmoBuffer _ringVmo;

        /// <summary>Power-of-two packet slot capacity.</summary>
        private readonly uint _capacity;

        /// <summary>True when disposing must return the ring VA range to <see cref="BasaltVaAllocator"/>.</summary>
        private readonly bool _ownsVa;

        /// <summary>Initializes an Event Port owning its channel pair and ring VMO.</summary>
        /// <param name="portEp">Consumer-side endpoint handle.</param>
        /// <param name="wakePeerEp">Peer endpoint handle for <see cref="PostWake"/>.</param>
        /// <param name="ringVmo">Mapped ring VMO buffer.</param>
        /// <param name="capacity">Power-of-two packet capacity.</param>
        /// <param name="ownsVa">True when the virtual address was allocated by <see cref="BasaltVaAllocator"/>.</param>
        private EventPort(ulong portEp, ulong wakePeerEp, VmoBuffer ringVmo, uint capacity, bool ownsVa)
        {
            _portEp = portEp;
            _wakePeerEp = wakePeerEp;
            _ringVmo = ringVmo;
            _capacity = capacity;
            _ownsVa = ownsVa;
        }

        /// <summary>Gets the consumer-side Channel endpoint handle bound to this Event Port, or 0 when disposed.</summary>
        public ulong Handle => _portEp;

        /// <summary>Gets the power-of-two packet slot capacity of this Event Port ring.</summary>
        public uint Capacity => _capacity;

        /// <summary>Creates an Event Port using an automatically allocated virtual address from <see cref="BasaltVaAllocator"/>.</summary>
        /// <param name="port">Receives the created <see cref="EventPort"/> on success, or null.</param>
        /// <param name="capacityPow2">Power-of-two ring packet capacity in [4, 65536].</param>
        /// <returns>Signed <see cref="BasaltStatus"/> code.</returns>
        public static BasaltStatus Create(out EventPort port, uint capacityPow2 = DefaultCapacityPow2)
        {
            port = null;
            if (!TryComputeRingBytes(capacityPow2, out ulong ringBytes))
            {
                return BasaltStatus.InvalidArgument;
            }
            ulong va = BasaltVaAllocator.Allocate(ringBytes, 65536UL);
            if (va == 0UL)
            {
                return BasaltStatus.OutOfMemory;
            }
            BasaltStatus st = CreateCore(va, ownsVa: true, capacityPow2, ringBytes, out port);
            if (st != BasaltStatus.Ok)
            {
                BasaltVaAllocator.Release(va, ringBytes);
            }
            return st;
        }

        /// <summary>Creates an Event Port mapping its ring VMO at an explicit 4 KB-aligned virtual address.</summary>
        /// <param name="virtualAddress">Caller-owned 4 KB-aligned virtual base address.</param>
        /// <param name="port">Receives the created <see cref="EventPort"/> on success, or null.</param>
        /// <param name="capacityPow2">Power-of-two ring packet capacity in [4, 65536].</param>
        /// <returns>Signed <see cref="BasaltStatus"/> code.</returns>
        public static BasaltStatus CreateAt(ulong virtualAddress, out EventPort port, uint capacityPow2 = DefaultCapacityPow2)
        {
            port = null;
            if (virtualAddress == 0UL || (virtualAddress & 4095UL) != 0UL || !TryComputeRingBytes(capacityPow2, out ulong ringBytes))
            {
                return BasaltStatus.InvalidArgument;
            }
            return CreateCore(virtualAddress, ownsVa: false, capacityPow2, ringBytes, out port);
        }

        /// <summary>Binds or updates <paramref name="handle"/> on this Event Port with caller correlation key <paramref name="userKey"/>.</summary>
        /// <param name="handle">Channel, IrqEvent, or Thread capability handle with Read rights.</param>
        /// <param name="userKey">Caller-supplied 64-bit correlation key echoed in delivered packets.</param>
        /// <param name="events">Subscribed <see cref="PortEvents"/> mask, or <see cref="PortEvents.None"/> for defaults.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> code.</returns>
        public BasaltStatus Bind(ulong handle, ulong userKey, PortEvents events = PortEvents.None)
        {
            return _portEp == 0UL
                ? BasaltStatus.InvalidHandle
                : BasaltAbi.PortBind(_portEp, handle, events, userKey);
        }

        /// <summary>Unbinds a previously bound capability handle from this Event Port.</summary>
        /// <param name="handle">Bound Channel, IrqEvent, or Thread handle.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> code.</returns>
        public BasaltStatus Unbind(ulong handle)
        {
            return _portEp == 0UL
                ? BasaltStatus.InvalidHandle
                : BasaltAbi.PortUnbind(_portEp, handle);
        }

        /// <summary>Unbinds every watched handle currently attached to this Event Port.</summary>
        /// <returns>Signed <see cref="BasaltStatus"/> code.</returns>
        public BasaltStatus UnbindAll()
        {
            return _portEp == 0UL
                ? BasaltStatus.InvalidHandle
                : BasaltAbi.PortUnbind(_portEp, 0UL);
        }

        /// <summary>Signals this Event Port's peer endpoint to wake a blocked waiter immediately.</summary>
        /// <returns>Signed <see cref="BasaltStatus"/> code.</returns>
        public BasaltStatus PostWake()
        {
            return _wakePeerEp == 0UL
                ? BasaltStatus.InvalidHandle
                : BasaltAbi.RingSignal(_wakePeerEp);
        }

        /// <summary>Attempts to pop one notification packet without blocking, advancing ReadSeq before returning.</summary>
        /// <param name="packet">Receives the dequeued <see cref="EventPortPacket"/> when returning true.</param>
        /// <returns>True when a packet was dequeued, or false when the ring is empty.</returns>
        public bool TryPop(out EventPortPacket packet)
        {
            packet = default;
            if (_ringVmo == null || _ringVmo.MappedAddress == 0UL)
            {
                return false;
            }
            ulong addr = _ringVmo.MappedAddress;
            uint writeSeq = BasaltAbi.ReadU32(addr + 0x00UL);
            uint readSeq = BasaltAbi.ReadU32(addr + 0x04UL);
            if (writeSeq == readSeq)
            {
                return false;
            }
            ulong slotOff = EventPortPacket.RingHeaderBytes + ((ulong)(readSeq & (_capacity - 1U)) * EventPortPacket.PacketStride);
            ulong userKey = BasaltAbi.ReadU64(addr + slotOff);
            uint events = BasaltAbi.ReadU32(addr + slotOff + 8UL);
            BasaltAbi.WriteU32(addr + 0x04UL, readSeq + 1U);
            BasaltAbi.MemoryFence();
            packet = new EventPortPacket(userKey, (PortEvents)events);
            return true;
        }

        /// <summary>Drains up to <paramref name="destination"/>.Length queued packets and consumes any ring overflow flag.</summary>
        /// <param name="destination">Output span receiving drained packets.</param>
        /// <param name="overflowed">Receives true if Ring 0 recorded dropped packets since the prior drain.</param>
        /// <returns>Exact number of packets written into <paramref name="destination"/>.</returns>
        public int Drain(Span<EventPortPacket> destination, out bool overflowed)
        {
            overflowed = false;
            if (_ringVmo == null || _ringVmo.MappedAddress == 0UL)
            {
                return 0;
            }
            ulong addr = _ringVmo.MappedAddress;
            if (BasaltAbi.ReadU32(addr + 0x0CUL) != 0U)
            {
                BasaltAbi.WriteU32(addr + 0x0CUL, 0U);
                BasaltAbi.MemoryFence();
                overflowed = true;
            }
            int drained = 0;
            while (drained < destination.Length && TryPop(out EventPortPacket pkt))
            {
                destination[drained++] = pkt;
            }
            return drained;
        }

        /// <summary>Drains immediately ready packets or blocks ticklessly on this port endpoint until signaled or timed out.</summary>
        /// <param name="timeoutTicks">Relative TSC tick timeout, 0 to poll, or <see cref="BasaltAbi.NoDeadline"/> to wait indefinitely.</param>
        /// <param name="destination">Output span receiving drained packets.</param>
        /// <param name="count">Receives the number of packets placed into <paramref name="destination"/>.</param>
        /// <param name="overflowed">Receives true when Ring 0 recorded dropped packets requiring a fallback scan.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> code.</returns>
        public BasaltStatus Wait(ulong timeoutTicks, Span<EventPortPacket> destination, out int count, out bool overflowed)
        {
            overflowed = false;
            count = 0;
            if (_portEp == 0UL || _ringVmo == null)
            {
                return BasaltStatus.InvalidHandle;
            }
            count = Drain(destination, out overflowed);
            if (count > 0 || overflowed)
            {
                return BasaltStatus.Ok;
            }
            BasaltStatus wSt = BasaltAbi.WaitSetWait(0UL, _portEp, 1UL, WaitMode.Any, timeoutTicks, out _);
            if (wSt != BasaltStatus.Ok)
            {
                return wSt;
            }
            count = Drain(destination, out overflowed);
            return BasaltStatus.Ok;
        }

        /// <summary>Unbinds all watched handles, closes both port endpoints, and unmaps/releases the ring VMO.</summary>
        public void Dispose()
        {
            if (_portEp != 0UL)
            {
                _ = BasaltAbi.PortUnbind(_portEp, 0UL);
                _ = BasaltAbi.CapRevoke(_portEp, 0UL);
                _portEp = 0UL;
            }
            if (_wakePeerEp != 0UL)
            {
                _ = BasaltAbi.CapRevoke(_wakePeerEp, 0UL);
                _wakePeerEp = 0UL;
            }
            if (_ringVmo != null)
            {
                ulong mapVa = _ringVmo.MappedAddress;
                ulong len = _ringVmo.ByteLength;
                _ringVmo.Dispose();
                _ringVmo = null;
                if (_ownsVa && mapVa != 0UL)
                {
                    BasaltVaAllocator.Release(mapVa, len);
                }
            }
        }

        /// <summary>Validates <paramref name="capacityPow2"/> and returns the page-aligned ring VMO byte length.</summary>
        /// <param name="capacityPow2">Requested power-of-two packet capacity.</param>
        /// <param name="ringBytes">Receives the page-rounded byte length.</param>
        /// <returns>True when <paramref name="capacityPow2"/> is valid.</returns>
        private static bool TryComputeRingBytes(uint capacityPow2, out ulong ringBytes)
        {
            ringBytes = 0UL;
            if (capacityPow2 < 4U || capacityPow2 > 65536U || (capacityPow2 & (capacityPow2 - 1U)) != 0U)
            {
                return false;
            }
            ulong raw = EventPortPacket.RingHeaderBytes + ((ulong)capacityPow2 * EventPortPacket.PacketStride);
            ringBytes = BasaltVaAllocator.AlignUp(raw, 4096UL);
            return ringBytes != 0UL;
        }

        /// <summary>Creates and maps the backing ring VMO and creates the Event Port channel pair.</summary>
        /// <param name="virtualAddress">Mapped destination virtual base address.</param>
        /// <param name="ownsVa">True when <see cref="Dispose"/> must release <paramref name="virtualAddress"/>.</param>
        /// <param name="capacityPow2">Validated power-of-two packet capacity.</param>
        /// <param name="ringBytes">Page-aligned ring byte size.</param>
        /// <param name="port">Receives the initialized <see cref="EventPort"/>.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> code.</returns>
        [MethodImpl(MethodImplOptions.NoInlining)]
        private static BasaltStatus CreateCore(ulong virtualAddress, bool ownsVa, uint capacityPow2, ulong ringBytes, out EventPort port)
        {
            port = null;
            BasaltStatus vmoSt = VmoBuffer.CreateAndMap(ringBytes, virtualAddress, MapProt.ReadWrite, out VmoBuffer vmo);
            if (vmoSt != BasaltStatus.Ok)
            {
                return vmoSt;
            }
            BasaltAbi.MemZero(vmo.MappedAddress, ringBytes);
            BasaltAbi.WriteU32(vmo.MappedAddress + 0x08UL, capacityPow2 - 1U);
            BasaltAbi.MemoryFence();

            BasaltStatus chSt = BasaltAbi.ChannelCreate(vmo.Handle, capacityPow2, out ulong portEp, out ulong wakePeerEp);
            if (chSt != BasaltStatus.Ok)
            {
                vmo.Dispose();
                return chSt;
            }
            port = new EventPort(portEp, wakePeerEp, vmo, capacityPow2, ownsVa);
            return BasaltStatus.Ok;
        }
    }
}
