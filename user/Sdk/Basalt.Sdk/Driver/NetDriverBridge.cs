using System;
using Basalt.Sdk.Abi;
using Basalt.Sip.Common;

namespace Basalt.Sdk.Driver
{
    /// <summary>Wraps Basalt's 128 KB shared SPSC L2 Ethernet packet-ring bridge (`DirOpAttachNetLink`) so Ring-3 NIC and Wi-Fi drivers exchange Ethernet II frames without raw ring indexing.</summary>
    public sealed class NetDriverBridge : IDisposable
    {
        /// <summary>Driver-side notification channel endpoint connected to `NET.EXE`.</summary>
        private ulong _notifyEp;

        /// <summary>Backing 4 KB IPC channel VMO handle.</summary>
        private ulong _chanVmo;

        /// <summary>Owned 128 KB `UsbNetRingMagic` packet-ring VMO wrapper.</summary>
        private VmoBuffer _ringVmo;

        /// <summary>True when disposing must release the mapped 128 KB virtual window to <see cref="BasaltVaAllocator"/>.</summary>
        private bool _ownsVa;

        /// <summary>Initializes an attached external Ethernet driver bridge.</summary>
        /// <param name="notifyEp">Driver-side notification channel endpoint.</param>
        /// <param name="chanVmo">Backing 4 KB channel VMO.</param>
        /// <param name="ringVmo">Mapped 128 KB shared packet ring VMO.</param>
        /// <param name="ownsVa">True when the ring virtual window was allocated by <see cref="BasaltVaAllocator"/>.</param>
        private NetDriverBridge(ulong notifyEp, ulong chanVmo, VmoBuffer ringVmo, bool ownsVa)
        {
            _notifyEp = notifyEp;
            _chanVmo = chanVmo;
            _ringVmo = ringVmo;
            _ownsVa = ownsVa;
        }

        /// <summary>Gets the waitable notification channel endpoint handle suitable for <see cref="BasaltServiceHost.AddWaitHandle"/>.</summary>
        public ulong NotifyHandle => _notifyEp;

        /// <summary>Gets a value indicating whether the bridge is currently attached to `NET.EXE`.</summary>
        public bool IsAttached => _notifyEp != 0UL && _ringVmo != null && _ringVmo.IsMapped;

        /// <summary>Allocates a 128 KB shared Ethernet ring and attaches it to `NET.EXE` via `DirOpAttachNetLink`.</summary>
        /// <param name="directory">Connected `SUP.DIR` session (requires `pci.network` capability).</param>
        /// <param name="mac48">48-bit station Ethernet MAC address packed little-endian.</param>
        /// <param name="vendorDeviceId">Packed `(deviceId &lt;&lt; 16) | vendorId` reported to `NET.EXE`.</param>
        /// <param name="bridge">Receives the attached <see cref="NetDriverBridge"/> on success, or null.</param>
        /// <param name="ringVirtualBase">Optional explicit virtual base (0 allocates automatically via <see cref="BasaltVaAllocator"/>).</param>
        /// <returns>Signed RPC status code (0 on success, `RpcErrExists` if another NIC is already bound).</returns>
        public static int TryAttach(
            ServiceSession directory,
            ulong mac48,
            ulong vendorDeviceId,
            out NetDriverBridge bridge,
            ulong ringVirtualBase = 0UL)
        {
            bridge = null;
            if (directory == null || !directory.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }

            bool ownsVa = ringVirtualBase == 0UL;
            ulong va = ownsVa ? BasaltVaAllocator.Allocate(InputNetworkProtocol.UsbNetRingVmoBytes, 65536UL) : ringVirtualBase;
            if (va == 0UL)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }

            if (VmoBuffer.CreateAndMap(InputNetworkProtocol.UsbNetRingVmoBytes, va, MapProt.ReadWrite, out VmoBuffer ringVmo) != BasaltStatus.Ok)
            {
                if (ownsVa)
                {
                    BasaltVaAllocator.Release(va, InputNetworkProtocol.UsbNetRingVmoBytes);
                }
                return SipServiceProtocol.RpcErrNoSpace;
            }

            if (BasaltAbi.VmoCreate(4096UL, out ulong chanVmo) != BasaltStatus.Ok ||
                BasaltAbi.ChannelCreate(chanVmo, 16UL, out ulong netEp, out ulong localEp) != BasaltStatus.Ok ||
                ringVmo.GrantReadWrite(out ulong netGrant) != BasaltStatus.Ok)
            {
                if (chanVmo != 0UL)
                {
                    _ = BasaltAbi.CapRevoke(chanVmo, 1UL);
                }
                ringVmo.Dispose();
                if (ownsVa)
                {
                    BasaltVaAllocator.Release(va, InputNetworkProtocol.UsbNetRingVmoBytes);
                }
                return SipServiceProtocol.RpcErrNoSpace;
            }

            ulong ringAddr = ringVmo.MappedAddress;
            BasaltAbi.MemZero(ringAddr, 4096UL);
            BasaltAbi.WriteU64(ringAddr + 0x00UL, InputNetworkProtocol.UsbNetRingMagic);
            BasaltAbi.WriteU32(ringAddr + 0x08UL, 0U);
            BasaltAbi.WriteU32(ringAddr + 0x0CUL, 0U);
            BasaltAbi.WriteU32(ringAddr + 0x10UL, 0U);
            BasaltAbi.WriteU32(ringAddr + 0x14UL, 0U);
            BasaltAbi.MemoryFence();

            if (!directory.SendHandle(netEp))
            {
                _ = BasaltAbi.CapRevoke(netEp, 0UL);
                _ = BasaltAbi.CapRevoke(netGrant, 1UL);
                _ = BasaltAbi.CapRevoke(localEp, 0UL);
                _ = BasaltAbi.CapRevoke(chanVmo, 1UL);
                ringVmo.Dispose();
                if (ownsVa)
                {
                    BasaltVaAllocator.Release(va, InputNetworkProtocol.UsbNetRingVmoBytes);
                }
                return SipServiceProtocol.RpcErrPeerClosed;
            }
            if (!directory.SendHandle(netGrant))
            {
                _ = BasaltAbi.CapRevoke(netGrant, 1UL);
                _ = BasaltAbi.CapRevoke(localEp, 0UL);
                _ = BasaltAbi.CapRevoke(chanVmo, 1UL);
                ringVmo.Dispose();
                if (ownsVa)
                {
                    BasaltVaAllocator.Release(va, InputNetworkProtocol.UsbNetRingVmoBytes);
                }
                return SipServiceProtocol.RpcErrPeerClosed;
            }

            RpcReply reply = directory.Call(SipServiceProtocol.DirOpAttachNetLink, 0U, mac48, vendorDeviceId);
            if (!reply.IsOk)
            {
                _ = BasaltAbi.CapRevoke(localEp, 0UL);
                _ = BasaltAbi.CapRevoke(chanVmo, 1UL);
                ringVmo.Dispose();
                if (ownsVa)
                {
                    BasaltVaAllocator.Release(va, InputNetworkProtocol.UsbNetRingVmoBytes);
                }
                return reply.Status;
            }

            bridge = new NetDriverBridge(localEp, chanVmo, ringVmo, ownsVa);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Attaches a 128 KB shared Ethernet ring to `NET.EXE` via `DirOpAttachNetLink` and returns the bridge, or null on error.</summary>
        /// <param name="directory">Connected `SUP.DIR` session.</param>
        /// <param name="mac48">48-bit Ethernet MAC address.</param>
        /// <param name="vendorDeviceId">Packed vendor/device identifier.</param>
        /// <param name="ringVirtualBase">Optional explicit virtual base (0 allocates automatically).</param>
        /// <param name="status">Receives the signed RPC status code.</param>
        /// <returns>Attached <see cref="NetDriverBridge"/>, or null on failure.</returns>
        public static NetDriverBridge AttachOrNull(
            ServiceSession directory,
            ulong mac48,
            ulong vendorDeviceId,
            ulong ringVirtualBase,
            out int status)
        {
            status = TryAttach(directory, mac48, vendorDeviceId, out NetDriverBridge bridge, ringVirtualBase);
            return status == SipServiceProtocol.RpcOk ? bridge : null;
        }

        /// <summary>Pops one outbound Ethernet II frame queued by `NET.EXE` into <paramref name="destination"/>.</summary>
        /// <param name="destination">Target mutable byte span (at least 1522 bytes recommended).</param>
        /// <param name="frameLength">Receives the Ethernet frame byte length.</param>
        /// <returns>True when an outbound frame was dequeued.</returns>
        public bool TryPopTxFrame(Span<byte> destination, out int frameLength)
        {
            frameLength = 0;
            if (!IsAttached)
            {
                return false;
            }
            ulong ringAddr = _ringVmo.MappedAddress;
            BasaltAbi.MemoryFence();
            uint txRead = BasaltAbi.ReadU32(ringAddr + 0x14UL);
            uint txWrite = BasaltAbi.ReadU32(ringAddr + 0x10UL);
            while (txRead != txWrite)
            {
                uint slot = txRead & InputNetworkProtocol.UsbNetSlotMask;
                ulong slotAddr = ringAddr + InputNetworkProtocol.UsbNetTxRingOffset + ((ulong)slot * InputNetworkProtocol.UsbNetSlotStride);
                int len = (int)BasaltAbi.ReadU32(slotAddr + 0x00UL);
                txRead++;
                if (len >= 14 && len <= 1522 && len <= destination.Length)
                {
                    for (int i = 0; i < len; i++)
                    {
                        destination[i] = BasaltAbi.ReadU8(slotAddr + 0x10UL + (ulong)i);
                    }
                    frameLength = len;
                    BasaltAbi.WriteU32(ringAddr + 0x14UL, txRead);
                    BasaltAbi.MemoryFence();
                    return true;
                }
                BasaltAbi.WriteU32(ringAddr + 0x14UL, txRead);
                BasaltAbi.MemoryFence();
            }
            return false;
        }

        /// <summary>Submits one inbound Ethernet II frame into the RX ring and wakes `NET.EXE`.</summary>
        /// <param name="frame">Ethernet II frame bytes (`14..1522` bytes).</param>
        /// <returns>True when the frame was enqueued cleanly.</returns>
        public bool TryPushRxFrame(ReadOnlySpan<byte> frame)
        {
            if (!IsAttached || frame.Length < 14 || frame.Length > 1522)
            {
                return false;
            }
            ulong ringAddr = _ringVmo.MappedAddress;
            BasaltAbi.MemoryFence();
            uint rxWrite = BasaltAbi.ReadU32(ringAddr + 0x08UL);
            uint rxRead = BasaltAbi.ReadU32(ringAddr + 0x0CUL);
            if ((rxWrite - rxRead) >= InputNetworkProtocol.UsbNetSlotCount)
            {
                return false;
            }
            uint slot = rxWrite & InputNetworkProtocol.UsbNetSlotMask;
            ulong slotAddr = ringAddr + InputNetworkProtocol.UsbNetRxRingOffset + ((ulong)slot * InputNetworkProtocol.UsbNetSlotStride);
            BasaltAbi.WriteU32(slotAddr + 0x00UL, (uint)frame.Length);
            BasaltAbi.WriteU32(slotAddr + 0x04UL, 0U);
            BasaltAbi.WriteU64(slotAddr + 0x08UL, 0UL);
            for (int i = 0; i < frame.Length; i++)
            {
                BasaltAbi.WriteU8(slotAddr + 0x10UL + (ulong)i, frame[i]);
            }
            BasaltAbi.MemoryFence();
            BasaltAbi.WriteU32(ringAddr + 0x08UL, rxWrite + 1U);
            BasaltAbi.MemoryFence();
            _ = BasaltAbi.RingSignal(_notifyEp);
            return true;
        }

        /// <summary>Pops one outbound Ethernet II frame queued by `NET.EXE` into byte array <paramref name="destination"/>.</summary>
        /// <param name="destination">Target byte array (at least 1522 bytes recommended).</param>
        /// <param name="frameLength">Receives the Ethernet frame byte length.</param>
        /// <returns>True when an outbound frame was dequeued.</returns>
        public unsafe bool TryPopTxFrame(byte[] destination, out int frameLength)
        {
            frameLength = 0;
            if (destination == null || destination.Length == 0)
            {
                return false;
            }
            fixed (byte* ptr = destination)
            {
                return TryPopTxFrame(new Span<byte>(ptr, destination.Length), out frameLength);
            }
        }

        /// <summary>Submits one inbound Ethernet II frame from byte array <paramref name="frame"/> into the RX ring and wakes `NET.EXE`.</summary>
        /// <param name="frame">Source Ethernet frame byte array.</param>
        /// <param name="offset">Starting byte offset inside <paramref name="frame"/>.</param>
        /// <param name="length">Frame byte length (`14..1522`).</param>
        /// <returns>True when the frame was enqueued cleanly.</returns>
        public unsafe bool TryPushRxFrame(byte[] frame, int offset, int length)
        {
            if (frame == null || offset < 0 || length < 14 || (offset + length) > frame.Length)
            {
                return false;
            }
            fixed (byte* ptr = frame)
            {
                return TryPushRxFrame(new ReadOnlySpan<byte>(ptr + offset, length));
            }
        }

        /// <summary>Detaches from `NET.EXE`, unmaps the 128 KB packet ring, and closes all handles.</summary>
        public void Dispose()
        {
            if (_notifyEp != 0UL)
            {
                _ = BasaltAbi.CapRevoke(_notifyEp, 0UL);
                _notifyEp = 0UL;
            }
            if (_chanVmo != 0UL)
            {
                _ = BasaltAbi.CapRevoke(_chanVmo, 1UL);
                _chanVmo = 0UL;
            }
            if (_ringVmo != null)
            {
                ulong va = _ringVmo.MappedAddress;
                _ringVmo.Dispose();
                _ringVmo = null;
                if (_ownsVa && va != 0UL)
                {
                    BasaltVaAllocator.Release(va, InputNetworkProtocol.UsbNetRingVmoBytes);
                }
            }
            _ownsVa = false;
        }
    }
}
