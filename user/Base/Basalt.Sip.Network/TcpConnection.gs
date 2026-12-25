package Basalt.Sip.Network

import Basalt.Sip.Common

/// Reliable concurrent multi-socket dual-stack IPv4 and IPv6 RFC 9293 TCP engine supporting up to 8 active client and listening sockets, 250 ms tickless RTO retransmission, per-socket 64 KB RX rings and 4-slot out-of-order reassembly, and clean FIN/RST teardown.
public shared class TcpConnection {
    /// Maximum concurrent TCP sockets (slot 0 reserved for internal TLS/HTTPS callers, slots 1..7 for concurrent client and listener handles).
    public const MaxSockets int32 = 8

    /// Socket state indicating an unused or closed slot.
    private const StateClosed uint32 = 0U

    /// Socket state indicating an outbound SYN was transmitted and SYN-ACK is pending.
    private const StateSynSent uint32 = 1U

    /// Socket state indicating a full 3-way handshake completed and stream I/O is active.
    private const StateEstablished uint32 = 2U

    /// Socket state indicating a passive listening socket accepting inbound SYN handshakes.
    private const StateListen uint32 = 3U

    /// Socket state indicating an inbound SYN was answered with SYN-ACK and final ACK is pending.
    private const StateSynReceived uint32 = 4U

    /// Socket state indicating an inbound 3-way handshake completed and awaits caller acceptance.
    private const StateAcceptedReady uint32 = 5U

    /// Virtual base address of the 640 KB multi-socket TCP RX ring and reorder VMO (8 slots x 80 KB).
    private const WorkVaddr uint64 = 0x0000008001800000UL

    /// Total byte size of the multi-socket TCP work VMO (640 KB).
    private const WorkVmoBytes uint64 = 655360UL

    /// Per-socket byte stride inside <see cref="WorkVaddr"/> (80 KB = 64 KB RX ring + 8 KB OOO + 8 KB reserve).
    private const SlotStride uint64 = 81920UL

    /// Size of each per-socket in-order circular RX stream buffer (64 KB, power of two).
    private const RxRingSize uint32 = 65536U

    /// Index mask for each 64 KB circular RX stream buffer.
    private const RxRingMask uint32 = 65535U

    /// Base offset inside each socket slice for its 4-slot out-of-order reorder buffer (4 x 2 KB).
    private const OffOooBase uint64 = 0x10000UL

    /// Maximum payload bytes stored in one out-of-order reorder slot.
    private const OooSlotStride uint64 = 2048UL

    /// Number of out-of-order reorder slots per TCP socket.
    private const OooSlotCount int32 = 4

    /// Maximum TCP payload bytes transmitted in a single IPv4 segment.
    private const MaxSegPayloadIpv4 uint32 = 1400U

    /// Maximum TCP payload bytes transmitted in a single IPv6 segment.
    private const MaxSegPayloadIpv6 uint32 = 1380U

    /// Retransmission timeout in milliseconds for unacknowledged SYN or data segments.
    private const RtoMs uint64 = 250UL

    /// Maximum age in milliseconds for half-open inbound StateSynReceived sockets before eviction.
    private const SynRecvTimeoutMs uint64 = 3000UL

    /// Maximum concurrent inbound half-open StateSynReceived sockets, strictly below the 7 user slots so outbound and listener sockets cannot be starved.
    private const MaxSynBacklog int32 = 4

    /// True while internal slot 0 TCP connection is established and not locally closed.
    public var IsConnected bool = false

    /// True once the remote peer on internal slot 0 sent FIN or RST and preceding bytes have been buffered.
    public var PeerClosed bool = false

    /// True if the remote peer on internal slot 0 aborted the connection with RST.
    public var PeerReset bool = false

    /// Backing 640 KB VMO handle for all 8 socket RX stream rings and out-of-order reorder buffers.
    private var _workVmo uint64 = 0UL

    /// Monotonic initial sequence number seed incremented per connection.
    private var _isnSeed uint32 = 0x10203040U

    /// Per-socket TCP state machine codes.
    private var _state[]uint32 = [8]uint32{}

    /// Per-socket owning client session index (-1 for internal slot 0).
    private var _ownerClient[]int32 = [8]int32{}

    /// Non-zero when the socket carries IPv6 rather than IPv4.
    private var _isIpv6[]uint32 = [8]uint32{}

    /// Resolved 48-bit next-hop Ethernet MAC address per socket.
    private var _dstMac[]uint64 = [8]uint64{}

    /// Remote IPv4 address per socket.
    private var _dstIp4[]uint32 = [8]uint32{}

    /// Local source IPv6 upper 64 bits per socket.
    private var _srcIp6Hi[]uint64 = [8]uint64{}

    /// Local source IPv6 lower 64 bits per socket.
    private var _srcIp6Lo[]uint64 = [8]uint64{}

    /// Remote destination IPv6 upper 64 bits per socket.
    private var _dstIp6Hi[]uint64 = [8]uint64{}

    /// Remote destination IPv6 lower 64 bits per socket.
    private var _dstIp6Lo[]uint64 = [8]uint64{}

    /// Local TCP port per socket.
    private var _localPort[]uint16 = [8]uint16{}

    /// Remote TCP port per socket.
    private var _dstPort[]uint16 = [8]uint16{}

    /// Next outbound TCP sequence number per socket.
    private var _sndNxt[]uint32 = [8]uint32{}

    /// Highest outbound sequence number acknowledged by the remote peer per socket.
    private var _sndUna[]uint32 = [8]uint32{}

    /// Next expected inbound TCP sequence number per socket.
    private var _rcvNxt[]uint32 = [8]uint32{}

    /// RX circular stream read cursor per socket.
    private var _rxRead[]uint32 = [8]uint32{}

    /// TSC expiration deadline for half-open inbound StateSynReceived sockets (0 when inactive).
    private var _synRecvDeadline[]uint64 = [8]uint64{}

    /// RX circular stream write cursor per socket.
    private var _rxWrite[]uint32 = [8]uint32{}

    /// Non-zero once the remote peer sent FIN or RST on the socket.
    private var _peerClosed[]uint32 = [8]uint32{}

    /// Non-zero if the remote peer aborted the socket with RST.
    private var _peerReset[]uint32 = [8]uint32{}

    /// Parent listening socket index for inbound accepted child sockets (-1 if outbound or listener).
    private var _parentListener[]int32 = [8]int32{}

    /// Flattened valid flags for all 8 x 4 out-of-order reorder slots.
    private var _oooValid[]uint32 = [32]uint32{}

    /// Flattened TCP sequence numbers for all 8 x 4 out-of-order reorder slots.
    private var _oooSeq[]uint32 = [32]uint32{}

    /// Flattened payload byte lengths for all 8 x 4 out-of-order reorder slots.
    private var _oooLen[]uint32 = [32]uint32{}

    /// Flattened FIN flags for all 8 x 4 out-of-order reorder slots.
    private var _oooFin[]uint32 = [32]uint32{}

    /// Ensures the 640 KB multi-socket TCP working VMO is created and mapped.
    /// @returns True when the working VMO is mapped and ready.
    public func EnsureInitialized() bool {
        if _workVmo != 0UL {
            return true
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(WorkVmoBytes, out _workVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _workVmo,
            WorkVaddr,
            0UL,
            WorkVmoBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if _workVmo != 0UL {
                let _ = SipAbi.CapRevoke(_workVmo, 1UL)
                _workVmo = 0UL
            }
            return false
        }
        var s int32 = 0
        while s < MaxSockets {
            ResetSlotState(s)
            s = s + 1
        }
        return true
    }

    /// Unmaps and revokes the 640 KB multi-socket TCP working VMO during NET.EXE shutdown.
    public func Shutdown() void {
        var s int32 = 0
        while s < MaxSockets {
            ResetSlotState(s)
            s = s + 1
        }
        SyncSlot0Flags()
        if _workVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _workVmo, WorkVaddr, 0UL, WorkVmoBytes)
            let _ = SipAbi.CapRevoke(_workVmo, 1UL)
            _workVmo = 0UL
        }
    }

    /// Establishes an internal slot-0 IPv4 TCP connection to (<paramref name="dstIp"/>, <paramref name="dstPort"/>).
    /// @param dstIp Destination IPv4 address.
    /// @param localPort Source TCP port.
    /// @param dstPort Destination TCP port.
    /// @returns True when the 3-way TCP handshake completed.
    public func Connect(dstIp uint32, localPort uint16, dstPort uint16) bool ->
    ConnectSlotIpv4(0, -1, dstIp, localPort, dstPort)

    /// Establishes an internal slot-0 IPv6 TCP connection to (<paramref name="dstHi"/>, <paramref name="dstLo"/>, <paramref name="dstPort"/>).
    /// @param dstHi Upper 64 bits of destination IPv6 address.
    /// @param dstLo Lower 64 bits of destination IPv6 address.
    /// @param localPort Source TCP port.
    /// @param dstPort Destination TCP port.
    /// @returns True when the 3-way IPv6 TCP handshake completed.
    public func ConnectIpv6(dstHi uint64, dstLo uint64, localPort uint16, dstPort uint16) bool ->
    ConnectSlotIpv6(0, -1, dstHi, dstLo, localPort, dstPort)

    /// Reliably transmits all <paramref name="byteLen"/> bytes over internal slot 0.
    /// @param srcAddr Mapped readable source virtual address.
    /// @param byteLen Exact byte count to transmit.
    /// @returns True when every byte was acknowledged by the peer.
    public func SendAll(srcAddr uint64, byteLen uint32) bool ->
    SendAllSlot(0, srcAddr, byteLen)

    /// Returns the number of unread in-order bytes currently buffered on internal slot 0.
    /// @returns Buffered unread byte count.
    public func BufferedRxBytes() uint32 ->
    BufferedRxBytesSlot(0)

    /// Reads up to <paramref name="maxLen"/> bytes from internal slot 0 into <paramref name="dstAddr"/>.
    /// @param dstAddr Mapped writable destination address.
    /// @param maxLen Maximum byte count to read.
    /// @param timeoutMs Maximum wait time in milliseconds when no bytes are buffered.
    /// @param outRead Receives the exact number of bytes copied (0 on clean EOF).
    /// @returns True on data read or clean peer EOF, false on timeout or reset before any data.
    public func ReadAvailable(dstAddr uint64, maxLen uint32, timeoutMs uint64, out outRead uint32) bool ->
    ReadAvailableSlot(0, dstAddr, maxLen, timeoutMs, out outRead)

    /// Reads exactly <paramref name="exactLen"/> bytes from internal slot 0 before <paramref name="timeoutMs"/> elapses.
    /// @param dstAddr Mapped writable destination address.
    /// @param exactLen Required exact byte length.
    /// @param timeoutMs Maximum total wait budget in milliseconds.
    /// @returns True when all <paramref name="exactLen"/> bytes were received.
    public func ReadExact(dstAddr uint64, exactLen uint32, timeoutMs uint64) bool ->
    ReadExactSlot(0, dstAddr, exactLen, timeoutMs)

    /// Performs a clean TCP FIN-ACK teardown on internal slot 0.
    public func Close() void {
        CloseSlot(0)
    }

    /// Allocates a concurrent user socket slot (1..7) and establishes an outbound IPv4 TCP connection.
    /// @param ownerClient Owning client session slot index.
    /// @param dstIp Destination IPv4 address.
    /// @param localPort Requested local TCP port (0 allocates an ephemeral port).
    /// @param dstPort Destination TCP port.
    /// @returns Allocated socket slot index (1..7), or -1 on error.
    public func OpenClientIpv4(ownerClient int32, dstIp uint32, localPort uint16, dstPort uint16) int32 {
        if !EnsureInitialized() {
            return -1
        }
        let slot = AllocUserSlot()
        if slot < 0 {
            return -1
        }
        let lport = if localPort == 0U {
            IpStackState.AllocEphemeralPort()
        } else {
            localPort
        }
        if !ConnectSlotIpv4(slot, ownerClient, dstIp, lport, dstPort) {
            ResetSlotState(slot)
            return -1
        }
        return slot
    }

    /// Allocates a concurrent user socket slot (1..7) and establishes an outbound IPv6 TCP connection.
    /// @param ownerClient Owning client session slot index.
    /// @param dstHi Upper 64 bits of destination IPv6 address.
    /// @param dstLo Lower 64 bits of destination IPv6 address.
    /// @param localPort Requested local TCP port (0 allocates an ephemeral port).
    /// @param dstPort Destination TCP port.
    /// @returns Allocated socket slot index (1..7), or -1 on error.
    public func OpenClientIpv6(ownerClient int32, dstHi uint64, dstLo uint64, localPort uint16, dstPort uint16) int32 {
        if !EnsureInitialized() {
            return -1
        }
        let slot = AllocUserSlot()
        if slot < 0 {
            return -1
        }
        let lport = if localPort == 0U {
            IpStackState.AllocEphemeralPort()
        } else {
            localPort
        }
        if !ConnectSlotIpv6(slot, ownerClient, dstHi, dstLo, lport, dstPort) {
            ResetSlotState(slot)
            return -1
        }
        return slot
    }

    /// Allocates a concurrent listening TCP socket bound to <paramref name="localPort"/> (accepting both IPv4 and IPv6 connections).
    /// @param ownerClient Owning client session slot index.
    /// @param localPort Local TCP port to listen on (1..65535).
    /// @returns Allocated listener socket slot index (1..7), or -1 if unavailable.
    public func Listen(ownerClient int32, localPort uint16) int32 {
        if !EnsureInitialized() || localPort == 0U {
            return -1
        }
        var s int32 = 1
        while s < MaxSockets {
            if _state[s] == StateListen && _localPort[s] == localPort {
                return -1
            }
            s = s + 1
        }
        let slot = AllocUserSlot()
        if slot < 0 {
            return -1
        }
        ResetSlotState(slot)
        _state[slot] = StateListen
        _ownerClient[slot] = ownerClient
        _localPort[slot] = localPort
        return slot
    }

    /// Waits up to <paramref name="timeoutMs"/> for an inbound TCP connection to complete its 3-way handshake on <paramref name="listenerSlot"/> and returns the accepted child socket handle.
    /// @param listenerSlot Listening socket slot index (1..7).
    /// @param timeoutMs Maximum wait time in milliseconds.
    /// @param outPeerIp4 Receives peer IPv4 address when IPv4.
    /// @param outPeerPort Receives peer TCP port.
    /// @param outIsIpv6 Receives true when the accepted connection used IPv6.
    /// @param outPeerHi Receives peer IPv6 upper 64 bits when IPv6.
    /// @param outPeerLo Receives peer IPv6 lower 64 bits when IPv6.
    /// @returns Accepted child socket slot index (1..7), or -1 on timeout or invalid listener.
    public func Accept(
        listenerSlot int32,
        timeoutMs uint64,
        out outPeerIp4 uint32,
        out outPeerPort uint16,
        out outIsIpv6 bool,
        out outPeerHi uint64,
        out outPeerLo uint64
    ) int32 {
        outPeerIp4 = 0U
        outPeerPort = 0U
        outIsIpv6 = false
        outPeerHi = 0UL
        outPeerLo = 0UL
        if listenerSlot < 1 || listenerSlot >= MaxSockets || _state[listenerSlot] != StateListen {
            return -1
        }
        let tscPerMs = NetLinkManager.TscHz / 1000UL
        let deadline = SipAbi.ReadTsc() + (timeoutMs * tscPerMs)
        while true {
            var c int32 = 1
            while c < MaxSockets {
                if _state[c] == StateAcceptedReady && _parentListener[c] == listenerSlot {
                    _state[c] = StateEstablished
                    _parentListener[c] = -1
                    outPeerIp4 = _dstIp4[c]
                    outPeerPort = _dstPort[c]
                    outIsIpv6 = _isIpv6[c] != 0U
                    outPeerHi = _dstIp6Hi[c]
                    outPeerLo = _dstIp6Lo[c]
                    return c
                }
                c = c + 1
            }
            let now = SipAbi.ReadTsc()
            if now >= deadline {
                return -1
            }
            let remMs = ((deadline - now) / tscPerMs) + 1UL
            let _ = PumpOneRx(remMs)
        }
        return -1
    }

    /// Returns true when <paramref name="slot"/> is an active user socket owned by <paramref name="ownerClient"/>.
    /// @param slot Socket slot index.
    /// @param ownerClient Client session slot index.
    /// @returns True when owned and active.
    public func IsSlotOwnedBy(slot int32, ownerClient int32) bool {
        if slot < 1 || slot >= MaxSockets {
            return false
        }
        return _state[slot] != StateClosed && _ownerClient[slot] == ownerClient
    }

    /// Returns true when <paramref name="slot"/> is currently in the established data-transfer state.
    /// @param slot Socket slot index.
    /// @returns True when established.
    public func IsSlotEstablished(slot int32) bool {
        if slot < 0 || slot >= MaxSockets {
            return false
        }
        return _state[slot] == StateEstablished
    }

    /// Closes all active user sockets owned by <paramref name="ownerClient"/> when that client disconnects.
    /// @param ownerClient Disconnecting client session index.
    public func CloseAllForClient(ownerClient int32) void {
        var s int32 = 1
        while s < MaxSockets {
            if _state[s] != StateClosed && _ownerClient[s] == ownerClient {
                CloseSlot(s)
            }
            s = s + 1
        }
    }

    /// Reliably transmits all <paramref name="byteLen"/> bytes on <paramref name="slot"/> with 250 ms RTO retransmission.
    /// @param slot Socket slot index (0..7).
    /// @param srcAddr Mapped readable source virtual address.
    /// @param byteLen Exact byte count to transmit.
    /// @returns True when every byte was acknowledged by the peer.
    public func SendAllSlot(slot int32, srcAddr uint64, byteLen uint32) bool {
        if slot < 0 || slot >= MaxSockets || _state[slot] != StateEstablished || _peerReset[slot] != 0U {
            return false
        }
        let mss = if _isIpv6[slot] != 0U {
            MaxSegPayloadIpv6
        } else {
            MaxSegPayloadIpv4
        }
        var sent uint32 = 0U
        while sent < byteLen {
            let chunk = if (byteLen - sent) > mss {
                mss
            } else {
                byteLen - sent
            }
            let segSeq = _sndNxt[slot]
            let segEnd = segSeq + chunk
            let segPtr = srcAddr + uint64(sent)
            _sndNxt[slot] = segEnd

            var acked = false
            var attempt uint32 = 0U
            while !acked && attempt < 6U {
                if !SendSegmentSlot(slot, segSeq, _rcvNxt[slot], 0x18U, segPtr, chunk) {
                    return false
                }
                let tscPerMs = NetLinkManager.TscHz / 1000UL
                let deadline = SipAbi.ReadTsc() + (RtoMs * tscPerMs)
                while !acked && SipAbi.ReadTsc() < deadline {
                    if int32(_sndUna[slot] - segEnd) >= 0 {
                        acked = true
                        break
                    }
                    if _peerReset[slot] != 0U {
                        return false
                    }
                    let remMs = ((deadline - SipAbi.ReadTsc()) / tscPerMs) + 1UL
                    let _ = PumpOneRx(remMs)
                    if int32(_sndUna[slot] - segEnd) >= 0 {
                        acked = true
                    }
                }
                attempt = attempt + 1U
            }
            if !acked {
                return false
            }
            sent = sent + chunk
        }
        return true
    }

    /// Returns the number of unread in-order bytes buffered in <paramref name="slot"/>'s RX stream ring.
    /// @param slot Socket slot index (0..7).
    /// @returns Buffered unread byte count.
    public func BufferedRxBytesSlot(slot int32) uint32 {
        if slot < 0 || slot >= MaxSockets {
            return 0U
        }
        return _rxWrite[slot] - _rxRead[slot]
    }

    /// Reads up to <paramref name="maxLen"/> bytes from <paramref name="slot"/> into <paramref name="dstAddr"/>, waiting up to <paramref name="timeoutMs"/> if empty.
    /// @param slot Socket slot index (0..7).
    /// @param dstAddr Mapped writable destination address.
    /// @param maxLen Maximum byte count to read.
    /// @param timeoutMs Maximum wait budget in milliseconds.
    /// @param outRead Receives the exact number of bytes copied (0 on clean EOF).
    /// @returns True on data read or clean peer EOF, false on timeout or reset before data.
    public func ReadAvailableSlot(
        slot int32,
        dstAddr uint64,
        maxLen uint32,
        timeoutMs uint64,
        out outRead uint32
    ) bool {
        outRead = 0U
        if slot < 0 || slot >= MaxSockets || _state[slot] != StateEstablished {
            return false
        }
        if maxLen == 0U {
            return true
        }
        let tscPerMs = NetLinkManager.TscHz / 1000UL
        let deadline = SipAbi.ReadTsc() + (timeoutMs * tscPerMs)
        while BufferedRxBytesSlot(slot) == 0U && _peerClosed[slot] == 0U {
            let now = SipAbi.ReadTsc()
            if now >= deadline {
                return false
            }
            let remMs = ((deadline - now) / tscPerMs) + 1UL
            let _ = PumpOneRx(remMs)
        }
        let avail = BufferedRxBytesSlot(slot)
        if avail == 0U {
            return _peerReset[slot] == 0U
        }
        let take = if avail < maxLen {
            avail
        } else {
            maxLen
        }
        PopRxRingSlot(slot, dstAddr, take)
        outRead = take
        return true
    }

    /// Reads exactly <paramref name="exactLen"/> bytes from <paramref name="slot"/> before <paramref name="timeoutMs"/> elapses.
    /// @param slot Socket slot index (0..7).
    /// @param dstAddr Mapped writable destination address.
    /// @param exactLen Required exact byte length.
    /// @param timeoutMs Maximum total wait budget in milliseconds.
    /// @returns True when all <paramref name="exactLen"/> bytes were received.
    public func ReadExactSlot(slot int32, dstAddr uint64, exactLen uint32, timeoutMs uint64) bool {
        if slot < 0 || slot >= MaxSockets || _state[slot] != StateEstablished {
            return false
        }
        var got uint32 = 0U
        let tscPerMs = NetLinkManager.TscHz / 1000UL
        let deadline = SipAbi.ReadTsc() + (timeoutMs * tscPerMs)
        while got < exactLen {
            let avail = BufferedRxBytesSlot(slot)
            if avail > 0U {
                let take = if avail < (exactLen - got) {
                    avail
                } else {
                    exactLen - got
                }
                PopRxRingSlot(slot, dstAddr + uint64(got), take)
                got = got + take
                continue
            }
            if _peerClosed[slot] != 0U {
                return false
            }
            let now = SipAbi.ReadTsc()
            if now >= deadline {
                return false
            }
            let remMs = ((deadline - now) / tscPerMs) + 1UL
            let _ = PumpOneRx(remMs)
        }
        return true
    }

    /// Performs a clean TCP FIN-ACK teardown and frees <paramref name="slot"/>.
    /// @param slot Socket slot index (0..7).
    public func CloseSlot(slot int32) void {
        if slot < 0 || slot >= MaxSockets {
            return
        }
        let st = _state[slot]
        if st == StateClosed {
            return
        }
        if (st == StateEstablished || st == StateAcceptedReady) && _peerReset[slot] == 0U {
            let finSeq = _sndNxt[slot]
            _sndNxt[slot] = _sndNxt[slot] + 1U
            let _ = SendSegmentSlot(slot, finSeq, _rcvNxt[slot], 0x11U, 0UL, 0U)
            let tscPerMs = NetLinkManager.TscHz / 1000UL
            let deadline = SipAbi.ReadTsc() + (120UL * tscPerMs)
            while _peerClosed[slot] == 0U && SipAbi.ReadTsc() < deadline {
                let remMs = ((deadline - SipAbi.ReadTsc()) / tscPerMs) + 1UL
                if !PumpOneRx(remMs) {
                    break
                }
            }
        }
        ResetSlotState(slot)
        if slot == 0 {
            SyncSlot0Flags()
        }
    }

    /// Global demultiplexer delivering any incoming IPv4 or IPv6 TCP Ethernet frame to the matching active socket or passive listener.
    /// @param ethPtr Mapped virtual address of received Ethernet II frame.
    /// @param ethLen Exact byte length of received Ethernet II frame.
    /// @returns True when the frame was a TCP segment matched and handled by an active socket or listener.
    public func DeliverIncomingTcp(ethPtr uint64, ethLen uint32) bool {
        if _workVmo == 0UL || ethLen < 54U {
            return false
        }
        EvictExpiredSynReceived()
        let etherType = IpStackState.ReadBe16(ethPtr + 12UL)
        var isIpv6 = false
        var srcIp4 uint32 = 0U
        var srcHi uint64 = 0UL
        var srcLo uint64 = 0UL
        var dstHi uint64 = 0UL
        var dstLo uint64 = 0UL
        var tcp uint64 = 0UL
        var tcpTotal uint32 = 0U

        if etherType == 0x0800U {
            let verIhl = SipAbi.ReadU8(ethPtr + 14UL)
            if (verIhl >> 4) != 4U || (IpStackState.ReadBe16(ethPtr + 20UL) & 0x3FFFU) != 0U || SipAbi.ReadU8(
                ethPtr + 23UL
            ) != 6U {
                return false
            }
            let ihl = uint32(verIhl & 0x0FU) * 4U
            let ipTotal = uint32(IpStackState.ReadBe16(ethPtr + 16UL))
            if ihl < 20U || ipTotal < (ihl + 20U) || (14U + ipTotal) > ethLen {
                return false
            }
            if IpStackState.ReadBe32(ethPtr + 30UL) != IpStackState.LocalIpv4 {
                return false
            }
            srcIp4 = IpStackState.ReadBe32(ethPtr + 26UL)
            tcp = ethPtr + 14UL + uint64(ihl)
            tcpTotal = ipTotal - ihl
        } else if etherType == 0x86DDU {
            if ethLen < 74U || SipAbi.ReadU8(ethPtr + 20UL) != 6U {
                return false
            }
            let payLen = uint32(IpStackState.ReadBe16(ethPtr + 18UL))
            if payLen < 20U || (54U + payLen) > ethLen {
                return false
            }
            srcHi = IpStackState.ReadBe64(ethPtr + 22UL)
            srcLo = IpStackState.ReadBe64(ethPtr + 30UL)
            dstHi = IpStackState.ReadBe64(ethPtr + 38UL)
            dstLo = IpStackState.ReadBe64(ethPtr + 46UL)
            if !IpStackState.IsLocalIpv6(dstHi, dstLo) {
                return false
            }
            isIpv6 = true
            tcp = ethPtr + 54UL
            tcpTotal = payLen
        } else {
            return false
        }

        let srcPort = IpStackState.ReadBe16(tcp + 0UL)
        let dstPort = IpStackState.ReadBe16(tcp + 2UL)
        let dataOff = (uint32(SipAbi.ReadU8(tcp + 12UL)) >> 4) * 4U
        if dataOff < 20U || dataOff > tcpTotal {
            return false
        }
        let csumCheck = if isIpv6 {
            IpStackState.ComputeIpv6TransportChecksum(srcHi, srcLo, dstHi, dstLo, 6U, tcp, tcpTotal)
        } else {
            IpStackState.ComputeIpv4TransportChecksum(srcIp4, IpStackState.LocalIpv4, 6U, tcp, tcpTotal)
        }
        if csumCheck != 0U {
            return false
        }
        let rxSeq = IpStackState.ReadBe32(tcp + 4UL)
        let rxAck = IpStackState.ReadBe32(tcp + 8UL)
        let rxFlags = uint32(SipAbi.ReadU8(tcp + 13UL))
        let dataPtr = tcp + uint64(dataOff)
        let dataLen = tcpTotal - dataOff
        let srcMac = IpStackState.ReadMac48(ethPtr + 6UL)

        var s int32 = 0
        while s < MaxSockets {
            let st = _state[s]
            if st != StateClosed && st != StateListen && _localPort[s] == dstPort && _dstPort[s] == srcPort {
                let addrMatch = if isIpv6 {
                    _isIpv6[s] != 0U && _dstIp6Hi[s] == srcHi && _dstIp6Lo[s] == srcLo
                } else {
                    _isIpv6[s] == 0U && _dstIp4[s] == srcIp4
                }
                if addrMatch {
                    if st == StateSynSent {
                        if (rxFlags & 0x04U) != 0U {
                            if (rxFlags & 0x10U) != 0U && rxAck == _sndNxt[s] {
                                _peerReset[s] = 1U
                                _peerClosed[s] = 1U
                                if s == 0 {
                                    SyncSlot0Flags()
                                }
                            }
                            return true
                        }
                        if (rxFlags & 0x12U) == 0x12U && rxAck == _sndNxt[s] {
                            _sndUna[s] = rxAck
                            _rcvNxt[s] = rxSeq + 1U
                            _state[s] = StateEstablished
                            let _ = SendSegmentSlot(s, _sndNxt[s], _rcvNxt[s], 0x10U, 0UL, 0U)
                            if s == 0 {
                                SyncSlot0Flags()
                            }
                            return true
                        }
                        return true
                    }
                    if st == StateSynReceived {
                        if (rxFlags & 0x04U) != 0U {
                            if rxSeq == _rcvNxt[s] {
                                ResetSlotState(s)
                            }
                            return true
                        }
                        if (rxFlags & 0x10U) != 0U && rxAck == _sndNxt[s] {
                            _sndUna[s] = rxAck
                            _state[s] = StateAcceptedReady
                            if dataLen > 0U || (rxFlags & 0x01U) != 0U {
                                ProcessTcpSegmentSlot(s, rxSeq, rxAck, rxFlags, dataPtr, dataLen)
                            }
                            return true
                        }
                        if (rxFlags & 0x02U) != 0U && (rxFlags & 0x10U) == 0U {
                            let _ = SendSegmentSlot(s, _sndUna[s], _rcvNxt[s], 0x12U, 0UL, 0U)
                            return true
                        }
                        return true
                    }
                    ProcessTcpSegmentSlot(s, rxSeq, rxAck, rxFlags, dataPtr, dataLen)
                    return true
                }
            }
            s = s + 1
        }

        if (rxFlags & 0x02U) != 0U && (rxFlags & 0x10U) == 0U {
            var l int32 = 1
            while l < MaxSockets {
                if _state[l] == StateListen && _localPort[l] == dstPort {
                    var synRecvCount int32 = 0
                    var k int32 = 1
                    while k < MaxSockets {
                        if _state[k] == StateSynReceived {
                            synRecvCount = synRecvCount + 1
                        }
                        k = k + 1
                    }
                    if synRecvCount >= MaxSynBacklog {
                        return true
                    }
                    let child = AllocUserSlot()
                    if child < 0 {
                        return true
                    }
                    ResetSlotState(child)
                    _ownerClient[child] = _ownerClient[l]
                    _parentListener[child] = l
                    _localPort[child] = dstPort
                    _dstPort[child] = srcPort
                    _dstMac[child] = srcMac
                    if isIpv6 {
                        _isIpv6[child] = 1U
                        _srcIp6Hi[child] = dstHi
                        _srcIp6Lo[child] = dstLo
                        _dstIp6Hi[child] = srcHi
                        _dstIp6Lo[child] = srcLo
                    } else {
                        _isIpv6[child] = 0U
                        _dstIp4[child] = srcIp4
                    }
                    let synAckSeq = uint32(
                        HardwareCsprng.NextU64(0x54435049534E5031UL ^ uint64(_isnSeed)) & 0xFFFFFFFFUL
                    )
                    _isnSeed = _isnSeed + 0x00100000U
                    _sndUna[child] = synAckSeq
                    _sndNxt[child] = synAckSeq + 1U
                    _rcvNxt[child] = rxSeq + 1U
                    _state[child] = StateSynReceived
                    _synRecvDeadline[child] = SipAbi.ReadTsc() + (SynRecvTimeoutMs * (NetLinkManager.TscHz / 1000UL))
                    let _ = SendSegmentSlot(child, synAckSeq, _rcvNxt[child], 0x12U, 0UL, 0U)
                    return true
                }
                l = l + 1
            }
        }
        return false
    }

    /// Executes an outbound IPv4 3-way TCP handshake on <paramref name="slot"/> with 250 ms SYN retransmission.
    /// @param slot Target socket slot (0..7).
    /// @param ownerClient Owning client index (-1 for internal slot 0).
    /// @param dstIp Destination IPv4 address.
    /// @param localPort Source TCP port.
    /// @param dstPort Destination TCP port.
    /// @returns True when established.
    private func ConnectSlotIpv4(slot int32, ownerClient int32, dstIp uint32, localPort uint16, dstPort uint16) bool {
        if !EnsureInitialized() {
            return false
        }
        ResetSlotState(slot)
        var dstMac uint64 = 0UL
        if !IpStackState.ResolveArp(dstIp, out dstMac) {
            return false
        }
        _ownerClient[slot] = ownerClient
        _isIpv6[slot] = 0U
        _dstMac[slot] = dstMac
        _dstIp4[slot] = dstIp
        _localPort[slot] = localPort
        _dstPort[slot] = dstPort
        return CompleteOutboundHandshake(slot)
    }

    /// Executes an outbound IPv6 3-way TCP handshake on <paramref name="slot"/> with 250 ms SYN retransmission.
    /// @param slot Target socket slot (0..7).
    /// @param ownerClient Owning client index (-1 for internal slot 0).
    /// @param dstHi Upper 64 bits of destination IPv6 address.
    /// @param dstLo Lower 64 bits of destination IPv6 address.
    /// @param localPort Source TCP port.
    /// @param dstPort Destination TCP port.
    /// @returns True when established.
    private func ConnectSlotIpv6(
        slot int32,
        ownerClient int32,
        dstHi uint64,
        dstLo uint64,
        localPort uint16,
        dstPort uint16
    ) bool {
        if !EnsureInitialized() {
            return false
        }
        ResetSlotState(slot)
        var dstMac uint64 = 0UL
        if !IpStackState.ResolveIpv6NextHop(dstHi, dstLo, out dstMac) {
            return false
        }
        var srcHi uint64 = 0UL
        var srcLo uint64 = 0UL
        IpStackState.SelectSourceIpv6(dstHi, out srcHi, out srcLo)
        _ownerClient[slot] = ownerClient
        _isIpv6[slot] = 1U
        _dstMac[slot] = dstMac
        _srcIp6Hi[slot] = srcHi
        _srcIp6Lo[slot] = srcLo
        _dstIp6Hi[slot] = dstHi
        _dstIp6Lo[slot] = dstLo
        _localPort[slot] = localPort
        _dstPort[slot] = dstPort
        return CompleteOutboundHandshake(slot)
    }

    /// Transmits SYN retries for <paramref name="slot"/> until SYN-ACK transitions the slot to <see cref="StateEstablished"/>.
    /// @param slot Configured outbound socket slot (0..7).
    /// @returns True when the 3-way handshake succeeded.
    private func CompleteOutboundHandshake(slot int32) bool {
        let synSeq = uint32(HardwareCsprng.NextU64(0x54435049534E4F32UL ^ uint64(_isnSeed)) & 0xFFFFFFFFUL)
        _isnSeed = _isnSeed + 0x00100000U
        _sndUna[slot] = synSeq
        _sndNxt[slot] = synSeq + 1U
        _rcvNxt[slot] = 0U
        _state[slot] = StateSynSent
        if slot == 0 {
            SyncSlot0Flags()
        }

        var attempt uint32 = 0U
        while attempt < 5U {
            if !SendSegmentSlot(slot, synSeq, 0U, 0x02U, 0UL, 0U) {
                ResetSlotState(slot)
                if slot == 0 {
                    SyncSlot0Flags()
                }
                return false
            }
            let tscPerMs = NetLinkManager.TscHz / 1000UL
            let deadline = SipAbi.ReadTsc() + (RtoMs * tscPerMs)
            while SipAbi.ReadTsc() < deadline {
                if _state[slot] == StateEstablished {
                    if slot == 0 {
                        SyncSlot0Flags()
                    }
                    return true
                }
                if _peerReset[slot] != 0U {
                    ResetSlotState(slot)
                    if slot == 0 {
                        SyncSlot0Flags()
                    }
                    return false
                }
                let remTicks = deadline - SipAbi.ReadTsc()
                let remMs = (remTicks / tscPerMs) + 1UL
                if !PumpOneRx(remMs) {
                    break
                }
                if _state[slot] == StateEstablished {
                    if slot == 0 {
                        SyncSlot0Flags()
                    }
                    return true
                }
            }
            attempt = attempt + 1U
        }
        ResetSlotState(slot)
        if slot == 0 {
            SyncSlot0Flags()
        }
        return false
    }

    /// Waits for one Ethernet frame up to <paramref name="timeoutMs"/> and routes TCP frames through <see cref="DeliverIncomingTcp"/> or background ICMP/ARP/ND responders.
    /// @param timeoutMs Maximum wait budget in milliseconds.
    /// @returns True when a frame was processed.
    private func PumpOneRx(timeoutMs uint64) bool {
        var ethPtr uint64 = 0UL
        var ethLen uint32 = 0U
        var descIdx uint16 = 0U
        if !NetLinkManager.WaitForRxFrameTimed(timeoutMs, out ethPtr, out ethLen, out descIdx) {
            return false
        }
        if !DeliverIncomingTcp(ethPtr, ethLen) {
            let _ = IpStackState.HandleBackgroundFrame(ethPtr, ethLen)
        }
        NetLinkManager.RecycleRxBuffer(descIdx)
        return true
    }

    /// Applies one parsed TCP segment to <paramref name="slot"/> for ACK tracking, in-order stream assembly, out-of-order buffering, and peer FIN/RST handling.
    /// @param slot Target socket slot (0..7).
    /// @param rxSeq Incoming TCP sequence number.
    /// @param rxAck Incoming TCP acknowledgement number.
    /// @param rxFlags Incoming TCP control flags.
    /// @param dataPtr Pointer to incoming TCP payload bytes.
    /// @param dataLen Incoming TCP payload byte length.
    private func ProcessTcpSegmentSlot(
        slot int32,
        rxSeq uint32,
        rxAck uint32,
        rxFlags uint32,
        dataPtr uint64,
        dataLen uint32
    ) void {
        if (rxFlags & 0x04U) != 0U {
            if rxSeq == _rcvNxt[slot] {
                _peerReset[slot] = 1U
                _peerClosed[slot] = 1U
                if slot == 0 {
                    SyncSlot0Flags()
                }
            } else if uint32(rxSeq - _rcvNxt[slot]) < RxRingSize {
                let _ = SendSegmentSlot(slot, _sndNxt[slot], _rcvNxt[slot], 0x10U, 0UL, 0U)
            }
            return
        }
        if (rxFlags & 0x10U) != 0U && int32(rxAck - _sndUna[slot]) > 0 && int32(rxAck - _sndNxt[slot]) <= 0 {
            _sndUna[slot] = rxAck
        }

        let hasFin = (rxFlags & 0x01U) != 0U
        var needAck = false
        let seqDiff = int32(rxSeq - _rcvNxt[slot])

        if seqDiff == 0 {
            if dataLen > 0U {
                let freeSpace = RxRingSize - BufferedRxBytesSlot(slot)
                let accept = if dataLen <= freeSpace {
                    dataLen
                } else {
                    freeSpace
                }
                if accept > 0U {
                    PushRxRingSlot(slot, dataPtr, accept)
                    _rcvNxt[slot] = _rcvNxt[slot] + accept
                    needAck = true
                }
                if hasFin && accept == dataLen {
                    _rcvNxt[slot] = _rcvNxt[slot] + 1U
                    _peerClosed[slot] = 1U
                    needAck = true
                }
            } else if hasFin {
                _rcvNxt[slot] = _rcvNxt[slot] + 1U
                _peerClosed[slot] = 1U
                needAck = true
            }
            if DrainOooSegmentsSlot(slot) {
                needAck = true
            }
        } else if seqDiff > 0 {
            if dataLen > 0U || hasFin {
                StoreOooSegmentSlot(slot, rxSeq, dataPtr, dataLen, hasFin)
                needAck = true
            }
        } else {
            let overlap = uint32(_rcvNxt[slot] - rxSeq)
            if dataLen > overlap {
                let tailLen = dataLen - overlap
                let freeSpace = RxRingSize - BufferedRxBytesSlot(slot)
                let accept = if tailLen <= freeSpace {
                    tailLen
                } else {
                    freeSpace
                }
                if accept > 0U {
                    PushRxRingSlot(slot, dataPtr + uint64(overlap), accept)
                    _rcvNxt[slot] = _rcvNxt[slot] + accept
                }
                if hasFin && accept == tailLen {
                    _rcvNxt[slot] = _rcvNxt[slot] + 1U
                    _peerClosed[slot] = 1U
                }
                let _ = DrainOooSegmentsSlot(slot)
            }
            if dataLen > 0U || hasFin {
                needAck = true
            }
        }

        if slot == 0 {
            SyncSlot0Flags()
        }
        if needAck {
            let _ = SendSegmentSlot(slot, _sndNxt[slot], _rcvNxt[slot], 0x10U, 0UL, 0U)
        }
    }

    /// Buffers an out-of-order TCP segment into one of <paramref name="slot"/>'s four reorder slots.
    /// @param slot Socket slot index (0..7).
    /// @param seq Segment sequence number.
    /// @param dataPtr Payload virtual address.
    /// @param dataLen Payload byte length.
    /// @param hasFin True if the segment carries FIN.
    private func StoreOooSegmentSlot(slot int32, seq uint32, dataPtr uint64, dataLen uint32, hasFin bool) void {
        if dataLen > 1600U {
            return
        }
        let baseIdx = slot * OooSlotCount
        var freeSlot int32 = -1
        var i int32 = 0
        while i < OooSlotCount {
            let idx = baseIdx + i
            if _oooValid[idx] != 0U && _oooSeq[idx] == seq && _oooLen[idx] >= dataLen {
                return
            }
            if _oooValid[idx] == 0U && freeSlot < 0 {
                freeSlot = i
            }
            i = i + 1
        }
        if freeSlot < 0 {
            return
        }
        let slotAddr = SlotBaseAddr(slot) + OffOooBase + (uint64(freeSlot) * OooSlotStride)
        if dataLen > 0U {
            SipAbi.MemCopy(slotAddr, dataPtr, uint64(dataLen))
        }
        let fIdx = baseIdx + freeSlot
        _oooValid[fIdx] = 1U
        _oooSeq[fIdx] = seq
        _oooLen[fIdx] = dataLen
        _oooFin[fIdx] = if hasFin {
            1U
        } else {
            0U
        }
    }

    /// Drains any buffered out-of-order segments on <paramref name="slot"/> contiguous with <see cref="_rcvNxt"/>.
    /// @param slot Socket slot index (0..7).
    /// @returns True when at least one out-of-order segment merged into the stream.
    private func DrainOooSegmentsSlot(slot int32) bool {
        let baseIdx = slot * OooSlotCount
        let slotBase = SlotBaseAddr(slot)
        var mergedAny = false
        var progress = true
        while progress {
            progress = false
            var i int32 = 0
            while i < OooSlotCount {
                let idx = baseIdx + i
                if _oooValid[idx] != 0U {
                    let seqDiff = int32(_oooSeq[idx] - _rcvNxt[slot])
                    if seqDiff <= 0 {
                        let overlap = uint32(_rcvNxt[slot] - _oooSeq[idx])
                        let segLen = _oooLen[idx]
                        let segFin = _oooFin[idx] != 0U
                        let slotAddr = slotBase + OffOooBase + (uint64(i) * OooSlotStride)
                        if segLen > overlap {
                            let tailLen = segLen - overlap
                            let freeSpace = RxRingSize - BufferedRxBytesSlot(slot)
                            if tailLen <= freeSpace {
                                PushRxRingSlot(slot, slotAddr + uint64(overlap), tailLen)
                                _rcvNxt[slot] = _rcvNxt[slot] + tailLen
                                if segFin {
                                    _rcvNxt[slot] = _rcvNxt[slot] + 1U
                                    _peerClosed[slot] = 1U
                                }
                                _oooValid[idx] = 0U
                                mergedAny = true
                                progress = true
                            }
                        } else {
                            if segFin && overlap == segLen {
                                _rcvNxt[slot] = _rcvNxt[slot] + 1U
                                _peerClosed[slot] = 1U
                                mergedAny = true
                            }
                            _oooValid[idx] = 0U
                            progress = true
                        }
                    }
                }
                i = i + 1
            }
        }
        return mergedAny
    }

    /// Evicts any half-open inbound StateSynReceived sockets whose handshake deadline expired.
    private func EvictExpiredSynReceived() void {
        let now = SipAbi.ReadTsc()
        var s int32 = 1
        while s < MaxSockets {
            if _state[s] == StateSynReceived && _synRecvDeadline[s] != 0UL && now >= _synRecvDeadline[s] {
                ResetSlotState(s)
            }
            s = s + 1
        }
    }

    /// Allocates an unused user socket slot in the range 1..7.
    /// @returns Free slot index 1..7, or -1 if all user slots are busy.
    private func AllocUserSlot() int32 {
        EvictExpiredSynReceived()
        var s int32 = 1
        while s < MaxSockets {
            if _state[s] == StateClosed {
                return s
            }
            s = s + 1
        }
        return -1
    }

    /// Resets all state, cursors, and out-of-order buffers for <paramref name="slot"/>.
    /// @param slot Socket slot index (0..7).
    private func ResetSlotState(slot int32) void {
        _state[slot] = StateClosed
        _ownerClient[slot] = -1
        _isIpv6[slot] = 0U
        _dstMac[slot] = 0UL
        _dstIp4[slot] = 0U
        _srcIp6Hi[slot] = 0UL
        _srcIp6Lo[slot] = 0UL
        _dstIp6Hi[slot] = 0UL
        _dstIp6Lo[slot] = 0UL
        _localPort[slot] = 0U
        _dstPort[slot] = 0U
        _sndNxt[slot] = 0U
        _sndUna[slot] = 0U
        _rcvNxt[slot] = 0U
        _rxRead[slot] = 0U
        _rxWrite[slot] = 0U
        _peerClosed[slot] = 0U
        _peerReset[slot] = 0U
        _parentListener[slot] = -1
        _synRecvDeadline[slot] = 0UL
        let baseIdx = slot * OooSlotCount
        var i int32 = 0
        while i < OooSlotCount {
            _oooValid[baseIdx + i] = 0U
            _oooSeq[baseIdx + i] = 0U
            _oooLen[baseIdx + i] = 0U
            _oooFin[baseIdx + i] = 0U
            i = i + 1
        }
    }

    /// Synchronizes public slot-0 compatibility flags (<see cref="IsConnected"/>, <see cref="PeerClosed"/>, <see cref="PeerReset"/>).
    private func SyncSlot0Flags() void {
        IsConnected = _state[0] == StateEstablished
        PeerClosed = _peerClosed[0] != 0U
        PeerReset = _peerReset[0] != 0U
    }

    /// Computes the virtual base address of <paramref name="slot"/>'s 80 KB RX ring and reorder slice.
    /// @param slot Socket slot index (0..7).
    /// @returns Mapped virtual address.
    private func SlotBaseAddr(slot int32) uint64 ->
    WorkVaddr + (uint64(slot) * SlotStride)

    /// Appends <paramref name="len"/> bytes into <paramref name="slot"/>'s 64 KB circular RX stream buffer.
    /// @param slot Socket slot index (0..7).
    /// @param srcAddr Source mapped virtual address.
    /// @param len Byte count to append.
    private func PushRxRingSlot(slot int32, srcAddr uint64, len uint32) void {
        let baseAddr = SlotBaseAddr(slot)
        var copied uint32 = 0U
        while copied < len {
            let pos = _rxWrite[slot] & RxRingMask
            let toEnd = RxRingSize - pos
            let chunk = if (len - copied) < toEnd {
                len - copied
            } else {
                toEnd
            }
            SipAbi.MemCopy(baseAddr + uint64(pos), srcAddr + uint64(copied), uint64(chunk))
            _rxWrite[slot] = _rxWrite[slot] + chunk
            copied = copied + chunk
        }
    }

    /// Removes <paramref name="len"/> bytes from <paramref name="slot"/>'s 64 KB circular RX stream buffer into <paramref name="dstAddr"/>.
    /// @param slot Socket slot index (0..7).
    /// @param dstAddr Writable destination virtual address.
    /// @param len Byte count to pop.
    private func PopRxRingSlot(slot int32, dstAddr uint64, len uint32) void {
        let baseAddr = SlotBaseAddr(slot)
        var copied uint32 = 0U
        while copied < len {
            let pos = _rxRead[slot] & RxRingMask
            let toEnd = RxRingSize - pos
            let chunk = if (len - copied) < toEnd {
                len - copied
            } else {
                toEnd
            }
            SipAbi.MemCopy(dstAddr + uint64(copied), baseAddr + uint64(pos), uint64(chunk))
            _rxRead[slot] = _rxRead[slot] + chunk
            copied = copied + chunk
        }
    }

    /// Constructs and transmits one IPv4 or IPv6 TCP segment for <paramref name="slot"/>.
    /// @param slot Socket slot index (0..7).
    /// @param seq TCP sequence number.
    /// @param ack TCP acknowledgement number.
    /// @param flags TCP control flags byte.
    /// @param dataPtr Optional payload virtual address, or 0.
    /// @param dataLen Payload byte length.
    /// @returns True when the frame transmitted cleanly.
    private func SendSegmentSlot(
        slot int32,
        seq uint32,
        ack uint32,
        flags uint32,
        dataPtr uint64,
        dataLen uint32
    ) bool {
        let tx = NetLinkManager.TxBuildScratchVirt
        let isSyn = (flags & 0x02U) != 0U
        let hdrLen uint32 = if isSyn {
            24U
        } else {
            20U
        }
        let tcpLen = hdrLen + dataLen
        let isV6 = _isIpv6[slot] != 0U
        let ipHdrTotal uint32 = if isV6 {
            54U
        } else {
            34U
        }
        if isV6 {
            IpStackState.WriteEthIpv6Header(
                tx,
                _dstMac[slot],
                _srcIp6Hi[slot],
                _srcIp6Lo[slot],
                _dstIp6Hi[slot],
                _dstIp6Lo[slot],
                6U,
                tcpLen,
                64U
            )
        } else {
            IpStackState.WriteEthIpv4Header(tx, _dstMac[slot], _dstIp4[slot], 6U, tcpLen)
        }
        let tcp = tx + uint64(ipHdrTotal)
        IpStackState.WriteBe16(tcp + 0UL, _localPort[slot])
        IpStackState.WriteBe16(tcp + 2UL, _dstPort[slot])
        IpStackState.WriteBe32(tcp + 4UL, seq)
        IpStackState.WriteBe32(tcp + 8UL, ack)
        let dataOffByte uint8 = if isSyn {
            0x60U
        } else {
            0x50U
        }
        SipAbi.WriteU8(tcp + 12UL, dataOffByte)
        SipAbi.WriteU8(tcp + 13UL, uint8(flags & 0xFFU))
        let freeWin = RxRingSize - BufferedRxBytesSlot(slot)
        let advWin uint16 = if freeWin > 32768U {
            32768U
        } else {
            uint16(freeWin)
        }
        IpStackState.WriteBe16(tcp + 14UL, advWin)
        IpStackState.WriteBe16(tcp + 16UL, 0U)
        IpStackState.WriteBe16(tcp + 18UL, 0U)
        if isSyn {
            SipAbi.WriteU8(tcp + 20UL, 2U)
            SipAbi.WriteU8(tcp + 21UL, 4U)
            let advMss uint16 = if isV6 {
                1440U
            } else {
                1460U
            }
            IpStackState.WriteBe16(tcp + 22UL, advMss)
        }
        if dataLen > 0U && dataPtr != 0UL {
            SipAbi.MemCopy(tcp + uint64(hdrLen), dataPtr, uint64(dataLen))
        }
        let csum = if isV6 {
            IpStackState.ComputeIpv6TransportChecksum(
                _srcIp6Hi[slot],
                _srcIp6Lo[slot],
                _dstIp6Hi[slot],
                _dstIp6Lo[slot],
                6U,
                tcp,
                tcpLen
            )
        } else {
            IpStackState.ComputeIpv4TransportChecksum(IpStackState.LocalIpv4, _dstIp4[slot], 6U, tcp, tcpLen)
        }
        IpStackState.WriteBe16(tcp + 16UL, csum)
        return NetLinkManager.TransmitFrame(tx, ipHdrTotal + tcpLen)
    }
}
