package Basalt.Sip.Network

import Basalt.Sip.Common

/// Reliable single-stream RFC 9293 TCP client supporting multi-segment transfers, 250 ms tickless RTO retransmission, 4-slot out-of-order segment reassembly, and clean FIN/RST teardown.
public shared class TcpConnection {
    /// Virtual base address of the 128 KiB TCP RX ring and out-of-order reorder VMO.
    private const WorkVaddr uint64 = 0x0000008001040000UL

    /// Total byte size of the TCP work VMO (128 KiB).
    private const WorkVmoBytes uint64 = 131072UL

    /// Size of the in-order circular RX stream buffer inside WorkVaddr (64 KiB, power of two).
    private const RxRingSize uint32 = 65536U

    /// Index mask for the 64 KiB circular RX stream buffer.
    private const RxRingMask uint32 = 65535U

    /// Base offset inside WorkVaddr for the 4-slot out-of-order reorder buffer (4 x 2 KiB).
    private const OffOooBase uint64 = 0x10000UL

    /// Maximum payload bytes stored in one out-of-order reorder slot.
    private const OooSlotStride uint64 = 2048UL

    /// Number of out-of-order reorder slots.
    private const OooSlotCount int32 = 4

    /// Maximum TCP payload bytes transmitted in a single outbound segment.
    private const MaxSegPayload uint32 = 1400U

    /// Retransmission timeout in milliseconds for unacknowledged SYN or data segments.
    private const RtoMs uint64 = 250UL

    /// True while a TCP connection is established and not locally closed.
    public var IsConnected bool = false

    /// True once the remote peer sent FIN or RST and all preceding bytes have been buffered.
    public var PeerClosed bool = false

    /// True if the remote peer aborted the connection with RST.
    public var PeerReset bool = false

    /// Backing 128 KiB VMO handle for the RX stream ring and out-of-order reorder slots.
    private var _workVmo uint64 = 0UL

    /// Resolved 48-bit next-hop Ethernet MAC address.
    private var _dstMac uint64 = 0UL

    /// Remote IPv4 address.
    private var _dstIp uint32 = 0U

    /// Local TCP port.
    private var _localPort uint16 = 0U

    /// Remote TCP port.
    private var _dstPort uint16 = 0U

    /// Next outbound TCP sequence number.
    private var _sndNxt uint32 = 0x10203040U

    /// Highest sequence number acknowledged by the remote peer.
    private var _sndUna uint32 = 0x10203040U

    /// Next expected inbound TCP sequence number.
    private var _rcvNxt uint32 = 0U

    /// Monotonic initial sequence number seed incremented per connection.
    private var _isnSeed uint32 = 0x10203040U

    /// RX circular stream read cursor.
    private var _rxRead uint32 = 0U

    /// RX circular stream write cursor.
    private var _rxWrite uint32 = 0U

    /// Valid flags per out-of-order reorder slot.
    private var _oooValid[]uint32 = [4]uint32{}

    /// TCP sequence number per out-of-order reorder slot.
    private var _oooSeq[]uint32 = [4]uint32{}

    /// Payload byte length per out-of-order reorder slot.
    private var _oooLen[]uint32 = [4]uint32{}

    /// Non-zero when the buffered out-of-order segment also carried FIN.
    private var _oooFin[]uint32 = [4]uint32{}

    /// Ensures the 128 KiB TCP RX stream and reorder VMO is created and mapped.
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
        return true
    }

    /// Unmaps and revokes the 128 KiB TCP working VMO during NET.EXE shutdown.
    public func Shutdown() void {
        IsConnected = false
        PeerClosed = false
        PeerReset = false
        if _workVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _workVmo, WorkVaddr, 0UL, WorkVmoBytes)
            let _ = SipAbi.CapRevoke(_workVmo, 1UL)
            _workVmo = 0UL
        }
    }

    /// Establishes a TCP connection to (<paramref name="dstIp"/>, <paramref name="dstPort"/>) from <paramref name="localPort"/> with SYN retransmission.
    /// @param dstIp Destination IPv4 address.
    /// @param localPort Source TCP port.
    /// @param dstPort Destination TCP port.
    /// @returns True when the 3-way TCP handshake completed.
    public func Connect(dstIp uint32, localPort uint16, dstPort uint16) bool {
        if !EnsureInitialized() {
            return false
        }
        ResetStreamState()
        var dstMac uint64 = 0UL
        if !IpStackState.ResolveArp(dstIp, out dstMac) {
            return false
        }

        _dstMac = dstMac
        _dstIp = dstIp
        _localPort = localPort
        _dstPort = dstPort
        let synSeq = _isnSeed
        _isnSeed = _isnSeed + 0x00100000U
        _sndUna = synSeq
        _sndNxt = synSeq + 1U
        _rcvNxt = 0U

        var attempt uint32 = 0U
        while attempt < 5U {
            if !SendSegment(synSeq, 0U, 0x02U, 0UL, 0U) {
                return false
            }
            let tscPerMs = NetLinkManager.TscHz / 1000UL
            let deadline = SipAbi.ReadTsc() + (RtoMs * tscPerMs)
            while SipAbi.ReadTsc() < deadline {
                let remTicks = deadline - SipAbi.ReadTsc()
                let remMs = (remTicks / tscPerMs) + 1UL
                var ethPtr uint64 = 0UL
                var ethLen uint32 = 0U
                var descIdx uint16 = 0U
                if !NetLinkManager.WaitForRxFrameTimed(remMs, out ethPtr, out ethLen, out descIdx) {
                    break
                }
                var rxSeq uint32 = 0U
                var rxAck uint32 = 0U
                var rxFlags uint32 = 0U
                var dataPtr uint64 = 0UL
                var dataLen uint32 = 0U
                if TryParseMatchingTcp(ethPtr, ethLen, out rxSeq, out rxAck, out rxFlags, out dataPtr, out dataLen) {
                    if (rxFlags & 0x04U) != 0U {
                        PeerReset = true
                        PeerClosed = true
                        NetLinkManager.RecycleRxBuffer(descIdx)
                        return false
                    }
                    if (rxFlags & 0x12U) == 0x12U && rxAck == _sndNxt {
                        _sndUna = rxAck
                        _rcvNxt = rxSeq + 1U
                        NetLinkManager.RecycleRxBuffer(descIdx)
                        let _ = SendSegment(_sndNxt, _rcvNxt, 0x10U, 0UL, 0U)
                        IsConnected = true
                        return true
                    }
                } else {
                    let _ = IpStackState.HandleBackgroundFrame(ethPtr, ethLen)
                }
                NetLinkManager.RecycleRxBuffer(descIdx)
            }
            attempt = attempt + 1U
        }
        return false
    }

    /// Reliably transmits all <paramref name="byteLen"/> bytes from <paramref name="srcAddr"/> across as many MSS segments as required, retransmitting on 250 ms RTO timeouts.
    /// @param srcAddr Mapped readable source virtual address.
    /// @param byteLen Exact byte count to transmit.
    /// @returns True when every byte was acknowledged by the peer.
    public func SendAll(srcAddr uint64, byteLen uint32) bool {
        if !IsConnected || PeerReset {
            return false
        }
        var sent uint32 = 0U
        while sent < byteLen {
            let chunk = if (byteLen - sent) > MaxSegPayload {
                MaxSegPayload
            } else {
                byteLen - sent
            }
            let segSeq = _sndNxt
            let segEnd = segSeq + chunk
            let segPtr = srcAddr + uint64(sent)
            _sndNxt = segEnd

            var acked = false
            var attempt uint32 = 0U
            while !acked && attempt < 6U {
                if !SendSegment(segSeq, _rcvNxt, 0x18U, segPtr, chunk) {
                    return false
                }
                let tscPerMs = NetLinkManager.TscHz / 1000UL
                let deadline = SipAbi.ReadTsc() + (RtoMs * tscPerMs)
                while !acked && SipAbi.ReadTsc() < deadline {
                    if int32(_sndUna - segEnd) >= 0 {
                        acked = true
                        break
                    }
                    if PeerReset {
                        return false
                    }
                    let remMs = ((deadline - SipAbi.ReadTsc()) / tscPerMs) + 1UL
                    let _ = PumpOneRx(remMs)
                    if int32(_sndUna - segEnd) >= 0 {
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

    /// Returns the number of unread in-order bytes currently buffered in the RX stream ring.
    /// @returns Buffered unread byte count.
    public func BufferedRxBytes() uint32 ->
    _rxWrite - _rxRead

    /// Reads up to <paramref name="maxLen"/> bytes from the TCP stream into <paramref name="dstAddr"/>, waiting up to <paramref name="timeoutMs"/> if the buffer is empty.
    /// @param dstAddr Mapped writable destination address.
    /// @param maxLen Maximum byte count to read.
    /// @param timeoutMs Maximum wait time in milliseconds when no bytes are buffered.
    /// @param outRead Receives the exact number of bytes copied (0 on clean EOF).
    /// @returns True on data read or clean peer EOF, false on timeout or reset before any data.
    public func ReadAvailable(dstAddr uint64, maxLen uint32, timeoutMs uint64, out outRead uint32) bool {
        outRead = 0U
        if maxLen == 0U {
            return true
        }
        let tscPerMs = NetLinkManager.TscHz / 1000UL
        let deadline = SipAbi.ReadTsc() + (timeoutMs * tscPerMs)
        while BufferedRxBytes() == 0U && !PeerClosed {
            let now = SipAbi.ReadTsc()
            if now >= deadline {
                return false
            }
            let remMs = ((deadline - now) / tscPerMs) + 1UL
            let _ = PumpOneRx(remMs)
        }
        let avail = BufferedRxBytes()
        if avail == 0U {
            return !PeerReset
        }
        let take = if avail < maxLen {
            avail
        } else {
            maxLen
        }
        PopRxRing(dstAddr, take)
        outRead = take
        return true
    }

    /// Reads exactly <paramref name="exactLen"/> bytes into <paramref name="dstAddr"/> before <paramref name="timeoutMs"/> elapses.
    /// @param dstAddr Mapped writable destination address.
    /// @param exactLen Required exact byte length.
    /// @param timeoutMs Maximum total wait budget in milliseconds.
    /// @returns True when all <paramref name="exactLen"/> bytes were received.
    public func ReadExact(dstAddr uint64, exactLen uint32, timeoutMs uint64) bool {
        var got uint32 = 0U
        let tscPerMs = NetLinkManager.TscHz / 1000UL
        let deadline = SipAbi.ReadTsc() + (timeoutMs * tscPerMs)
        while got < exactLen {
            let avail = BufferedRxBytes()
            if avail > 0U {
                let take = if avail < (exactLen - got) {
                    avail
                } else {
                    exactLen - got
                }
                PopRxRing(dstAddr + uint64(got), take)
                got = got + take
                continue
            }
            if PeerClosed {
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

    /// Performs a clean TCP FIN-ACK teardown and waits briefly for peer acknowledgement.
    public func Close() void {
        if !IsConnected {
            return
        }
        if !PeerReset {
            let finSeq = _sndNxt
            _sndNxt = _sndNxt + 1U
            let _ = SendSegment(finSeq, _rcvNxt, 0x11U, 0UL, 0U)
            let tscPerMs = NetLinkManager.TscHz / 1000UL
            let deadline = SipAbi.ReadTsc() + (120UL * tscPerMs)
            while !PeerClosed && SipAbi.ReadTsc() < deadline {
                let remMs = ((deadline - SipAbi.ReadTsc()) / tscPerMs) + 1UL
                if !PumpOneRx(remMs) {
                    break
                }
            }
        }
        IsConnected = false
    }

    /// Waits for one Ethernet frame up to <paramref name="timeoutMs"/> and feeds any matching TCP segment into the stream and reorder buffer.
    /// @param timeoutMs Maximum wait budget in milliseconds.
    /// @returns True when a frame was processed.
    private func PumpOneRx(timeoutMs uint64) bool {
        var ethPtr uint64 = 0UL
        var ethLen uint32 = 0U
        var descIdx uint16 = 0U
        if !NetLinkManager.WaitForRxFrameTimed(timeoutMs, out ethPtr, out ethLen, out descIdx) {
            return false
        }
        var rxSeq uint32 = 0U
        var rxAck uint32 = 0U
        var rxFlags uint32 = 0U
        var dataPtr uint64 = 0UL
        var dataLen uint32 = 0U
        if TryParseMatchingTcp(ethPtr, ethLen, out rxSeq, out rxAck, out rxFlags, out dataPtr, out dataLen) {
            ProcessTcpSegment(rxSeq, rxAck, rxFlags, dataPtr, dataLen)
        } else {
            let _ = IpStackState.HandleBackgroundFrame(ethPtr, ethLen)
        }
        NetLinkManager.RecycleRxBuffer(descIdx)
        return true
    }

    /// Applies one parsed TCP segment to ACK tracking, in-order stream assembly, out-of-order buffering, and peer FIN/RST handling.
    /// @param rxSeq Incoming TCP sequence number.
    /// @param rxAck Incoming TCP acknowledgement number.
    /// @param rxFlags Incoming TCP control flags.
    /// @param dataPtr Pointer to incoming TCP payload bytes.
    /// @param dataLen Incoming TCP payload byte length.
    private func ProcessTcpSegment(rxSeq uint32, rxAck uint32, rxFlags uint32, dataPtr uint64, dataLen uint32) void {
        if (rxFlags & 0x04U) != 0U {
            PeerReset = true
            PeerClosed = true
            return
        }
        if (rxFlags & 0x10U) != 0U && int32(rxAck - _sndUna) > 0 && int32(rxAck - _sndNxt) <= 0 {
            _sndUna = rxAck
        }

        let hasFin = (rxFlags & 0x01U) != 0U
        var needAck = false
        let seqDiff = int32(rxSeq - _rcvNxt)

        if seqDiff == 0 {
            if dataLen > 0U {
                let freeSpace = RxRingSize - BufferedRxBytes()
                let accept = if dataLen <= freeSpace {
                    dataLen
                } else {
                    freeSpace
                }
                if accept > 0U {
                    PushRxRing(dataPtr, accept)
                    _rcvNxt = _rcvNxt + accept
                    needAck = true
                }
                if hasFin && accept == dataLen {
                    _rcvNxt = _rcvNxt + 1U
                    PeerClosed = true
                    needAck = true
                }
            } else if hasFin {
                _rcvNxt = _rcvNxt + 1U
                PeerClosed = true
                needAck = true
            }
            if DrainOooSegments() {
                needAck = true
            }
        } else if seqDiff > 0 {
            if dataLen > 0U || hasFin {
                StoreOooSegment(rxSeq, dataPtr, dataLen, hasFin)
                needAck = true
            }
        } else {
            let overlap = uint32(-seqDiff)
            if dataLen > overlap {
                let tailLen = dataLen - overlap
                let freeSpace = RxRingSize - BufferedRxBytes()
                let accept = if tailLen <= freeSpace {
                    tailLen
                } else {
                    freeSpace
                }
                if accept > 0U {
                    PushRxRing(dataPtr + uint64(overlap), accept)
                    _rcvNxt = _rcvNxt + accept
                }
                if hasFin && accept == tailLen {
                    _rcvNxt = _rcvNxt + 1U
                    PeerClosed = true
                }
                let _ = DrainOooSegments()
            }
            if dataLen > 0U || hasFin {
                needAck = true
            }
        }

        if needAck {
            let _ = SendSegment(_sndNxt, _rcvNxt, 0x10U, 0UL, 0U)
        }
    }

    /// Buffers an out-of-order TCP segment into one of the four reorder slots for later contiguous reassembly.
    /// @param seq Segment sequence number (> _rcvNxt).
    /// @param dataPtr Payload virtual address.
    /// @param dataLen Payload byte length.
    /// @param hasFin True if the segment carries FIN.
    private func StoreOooSegment(seq uint32, dataPtr uint64, dataLen uint32, hasFin bool) void {
        if dataLen > 1600U {
            return
        }
        var freeSlot int32 = -1
        var i int32 = 0
        while i < OooSlotCount {
            if _oooValid[i] != 0U && _oooSeq[i] == seq && _oooLen[i] >= dataLen {
                return
            }
            if _oooValid[i] == 0U && freeSlot < 0 {
                freeSlot = i
            }
            i = i + 1
        }
        if freeSlot < 0 {
            return
        }
        let slotAddr = WorkVaddr + OffOooBase + (uint64(freeSlot) * OooSlotStride)
        if dataLen > 0U {
            SipAbi.MemCopy(slotAddr, dataPtr, uint64(dataLen))
        }
        _oooValid[freeSlot] = 1U
        _oooSeq[freeSlot] = seq
        _oooLen[freeSlot] = dataLen
        _oooFin[freeSlot] = if hasFin {
            1U
        } else {
            0U
        }
    }

    /// Drains any buffered out-of-order segments that are now contiguous with <see cref="_rcvNxt"/> into the in-order RX ring.
    /// @returns True when at least one out-of-order segment was merged into the stream.
    private func DrainOooSegments() bool {
        var mergedAny = false
        var progress = true
        while progress {
            progress = false
            var i int32 = 0
            while i < OooSlotCount {
                if _oooValid[i] != 0U {
                    let seqDiff = int32(_oooSeq[i] - _rcvNxt)
                    if seqDiff <= 0 {
                        let overlap = uint32(-seqDiff)
                        let segLen = _oooLen[i]
                        let segFin = _oooFin[i] != 0U
                        let slotAddr = WorkVaddr + OffOooBase + (uint64(i) * OooSlotStride)
                        if segLen > overlap {
                            let tailLen = segLen - overlap
                            let freeSpace = RxRingSize - BufferedRxBytes()
                            if tailLen <= freeSpace {
                                PushRxRing(slotAddr + uint64(overlap), tailLen)
                                _rcvNxt = _rcvNxt + tailLen
                                if segFin {
                                    _rcvNxt = _rcvNxt + 1U
                                    PeerClosed = true
                                }
                                _oooValid[i] = 0U
                                mergedAny = true
                                progress = true
                            }
                        } else {
                            if segFin && overlap == segLen {
                                _rcvNxt = _rcvNxt + 1U
                                PeerClosed = true
                                mergedAny = true
                            }
                            _oooValid[i] = 0U
                            progress = true
                        }
                    }
                }
                i = i + 1
            }
        }
        return mergedAny
    }

    /// Resets RX circular ring cursors and out-of-order reorder slots for a fresh TCP connection.
    private func ResetStreamState() void {
        IsConnected = false
        PeerClosed = false
        PeerReset = false
        _rxRead = 0U
        _rxWrite = 0U
        var i int32 = 0
        while i < OooSlotCount {
            _oooValid[i] = 0U
            _oooSeq[i] = 0U
            _oooLen[i] = 0U
            _oooFin[i] = 0U
            i = i + 1
        }
    }

    /// Appends <paramref name="len"/> bytes into the 64 KiB circular RX stream buffer.
    /// @param srcAddr Source mapped virtual address.
    /// @param len Byte count to append.
    private func PushRxRing(srcAddr uint64, len uint32) void {
        var copied uint32 = 0U
        while copied < len {
            let pos = _rxWrite & RxRingMask
            let toEnd = RxRingSize - pos
            let chunk = if (len - copied) < toEnd {
                len - copied
            } else {
                toEnd
            }
            SipAbi.MemCopy(WorkVaddr + uint64(pos), srcAddr + uint64(copied), uint64(chunk))
            _rxWrite = _rxWrite + chunk
            copied = copied + chunk
        }
    }

    /// Removes <paramref name="len"/> bytes from the 64 KiB circular RX stream buffer into <paramref name="dstAddr"/>.
    /// @param dstAddr Writable destination virtual address.
    /// @param len Byte count to pop.
    private func PopRxRing(dstAddr uint64, len uint32) void {
        var copied uint32 = 0U
        while copied < len {
            let pos = _rxRead & RxRingMask
            let toEnd = RxRingSize - pos
            let chunk = if (len - copied) < toEnd {
                len - copied
            } else {
                toEnd
            }
            SipAbi.MemCopy(dstAddr + uint64(copied), WorkVaddr + uint64(pos), uint64(chunk))
            _rxRead = _rxRead + chunk
            copied = copied + chunk
        }
    }

    /// Constructs and transmits one IPv4 TCP segment for the active connection tuple.
    /// @param seq TCP sequence number.
    /// @param ack TCP acknowledgement number.
    /// @param flags TCP control flags byte.
    /// @param dataPtr Optional payload virtual address, or 0.
    /// @param dataLen Payload byte length (0..1400).
    /// @returns True when the frame transmitted cleanly.
    private func SendSegment(seq uint32, ack uint32, flags uint32, dataPtr uint64, dataLen uint32) bool {
        let tx = NetLinkManager.TxBuildScratchVirt
        let isSyn = (flags & 0x02U) != 0U
        let hdrLen uint32 = if isSyn {
            24U
        } else {
            20U
        }
        let tcpLen = hdrLen + dataLen
        IpStackState.WriteEthIpv4Header(tx, _dstMac, _dstIp, 6U, tcpLen)
        let tcp = tx + 34UL
        IpStackState.WriteBe16(tcp + 0UL, _localPort)
        IpStackState.WriteBe16(tcp + 2UL, _dstPort)
        IpStackState.WriteBe32(tcp + 4UL, seq)
        IpStackState.WriteBe32(tcp + 8UL, ack)
        let dataOffByte uint8 = if isSyn {
            0x60U
        } else {
            0x50U
        }
        SipAbi.WriteU8(tcp + 12UL, dataOffByte)
        SipAbi.WriteU8(tcp + 13UL, uint8(flags & 0xFFU))
        let freeWin = RxRingSize - BufferedRxBytes()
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
            IpStackState.WriteBe16(tcp + 22UL, 1460U)
        }
        if dataLen > 0U && dataPtr != 0UL {
            SipAbi.MemCopy(tcp + uint64(hdrLen), dataPtr, uint64(dataLen))
        }
        IpStackState.WriteBe16(
            tcp + 16UL,
            IpStackState.ComputeIpv4TransportChecksum(IpStackState.LocalIpv4, _dstIp, 6U, tcp, tcpLen)
        )
        return NetLinkManager.TransmitFrame(tx, 34U + tcpLen)
    }

    /// Parses an incoming Ethernet+IPv4+TCP frame if it matches the active remote/local connection tuple.
    /// @param ethPtr Received Ethernet frame pointer.
    /// @param ethLen Received Ethernet frame length.
    /// @param outSeq Receives TCP sequence number.
    /// @param outAck Receives TCP acknowledgement number.
    /// @param outFlags Receives TCP flags byte.
    /// @param outDataPtr Receives pointer to TCP payload bytes.
    /// @param outDataLen Receives TCP payload byte length.
    /// @returns True when the frame matched the active TCP tuple.
    private func TryParseMatchingTcp(
        ethPtr uint64,
        ethLen uint32,
        out outSeq uint32,
        out outAck uint32,
        out outFlags uint32,
        out outDataPtr uint64,
        out outDataLen uint32
    ) bool {
        outSeq = 0U
        outAck = 0U
        outFlags = 0U
        outDataPtr = 0UL
        outDataLen = 0U
        if IpStackState.ReadBe16(ethPtr + 12UL) != 0x0800U || ethLen < 54U {
            return false
        }
        if SipAbi.ReadU8(ethPtr + 23UL) != 6U || IpStackState.ReadBe32(ethPtr + 26UL) != _dstIp {
            return false
        }
        let ihl = uint32(SipAbi.ReadU8(ethPtr + 14UL) & 0x0FU) * 4U
        let ipTotal = uint32(IpStackState.ReadBe16(ethPtr + 16UL))
        if ihl < 20U || ipTotal < (ihl + 20U) || (14U + ipTotal) > ethLen {
            return false
        }
        let tcp = ethPtr + 14UL + uint64(ihl)
        if IpStackState.ReadBe16(tcp + 0UL) != _dstPort || IpStackState.ReadBe16(tcp + 2UL) != _localPort {
            return false
        }
        let dataOff = (uint32(SipAbi.ReadU8(tcp + 12UL)) >> 4) * 4U
        if dataOff < 20U || (ihl + dataOff) > ipTotal {
            return false
        }
        outSeq = IpStackState.ReadBe32(tcp + 4UL)
        outAck = IpStackState.ReadBe32(tcp + 8UL)
        outFlags = uint32(SipAbi.ReadU8(tcp + 13UL))
        outDataPtr = tcp + uint64(dataOff)
        outDataLen = ipTotal - ihl - dataOff
        return true
    }
}
