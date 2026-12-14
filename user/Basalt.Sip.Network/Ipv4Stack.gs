package Basalt.Sip.Network

import Basalt.Sip.Common

/// Ring-3 Ethernet II, ARP, IPv4, ICMP, UDP, and TCP client protocol stack running directly over <see cref="VirtioNetDevice"/>.
public shared class Ipv4Stack {
    /// Cached 48-bit MAC address of the gateway/peer resolved via ARP.
    private var _peerMac48 uint64 = 0UL

    /// Monotonic IPv4 packet identification counter.
    private var _ipIdent uint16 = 1U

    /// Resets cached ARP and packet identification state.
    public func Reset() void {
        _peerMac48 = 0UL
        _ipIdent = 1U
    }

    /// Resolves the 48-bit Ethernet MAC address for <paramref name="targetIp"/> via ARP Request/Reply over hardware VirtIO-Net DMA.
    /// @param targetIp Target IPv4 address in host-order big-endian representation.
    /// @param outMac48 Receives the resolved 48-bit MAC address packed little-endian.
    /// @returns True when the peer MAC address was resolved.
    public func ResolveArp(targetIp uint32, out outMac48 uint64) bool {
        if _peerMac48 != 0UL {
            outMac48 = _peerMac48
            return true
        }
        outMac48 = 0UL
        let tx = VirtioNetDevice.TxBuildScratchVirt
        var attempt uint32 = 0U
        while attempt < 3U {
            WriteMac48(tx + 0UL, 0x0000FFFFFFFFFFFFUL)
            WriteMac48(tx + 6UL, VirtioNetDevice.Mac48)
            WriteBe16(tx + 12UL, 0x0806U)
            WriteBe16(tx + 14UL, 1U)
            WriteBe16(tx + 16UL, 0x0800U)
            SipAbi.WriteU8(tx + 18UL, 6U)
            SipAbi.WriteU8(tx + 19UL, 4U)
            WriteBe16(tx + 20UL, 1U)
            WriteMac48(tx + 22UL, VirtioNetDevice.Mac48)
            WriteBe32(tx + 28UL, InputNetworkProtocol.GuestIpv4)
            WriteMac48(tx + 32UL, 0UL)
            WriteBe32(tx + 38UL, targetIp)

            if !VirtioNetDevice.TransmitFrame(tx, 42U) {
                return false
            }

            var waitLoops uint32 = 0U
            while waitLoops < 16U {
                var ethPtr uint64 = 0UL
                var ethLen uint32 = 0U
                var descIdx uint16 = 0U
                if !WaitForRxFrame(out ethPtr, out ethLen, out descIdx) {
                    break
                }
                let etherType = ReadBe16(ethPtr + 12UL)
                if etherType == 0x0806U && ethLen >= 42U {
                    let arpOp = ReadBe16(ethPtr + 20UL)
                    let senderIp = ReadBe32(ethPtr + 28UL)
                    let senderMac = ReadMac48(ethPtr + 22UL)
                    if arpOp == 2U && senderIp == targetIp && senderMac != 0UL {
                        _peerMac48 = senderMac
                        VirtioNetDevice.RecycleRxBuffer(descIdx)
                        outMac48 = senderMac
                        return true
                    }
                    if arpOp == 1U && ReadBe32(ethPtr + 38UL) == InputNetworkProtocol.GuestIpv4 {
                        SendArpReply(senderMac, senderIp)
                    }
                }
                VirtioNetDevice.RecycleRxBuffer(descIdx)
                waitLoops = waitLoops + 1U
            }
            attempt = attempt + 1U
        }
        return false
    }

    /// Sends one ICMP Echo Request to <paramref name="targetIp"/> and waits for the matching Echo Reply.
    /// @param targetIp Destination IPv4 address.
    /// @param seq 16-bit ICMP sequence number.
    /// @param outRxSeq Receives the echoed sequence number from the ICMP Echo Reply.
    /// @param outPeerMac Receives the resolved peer 48-bit MAC address.
    /// @returns True when a valid ICMP Echo Reply matched <paramref name="seq"/>.
    public func PingIpv4(targetIp uint32, seq uint16, out outRxSeq uint64, out outPeerMac uint64) bool {
        outRxSeq = 0UL
        outPeerMac = 0UL
        var dstMac uint64 = 0UL
        if !ResolveArp(targetIp, out dstMac) {
            return false
        }

        let tx = VirtioNetDevice.TxBuildScratchVirt
        let icmpLen uint32 = 16U
        WriteEthIpv4Header(tx, dstMac, targetIp, 1U, icmpLen)
        let icmp = tx + 34UL
        SipAbi.WriteU8(icmp + 0UL, 8U)
        SipAbi.WriteU8(icmp + 1UL, 0U)
        WriteBe16(icmp + 2UL, 0U)
        WriteBe16(icmp + 4UL, 0xBA5AU)
        WriteBe16(icmp + 6UL, seq)
        SipAbi.WriteU64(icmp + 8UL, 0x544C415341423130UL)
        WriteBe16(icmp + 2UL, ComputeChecksum16(icmp, icmpLen))

        if !VirtioNetDevice.TransmitFrame(tx, 34U + icmpLen) {
            return false
        }

        var loops uint32 = 0U
        while loops < 32U {
            var ethPtr uint64 = 0UL
            var ethLen uint32 = 0U
            var descIdx uint16 = 0U
            if !WaitForRxFrame(out ethPtr, out ethLen, out descIdx) {
                return false
            }
            if HandleBackgroundArp(ethPtr, ethLen) {
                VirtioNetDevice.RecycleRxBuffer(descIdx)
                loops = loops + 1U
                continue
            }
            if ReadBe16(ethPtr + 12UL) == 0x0800U && ethLen >= 42U {
                let proto = SipAbi.ReadU8(ethPtr + 23UL)
                let srcIp = ReadBe32(ethPtr + 26UL)
                let ihl = uint32(SipAbi.ReadU8(ethPtr + 14UL) & 0x0FU) * 4U
                if proto == 1U && srcIp == targetIp && ethLen >= 14U + ihl + 8U {
                    let rIcmp = ethPtr + 14UL + uint64(ihl)
                    if SipAbi.ReadU8(rIcmp + 0UL) == 0U &&
                        ReadBe16(rIcmp + 4UL) == 0xBA5AU &&
                        ReadBe16(rIcmp + 6UL) == seq {
                        VirtioNetDevice.RecycleRxBuffer(descIdx)
                        outRxSeq = uint64(seq)
                        outPeerMac = dstMac
                        return true
                    }
                }
            }
            VirtioNetDevice.RecycleRxBuffer(descIdx)
            loops = loops + 1U
        }
        return false
    }

    /// Sends one inline up-to-16-byte UDP datagram and awaits a UDP reply addressed to <paramref name="localPort"/>.
    /// @param dstIp Destination IPv4 address.
    /// @param localPort Source UDP port bound for the reply.
    /// @param dstPort Destination UDP port.
    /// @param reqLen Exact request payload byte length (1..16).
    /// @param req0 First 8 request payload bytes packed little-endian.
    /// @param req1 Second 8 request payload bytes packed little-endian.
    /// @param outRespLen Receives the reply payload byte length.
    /// @param outResp0 Receives the first 8 reply payload bytes packed little-endian.
    /// @param outResp1 Receives the next 8 reply payload bytes packed little-endian.
    /// @param outPeerPort Receives the responder source UDP port.
    /// @returns True when a valid UDP reply was received.
    public func UdpExchange(
        dstIp uint32,
        localPort uint16,
        dstPort uint16,
        reqLen uint32,
        req0 uint64,
        req1 uint64,
        out outRespLen uint32,
        out outResp0 uint64,
        out outResp1 uint64,
        out outPeerPort uint16
    ) bool {
        outRespLen = 0U
        outResp0 = 0UL
        outResp1 = 0UL
        outPeerPort = 0U
        if reqLen == 0U || reqLen > 16U {
            return false
        }

        var dstMac uint64 = 0UL
        if !ResolveArp(dstIp, out dstMac) {
            return false
        }

        let tx = VirtioNetDevice.TxBuildScratchVirt
        let udpLen = 8U + reqLen
        WriteEthIpv4Header(tx, dstMac, dstIp, 17U, udpLen)
        let udp = tx + 34UL
        WriteBe16(udp + 0UL, localPort)
        WriteBe16(udp + 2UL, dstPort)
        WriteBe16(udp + 4UL, uint16(udpLen))
        WriteBe16(udp + 6UL, 0U)
        SipAbi.WriteU64(udp + 8UL, req0)
        SipAbi.WriteU64(udp + 16UL, req1)
        let udpCsum = ComputeTransportChecksum(InputNetworkProtocol.GuestIpv4, dstIp, 17U, udp, udpLen)
        WriteBe16(
            udp + 6UL,
            if udpCsum == 0U {
                0xFFFFU
            } else {
                udpCsum
            }
        )

        if !VirtioNetDevice.TransmitFrame(tx, 34U + udpLen) {
            return false
        }

        var loops uint32 = 0U
        while loops < 32U {
            var ethPtr uint64 = 0UL
            var ethLen uint32 = 0U
            var descIdx uint16 = 0U
            if !WaitForRxFrame(out ethPtr, out ethLen, out descIdx) {
                return false
            }
            if HandleBackgroundArp(ethPtr, ethLen) {
                VirtioNetDevice.RecycleRxBuffer(descIdx)
                loops = loops + 1U
                continue
            }
            if ReadBe16(ethPtr + 12UL) == 0x0800U && ethLen >= 42U {
                let proto = SipAbi.ReadU8(ethPtr + 23UL)
                let srcIp = ReadBe32(ethPtr + 26UL)
                let ihl = uint32(SipAbi.ReadU8(ethPtr + 14UL) & 0x0FU) * 4U
                if proto == 17U && srcIp == dstIp && ethLen >= 14U + ihl + 8U {
                    let rUdp = ethPtr + 14UL + uint64(ihl)
                    let rSrcPort = ReadBe16(rUdp + 0UL)
                    let rDstPort = ReadBe16(rUdp + 2UL)
                    let rUdpLen = uint32(ReadBe16(rUdp + 4UL))
                    if rDstPort == localPort && rUdpLen >= 8U && (14U + ihl + rUdpLen) <= ethLen {
                        let payLen = rUdpLen - 8U
                        var p0 uint64 = 0UL
                        var p1 uint64 = 0UL
                        var idx uint32 = 0U
                        while idx < payLen && idx < 16U {
                            let b = uint64(SipAbi.ReadU8(rUdp + 8UL + uint64(idx)))
                            if idx < 8U {
                                p0 = p0 | (b << int32(idx * 8U))
                            } else {
                                p1 = p1 | (b << int32((idx - 8U) * 8U))
                            }
                            idx = idx + 1U
                        }
                        VirtioNetDevice.RecycleRxBuffer(descIdx)
                        outRespLen = payLen
                        outResp0 = p0
                        outResp1 = p1
                        outPeerPort = rSrcPort
                        return true
                    }
                }
            }
            VirtioNetDevice.RecycleRxBuffer(descIdx)
            loops = loops + 1U
        }
        return false
    }

    /// Executes a complete TCP 3-way handshake, transmits <paramref name="reqLen"/> bytes from <paramref name="payloadVaddr"/>, receives response bytes into <paramref name="payloadVaddr"/> + 2048, and closes via FIN-ACK.
    /// @param dstIp Destination IPv4 address.
    /// @param localPort Source TCP port.
    /// @param dstPort Destination TCP port.
    /// @param payloadVaddr Mapped 4 KiB client payload VMO (request at +0, response written at +2048).
    /// @param reqLen Request payload byte length (1..1400).
    /// @param outRespLen Receives total received response payload byte length.
    /// @param outRespFnv Receives the 64-bit FNV-1a digest of the received response payload.
    /// @returns True when the TCP handshake, data exchange, and FIN teardown completed cleanly.
    public func TcpExchange(
        dstIp uint32,
        localPort uint16,
        dstPort uint16,
        payloadVaddr uint64,
        reqLen uint32,
        out outRespLen uint32,
        out outRespFnv uint64
    ) bool {
        outRespLen = 0U
        outRespFnv = 0UL
        if reqLen == 0U || reqLen > 1400U {
            return false
        }

        var dstMac uint64 = 0UL
        if !ResolveArp(dstIp, out dstMac) {
            return false
        }

        var sndNxt uint32 = 0x10203040U
        var rcvNxt uint32 = 0U
        if !SendTcpSegment(dstMac, dstIp, localPort, dstPort, sndNxt, 0U, 0x02U, 0UL, 0U) {
            return false
        }
        sndNxt = sndNxt + 1U

        var established = false
        var loops uint32 = 0U
        while !established && loops < 32U {
            var ethPtr uint64 = 0UL
            var ethLen uint32 = 0U
            var descIdx uint16 = 0U
            if !WaitForRxFrame(out ethPtr, out ethLen, out descIdx) {
                return false
            }
            if HandleBackgroundArp(ethPtr, ethLen) {
                VirtioNetDevice.RecycleRxBuffer(descIdx)
                loops = loops + 1U
                continue
            }
            var rxSeq uint32 = 0U
            var rxAck uint32 = 0U
            var rxFlags uint32 = 0U
            var dataPtr uint64 = 0UL
            var dataLen uint32 = 0U
            if TryParseTcpFrame(
                ethPtr,
                ethLen,
                dstIp,
                dstPort,
                localPort,
                out rxSeq,
                out rxAck,
                out rxFlags,
                out dataPtr,
                out dataLen
            ) {
                if (rxFlags & 0x12U) == 0x12U && rxAck == sndNxt {
                    rcvNxt = rxSeq + 1U
                    established = true
                }
            }
            VirtioNetDevice.RecycleRxBuffer(descIdx)
            loops = loops + 1U
        }
        if !established {
            return false
        }

        if !SendTcpSegment(dstMac, dstIp, localPort, dstPort, sndNxt, rcvNxt, 0x10U, 0UL, 0U) {
            return false
        }
        if !SendTcpSegment(dstMac, dstIp, localPort, dstPort, sndNxt, rcvNxt, 0x18U, payloadVaddr, reqLen) {
            return false
        }
        sndNxt = sndNxt + reqLen

        let respBase = payloadVaddr + 2048UL
        var totalRx uint32 = 0U
        var peerFin = false
        loops = 0U
        while !peerFin && loops < 64U {
            var ethPtr uint64 = 0UL
            var ethLen uint32 = 0U
            var descIdx uint16 = 0U
            if !WaitForRxFrame(out ethPtr, out ethLen, out descIdx) {
                break
            }
            if HandleBackgroundArp(ethPtr, ethLen) {
                VirtioNetDevice.RecycleRxBuffer(descIdx)
                loops = loops + 1U
                continue
            }
            var rxSeq uint32 = 0U
            var rxAck uint32 = 0U
            var rxFlags uint32 = 0U
            var dataPtr uint64 = 0UL
            var dataLen uint32 = 0U
            if TryParseTcpFrame(
                ethPtr,
                ethLen,
                dstIp,
                dstPort,
                localPort,
                out rxSeq,
                out rxAck,
                out rxFlags,
                out dataPtr,
                out dataLen
            ) {
                if dataLen > 0U && rxSeq == rcvNxt && (totalRx + dataLen) <= 2048U {
                    SipAbi.MemCopy(respBase + uint64(totalRx), dataPtr, uint64(dataLen))
                    totalRx = totalRx + dataLen
                    rcvNxt = rcvNxt + dataLen
                }
                if (rxFlags & 0x01U) != 0U {
                    rcvNxt = rcvNxt + 1U
                    peerFin = true
                }
                if dataLen > 0U || peerFin {
                    let _ = SendTcpSegment(dstMac, dstIp, localPort, dstPort, sndNxt, rcvNxt, 0x10U, 0UL, 0U)
                }
            }
            VirtioNetDevice.RecycleRxBuffer(descIdx)
            loops = loops + 1U
        }

        if totalRx == 0U {
            return false
        }

        let _ = SendTcpSegment(dstMac, dstIp, localPort, dstPort, sndNxt, rcvNxt, 0x11U, 0UL, 0U)
        outRespLen = totalRx
        outRespFnv = ComputeFnv1a64(respBase, uint64(totalRx))
        return true
    }

    /// Waits ticklessly on <see cref="VirtioNetDevice.RxIrqHandle"/> until one raw Ethernet frame arrives.
    /// @param outEthPtr Receives virtual address of the Ethernet frame.
    /// @param outEthLen Receives byte length of the Ethernet frame.
    /// @param outDescIdx Receives RX descriptor index to recycle.
    /// @returns True when an Ethernet frame was dequeued cleanly.
    private func WaitForRxFrame(out outEthPtr uint64, out outEthLen uint32, out outDescIdx uint16) bool {
        outEthPtr = 0UL
        outEthLen = 0U
        outDescIdx = 0U
        var tries uint32 = 0U
        while tries < 64U {
            if VirtioNetDevice.TryPopRxFrame(out outEthPtr, out outEthLen, out outDescIdx) {
                return true
            }
            var waitIdx uint64 = 0UL
            let wSt = SipAbi.WaitSetWait(
                0UL,
                VirtioNetDevice.RxIrqHandle,
                1UL,
                SipAbi.WaitAny,
                SipAbi.NoDeadline,
                out waitIdx
            )
            if wSt != 0L {
                return false
            }
            tries = tries + 1U
        }
        return false
    }

    /// Checks whether <paramref name="ethPtr"/> is an incoming ARP Request targeting our guest IP and replies immediately if so.
    /// @param ethPtr Virtual address of received Ethernet frame.
    /// @param ethLen Received Ethernet frame byte length.
    /// @returns True when the frame was an ARP Request handled in the background.
    private func HandleBackgroundArp(ethPtr uint64, ethLen uint32) bool {
        if ReadBe16(ethPtr + 12UL) == 0x0806U && ethLen >= 42U {
            if ReadBe16(ethPtr + 20UL) == 1U && ReadBe32(ethPtr + 38UL) == InputNetworkProtocol.GuestIpv4 {
                SendArpReply(ReadMac48(ethPtr + 22UL), ReadBe32(ethPtr + 28UL))
                return true
            }
        }
        return false
    }

    /// Transmits a 42-byte Ethernet+ARP Reply to a peer requesting our guest IPv4 address.
    /// @param dstMac Target peer 48-bit MAC address.
    /// @param dstIp Target peer IPv4 address.
    private func SendArpReply(dstMac uint64, dstIp uint32) void {
        let tx = VirtioNetDevice.TxBuildScratchVirt
        WriteMac48(tx + 0UL, dstMac)
        WriteMac48(tx + 6UL, VirtioNetDevice.Mac48)
        WriteBe16(tx + 12UL, 0x0806U)
        WriteBe16(tx + 14UL, 1U)
        WriteBe16(tx + 16UL, 0x0800U)
        SipAbi.WriteU8(tx + 18UL, 6U)
        SipAbi.WriteU8(tx + 19UL, 4U)
        WriteBe16(tx + 20UL, 2U)
        WriteMac48(tx + 22UL, VirtioNetDevice.Mac48)
        WriteBe32(tx + 28UL, InputNetworkProtocol.GuestIpv4)
        WriteMac48(tx + 32UL, dstMac)
        WriteBe32(tx + 38UL, dstIp)
        let _ = VirtioNetDevice.TransmitFrame(tx, 42U)
    }

    /// Constructs and transmits one IPv4 TCP segment over Ethernet II.
    /// @param dstMac Destination 48-bit MAC address.
    /// @param dstIp Destination IPv4 address.
    /// @param srcPort Source TCP port.
    /// @param dstPort Destination TCP port.
    /// @param seq TCP sequence number.
    /// @param ack TCP acknowledgement number.
    /// @param flags TCP control flags byte (SYN=0x02, ACK=0x10, PSH=0x08, FIN=0x01).
    /// @param dataPtr Optional payload virtual address, or 0.
    /// @param dataLen Payload byte length (0..1400).
    /// @returns True when the frame transmitted cleanly.
    private func SendTcpSegment(
        dstMac uint64,
        dstIp uint32,
        srcPort uint16,
        dstPort uint16,
        seq uint32,
        ack uint32,
        flags uint32,
        dataPtr uint64,
        dataLen uint32
    ) bool {
        let tx = VirtioNetDevice.TxBuildScratchVirt
        let tcpLen = 20U + dataLen
        WriteEthIpv4Header(tx, dstMac, dstIp, 6U, tcpLen)
        let tcp = tx + 34UL
        WriteBe16(tcp + 0UL, srcPort)
        WriteBe16(tcp + 2UL, dstPort)
        WriteBe32(tcp + 4UL, seq)
        WriteBe32(tcp + 8UL, ack)
        SipAbi.WriteU8(tcp + 12UL, 0x50U)
        SipAbi.WriteU8(tcp + 13UL, uint8(flags & 0xFFU))
        WriteBe16(tcp + 14UL, 16384U)
        WriteBe16(tcp + 16UL, 0U)
        WriteBe16(tcp + 18UL, 0U)
        if dataLen > 0U && dataPtr != 0UL {
            SipAbi.MemCopy(tcp + 20UL, dataPtr, uint64(dataLen))
        }
        WriteBe16(tcp + 16UL, ComputeTransportChecksum(InputNetworkProtocol.GuestIpv4, dstIp, 6U, tcp, tcpLen))
        return VirtioNetDevice.TransmitFrame(tx, 34U + tcpLen)
    }

    /// Parses an incoming Ethernet+IPv4+TCP frame matching the expected remote/local tuple.
    /// @param ethPtr Virtual address of received Ethernet frame.
    /// @param ethLen Received Ethernet frame byte length.
    /// @param expectedSrcIp Expected remote IPv4 address.
    /// @param expectedSrcPort Expected remote TCP port.
    /// @param expectedDstPort Expected local TCP port.
    /// @param outSeq Receives the TCP sequence number.
    /// @param outAck Receives the TCP acknowledgement number.
    /// @param outFlags Receives the TCP flags byte.
    /// @param outDataPtr Receives pointer to TCP payload bytes.
    /// @param outDataLen Receives TCP payload byte length.
    /// @returns True when the frame matched the active TCP tuple.
    private func TryParseTcpFrame(
        ethPtr uint64,
        ethLen uint32,
        expectedSrcIp uint32,
        expectedSrcPort uint16,
        expectedDstPort uint16,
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
        if ReadBe16(ethPtr + 12UL) != 0x0800U || ethLen < 54U {
            return false
        }
        if SipAbi.ReadU8(ethPtr + 23UL) != 6U || ReadBe32(ethPtr + 26UL) != expectedSrcIp {
            return false
        }
        let ihl = uint32(SipAbi.ReadU8(ethPtr + 14UL) & 0x0FU) * 4U
        let ipTotal = uint32(ReadBe16(ethPtr + 16UL))
        if ihl < 20U || ipTotal < (ihl + 20U) || (14U + ipTotal) > ethLen {
            return false
        }
        let tcp = ethPtr + 14UL + uint64(ihl)
        if ReadBe16(tcp + 0UL) != expectedSrcPort || ReadBe16(tcp + 2UL) != expectedDstPort {
            return false
        }
        let dataOff = (uint32(SipAbi.ReadU8(tcp + 12UL)) >> 4) * 4U
        if dataOff < 20U || (ihl + dataOff) > ipTotal {
            return false
        }
        outSeq = ReadBe32(tcp + 4UL)
        outAck = ReadBe32(tcp + 8UL)
        outFlags = uint32(SipAbi.ReadU8(tcp + 13UL))
        outDataPtr = tcp + uint64(dataOff)
        outDataLen = ipTotal - ihl - dataOff
        return true
    }

    /// Writes a 14-byte Ethernet II header followed by a 20-byte IPv4 header with valid header checksum.
    /// @param buf Base virtual address of the frame buffer.
    /// @param dstMac Destination 48-bit MAC address.
    /// @param dstIp Destination IPv4 address.
    /// @param proto IPv4 protocol number (1=ICMP, 6=TCP, 17=UDP).
    /// @param payloadLen Transport payload byte length following the 20-byte IPv4 header.
    private func WriteEthIpv4Header(buf uint64, dstMac uint64, dstIp uint32, proto uint8, payloadLen uint32) void {
        WriteMac48(buf + 0UL, dstMac)
        WriteMac48(buf + 6UL, VirtioNetDevice.Mac48)
        WriteBe16(buf + 12UL, 0x0800U)

        let ip = buf + 14UL
        SipAbi.WriteU8(ip + 0UL, 0x45U)
        SipAbi.WriteU8(ip + 1UL, 0U)
        WriteBe16(ip + 2UL, uint16(20U + payloadLen))
        WriteBe16(ip + 4UL, _ipIdent)
        _ipIdent = _ipIdent + 1U
        WriteBe16(ip + 6UL, 0x4000U)
        SipAbi.WriteU8(ip + 8UL, 64U)
        SipAbi.WriteU8(ip + 9UL, proto)
        WriteBe16(ip + 10UL, 0U)
        WriteBe32(ip + 12UL, InputNetworkProtocol.GuestIpv4)
        WriteBe32(ip + 16UL, dstIp)
        WriteBe16(ip + 10UL, ComputeChecksum16(ip, 20U))
    }

    /// Computes an RFC 1071 16-bit ones-complement checksum over <paramref name="len"/> bytes at <paramref name="addr"/>.
    /// @param addr Starting virtual address.
    /// @param len Byte length to sum.
    /// @returns 16-bit internet checksum in host byte order.
    private func ComputeChecksum16(addr uint64, len uint32) uint16 {
        var sum uint32 = 0U
        var i uint32 = 0U
        while i + 1U < len {
            let hi = uint32(SipAbi.ReadU8(addr + uint64(i)))
            let lo = uint32(SipAbi.ReadU8(addr + uint64(i) + 1UL))
            sum = sum + ((hi << 8) | lo)
            i = i + 2U
        }
        if i < len {
            sum = sum + (uint32(SipAbi.ReadU8(addr + uint64(i))) << 8)
        }
        while (sum >> 16) != 0U {
            sum = (sum & 0xFFFFU) + (sum >> 16)
        }
        return uint16((~sum) & 0xFFFFU)
    }

    /// Computes an IPv4 pseudo-header plus transport-segment 16-bit checksum for UDP or TCP.
    /// @param srcIp Source IPv4 address.
    /// @param dstIp Destination IPv4 address.
    /// @param proto IPv4 protocol number (6=TCP, 17=UDP).
    /// @param segAddr Virtual address of the TCP or UDP header + payload.
    /// @param segLen Total byte length of the TCP or UDP segment.
    /// @returns 16-bit internet checksum in host byte order.
    private func ComputeTransportChecksum(
        srcIp uint32,
        dstIp uint32,
        proto uint32,
        segAddr uint64,
        segLen uint32
    ) uint16 {
        var sum uint32 = 0U
        sum = sum + ((srcIp >> 16) & 0xFFFFU) + (srcIp & 0xFFFFU)
        sum = sum + ((dstIp >> 16) & 0xFFFFU) + (dstIp & 0xFFFFU)
        sum = sum + proto + segLen
        var i uint32 = 0U
        while i + 1U < segLen {
            let hi = uint32(SipAbi.ReadU8(segAddr + uint64(i)))
            let lo = uint32(SipAbi.ReadU8(segAddr + uint64(i) + 1UL))
            sum = sum + ((hi << 8) | lo)
            i = i + 2U
        }
        if i < segLen {
            sum = sum + (uint32(SipAbi.ReadU8(segAddr + uint64(i))) << 8)
        }
        while (sum >> 16) != 0U {
            sum = (sum & 0xFFFFU) + (sum >> 16)
        }
        return uint16((~sum) & 0xFFFFU)
    }

    /// Computes standard 64-bit FNV-1a over <paramref name="len"/> bytes at <paramref name="addr"/>.
    /// @param addr Starting virtual address.
    /// @param len Byte length to hash.
    /// @returns 64-bit FNV-1a digest.
    private func ComputeFnv1a64(addr uint64, len uint64) uint64 {
        var h uint64 = 0xCBF29CE484222325UL
        var i uint64 = 0UL
        while i < len {
            h = (h ^ uint64(SipAbi.ReadU8(addr + i))) * 0x00000100000001B3UL
            i = i + 1UL
        }
        return h
    }

    /// Writes a 48-bit little-endian packed MAC address as 6 consecutive network-order bytes.
    /// @param addr Destination virtual address.
    /// @param mac48 48-bit MAC address with byte 0 in low 8 bits.
    private func WriteMac48(addr uint64, mac48 uint64) void {
        var i uint64 = 0UL
        while i < 6UL {
            SipAbi.WriteU8(addr + i, uint8((mac48 >> int32(i * 8UL)) & 0xFFUL))
            i = i + 1UL
        }
    }

    /// Reads 6 consecutive network-order MAC bytes into a little-endian packed 48-bit integer.
    /// @param addr Source virtual address.
    /// @returns Packed 48-bit MAC address.
    private func ReadMac48(addr uint64) uint64 {
        var m uint64 = 0UL
        var i uint64 = 0UL
        while i < 6UL {
            m = m | (uint64(SipAbi.ReadU8(addr + i)) << int32(i * 8UL))
            i = i + 1UL
        }
        return m
    }

    /// Writes a 16-bit big-endian integer at <paramref name="addr"/>.
    /// @param addr Destination virtual address.
    /// @param val Host-order 16-bit value.
    private func WriteBe16(addr uint64, val uint16) void {
        SipAbi.WriteU8(addr + 0UL, uint8((val >> 8) & 0xFFU))
        SipAbi.WriteU8(addr + 1UL, uint8(val & 0xFFU))
    }

    /// Reads a 16-bit big-endian integer from <paramref name="addr"/>.
    /// @param addr Source virtual address.
    /// @returns Host-order 16-bit value.
    private func ReadBe16(addr uint64) uint16 {
        let hi = uint16(SipAbi.ReadU8(addr + 0UL))
        let lo = uint16(SipAbi.ReadU8(addr + 1UL))
        return (hi << 8) | lo
    }

    /// Writes a 32-bit big-endian integer at <paramref name="addr"/>.
    /// @param addr Destination virtual address.
    /// @param val Host-order 32-bit value.
    private func WriteBe32(addr uint64, val uint32) void {
        SipAbi.WriteU8(addr + 0UL, uint8((val >> 24) & 0xFFU))
        SipAbi.WriteU8(addr + 1UL, uint8((val >> 16) & 0xFFU))
        SipAbi.WriteU8(addr + 2UL, uint8((val >> 8) & 0xFFU))
        SipAbi.WriteU8(addr + 3UL, uint8(val & 0xFFU))
    }

    /// Reads a 32-bit big-endian integer from <paramref name="addr"/>.
    /// @param addr Source virtual address.
    /// @returns Host-order 32-bit value.
    private func ReadBe32(addr uint64) uint32 {
        let b0 = uint32(SipAbi.ReadU8(addr + 0UL))
        let b1 = uint32(SipAbi.ReadU8(addr + 1UL))
        let b2 = uint32(SipAbi.ReadU8(addr + 2UL))
        let b3 = uint32(SipAbi.ReadU8(addr + 3UL))
        return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
    }
}
