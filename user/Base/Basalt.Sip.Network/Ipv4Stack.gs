package Basalt.Sip.Network

import Basalt.Sip.Common

/// Ring-3 IPv4 ICMP, UDP, and TCP RPC facade delegating to <see cref="NetLinkManager"/>, <see cref="IpStackState"/>, and <see cref="TcpConnection"/>.
public shared class Ipv4Stack {
    /// Resets IPv4/IPv6 routing state and DNS resolver caches.
    public func Reset() void {
        IpStackState.Reset()
        DnsResolver.Reset()
    }

    /// Sends one ICMP Echo Request to <paramref name="targetIp"/> and waits for the matching Echo Reply.
    /// @param targetIp Destination IPv4 address.
    /// @param seq 16-bit ICMP sequence number.
    /// @param outRxSeq Receives the echoed sequence number from the ICMP Echo Reply.
    /// @param outPeerMac Receives the resolved next-hop 48-bit MAC address.
    /// @returns True when a valid ICMP Echo Reply matched <paramref name="seq"/>.
    public func PingIpv4(targetIp uint32, seq uint16, out outRxSeq uint64, out outPeerMac uint64) bool {
        outRxSeq = 0UL
        outPeerMac = 0UL
        var dstMac uint64 = 0UL
        if !IpStackState.ResolveArp(targetIp, out dstMac) {
            return false
        }

        let tx = NetLinkManager.TxBuildScratchVirt
        let icmpLen uint32 = 16U
        IpStackState.WriteEthIpv4Header(tx, dstMac, targetIp, 1U, icmpLen)
        let icmp = tx + 34UL
        SipAbi.WriteU8(icmp + 0UL, 8U)
        SipAbi.WriteU8(icmp + 1UL, 0U)
        IpStackState.WriteBe16(icmp + 2UL, 0U)
        IpStackState.WriteBe16(icmp + 4UL, 0xBA5AU)
        IpStackState.WriteBe16(icmp + 6UL, seq)
        SipAbi.WriteU64(icmp + 8UL, 0x544C415341423130UL)
        IpStackState.WriteBe16(icmp + 2UL, IpStackState.ComputeChecksum16(icmp, icmpLen))

        if !NetLinkManager.TransmitFrame(tx, 34U + icmpLen) {
            return false
        }

        var loops uint32 = 0U
        while loops < 32U {
            var ethPtr uint64 = 0UL
            var ethLen uint32 = 0U
            var descIdx uint16 = 0U
            if !NetLinkManager.WaitForRxFrameTimed(500UL, out ethPtr, out ethLen, out descIdx) {
                return false
            }
            if IpStackState.ReadBe16(ethPtr + 12UL) == 0x0800U && ethLen >= 42U {
                let proto = SipAbi.ReadU8(ethPtr + 23UL)
                let srcIp = IpStackState.ReadBe32(ethPtr + 26UL)
                let ihl = uint32(SipAbi.ReadU8(ethPtr + 14UL) & 0x0FU) * 4U
                if proto == 1U && srcIp == targetIp && ethLen >= 14U + ihl + 8U {
                    let rIcmp = ethPtr + 14UL + uint64(ihl)
                    if SipAbi.ReadU8(rIcmp + 0UL) == 0U && IpStackState.ReadBe16(rIcmp + 4UL) == 0xBA5AU &&
                        IpStackState.ReadBe16(rIcmp + 6UL) == seq {
                        NetLinkManager.RecycleRxBuffer(descIdx)
                        outRxSeq = uint64(seq)
                        outPeerMac = dstMac
                        return true
                    }
                }
            }
            let _ = IpStackState.HandleBackgroundFrame(ethPtr, ethLen)
            NetLinkManager.RecycleRxBuffer(descIdx)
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
        if !IpStackState.ResolveArp(dstIp, out dstMac) {
            return false
        }

        let tx = NetLinkManager.TxBuildScratchVirt
        let udpLen = 8U + reqLen
        IpStackState.WriteEthIpv4Header(tx, dstMac, dstIp, 17U, udpLen)
        let udp = tx + 34UL
        IpStackState.WriteBe16(udp + 0UL, localPort)
        IpStackState.WriteBe16(udp + 2UL, dstPort)
        IpStackState.WriteBe16(udp + 4UL, uint16(udpLen))
        IpStackState.WriteBe16(udp + 6UL, 0U)
        SipAbi.WriteU64(udp + 8UL, req0)
        SipAbi.WriteU64(udp + 16UL, req1)
        let udpCsum = IpStackState.ComputeIpv4TransportChecksum(IpStackState.LocalIpv4, dstIp, 17U, udp, udpLen)
        IpStackState.WriteBe16(
            udp + 6UL,
            if udpCsum == 0U {
                0xFFFFU
            } else {
                udpCsum
            }
        )

        if !NetLinkManager.TransmitFrame(tx, 34U + udpLen) {
            return false
        }

        var loops uint32 = 0U
        while loops < 32U {
            var ethPtr uint64 = 0UL
            var ethLen uint32 = 0U
            var descIdx uint16 = 0U
            if !NetLinkManager.WaitForRxFrameTimed(500UL, out ethPtr, out ethLen, out descIdx) {
                return false
            }
            if IpStackState.ReadBe16(ethPtr + 12UL) == 0x0800U && ethLen >= 42U {
                let proto = SipAbi.ReadU8(ethPtr + 23UL)
                let srcIp = IpStackState.ReadBe32(ethPtr + 26UL)
                let ihl = uint32(SipAbi.ReadU8(ethPtr + 14UL) & 0x0FU) * 4U
                if proto == 17U && srcIp == dstIp && ethLen >= 14U + ihl + 8U {
                    let rUdp = ethPtr + 14UL + uint64(ihl)
                    let rSrcPort = IpStackState.ReadBe16(rUdp + 0UL)
                    let rDstPort = IpStackState.ReadBe16(rUdp + 2UL)
                    let rUdpLen = uint32(IpStackState.ReadBe16(rUdp + 4UL))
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
                        NetLinkManager.RecycleRxBuffer(descIdx)
                        outRespLen = payLen
                        outResp0 = p0
                        outResp1 = p1
                        outPeerPort = rSrcPort
                        return true
                    }
                }
            }
            let _ = IpStackState.HandleBackgroundFrame(ethPtr, ethLen)
            NetLinkManager.RecycleRxBuffer(descIdx)
            loops = loops + 1U
        }
        return false
    }

    /// Executes a reliable streaming TCP exchange (3-way handshake, SendAll, multi-segment/out-of-order receive up to maxRespBytes, and FIN-ACK teardown).
    /// @param dstIp Destination IPv4 address.
    /// @param localPort Source TCP port.
    /// @param dstPort Destination TCP port.
    /// @param payloadVaddr Mapped client payload VMO (request at +0, response written at +2048).
    /// @param reqLen Request payload byte length (1..2048).
    /// @param maxRespBytes Maximum response bytes writable starting at payloadVaddr + 2048.
    /// @param outRespLen Receives total received response payload byte length.
    /// @param outRespFnv Receives the 64-bit FNV-1a digest of the received response payload.
    /// @returns True when the TCP handshake, data exchange, and FIN teardown completed cleanly.
    public func TcpExchange(
        dstIp uint32,
        localPort uint16,
        dstPort uint16,
        payloadVaddr uint64,
        reqLen uint32,
        maxRespBytes uint32,
        out outRespLen uint32,
        out outRespFnv uint64
    ) bool {
        outRespLen = 0U
        outRespFnv = 0UL
        if reqLen == 0U || reqLen > 2048U || maxRespBytes == 0U {
            return false
        }

        if !TcpConnection.Connect(dstIp, localPort, dstPort) {
            return false
        }
        if !TcpConnection.SendAll(payloadVaddr, reqLen) {
            TcpConnection.Close()
            return false
        }

        let respBase = payloadVaddr + 2048UL
        var totalRx uint32 = 0U
        while totalRx < maxRespBytes {
            var got uint32 = 0U
            if !TcpConnection.ReadAvailable(respBase + uint64(totalRx), maxRespBytes - totalRx, 2000UL, out got) {
                break
            }
            if got == 0U {
                break
            }
            totalRx = totalRx + got
        }

        TcpConnection.Close()
        if totalRx == 0U {
            return false
        }
        outRespLen = totalRx
        outRespFnv = SipServiceProtocol.ComputeFnv1a64(respBase, uint64(totalRx))
        return true
    }
}
