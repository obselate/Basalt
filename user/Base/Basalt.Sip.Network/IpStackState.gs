package Basalt.Sip.Network

import Basalt.Sip.Common

/// Maintains dynamic IPv4 and IPv6 link-local configuration, subnet routing, ARP and Neighbor Discovery caches, DHCPv4 client negotiation, and background ICMP/ND responders.
public shared class IpStackState {
    /// Maximum cached IPv4 ARP table entries.
    private const ArpCacheSize int32 = 8

    /// Maximum cached IPv6 Neighbor Discovery table entries.
    private const NdCacheSize int32 = 4

    /// Active local IPv4 address in host big-endian order (defaults to 10.0.2.15 until DHCPv4 updates it).
    public var LocalIpv4 uint32 = InputNetworkProtocol.GuestIpv4

    /// Active IPv4 subnet mask in host big-endian order (defaults to 255.255.255.0).
    public var SubnetMask uint32 = 0xFFFFFF00U

    /// Active IPv4 default gateway address in host big-endian order (defaults to 10.0.2.2).
    public var GatewayIpv4 uint32 = InputNetworkProtocol.GatewayIpv4

    /// Active IPv4 DNS resolver address in host big-endian order (defaults to 10.0.2.3).
    public var DnsServerIpv4 uint32 = 0x0A000203U

    /// Granted DHCPv4 lease duration in seconds (0 while using static defaults).
    public var DhcpLeaseSeconds uint32 = 0U

    /// True once DHCPv4 completed a full DISCOVER/OFFER/REQUEST/ACK handshake.
    public var DhcpConfigured bool = false

    /// Upper 64 bits of the local IPv6 link-local address (fe80::).
    public var LocalIpv6Hi uint64 = 0xFE80000000000000UL

    /// Lower 64 bits of the local IPv6 EUI-64 interface identifier derived from the NIC MAC address.
    public var LocalIpv6Lo uint64 = 0UL

    /// Monotonic IPv4 packet identification counter.
    private var _ipIdent uint16 = 1U

    /// Monotonic DHCPv4 transaction identifier seed.
    private var _dhcpXid uint32 = 0xBA5A1701U

    /// Monotonic ephemeral local port allocator.
    private var _nextEphemeralPort uint16 = 49152U

    /// Cached ARP IPv4 addresses.
    private var _arpIp[]uint32 = [8]uint32{}

    /// Cached ARP 48-bit MAC addresses.
    private var _arpMac[]uint64 = [8]uint64{}

    /// Next eviction slot in the ARP cache.
    private var _arpNextSlot int32 = 0

    /// Cached IPv6 ND upper 64-bit addresses.
    private var _ndHi[]uint64 = [4]uint64{}

    /// Cached IPv6 ND lower 64-bit addresses.
    private var _ndLo[]uint64 = [4]uint64{}

    /// Cached IPv6 ND 48-bit MAC addresses.
    private var _ndMac[]uint64 = [4]uint64{}

    /// Next eviction slot in the IPv6 ND cache.
    private var _ndNextSlot int32 = 0

    /// Resets dynamic IPv4/IPv6 state, derives the EUI-64 IPv6 link-local address from <see cref="NetLinkManager.Mac48"/>, and clears ARP/ND caches.
    public func Reset() void {
        LocalIpv4 = InputNetworkProtocol.GuestIpv4
        SubnetMask = 0xFFFFFF00U
        GatewayIpv4 = InputNetworkProtocol.GatewayIpv4
        DnsServerIpv4 = 0x0A000203U
        DhcpLeaseSeconds = 0U
        DhcpConfigured = false
        _ipIdent = 1U
        _dhcpXid = 0xBA5A1701U
        _nextEphemeralPort = 49152U
        LocalIpv6Hi = 0xFE80000000000000UL
        LocalIpv6Lo = DeriveEui64FromMac(NetLinkManager.Mac48)
        ClearArpCache()
        var i int32 = 0
        while i < NdCacheSize {
            _ndHi[i] = 0UL
            _ndLo[i] = 0UL
            _ndMac[i] = 0UL
            i = i + 1
        }
        _ndNextSlot = 0
    }

    /// Allocates the next ephemeral client port in the range 49152..65534.
    /// @returns 16-bit local UDP or TCP port number.
    public func AllocEphemeralPort() uint16 {
        let p = _nextEphemeralPort
        _nextEphemeralPort = if _nextEphemeralPort >= 65534U {
            49152U
        } else {
            uint16(uint32(_nextEphemeralPort) + 1U)
        }
        return p
    }

    /// Computes the IPv4 next-hop address for <paramref name="dstIp"/> using <see cref="LocalIpv4"/>, <see cref="SubnetMask"/>, and <see cref="GatewayIpv4"/>.
    /// @param dstIp Target IPv4 address.
    /// @returns <paramref name="dstIp"/> when on-link, or <see cref="GatewayIpv4"/> when off-subnet.
    public func NextHopIpv4(dstIp uint32) uint32 {
        if (dstIp & SubnetMask) == (LocalIpv4 & SubnetMask) || GatewayIpv4 == 0U {
            return dstIp
        }
        return GatewayIpv4
    }

    /// Resolves the 48-bit MAC address for the IPv4 next-hop of <paramref name="dstIp"/> via cache or ARP Request/Reply.
    /// @param dstIp Target destination IPv4 address.
    /// @param outMac48 Receives the resolved next-hop 48-bit MAC address.
    /// @returns True when the next-hop MAC address was resolved.
    public func ResolveArp(dstIp uint32, out outMac48 uint64) bool {
        outMac48 = 0UL
        let nextHop = NextHopIpv4(dstIp)
        let cached = LookupArpCache(nextHop)
        if cached != 0UL {
            outMac48 = cached
            return true
        }

        let tx = NetLinkManager.TxBuildScratchVirt
        var attempt uint32 = 0U
        while attempt < 3U {
            WriteMac48(tx + 0UL, 0x0000FFFFFFFFFFFFUL)
            WriteMac48(tx + 6UL, NetLinkManager.Mac48)
            WriteBe16(tx + 12UL, 0x0806U)
            WriteBe16(tx + 14UL, 1U)
            WriteBe16(tx + 16UL, 0x0800U)
            SipAbi.WriteU8(tx + 18UL, 6U)
            SipAbi.WriteU8(tx + 19UL, 4U)
            WriteBe16(tx + 20UL, 1U)
            WriteMac48(tx + 22UL, NetLinkManager.Mac48)
            WriteBe32(tx + 28UL, LocalIpv4)
            WriteMac48(tx + 32UL, 0UL)
            WriteBe32(tx + 38UL, nextHop)

            if !NetLinkManager.TransmitFrame(tx, 42U) {
                return false
            }

            var waitLoops uint32 = 0U
            while waitLoops < 16U {
                var ethPtr uint64 = 0UL
                var ethLen uint32 = 0U
                var descIdx uint16 = 0U
                if !NetLinkManager.WaitForRxFrameTimed(250UL, out ethPtr, out ethLen, out descIdx) {
                    break
                }
                if ReadBe16(ethPtr + 12UL) == 0x0806U && ethLen >= 42U {
                    let arpOp = ReadBe16(ethPtr + 20UL)
                    let senderIp = ReadBe32(ethPtr + 28UL)
                    let senderMac = ReadMac48(ethPtr + 22UL)
                    if arpOp == 2U && senderIp == nextHop && senderMac != 0UL {
                        InsertArpCache(nextHop, senderMac)
                        NetLinkManager.RecycleRxBuffer(descIdx)
                        outMac48 = senderMac
                        return true
                    }
                }
                let _ = HandleBackgroundFrame(ethPtr, ethLen)
                NetLinkManager.RecycleRxBuffer(descIdx)
                waitLoops = waitLoops + 1U
            }
            attempt = attempt + 1U
        }
        return false
    }

    /// Executes a complete RFC 2131 DHCPv4 DISCOVER, OFFER, REQUEST, and ACK lease exchange and updates local IPv4 routing state.
    /// @param outLeaseSeconds Receives the granted lease duration in seconds.
    /// @returns True when DHCPv4 configured local IPv4, subnet mask, gateway, and DNS server.
    public func DhcpConfigure(out outLeaseSeconds uint32) bool {
        outLeaseSeconds = 0U
        var attempt uint32 = 0U
        while attempt < 2U {
            let xid = _dhcpXid
            _dhcpXid = _dhcpXid + 1U
            if !SendDhcpMessage(1U, xid, 0U, 0U) {
                attempt = attempt + 1U
                continue
            }

            var offerIp uint32 = 0U
            var serverIp uint32 = 0U
            var offerMask uint32 = 0xFFFFFF00U
            var offerGw uint32 = 0U
            var offerDns uint32 = 0U
            var offerLease uint32 = 3600U
            var gotOffer = false

            var loops uint32 = 0U
            while loops < 24U && !gotOffer {
                var ethPtr uint64 = 0UL
                var ethLen uint32 = 0U
                var descIdx uint16 = 0U
                if !NetLinkManager.WaitForRxFrameTimed(400UL, out ethPtr, out ethLen, out descIdx) {
                    break
                }
                var msgType uint8 = 0U
                var yiaddr uint32 = 0U
                var srv uint32 = 0U
                var msk uint32 = 0U
                var gw uint32 = 0U
                var dns uint32 = 0U
                var lease uint32 = 0U
                if TryParseDhcpReply(
                    ethPtr,
                    ethLen,
                    xid,
                    out msgType,
                    out yiaddr,
                    out srv,
                    out msk,
                    out gw,
                    out dns,
                    out lease
                ) &&
                    msgType == 2U &&
                    yiaddr != 0U {
                    offerIp = yiaddr
                    serverIp = srv
                    if msk != 0U {
                        offerMask = msk
                    }
                    offerGw = gw
                    offerDns = dns
                    if lease != 0U {
                        offerLease = lease
                    }
                    gotOffer = true
                } else {
                    let _ = HandleBackgroundFrame(ethPtr, ethLen)
                }
                NetLinkManager.RecycleRxBuffer(descIdx)
                loops = loops + 1U
            }

            if !gotOffer {
                attempt = attempt + 1U
                continue
            }

            if !SendDhcpMessage(3U, xid, offerIp, serverIp) {
                attempt = attempt + 1U
                continue
            }

            var gotAck = false
            loops = 0U
            while loops < 24U && !gotAck {
                var ethPtr uint64 = 0UL
                var ethLen uint32 = 0U
                var descIdx uint16 = 0U
                if !NetLinkManager.WaitForRxFrameTimed(400UL, out ethPtr, out ethLen, out descIdx) {
                    break
                }
                var msgType uint8 = 0U
                var yiaddr uint32 = 0U
                var srv uint32 = 0U
                var msk uint32 = 0U
                var gw uint32 = 0U
                var dns uint32 = 0U
                var lease uint32 = 0U
                if TryParseDhcpReply(
                    ethPtr,
                    ethLen,
                    xid,
                    out msgType,
                    out yiaddr,
                    out srv,
                    out msk,
                    out gw,
                    out dns,
                    out lease
                ) &&
                    msgType == 5U &&
                    yiaddr != 0U {
                    let oldNet = LocalIpv4 & SubnetMask
                    LocalIpv4 = yiaddr
                    SubnetMask = if msk != 0U {
                        msk
                    } else {
                        offerMask
                    }
                    GatewayIpv4 = if gw != 0U {
                        gw
                    } else if offerGw != 0U {
                        offerGw
                    } else {
                        GatewayIpv4
                    }
                    DnsServerIpv4 = if dns != 0U {
                        dns
                    } else if offerDns != 0U {
                        offerDns
                    } else {
                        DnsServerIpv4
                    }
                    DhcpLeaseSeconds = if lease != 0U {
                        lease
                    } else {
                        offerLease
                    }
                    DhcpConfigured = true
                    if (LocalIpv4 & SubnetMask) != oldNet {
                        ClearArpCache()
                    }
                    outLeaseSeconds = DhcpLeaseSeconds
                    gotAck = true
                } else {
                    let _ = HandleBackgroundFrame(ethPtr, ethLen)
                }
                NetLinkManager.RecycleRxBuffer(descIdx)
                loops = loops + 1U
            }

            if gotAck {
                return true
            }
            attempt = attempt + 1U
        }
        return false
    }

    /// Resolves the 48-bit Ethernet MAC address for link-local IPv6 peer (<paramref name="dstHi"/>, <paramref name="dstLo"/>) via RFC 4861 Neighbor Discovery.
    /// @param dstHi Upper 64 bits of target IPv6 address.
    /// @param dstLo Lower 64 bits of target IPv6 address.
    /// @param outMac48 Receives the resolved 48-bit Ethernet MAC address.
    /// @returns True when Neighbor Discovery succeeded.
    public func ResolveIpv6Neighbor(dstHi uint64, dstLo uint64, out outMac48 uint64) bool {
        outMac48 = 0UL
        let cached = LookupNdCache(dstHi, dstLo)
        if cached != 0UL {
            outMac48 = cached
            return true
        }

        let solNodeHi uint64 = 0xFF02000000000000UL
        let solNodeLo uint64 = 0x00000001FF000000UL | (dstLo & 0x00FFFFFFUL)
        let mcastMac uint64 = 0x33UL |
        (0x33UL << 8) |
        (0xFFUL << 16) |
        (((dstLo >> 16) & 0xFFUL) << 24) |
        (((dstLo >> 8) & 0xFFUL) << 32) |
        ((dstLo & 0xFFUL) << 40)

        let tx = NetLinkManager.TxBuildScratchVirt
        let icmpLen uint32 = 32U
        var attempt uint32 = 0U
        while attempt < 3U {
            WriteEthIpv6Header(tx, mcastMac, LocalIpv6Hi, LocalIpv6Lo, solNodeHi, solNodeLo, 58U, icmpLen, 255U)
            let icmp = tx + 54UL
            SipAbi.MemZero(icmp, 32UL)
            SipAbi.WriteU8(icmp + 0UL, 135U)
            SipAbi.WriteU8(icmp + 1UL, 0U)
            WriteBe16(icmp + 2UL, 0U)
            WriteBe32(icmp + 4UL, 0U)
            WriteBe64(icmp + 8UL, dstHi)
            WriteBe64(icmp + 16UL, dstLo)
            SipAbi.WriteU8(icmp + 24UL, 1U)
            SipAbi.WriteU8(icmp + 25UL, 1U)
            WriteMac48(icmp + 26UL, NetLinkManager.Mac48)
            WriteBe16(
                icmp + 2UL,
                ComputeIpv6TransportChecksum(LocalIpv6Hi, LocalIpv6Lo, solNodeHi, solNodeLo, 58U, icmp, icmpLen)
            )

            if !NetLinkManager.TransmitFrame(tx, 54U + icmpLen) {
                return false
            }

            var waitLoops uint32 = 0U
            while waitLoops < 16U {
                var ethPtr uint64 = 0UL
                var ethLen uint32 = 0U
                var descIdx uint16 = 0U
                if !NetLinkManager.WaitForRxFrameTimed(250UL, out ethPtr, out ethLen, out descIdx) {
                    break
                }
                if ReadBe16(ethPtr + 12UL) == 0x86DDU && ethLen >= 78U && SipAbi.ReadU8(ethPtr + 20UL) == 58U {
                    let rxIcmp = ethPtr + 54UL
                    if SipAbi.ReadU8(rxIcmp + 0UL) == 136U {
                        let tHi = ReadBe64(rxIcmp + 8UL)
                        let tLo = ReadBe64(rxIcmp + 16UL)
                        if tHi == dstHi && tLo == dstLo {
                            var peerMac = ReadMac48(ethPtr + 6UL)
                            if ethLen >= 86U && SipAbi.ReadU8(rxIcmp + 24UL) == 2U && SipAbi.ReadU8(
                                rxIcmp + 25UL
                            ) == 1U {
                                peerMac = ReadMac48(rxIcmp + 26UL)
                            }
                            if peerMac != 0UL {
                                InsertNdCache(dstHi, dstLo, peerMac)
                                NetLinkManager.RecycleRxBuffer(descIdx)
                                outMac48 = peerMac
                                return true
                            }
                        }
                    }
                }
                let _ = HandleBackgroundFrame(ethPtr, ethLen)
                NetLinkManager.RecycleRxBuffer(descIdx)
                waitLoops = waitLoops + 1U
            }
            attempt = attempt + 1U
        }
        return false
    }

    /// Sends one ICMPv6 Echo Request to (<paramref name="dstHi"/>, <paramref name="dstLo"/>) and awaits the matching Echo Reply.
    /// @param dstHi Upper 64 bits of destination IPv6 address.
    /// @param dstLo Lower 64 bits of destination IPv6 address.
    /// @param seq 16-bit ICMPv6 Echo sequence number.
    /// @param outRxSeq Receives the echoed sequence number.
    /// @param outPeerMac Receives the resolved peer 48-bit MAC address.
    /// @returns True when a matching ICMPv6 Echo Reply arrived.
    public func PingIpv6(dstHi uint64, dstLo uint64, seq uint16, out outRxSeq uint64, out outPeerMac uint64) bool {
        outRxSeq = 0UL
        outPeerMac = 0UL
        var dstMac uint64 = 0UL
        if !ResolveIpv6Neighbor(dstHi, dstLo, out dstMac) {
            return false
        }

        let tx = NetLinkManager.TxBuildScratchVirt
        let icmpLen uint32 = 16U
        WriteEthIpv6Header(tx, dstMac, LocalIpv6Hi, LocalIpv6Lo, dstHi, dstLo, 58U, icmpLen, 64U)
        let icmp = tx + 54UL
        SipAbi.WriteU8(icmp + 0UL, 128U)
        SipAbi.WriteU8(icmp + 1UL, 0U)
        WriteBe16(icmp + 2UL, 0U)
        WriteBe16(icmp + 4UL, 0xBA5AU)
        WriteBe16(icmp + 6UL, seq)
        SipAbi.WriteU64(icmp + 8UL, 0x544C415341423630UL)
        WriteBe16(icmp + 2UL, ComputeIpv6TransportChecksum(LocalIpv6Hi, LocalIpv6Lo, dstHi, dstLo, 58U, icmp, icmpLen))

        if !NetLinkManager.TransmitFrame(tx, 54U + icmpLen) {
            return false
        }

        var loops uint32 = 0U
        while loops < 32U {
            var ethPtr uint64 = 0UL
            var ethLen uint32 = 0U
            var descIdx uint16 = 0U
            if !NetLinkManager.WaitForRxFrameTimed(400UL, out ethPtr, out ethLen, out descIdx) {
                return false
            }
            if ReadBe16(ethPtr + 12UL) == 0x86DDU && ethLen >= 62U && SipAbi.ReadU8(ethPtr + 20UL) == 58U {
                let sHi = ReadBe64(ethPtr + 22UL)
                let sLo = ReadBe64(ethPtr + 30UL)
                let rxIcmp = ethPtr + 54UL
                if sHi == dstHi && sLo == dstLo && SipAbi.ReadU8(rxIcmp + 0UL) == 129U &&
                    ReadBe16(rxIcmp + 4UL) == 0xBA5AU &&
                    ReadBe16(rxIcmp + 6UL) == seq {
                    NetLinkManager.RecycleRxBuffer(descIdx)
                    outRxSeq = uint64(seq)
                    outPeerMac = dstMac
                    return true
                }
            }
            let _ = HandleBackgroundFrame(ethPtr, ethLen)
            NetLinkManager.RecycleRxBuffer(descIdx)
            loops = loops + 1U
        }
        return false
    }

    /// Processes background ARP requests, ICMPv4 Echo requests, and ICMPv6 Neighbor Solicitations/Echo requests on any received frame.
    /// @param ethPtr Mapped virtual address of received Ethernet II frame.
    /// @param ethLen Exact byte length of received Ethernet II frame.
    /// @returns True when the frame was consumed by a background link or ICMP responder.
    public func HandleBackgroundFrame(ethPtr uint64, ethLen uint32) bool {
        if ethLen < 14U {
            return false
        }
        let etherType = ReadBe16(ethPtr + 12UL)
        if etherType == 0x0806U && ethLen >= 42U {
            let arpOp = ReadBe16(ethPtr + 20UL)
            let senderIp = ReadBe32(ethPtr + 28UL)
            let senderMac = ReadMac48(ethPtr + 22UL)
            if senderIp != 0U && senderMac != 0UL {
                InsertArpCache(senderIp, senderMac)
            }
            if arpOp == 1U && ReadBe32(ethPtr + 38UL) == LocalIpv4 {
                SendArpReply(senderMac, senderIp)
                return true
            }
            return false
        }
        if etherType == 0x0800U && ethLen >= 42U {
            let proto = SipAbi.ReadU8(ethPtr + 23UL)
            let dstIp = ReadBe32(ethPtr + 30UL)
            let ihl = uint32(SipAbi.ReadU8(ethPtr + 14UL) & 0x0FU) * 4U
            let ipTotal = uint32(ReadBe16(ethPtr + 16UL))
            if proto == 1U && dstIp == LocalIpv4 && ihl >= 20U && ipTotal >= (ihl + 8U) && (14U + ipTotal) <= ethLen {
                let icmp = ethPtr + 14UL + uint64(ihl)
                let icmpLen = ipTotal - ihl
                if SipAbi.ReadU8(icmp + 0UL) == 8U && icmpLen <= 1472U {
                    let srcIp = ReadBe32(ethPtr + 26UL)
                    let srcMac = ReadMac48(ethPtr + 6UL)
                    let tx = NetLinkManager.TxBuildScratchVirt
                    WriteEthIpv4Header(tx, srcMac, srcIp, 1U, icmpLen)
                    SipAbi.MemCopy(tx + 34UL, icmp, uint64(icmpLen))
                    SipAbi.WriteU8(tx + 34UL, 0U)
                    WriteBe16(tx + 36UL, 0U)
                    WriteBe16(tx + 36UL, ComputeChecksum16(tx + 34UL, icmpLen))
                    let _ = NetLinkManager.TransmitFrame(tx, 34U + icmpLen)
                    return true
                }
            }
            return false
        }
        if etherType == 0x86DDU && ethLen >= 62U && SipAbi.ReadU8(ethPtr + 20UL) == 58U {
            let rxIcmp = ethPtr + 54UL
            let icmpType = SipAbi.ReadU8(rxIcmp + 0UL)
            let srcHi = ReadBe64(ethPtr + 22UL)
            let srcLo = ReadBe64(ethPtr + 30UL)
            let srcMac = ReadMac48(ethPtr + 6UL)
            if icmpType == 135U && ethLen >= 78U {
                let targetHi = ReadBe64(rxIcmp + 8UL)
                let targetLo = ReadBe64(rxIcmp + 16UL)
                if targetHi == LocalIpv6Hi && targetLo == LocalIpv6Lo {
                    if srcMac != 0UL && srcHi != 0UL {
                        InsertNdCache(srcHi, srcLo, srcMac)
                    }
                    let tx = NetLinkManager.TxBuildScratchVirt
                    let naLen uint32 = 32U
                    WriteEthIpv6Header(tx, srcMac, LocalIpv6Hi, LocalIpv6Lo, srcHi, srcLo, 58U, naLen, 255U)
                    let na = tx + 54UL
                    SipAbi.MemZero(na, 32UL)
                    SipAbi.WriteU8(na + 0UL, 136U)
                    SipAbi.WriteU8(na + 1UL, 0U)
                    WriteBe32(na + 4UL, 0x60000000U)
                    WriteBe64(na + 8UL, LocalIpv6Hi)
                    WriteBe64(na + 16UL, LocalIpv6Lo)
                    SipAbi.WriteU8(na + 24UL, 2U)
                    SipAbi.WriteU8(na + 25UL, 1U)
                    WriteMac48(na + 26UL, NetLinkManager.Mac48)
                    WriteBe16(
                        na + 2UL,
                        ComputeIpv6TransportChecksum(LocalIpv6Hi, LocalIpv6Lo, srcHi, srcLo, 58U, na, naLen)
                    )
                    let _ = NetLinkManager.TransmitFrame(tx, 54U + naLen)
                    return true
                }
            }
            if icmpType == 128U {
                let payLen = uint32(ReadBe16(ethPtr + 18UL))
                if payLen >= 8U && payLen <= 1452U && (54U + payLen) <= ethLen {
                    let tx = NetLinkManager.TxBuildScratchVirt
                    WriteEthIpv6Header(tx, srcMac, LocalIpv6Hi, LocalIpv6Lo, srcHi, srcLo, 58U, payLen, 64U)
                    SipAbi.MemCopy(tx + 54UL, rxIcmp, uint64(payLen))
                    SipAbi.WriteU8(tx + 54UL, 129U)
                    WriteBe16(tx + 56UL, 0U)
                    WriteBe16(
                        tx + 56UL,
                        ComputeIpv6TransportChecksum(LocalIpv6Hi, LocalIpv6Lo, srcHi, srcLo, 58U, tx + 54UL, payLen)
                    )
                    let _ = NetLinkManager.TransmitFrame(tx, 54U + payLen)
                    return true
                }
            }
        }
        return false
    }

    /// Writes a 14-byte Ethernet II header followed by a 20-byte IPv4 header using <see cref="LocalIpv4"/> and a valid header checksum.
    /// @param buf Base virtual address of the frame buffer.
    /// @param dstMac Destination 48-bit MAC address.
    /// @param dstIp Destination IPv4 address.
    /// @param proto IPv4 protocol number (1=ICMP, 6=TCP, 17=UDP).
    /// @param payloadLen Transport payload byte length following the 20-byte IPv4 header.
    public func WriteEthIpv4Header(buf uint64, dstMac uint64, dstIp uint32, proto uint8, payloadLen uint32) void {
        WriteEthIpv4HeaderWithSrc(buf, dstMac, LocalIpv4, dstIp, proto, payloadLen)
    }

    /// Writes a 14-byte Ethernet II header followed by a 20-byte IPv4 header with an explicit source IPv4 address.
    /// @param buf Base virtual address of the frame buffer.
    /// @param dstMac Destination 48-bit MAC address.
    /// @param srcIp Source IPv4 address (0.0.0.0 for DHCPv4).
    /// @param dstIp Destination IPv4 address.
    /// @param proto IPv4 protocol number.
    /// @param payloadLen Transport payload byte length.
    public func WriteEthIpv4HeaderWithSrc(
        buf uint64,
        dstMac uint64,
        srcIp uint32,
        dstIp uint32,
        proto uint8,
        payloadLen uint32
    ) void {
        WriteMac48(buf + 0UL, dstMac)
        WriteMac48(buf + 6UL, NetLinkManager.Mac48)
        WriteBe16(buf + 12UL, 0x0800U)

        let ip = buf + 14UL
        SipAbi.WriteU8(ip + 0UL, 0x45U)
        SipAbi.WriteU8(ip + 1UL, 0U)
        WriteBe16(ip + 2UL, uint16(20U + payloadLen))
        WriteBe16(ip + 4UL, _ipIdent)
        _ipIdent = uint16(uint32(_ipIdent) + 1U)
        WriteBe16(ip + 6UL, 0x4000U)
        SipAbi.WriteU8(ip + 8UL, 64U)
        SipAbi.WriteU8(ip + 9UL, proto)
        WriteBe16(ip + 10UL, 0U)
        WriteBe32(ip + 12UL, srcIp)
        WriteBe32(ip + 16UL, dstIp)
        WriteBe16(ip + 10UL, ComputeChecksum16(ip, 20U))
    }

    /// Writes a 14-byte Ethernet II header followed by a 40-byte IPv6 header.
    /// @param buf Base virtual address of the frame buffer.
    /// @param dstMac Destination 48-bit MAC address.
    /// @param srcHi Upper 64 bits of source IPv6 address.
    /// @param srcLo Lower 64 bits of source IPv6 address.
    /// @param dstHi Upper 64 bits of destination IPv6 address.
    /// @param dstLo Lower 64 bits of destination IPv6 address.
    /// @param nextHdr IPv6 Next Header protocol number (58=ICMPv6).
    /// @param payloadLen Byte length of the upper-layer payload.
    /// @param hopLimit IPv6 Hop Limit (255 for Neighbor Discovery, 64 otherwise).
    public func WriteEthIpv6Header(
        buf uint64,
        dstMac uint64,
        srcHi uint64,
        srcLo uint64,
        dstHi uint64,
        dstLo uint64,
        nextHdr uint8,
        payloadLen uint32,
        hopLimit uint8
    ) void {
        WriteMac48(buf + 0UL, dstMac)
        WriteMac48(buf + 6UL, NetLinkManager.Mac48)
        WriteBe16(buf + 12UL, 0x86DDU)

        let ip6 = buf + 14UL
        WriteBe32(ip6 + 0UL, 0x60000000U)
        WriteBe16(ip6 + 4UL, uint16(payloadLen))
        SipAbi.WriteU8(ip6 + 6UL, nextHdr)
        SipAbi.WriteU8(ip6 + 7UL, hopLimit)
        WriteBe64(ip6 + 8UL, srcHi)
        WriteBe64(ip6 + 16UL, srcLo)
        WriteBe64(ip6 + 24UL, dstHi)
        WriteBe64(ip6 + 32UL, dstLo)
    }

    /// Computes an RFC 1071 16-bit ones-complement checksum over <paramref name="len"/> bytes at <paramref name="addr"/>.
    /// @param addr Starting virtual address.
    /// @param len Byte length to sum.
    /// @returns 16-bit internet checksum in host byte order.
    public func ComputeChecksum16(addr uint64, len uint32) uint16 {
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
    public func ComputeIpv4TransportChecksum(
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

    /// Computes an IPv6 pseudo-header plus upper-layer 16-bit checksum for ICMPv6, UDP, or TCP.
    /// @param srcHi Upper 64 bits of source IPv6 address.
    /// @param srcLo Lower 64 bits of source IPv6 address.
    /// @param dstHi Upper 64 bits of destination IPv6 address.
    /// @param dstLo Lower 64 bits of destination IPv6 address.
    /// @param nextHdr Upper-layer protocol number (58=ICMPv6).
    /// @param segAddr Virtual address of the upper-layer packet.
    /// @param segLen Total byte length of the upper-layer packet.
    /// @returns 16-bit internet checksum in host byte order.
    public func ComputeIpv6TransportChecksum(
        srcHi uint64,
        srcLo uint64,
        dstHi uint64,
        dstLo uint64,
        nextHdr uint32,
        segAddr uint64,
        segLen uint32
    ) uint16 {
        var sum uint32 = 0U
        sum = sum + FoldU64Words(srcHi) + FoldU64Words(srcLo) + FoldU64Words(dstHi) + FoldU64Words(dstLo)
        sum = sum + (segLen >> 16) + (segLen & 0xFFFFU) + nextHdr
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

    /// Writes a 48-bit little-endian packed MAC address as 6 consecutive network-order bytes.
    /// @param addr Destination virtual address.
    /// @param mac48 48-bit MAC address with byte 0 in low 8 bits.
    public func WriteMac48(addr uint64, mac48 uint64) void {
        var i uint64 = 0UL
        while i < 6UL {
            SipAbi.WriteU8(addr + i, uint8((mac48 >> int32(i * 8UL)) & 0xFFUL))
            i = i + 1UL
        }
    }

    /// Reads 6 consecutive network-order MAC bytes into a little-endian packed 48-bit integer.
    /// @param addr Source virtual address.
    /// @returns Packed 48-bit MAC address.
    public func ReadMac48(addr uint64) uint64 {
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
    public func WriteBe16(addr uint64, val uint16) void {
        SipAbi.WriteU8(addr + 0UL, uint8((val >> 8) & 0xFFU))
        SipAbi.WriteU8(addr + 1UL, uint8(val & 0xFFU))
    }

    /// Reads a 16-bit big-endian integer from <paramref name="addr"/>.
    /// @param addr Source virtual address.
    /// @returns Host-order 16-bit value.
    public func ReadBe16(addr uint64) uint16 {
        let hi = uint16(SipAbi.ReadU8(addr + 0UL))
        let lo = uint16(SipAbi.ReadU8(addr + 1UL))
        return (hi << 8) | lo
    }

    /// Writes a 32-bit big-endian integer at <paramref name="addr"/>.
    /// @param addr Destination virtual address.
    /// @param val Host-order 32-bit value.
    public func WriteBe32(addr uint64, val uint32) void {
        SipAbi.WriteU8(addr + 0UL, uint8((val >> 24) & 0xFFU))
        SipAbi.WriteU8(addr + 1UL, uint8((val >> 16) & 0xFFU))
        SipAbi.WriteU8(addr + 2UL, uint8((val >> 8) & 0xFFU))
        SipAbi.WriteU8(addr + 3UL, uint8(val & 0xFFU))
    }

    /// Reads a 32-bit big-endian integer from <paramref name="addr"/>.
    /// @param addr Source virtual address.
    /// @returns Host-order 32-bit value.
    public func ReadBe32(addr uint64) uint32 {
        let b0 = uint32(SipAbi.ReadU8(addr + 0UL))
        let b1 = uint32(SipAbi.ReadU8(addr + 1UL))
        let b2 = uint32(SipAbi.ReadU8(addr + 2UL))
        let b3 = uint32(SipAbi.ReadU8(addr + 3UL))
        return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
    }

    /// Writes a 64-bit big-endian integer at <paramref name="addr"/>.
    /// @param addr Destination virtual address.
    /// @param val Host-order 64-bit value.
    public func WriteBe64(addr uint64, val uint64) void {
        WriteBe32(addr + 0UL, uint32(val >> 32))
        WriteBe32(addr + 4UL, uint32(val & 0xFFFFFFFFUL))
    }

    /// Reads a 64-bit big-endian integer from <paramref name="addr"/>.
    /// @param addr Source virtual address.
    /// @returns Host-order 64-bit value.
    public func ReadBe64(addr uint64) uint64 {
        let hi = uint64(ReadBe32(addr + 0UL))
        let lo = uint64(ReadBe32(addr + 4UL))
        return (hi << 32) | lo
    }

    /// Derives an RFC 4291 modified EUI-64 interface identifier from a 48-bit MAC address.
    /// @param mac48 48-bit Ethernet MAC packed little-endian.
    /// @returns Lower 64-bit IPv6 interface identifier in host big-endian order.
    private func DeriveEui64FromMac(mac48 uint64) uint64 {
        let b0 = (mac48 & 0xFFUL) ^ 0x02UL
        let b1 = (mac48 >> 8) & 0xFFUL
        let b2 = (mac48 >> 16) & 0xFFUL
        let b3 = (mac48 >> 24) & 0xFFUL
        let b4 = (mac48 >> 32) & 0xFFUL
        let b5 = (mac48 >> 40) & 0xFFUL
        return (b0 << 56) | (b1 << 48) | (b2 << 40) | (0xFFUL << 32) | (0xFEUL << 24) | (b3 << 16) | (b4 << 8) | b5
    }

    /// Sums the four 16-bit big-endian words inside a 64-bit integer for IPv6 pseudo-header checksumming.
    /// @param v 64-bit integer.
    /// @returns Unfolded 32-bit partial sum.
    private func FoldU64Words(v uint64) uint32 ->
    uint32(((v >> 48) & 0xFFFFUL) + ((v >> 32) & 0xFFFFUL) + ((v >> 16) & 0xFFFFUL) + (v & 0xFFFFUL))

    /// Transmits a 42-byte Ethernet+ARP Reply to a peer requesting <see cref="LocalIpv4"/>.
    /// @param dstMac Target peer 48-bit MAC address.
    /// @param dstIp Target peer IPv4 address.
    private func SendArpReply(dstMac uint64, dstIp uint32) void {
        let tx = NetLinkManager.TxBuildScratchVirt
        WriteMac48(tx + 0UL, dstMac)
        WriteMac48(tx + 6UL, NetLinkManager.Mac48)
        WriteBe16(tx + 12UL, 0x0806U)
        WriteBe16(tx + 14UL, 1U)
        WriteBe16(tx + 16UL, 0x0800U)
        SipAbi.WriteU8(tx + 18UL, 6U)
        SipAbi.WriteU8(tx + 19UL, 4U)
        WriteBe16(tx + 20UL, 2U)
        WriteMac48(tx + 22UL, NetLinkManager.Mac48)
        WriteBe32(tx + 28UL, LocalIpv4)
        WriteMac48(tx + 32UL, dstMac)
        WriteBe32(tx + 38UL, dstIp)
        let _ = NetLinkManager.TransmitFrame(tx, 42U)
    }

    /// Builds and transmits a broadcast DHCPv4 DISCOVER (msgType=1) or REQUEST (msgType=3) UDP frame on port 68->67.
    /// @param msgType DHCP message type (1=DISCOVER, 3=REQUEST).
    /// @param xid 32-bit DHCP transaction ID.
    /// @param reqIp Requested IPv4 address for DHCPREQUEST (0 for DISCOVER).
    /// @param serverIp DHCP server identifier for DHCPREQUEST (0 for DISCOVER).
    /// @returns True when the DHCP frame transmitted cleanly.
    private func SendDhcpMessage(msgType uint8, xid uint32, reqIp uint32, serverIp uint32) bool {
        let tx = NetLinkManager.TxBuildScratchVirt
        SipAbi.MemZero(tx, 512UL)
        let dhcp = tx + 42UL
        SipAbi.WriteU8(dhcp + 0UL, 1U)
        SipAbi.WriteU8(dhcp + 1UL, 1U)
        SipAbi.WriteU8(dhcp + 2UL, 6U)
        SipAbi.WriteU8(dhcp + 3UL, 0U)
        WriteBe32(dhcp + 4UL, xid)
        WriteBe16(dhcp + 10UL, 0x8000U)
        WriteMac48(dhcp + 28UL, NetLinkManager.Mac48)
        WriteBe32(dhcp + 236UL, 0x63825363U)

        var opt uint64 = 240UL
        SipAbi.WriteU8(dhcp + opt, 53U)
        SipAbi.WriteU8(dhcp + opt + 1UL, 1U)
        SipAbi.WriteU8(dhcp + opt + 2UL, msgType)
        opt = opt + 3UL

        if msgType == 3U && reqIp != 0U {
            SipAbi.WriteU8(dhcp + opt, 50U)
            SipAbi.WriteU8(dhcp + opt + 1UL, 4U)
            WriteBe32(dhcp + opt + 2UL, reqIp)
            opt = opt + 6UL
        }
        if msgType == 3U && serverIp != 0U {
            SipAbi.WriteU8(dhcp + opt, 54U)
            SipAbi.WriteU8(dhcp + opt + 1UL, 4U)
            WriteBe32(dhcp + opt + 2UL, serverIp)
            opt = opt + 6UL
        }

        SipAbi.WriteU8(dhcp + opt, 55U)
        SipAbi.WriteU8(dhcp + opt + 1UL, 4U)
        SipAbi.WriteU8(dhcp + opt + 2UL, 1U)
        SipAbi.WriteU8(dhcp + opt + 3UL, 3U)
        SipAbi.WriteU8(dhcp + opt + 4UL, 6U)
        SipAbi.WriteU8(dhcp + opt + 5UL, 51U)
        opt = opt + 6UL

        SipAbi.WriteU8(dhcp + opt, 255U)
        opt = opt + 1UL
        let dhcpLen = if opt < 300UL {
            300U
        } else {
            uint32(opt)
        }
        let udpLen = 8U + dhcpLen
        WriteEthIpv4HeaderWithSrc(tx, 0x0000FFFFFFFFFFFFUL, 0U, 0xFFFFFFFFU, 17U, udpLen)
        let udp = tx + 34UL
        WriteBe16(udp + 0UL, 68U)
        WriteBe16(udp + 2UL, 67U)
        WriteBe16(udp + 4UL, uint16(udpLen))
        WriteBe16(udp + 6UL, 0U)
        let csum = ComputeIpv4TransportChecksum(0U, 0xFFFFFFFFU, 17U, udp, udpLen)
        WriteBe16(
            udp + 6UL,
            if csum == 0U {
                0xFFFFU
            } else {
                csum
            }
        )
        return NetLinkManager.TransmitFrame(tx, 34U + udpLen)
    }

    /// Parses an incoming UDP port 68 DHCPv4 reply matching <paramref name="expectedXid"/>.
    /// @param ethPtr Received Ethernet frame pointer.
    /// @param ethLen Received Ethernet frame length.
    /// @param expectedXid Expected 32-bit DHCP transaction ID.
    /// @param outMsgType Receives DHCP option 53 message type (2=OFFER, 5=ACK).
    /// @param outYiaddr Receives offered or assigned IPv4 address.
    /// @param outServerIp Receives DHCP server identifier (option 54 or siaddr).
    /// @param outMask Receives subnet mask (option 1).
    /// @param outGw Receives router gateway (option 3).
    /// @param outDns Receives DNS server (option 6).
    /// @param outLease Receives lease duration in seconds (option 51).
    /// @returns True when a valid DHCPv4 reply matched <paramref name="expectedXid"/>.
    private func TryParseDhcpReply(
        ethPtr uint64,
        ethLen uint32,
        expectedXid uint32,
        out outMsgType uint8,
        out outYiaddr uint32,
        out outServerIp uint32,
        out outMask uint32,
        out outGw uint32,
        out outDns uint32,
        out outLease uint32
    ) bool {
        outMsgType = 0U
        outYiaddr = 0U
        outServerIp = 0U
        outMask = 0U
        outGw = 0U
        outDns = 0U
        outLease = 0U
        if ReadBe16(ethPtr + 12UL) != 0x0800U || ethLen < 282U || SipAbi.ReadU8(ethPtr + 23UL) != 17U {
            return false
        }
        let ihl = uint32(SipAbi.ReadU8(ethPtr + 14UL) & 0x0FU) * 4U
        if ihl < 20U || (14U + ihl + 248U) > ethLen {
            return false
        }
        let udp = ethPtr + 14UL + uint64(ihl)
        if ReadBe16(udp + 2UL) != 68U {
            return false
        }
        let udpLen = uint32(ReadBe16(udp + 4UL))
        if udpLen < 248U || (14U + ihl + udpLen) > ethLen {
            return false
        }
        let dhcp = udp + 8UL
        let dhcpLen = udpLen - 8U
        if SipAbi.ReadU8(dhcp + 0UL) != 2U || ReadBe32(dhcp + 4UL) != expectedXid {
            return false
        }
        if ReadBe32(dhcp + 236UL) != 0x63825363U {
            return false
        }

        outYiaddr = ReadBe32(dhcp + 16UL)
        outServerIp = ReadBe32(dhcp + 20UL)
        var off uint32 = 240U
        while off < dhcpLen {
            let code = SipAbi.ReadU8(dhcp + uint64(off))
            if code == 0U {
                off = off + 1U
                continue
            }
            if code == 255U {
                break
            }
            if (off + 1U) >= dhcpLen {
                break
            }
            let len = uint32(SipAbi.ReadU8(dhcp + uint64(off) + 1UL))
            if (off + 2U + len) > dhcpLen {
                break
            }
            let valPtr = dhcp + uint64(off) + 2UL
            if code == 53U && len >= 1U {
                outMsgType = SipAbi.ReadU8(valPtr)
            } else if code == 1U && len >= 4U {
                outMask = ReadBe32(valPtr)
            } else if code == 3U && len >= 4U {
                outGw = ReadBe32(valPtr)
            } else if code == 6U && len >= 4U {
                outDns = ReadBe32(valPtr)
            } else if code == 51U && len >= 4U {
                outLease = ReadBe32(valPtr)
            } else if code == 54U && len >= 4U {
                outServerIp = ReadBe32(valPtr)
            }
            off = off + 2U + len
        }
        return outMsgType != 0U
    }

    /// Clears all entries in the IPv4 ARP cache.
    private func ClearArpCache() void {
        var i int32 = 0
        while i < ArpCacheSize {
            _arpIp[i] = 0U
            _arpMac[i] = 0UL
            i = i + 1
        }
        _arpNextSlot = 0
    }

    /// Looks up <paramref name="ip"/> in the ARP cache.
    /// @param ip Target IPv4 address.
    /// @returns Cached 48-bit MAC address, or 0 on cache miss.
    private func LookupArpCache(ip uint32) uint64 {
        var i int32 = 0
        while i < ArpCacheSize {
            if _arpIp[i] == ip && _arpMac[i] != 0UL {
                return _arpMac[i]
            }
            i = i + 1
        }
        return 0UL
    }

    /// Inserts or updates an ARP cache entry mapping <paramref name="ip"/> to <paramref name="mac"/>.
    /// @param ip Peer IPv4 address.
    /// @param mac Peer 48-bit Ethernet MAC address.
    private func InsertArpCache(ip uint32, mac uint64) void {
        var i int32 = 0
        while i < ArpCacheSize {
            if _arpIp[i] == ip {
                _arpMac[i] = mac
                return
            }
            i = i + 1
        }
        _arpIp[_arpNextSlot] = ip
        _arpMac[_arpNextSlot] = mac
        _arpNextSlot = (_arpNextSlot + 1) % ArpCacheSize
    }

    /// Looks up (<paramref name="hi"/>, <paramref name="lo"/>) in the IPv6 Neighbor Discovery cache.
    /// @param hi Upper 64 bits of IPv6 address.
    /// @param lo Lower 64 bits of IPv6 address.
    /// @returns Cached 48-bit MAC address, or 0 on cache miss.
    private func LookupNdCache(hi uint64, lo uint64) uint64 {
        var i int32 = 0
        while i < NdCacheSize {
            if _ndHi[i] == hi && _ndLo[i] == lo && _ndMac[i] != 0UL {
                return _ndMac[i]
            }
            i = i + 1
        }
        return 0UL
    }

    /// Inserts or updates an IPv6 Neighbor Discovery cache entry.
    /// @param hi Upper 64 bits of peer IPv6 address.
    /// @param lo Lower 64 bits of peer IPv6 address.
    /// @param mac Peer 48-bit Ethernet MAC address.
    private func InsertNdCache(hi uint64, lo uint64, mac uint64) void {
        var i int32 = 0
        while i < NdCacheSize {
            if _ndHi[i] == hi && _ndLo[i] == lo {
                _ndMac[i] = mac
                return
            }
            i = i + 1
        }
        _ndHi[_ndNextSlot] = hi
        _ndLo[_ndNextSlot] = lo
        _ndMac[_ndNextSlot] = mac
        _ndNextSlot = (_ndNextSlot + 1) % NdCacheSize
    }
}
