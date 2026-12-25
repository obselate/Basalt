package Basalt.Sip.Network

import Basalt.Sip.Common

/// Implements an RFC 1035 DNS stub resolver with UDP port 53 queries, TCP port 53 TC=1 truncation fallback, A/AAAA parsing, loop-guarded label decompression, and an 8-entry cache.
public shared class DnsResolver {
    /// Maximum cached DNS lookup entries.
    private const CacheSlots int32 = 8

    /// Monotonic 16-bit DNS query transaction ID counter.
    private var _nextQueryId uint16 = 0x4201U

    /// Lowercased hostname FNV-1a hashes stored in the DNS cache.
    private var _cacheHash[]uint64 = [8]uint64{}

    /// Query type per cache slot (1=A, 28=AAAA).
    private var _cacheQtype[]uint16 = [8]uint16{}

    /// Primary cached address word (IPv4 or IPv6 high 64 bits).
    private var _cacheVal0[]uint64 = [8]uint64{}

    /// Secondary cached address word (0 for IPv4 or IPv6 low 64 bits).
    private var _cacheVal1[]uint64 = [8]uint64{}

    /// Active flag per DNS cache slot.
    private var _cacheValid[]uint32 = [8]uint32{}

    /// Next eviction index in the DNS cache.
    private var _cacheNext int32 = 0

    /// Resets the DNS cache and transaction counter.
    public func Reset() void {
        _nextQueryId = 0x4201U
        _cacheNext = 0
        var i int32 = 0
        while i < CacheSlots {
            _cacheHash[i] = 0UL
            _cacheQtype[i] = 0U
            _cacheVal0[i] = 0UL
            _cacheVal1[i] = 0UL
            _cacheValid[i] = 0U
            i = i + 1
        }
    }

    /// Resolves a UTF-8 hostname stored at <paramref name="nameAddr"/> into an IPv4 A record or IPv6 AAAA record.
    /// @param nameAddr Mapped readable virtual address of the hostname bytes.
    /// @param nameLen Exact byte length of the hostname (1..253).
    /// @param wantAaaa True to query an IPv6 AAAA record (type 28), false for IPv4 A (type 1).
    /// @param outRes0 Receives the resolved IPv4 address (low 32 bits) or IPv6 upper 64 bits.
    /// @param outRes1 Receives 0 for IPv4 or IPv6 lower 64 bits.
    /// @param outFromCache Receives 1 when served from the local cache, or 0 after a wire query.
    /// @returns RpcOk on success, RpcErrDnsNotFound on NXDOMAIN/empty answer, or an explicit negative RPC error code.
    public func Resolve(
        nameAddr uint64,
        nameLen uint32,
        wantAaaa bool,
        out outRes0 uint64,
        out outRes1 uint64,
        out outFromCache uint64
    ) int32 {
        outRes0 = 0UL
        outRes1 = 0UL
        outFromCache = 0UL
        if nameLen == 0U || nameLen > 253U {
            return SipServiceProtocol.RpcErrInvalid
        }

        if !wantAaaa {
            var litIp uint32 = 0U
            if TryParseIpv4Literal(nameAddr, nameLen, out litIp) {
                outRes0 = uint64(litIp)
                outFromCache = 1UL
                return SipServiceProtocol.RpcOk
            }
        }

        let qtype uint16 = if wantAaaa {
            28U
        } else {
            1U
        }
        let nameHash = ComputeLowerHash(nameAddr, nameLen)
        if LookupCache(nameHash, qtype, out outRes0, out outRes1) {
            outFromCache = 1UL
            return SipServiceProtocol.RpcOk
        }

        let dnsIp = if IpStackState.DnsServerIpv4 != 0U {
            IpStackState.DnsServerIpv4
        } else {
            IpStackState.GatewayIpv4
        }
        var dstMac uint64 = 0UL
        if !IpStackState.ResolveArp(dnsIp, out dstMac) {
            return SipServiceProtocol.RpcErrIo
        }

        let randQid = uint16(HardwareCsprng.NextU64(0x444E535149443031UL ^ uint64(_nextQueryId)) & 0xFFFFUL)
        _nextQueryId = uint16(uint32(_nextQueryId) + 1U)
        let qid = if randQid != 0U {
            randQid
        } else {
            0x4201U
        }

        let queryBuf = NetLinkManager.TxBuildScratchVirt + 0x800UL
        let queryLen = BuildDnsQuery(queryBuf, qid, nameAddr, nameLen, qtype)
        if queryLen == 0U {
            return SipServiceProtocol.RpcErrInvalid
        }

        let localPort = IpStackState.AllocEphemeralPort()
        var attempt uint32 = 0U
        while attempt < 2U {
            let tx = NetLinkManager.TxBuildScratchVirt
            let udpLen = 8U + queryLen
            IpStackState.WriteEthIpv4Header(tx, dstMac, dnsIp, 17U, udpLen)
            let udp = tx + 34UL
            IpStackState.WriteBe16(udp + 0UL, localPort)
            IpStackState.WriteBe16(udp + 2UL, 53U)
            IpStackState.WriteBe16(udp + 4UL, uint16(udpLen))
            IpStackState.WriteBe16(udp + 6UL, 0U)
            SipAbi.MemCopy(udp + 8UL, queryBuf, uint64(queryLen))
            let csum = IpStackState.ComputeIpv4TransportChecksum(IpStackState.LocalIpv4, dnsIp, 17U, udp, udpLen)
            IpStackState.WriteBe16(
                udp + 6UL,
                if csum == 0U {
                    0xFFFFU
                } else {
                    csum
                }
            )
            if !NetLinkManager.TransmitFrame(tx, 34U + udpLen) {
                attempt = attempt + 1U
                continue
            }

            var loops uint32 = 0U
            while loops < 24U {
                var ethPtr uint64 = 0UL
                var ethLen uint32 = 0U
                var descIdx uint16 = 0U
                if !NetLinkManager.WaitForRxFrameTimed(400UL, out ethPtr, out ethLen, out descIdx) {
                    break
                }
                let verIhl = SipAbi.ReadU8(ethPtr + 14UL)
                let fragFlags = IpStackState.ReadBe16(ethPtr + 20UL)
                if IpStackState.ReadBe16(ethPtr + 12UL) == 0x0800U &&
                    ethLen >= 54U &&
                    (verIhl >> 4) == 4U &&
                    (fragFlags & 0x3FFFU) == 0U &&
                    SipAbi.ReadU8(ethPtr + 23UL) == 17U && IpStackState.ReadBe32(ethPtr + 26UL) == dnsIp {
                    let ihl = uint32(verIhl & 0x0FU) * 4U
                    if ihl >= 20U && (14U + ihl + 20U) <= ethLen {
                        let rUdp = ethPtr + 14UL + uint64(ihl)
                        let rUdpLen = uint32(IpStackState.ReadBe16(rUdp + 4UL))
                        if IpStackState.ReadBe16(rUdp + 0UL) == 53U && IpStackState.ReadBe16(rUdp + 2UL) == localPort &&
                            rUdpLen >= 20U &&
                            (14U + ihl + rUdpLen) <= ethLen {
                            let dnsPtr = rUdp + 8UL
                            let dnsLen = rUdpLen - 8U
                            let flags = IpStackState.ReadBe16(dnsPtr + 2UL)
                            if IpStackState.ReadBe16(dnsPtr + 0UL) == qid && (flags & 0x8000U) != 0U {
                                let isTruncated = (flags & 0x0200U) != 0U
                                if isTruncated {
                                    NetLinkManager.RecycleRxBuffer(descIdx)
                                    return ResolveOverTcp53(
                                        dnsIp,
                                        queryBuf,
                                        queryLen,
                                        qid,
                                        qtype,
                                        nameHash,
                                        out outRes0,
                                        out outRes1
                                    )
                                }
                                let st = ParseDnsResponse(dnsPtr, dnsLen, qtype, out outRes0, out outRes1)
                                NetLinkManager.RecycleRxBuffer(descIdx)
                                if st == SipServiceProtocol.RpcOk {
                                    InsertCache(nameHash, qtype, outRes0, outRes1)
                                }
                                return st
                            }
                        }
                    }
                }
                let _ = IpStackState.HandleBackgroundFrame(ethPtr, ethLen)
                NetLinkManager.RecycleRxBuffer(descIdx)
                loops = loops + 1U
            }
            attempt = attempt + 1U
        }
        return SipServiceProtocol.RpcErrIo
    }

    /// Executes an RFC 1035 Section 4.2.2 TCP port 53 fallback query when a UDP DNS reply sets the TC truncation flag.
    /// @param dnsIp DNS server IPv4 address.
    /// @param queryBuf Encoded DNS query payload buffer.
    /// @param queryLen DNS query payload length.
    /// @param qid Expected DNS query ID.
    /// @param qtype Expected answer RR type (1=A, 28=AAAA).
    /// @param nameHash Cache hash key.
    /// @param outRes0 Receives resolved primary address word.
    /// @param outRes1 Receives resolved secondary address word.
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    private func ResolveOverTcp53(
        dnsIp uint32,
        queryBuf uint64,
        queryLen uint32,
        qid uint16,
        qtype uint16,
        nameHash uint64,
        out outRes0 uint64,
        out outRes1 uint64
    ) int32 {
        outRes0 = 0UL
        outRes1 = 0UL
        if !TcpConnection.Connect(dnsIp, IpStackState.AllocEphemeralPort(), 53U) {
            return SipServiceProtocol.RpcErrIo
        }
        let scratch = NetLinkManager.TxBuildScratchVirt + 0xB00UL
        IpStackState.WriteBe16(scratch, uint16(queryLen))
        SipAbi.MemCopy(scratch + 2UL, queryBuf, uint64(queryLen))
        if !TcpConnection.SendAll(scratch, 2U + queryLen) {
            TcpConnection.Close()
            return SipServiceProtocol.RpcErrIo
        }
        if !TcpConnection.ReadExact(scratch, 2U, 1500UL) {
            TcpConnection.Close()
            return SipServiceProtocol.RpcErrIo
        }
        let respLen = uint32(IpStackState.ReadBe16(scratch))
        if respLen < 12U || respLen > 1024U || !TcpConnection.ReadExact(scratch, respLen, 1500UL) {
            TcpConnection.Close()
            return SipServiceProtocol.RpcErrIo
        }
        TcpConnection.Close()
        if IpStackState.ReadBe16(scratch) != qid {
            return SipServiceProtocol.RpcErrIo
        }
        let st = ParseDnsResponse(scratch, respLen, qtype, out outRes0, out outRes1)
        if st == SipServiceProtocol.RpcOk {
            InsertCache(nameHash, qtype, outRes0, outRes1)
        }
        return st
    }

    /// Encodes a standard RFC 1035 DNS query message for <paramref name="nameAddr"/> into <paramref name="dst"/>.
    /// @param dst Writable destination buffer (at least 512 bytes).
    /// @param qid 16-bit query transaction ID.
    /// @param nameAddr Source UTF-8 hostname address.
    /// @param nameLen Hostname byte length.
    /// @param qtype Query type (1=A, 28=AAAA).
    /// @returns Encoded DNS message byte length, or 0 on invalid hostname.
    private func BuildDnsQuery(dst uint64, qid uint16, nameAddr uint64, nameLen uint32, qtype uint16) uint32 {
        SipAbi.MemZero(dst, 12UL)
        IpStackState.WriteBe16(dst + 0UL, qid)
        IpStackState.WriteBe16(dst + 2UL, 0x0100U)
        IpStackState.WriteBe16(dst + 4UL, 1U)

        var outOff uint32 = 12U
        var labelStart uint32 = 0U
        var i uint32 = 0U
        while i <= nameLen {
            let isEnd = i == nameLen
            let ch = if isEnd {
                0x2EU
            } else {
                SipAbi.ReadU8(nameAddr + uint64(i))
            }
            if ch == 0x2EU {
                let lblLen = i - labelStart
                if lblLen == 0U {
                    if isEnd && outOff > 12U {
                        break
                    }
                    return 0U
                }
                if lblLen > 63U || (outOff + 1U + lblLen + 5U) > 512U {
                    return 0U
                }
                SipAbi.WriteU8(dst + uint64(outOff), uint8(lblLen))
                outOff = outOff + 1U
                var k uint32 = 0U
                while k < lblLen {
                    SipAbi.WriteU8(dst + uint64(outOff + k), SipAbi.ReadU8(nameAddr + uint64(labelStart + k)))
                    k = k + 1U
                }
                outOff = outOff + lblLen
                labelStart = i + 1U
            }
            i = i + 1U
        }

        SipAbi.WriteU8(dst + uint64(outOff), 0U)
        outOff = outOff + 1U
        IpStackState.WriteBe16(dst + uint64(outOff), qtype)
        IpStackState.WriteBe16(dst + uint64(outOff + 2U), 1U)
        return outOff + 4U
    }

    /// Parses an RFC 1035 DNS response packet, skipping questions and extracting the first matching A or AAAA answer RR.
    /// @param pkt Mapped DNS response packet address.
    /// @param pktLen Exact byte length of the DNS response packet.
    /// @param wantType Expected answer RR type (1=A, 28=AAAA).
    /// @param outRes0 Receives IPv4 address or IPv6 upper 64 bits.
    /// @param outRes1 Receives 0 or IPv6 lower 64 bits.
    /// @returns RpcOk, RpcErrDnsNotFound, or RpcErrIo.
    private func ParseDnsResponse(
        pkt uint64,
        pktLen uint32,
        wantType uint16,
        out outRes0 uint64,
        out outRes1 uint64
    ) int32 {
        outRes0 = 0UL
        outRes1 = 0UL
        if pktLen < 12U {
            return SipServiceProtocol.RpcErrIo
        }
        let flags = IpStackState.ReadBe16(pkt + 2UL)
        if (flags & 0x8000U) == 0U {
            return SipServiceProtocol.RpcErrIo
        }
        let rcode = flags & 0x000FU
        if rcode == 3U {
            return SipServiceProtocol.RpcErrDnsNotFound
        }
        if rcode != 0U {
            return SipServiceProtocol.RpcErrIo
        }

        let qdCount = uint32(IpStackState.ReadBe16(pkt + 4UL))
        let anCount = uint32(IpStackState.ReadBe16(pkt + 6UL))
        if qdCount > 4U || anCount > 32U {
            return SipServiceProtocol.RpcErrIo
        }
        var off uint32 = 12U

        var q uint32 = 0U
        while q < qdCount {
            if !SkipDnsName(pkt, pktLen, ref off) || (off + 4U) > pktLen {
                return SipServiceProtocol.RpcErrIo
            }
            off = off + 4U
            q = q + 1U
        }

        var a uint32 = 0U
        while a < anCount {
            if !SkipDnsName(pkt, pktLen, ref off) || (off + 10U) > pktLen {
                return SipServiceProtocol.RpcErrIo
            }
            let rrType = IpStackState.ReadBe16(pkt + uint64(off))
            let rrClass = IpStackState.ReadBe16(pkt + uint64(off + 2U))
            let rdLen = uint32(IpStackState.ReadBe16(pkt + uint64(off + 8U)))
            off = off + 10U
            if (off + rdLen) > pktLen {
                return SipServiceProtocol.RpcErrIo
            }
            if rrClass == 1U && rrType == wantType {
                if wantType == 1U && rdLen == 4U {
                    outRes0 = uint64(IpStackState.ReadBe32(pkt + uint64(off)))
                    return SipServiceProtocol.RpcOk
                }
                if wantType == 28U && rdLen == 16U {
                    outRes0 = IpStackState.ReadBe64(pkt + uint64(off))
                    outRes1 = IpStackState.ReadBe64(pkt + uint64(off + 8U))
                    return SipServiceProtocol.RpcOk
                }
            }
            off = off + rdLen
            a = a + 1U
        }
        return SipServiceProtocol.RpcErrDnsNotFound
    }

    /// Advances <paramref name="off"/> past a compressed or uncompressed RFC 1035 domain name while guarding against cyclic 0xC0 pointers.
    /// @param pkt DNS packet base virtual address.
    /// @param pktLen Total DNS packet byte length.
    /// @param off In/out cursor offset inside <paramref name="pkt"/>.
    /// @returns True when the name terminated cleanly within bounds.
    private func SkipDnsName(pkt uint64, pktLen uint32, ref off uint32) bool {
        var cur = off
        var jumped = false
        var ptrJumps uint32 = 0U
        var expandedLen uint32 = 0U
        while cur < pktLen {
            let b = uint32(SipAbi.ReadU8(pkt + uint64(cur)))
            if b == 0U {
                if (expandedLen + 1U) > 255U {
                    return false
                }
                if !jumped {
                    off = cur + 1U
                }
                return true
            }
            if (b & 0xC0U) == 0xC0U {
                ptrJumps = ptrJumps + 1U
                if ptrJumps > 64U || (cur + 1U) >= pktLen {
                    return false
                }
                let ptr = ((b & 0x3FU) << 8) | uint32(SipAbi.ReadU8(pkt + uint64(cur + 1U)))
                if ptr >= pktLen || ptr == cur {
                    return false
                }
                if !jumped {
                    off = cur + 2U
                    jumped = true
                }
                cur = ptr
                continue
            }
            if (b & 0xC0U) != 0U || b > 63U || (cur + 1U + b) > pktLen || (expandedLen + 1U + b) > 255U {
                return false
            }
            expandedLen = expandedLen + 1U + b
            cur = cur + 1U + b
        }
        return false
    }

    /// Parses a dotted-quad ASCII IPv4 literal (e.g. "10.0.2.2") into a 32-bit host-order big-endian address.
    /// @param addr Source ASCII buffer address.
    /// @param len Source ASCII byte length.
    /// @param outIp Receives the parsed 32-bit IPv4 address.
    /// @returns True when the input is an exact valid dotted-quad IPv4 literal.
    public func TryParseIpv4Literal(addr uint64, len uint32, out outIp uint32) bool {
        outIp = 0U
        if len < 7U || len > 15U {
            return false
        }
        var res uint32 = 0U
        var cur uint32 = 0U
        var digits uint32 = 0U
        var dots uint32 = 0U
        var i uint32 = 0U
        while i < len {
            let ch = SipAbi.ReadU8(addr + uint64(i))
            if ch >= 0x30U && ch <= 0x39U {
                cur = (cur * 10U) + uint32(ch - 0x30U)
                if cur > 255U {
                    return false
                }
                digits = digits + 1U
            } else if ch == 0x2EU {
                if digits == 0U || dots >= 3U {
                    return false
                }
                res = (res << 8) | cur
                cur = 0U
                digits = 0U
                dots = dots + 1U
            } else {
                return false
            }
            i = i + 1U
        }
        if dots != 3U || digits == 0U {
            return false
        }
        outIp = (res << 8) | cur
        return true
    }

    /// Computes a case-insensitive 64-bit FNV-1a hash of a DNS hostname for cache lookup.
    /// @param addr Hostname buffer virtual address.
    /// @param len Hostname byte length.
    /// @returns 64-bit FNV-1a digest.
    private func ComputeLowerHash(addr uint64, len uint32) uint64 {
        var h uint64 = 0xCBF29CE484222325UL
        var i uint32 = 0U
        while i < len {
            var c = SipAbi.ReadU8(addr + uint64(i))
            if c >= 0x41U && c <= 0x5AU {
                c = uint8(uint32(c) + 32U)
            }
            h = (h ^ uint64(c)) * 0x00000100000001B3UL
            i = i + 1U
        }
        return h
    }

    /// Queries the 8-entry DNS cache for (<paramref name="hash"/>, <paramref name="qtype"/>).
    /// @param hash Lowercased hostname FNV-1a hash.
    /// @param qtype Query type (1=A, 28=AAAA).
    /// @param outRes0 Receives cached primary address word.
    /// @param outRes1 Receives cached secondary address word.
    /// @returns True on cache hit.
    private func LookupCache(hash uint64, qtype uint16, out outRes0 uint64, out outRes1 uint64) bool {
        outRes0 = 0UL
        outRes1 = 0UL
        var i int32 = 0
        while i < CacheSlots {
            if _cacheValid[i] != 0U && _cacheHash[i] == hash && _cacheQtype[i] == qtype {
                outRes0 = _cacheVal0[i]
                outRes1 = _cacheVal1[i]
                return true
            }
            i = i + 1
        }
        return false
    }

    /// Stores a resolved DNS answer into the 8-entry DNS cache.
    /// @param hash Lowercased hostname FNV-1a hash.
    /// @param qtype Query type (1=A, 28=AAAA).
    /// @param res0 Primary address word.
    /// @param res1 Secondary address word.
    private func InsertCache(hash uint64, qtype uint16, res0 uint64, res1 uint64) void {
        var i int32 = 0
        while i < CacheSlots {
            if _cacheValid[i] != 0U && _cacheHash[i] == hash && _cacheQtype[i] == qtype {
                _cacheVal0[i] = res0
                _cacheVal1[i] = res1
                return
            }
            i = i + 1
        }
        _cacheHash[_cacheNext] = hash
        _cacheQtype[_cacheNext] = qtype
        _cacheVal0[_cacheNext] = res0
        _cacheVal1[_cacheNext] = res1
        _cacheValid[_cacheNext] = 1U
        _cacheNext = (_cacheNext + 1) % CacheSlots
    }
}
