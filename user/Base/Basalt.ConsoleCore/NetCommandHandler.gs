package Basalt.Sip.Shell

import Basalt.Sip.Common

/// Executes the Basalt Console `net` noun (`status`, `dhcp`, `dns`, `ping`, `fetch`) against the Ring-3 NET.IP service and BasaltFS v2.
public shared class NetCommandHandler {
    /// Temporary 4 KB session ring mapping base for ephemeral NET.IP RPC sessions.
    private const NetRingVaddr uint64 = 0x0000008010500000UL

    /// Temporary 256 KB output buffer mapping base for `net fetch` HTTPS downloads.
    private const FetchOutVaddr uint64 = 0x0000008010600000UL

    /// Maximum single `net fetch` response body size in the interactive console (256 KB).
    private const FetchMaxBytes uint64 = 262144UL

    /// Executes the `net` noun (`status`, `dhcp`, `dns`, `ping`, `fetch`).
    /// @param exec Owning CommandExecutor providing SUP.DIR, FS.ROOT, and path helpers.
    /// @param line Input ASCII command buffer.
    /// @param st Parsed command stage.
    /// @param result Reusable output table populated with structured key-value telemetry or error text.
    public func Execute(exec CommandExecutor, line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        let hasVerb = st.VerbTok >= 0
        let vOff = if hasVerb {
            st.TokOffs[st.VerbTok]
        } else {
            0
        }
        let vLen = if hasVerb {
            st.TokLens[st.VerbTok]
        } else {
            0
        }

        var netEp uint64 = 0UL
        var netRingVmo uint64 = 0UL
        if !ShellServiceConnector.ConnectService(
            exec.Ctx.DirEp,
            exec.Ctx.DirRingVaddr,
            InputNetworkProtocol.ServiceTagNetIp,
            NetRingVaddr,
            exec.Ctx.AllocReqId(),
            out netEp,
            out netRingVmo
        ) {
            result.SetError("NET.IP service unavailable (no supported NIC or service stopped)")
            return
        }

        if !hasVerb || TextBuf.EqualsIgnoreCase(line, vOff, vLen, "status") {
            ExecuteStatus(exec.Ctx, netEp, result)
        } else if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "dhcp") {
            ExecuteDhcp(exec.Ctx, netEp, result)
        } else if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "dns") {
            ExecuteDns(exec.Ctx, netEp, line, st, result)
        } else if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "ping") {
            ExecutePing(exec.Ctx, netEp, line, st, result)
        } else if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "fetch") {
            ExecuteFetch(exec, netEp, line, st, result)
        } else if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "time") {
            ExecuteTime(exec, netEp, line, st, result)
        } else {
            result.SetError("Unknown net verb. Try: status, dhcp, dns, ping, fetch, time")
        }

        let _ = SipAbi.CapRevoke(netEp, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, netRingVmo, NetRingVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(netRingVmo, 1UL)
    }

    /// Executes `net status` querying NIC driver identity, MAC, IPv4/mask/gateway/DNS, DHCP lease, and packet counters.
    /// @param ctx Active shell IPC context.
    /// @param netEp Connected NET.IP client channel endpoint.
    /// @param result Output key-value table.
    private func ExecuteStatus(ctx ShellContext, netEp uint64, result ConsoleTable) void {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        if SipServiceProtocol.CallSessionBlocking(
            netEp,
            NetRingVaddr,
            InputNetworkProtocol.NetOpQueryNic,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcOk {
            result.SetError("NET.IP status query failed")
            return
        }

        var e0 uint64 = 0UL
        var e1 uint64 = 0UL
        var e2 uint64 = 0UL
        var e3 uint64 = 0UL
        let _ = SipServiceProtocol.CallSessionBlocking(
            netEp,
            NetRingVaddr,
            InputNetworkProtocol.NetOpQueryNic,
            0U,
            ctx.AllocReqId(),
            1UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out e0,
            out e1,
            out e2,
            out e3
        )

        let nicKind = uint32(e0 & 0xFFFFFFFFUL)
        let leaseS = uint32(e0 >> 32)
        let mask = uint32(e1 & 0xFFFFFFFFUL)
        let dns = uint32(e1 >> 32)
        let localIp = uint32(r2 & 0xFFFFFFFFUL)
        let gwIp = uint32(r2 >> 32)
        let rxPkts = r3 & 0xFFFFFFFFUL
        let txPkts = r3 >> 32

        result.Reset(ConsoleTable.KindKeyValue)
        let _ = result.AddColumn("field", false)
        let _ = result.AddColumn("value", false)
        AddKvLiteral(result, "driver", DescribeNicKind(nicKind))
        AddKvHex(result, "vendor_device", r0, 8)
        AddKvMac(result, "mac", r1)
        AddKvIpv4(result, "ipv4", localIp)
        AddKvIpv4(result, "mask", mask)
        AddKvIpv4(result, "gateway", gwIp)
        AddKvIpv4(result, "dns", dns)
        AddKvU64(result, "dhcp_lease_s", uint64(leaseS))
        AddKvU64(result, "rx_packets", rxPkts)
        AddKvU64(result, "tx_packets", txPkts)
    }

    /// Executes `net dhcp` triggering a live DHCPv4 lease negotiation.
    /// @param ctx Active shell IPC context.
    /// @param netEp Connected NET.IP client channel endpoint.
    /// @param result Output key-value table.
    private func ExecuteDhcp(ctx ShellContext, netEp uint64, result ConsoleTable) void {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            netEp,
            NetRingVaddr,
            InputNetworkProtocol.NetOpDhcpConfigure,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk {
            result.SetError("DHCPv4 lease negotiation failed")
            return
        }
        result.Reset(ConsoleTable.KindKeyValue)
        let _ = result.AddColumn("field", false)
        let _ = result.AddColumn("value", false)
        AddKvIpv4(result, "ipv4", uint32(r0 & 0xFFFFFFFFUL))
        AddKvIpv4(result, "mask", uint32(r0 >> 32))
        AddKvIpv4(result, "gateway", uint32(r1 & 0xFFFFFFFFUL))
        AddKvIpv4(result, "dns", uint32(r1 >> 32))
        AddKvU64(result, "lease_s", r2)
    }

    /// Executes `net dns <host>` resolving an IPv4 A record via NET.IP.
    /// @param ctx Active shell IPC context.
    /// @param netEp Connected NET.IP client channel endpoint.
    /// @param line Input command buffer.
    /// @param st Parsed command stage.
    /// @param result Output key-value table.
    private func ExecuteDns(
        ctx ShellContext,
        netEp uint64,
        line[]uint8,
        st ParsedCommandStage,
        result ConsoleTable
    ) void {
        if st.TargetTok < 0 {
            result.SetError("Usage: net dns <hostname>")
            return
        }
        let hOff = st.TokOffs[st.TargetTok]
        let hLen = st.TokLens[st.TargetTok]
        if !SipServiceProtocol.WriteRingPathSlice(NetRingVaddr, line, hOff, hLen) {
            result.SetError("Invalid hostname length")
            return
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let rpcSt = SipServiceProtocol.CallSessionBlocking(
            netEp,
            NetRingVaddr,
            InputNetworkProtocol.NetOpResolveDns,
            0U,
            ctx.AllocReqId(),
            uint64(hLen),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if rpcSt == SipServiceProtocol.RpcErrDnsNotFound {
            result.SetError("DNS name not found (NXDOMAIN)")
            return
        }
        if rpcSt != SipServiceProtocol.RpcOk {
            result.SetError("DNS resolution failed")
            return
        }
        result.Reset(ConsoleTable.KindKeyValue)
        let _ = result.AddColumn("field", false)
        let _ = result.AddColumn("value", false)
        AddKvSlice(result, "host", line, hOff, hLen)
        AddKvIpv4(result, "ipv4", uint32(r0 & 0xFFFFFFFFUL))
        AddKvLiteral(
            result,
            "cached",
            if r2 != 0UL {
                "yes"
            } else {
                "no"
            }
        )
        AddKvIpv4(result, "dns_server", uint32(r3 & 0xFFFFFFFFUL))
    }

    /// Executes `net ping <host-or-ip>` resolving the target and performing an ICMPv4 Echo exchange.
    /// @param ctx Active shell IPC context.
    /// @param netEp Connected NET.IP client channel endpoint.
    /// @param line Input command buffer.
    /// @param st Parsed command stage.
    /// @param result Output key-value table.
    private func ExecutePing(
        ctx ShellContext,
        netEp uint64,
        line[]uint8,
        st ParsedCommandStage,
        result ConsoleTable
    ) void {
        if st.TargetTok < 0 {
            result.SetError("Usage: net ping <host-or-ip>")
            return
        }
        let tOff = st.TokOffs[st.TargetTok]
        let tLen = st.TokLens[st.TargetTok]
        if !SipServiceProtocol.WriteRingPathSlice(NetRingVaddr, line, tOff, tLen) {
            result.SetError("Invalid ping target")
            return
        }
        var d0 uint64 = 0UL
        var d1 uint64 = 0UL
        var d2 uint64 = 0UL
        var d3 uint64 = 0UL
        let dSt = SipServiceProtocol.CallSessionBlocking(
            netEp,
            NetRingVaddr,
            InputNetworkProtocol.NetOpResolveDns,
            0U,
            ctx.AllocReqId(),
            uint64(tLen),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out d0,
            out d1,
            out d2,
            out d3
        )
        if dSt != SipServiceProtocol.RpcOk || d0 == 0UL {
            result.SetError("Unable to resolve ping target")
            return
        }
        let targetIp = uint32(d0 & 0xFFFFFFFFUL)
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let pSt = SipServiceProtocol.CallSessionBlocking(
            netEp,
            NetRingVaddr,
            InputNetworkProtocol.NetOpPingIpv4,
            0U,
            ctx.AllocReqId(),
            uint64(targetIp),
            1UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if pSt != SipServiceProtocol.RpcOk {
            result.SetError("ICMP ping timed out")
            return
        }
        result.Reset(ConsoleTable.KindKeyValue)
        let _ = result.AddColumn("field", false)
        let _ = result.AddColumn("value", false)
        AddKvIpv4(result, "target", targetIp)
        AddKvU64(result, "reply_seq", r0)
        AddKvMac(result, "peer_mac", r1)
        AddKvU64(result, "rx_packets", r2)
        AddKvU64(result, "tx_packets", r3)
    }

    /// Executes `net fetch <https://host[:port]/path> [out:<path>]` over authenticated TLS 1.3 and optionally saves the body to BasaltFS v2.
    /// @param exec Owning CommandExecutor.
    /// @param netEp Connected NET.IP client channel endpoint.
    /// @param line Input command buffer.
    /// @param st Parsed command stage.
    /// @param result Output key-value table.
    private func ExecuteFetch(
        exec CommandExecutor,
        netEp uint64,
        line[]uint8,
        st ParsedCommandStage,
        result ConsoleTable
    ) void {
        if st.TargetTok < 0 {
            result.SetError("Usage: net fetch https://<host>[:port]</path> [out:<path>]")
            return
        }
        let uOff = st.TokOffs[st.TargetTok]
        let uLen = st.TokLens[st.TargetTok]
        var hostOff int32 = 0
        var hostLen int32 = 0
        var port uint16 = 443U
        var pathOff int32 = 0
        var pathLen int32 = 0
        if !ParseHttpsUrl(line, uOff, uLen, out hostOff, out hostLen, out port, out pathOff, out pathLen) {
            result.SetError("Only https://<host>[:port][/path] URLs are supported")
            return
        }

        let _ = PkgCommandHandler.TryLoadSystemCaBundle(exec, netEp, NetRingVaddr)

        if !SipServiceProtocol.WriteRingPathSlice(NetRingVaddr, line, hostOff, hostLen) {
            result.SetError("Invalid HTTPS hostname")
            return
        }
        if pathLen == 0 {
            SipAbi.WriteU8(NetRingVaddr + InputNetworkProtocol.UrlPathRingOffset, 0x2FU)
            pathLen = 1
        } else if uint32(pathLen) <= InputNetworkProtocol.UrlPathMaxBytes {
            var p int32 = 0
            while p < pathLen {
                SipAbi.WriteU8(NetRingVaddr + InputNetworkProtocol.UrlPathRingOffset + uint64(p), line[pathOff + p])
                p = p + 1
            }
        } else {
            result.SetError("HTTPS request path exceeds 512 bytes")
            return
        }
        SipAbi.MemoryFence()

        var outVmo uint64 = 0UL
        var outGrant uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(FetchMaxBytes, out outVmo) != 0L || SipAbi.VmoGrant(outVmo, rwGrant, out outGrant) != 0L {
            if outVmo != 0UL {
                let _ = SipAbi.CapRevoke(outVmo, 1UL)
            }
            result.SetError("Failed to allocate HTTPS output VMO")
            return
        }
        if !SipServiceProtocol.SendHandleBlocking(netEp, outGrant) {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            result.SetError("NET.IP handle transfer failed")
            return
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let rpcSt = SipServiceProtocol.CallSessionBlocking(
            netEp,
            NetRingVaddr,
            InputNetworkProtocol.NetOpHttpsGet,
            0U,
            exec.Ctx.AllocReqId(),
            0UL,
            uint64(port) | (uint64(hostLen) << 32),
            uint64(pathLen),
            FetchMaxBytes,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if rpcSt != SipServiceProtocol.RpcOk {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            if rpcSt == SipServiceProtocol.RpcErrTlsUntrustedCert {
                result.SetError("TLS certificate rejected: untrusted root CA")
            } else if rpcSt == SipServiceProtocol.RpcErrTlsHostnameMismatch {
                result.SetError("TLS certificate rejected: hostname mismatch")
            } else if rpcSt == SipServiceProtocol.RpcErrTlsHandshakeFailed {
                result.SetError("TLS 1.3 handshake or signature verification failed")
            } else if rpcSt == SipServiceProtocol.RpcErrDnsNotFound {
                result.SetError("HTTPS host not found in DNS")
            } else {
                result.SetError("HTTPS request failed")
            }
            return
        }

        let bodyLen = r0
        let bodyFnv = r1
        let httpStatus = r2 & 0xFFFFFFFFUL
        let cipher = uint32(r2 >> 32)

        var saveOff int32 = 0
        var saveLen int32 = 0
        var savedOk = false
        let hasOutOpt = st.TryGetOption(line, "out", out saveOff, out saveLen)
        if hasOutOpt {
            savedOk = SaveFetchedVmoToFs(exec, line, saveOff, saveLen, outVmo, bodyLen)
            if !savedOk {
                let _ = SipAbi.CapRevoke(outVmo, 1UL)
                result.SetError("HTTPS succeeded but saving to BasaltFS failed")
                return
            }
        }
        let _ = SipAbi.CapRevoke(outVmo, 1UL)

        result.Reset(ConsoleTable.KindKeyValue)
        let _ = result.AddColumn("field", false)
        let _ = result.AddColumn("value", false)
        AddKvU64(result, "http_status", httpStatus)
        AddKvLiteral(
            result,
            "cipher",
            if cipher == 0x1301U {
                "TLS_AES_128_GCM_SHA256"
            } else {
                "TLS_CHACHA20_POLY1305_SHA256"
            }
        )
        AddKvU64(result, "bytes", bodyLen)
        AddKvHex(result, "fnv64", bodyFnv, 16)
        if hasOutOpt && savedOk {
            AddKvSlice(result, "saved_to", line, saveOff, saveLen)
        }
    }

    /// Saves <paramref name="bodyLen"/> bytes from <paramref name="vmo"/> into a BasaltFS v2 file at <paramref name="pathOff"/>.
    /// @param exec Owning CommandExecutor.
    /// @param line Source command line buffer.
    /// @param pathOff Destination path token offset.
    /// @param pathLen Destination path token byte length.
    /// @param vmo Root VMO containing the fetched HTTPS response body.
    /// @param bodyLen Exact response body byte length.
    /// @returns True when BasaltFS v2 committed the file cleanly.
    private func SaveFetchedVmoToFs(
        exec CommandExecutor,
        line[]uint8,
        pathOff int32,
        pathLen int32,
        vmo uint64,
        bodyLen uint64
    ) bool {
        var parentIno uint32 = 0U
        var targetIno uint32 = 0U
        var targetKind uint32 = 0U
        var targetBytes uint64 = 0UL
        var leafOff int32 = 0
        var leafLen int32 = 0
        if !exec.ResolvePathUtf8(
            line,
            pathOff,
            pathLen,
            out parentIno,
            out targetIno,
            out targetKind,
            out targetBytes,
            out leafOff,
            out leafLen
        ) ||
            parentIno == 0U ||
            leafLen <= 0 {
            return false
        }
        var roGrant uint64 = 0UL
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoGrant(vmo, roRights, out roGrant) != 0L {
            return false
        }
        if !SipServiceProtocol.WriteRingPathSlice(exec.Ctx.FsRingVaddr, line, pathOff + leafOff, leafLen) ||
            !SipServiceProtocol.SendHandleBlocking(exec.Ctx.FsEp, roGrant) {
            let _ = SipAbi.CapRevoke(roGrant, 1UL)
            return false
        }
        var w0 uint64 = 0UL
        var w1 uint64 = 0UL
        var w2 uint64 = 0UL
        var w3 uint64 = 0UL
        let wSt = SipServiceProtocol.CallSessionBlocking(
            exec.Ctx.FsEp,
            exec.Ctx.FsRingVaddr,
            SipServiceProtocol.FsOpWriteFile,
            SipServiceProtocol.FsFlagRingPath,
            exec.Ctx.AllocReqId(),
            uint64(parentIno),
            bodyLen,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(leafLen),
            out w0,
            out w1,
            out w2,
            out w3
        )
        return wSt == SipServiceProtocol.RpcOk
    }

    /// Parses an `https://host[:port][/path]` URL into host slice, port number, and path slice.
    /// @param buf Source ASCII buffer.
    /// @param off URL starting offset.
    /// @param len URL byte length.
    /// @param outHostOff Receives host slice offset.
    /// @param outHostLen Receives host slice length.
    /// @param outPort Receives TCP port (defaults to 443).
    /// @param outPathOff Receives path slice offset.
    /// @param outPathLen Receives path slice length (0 if no path present).
    /// @returns True when the URL has a valid `https://` scheme and non-empty host.
    private func ParseHttpsUrl(
        buf[]uint8,
        off int32,
        len int32,
        out outHostOff int32,
        out outHostLen int32,
        out outPort uint16,
        out outPathOff int32,
        out outPathLen int32
    ) bool {
        outHostOff = 0
        outHostLen = 0
        outPort = 443U
        outPathOff = 0
        outPathLen = 0
        if len < 9 || !TextBuf.EqualsIgnoreCase(buf, off, 8, "https://") {
            return false
        }
        var p = off + 8
        let end = off + len
        let hStart = p
        while p < end && buf[p] != 58U && buf[p] != 47U {
            p = p + 1
        }
        let hLen = p - hStart
        if hLen <= 0 || hLen > 253 {
            return false
        }
        outHostOff = hStart
        outHostLen = hLen

        if p < end && buf[p] == 58U {
            p = p + 1
            var portVal uint32 = 0U
            var digits int32 = 0
            while p < end && buf[p] != 47U {
                if buf[p] < 48U || buf[p] > 57U {
                    return false
                }
                portVal = (portVal * 10U) + uint32(buf[p] - 48U)
                if portVal > 65535U {
                    return false
                }
                digits = digits + 1
                p = p + 1
            }
            if digits == 0 || portVal == 0U {
                return false
            }
            outPort = uint16(portVal)
        }
        if p < end && buf[p] == 47U {
            outPathOff = p
            outPathLen = end - p
        }
        return true
    }

    /// Executes `net time [server-ip]` running an RFC 4330 SNTPv4 UDP port 123 sync and propagating the UTC anchor to FS.ROOT.
    /// @param exec Owning CommandExecutor providing IPC handles.
    /// @param netEp Connected NET.IP client channel endpoint.
    /// @param line Command line buffer.
    /// @param st Parsed command stage.
    /// @param result Output key-value table.
    private func ExecuteTime(
        exec CommandExecutor,
        netEp uint64,
        line[]uint8,
        st ParsedCommandStage,
        result ConsoleTable
    ) void {
        var serverIp uint32 = 0U
        if st.TargetTok >= 0 {
            let tOff = st.TokOffs[st.TargetTok]
            let tLen = st.TokLens[st.TargetTok]
            if !SipServiceProtocol.WriteRingPathSlice(NetRingVaddr, line, tOff, tLen) {
                result.SetError("Usage: net time [host-or-ipv4]")
                return
            }
            var d0 uint64 = 0UL
            var d1 uint64 = 0UL
            var d2 uint64 = 0UL
            var d3 uint64 = 0UL
            let dSt = SipServiceProtocol.CallSessionBlocking(
                netEp,
                NetRingVaddr,
                InputNetworkProtocol.NetOpResolveDns,
                0U,
                exec.Ctx.AllocReqId(),
                uint64(tLen),
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out d0,
                out d1,
                out d2,
                out d3
            )
            if dSt != SipServiceProtocol.RpcOk || d0 == 0UL {
                result.SetError("Unable to resolve SNTP time server")
                return
            }
            serverIp = uint32(d0 & 0xFFFFFFFFUL)
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let stRpc = SipServiceProtocol.CallSessionBlocking(
            netEp,
            NetRingVaddr,
            InputNetworkProtocol.NetOpSntpSync,
            0U,
            exec.Ctx.AllocReqId(),
            uint64(serverIp),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if stRpc != SipServiceProtocol.RpcOk {
            result.SetError("SNTPv4 time sync failed (UDP port 123 timeout or invalid reply)")
            return
        }
        if exec.Ctx.FsEp != 0UL && r0 > 0UL {
            var f0 uint64 = 0UL
            var f1 uint64 = 0UL
            var f2 uint64 = 0UL
            var f3 uint64 = 0UL
            let _ = SipServiceProtocol.CallSessionBlocking(
                exec.Ctx.FsEp,
                exec.Ctx.FsRingVaddr,
                SipServiceProtocol.FsOpSetUtcClock,
                0U,
                exec.Ctx.AllocReqId(),
                r0,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out f0,
                out f1,
                out f2,
                out f3
            )
        }
        if exec.Ctx.DirEp != 0UL && r0 > 0UL {
            var s0 uint64 = 0UL
            var s1 uint64 = 0UL
            var s2 uint64 = 0UL
            var s3 uint64 = 0UL
            let _ = SipServiceProtocol.CallSessionBlocking(
                exec.Ctx.DirEp,
                exec.Ctx.DirRingVaddr,
                SipServiceProtocol.DirOpSystemControl,
                0U,
                exec.Ctx.AllocReqId(),
                9UL,
                r0,
                0UL,
                0UL,
                0UL,
                0UL,
                out s0,
                out s1,
                out s2,
                out s3
            )
        }
        result.Reset(ConsoleTable.KindKeyValue)
        let _ = result.AddColumn("field", false)
        let _ = result.AddColumn("value", false)
        let isoBuf = [24]uint8{}
        let isoLen = UtcWallClock.FormatIso8601Utc(r0, isoBuf, 0)
        AddKvSlice(result, "utc_time", isoBuf, 0, isoLen)
        AddKvU64(result, "unix_seconds", r0)
        AddKvU64(result, "stratum", r1)
        AddKvU64(result, "rtt_us", r2)
        AddKvHex(result, "clock_flags", r3, 8)
    }

    /// Maps an InputNetworkProtocol.NicKind* value to a concise human-readable driver label.
    /// @param kind NIC kind constant.
    /// @returns Driver label literal.
    private func DescribeNicKind(kind uint32) string {
        if kind == InputNetworkProtocol.NicKindVirtio {
            return "VirtIO-Net 1.0 (PCIe)"
        }
        if kind == InputNetworkProtocol.NicKindIntelE1000e {
            return "Intel e1000e (PCIe)"
        }
        if kind == InputNetworkProtocol.NicKindIntelIgbIgc {
            return "Intel igb/igc (PCIe)"
        }
        if kind == InputNetworkProtocol.NicKindRealtekPci {
            return "Realtek RTL81xx (PCIe)"
        }
        if kind == InputNetworkProtocol.NicKindUsbCdcEcm {
            return "USB CDC-ECM (NET.USB)"
        }
        if kind == InputNetworkProtocol.NicKindUsbCdcNcm {
            return "USB CDC-NCM / RTL8153 (NET.USB)"
        }
        if kind == InputNetworkProtocol.NicKindExternalBridge {
            return "ext-bridge"
        }
        return "Unknown"
    }

    /// Appends a literal key-value pair row.
    /// @param tbl Output table.
    /// @param key Key string.
    /// @param val Value string.
    private func AddKvLiteral(tbl ConsoleTable, key string, val string) void {
        let r = tbl.AddRow()
        if r >= 0 {
            tbl.SetCellLiteral(r, 0, key, 0UL)
            tbl.SetCellLiteral(r, 1, val, 0UL)
        }
    }

    /// Appends a byte-slice key-value pair row.
    /// @param tbl Output table.
    /// @param key Key string.
    /// @param buf Value buffer.
    /// @param off Offset.
    /// @param len Length.
    private func AddKvSlice(tbl ConsoleTable, key string, buf[]uint8, off int32, len int32) void {
        let r = tbl.AddRow()
        if r >= 0 {
            tbl.SetCellLiteral(r, 0, key, 0UL)
            tbl.SetCellSlice(r, 1, buf, off, len, 0UL)
        }
    }

    /// Appends a numeric uint64 key-value pair row.
    /// @param tbl Output table.
    /// @param key Key string.
    /// @param val Unsigned integer value.
    private func AddKvU64(tbl ConsoleTable, key string, val uint64) void {
        let r = tbl.AddRow()
        if r >= 0 {
            tbl.SetCellLiteral(r, 0, key, 0UL)
            tbl.SetCellU64(r, 1, val)
        }
    }

    /// Appends a 0x-prefixed hex key-value pair row.
    /// @param tbl Output table.
    /// @param key Key string.
    /// @param val Unsigned value.
    /// @param digits Hex width.
    private func AddKvHex(tbl ConsoleTable, key string, val uint64, digits int32) void {
        let tmp = [24]uint8{}
        var len int32 = 0
        TextBuf.AppendLiteral(tmp, ref len, 24, "0x")
        TextBuf.AppendHexFixed(tmp, ref len, 24, val, digits)
        let r = tbl.AddRow()
        if r >= 0 {
            tbl.SetCellLiteral(r, 0, key, 0UL)
            tbl.SetCellSlice(r, 1, tmp, 0, len, val)
        }
    }

    /// Appends a formatted dotted-quad IPv4 key-value row.
    /// @param tbl Output table.
    /// @param key Key string.
    /// @param ip Big-endian host-order IPv4 address.
    private func AddKvIpv4(tbl ConsoleTable, key string, ip uint32) void {
        let tmp = [24]uint8{}
        var len int32 = 0
        TextBuf.AppendU64(tmp, ref len, 24, uint64((ip >> 24) & 0xFFU))
        TextBuf.AppendByte(tmp, ref len, 24, 46U)
        TextBuf.AppendU64(tmp, ref len, 24, uint64((ip >> 16) & 0xFFU))
        TextBuf.AppendByte(tmp, ref len, 24, 46U)
        TextBuf.AppendU64(tmp, ref len, 24, uint64((ip >> 8) & 0xFFU))
        TextBuf.AppendByte(tmp, ref len, 24, 46U)
        TextBuf.AppendU64(tmp, ref len, 24, uint64(ip & 0xFFU))
        let r = tbl.AddRow()
        if r >= 0 {
            tbl.SetCellLiteral(r, 0, key, 0UL)
            tbl.SetCellSlice(r, 1, tmp, 0, len, uint64(ip))
        }
    }

    /// Appends a colon-formatted 48-bit MAC address key-value row.
    /// @param tbl Output table.
    /// @param key Key string.
    /// @param mac48 48-bit MAC packed little-endian.
    private func AddKvMac(tbl ConsoleTable, key string, mac48 uint64) void {
        let tmp = [24]uint8{}
        var len int32 = 0
        var i int32 = 0
        while i < 6 {
            if i > 0 {
                TextBuf.AppendByte(tmp, ref len, 24, 58U)
            }
            TextBuf.AppendHexFixed(tmp, ref len, 24, (mac48 >> (i * 8)) & 0xFFUL, 2)
            i = i + 1
        }
        let r = tbl.AddRow()
        if r >= 0 {
            tbl.SetCellLiteral(r, 0, key, 0UL)
            tbl.SetCellSlice(r, 1, tmp, 0, len, mac48)
        }
    }
}
