package Basalt.Sip.Shell

import Basalt.Sip.Common

/// End-to-end Ring-3 qualification runner verifying NET.IP cryptographic self-tests, DHCPv4, DNS A/AAAA/TCP-53/NXDOMAIN, IPv6 ND+ICMPv6, TCP RTO+out-of-order reassembly, TLS 1.3 ChaCha20+AES-128-GCM HTTPS, and all adversarial TLS rejections.
public shared class NetworkSecurityRunner {
    /// Dedicated 4 KB NET.IP client session ring virtual base disjoint from all other qualification runners.
    private const NetSecRingBase uint64 = 0x0000008020820000UL

    /// Dedicated 256 KB payload VMO mapping base for TCP stress and HTTPS response verification.
    private const NetSecPayloadBase uint64 = 0x0000008021800000UL

    /// Payload VMO byte length (256 KB).
    private const PayloadVmoBytes uint64 = 262144UL

    /// Expected deterministic 64-bit FNV-1a digest of the 12,288-byte HTTPS JSON index body.
    private const ExpectedIndexJsonFnv64 uint64 = 0xE040DC3C9AC72867UL

    /// Expected deterministic 64-bit FNV-1a digest of the 4,096-byte TCP port 9102 out-of-order stress payload.
    private const ExpectedTcpStressFnv64 uint64 = 0x177027BC84620325UL

    /// Expected host link-local IPv6 upper 64 bits (fe80::).
    private const PeerIpv6Hi uint64 = 0xFE80000000000000UL

    /// Expected host link-local IPv6 lower 64 bits (5055:0aff:fe00:0202).
    private const PeerIpv6Lo uint64 = 0x50550AFFFE000202UL

    /// Runs every Milestone 2 networking and TLS 1.3 security verification check against NET.IP, returning 0 on pass or a unique diagnostic error code.
    /// @param ctx Active shell IPC context connected to SUP.DIR.
    /// @returns 0 when every check passed, or a non-zero 0xDEAD91xx diagnostic code.
    public func RunAll(ctx ShellContext) uint64 {
        var netEp uint64 = 0UL
        var netRingVmo uint64 = 0UL
        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            InputNetworkProtocol.ServiceTagNetIp,
            NetSecRingBase,
            ctx.AllocReqId(),
            out netEp,
            out netRingVmo
        ) {
            return 0xDEAD9101UL
        }

        var payVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(PayloadVmoBytes, out payVmo) != 0L || SipAbi.VmoMap(
            0UL,
            payVmo,
            NetSecPayloadBase,
            0UL,
            PayloadVmoBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            Cleanup(netEp, netRingVmo, payVmo)
            return 0xDEAD9102UL
        }

        let err = ExecuteChecks(ctx, netEp, payVmo)
        Cleanup(netEp, netRingVmo, payVmo)
        return err
    }

    /// Executes the full ordered sequence of crypto, DHCPv4, DNS, IPv6, TCP stress, HTTPS TLS 1.3, and adversarial TLS checks.
    /// @param ctx Active shell IPC context.
    /// @param netEp Connected NET.IP client endpoint.
    /// @param payVmo Root 256 KB payload VMO mapped at NetSecPayloadBase.
    /// @returns 0 on full pass or a 0xDEAD91xx failure code.
    private func ExecuteChecks(ctx ShellContext, netEp uint64, payVmo uint64) uint64 {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL

        if SipServiceProtocol.CallSessionBlocking(
            netEp,
            NetSecRingBase,
            InputNetworkProtocol.NetOpCryptoSelfTest,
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
        ) != SipServiceProtocol.RpcOk ||
            r0 != 0x3FFUL {
            return 0xDEAD9110UL | ((r0 & 0xFFFFUL) << 32)
        }

        if SipServiceProtocol.CallSessionBlocking(
            netEp,
            NetSecRingBase,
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
        ) != SipServiceProtocol.RpcOk ||
            (r0 & 0xFFFFFFFFUL) != 0x0A00022AUL ||
            (r0 >> 32) != 0xFFFFFF00UL ||
            (r1 & 0xFFFFFFFFUL) != 0x0A000202UL ||
            (r1 >> 32) != 0x0A000203UL ||
            r2 != 3600UL {
            return 0xDEAD9111UL
        }

        if !ResolveDnsCheck(ctx, netEp, "pkg.basalt.os", 0U, out r0, out r1, out r2) ||
            r0 != 0x0A000202UL ||
            r2 != 0UL {
            return 0xDEAD9112UL
        }
        if !ResolveDnsCheck(ctx, netEp, "pkg.basalt.os", 0U, out r0, out r1, out r2) ||
            r0 != 0x0A000202UL ||
            r2 != 1UL {
            return 0xDEAD9113UL
        }
        if !ResolveDnsCheck(
            ctx,
            netEp,
            "pkg.basalt.os",
            InputNetworkProtocol.NetFlagResolveAaaa,
            out r0,
            out r1,
            out r2
        ) ||
            r0 != PeerIpv6Hi ||
            r1 != PeerIpv6Lo {
            return 0xDEAD9114UL
        }
        if !ResolveDnsCheck(ctx, netEp, "tcpdns.basalt.os", 0U, out r0, out r1, out r2) || r0 != 0x0A000202UL {
            return 0xDEAD9115UL
        }
        if ResolveDnsRaw(ctx, netEp, "nxdomain.basalt.os", 0U, out r0, out r1, out r2) !=
        SipServiceProtocol.RpcErrDnsNotFound {
            return 0xDEAD9116UL
        }

        if SipServiceProtocol.CallSessionBlocking(
            netEp,
            NetSecRingBase,
            InputNetworkProtocol.NetOpPingIpv6,
            0U,
            ctx.AllocReqId(),
            PeerIpv6Hi,
            PeerIpv6Lo,
            9UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcOk ||
            r0 != 9UL ||
            r1 == 0UL {
            return 0xDEAD9117UL
        }

        if !RunTcpLossAndOooStress(ctx, netEp, payVmo) {
            return 0xDEAD9118UL
        }

        let stCha = RunHttpsGet(
            ctx,
            netEp,
            payVmo,
            0U,
            443U,
            "pkg.basalt.os",
            "/v1/index.json",
            InputNetworkProtocol.NetFlagForceChaCha20,
            false,
            out r0,
            out r1,
            out r2
        )
        if stCha != SipServiceProtocol.RpcOk ||
            r0 != 12288UL ||
            r1 != ExpectedIndexJsonFnv64 ||
            (r2 & 0xFFFFFFFFUL) != 200UL ||
            (r2 >> 32) != 0x1303UL {
            return 0xDEAD9120UL | (uint64(uint32(stCha) & 0xFFU) << 32)
        }

        let stAes = RunHttpsGet(
            ctx,
            netEp,
            payVmo,
            0U,
            443U,
            "api.basalt.os",
            "/v1/chunked.json",
            InputNetworkProtocol.NetFlagForceAes128Gcm,
            false,
            out r0,
            out r1,
            out r2
        )
        if stAes != SipServiceProtocol.RpcOk ||
            r0 != 12288UL ||
            r1 != ExpectedIndexJsonFnv64 ||
            (r2 & 0xFFFFFFFFUL) != 200UL ||
            (r2 >> 32) != 0x1301UL {
            return 0xDEAD9121UL | (uint64(uint32(stAes) & 0xFFU) << 32)
        }

        if RunHttpsGet(
            ctx,
            netEp,
            payVmo,
            0x0A000202U,
            8443U,
            "pkg.basalt.os",
            "/v1/index.json",
            0U,
            false,
            out r0,
            out r1,
            out r2
        ) != SipServiceProtocol.RpcErrTlsUntrustedCert {
            return 0xDEAD9122UL
        }

        if RunHttpsGet(
            ctx,
            netEp,
            payVmo,
            0x0A000202U,
            8444U,
            "pkg.basalt.os",
            "/v1/index.json",
            0U,
            false,
            out r0,
            out r1,
            out r2
        ) != SipServiceProtocol.RpcErrTlsHostnameMismatch {
            return 0xDEAD9123UL
        }

        if RunHttpsGet(
            ctx,
            netEp,
            payVmo,
            0x0A000202U,
            8445U,
            "pkg.basalt.os",
            "/v1/index.json",
            0U,
            false,
            out r0,
            out r1,
            out r2
        ) != SipServiceProtocol.RpcErrTlsHandshakeFailed {
            return 0xDEAD9124UL
        }

        if RunHttpsGet(
            ctx,
            netEp,
            payVmo,
            0x0A000202U,
            8446U,
            "pkg.basalt.os",
            "/v1/index.json",
            0U,
            false,
            out r0,
            out r1,
            out r2
        ) != SipServiceProtocol.RpcErrTlsHandshakeFailed {
            return 0xDEAD9125UL
        }

        if RunHttpsGet(
            ctx,
            netEp,
            payVmo,
            0x0A000202U,
            443U,
            "pkg.basalt.os",
            "/v1/index.json",
            InputNetworkProtocol.NetFlagPinnedRootKey,
            true,
            out r0,
            out r1,
            out r2
        ) != SipServiceProtocol.RpcErrTlsUntrustedCert {
            return 0xDEAD9126UL
        }

        if SipServiceProtocol.CallSessionBlocking(
            ctx.DirEp,
            ctx.DirRingVaddr,
            SipServiceProtocol.DirOpSystemControl,
            0U,
            ctx.AllocReqId(),
            8UL,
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
            return 0xDEAD9127UL
        }
        let rngSampleA = HardwareCsprng.NextU64(0x5155414C30303031UL)
        let rngSampleB = HardwareCsprng.NextU64(0x5155414C30303032UL)
        if rngSampleA == 0UL || rngSampleB == 0UL || rngSampleA == rngSampleB {
            return 0xDEAD9128UL
        }

        if SipServiceProtocol.CallSessionBlocking(
            netEp,
            NetSecRingBase,
            InputNetworkProtocol.NetOpSntpSync,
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
        ) != SipServiceProtocol.RpcOk ||
            r0 != 1797508800UL ||
            r1 != 2UL ||
            (r3 & uint64(UtcWallClock.SourceSntpSync)) == 0UL {
            return 0xDEAD9129UL
        }

        if SipServiceProtocol.CallSessionBlocking(
            netEp,
            NetSecRingBase,
            InputNetworkProtocol.NetOpQueryClock,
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
        ) != SipServiceProtocol.RpcOk ||
            r0 < 1797508800UL ||
            (r1 & uint64(UtcWallClock.SourceSntpSync)) == 0UL {
            return 0xDEAD912AUL
        }

        if RunHttpsGet(
            ctx,
            netEp,
            payVmo,
            0x0A000202U,
            8447U,
            "pkg.basalt.os",
            "/v1/index.json",
            0U,
            false,
            out r0,
            out r1,
            out r2
        ) != SipServiceProtocol.RpcErrTlsCertExpired {
            return 0xDEAD912BUL
        }

        return 0UL
    }

    /// Executes a TCP exchange to port 9102 where the peer drops the first PSH data segment and sends 4,096 response bytes out of order.
    /// @param ctx Active shell IPC context.
    /// @param netEp Connected NET.IP client endpoint.
    /// @param payVmo Root 256 KB payload VMO mapped at NetSecPayloadBase.
    /// @returns True when retransmission and 3-segment out-of-order reassembly returned the exact 4,096-byte FNV-1a digest.
    private func RunTcpLossAndOooStress(ctx ShellContext, netEp uint64, payVmo uint64) bool {
        SipAbi.MemZero(NetSecPayloadBase, 16384UL)
        SipAbi.WriteU64(NetSecPayloadBase + 0UL, 0x3230313950435442UL)
        SipAbi.WriteU64(NetSecPayloadBase + 8UL, 0x0A0D535345525453UL)
        SipAbi.MemoryFence()

        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        var grant uint64 = 0UL
        if SipAbi.VmoGrant(payVmo, rwGrant, out grant) != 0L || !SipServiceProtocol.SendHandleBlocking(netEp, grant) {
            if grant != 0UL {
                let _ = SipAbi.CapRevoke(grant, 1UL)
            }
            return false
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            netEp,
            NetSecRingBase,
            InputNetworkProtocol.NetOpTcpExchange,
            0U,
            ctx.AllocReqId(),
            0x0A000202UL,
            (43100UL << 32) | 9102UL,
            16UL,
            16384UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        return st == SipServiceProtocol.RpcOk && r0 == 4096UL && r1 == ExpectedTcpStressFnv64
    }

    /// Invokes NetOpResolveDns for literal <paramref name="host"/> and returns true when RpcOk succeeded.
    /// @param ctx Active shell IPC context.
    /// @param netEp Connected NET.IP client endpoint.
    /// @param host ASCII hostname literal.
    /// @param flags Request flags (0 for A, NetFlagResolveAaaa for AAAA).
    /// @param outR0 Receives resolved primary address word.
    /// @param outR1 Receives resolved secondary address word.
    /// @param outCached Receives 1 on cache hit or 0 on wire query.
    /// @returns True when DNS resolution succeeded with RpcOk.
    private func ResolveDnsCheck(
        ctx ShellContext,
        netEp uint64,
        host string,
        flags uint32,
        out outR0 uint64,
        out outR1 uint64,
        out outCached uint64
    ) bool ->
    ResolveDnsRaw(ctx, netEp, host, flags, out outR0, out outR1, out outCached) == SipServiceProtocol.RpcOk

    /// Invokes NetOpResolveDns for literal <paramref name="host"/> and returns the signed RPC status code.
    /// @param ctx Active shell IPC context.
    /// @param netEp Connected NET.IP client endpoint.
    /// @param host ASCII hostname literal.
    /// @param flags Request flags.
    /// @param outR0 Receives primary address word.
    /// @param outR1 Receives secondary address word.
    /// @param outCached Receives cache indicator.
    /// @returns Signed RPC status code.
    private func ResolveDnsRaw(
        ctx ShellContext,
        netEp uint64,
        host string,
        flags uint32,
        out outR0 uint64,
        out outR1 uint64,
        out outCached uint64
    ) int32 {
        WriteLiteralToRing(NetSecRingBase + SipServiceProtocol.RingPathOffset, host)
        SipAbi.MemoryFence()
        var r3 uint64 = 0UL
        return SipServiceProtocol.CallSessionBlocking(
            netEp,
            NetSecRingBase,
            InputNetworkProtocol.NetOpResolveDns,
            flags,
            ctx.AllocReqId(),
            uint64(host.Length),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out outR0,
            out outR1,
            out outCached,
            out r3
        )
    }

    /// Executes one NetOpHttpsGet RPC against <paramref name="host"/>:<paramref name="port"/><paramref name="path"/>.
    /// @param ctx Active shell IPC context.
    /// @param netEp Connected NET.IP client endpoint.
    /// @param payVmo Root 256 KB output VMO.
    /// @param dstIp Target IPv4 address (or 0 to auto-resolve via DNS).
    /// @param port Target HTTPS port.
    /// @param host ASCII hostname/SNI literal.
    /// @param path ASCII HTTP path literal.
    /// @param flags Request flags bitmask.
    /// @param writeBogusPin True to write an intentionally wrong 32-byte key at PinnedKeyRingOffset.
    /// @param outLen Receives downloaded body byte length.
    /// @param outFnv Receives downloaded body 64-bit FNV-1a digest.
    /// @param outStatusCipher Receives packed HTTP status and negotiated TLS cipher suite.
    /// @returns Signed RPC status code from NET.IP.
    private func RunHttpsGet(
        ctx ShellContext,
        netEp uint64,
        payVmo uint64,
        dstIp uint32,
        port uint16,
        host string,
        path string,
        flags uint32,
        writeBogusPin bool,
        out outLen uint64,
        out outFnv uint64,
        out outStatusCipher uint64
    ) int32 {
        outLen = 0UL
        outFnv = 0UL
        outStatusCipher = 0UL
        WriteLiteralToRing(NetSecRingBase + SipServiceProtocol.RingPathOffset, host)
        WriteLiteralToRing(NetSecRingBase + InputNetworkProtocol.UrlPathRingOffset, path)
        if writeBogusPin {
            SipAbi.WriteU64(NetSecRingBase + InputNetworkProtocol.PinnedKeyRingOffset + 0UL, 0x1122334455667788UL)
            SipAbi.WriteU64(NetSecRingBase + InputNetworkProtocol.PinnedKeyRingOffset + 8UL, 0x99AABBCCDDEEFF00UL)
            SipAbi.WriteU64(NetSecRingBase + InputNetworkProtocol.PinnedKeyRingOffset + 16UL, 0x0102030405060708UL)
            SipAbi.WriteU64(NetSecRingBase + InputNetworkProtocol.PinnedKeyRingOffset + 24UL, 0x090A0B0C0D0E0F10UL)
        }
        SipAbi.MemoryFence()

        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        var grant uint64 = 0UL
        if SipAbi.VmoGrant(payVmo, rwGrant, out grant) != 0L || !SipServiceProtocol.SendHandleBlocking(netEp, grant) {
            if grant != 0UL {
                let _ = SipAbi.CapRevoke(grant, 1UL)
            }
            return SipServiceProtocol.RpcErrDenied
        }

        var r3 uint64 = 0UL
        return SipServiceProtocol.CallSessionBlocking(
            netEp,
            NetSecRingBase,
            InputNetworkProtocol.NetOpHttpsGet,
            flags,
            ctx.AllocReqId(),
            uint64(dstIp),
            uint64(port) | (uint64(host.Length) << 32),
            uint64(path.Length),
            PayloadVmoBytes,
            0UL,
            0UL,
            out outLen,
            out outFnv,
            out outStatusCipher,
            out r3
        )
    }

    /// Copies an ASCII string literal into mapped session-ring memory at <paramref name="dst"/>.
    /// @param dst Destination virtual address.
    /// @param s ASCII string literal.
    private func WriteLiteralToRing(dst uint64, s string) void {
        var i int32 = 0
        while i < s.Length {
            SipAbi.WriteU8(dst + uint64(i), uint8(s[i]))
            i = i + 1
        }
    }

    /// Releases all NET.IP session handles and unmaps plus destroys the 256 KB payload VMO.
    /// @param netEp NET.IP client channel endpoint, or 0.
    /// @param netRingVmo NET.IP 4 KB session ring VMO, or 0.
    /// @param payVmo 256 KB payload VMO, or 0.
    private func Cleanup(netEp uint64, netRingVmo uint64, payVmo uint64) void {
        if payVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, payVmo, NetSecPayloadBase, 0UL, PayloadVmoBytes)
            let _ = SipAbi.CapRevoke(payVmo, 1UL)
        }
        if netEp != 0UL {
            let _ = SipAbi.CapRevoke(netEp, 0UL)
        }
        if netRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, netRingVmo, NetSecRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(netRingVmo, 1UL)
        }
    }
}
