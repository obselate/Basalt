package Basalt.Sip.Network

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Ring-3 G# multi-NIC IPv4/IPv6/DHCP/DNS/TCP/TLS 1.3/HTTPS service SIP serving "NET.IP" over zero-copy session rings.
public shared class NetworkProgram {
    /// Maximum concurrent client sessions connected to NET.IP.
    private const MaxClients int32 = 8

    /// Virtual mapping base for the 4 KB Supervisor control session ring.
    private const CtrlRingVaddr uint64 = 0x0000008001000000UL

    /// Virtual mapping base for the 4 KB WaitSetWait handle array VMO.
    private const WaitArrayVaddr uint64 = 0x0000008001010000UL

    /// Base virtual address for mapped per-client 4 KB session rings (4 KB stride).
    private const ClientRingBase uint64 = 0x0000008001100000UL

    /// Temporary mapping window (up to 4 MB) for zero-copy TCP and HTTPS payload VMOs transferred by clients.
    private const ClientPayloadBase uint64 = 0x0000008001200000UL

    /// Maximum single client payload VMO mapping size (4 MB).
    private const MaxPayloadMapBytes uint64 = 4194304UL

    /// Active flag per client session slot.
    private var _clientActive[]uint32 = [8]uint32{}

    /// Client channel endpoint handles per slot.
    private var _clientEp[]uint64 = [8]uint64{}

    /// Client 4 KB session ring VMO grants per slot.
    private var _clientRingVmo[]uint64 = [8]uint64{}

    /// Reusable 32-byte Root CA public key staging array for HTTPS requests.
    private var _rootCaPub[]uint8 = [32]uint8{}

    /// Calibrated hardware cycle frequency in Hertz captured from the control ring header.
    private var _tscHz uint64 = 2000000000UL

    /// Primary SIP entry point receiving the Supervisor control endpoint in slot 0.
    /// @param ctrlEp Bootstrap control channel endpoint connected to Supervisor IoServiceHost.
    /// @param reserved Unused secondary entry argument.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(ctrlEp uint64, reserved uint64) void {
        let _ = reserved
        var ctrlRingVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ctrlRingVmo) {
            return
        }

        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, ctrlRingVmo, CtrlRingVaddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
            return
        }

        SipAbi.MemoryFence()
        let tscHz = SipAbi.ReadU64(CtrlRingVaddr + 0x28UL)
        _tscHz = if tscHz >= 1000000UL {
            tscHz
        } else {
            2000000000UL
        }
        let platformExtVaddr = CtrlRingVaddr + SipServiceProtocol.PlatformExtCtrlRingOffset
        let _ = HardwareCsprng.SeedFromPlatformExt(platformExtVaddr)
        UtcWallClock.InitializeFromPlatformExt(platformExtVaddr, _tscHz)
        let nicKind = uint32(SipAbi.ReadU64(CtrlRingVaddr + 0x30UL))
        let vidDid = SipAbi.ReadU64(CtrlRingVaddr + 0x38UL)
        let argBar0OrMac = SipAbi.ReadU64(CtrlRingVaddr + 0x40UL)
        let bar2Size = SipAbi.ReadU64(CtrlRingVaddr + 0x48UL)
        let msixVectors = SipAbi.ReadU64(CtrlRingVaddr + 0x58UL)

        let isPacketBridge = nicKind == InputNetworkProtocol.NicKindUsbCdcEcm ||
            nicKind == InputNetworkProtocol.NicKindUsbCdcNcm ||
            nicKind == InputNetworkProtocol.NicKindExternalBridge
        var primaryHandle uint64 = 0UL
        var secondaryHandle uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out primaryHandle) {
            SignalFailureAndCleanup(ctrlEp, ctrlRingVmo, 0UL, 0xDEAD7100UL)
            return
        }
        if isPacketBridge && !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out secondaryHandle) {
            let _ = SipAbi.CapRevoke(primaryHandle, 0UL)
            SignalFailureAndCleanup(ctrlEp, ctrlRingVmo, 0UL, 0xDEAD7100UL)
            return
        }

        var waitVmo uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out waitVmo) != 0L || SipAbi.VmoMap(
            0UL,
            waitVmo,
            WaitArrayVaddr,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            let _ = SipAbi.CapRevoke(primaryHandle, 0UL)
            if secondaryHandle != 0UL {
                let _ = SipAbi.CapRevoke(secondaryHandle, 1UL)
            }
            SignalFailureAndCleanup(ctrlEp, ctrlRingVmo, waitVmo, 0xDEAD7101UL)
            return
        }

        var i int32 = 0
        while i < MaxClients {
            _clientActive[i] = 0U
            _clientEp[i] = 0UL
            _clientRingVmo[i] = 0UL
            i = i + 1
        }

        if !NetLinkManager.Initialize(
            nicKind,
            primaryHandle,
            secondaryHandle,
            vidDid,
            argBar0OrMac,
            bar2Size,
            msixVectors,
            tscHz
        ) {
            let err = if NetLinkManager.LastInitError != 0UL {
                NetLinkManager.LastInitError
            } else {
                0xDEAD7102UL
            }
            SignalFailureAndCleanup(ctrlEp, ctrlRingVmo, waitVmo, err)
            return
        }
        Ipv4Stack.Reset()
        HardwareCsprng.MixAuxEntropy(0x4E45544D41433031UL, NetLinkManager.Mac48)

        SipAbi.WriteU64(CtrlRingVaddr + 0x20UL, 1UL)
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(ctrlEp)

        var running = true
        var op uint32 = 0U
        var fl uint32 = 0U
        var reqId uint64 = 0UL
        var a0 uint64 = 0UL
        var a1 uint64 = 0UL
        var a2 uint64 = 0UL
        var a3 uint64 = 0UL
        var n0 uint64 = 0UL
        var n1 uint64 = 0UL

        while running {
            var didWork = false

            if DrainIdleRxFrames() {
                didWork = true
            }

            while SipServiceProtocol.TryPopRequest(
                CtrlRingVaddr,
                out op,
                out fl,
                out reqId,
                out a0,
                out a1,
                out a2,
                out a3,
                out n0,
                out n1
            ) {
                didWork = true
                if op == SipServiceProtocol.CtrlOpAcceptClient {
                    let st = AcceptClientSession(ctrlEp)
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        ctrlEp,
                        CtrlRingVaddr,
                        st,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                } else if op == SipServiceProtocol.CtrlOpShutdown {
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        ctrlEp,
                        CtrlRingVaddr,
                        SipServiceProtocol.RpcOk,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                    running = false
                    break
                } else {
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        ctrlEp,
                        CtrlRingVaddr,
                        SipServiceProtocol.RpcErrInvalid,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                }
            }

            if !running {
                break
            }

            var c int32 = 0
            while c < MaxClients {
                if _clientActive[c] != 0U {
                    if SipAbi.FastChannelPoll(_clientEp[c]) == -10L {
                        CloseClientSlot(c)
                        didWork = true
                    } else if ProcessClientRequests(c) {
                        didWork = true
                    }
                }
                c = c + 1
            }

            if didWork {
                continue
            }

            NetLinkManager.RearmRxInterrupt()
            if DrainIdleRxFrames() {
                continue
            }

            var waitCount uint64 = 0UL
            SipAbi.WriteU64(WaitArrayVaddr + (waitCount * 8UL), ctrlEp)
            waitCount = waitCount + 1UL
            if NetLinkManager.RxIrqHandle != 0UL {
                SipAbi.WriteU64(WaitArrayVaddr + (waitCount * 8UL), NetLinkManager.RxIrqHandle)
                waitCount = waitCount + 1UL
            }
            c = 0
            while c < MaxClients {
                if _clientActive[c] != 0U {
                    SipAbi.WriteU64(WaitArrayVaddr + (waitCount * 8UL), _clientEp[c])
                    waitCount = waitCount + 1UL
                }
                c = c + 1
            }
            SipAbi.MemoryFence()

            var sigIdx uint64 = 0UL
            let wSt = SipAbi.WaitSetWait(waitVmo, 0UL, waitCount, SipAbi.WaitAny, SipAbi.NoDeadline, out sigIdx)
            if wSt == -10L {
                if SipAbi.FastChannelPoll(ctrlEp) == -10L {
                    break
                }
                if isPacketBridge && NetLinkManager.RxIrqHandle != 0UL && SipAbi.FastChannelPoll(
                    NetLinkManager.RxIrqHandle
                ) == -10L {
                    break
                }
                c = 0
                while c < MaxClients {
                    if _clientActive[c] != 0U && SipAbi.FastChannelPoll(_clientEp[c]) == -10L {
                        CloseClientSlot(c)
                    }
                    c = c + 1
                }
            } else if wSt != 0L {
                break
            }
        }

        CloseAllClients()
        Tls13Client.Shutdown()
        TcpConnection.Shutdown()
        NetLinkManager.Shutdown()
        let _ = SipAbi.VmoUnmap(0UL, waitVmo, WaitArrayVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(waitVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, ctrlRingVmo, CtrlRingVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
    }

    /// Drains any unsolicited RX frames in a masked-poll burst of up to 64 frames and answers ARP, ICMPv4 Echo, and ICMPv6 ND/Echo requests.
    /// @returns True when at least one RX frame was processed.
    private func DrainIdleRxFrames() bool {
        var any = false
        var iter int32 = 0
        while iter < 64 {
            var ethPtr uint64 = 0UL
            var ethLen uint32 = 0U
            var descIdx uint16 = 0U
            if !NetLinkManager.TryPopRxFrame(out ethPtr, out ethLen, out descIdx) {
                break
            }
            if !any {
                NetLinkManager.MaskRxInterrupt()
                any = true
            }
            let _ = IpStackState.HandleBackgroundFrame(ethPtr, ethLen)
            NetLinkManager.RecycleRxBuffer(descIdx)
            iter = iter + 1
        }
        return any
    }

    /// Writes a diagnostic startup failure code to the control ring, signals Supervisor, and releases bootstrap VMOs.
    /// @param ctrlEp Supervisor control endpoint handle.
    /// @param ctrlRingVmo Supervisor control ring VMO grant.
    /// @param waitVmo Optional wait-array VMO handle.
    /// @param code Non-zero failure diagnostic code.
    private func SignalFailureAndCleanup(ctrlEp uint64, ctrlRingVmo uint64, waitVmo uint64, code uint64) void {
        SipAbi.WriteU64(CtrlRingVaddr + 0x20UL, code)
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(ctrlEp)
        if waitVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, waitVmo, WaitArrayVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(waitVmo, 1UL)
        }
        let _ = SipAbi.VmoUnmap(0UL, ctrlRingVmo, CtrlRingVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
    }

    /// Accepts a linearly transferred client session endpoint and 4 KB ring VMO grant from Supervisor.
    /// @param ctrlEp Supervisor control channel endpoint.
    /// @returns RpcOk on success, or an explicit error code.
    private func AcceptClientSession(ctrlEp uint64) int32 {
        var cliEp uint64 = 0UL
        var ringVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out cliEp) {
            return SipServiceProtocol.RpcErrInvalid
        }
        if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ringVmo) {
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            return SipServiceProtocol.RpcErrInvalid
        }

        var slot int32 = -1
        var i int32 = 0
        while i < MaxClients {
            if _clientActive[i] == 0U {
                slot = i
                break
            }
            i = i + 1
        }
        if slot < 0 {
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrNoSpace
        }

        let ringAddr = ClientRingBase + (uint64(slot) * 4096UL)
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, ringVmo, ringAddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }

        _clientActive[slot] = 1U
        _clientEp[slot] = cliEp
        _clientRingVmo[slot] = ringVmo
        return SipServiceProtocol.RpcOk
    }

    /// Processes all queued NET.IP RPC requests for client <paramref name="slot"/>.
    /// @param slot Zero-based client session slot index.
    /// @returns True when at least one request was processed.
    private func ProcessClientRequests(slot int32) bool {
        let ep = _clientEp[slot]
        let ring = ClientRingBase + (uint64(slot) * 4096UL)
        var handled = false
        var op uint32 = 0U
        var fl uint32 = 0U
        var reqId uint64 = 0UL
        var a0 uint64 = 0UL
        var a1 uint64 = 0UL
        var a2 uint64 = 0UL
        var a3 uint64 = 0UL
        var n0 uint64 = 0UL
        var n1 uint64 = 0UL

        while SipServiceProtocol.TryPopRequest(
            ring,
            out op,
            out fl,
            out reqId,
            out a0,
            out a1,
            out a2,
            out a3,
            out n0,
            out n1
        ) {
            handled = true
            var status int32 = SipServiceProtocol.RpcOk
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL

            if op == InputNetworkProtocol.NetOpQueryNic {
                if a0 == 1UL {
                    r0 = uint64(NetLinkManager.ActiveNicKind) | (uint64(IpStackState.DhcpLeaseSeconds) << 32)
                    r1 = uint64(IpStackState.SubnetMask) | (uint64(IpStackState.DnsServerIpv4) << 32)
                    r2 = IpStackState.LocalIpv6Hi
                    r3 = IpStackState.LocalIpv6Lo
                } else {
                    r0 = NetLinkManager.VendorDeviceId
                    r1 = NetLinkManager.Mac48
                    r2 = uint64(IpStackState.LocalIpv4) | (uint64(IpStackState.GatewayIpv4) << 32)
                    r3 = NetLinkManager.RxPackets | (NetLinkManager.TxPackets << 32)
                }
            } else if op == InputNetworkProtocol.NetOpPingIpv4 {
                var rxSeq uint64 = 0UL
                var mac48 uint64 = 0UL
                if !Ipv4Stack.PingIpv4(uint32(a0 & 0xFFFFFFFFUL), uint16(a1 & 0xFFFFUL), out rxSeq, out mac48) {
                    status = SipServiceProtocol.RpcErrIo
                } else {
                    r0 = rxSeq
                    r1 = mac48
                    r2 = NetLinkManager.RxPackets
                    r3 = NetLinkManager.TxPackets
                }
            } else if op == InputNetworkProtocol.NetOpUdpExchange {
                let dstIp = uint32(a0 & 0xFFFFFFFFUL)
                let dstPort = uint16(a1 & 0xFFFFUL)
                let localPort = uint16((a1 >> 32) & 0xFFFFUL)
                let reqLen = uint32(a2 & 0xFFFFFFFFUL)
                var respLen uint32 = 0U
                var resp0 uint64 = 0UL
                var resp1 uint64 = 0UL
                var peerPort uint16 = 0U
                if !Ipv4Stack.UdpExchange(
                    dstIp,
                    localPort,
                    dstPort,
                    reqLen,
                    n0,
                    n1,
                    out respLen,
                    out resp0,
                    out resp1,
                    out peerPort
                ) {
                    status = SipServiceProtocol.RpcErrIo
                } else {
                    r0 = uint64(respLen)
                    r1 = resp0
                    r2 = resp1
                    r3 = uint64(peerPort)
                }
            } else if op == InputNetworkProtocol.NetOpTcpExchange {
                status = HandleTcpExchange(ep, a0, a1, a2, a3, out r0, out r1, out r2, out r3)
            } else if op == InputNetworkProtocol.NetOpResolveDns {
                let wantAaaa = (fl & InputNetworkProtocol.NetFlagResolveAaaa) != 0U
                let nameLen = uint32(a0 & 0xFFFFFFFFUL)
                status = DnsResolver.Resolve(
                    ring + SipServiceProtocol.RingPathOffset,
                    nameLen,
                    wantAaaa,
                    out r0,
                    out r1,
                    out r2
                )
                r3 = uint64(IpStackState.DnsServerIpv4)
            } else if op == InputNetworkProtocol.NetOpPingIpv6 {
                var rxSeq uint64 = 0UL
                var mac48 uint64 = 0UL
                if !IpStackState.PingIpv6(a0, a1, uint16(a2 & 0xFFFFUL), out rxSeq, out mac48) {
                    status = SipServiceProtocol.RpcErrIo
                } else {
                    r0 = rxSeq
                    r1 = mac48
                    r2 = NetLinkManager.RxPackets
                    r3 = NetLinkManager.TxPackets
                }
            } else if op == InputNetworkProtocol.NetOpHttpsGet {
                status = HandleHttpsGet(ep, ring, fl, a0, a1, a2, a3, out r0, out r1, out r2, out r3)
            } else if op == InputNetworkProtocol.NetOpCryptoSelfTest {
                r0 = CryptoSelfTests.RunAll(NetLinkManager.TxBuildScratchVirt)
                r1 = uint64(NetLinkManager.ActiveNicKind)
                r2 = NetLinkManager.Mac48
                r3 = NetLinkManager.VendorDeviceId
            } else if op == InputNetworkProtocol.NetOpDhcpConfigure {
                var lease uint32 = 0U
                if !IpStackState.DhcpConfigure(out lease) {
                    status = SipServiceProtocol.RpcErrIo
                } else {
                    r0 = uint64(IpStackState.LocalIpv4) | (uint64(IpStackState.SubnetMask) << 32)
                    r1 = uint64(IpStackState.GatewayIpv4) | (uint64(IpStackState.DnsServerIpv4) << 32)
                    r2 = uint64(lease)
                    r3 = 1UL
                }
            } else if op == InputNetworkProtocol.NetOpSntpSync {
                status = SntpClient.SyncUtc(uint32(a0 & 0xFFFFFFFFUL), _tscHz, out r0, out r1, out r2, out r3)
            } else if op == InputNetworkProtocol.NetOpQueryClock {
                r0 = UtcWallClock.NowUnixSeconds()
                r1 = uint64(UtcWallClock.SourceFlags) | (uint64(HardwareCsprng.EntropyFlags) << 32)
                r2 = UtcWallClock.BootUtcSeconds
                r3 = (NetLinkManager.RxPackets & 0xFFFFFFFFUL) | (NetLinkManager.TxPackets << 32)
            } else {
                status = SipServiceProtocol.RpcErrInvalid
            }

            let _ = SipServiceProtocol.PushResponseAndSignal(ep, ring, status, reqId, r0, r1, r2, r3)
        }
        return handled
    }

    /// Maps the caller payload VMO (4 KB..4 MB) and runs <see cref="Ipv4Stack.TcpExchange"/>.
    /// @param ep Client channel endpoint handle.
    /// @param a0 Destination IPv4 address.
    /// @param a1 Packed dstPort (low 16) and localPort (bits 32..47).
    /// @param a2 Request byte length.
    /// @param a3 Optional payload VMO byte size (0 defaults to 4096).
    /// @param outR0 Receives response byte length.
    /// @param outR1 Receives response 64-bit FNV-1a digest.
    /// @param outR2 Receives cumulative RX packet count.
    /// @param outR3 Receives cumulative TX packet count.
    /// @returns RpcOk or an explicit negative RPC error code.
    private func HandleTcpExchange(
        ep uint64,
        a0 uint64,
        a1 uint64,
        a2 uint64,
        a3 uint64,
        out outR0 uint64,
        out outR1 uint64,
        out outR2 uint64,
        out outR3 uint64
    ) int32 {
        outR0 = 0UL
        outR1 = 0UL
        outR2 = 0UL
        outR3 = 0UL
        var payloadVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ep, out payloadVmo) {
            return SipServiceProtocol.RpcErrInvalid
        }
        let mapBytes = NormalizeMapBytes(a3, 4096UL)
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, payloadVmo, ClientPayloadBase, 0UL, mapBytes, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(payloadVmo, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        let dstIp = uint32(a0 & 0xFFFFFFFFUL)
        let dstPort = uint16(a1 & 0xFFFFUL)
        let localPort = uint16((a1 >> 32) & 0xFFFFUL)
        let reqLen = uint32(a2 & 0xFFFFFFFFUL)
        let maxResp = uint32(mapBytes - 2048UL)
        var respLen uint32 = 0U
        var respFnv uint64 = 0UL
        var status = SipServiceProtocol.RpcOk
        if !Ipv4Stack.TcpExchange(
            dstIp,
            localPort,
            dstPort,
            ClientPayloadBase,
            reqLen,
            maxResp,
            out respLen,
            out respFnv
        ) {
            status = SipServiceProtocol.RpcErrIo
        } else {
            outR0 = uint64(respLen)
            outR1 = respFnv
            outR2 = NetLinkManager.RxPackets
            outR3 = NetLinkManager.TxPackets
        }
        let _ = SipAbi.VmoUnmap(0UL, payloadVmo, ClientPayloadBase, 0UL, mapBytes)
        let _ = SipAbi.CapRevoke(payloadVmo, 1UL)
        return status
    }

    /// Maps the caller output VMO (up to 4 MB), loads the trusted Ed25519 Root CA key, and runs <see cref="HttpsClient.Get"/>.
    /// @param ep Client channel endpoint handle.
    /// @param ring Mapped 4 KB client session ring base address.
    /// @param fl Request flags bitmask.
    /// @param a0 Target IPv4 address (or 0 to resolve hostname via DNS).
    /// @param a1 Packed dstPort (low 16) and hostname length (bits 32..47).
    /// @param a2 HTTP request path byte length.
    /// @param a3 Output VMO byte size (0 defaults to 65536).
    /// @param outR0 Receives response body byte length.
    /// @param outR1 Receives response body 64-bit FNV-1a digest.
    /// @param outR2 Receives packed HTTP status (low 32) and negotiated TLS cipher suite (high 32).
    /// @param outR3 Receives packed RX packets (low 32) and TX packets (high 32).
    /// @returns RpcOk or an explicit negative RPC error code.
    private func HandleHttpsGet(
        ep uint64,
        ring uint64,
        fl uint32,
        a0 uint64,
        a1 uint64,
        a2 uint64,
        a3 uint64,
        out outR0 uint64,
        out outR1 uint64,
        out outR2 uint64,
        out outR3 uint64
    ) int32 {
        outR0 = 0UL
        outR1 = 0UL
        outR2 = 0UL
        outR3 = 0UL
        var outVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ep, out outVmo) {
            return SipServiceProtocol.RpcErrInvalid
        }
        let mapBytes = NormalizeMapBytes(a3, 65536UL)
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, outVmo, ClientPayloadBase, 0UL, mapBytes, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }

        LoadRootCaPublicKey(ring, fl)
        let dstIp = uint32(a0 & 0xFFFFFFFFUL)
        let dstPort = uint16(a1 & 0xFFFFUL)
        let hostLen = uint32((a1 >> 32) & 0xFFFFUL)
        let pathLen = uint32(a2 & 0xFFFFUL)
        var httpStatus uint32 = 0U
        var bodyLen uint32 = 0U
        var bodyFnv uint64 = 0UL
        var cipher uint16 = 0U
        let st = HttpsClient.Get(
            dstIp,
            dstPort,
            ring + SipServiceProtocol.RingPathOffset,
            hostLen,
            ring + InputNetworkProtocol.UrlPathRingOffset,
            pathLen,
            _rootCaPub,
            fl,
            ClientPayloadBase,
            uint32(mapBytes),
            out httpStatus,
            out bodyLen,
            out bodyFnv,
            out cipher
        )
        if st == SipServiceProtocol.RpcOk {
            outR0 = uint64(bodyLen)
            outR1 = bodyFnv
            outR2 = uint64(httpStatus) | (uint64(cipher) << 32)
            outR3 = (NetLinkManager.RxPackets & 0xFFFFFFFFUL) | (NetLinkManager.TxPackets << 32)
        }
        let _ = SipAbi.VmoUnmap(0UL, outVmo, ClientPayloadBase, 0UL, mapBytes)
        let _ = SipAbi.CapRevoke(outVmo, 1UL)
        return st
    }

    /// Populates <see cref="_rootCaPub"/> from either the caller-pinned key at PinnedKeyRingOffset or the built-in deterministic Ed25519 trust anchor.
    /// @param ring Client session ring base virtual address.
    /// @param fl Request flags bitmask.
    private func LoadRootCaPublicKey(ring uint64, fl uint32) void {
        if (fl & InputNetworkProtocol.NetFlagPinnedRootKey) != 0U {
            var i int32 = 0
            while i < 32 {
                _rootCaPub[i] = SipAbi.ReadU8(ring + InputNetworkProtocol.PinnedKeyRingOffset + uint64(i))
                i = i + 1
            }
            return
        }
        WriteU64ToKey(_rootCaPub, 0, InputNetworkProtocol.DefaultRootCaPub0)
        WriteU64ToKey(_rootCaPub, 8, InputNetworkProtocol.DefaultRootCaPub1)
        WriteU64ToKey(_rootCaPub, 16, InputNetworkProtocol.DefaultRootCaPub2)
        WriteU64ToKey(_rootCaPub, 24, InputNetworkProtocol.DefaultRootCaPub3)
    }

    /// Writes one 64-bit little-endian key word into <paramref name="dst"/> at <paramref name="off"/>.
    /// @param dst Destination 32-byte key array.
    /// @param off Byte offset (0, 8, 16, or 24).
    /// @param w 64-bit little-endian word.
    private func WriteU64ToKey(dst[]uint8, off int32, w uint64) void {
        var i int32 = 0
        while i < 8 {
            dst[off + i] = uint8((w >> (i * 8)) & 0xFFUL)
            i = i + 1
        }
    }

    /// Rounds and clamps a requested client payload VMO mapping size to a page multiple in [4 KB, 4 MB].
    /// @param reqBytes Caller-specified byte size (0 uses <paramref name="defaultBytes"/>).
    /// @param defaultBytes Fallback size when <paramref name="reqBytes"/> is 0.
    /// @returns Clamped page-aligned byte length.
    private func NormalizeMapBytes(reqBytes uint64, defaultBytes uint64) uint64 {
        let raw = if reqBytes == 0UL {
            defaultBytes
        } else {
            reqBytes
        }
        let rounded = (raw + 4095UL) & 0xFFFFFFFFFFFFF000UL
        if rounded < 4096UL {
            return 4096UL
        }
        if rounded > MaxPayloadMapBytes {
            return MaxPayloadMapBytes
        }
        return rounded
    }

    /// Closes all active client session slots.
    private func CloseAllClients() void {
        var i int32 = 0
        while i < MaxClients {
            if _clientActive[i] != 0U {
                CloseClientSlot(i)
            }
            i = i + 1
        }
    }

    /// Closes one client session slot and unmaps its session ring VMO grant.
    /// @param slot Zero-based client session slot index.
    private func CloseClientSlot(slot int32) void {
        if _clientEp[slot] != 0UL {
            let _ = SipAbi.CapRevoke(_clientEp[slot], 0UL)
            _clientEp[slot] = 0UL
        }
        if _clientRingVmo[slot] != 0UL {
            let ringAddr = ClientRingBase + (uint64(slot) * 4096UL)
            let _ = SipAbi.VmoUnmap(0UL, _clientRingVmo[slot], ringAddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_clientRingVmo[slot], 1UL)
            _clientRingVmo[slot] = 0UL
        }
        _clientActive[slot] = 0U
    }
}
