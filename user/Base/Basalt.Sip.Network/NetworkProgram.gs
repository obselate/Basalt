package Basalt.Sip.Network

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Ring-3 G# VirtIO-Net and IPv4/ARP/ICMP/UDP/TCP service SIP serving "NET.IP" over zero-copy session rings.
public shared class NetworkProgram {
    /// Maximum concurrent client sessions connected to NET.IP.
    private const MaxClients int32 = 4

    /// Virtual mapping base for the 4 KiB Supervisor control session ring.
    private const CtrlRingVaddr uint64 = 0x0000008001000000UL

    /// Virtual mapping base for the 4 KiB WaitSetWait handle array VMO.
    private const WaitArrayVaddr uint64 = 0x0000008001010000UL

    /// Base virtual address for mapped per-client 4 KiB session rings (4 KiB stride).
    private const ClientRingBase uint64 = 0x0000008001100000UL

    /// Temporary 4 KiB mapping window for zero-copy TCP payload VMOs transferred by clients.
    private const TcpPayloadBase uint64 = 0x0000008001200000UL

    /// Active flag per client session slot.
    private var _clientActive[]uint32 = [4]uint32{}

    /// Client channel endpoint handles per slot.
    private var _clientEp[]uint64 = [4]uint64{}

    /// Client 4 KiB session ring VMO grants per slot.
    private var _clientRingVmo[]uint64 = [4]uint64{}

    /// Primary SIP entry point receiving the Supervisor control endpoint in slot 0.
    /// @param ctrlEp Bootstrap control channel endpoint connected to Supervisor IoServiceHost.
    /// @param reserved Unused secondary entry argument.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(ctrlEp uint64, reserved uint64) void {
        let _ = reserved
        var ctrlRingVmo uint64 = 0UL
        var devCap uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ctrlRingVmo) || !SipServiceProtocol.RecvHandleBlocking(
            ctrlEp,
            out devCap
        ) {
            if ctrlRingVmo != 0UL {
                let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
            }
            return
        }

        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, ctrlRingVmo, CtrlRingVaddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(devCap, 0UL)
            let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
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
            let _ = SipAbi.CapRevoke(devCap, 0UL)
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

        Ipv4Stack.Reset()
        if !VirtioNetDevice.Initialize(devCap) {
            let err = if VirtioNetDevice.LastInitError != 0UL {
                VirtioNetDevice.LastInitError
            } else {
                0xDEAD7102UL
            }
            VirtioNetDevice.Shutdown()
            SignalFailureAndCleanup(ctrlEp, ctrlRingVmo, waitVmo, err)
            return
        }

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

            var waitCount uint64 = 0UL
            SipAbi.WriteU64(WaitArrayVaddr + (waitCount * 8UL), ctrlEp)
            waitCount = waitCount + 1UL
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
        VirtioNetDevice.Shutdown()
        let _ = SipAbi.VmoUnmap(0UL, waitVmo, WaitArrayVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(waitVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, ctrlRingVmo, CtrlRingVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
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

    /// Accepts a linearly transferred client session endpoint and 4 KiB ring VMO grant from Supervisor.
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
                r0 = VirtioNetDevice.VendorDeviceId
                r1 = VirtioNetDevice.Mac48
                r2 = uint64(InputNetworkProtocol.GuestIpv4) | (uint64(InputNetworkProtocol.GatewayIpv4) << 32)
                r3 = VirtioNetDevice.RxPackets | (VirtioNetDevice.TxPackets << 32)
            } else if op == InputNetworkProtocol.NetOpPingIpv4 {
                var rxSeq uint64 = 0UL
                var mac48 uint64 = 0UL
                if !Ipv4Stack.PingIpv4(uint32(a0 & 0xFFFFFFFFUL), uint16(a1 & 0xFFFFUL), out rxSeq, out mac48) {
                    status = SipServiceProtocol.RpcErrIo
                } else {
                    r0 = rxSeq
                    r1 = mac48
                    r2 = VirtioNetDevice.RxPackets
                    r3 = VirtioNetDevice.TxPackets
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
                var payloadVmo uint64 = 0UL
                if !SipServiceProtocol.RecvHandleBlocking(ep, out payloadVmo) {
                    status = SipServiceProtocol.RpcErrInvalid
                } else {
                    var mapped uint64 = 0UL
                    if SipAbi.VmoMap(
                        0UL,
                        payloadVmo,
                        TcpPayloadBase,
                        0UL,
                        4096UL,
                        SipAbi.ProtReadWrite,
                        out mapped
                    ) != 0L {
                        status = SipServiceProtocol.RpcErrDenied
                    } else {
                        let dstIp = uint32(a0 & 0xFFFFFFFFUL)
                        let dstPort = uint16(a1 & 0xFFFFUL)
                        let localPort = uint16((a1 >> 32) & 0xFFFFUL)
                        let reqLen = uint32(a2 & 0xFFFFFFFFUL)
                        var respLen uint32 = 0U
                        var respFnv uint64 = 0UL
                        if !Ipv4Stack.TcpExchange(
                            dstIp,
                            localPort,
                            dstPort,
                            TcpPayloadBase,
                            reqLen,
                            out respLen,
                            out respFnv
                        ) {
                            status = SipServiceProtocol.RpcErrIo
                        } else {
                            r0 = uint64(respLen)
                            r1 = respFnv
                            r2 = VirtioNetDevice.RxPackets
                            r3 = VirtioNetDevice.TxPackets
                        }
                        let _ = SipAbi.VmoUnmap(0UL, payloadVmo, TcpPayloadBase, 0UL, 4096UL)
                    }
                    let _ = SipAbi.CapRevoke(payloadVmo, 1UL)
                }
            } else {
                status = SipServiceProtocol.RpcErrInvalid
            }

            let _ = SipServiceProtocol.PushResponseAndSignal(ep, ring, status, reqId, r0, r1, r2, r3)
        }
        return handled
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
