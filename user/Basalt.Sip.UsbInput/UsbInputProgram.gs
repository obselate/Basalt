package Basalt.Sip.UsbInput

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Ring-3 G# USB xHCI HID input service SIP serving "HID.IN" over zero-copy session rings and tickless WaitSetWait MSI-X dispatch.
public shared class UsbInputProgram {
    /// Maximum concurrent client sessions connected to HID.IN.
    private const MaxClients int32 = 4

    /// Virtual mapping base for the 4 KiB Supervisor control session ring.
    private const CtrlRingVaddr uint64 = 0x0000008001000000UL

    /// Virtual mapping base for the 4 KiB WaitSetWait handle array VMO.
    private const WaitArrayVaddr uint64 = 0x0000008001010000UL

    /// Base virtual address for mapped per-client 4 KiB session rings (4 KiB stride).
    private const ClientRingBase uint64 = 0x0000008001100000UL

    /// Active flag per client session slot.
    private var _clientActive[]uint32 = [4]uint32{}

    /// Client channel endpoint handles per slot.
    private var _clientEp[]uint64 = [4]uint64{}

    /// Client 4 KiB session ring VMO grants per slot.
    private var _clientRingVmo[]uint64 = [4]uint64{}

    /// Non-zero when a client slot has a parked HidOpAwaitInput request waiting for hardware HID interrupts.
    private var _waitPending[]uint32 = [4]uint32{}

    /// Parked RPC request correlation identifier per client slot.
    private var _waitReqId[]uint64 = [4]uint64{}

    /// Minimum keyboard press count required to complete a parked HidOpAwaitInput request.
    private var _waitMinKeys[]uint64 = [4]uint64{}

    /// Minimum mouse left-button press count required to complete a parked HidOpAwaitInput request.
    private var _waitMinButtons[]uint64 = [4]uint64{}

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
            SignalFailureAndCleanup(ctrlEp, ctrlRingVmo, waitVmo, 0xDEAD6101UL)
            return
        }

        var i int32 = 0
        while i < MaxClients {
            _clientActive[i] = 0U
            _clientEp[i] = 0UL
            _clientRingVmo[i] = 0UL
            _waitPending[i] = 0U
            _waitReqId[i] = 0UL
            _waitMinKeys[i] = 0UL
            _waitMinButtons[i] = 0UL
            i = i + 1
        }

        SipAbi.MemoryFence()
        let tscHz = SipAbi.ReadU64(CtrlRingVaddr + 0x28UL)
        let bar0Bytes = SipAbi.ReadU64(CtrlRingVaddr + 0x30UL)
        if !XhciController.Initialize(devCap, tscHz, bar0Bytes) {
            let err = if XhciController.LastInitError != 0UL {
                XhciController.LastInitError
            } else {
                0xDEAD6102UL
            }
            XhciController.Shutdown()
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

            if SipAbi.FastChannelPoll(XhciController.IrqHandle) == 0L {
                let _ = XhciController.ProcessInterruptEvents()
                CompleteSatisfiedWaiters()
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

            var waitCount uint64 = 0UL
            SipAbi.WriteU64(WaitArrayVaddr + (waitCount * 8UL), ctrlEp)
            waitCount = waitCount + 1UL
            SipAbi.WriteU64(WaitArrayVaddr + (waitCount * 8UL), XhciController.IrqHandle)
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
            if wSt == 0L && sigIdx == 1UL {
                let _ = XhciController.ProcessInterruptEvents()
                CompleteSatisfiedWaiters()
            } else if wSt == -10L {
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
        XhciController.Shutdown()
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
        _waitPending[slot] = 0U
        return SipServiceProtocol.RpcOk
    }

    /// Processes all queued HID.IN RPC requests for client <paramref name="slot"/>.
    /// @param slot Zero-based client session slot index.
    /// @returns True when at least one request was popped.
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
            if op == InputNetworkProtocol.HidOpQueryStatus {
                let r0 = uint64(XhciController.EnumeratedMask) |
                (uint64(XhciController.KbdSlot) << 8) |
                (uint64(XhciController.MouseSlot) << 16)
                let r1 = uint64(XhciController.CursorX) | (uint64(XhciController.CursorY) << 32)
                let r2 = XhciController.TotalKeys | (XhciController.TotalPointerMoves << 32)
                let r3 = XhciController.TotalButtonDowns | (XhciController.IrqCount << 32)
                let _ = SipServiceProtocol.PushResponseAndSignal(
                    ep,
                    ring,
                    SipServiceProtocol.RpcOk,
                    reqId,
                    r0,
                    r1,
                    r2,
                    r3
                )
            } else if op == InputNetworkProtocol.HidOpAwaitInput {
                if XhciController.TotalKeys >= a0 && XhciController.TotalButtonDowns >= a1 {
                    SendAwaitResponse(slot, reqId)
                } else {
                    _waitPending[slot] = 1U
                    _waitReqId[slot] = reqId
                    _waitMinKeys[slot] = a0
                    _waitMinButtons[slot] = a1
                }
            } else {
                let _ = SipServiceProtocol.PushResponseAndSignal(
                    ep,
                    ring,
                    SipServiceProtocol.RpcErrInvalid,
                    reqId,
                    0UL,
                    0UL,
                    0UL,
                    0UL
                )
            }
        }
        return handled
    }

    /// Completes any parked HidOpAwaitInput requests whose keyboard and pointer thresholds are now satisfied.
    private func CompleteSatisfiedWaiters() void {
        var c int32 = 0
        while c < MaxClients {
            if _clientActive[c] != 0U && _waitPending[c] != 0U {
                if XhciController.TotalKeys >= _waitMinKeys[c] &&
                    XhciController.TotalButtonDowns >= _waitMinButtons[c] {
                    _waitPending[c] = 0U
                    SendAwaitResponse(c, _waitReqId[c])
                }
            }
            c = c + 1
        }
    }

    /// Pushes the packed ASCII keystrokes, cursor coordinates, and event counters for a completed HidOpAwaitInput request.
    /// @param slot Zero-based client session slot index.
    /// @param reqId Correlation identifier of the HidOpAwaitInput request.
    private func SendAwaitResponse(slot int32, reqId uint64) void {
        let ep = _clientEp[slot]
        let ring = ClientRingBase + (uint64(slot) * 4096UL)
        let r0 = XhciController.PackedAscii
        let r1 = uint64(XhciController.CursorX) | (uint64(XhciController.CursorY) << 32)
        let r2 = XhciController.TotalKeys | (XhciController.TotalPointerMoves << 32)
        let r3 = XhciController.TotalButtonDowns | (XhciController.IrqCount << 32)
        let _ = SipServiceProtocol.PushResponseAndSignal(ep, ring, SipServiceProtocol.RpcOk, reqId, r0, r1, r2, r3)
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
        _waitPending[slot] = 0U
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
