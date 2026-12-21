package Basalt.Sip.UsbInput

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Ring-3 G# USB xHCI HID input service SIP serving "HID.IN" over zero-copy session rings and tickless WaitSetWait MSI-X dispatch.
public shared class UsbInputProgram {
    /// Maximum concurrent PCIe xHCI host controllers driven by this service.
    private const MaxControllers int32 = 4

    /// Maximum concurrent client sessions connected to HID.IN.
    private const MaxClients int32 = 4

    /// Virtual mapping base for the 4 KB Supervisor control session ring.
    private const CtrlRingVaddr uint64 = 0x0000008001000000UL

    /// Byte offset inside the 4 KB control session ring storing per-controller BAR 0 sizes (4 x 8 bytes).
    private const CtrlRingBarSizesOffset uint64 = 0x900UL

    /// Virtual mapping base for the 4 KB WaitSetWait handle array VMO.
    private const WaitArrayVaddr uint64 = 0x0000008001010000UL

    /// Base virtual address for mapped per-client 4 KB HID.IN session rings (4 KB stride).
    private const ClientRingBase uint64 = 0x0000008001100000UL

    /// Base virtual address for mapped per-client 4 KB BLK.USB session rings (4 KB stride).
    private const BlockRingBase uint64 = 0x0000008001180000UL

    /// Active xHCI host controller instances (up to four concurrent controllers).
    private var _ctrls[]XhciController = [4]XhciController{}

    /// Number of active xHCI host controller instances initialized in <see cref="_ctrls"/>.
    private var _ctrlCount int32 = 0

    /// Active flag per HID.IN client session slot.
    private var _clientActive[]uint32 = [4]uint32{}

    /// Client channel endpoint handles per HID.IN slot.
    private var _clientEp[]uint64 = [4]uint64{}

    /// Client 4 KB session ring VMO grants per HID.IN slot.
    private var _clientRingVmo[]uint64 = [4]uint64{}

    /// Non-zero when a client slot has a parked HidOpAwaitInput (1) or HidOpAwaitEvents (2) request waiting for hardware HID interrupts.
    private var _waitPending[]uint32 = [4]uint32{}

    /// Parked RPC request correlation identifier per client slot.
    private var _waitReqId[]uint64 = [4]uint64{}

    /// Minimum keyboard press count required to complete a parked HidOpAwaitInput request.
    private var _waitMinKeys[]uint64 = [4]uint64{}

    /// Minimum mouse left-button press count required to complete a parked HidOpAwaitInput request.
    private var _waitMinButtons[]uint64 = [4]uint64{}

    /// Active flag per BLK.USB client session slot.
    private var _blkActive[]uint32 = [4]uint32{}

    /// Client channel endpoint handles per BLK.USB slot.
    private var _blkEp[]uint64 = [4]uint64{}

    /// Client 4 KB session ring VMO grants per BLK.USB slot.
    private var _blkRingVmo[]uint64 = [4]uint64{}

    /// Admin inspection authorization flag per BLK.USB slot.
    private var _blkIsAdmin[]uint8 = [4]uint8{}

    /// Client slot holding exclusive blocking HidOpAwaitEvents ownership (such as UI.COMP), or -1 when shared.
    private var _exclusiveEventSlot int32 = -1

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
        let readOnlyCompat = SipAbi.ReadU64(CtrlRingVaddr + 0x20UL) == 2UL
        let tscHz = SipAbi.ReadU64(CtrlRingVaddr + 0x28UL)
        let rawCtrlCount = SipAbi.ReadU64(CtrlRingVaddr + 0x30UL)
        let reqCtrlCount int32 = if rawCtrlCount == 0UL || rawCtrlCount > uint64(MaxControllers) {
            1
        } else {
            int32(rawCtrlCount)
        }

        var devCaps[]uint64 = [4]uint64{}
        var barSizes[]uint64 = [4]uint64{}
        var recvOk = true
        var dIdx int32 = 0
        while dIdx < reqCtrlCount {
            var cap uint64 = 0UL
            if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out cap) {
                recvOk = false
                break
            }
            devCaps[dIdx] = cap
            let sz = SipAbi.ReadU64(CtrlRingVaddr + CtrlRingBarSizesOffset + (uint64(dIdx) * 8UL))
            barSizes[dIdx] = if sz >= 0x2000UL {
                sz
            } else {
                0x10000UL
            }
            dIdx = dIdx + 1
        }
        if !recvOk {
            var k int32 = 0
            while k < dIdx {
                if devCaps[k] != 0UL {
                    let _ = SipAbi.CapRevoke(devCaps[k], 0UL)
                }
                k = k + 1
            }
            SignalFailureAndCleanup(ctrlEp, ctrlRingVmo, 0UL, 0xDEAD6100UL)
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
            var k int32 = 0
            while k < reqCtrlCount {
                if devCaps[k] != 0UL {
                    let _ = SipAbi.CapRevoke(devCaps[k], 0UL)
                }
                k = k + 1
            }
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
            _blkActive[i] = 0U
            _blkEp[i] = 0UL
            _blkRingVmo[i] = 0UL
            i = i + 1
        }

        HidInputState.Reset()
        _exclusiveEventSlot = -1
        UsbMassStorage.ResetState()
        UsbMassStorage.ReadOnlyLockout = readOnlyCompat
        UsbEthernetAdapter.ResetState()
        _ctrlCount = 0
        var lastErr uint64 = 0UL
        var cIdx int32 = 0
        while cIdx < reqCtrlCount {
            let slotIdx = _ctrlCount
            let ctrl = XhciController(slotIdx)
            _ctrls[slotIdx] = ctrl
            _ctrlCount = slotIdx + 1
            if !ctrl.Initialize(devCaps[cIdx], tscHz, barSizes[cIdx]) {
                if ctrl.LastInitError != 0UL {
                    lastErr = ctrl.LastInitError
                }
                ctrl.Shutdown()
                _ctrlCount = slotIdx
            }
            cIdx = cIdx + 1
        }
        if _ctrlCount == 0 {
            let err = if lastErr != 0UL {
                lastErr
            } else {
                0xDEAD6102UL
            }
            SignalFailureAndCleanup(ctrlEp, ctrlRingVmo, waitVmo, err)
            return
        }

        let settleSliceTicks = if tscHz >= 1000UL {
            (tscHz / 1000UL) * 25UL
        } else {
            50000000UL
        }
        var settleSlice int32 = 0
        while !UsbMassStorage.IsReady && settleSlice < 64 {
            if settleSlice >= 32 {
                var anyTraining = false
                var tCtrl int32 = 0
                while tCtrl < _ctrlCount {
                    if _ctrls[tCtrl].HasPortInLinkTraining() {
                        anyTraining = true
                        break
                    }
                    tCtrl = tCtrl + 1
                }
                if !anyTraining {
                    break
                }
            }
            var settleWaitCount uint64 = 0UL
            var sCtrl int32 = 0
            while sCtrl < _ctrlCount {
                let shc = _ctrls[sCtrl]
                if shc.IsActive && shc.IrqHandle != 0UL {
                    SipAbi.WriteU64(WaitArrayVaddr + (settleWaitCount * 8UL), shc.IrqHandle)
                    settleWaitCount = settleWaitCount + 1UL
                }
                sCtrl = sCtrl + 1
            }
            if settleWaitCount > 0UL {
                SipAbi.MemoryFence()
                var settleSigIdx uint64 = 0UL
                let _ = SipAbi.WaitSetWait(
                    waitVmo,
                    0UL,
                    settleWaitCount,
                    SipAbi.WaitAny,
                    settleSliceTicks,
                    out settleSigIdx
                )
            }
            sCtrl = 0
            while sCtrl < _ctrlCount {
                let shc = _ctrls[sCtrl]
                if shc.IsActive {
                    let _ = shc.PollController()
                }
                if UsbMassStorage.IsReady {
                    break
                }
                sCtrl = sCtrl + 1
            }
            settleSlice = settleSlice + 1
        }

        SipAbi.WriteU64(CtrlRingVaddr + 0x20UL, 1UL)
        SipAbi.WriteU64(
            CtrlRingVaddr + 0x38UL,
            if UsbMassStorage.IsReady && !readOnlyCompat {
                1UL
            } else {
                0UL
            }
        )
        SipAbi.WriteU64(CtrlRingVaddr + 0x40UL, uint64(UsbEthernetAdapter.NicKind))
        SipAbi.WriteU64(CtrlRingVaddr + 0x48UL, UsbEthernetAdapter.Mac48)
        SipAbi.WriteU64(CtrlRingVaddr + 0x50UL, UsbEthernetAdapter.VendorDeviceId)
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

            var hIdx int32 = 0
            while hIdx < _ctrlCount {
                let hc = _ctrls[hIdx]
                if hc.IsActive && SipAbi.FastChannelPoll(hc.IrqHandle) == 0L {
                    let _ = hc.ProcessInterruptEvents()
                    CompleteSatisfiedWaiters()
                    didWork = true
                }
                hIdx = hIdx + 1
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
                } else if op == SipServiceProtocol.CtrlOpAcceptBlockClient {
                    let isAdmin = (fl & SipServiceProtocol.CtrlFlagAdminProvision) != 0U
                    let st = AcceptBlockClientSession(ctrlEp, isAdmin)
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
                } else if op == SipServiceProtocol.CtrlOpAcceptNetClient {
                    let st = UsbEthernetAdapter.AcceptBridgeSession(ctrlEp)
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
                if _blkActive[c] != 0U {
                    if SipAbi.FastChannelPoll(_blkEp[c]) == -10L {
                        CloseBlockClientSlot(c)
                        didWork = true
                    } else if ProcessBlockClientRequests(c) {
                        didWork = true
                    }
                }
                c = c + 1
            }

            if UsbEthernetAdapter.BridgeEp != 0UL {
                if SipAbi.FastChannelPoll(UsbEthernetAdapter.BridgeEp) == -10L {
                    UsbEthernetAdapter.CloseBridge()
                    didWork = true
                } else if UsbEthernetAdapter.FlushPendingTx() {
                    didWork = true
                }
            }

            if didWork {
                continue
            }

            var waitCount uint64 = 0UL
            SipAbi.WriteU64(WaitArrayVaddr + (waitCount * 8UL), ctrlEp)
            waitCount = waitCount + 1UL
            let firstIrqWaitIdx = waitCount
            hIdx = 0
            while hIdx < _ctrlCount {
                let hc = _ctrls[hIdx]
                if hc.IsActive && hc.IrqHandle != 0UL {
                    SipAbi.WriteU64(WaitArrayVaddr + (waitCount * 8UL), hc.IrqHandle)
                    waitCount = waitCount + 1UL
                }
                hIdx = hIdx + 1
            }
            let irqWaitEnd = waitCount
            c = 0
            while c < MaxClients {
                if _clientActive[c] != 0U {
                    SipAbi.WriteU64(WaitArrayVaddr + (waitCount * 8UL), _clientEp[c])
                    waitCount = waitCount + 1UL
                }
                if _blkActive[c] != 0U {
                    SipAbi.WriteU64(WaitArrayVaddr + (waitCount * 8UL), _blkEp[c])
                    waitCount = waitCount + 1UL
                }
                c = c + 1
            }
            if UsbEthernetAdapter.BridgeEp != 0UL {
                SipAbi.WriteU64(WaitArrayVaddr + (waitCount * 8UL), UsbEthernetAdapter.BridgeEp)
                waitCount = waitCount + 1UL
            }
            SipAbi.MemoryFence()

            let pollTicks = if tscHz >= 125000UL {
                tscHz / 125UL
            } else {
                16000000UL
            }
            var hasInteractiveWaiter = false
            c = 0
            while c < MaxClients {
                if _clientActive[c] != 0U && _waitPending[c] == 2U {
                    hasInteractiveWaiter = true
                    break
                }
                c = c + 1
            }
            let waitDeadline = if hasInteractiveWaiter {
                pollTicks
            } else {
                SipAbi.NoDeadline
            }
            var sigIdx uint64 = 0UL
            let wSt = SipAbi.WaitSetWait(waitVmo, 0UL, waitCount, SipAbi.WaitAny, waitDeadline, out sigIdx)
            if wSt == 0L && sigIdx >= firstIrqWaitIdx && sigIdx < irqWaitEnd {
                let targetCtrl = int32(sigIdx - firstIrqWaitIdx)
                if targetCtrl >= 0 && targetCtrl < _ctrlCount {
                    let _ = _ctrls[targetCtrl].ProcessInterruptEvents()
                    CompleteSatisfiedWaiters()
                }
            } else if wSt == -9L {
                hIdx = 0
                while hIdx < _ctrlCount {
                    let hc = _ctrls[hIdx]
                    if hc.IsActive {
                        let _ = hc.PollController()
                    }
                    hIdx = hIdx + 1
                }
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
                    if _blkActive[c] != 0U && SipAbi.FastChannelPoll(_blkEp[c]) == -10L {
                        CloseBlockClientSlot(c)
                    }
                    c = c + 1
                }
                if UsbEthernetAdapter.BridgeEp != 0UL && SipAbi.FastChannelPoll(UsbEthernetAdapter.BridgeEp) == -10L {
                    UsbEthernetAdapter.CloseBridge()
                }
            } else if wSt != 0L {
                break
            }
        }

        CloseAllClients()
        UsbEthernetAdapter.Shutdown()
        UsbMassStorage.Shutdown()
        var sIdx int32 = 0
        while sIdx < _ctrlCount {
            _ctrls[sIdx].Shutdown()
            sIdx = sIdx + 1
        }
        _ctrlCount = 0
        let _ = SipAbi.VmoUnmap(0UL, waitVmo, WaitArrayVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(waitVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, ctrlRingVmo, CtrlRingVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
    }

    /// Submits a synchronous Bulk-OUT or Bulk-IN transfer on the specified active xHCI controller.
    /// @param ctrlIndex Zero-based index of the owning xHCI controller.
    /// @param slotId xHCI device Slot ID.
    /// @param dci Device Context Index (Bulk-OUT or Bulk-IN).
    /// @param isIn True for Bulk-IN, false for Bulk-OUT.
    /// @param bufIova IOMMU-mapped DMA IOVA of the transfer buffer.
    /// @param byteLen Transfer byte length.
    /// @returns True when the bulk transfer completed cleanly.
    public func SubmitBulkOnController(
        ctrlIndex int32,
        slotId uint32,
        dci uint32,
        isIn bool,
        bufIova uint64,
        byteLen uint32
    ) bool {
        if ctrlIndex < 0 || ctrlIndex >= _ctrlCount {
            return false
        }
        return _ctrls[ctrlIndex].SubmitBulkTransfer(slotId, dci, isIn, bufIova, byteLen)
    }

    /// Waits <paramref name="ms"/> milliseconds using tickless WaitSetWait on the specified active xHCI controller.
    /// @param ctrlIndex Zero-based index of the owning xHCI controller.
    /// @param ms Duration in milliseconds.
    public func WaitOnControllerMs(ctrlIndex int32, ms uint64) void {
        if ctrlIndex < 0 || ctrlIndex >= _ctrlCount {
            return
        }
        _ctrls[ctrlIndex].SleepMs(ms)
    }

    /// Submits a synchronous USB Ethernet Bulk-OUT frame transfer on the specified active xHCI controller.
    /// @param ctrlIndex Zero-based index of the owning xHCI controller.
    /// @param slotId xHCI device Slot ID.
    /// @param dci Bulk-OUT Device Context Index.
    /// @param bufIova IOMMU-mapped DMA IOVA of the TX frame buffer.
    /// @param byteLen Transfer byte length.
    /// @param maxPkt Bulk-OUT endpoint maximum packet size in bytes.
    /// @returns True when the Bulk-OUT transfer completed cleanly.
    public func SubmitNetTxOnController(
        ctrlIndex int32,
        slotId uint32,
        dci uint32,
        bufIova uint64,
        byteLen uint32,
        maxPkt uint32
    ) bool {
        if ctrlIndex < 0 || ctrlIndex >= _ctrlCount {
            return false
        }
        return _ctrls[ctrlIndex].SubmitNetTxTransfer(slotId, dci, bufIova, byteLen, maxPkt)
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
                let r0 = uint64(HidInputState.EnumeratedMask) |
                (uint64(HidInputState.KbdSlot) << 8) |
                (uint64(HidInputState.MouseSlot) << 16) |
                (uint64(_ctrlCount) << 24)
                let r1 = uint64(HidInputState.CursorX) | (uint64(HidInputState.CursorY) << 32)
                let r2 = HidInputState.TotalKeys | (HidInputState.TotalPointerMoves << 32)
                let r3 = HidInputState.TotalButtonDowns | (HidInputState.IrqCount << 32)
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
                if HidInputState.TotalKeys >= a0 && HidInputState.TotalButtonDowns >= a1 {
                    SendAwaitResponse(slot, reqId)
                } else {
                    _waitPending[slot] = 1U
                    _waitReqId[slot] = reqId
                    _waitMinKeys[slot] = a0
                    _waitMinButtons[slot] = a1
                }
            } else if op == InputNetworkProtocol.HidOpSetBounds {
                HidInputState.SetCursorBounds(uint32(a0 & 0xFFFFFFFFUL), uint32(a1 & 0xFFFFFFFFUL))
                let _ = SipServiceProtocol.PushResponseAndSignal(
                    ep,
                    ring,
                    SipServiceProtocol.RpcOk,
                    reqId,
                    uint64(HidInputState.CursorX) | (uint64(HidInputState.CursorY) << 32),
                    0UL,
                    0UL,
                    0UL
                )
            } else if op == InputNetworkProtocol.HidOpAwaitEvents {
                if a0 != 0UL {
                    _exclusiveEventSlot = slot
                    if HidInputState.PendingKeyEventCount() > 0U || HidInputState.PointerDirty != 0U {
                        SendEventsResponse(slot, reqId)
                    } else {
                        _waitPending[slot] = 2U
                        _waitReqId[slot] = reqId
                    }
                } else if _exclusiveEventSlot >= 0 &&
                    _exclusiveEventSlot != slot &&
                    _clientActive[_exclusiveEventSlot] != 0U {
                    let r1 = uint64(HidInputState.CursorX) | (uint64(HidInputState.CursorY) << 32)
                    let r2 = uint64(HidInputState.CurrentButtons)
                    let r3 = uint64(HidInputState.EnumeratedMask) | (HidInputState.TotalKeys << 32)
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        ep,
                        ring,
                        SipServiceProtocol.RpcOk,
                        reqId,
                        0UL,
                        r1,
                        r2,
                        r3
                    )
                } else {
                    SendEventsResponse(slot, reqId)
                }
            } else if op == InputNetworkProtocol.HidOpInjectEvent {
                if HidInputState.InjectExternalEvent(fl, a0, a1, a2, a3) {
                    CompleteSatisfiedWaiters()
                }
                let _ = SipServiceProtocol.PushResponseAndSignal(
                    ep,
                    ring,
                    SipServiceProtocol.RpcOk,
                    reqId,
                    HidInputState.TotalKeys,
                    uint64(HidInputState.CursorX) | (uint64(HidInputState.CursorY) << 32),
                    0UL,
                    0UL
                )
            } else if op == InputNetworkProtocol.HidOpSetKeymap {
                var stKm = SipServiceProtocol.RpcOk
                if (fl & 1U) != 0U {
                    let kmId = uint32(a0 & 0xFFFFFFFFUL)
                    if kmId < KeyboardLayouts.LayoutCount {
                        HidInputState.ActiveKeymap = kmId
                    } else {
                        stKm = SipServiceProtocol.RpcErrInvalid
                    }
                }
                let _ = SipServiceProtocol.PushResponseAndSignal(
                    ep,
                    ring,
                    stKm,
                    reqId,
                    uint64(HidInputState.ActiveKeymap),
                    uint64(KeyboardLayouts.LayoutCount),
                    0UL,
                    0UL
                )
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

    /// Completes any parked HidOpAwaitInput or HidOpAwaitEvents requests whose thresholds or events are now satisfied.
    private func CompleteSatisfiedWaiters() void {
        var c int32 = 0
        while c < MaxClients {
            if _clientActive[c] != 0U && _waitPending[c] == 1U {
                if HidInputState.TotalKeys >= _waitMinKeys[c] && HidInputState.TotalButtonDowns >= _waitMinButtons[c] {
                    _waitPending[c] = 0U
                    SendAwaitResponse(c, _waitReqId[c])
                }
            } else if _clientActive[c] != 0U && _waitPending[c] == 2U {
                if (_exclusiveEventSlot < 0 || _exclusiveEventSlot == c) &&
                    (HidInputState.PendingKeyEventCount() > 0U || HidInputState.PointerDirty != 0U) {
                    _waitPending[c] = 0U
                    SendEventsResponse(c, _waitReqId[c])
                }
            }
            c = c + 1
        }
    }

    /// Pops up to two keyboard events plus latest cursor and button state and sends a HidOpAwaitEvents response.
    /// @param slot Zero-based HID.IN client session slot index.
    /// @param reqId Correlation identifier of the HidOpAwaitEvents request.
    private func SendEventsResponse(slot int32, reqId uint64) void {
        let ep = _clientEp[slot]
        let ring = ClientRingBase + (uint64(slot) * 4096UL)
        let ev0 = uint64(HidInputState.PopKeyEvent())
        let ev1 = uint64(HidInputState.PopKeyEvent())
        let rem = uint64(HidInputState.PendingKeyEventCount()) & 0xFFUL
        var wx int32 = 0
        var wy int32 = 0
        HidInputState.ConsumeWheelDeltas(out wx, out wy)
        HidInputState.PointerDirty = 0U
        let r0 = ev0 | (ev1 << 32)
        let r1 = uint64(HidInputState.CursorX) | (uint64(HidInputState.CursorY) << 32)
        let r2 = uint64(HidInputState.CurrentButtons) |
        (rem << 32) |
        InputNetworkProtocol.PackHidWheelBits(wx, wy)
        let r3 = uint64(HidInputState.EnumeratedMask) | (HidInputState.TotalKeys << 32)
        let _ = SipServiceProtocol.PushResponseAndSignal(ep, ring, SipServiceProtocol.RpcOk, reqId, r0, r1, r2, r3)
    }

    /// Accepts a linearly transferred BLK.USB client session endpoint and 4 KB ring VMO grant from Supervisor.
    /// @param ctrlEp Supervisor control channel endpoint.
    /// @param isAdmin True when Supervisor authorized read-only admin disk layout inspection on this session.
    /// @returns RpcOk on success, or an explicit error code.
    private func AcceptBlockClientSession(ctrlEp uint64, isAdmin bool) int32 {
        var cliEp uint64 = 0UL
        var ringVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out cliEp) {
            return SipServiceProtocol.RpcErrInvalid
        }
        if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ringVmo) {
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            return SipServiceProtocol.RpcErrInvalid
        }
        if !UsbMassStorage.IsReady {
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrNotFound
        }
        var slot int32 = -1
        var i int32 = 0
        while i < MaxClients {
            if _blkActive[i] == 0U {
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
        let ringAddr = BlockRingBase + (uint64(slot) * 4096UL)
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, ringVmo, ringAddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        _blkActive[slot] = 1U
        _blkEp[slot] = cliEp
        _blkRingVmo[slot] = ringVmo
        _blkIsAdmin[slot] = if isAdmin {
            1U
        } else {
            0U
        }
        return SipServiceProtocol.RpcOk
    }

    /// Processes all queued BLK.USB RPC requests for block client <paramref name="slot"/>.
    /// @param slot Zero-based BLK.USB client session slot index.
    /// @returns True when at least one request was popped.
    private func ProcessBlockClientRequests(slot int32) bool {
        let ep = _blkEp[slot]
        let ring = BlockRingBase + (uint64(slot) * 4096UL)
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
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let st = UsbMassStorage.HandleBlockRequest(
                slot,
                _blkIsAdmin[slot] != 0U,
                ep,
                op,
                a0,
                a1,
                a2,
                a3,
                out r0,
                out r1,
                out r2,
                out r3
            )
            let _ = SipServiceProtocol.PushResponseAndSignal(ep, ring, st, reqId, r0, r1, r2, r3)
        }
        return handled
    }

    /// Closes one BLK.USB client session slot and unmaps its session ring VMO grant.
    /// @param slot Zero-based BLK.USB client session slot index.
    private func CloseBlockClientSlot(slot int32) void {
        UsbMassStorage.CloseClientSession(slot)
        if _blkEp[slot] != 0UL {
            let _ = SipAbi.CapRevoke(_blkEp[slot], 0UL)
            _blkEp[slot] = 0UL
        }
        if _blkRingVmo[slot] != 0UL {
            let ringAddr = BlockRingBase + (uint64(slot) * 4096UL)
            let _ = SipAbi.VmoUnmap(0UL, _blkRingVmo[slot], ringAddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_blkRingVmo[slot], 1UL)
            _blkRingVmo[slot] = 0UL
        }
        _blkActive[slot] = 0U
        _blkIsAdmin[slot] = 0U
    }

    /// Pushes the packed ASCII keystrokes, cursor coordinates, and event counters for a completed HidOpAwaitInput request.
    /// @param slot Zero-based client session slot index.
    /// @param reqId Correlation identifier of the HidOpAwaitInput request.
    private func SendAwaitResponse(slot int32, reqId uint64) void {
        let ep = _clientEp[slot]
        let ring = ClientRingBase + (uint64(slot) * 4096UL)
        let r0 = HidInputState.PackedAscii
        let r1 = uint64(HidInputState.CursorX) | (uint64(HidInputState.CursorY) << 32)
        let r2 = HidInputState.TotalKeys | (HidInputState.TotalPointerMoves << 32)
        let r3 = HidInputState.TotalButtonDowns | (HidInputState.IrqCount << 32)
        let _ = SipServiceProtocol.PushResponseAndSignal(ep, ring, SipServiceProtocol.RpcOk, reqId, r0, r1, r2, r3)
    }

    /// Closes all active client session slots.
    private func CloseAllClients() void {
        var i int32 = 0
        while i < MaxClients {
            if _clientActive[i] != 0U {
                CloseClientSlot(i)
            }
            if _blkActive[i] != 0U {
                CloseBlockClientSlot(i)
            }
            i = i + 1
        }
    }

    /// Closes one client session slot and unmaps its session ring VMO grant.
    /// @param slot Zero-based client session slot index.
    private func CloseClientSlot(slot int32) void {
        if _exclusiveEventSlot == slot {
            _exclusiveEventSlot = -1
        }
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
