package Basalt.Pkg.SurfaceSam

import Basalt.Sdk.Abi
import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Optional Ring-3 G# NativeAOT `.bpkg` driver service (`SVC.SAM`) bridging the Microsoft Surface System Aggregator Module (SSH v2 UART) attachable keyboard and touchpad into Basalt `HID.IN`.
public shared class SurfaceSamProgram {
    /// Virtual base address for the 4 KB Supervisor control session ring.
    private const CtrlRingBase uint64 = 0x0000008003000000UL

    /// Virtual base address for the 4 KB filtered SUP.DIR session ring.
    private const DirRingBase uint64 = 0x0000008003010000UL

    /// Virtual base address for the 4 KB scoped `/apps/<id>` FS.ROOT session ring.
    private const AppFsRingBase uint64 = 0x0000008003020000UL

    /// Virtual base address for the 4 KB WaitSetWait handle-array VMO.
    private const WaitArrayBase uint64 = 0x0000008003030000UL

    /// Virtual base address for temporary 4 KB file write scratch VMO mappings.
    private const ScratchVaddr uint64 = 0x0000008003040000UL

    /// Virtual base address for the 4 KB HID.IN client session ring.
    private const HidRingBase uint64 = 0x0000008003050000UL

    /// Virtual base address for up to 4 concurrent client session rings (4 KB stride).
    private const ClientRingsBase uint64 = 0x0000008003100000UL

    /// Maximum concurrent `SVC.SAM` diagnostic or test client sessions.
    private const MaxClients int32 = 4

    /// `SVC.SAM` RPC opcode querying UART hardware readiness, KIP state, and SSH/HID counters.
    public const SamOpQueryStatus uint32 = 1U

    /// `SVC.SAM` RPC opcode injecting simulated SSH v2 RX wire bytes and returning captured TX bytes.
    public const SamOpInjectSimRx uint32 = 2U

    /// `SVC.SAM` RPC opcode loading a raw HID Report Descriptor for a specific instance ID.
    public const SamOpLoadSimReportDesc uint32 = 3U

    /// Active client endpoint handles.
    private var _clientEp[]uint64 = [4]uint64{}

    /// Active client ring VMO handles.
    private var _clientRingVmo[]uint64 = [4]uint64{}

    /// Filtered SUP.DIR channel endpoint handle received from Supervisor.
    private var _dirEp uint64 = 0UL

    /// Scoped `/apps/<id>` FS.ROOT channel endpoint handle, or 0.
    private var _appFsEp uint64 = 0UL

    /// Resolved inode of `/apps/<id>/data` inside the scoped session.
    private var _dataDirIno uint32 = 0U

    /// Connected HID.IN client endpoint handle, or 0.
    private var _hidEp uint64 = 0UL

    /// Backing 4 KB ring VMO handle for the connected HID.IN session, or 0.
    private var _hidRingVmo uint64 = 0UL

    /// Granted capability bitmask reported by Supervisor at `CtrlRingBase + 0x10UL`.
    private var _grantedCaps uint64 = 0UL

    /// Calibrated platform hardware timer frequency reported at `CtrlRingBase + 0x28UL`.
    private var _tscHz uint64 = 2000000000UL

    /// Monotonic client RPC request ID counter for outbound SUP.DIR and FS calls.
    private var _reqId uint64 = 1UL

    /// Reusable 256-byte buffer for client RPC simulated RX and descriptor transfers.
    private var _simIoBuf[]uint8 = [256]uint8{}

    /// Reusable 128-byte scratch buffer for startup CRC and SSH self-tests.
    private var _selfTestBuf[]uint8 = [128]uint8{}

    /// Reusable 64-byte scratch buffer for startup HID Report Descriptor self-test.
    private var _selfTestDesc[]uint8 = [64]uint8{}

    /// Reusable 512-byte zero-allocation buffer for formatting `data/status.txt` diagnostics.
    private var _statusBuf[]uint8 = [512]uint8{}

    /// Reusable 24-byte scratch buffer for unsigned decimal formatting inside <see cref="AppendDec64"/>.
    private var _decDigits[]uint8 = [24]uint8{}

    /// Primary SIP entry point invoked by SipStart with the Supervisor bootstrap control channel in slot 0.
    /// @param ctrlEp Packed Supervisor control channel endpoint handle.
    /// @param reserved Unused secondary entry argument.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(ctrlEp uint64, reserved uint64) void {
        let _ = reserved
        var ctrlRingVmo uint64 = 0UL
        var dirRingVmo uint64 = 0UL
        var appFsRingVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ctrlRingVmo) || !SipServiceProtocol.RecvHandleBlocking(
            ctrlEp,
            out _dirEp
        ) ||
            !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out dirRingVmo) {
            return
        }

        var mapped uint64 = 0UL
        var waitVmo uint64 = 0UL
        if SipAbi.VmoMap(0UL, ctrlRingVmo, CtrlRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoMap(0UL, dirRingVmo, DirRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoCreate(4096UL, out waitVmo) != 0L || SipAbi.VmoMap(
            0UL,
            waitVmo,
            WaitArrayBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            CleanupAndExit(ctrlRingVmo, dirRingVmo, appFsRingVmo, waitVmo)
            return
        }

        _grantedCaps = SipAbi.ReadU64(CtrlRingBase + 0x10UL)
        let rawTsc = SipAbi.ReadU64(CtrlRingBase + 0x28UL)
        _tscHz = if rawTsc >= 1000000UL {
            rawTsc
        } else {
            2000000000UL
        }

        if (_grantedCaps & uint64(PackageCapability.StorageApp)) != 0UL {
            if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out _appFsEp) || !SipServiceProtocol.RecvHandleBlocking(
                ctrlEp,
                out appFsRingVmo
            ) ||
                SipAbi.VmoMap(0UL, appFsRingVmo, AppFsRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
                CleanupAndExit(ctrlRingVmo, dirRingVmo, appFsRingVmo, waitVmo)
                return
            }
            _dataDirIno = ResolveDataDirInode()
        }

        LpssDesignWareUart.ResetState()
        SshProtocol.Reset()
        SurfaceHidTranslator.Reset()

        if (_grantedCaps & uint64(PackageCapability.UsbHid)) != 0UL {
            ConnectHidInService()
        }

        let selfTestOk = RunStartupSelfTest()

        SshProtocol.Reset()
        SurfaceHidTranslator.Reset()
        SurfaceHidTranslator.BindHidSink(_hidEp, HidRingBase)

        if (_grantedCaps & uint64(PackageCapability.PciComms)) != 0UL {
            let _ = LpssDesignWareUart.TryAcquireAndInitialize(_dirEp, DirRingBase, ref _reqId, _tscHz)
        }

        SipServiceProtocol.InitSessionRing(CtrlRingBase, 1U)
        SipAbi.WriteU64(CtrlRingBase + 0x20UL, 1UL)
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(ctrlEp)

        if LpssDesignWareUart.HardwareActive {
            SurfaceHidTranslator.InitializeHardwareSession(_tscHz)
        }

        if selfTestOk && _appFsEp != 0UL && _dataDirIno != 0U {
            PersistStatusMarker()
        }

        var lastPersistedKip = SurfaceHidTranslator.KipConnected
        var lastPersistedRegMask = SurfaceHidTranslator.RegEnabledMask
        var persistedFirstKey = SurfaceHidTranslator.InjectedKeys > 0UL

        var running = true
        while running {
            var didWork = false
            if LpssDesignWareUart.HardwareActive {
                if SshProtocol.PollAndProcess(_tscHz) {
                    didWork = true
                }
                SurfaceHidTranslator.TickPendingHotplug(_tscHz)
                if selfTestOk && _appFsEp != 0UL && _dataDirIno != 0U {
                    let kipChanged = SurfaceHidTranslator.KipConnected != lastPersistedKip
                    let regChanged = SurfaceHidTranslator.RegEnabledMask != lastPersistedRegMask
                    let firstKeyNow = !persistedFirstKey && SurfaceHidTranslator.InjectedKeys > 0UL
                    if kipChanged || regChanged || firstKeyNow {
                        lastPersistedKip = SurfaceHidTranslator.KipConnected
                        lastPersistedRegMask = SurfaceHidTranslator.RegEnabledMask
                        if firstKeyNow {
                            persistedFirstKey = true
                        }
                        PersistStatusMarker()
                    }
                }
            }

            if DrainSupervisorControl(ctrlEp, ref running) {
                didWork = true
            }
            if !running {
                break
            }

            var c int32 = 0
            while c < MaxClients {
                if _clientEp[c] != 0UL {
                    if DrainClient(c) {
                        didWork = true
                    }
                    if _clientEp[c] != 0UL && SipAbi.FastChannelPoll(_clientEp[c]) == -10L {
                        CloseClientSlot(c)
                        didWork = true
                    }
                }
                c = c + 1
            }

            if !didWork {
                var wCount uint64 = 0UL
                SipAbi.WriteU64(WaitArrayBase + (wCount * 8UL), ctrlEp)
                wCount = wCount + 1UL
                c = 0
                while c < MaxClients {
                    if _clientEp[c] != 0UL {
                        SipAbi.WriteU64(WaitArrayBase + (wCount * 8UL), _clientEp[c])
                        wCount = wCount + 1UL
                    }
                    c = c + 1
                }
                SipAbi.MemoryFence()

                let deadline = ComputeWaitDeadline()
                var waitIdx uint64 = 0UL
                let wSt = SipAbi.WaitSetWait(waitVmo, 0UL, wCount, SipAbi.WaitAny, deadline, out waitIdx)
                if wSt == -10L {
                    if SipAbi.FastChannelPoll(ctrlEp) == -10L {
                        break
                    }
                    c = 0
                    while c < MaxClients {
                        if _clientEp[c] != 0UL && SipAbi.FastChannelPoll(_clientEp[c]) == -10L {
                            CloseClientSlot(c)
                        }
                        c = c + 1
                    }
                } else if wSt != 0L && wSt != -9L {
                    break
                }
            }
        }

        CleanupAndExit(ctrlRingVmo, dirRingVmo, appFsRingVmo, waitVmo)
    }

    /// Computes an adaptive tickless WaitSetWait deadline when physical LPSS hardware is active, or NoDeadline in passive QEMU mode.
    /// @returns Relative TSC tick timeout, or <see cref="SipAbi.NoDeadline"/>.
    private func ComputeWaitDeadline() uint64 {
        if !LpssDesignWareUart.HardwareActive {
            return SipAbi.NoDeadline
        }
        let now = SipAbi.ReadTsc()
        let idleTicks = if now >= SshProtocol.LastRxActivityTsc {
            now - SshProtocol.LastRxActivityTsc
        } else {
            0UL
        }
        let activeWindow = _tscHz / 4UL
        let shortIdleWindow = _tscHz * 5UL
        if idleTicks < activeWindow {
            return (_tscHz * 3UL) / 2000UL
        }
        if idleTicks < shortIdleWindow {
            return (_tscHz * 6UL) / 1000UL
        }
        return (_tscHz * 20UL) / 1000UL
    }

    /// Runs an isolated in-memory self-test verifying CRC-16/CCITT-FALSE, SSH ACK/NAK framing, and HID Report Descriptor parsing without injecting into live HID.IN.
    /// @returns True when every protocol self-check passes.
    private func RunStartupSelfTest() bool {
        _selfTestBuf[0] = 49U
        _selfTestBuf[1] = 50U
        _selfTestBuf[2] = 51U
        _selfTestBuf[3] = 52U
        _selfTestBuf[4] = 53U
        _selfTestBuf[5] = 54U
        _selfTestBuf[6] = 55U
        _selfTestBuf[7] = 56U
        _selfTestBuf[8] = 57U
        if SshProtocol.ComputeCrc16(_selfTestBuf, 0, 9) != 0x29B1U {
            return false
        }
        if SshProtocol.ComputeCrc16(_selfTestBuf, 0, 0) != 0xFFFFU {
            return false
        }

        SurfaceHidTranslator.BindHidSink(0UL, 0UL)
        LpssDesignWareUart.SetForceSimMode(true)
        LpssDesignWareUart.ClearSimulatedRx()
        SshProtocol.Reset()

        _selfTestDesc[0] = 0x05U
        _selfTestDesc[1] = 0x01U
        _selfTestDesc[2] = 0x09U
        _selfTestDesc[3] = 0x06U
        _selfTestDesc[4] = 0xA1U
        _selfTestDesc[5] = 0x01U
        _selfTestDesc[6] = 0x85U
        _selfTestDesc[7] = 0x01U
        _selfTestDesc[8] = 0x05U
        _selfTestDesc[9] = 0x07U
        _selfTestDesc[10] = 0x19U
        _selfTestDesc[11] = 0xE0U
        _selfTestDesc[12] = 0x29U
        _selfTestDesc[13] = 0xE7U
        _selfTestDesc[14] = 0x75U
        _selfTestDesc[15] = 0x01U
        _selfTestDesc[16] = 0x95U
        _selfTestDesc[17] = 0x08U
        _selfTestDesc[18] = 0x81U
        _selfTestDesc[19] = 0x02U
        _selfTestDesc[20] = 0x75U
        _selfTestDesc[21] = 0x08U
        _selfTestDesc[22] = 0x95U
        _selfTestDesc[23] = 0x01U
        _selfTestDesc[24] = 0x81U
        _selfTestDesc[25] = 0x01U
        _selfTestDesc[26] = 0x19U
        _selfTestDesc[27] = 0x00U
        _selfTestDesc[28] = 0x29U
        _selfTestDesc[29] = 0x65U
        _selfTestDesc[30] = 0x75U
        _selfTestDesc[31] = 0x08U
        _selfTestDesc[32] = 0x95U
        _selfTestDesc[33] = 0x06U
        _selfTestDesc[34] = 0x81U
        _selfTestDesc[35] = 0x00U
        _selfTestDesc[36] = 0xC0U

        var ok = SurfaceHidTranslator.ParseReportDescriptorForInstance(1U, _selfTestDesc, 37)

        _simIoBuf[0] = 0x01U
        _simIoBuf[1] = 0x00U
        _simIoBuf[2] = 0x00U
        _simIoBuf[3] = 0x04U
        _simIoBuf[4] = 0x00U
        _simIoBuf[5] = 0x00U
        _simIoBuf[6] = 0x00U
        _simIoBuf[7] = 0x00U
        _simIoBuf[8] = 0x00U
        let fLen = SshProtocol.EncodeCommandFrame(
            true,
            0x11U,
            0x15U,
            0x00U,
            0x02U,
            0x01U,
            0x0015U,
            0x00U,
            _simIoBuf,
            0,
            9,
            _selfTestBuf
        )
        if fLen != 27 {
            ok = false
        }

        LpssDesignWareUart.ArmTxCapture(true)
        let _ = LpssDesignWareUart.PushSimulatedRx(_selfTestBuf, 0, fLen)
        let _ = SshProtocol.PollAndProcess(_tscHz)
        if LpssDesignWareUart.GetCapturedTxLen() != 10 || LpssDesignWareUart.GetCapturedTxByte(
            2
        ) != SshProtocol.FrameTypeAck ||
            LpssDesignWareUart.GetCapturedTxByte(5) != 0x11U || SurfaceHidTranslator.InjectedKeys != 1UL {
            ok = false
        }

        _selfTestBuf[18] = _selfTestBuf[18] ^ 0x01U
        LpssDesignWareUart.ArmTxCapture(true)
        let _ = LpssDesignWareUart.PushSimulatedRx(_selfTestBuf, 0, fLen)
        let _ = SshProtocol.PollAndProcess(_tscHz)
        if LpssDesignWareUart.GetCapturedTxLen() != 10 || LpssDesignWareUart.GetCapturedTxByte(
            2
        ) != SshProtocol.FrameTypeNak ||
            SshProtocol.RxCrcErrors != 1UL {
            ok = false
        }

        LpssDesignWareUart.ArmTxCapture(false)
        LpssDesignWareUart.ClearSimulatedRx()
        LpssDesignWareUart.SetForceSimMode(false)
        return ok
    }

    /// Connects to the Base OS `HID.IN` service via Supervisor's filtered SUP.DIR endpoint.
    private func ConnectHidInService() void {
        var ringVmo uint64 = 0UL
        var srvEp uint64 = 0UL
        var cliEp uint64 = 0UL
        var srvGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out ringVmo) != 0L || SipAbi.VmoMap(
            0UL,
            ringVmo,
            HidRingBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.ChannelCreate(ringVmo, 16UL, out srvEp, out cliEp) != 0L || SipAbi.VmoGrant(
            ringVmo,
            rwGrant,
            out srvGrant
        ) != 0L {
            if srvEp != 0UL {
                let _ = SipAbi.CapRevoke(srvEp, 0UL)
            }
            if cliEp != 0UL {
                let _ = SipAbi.CapRevoke(cliEp, 0UL)
            }
            if srvGrant != 0UL {
                let _ = SipAbi.CapRevoke(srvGrant, 1UL)
            }
            if ringVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, ringVmo, HidRingBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            }
            return
        }

        SipServiceProtocol.InitSessionRing(HidRingBase, 1U)
        if !SipServiceProtocol.SendHandleBlocking(_dirEp, srvEp) || !SipServiceProtocol.SendHandleBlocking(
            _dirEp,
            srvGrant
        ) {
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, HidRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _dirEp,
            DirRingBase,
            SipServiceProtocol.DirOpConnect,
            0U,
            NextReqId(),
            InputNetworkProtocol.ServiceTagHidIn,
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
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, HidRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return
        }
        _hidEp = cliEp
        _hidRingVmo = ringVmo
    }

    /// Drains pending Supervisor control requests (`CtrlOpAcceptClient` and `CtrlOpShutdown`).
    /// @param ctrlEp Supervisor control channel endpoint handle.
    /// @param running Set false when Supervisor requests graceful shutdown.
    /// @returns True when at least one control request was processed.
    private func DrainSupervisorControl(ctrlEp uint64, ref running bool) bool {
        var didWork = false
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
            CtrlRingBase,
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
                let st = AcceptClient(ctrlEp)
                let _ = SipServiceProtocol.PushResponseAndSignal(ctrlEp, CtrlRingBase, st, reqId, 0UL, 0UL, 0UL, 0UL)
            } else if op == SipServiceProtocol.CtrlOpShutdown {
                let _ = SipServiceProtocol.PushResponseAndSignal(
                    ctrlEp,
                    CtrlRingBase,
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
                    CtrlRingBase,
                    SipServiceProtocol.RpcErrInvalid,
                    reqId,
                    0UL,
                    0UL,
                    0UL,
                    0UL
                )
            }
        }
        return didWork
    }

    /// Accepts one brokered client session endpoint and 4 KB ring VMO grant from Supervisor.
    /// @param ctrlEp Supervisor control channel endpoint handle.
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    private func AcceptClient(ctrlEp uint64) int32 {
        var ep uint64 = 0UL
        var ringVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ep) || !SipServiceProtocol.RecvHandleBlocking(
            ctrlEp,
            out ringVmo
        ) {
            if ep != 0UL {
                let _ = SipAbi.CapRevoke(ep, 0UL)
            }
            if ringVmo != 0UL {
                let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            }
            return SipServiceProtocol.RpcErrInvalid
        }
        var slot int32 = -1
        var i int32 = 0
        while i < MaxClients {
            if _clientEp[i] == 0UL {
                slot = i
                break
            }
            i = i + 1
        }
        if slot < 0 {
            let _ = SipAbi.CapRevoke(ep, 0UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrNoSpace
        }
        let ringAddr = ClientRingVaddr(slot)
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, ringVmo, ringAddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(ep, 0UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        _clientEp[slot] = ep
        _clientRingVmo[slot] = ringVmo
        return SipServiceProtocol.RpcOk
    }

    /// Drains all pending `SVC.SAM` RPC requests on client <paramref name="slot"/>.
    /// @param slot Active client slot index (`0..3`).
    /// @returns True when at least one request was processed.
    private func DrainClient(slot int32) bool {
        let ep = _clientEp[slot]
        let ringAddr = ClientRingVaddr(slot)
        var processed = false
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
            ringAddr,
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
            processed = true
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            var st int32 = SipServiceProtocol.RpcOk

            if op == SamOpQueryStatus {
                var flags uint64 = 0UL
                if LpssDesignWareUart.HardwareActive {
                    flags = flags | 1UL
                }
                if SurfaceHidTranslator.KipConnected {
                    flags = flags | 2UL
                }
                if SurfaceHidTranslator.KeyboardReady {
                    flags = flags | 4UL
                }
                if SurfaceHidTranslator.TouchpadReady {
                    flags = flags | 8UL
                }
                if _hidEp != 0UL {
                    flags = flags | 16UL
                }
                r0 = flags | (uint64(LpssDesignWareUart.LeasedVidDid) << 32)
                r1 = (SshProtocol.RxFramesOk & 0xFFFFFFFFUL) | (SshProtocol.RxCrcErrors << 32)
                r2 = (SurfaceHidTranslator.InjectedKeys & 0xFFFFFFFFUL) | (SurfaceHidTranslator.InjectedMoves << 32)
                r3 = (SshProtocol.AcksSent & 0xFFFFFFFFUL) | (SurfaceHidTranslator.InjectedButtons << 32)
            } else if op == SamOpInjectSimRx {
                st = HandleInjectSimRx(ringAddr, a0, out r0, out r1, out r2, out r3)
            } else if op == SamOpLoadSimReportDesc {
                st = HandleLoadSimReportDesc(ringAddr, a0, a1)
            } else {
                st = SipServiceProtocol.RpcErrInvalid
            }

            let _ = SipServiceProtocol.PushResponseAndSignal(ep, ringAddr, st, reqId, r0, r1, r2, r3)
        }
        return processed
    }

    /// Processes simulated SSH v2 RX wire bytes from a client ring payload slot and copies captured outbound TX bytes back into the ring.
    /// @param ringAddr Mapped 4 KB client session ring base address.
    /// @param byteLen Number of simulated RX wire bytes (`1..256`).
    /// @param outR0 Receives captured outbound TX byte length.
    /// @param outR1 Receives cumulative valid SSH RX frame count.
    /// @param outR2 Receives cumulative injected keyboard event count.
    /// @param outR3 Receives cumulative injected pointer motion event count.
    /// @returns RpcOk on success, or RpcErrInvalid when length is out of range.
    private func HandleInjectSimRx(
        ringAddr uint64,
        byteLen uint64,
        out outR0 uint64,
        out outR1 uint64,
        out outR2 uint64,
        out outR3 uint64
    ) int32 {
        outR0 = 0UL
        outR1 = 0UL
        outR2 = 0UL
        outR3 = 0UL
        if byteLen == 0UL || byteLen > 256UL {
            return SipServiceProtocol.RpcErrInvalid
        }
        let len = int32(byteLen)
        var i int32 = 0
        while i < len {
            _simIoBuf[i] = SipAbi.ReadU8(ringAddr + SipServiceProtocol.RingPathOffset + uint64(i))
            i = i + 1
        }
        LpssDesignWareUart.SetForceSimMode(true)
        LpssDesignWareUart.ArmTxCapture(true)
        let _ = LpssDesignWareUart.PushSimulatedRx(_simIoBuf, 0, len)
        let _ = SshProtocol.PollAndProcess(_tscHz)
        let txLen = LpssDesignWareUart.GetCapturedTxLen()
        let copyLen = if txLen > 64 {
            64
        } else {
            txLen
        }
        var t int32 = 0
        while t < copyLen {
            SipAbi.WriteU8(
                ringAddr + SipServiceProtocol.RingPathOffset + uint64(t),
                LpssDesignWareUart.GetCapturedTxByte(t)
            )
            t = t + 1
        }
        SipAbi.MemoryFence()
        LpssDesignWareUart.ArmTxCapture(false)
        LpssDesignWareUart.SetForceSimMode(false)
        outR0 = uint64(copyLen)
        outR1 = SshProtocol.RxFramesOk
        outR2 = SurfaceHidTranslator.InjectedKeys
        outR3 = SurfaceHidTranslator.InjectedMoves
        return SipServiceProtocol.RpcOk
    }

    /// Loads a raw HID Report Descriptor from a client ring payload slot into <see cref="SurfaceHidTranslator"/> for <paramref name="iidArg"/>.
    /// @param ringAddr Mapped 4 KB client session ring base address.
    /// @param descLen Descriptor byte length (`6..256`).
    /// @param iidArg Surface HID instance identifier (`0..7`).
    /// @returns RpcOk when parsed cleanly, or RpcErrInvalid.
    private func HandleLoadSimReportDesc(ringAddr uint64, descLen uint64, iidArg uint64) int32 {
        if descLen < 6UL || descLen > 256UL || iidArg >= 8UL {
            return SipServiceProtocol.RpcErrInvalid
        }
        let len = int32(descLen)
        var i int32 = 0
        while i < len {
            _simIoBuf[i] = SipAbi.ReadU8(ringAddr + SipServiceProtocol.RingPathOffset + uint64(i))
            i = i + 1
        }
        return if SurfaceHidTranslator.ParseReportDescriptorForInstance(uint8(iidArg), _simIoBuf, len) {
            SipServiceProtocol.RpcOk
        } else {
            SipServiceProtocol.RpcErrInvalid
        }
    }

    /// Writes `"SURFSAM_OK_SSHV2_HID\n"` and hardware/protocol telemetry lines into `data/status.txt` inside the package's scoped `/apps/basalt.surface-sam/` directory.
    private func PersistStatusMarker() void {
        var pos int32 = 0
        AppendAscii("SURFSAM_OK_SSHV2_HID\n", ref pos)
        AppendAscii("vid_did=0x", ref pos)
        AppendHex32(LpssDesignWareUart.LeasedVidDid, ref pos)
        AppendAscii(" hw_active=", ref pos)
        AppendBoolDigit(LpssDesignWareUart.HardwareActive, ref pos)
        AppendAscii(" lpss_caps=0x", ref pos)
        AppendHex32(LpssDesignWareUart.LpssCaps, ref pos)
        AppendAscii("\nkip=", ref pos)
        AppendBoolDigit(SurfaceHidTranslator.KipConnected, ref pos)
        AppendAscii(" kbd_ready=", ref pos)
        AppendBoolDigit(SurfaceHidTranslator.KeyboardReady, ref pos)
        AppendAscii(" touch_ready=", ref pos)
        AppendBoolDigit(SurfaceHidTranslator.TouchpadReady, ref pos)
        AppendAscii(" hid_ep=", ref pos)
        AppendBoolDigit(_hidEp != 0UL, ref pos)
        AppendAscii("\nrx_ok=", ref pos)
        AppendDec64(SshProtocol.RxFramesOk, ref pos)
        AppendAscii(" crc_err=", ref pos)
        AppendDec64(SshProtocol.RxCrcErrors, ref pos)
        AppendAscii(" acks=", ref pos)
        AppendDec64(SshProtocol.AcksSent, ref pos)
        AppendAscii(" naks=", ref pos)
        AppendDec64(SshProtocol.NaksSent, ref pos)
        AppendAscii(" keys=", ref pos)
        AppendDec64(SurfaceHidTranslator.InjectedKeys, ref pos)
        AppendAscii("\nprobe_vid=0x", ref pos)
        AppendHex32(LpssDesignWareUart.FirstMatchedVidDid, ref pos)
        AppendAscii(" probe_st=", ref pos)
        AppendSigned64(int64(LpssDesignWareUart.LastAcquireStatus), ref pos)
        AppendAscii(" bar0_sz=", ref pos)
        AppendDec64(LpssDesignWareUart.LastBar0Bytes, ref pos)
        AppendAscii(" map_st=", ref pos)
        AppendSigned64(LpssDesignWareUart.LastMapStatus, ref pos)
        AppendAscii("\nd0=", ref pos)
        AppendBoolDigit(SurfaceHidTranslator.D0EntryOk, ref pos)
        AppendAscii(" disp=", ref pos)
        AppendBoolDigit(SurfaceHidTranslator.DisplayOnOk, ref pos)
        AppendAscii(" iids=0x", ref pos)
        AppendHex32(SurfaceHidTranslator.LoadedIidMask, ref pos)
        AppendAscii(" reg=0x", ref pos)
        AppendHex32(SurfaceHidTranslator.RegEnabledMask, ref pos)
        AppendAscii("\n", ref pos)

        var vmo uint64 = 0UL
        var roGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            ScratchVaddr,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            return
        }
        var i int32 = 0
        while i < pos {
            SipAbi.WriteU8(ScratchVaddr + uint64(i), _statusBuf[i])
            i = i + 1
        }
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, vmo, ScratchVaddr, 0UL, 4096UL)
        if SipAbi.VmoGrant(vmo, roRights, out roGrant) != 0L ||
            !WriteRingLiteral(AppFsRingBase, "status.txt") ||
            !SipServiceProtocol.SendHandleBlocking(_appFsEp, roGrant) {
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            return
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let _ = SipServiceProtocol.CallSessionBlocking(
            _appFsEp,
            AppFsRingBase,
            SipServiceProtocol.FsOpWriteFile,
            SipServiceProtocol.FsFlagRingPath,
            NextReqId(),
            uint64(_dataDirIno),
            uint64(pos),
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            10UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipAbi.CapRevoke(vmo, 1UL)
    }

    /// Appends an ASCII literal into <see cref="_statusBuf"/> bounded to its 512-byte capacity.
    /// @param text ASCII literal to append.
    /// @param pos Current write offset updated in place.
    private func AppendAscii(text string, ref pos int32) void {
        var i int32 = 0
        while i < text.Length && pos < 512 {
            _statusBuf[pos] = uint8(text[i])
            pos = pos + 1
            i = i + 1
        }
    }

    /// Appends `'1'` or `'0'` for <paramref name="flag"/> into <see cref="_statusBuf"/>.
    /// @param flag Boolean condition to format.
    /// @param pos Current write offset updated in place.
    private func AppendBoolDigit(flag bool, ref pos int32) void {
        if pos < 512 {
            _statusBuf[pos] = if flag {
                49U
            } else {
                48U
            }
            pos = pos + 1
        }
    }

    /// Appends an 8-character uppercase hexadecimal representation of <paramref name="val"/> into <see cref="_statusBuf"/>.
    /// @param val Unsigned 32-bit integer value.
    /// @param pos Current write offset updated in place.
    private func AppendHex32(val uint32, ref pos int32) void {
        var shift int32 = 28
        while shift >= 0 && pos < 512 {
            let nib = (val >> shift) & 0xFU
            _statusBuf[pos] = if nib < 10U {
                uint8(48U + nib)
            } else {
                uint8(55U + nib)
            }
            pos = pos + 1
            shift = shift - 4
        }
    }

    /// Appends an unsigned decimal representation of <paramref name="val"/> into <see cref="_statusBuf"/>.
    /// @param val Unsigned 64-bit integer value.
    /// @param pos Current write offset updated in place.
    private func AppendDec64(val uint64, ref pos int32) void {
        if val == 0UL {
            if pos < 512 {
                _statusBuf[pos] = 48U
                pos = pos + 1
            }
            return
        }
        var count int32 = 0
        var rem = val
        while rem > 0UL && count < 24 {
            _decDigits[count] = uint8(48UL + (rem % 10UL))
            rem = rem / 10UL
            count = count + 1
        }
        var k = count - 1
        while k >= 0 && pos < 512 {
            _statusBuf[pos] = _decDigits[k]
            pos = pos + 1
            k = k - 1
        }
    }

    /// Appends a signed base-10 integer into <see cref="_statusBuf"/>.
    /// @param val Signed 64-bit integer value.
    /// @param pos Current write offset updated in place.
    private func AppendSigned64(val int64, ref pos int32) void {
        if val < 0L {
            if pos < 512 {
                _statusBuf[pos] = 45U
                pos = pos + 1
            }
            AppendDec64(uint64(0L - val), ref pos)
        } else {
            AppendDec64(uint64(val), ref pos)
        }
    }

    /// Resolves the `/data` subdirectory inode inside the service's scoped `/apps/<id>` FS.ROOT session.
    /// @returns Resolved directory inode, or 0 on error.
    private func ResolveDataDirInode() uint32 {
        if !WriteRingLiteral(AppFsRingBase, "/data") {
            return 0U
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _appFsEp,
            AppFsRingBase,
            SipServiceProtocol.FsOpLookupPath,
            SipServiceProtocol.FsFlagRingPath,
            NextReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            5UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        return if st == SipServiceProtocol.RpcOk {
            uint32(r0)
        } else {
            0U
        }
    }

    /// Writes an ASCII literal into a session ring's upper path slot (`+0x840`).
    /// @param ringBase Mapped 4 KB session ring base address.
    /// @param lit ASCII literal string.
    /// @returns True when written cleanly.
    private func WriteRingLiteral(ringBase uint64, lit string) bool {
        var i int32 = 0
        while i < lit.Length {
            SipAbi.WriteU8(ringBase + SipServiceProtocol.RingPathOffset + uint64(i), uint8(lit[i]))
            i = i + 1
        }
        SipAbi.MemoryFence()
        return true
    }

    /// Closes client session <paramref name="slot"/> and releases its endpoint and ring VMO mapping.
    /// @param slot Client slot index (`0..3`).
    private func CloseClientSlot(slot int32) void {
        if _clientEp[slot] != 0UL {
            let _ = SipAbi.CapRevoke(_clientEp[slot], 0UL)
            _clientEp[slot] = 0UL
        }
        if _clientRingVmo[slot] != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _clientRingVmo[slot], ClientRingVaddr(slot), 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_clientRingVmo[slot], 1UL)
            _clientRingVmo[slot] = 0UL
        }
    }

    /// Returns the mapped virtual base address for client session <paramref name="slot"/>.
    /// @param slot Client slot index (`0..3`).
    /// @returns 4 KB-aligned virtual address.
    private func ClientRingVaddr(slot int32) uint64 -> ClientRingsBase + (uint64(slot) * 4096UL)

    /// Allocates the next monotonic outbound RPC request ID.
    /// @returns Unique non-zero request identifier.
    private func NextReqId() uint64 {
        let id = _reqId
        _reqId = _reqId + 1UL
        return id
    }

    /// Releases all client sessions, HID.IN sink, leased LPSS UART device, and bootstrap VMOs before returning cleanly.
    /// @param ctrlRingVmo Supervisor control ring VMO grant.
    /// @param dirRingVmo Filtered SUP.DIR ring VMO grant.
    /// @param appFsRingVmo Scoped `/apps/<id>` FS ring VMO grant, or 0.
    /// @param waitVmo WaitSetWait handle-array VMO, or 0.
    private func CleanupAndExit(ctrlRingVmo uint64, dirRingVmo uint64, appFsRingVmo uint64, waitVmo uint64) void {
        var c int32 = 0
        while c < MaxClients {
            CloseClientSlot(c)
            c = c + 1
        }
        LpssDesignWareUart.Shutdown()
        SurfaceHidTranslator.BindHidSink(0UL, 0UL)
        if _hidEp != 0UL {
            let _ = SipAbi.CapRevoke(_hidEp, 0UL)
            _hidEp = 0UL
        }
        if _hidRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _hidRingVmo, HidRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_hidRingVmo, 1UL)
            _hidRingVmo = 0UL
        }
        if waitVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, waitVmo, WaitArrayBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(waitVmo, 1UL)
        }
        if _appFsEp != 0UL {
            let _ = SipAbi.CapRevoke(_appFsEp, 0UL)
            _appFsEp = 0UL
        }
        if appFsRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, appFsRingVmo, AppFsRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(appFsRingVmo, 1UL)
        }
        if _dirEp != 0UL {
            let _ = SipAbi.CapRevoke(_dirEp, 0UL)
            _dirEp = 0UL
        }
        if dirRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, dirRingVmo, DirRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(dirRingVmo, 1UL)
        }
        if ctrlRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, ctrlRingVmo, CtrlRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
        }
    }
}
