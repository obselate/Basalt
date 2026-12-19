package Basalt.Pkg.Iwlwifi

import Basalt.Sdk
import Basalt.Sdk.Abi
import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Optional Ring-3 G# NativeAOT `.bpkg` driver service (`SVC.WIFI`) driving Intel AX211 Wi-Fi 6E hardware, WPA2-Personal (CCMP-128), and the general 128 KB external Ethernet bridge into Base OS `NET.EXE`.
public shared class IwlwifiProgram {
    /// Virtual base address for the 4 KB Supervisor control session ring.
    private const CtrlRingBase uint64 = 0x0000008003000000UL

    /// Virtual base address for the 4 KB filtered SUP.DIR session ring.
    private const DirRingBase uint64 = 0x0000008003010000UL

    /// Virtual base address for the 4 KB scoped `/apps/basalt.iwlwifi` FS.ROOT session ring.
    private const AppFsRingBase uint64 = 0x0000008003020000UL

    /// Virtual base address for the 4 KB read-only `/pkgs/basalt.iwlwifi` FS.ROOT session ring.
    private const PkgFsRingBase uint64 = 0x0000008003030000UL

    /// Virtual base address for the 4 KB WaitSetWait handle-array VMO.
    private const WaitArrayBase uint64 = 0x0000008003040000UL

    /// Virtual base address for temporary 4 KB file I/O and self-test scratch VMO mappings.
    private const ScratchVaddr uint64 = 0x0000008003050000UL

    /// Virtual base address for up to 4 concurrent client session rings (4 KB stride).
    private const ClientRingsBase uint64 = 0x0000008003100000UL

    /// Virtual base address for the 128 KB `UsbNetRingMagic` shared Ethernet packet ring bridged to NET.EXE.
    private const NetBridgeRingBase uint64 = 0x0000008003200000UL

    /// Maximum concurrent `SVC.WIFI` client sessions.
    private const MaxClients int32 = 4

    /// Default simulated station MAC address (`D4:E9:8A:B5:32:27` little-endian) used when hardware is absent.
    private const DefaultSimMac48 uint64 = 0x2732B58AE9D4UL

    /// `SVC.WIFI` RPC opcode querying self-test, firmware, hardware, station state, MAC, and frame counters.
    public const WifiOpQueryStatus uint32 = 1U

    /// `SVC.WIFI` RPC opcode configuring target SSID, WPA2 passphrase, channel, and optional simulated MAC.
    public const WifiOpConfigureNetwork uint32 = 2U

    /// `SVC.WIFI` RPC opcode injecting one simulated 802.11 RX MPDU into <see cref="Ieee80211Station"/>.
    public const WifiOpInjectSim80211Rx uint32 = 3U

    /// `SVC.WIFI` RPC opcode popping one queued outbound 802.11 TX MPDU into the client ring scratch area.
    public const WifiOpPopSim80211Tx uint32 = 4U

    /// `SVC.WIFI` RPC opcode exercising simulated Ethernet TX (`fl=0`), Ethernet RX (`fl=1`), or `DirOpAttachNetLink` (`fl=2`).
    public const WifiOpSimEthIo uint32 = 5U

    /// Active client endpoint handles.
    private var _clientEp[]uint64 = [4]uint64{}

    /// Active client 4 KB ring VMO handles.
    private var _clientRingVmo[]uint64 = [4]uint64{}

    /// Filtered SUP.DIR channel endpoint handle received from Supervisor.
    private var _dirEp uint64 = 0UL

    /// Scoped `/apps/basalt.iwlwifi` FS.ROOT channel endpoint handle, or 0.
    private var _appFsEp uint64 = 0UL

    /// Scoped read-only `/pkgs/basalt.iwlwifi` FS.ROOT channel endpoint handle, or 0.
    private var _pkgFsEp uint64 = 0UL

    /// Backing 4 KB ring VMO handle for <see cref="_pkgFsEp"/>, or 0.
    private var _pkgFsRingVmo uint64 = 0UL

    /// Resolved inode of `/apps/basalt.iwlwifi/data`, or 0.
    private var _dataDirIno uint32 = 0U

    /// Notification channel endpoint connected to NET.EXE external bridge, or 0.
    private var _netBridgeEp uint64 = 0UL

    /// Backing 4 KB IPC channel VMO handle for <see cref="_netBridgeEp"/>, or 0.
    private var _netBridgeChanVmo uint64 = 0UL

    /// Backing 128 KB `UsbNetRingMagic` shared packet ring VMO handle, or 0.
    private var _netBridgeRingVmo uint64 = 0UL

    /// True when the external L2 Ethernet bridge is attached to NET.EXE.
    private var _netBridgeAttached bool = false

    /// Granted capability bitmask reported by Supervisor at `CtrlRingBase + 0x10UL`.
    private var _grantedCaps uint64 = 0UL

    /// Calibrated platform hardware timer frequency reported at `CtrlRingBase + 0x28UL`.
    private var _tscHz uint64 = 2000000000UL

    /// Monotonic client RPC request ID counter for outbound SUP.DIR and FS calls.
    private var _reqId uint64 = 1UL

    /// True when all startup crypto, TLV firmware, and 802.11/CCMP self-tests passed.
    private var _selfTestOk bool = false

    /// True when `wifi.cfg` requested attaching the simulated external bridge without physical hardware.
    private var _cfgSimBridge bool = false

    /// Active 48-bit station MAC address (from OTP/STRAP hardware or simulated default).
    private var _activeMac48 uint64 = 0UL

    /// Reusable 1024-byte buffer for client RPC simulated frames and configuration reads.
    private var _simBuf[]uint8 = [1024]uint8{}

    /// Reusable 1600-byte buffer for NET.EXE bridge Ethernet frame pumping.
    private var _ethBridgeBuf[]uint8 = [1600]uint8{}

    /// Reusable 32-byte SSID staging buffer for `wifi.cfg` and RPC configuration.
    private var _cfgSsid[]uint8 = [32]uint8{}

    /// Reusable 64-byte WPA2 passphrase staging buffer for `wifi.cfg` and RPC configuration.
    private var _cfgPsk[]uint8 = [64]uint8{}

    /// Reusable 32-byte PMK derivation buffer.
    private var _pmkTmp[]uint8 = [32]uint8{}

    /// Reusable 32-byte credential key hash buffer for `pmk.bin` cache lookups.
    private var _credHash[]uint8 = [32]uint8{}

    /// Reusable 64-byte `pmk.bin` cache record buffer (`credHash[32] || pmk[32]`).
    private var _pmkCacheRec[]uint8 = [64]uint8{}

    /// Reusable 1024-byte live status telemetry text buffer written to `/apps/basalt.iwlwifi/data/status.txt`.
    private var _statusBuf[]uint8 = [1024]uint8{}

    /// Reusable 6-byte BSSID scratch buffer for `status.txt` formatting.
    private var _bssidStatusBuf[]uint8 = [6]uint8{}

    /// Last IEEE 802.11 station state persisted into `/apps/basalt.iwlwifi/data/status.txt`.
    private var _lastPersistedState uint32 = 0xFFFFFFFFU

    /// Hardware TSC timestamp of the last `status.txt` write.
    private var _lastStatusPersistTsc uint64 = 0UL

    /// Hardware TSC timestamp of the last periodic `wifi.cfg` hot-reload check on physical hardware.
    private var _lastCfgPollTsc uint64 = 0UL

    /// Hardware TSC timestamp of the last scan channel dwell step while scanning on physical hardware.
    private var _lastScanRetryTsc uint64 = 0UL

    /// Hardware TSC timestamp when <see cref="Ieee80211Station.State"/> entered <see cref="_trackedState"/>.
    private var _stateEnteredTsc uint64 = 0UL

    /// Last observed <see cref="Ieee80211Station.State"/> used for handshake timeout tracking.
    private var _trackedState uint32 = 0U

    /// 64-bit FNV-1a hash of the last applied `/apps/basalt.iwlwifi/data/wifi.cfg` contents, or 0.
    private var _lastWifiCfgHash uint64 = 0UL

    /// Optional explicit channel hint from `wifi.cfg` (`0` for automatic dual-band sweep).
    private var _configuredHintChannel uint16 = 0U

    /// Remaining initial dwell intervals on <see cref="_configuredHintChannel"/> before full dual-band sweep.
    private var _hintDwellsRemaining int32 = 0

    /// Current index (`0..36`) inside the 37-channel dual-band scan sequence.
    private var _scanIdx int32 = 0

    /// True when configured through `WifiOpConfigureNetwork` simulated RPC mode so background hardware timers stay inert.
    private var _rpcSimMode bool = false

    /// Reusable 16-byte record buffer for `/apps/basalt.iwlwifi/data/boot.try` rapid-fault circuit breaker.
    private var _bootTryBuf[]uint8 = [16]uint8{}

    /// Count of consecutive rapid hardware bring-up attempts recorded within the same boot window.
    private var _rapidBootTries uint32 = 0U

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

        OpenPackageRootFs()

        Ieee80211Station.Reset()
        IwlAx211Hardware.ResetState()
        _activeMac48 = DefaultSimMac48
        _cfgSimBridge = false
        _selfTestOk = RunStartupSelfTests()

        let _ = IwlAx211Firmware.LoadFirmwareImages(_appFsEp, AppFsRingBase, _pkgFsEp, PkgFsRingBase, ref _reqId)

        var cfgSsidLen int32 = 0
        var cfgPskLen int32 = 0
        var cfgChannel uint16 = 0U
        var cfgHash uint64 = 0UL
        if _appFsEp != 0UL {
            LoadWifiConfig(out cfgSsidLen, out cfgPskLen, out cfgChannel, out cfgHash)
        }

        if (_grantedCaps & uint64(PackageCapability.PciNetwork)) != 0UL {
            if IwlAx211Hardware.TryAcquireAndMap(_dirEp, DirRingBase, ref _reqId, _tscHz) {
                _activeMac48 = IwlAx211Hardware.Mac48
            }
        }

        let bootNow = SipAbi.ReadTsc()
        _lastPersistedState = 0xFFFFFFFFU
        _lastStatusPersistTsc = bootNow
        _lastCfgPollTsc = bootNow
        _lastScanRetryTsc = bootNow
        _stateEnteredTsc = bootNow
        _trackedState = Ieee80211Station.State
        _rapidBootTries = 0U
        _rpcSimMode = false

        if cfgSsidLen > 0 && cfgPskLen >= 8 {
            ApplyLoadedWifiConfig(cfgSsidLen, cfgPskLen, cfgChannel, cfgHash, bootNow)
        }

        if (_grantedCaps & uint64(PackageCapability.PciNetwork)) != 0UL &&
            !IwlAx211Hardware.HardwareDetected &&
            _cfgSimBridge {
            let _ = TryAttachNetBridge(_activeMac48, 0x51F08086UL)
        }

        if !IwlAx211Hardware.HardwareDetected && _selfTestOk && _appFsEp != 0UL && _dataDirIno != 0U {
            PersistStatusMarker()
        }

        SipServiceProtocol.InitSessionRing(CtrlRingBase, 1U)
        SipAbi.WriteU64(CtrlRingBase + 0x20UL, 1UL)
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(ctrlEp)

        if IwlAx211Hardware.HardwareDetected {
            if (_grantedCaps & uint64(PackageCapability.PciNetwork)) != 0UL {
                let vidDid = if IwlAx211Hardware.LeasedVidDid != 0U {
                    uint64(IwlAx211Hardware.LeasedVidDid)
                } else {
                    0x51F08086UL
                }
                let _ = TryAttachNetBridge(_activeMac48, vidDid)
            }
            var allowHwBringUp = true
            var rapidTries uint32 = 0U
            CheckAndRecordBootAttempt(_tscHz, out allowHwBringUp, out rapidTries)
            _rapidBootTries = rapidTries
            if allowHwBringUp {
                let _ = IwlAx211Hardware.BringUpFirmware(_tscHz)
                ClearBootAttemptGuard()
                _rapidBootTries = 0U
            }
            if _selfTestOk && _appFsEp != 0UL && _dataDirIno != 0U {
                PersistStatusMarker()
            }
        }

        var running = true
        while running {
            var didWork = false
            let loopNow = SipAbi.ReadTsc()
            if IwlAx211Hardware.HardwareDetected && IwlAx211Hardware.FirmwareReady && !_rpcSimMode {
                if IwlAx211Hardware.PollAndSync(_tscHz) {
                    didWork = true
                }
                if Ieee80211Station.State != _trackedState {
                    _trackedState = Ieee80211Station.State
                    _stateEnteredTsc = loopNow
                }
                if Ieee80211Station.State == Ieee80211Station.StateScanning {
                    let dwellTicks = (_tscHz * 220UL) / 1000UL
                    if (loopNow - _lastScanRetryTsc) >= dwellTicks {
                        _lastScanRetryTsc = loopNow
                        AdvanceDualBandScanChannel()
                        let _ = IwlAx211Hardware.PollAndSync(_tscHz)
                        didWork = true
                    }
                } else if Ieee80211Station.State >= Ieee80211Station.StateAuthSent &&
                    Ieee80211Station.State <= Ieee80211Station
                    .StateEapolWaitM3 {
                    let hsTimeout = (_tscHz * 1500UL) / 1000UL
                    if (loopNow - _stateEnteredTsc) >= hsTimeout {
                        _stateEnteredTsc = loopNow
                        if !Ieee80211Station.RetryOrResetHandshake() {
                            IwlAx211Hardware.ResetApAssociation(_tscHz)
                            _lastScanRetryTsc = loopNow
                        }
                        _trackedState = Ieee80211Station.State
                        let _ = IwlAx211Hardware.PollAndSync(_tscHz)
                        didWork = true
                    }
                }
            }
            if IwlAx211Hardware.HardwareDetected && !_rpcSimMode && _appFsEp != 0UL {
                if (loopNow - _lastCfgPollTsc) >= (_tscHz * 2UL) {
                    _lastCfgPollTsc = loopNow
                    var hotSsidLen int32 = 0
                    var hotPskLen int32 = 0
                    var hotChannel uint16 = 0U
                    var hotHash uint64 = 0UL
                    LoadWifiConfig(out hotSsidLen, out hotPskLen, out hotChannel, out hotHash)
                    if hotSsidLen > 0 &&
                        hotPskLen >= 8 &&
                        (!Ieee80211Station.TargetConfigured || hotHash != _lastWifiCfgHash) {
                        ApplyLoadedWifiConfig(hotSsidLen, hotPskLen, hotChannel, hotHash, loopNow)
                        didWork = true
                    }
                    if !_netBridgeAttached && (_grantedCaps & uint64(PackageCapability.PciNetwork)) != 0UL {
                        let hotVid = if IwlAx211Hardware.LeasedVidDid != 0U {
                            uint64(IwlAx211Hardware.LeasedVidDid)
                        } else {
                            0x51F08086UL
                        }
                        if TryAttachNetBridge(_activeMac48, hotVid) == 0 {
                            didWork = true
                        }
                    }
                }
            }
            let periodicStatusDue = !_rpcSimMode &&
                IwlAx211Hardware.HardwareDetected &&
                Ieee80211Station.State != Ieee80211Station.StateConnected &&
                (loopNow - _lastStatusPersistTsc) >= (_tscHz * 2UL)
            if _selfTestOk &&
                _appFsEp != 0UL &&
                _dataDirIno != 0U &&
                (Ieee80211Station.State != _lastPersistedState || periodicStatusDue) {
                PersistStatusMarker()
            }
            if _netBridgeAttached {
                if PumpNetBridge() {
                    didWork = true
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
                if IwlAx211Hardware.IrqHandle != 0UL {
                    SipAbi.WriteU64(WaitArrayBase + (wCount * 8UL), IwlAx211Hardware.IrqHandle)
                    wCount = wCount + 1UL
                }
                if _netBridgeAttached && _netBridgeEp != 0UL {
                    SipAbi.WriteU64(WaitArrayBase + (wCount * 8UL), _netBridgeEp)
                    wCount = wCount + 1UL
                }
                c = 0
                while c < MaxClients {
                    if _clientEp[c] != 0UL {
                        SipAbi.WriteU64(WaitArrayBase + (wCount * 8UL), _clientEp[c])
                        wCount = wCount + 1UL
                    }
                    c = c + 1
                }
                SipAbi.MemoryFence()

                let deadline = if IwlAx211Hardware.HardwareDetected && !_rpcSimMode && IwlAx211Hardware.FirmwareReady {
                    (_tscHz * 50UL) / 1000UL
                } else if IwlAx211Hardware.HardwareDetected && !_rpcSimMode {
                    (_tscHz * 500UL) / 1000UL
                } else {
                    SipAbi.NoDeadline
                }
                var waitIdx uint64 = 0UL
                let wSt = SipAbi.WaitSetWait(waitVmo, 0UL, wCount, SipAbi.WaitAny, deadline, out waitIdx)
                if wSt == -10L {
                    if SipAbi.FastChannelPoll(ctrlEp) == -10L {
                        break
                    }
                    if _netBridgeAttached && _netBridgeEp != 0UL && SipAbi.FastChannelPoll(_netBridgeEp) == -10L {
                        DetachLocalNetBridge()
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

    /// Runs deterministic startup self-tests for WPA2 crypto, OTP MAC decoding, TLV `.ucode` parsing, and IEEE 802.11 station handshake and CCMP-128 framing.
    /// @returns True when all startup self-test checks pass.
    private func RunStartupSelfTests() bool {
        if IwlAx211Hardware.UnpackIntelMacWords(0xD4E98AB5U, 0x00003227U) != DefaultSimMac48 {
            return false
        }
        if !Wpa2Crypto.RunSelfTest() {
            return false
        }
        var scratchVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out scratchVmo) != 0L || SipAbi.VmoMap(
            0UL,
            scratchVmo,
            ScratchVaddr,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if scratchVmo != 0UL {
                let _ = SipAbi.CapRevoke(scratchVmo, 1UL)
            }
            return false
        }
        let fwOk = IwlAx211Firmware.RunSelfTest(ScratchVaddr)
        let _ = SipAbi.VmoUnmap(0UL, scratchVmo, ScratchVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(scratchVmo, 1UL)
        if !fwOk {
            return false
        }
        return Ieee80211Station.RunSelfTest()
    }

    /// Opens a strictly read-only FS.ROOT session rooted at `/pkgs/basalt.iwlwifi/` via `DirOpOpenPkgRoot`.
    private func OpenPackageRootFs() void {
        var ringVmo uint64 = 0UL
        var srvEp uint64 = 0UL
        var cliEp uint64 = 0UL
        var srvGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out ringVmo) != 0L || SipAbi.VmoMap(
            0UL,
            ringVmo,
            PkgFsRingBase,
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
                let _ = SipAbi.VmoUnmap(0UL, ringVmo, PkgFsRingBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            }
            return
        }
        SipServiceProtocol.InitSessionRing(PkgFsRingBase, 1U)
        if !SipServiceProtocol.SendHandleBlocking(_dirEp, srvEp) {
            let _ = SipAbi.CapRevoke(srvEp, 0UL)
            let _ = SipAbi.CapRevoke(srvGrant, 1UL)
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, PkgFsRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return
        }
        if !SipServiceProtocol.SendHandleBlocking(_dirEp, srvGrant) {
            let _ = SipAbi.CapRevoke(srvGrant, 1UL)
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, PkgFsRingBase, 0UL, 4096UL)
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
            SipServiceProtocol.DirOpOpenPkgRoot,
            0U,
            NextReqId(),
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
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, PkgFsRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return
        }
        _pkgFsEp = cliEp
        _pkgFsRingVmo = ringVmo
    }

    /// Allocates a 128 KB `UsbNetRingMagic` shared Ethernet ring and attaches it to NET.EXE via `DirOpAttachNetLink`.
    /// @param mac48 48-bit station Ethernet MAC address packed little-endian.
    /// @param vidDid Packed `(deviceId << 16) | vendorId` reported to NET.EXE.
    /// @returns RpcOk on attachment, RpcErrExists when another NIC is already active, or an explicit error code.
    private func TryAttachNetBridge(mac48 uint64, vidDid uint64) int32 {
        if _netBridgeAttached {
            return SipServiceProtocol.RpcOk
        }
        var ringVmo uint64 = 0UL
        var chanVmo uint64 = 0UL
        var netEp uint64 = 0UL
        var localEp uint64 = 0UL
        var netGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(InputNetworkProtocol.UsbNetRingVmoBytes, out ringVmo) != 0L || SipAbi.VmoMap(
            0UL,
            ringVmo,
            NetBridgeRingBase,
            0UL,
            InputNetworkProtocol.UsbNetRingVmoBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoCreate(4096UL, out chanVmo) != 0L || SipAbi.ChannelCreate(
            chanVmo,
            16UL,
            out netEp,
            out localEp
        ) != 0L ||
            SipAbi.VmoGrant(ringVmo, rwGrant, out netGrant) != 0L {
            if netEp != 0UL {
                let _ = SipAbi.CapRevoke(netEp, 0UL)
            }
            if localEp != 0UL {
                let _ = SipAbi.CapRevoke(localEp, 0UL)
            }
            if netGrant != 0UL {
                let _ = SipAbi.CapRevoke(netGrant, 1UL)
            }
            if chanVmo != 0UL {
                let _ = SipAbi.CapRevoke(chanVmo, 1UL)
            }
            if ringVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, ringVmo, NetBridgeRingBase, 0UL, InputNetworkProtocol.UsbNetRingVmoBytes)
                let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            }
            return SipServiceProtocol.RpcErrNoSpace
        }

        SipAbi.MemZero(NetBridgeRingBase, 4096UL)
        SipAbi.WriteU64(NetBridgeRingBase + 0x00UL, InputNetworkProtocol.UsbNetRingMagic)
        SipAbi.WriteU32(NetBridgeRingBase + 0x08UL, 0U)
        SipAbi.WriteU32(NetBridgeRingBase + 0x0CUL, 0U)
        SipAbi.WriteU32(NetBridgeRingBase + 0x10UL, 0U)
        SipAbi.WriteU32(NetBridgeRingBase + 0x14UL, 0U)
        SipAbi.MemoryFence()

        if !SipServiceProtocol.SendHandleBlocking(_dirEp, netEp) {
            let _ = SipAbi.CapRevoke(netEp, 0UL)
            let _ = SipAbi.CapRevoke(netGrant, 1UL)
            let _ = SipAbi.CapRevoke(localEp, 0UL)
            let _ = SipAbi.CapRevoke(chanVmo, 1UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, NetBridgeRingBase, 0UL, InputNetworkProtocol.UsbNetRingVmoBytes)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if !SipServiceProtocol.SendHandleBlocking(_dirEp, netGrant) {
            let _ = SipAbi.CapRevoke(netGrant, 1UL)
            let _ = SipAbi.CapRevoke(localEp, 0UL)
            let _ = SipAbi.CapRevoke(chanVmo, 1UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, NetBridgeRingBase, 0UL, InputNetworkProtocol.UsbNetRingVmoBytes)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _dirEp,
            DirRingBase,
            SipServiceProtocol.DirOpAttachNetLink,
            0U,
            NextReqId(),
            mac48,
            vidDid,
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
            let _ = SipAbi.CapRevoke(localEp, 0UL)
            let _ = SipAbi.CapRevoke(chanVmo, 1UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, NetBridgeRingBase, 0UL, InputNetworkProtocol.UsbNetRingVmoBytes)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return st
        }
        _netBridgeEp = localEp
        _netBridgeChanVmo = chanVmo
        _netBridgeRingVmo = ringVmo
        _netBridgeAttached = true
        return SipServiceProtocol.RpcOk
    }

    /// Pumps outbound Ethernet II frames from NET.EXE TX ring into <see cref="Ieee80211Station"/> and pushes decoded inbound Ethernet II frames into NET.EXE RX ring.
    /// @returns True when at least one Ethernet frame moved across the bridge.
    private func PumpNetBridge() bool {
        var moved = false
        SipAbi.MemoryFence()

        var txRead = SipAbi.ReadU32(NetBridgeRingBase + 0x14UL)
        let txWrite = SipAbi.ReadU32(NetBridgeRingBase + 0x10UL)
        while txRead != txWrite {
            let slot = txRead & InputNetworkProtocol.UsbNetSlotMask
            let slotAddr = NetBridgeRingBase +
                InputNetworkProtocol.UsbNetTxRingOffset +
                (uint64(slot) * InputNetworkProtocol.UsbNetSlotStride)
            let frameLen = int32(SipAbi.ReadU32(slotAddr + 0x00UL))
            if frameLen >= 14 && frameLen <= 1522 {
                var i int32 = 0
                while i < frameLen {
                    _ethBridgeBuf[i] = SipAbi.ReadU8(slotAddr + 0x10UL + uint64(i))
                    i = i + 1
                }
                let _ = Ieee80211Station.EncapsulateEthernetTx(_ethBridgeBuf, 0, frameLen)
            }
            txRead = txRead + 1U
            SipAbi.WriteU32(NetBridgeRingBase + 0x14UL, txRead)
            SipAbi.MemoryFence()
            moved = true
        }

        while Ieee80211Station.PendingEthRxCount() > 0 {
            let rxWrite = SipAbi.ReadU32(NetBridgeRingBase + 0x08UL)
            let rxRead = SipAbi.ReadU32(NetBridgeRingBase + 0x0CUL)
            if (rxWrite - rxRead) >= InputNetworkProtocol.UsbNetSlotCount {
                break
            }
            let rxLen = Ieee80211Station.PopEthRxFrame(_ethBridgeBuf, 1600)
            if rxLen < 14 {
                break
            }
            let slot = rxWrite & InputNetworkProtocol.UsbNetSlotMask
            let slotAddr = NetBridgeRingBase +
                InputNetworkProtocol.UsbNetRxRingOffset +
                (uint64(slot) * InputNetworkProtocol.UsbNetSlotStride)
            SipAbi.WriteU32(slotAddr + 0x00UL, uint32(rxLen))
            var i int32 = 0
            while i < rxLen {
                SipAbi.WriteU8(slotAddr + 0x10UL + uint64(i), _ethBridgeBuf[i])
                i = i + 1
            }
            SipAbi.MemoryFence()
            SipAbi.WriteU32(NetBridgeRingBase + 0x08UL, rxWrite + 1U)
            SipAbi.MemoryFence()
            let _ = SipAbi.RingSignal(_netBridgeEp)
            moved = true
        }
        return moved
    }

    /// Unmaps and closes the local 128 KB NET.EXE external Ethernet bridge endpoint and VMO.
    private func DetachLocalNetBridge() void {
        _netBridgeAttached = false
        if _netBridgeEp != 0UL {
            let _ = SipAbi.CapRevoke(_netBridgeEp, 0UL)
            _netBridgeEp = 0UL
        }
        if _netBridgeChanVmo != 0UL {
            let _ = SipAbi.CapRevoke(_netBridgeChanVmo, 1UL)
            _netBridgeChanVmo = 0UL
        }
        if _netBridgeRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(
                0UL,
                _netBridgeRingVmo,
                NetBridgeRingBase,
                0UL,
                InputNetworkProtocol.UsbNetRingVmoBytes
            )
            let _ = SipAbi.CapRevoke(_netBridgeRingVmo, 1UL)
            _netBridgeRingVmo = 0UL
        }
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

    /// Drains all pending `SVC.WIFI` RPC requests on client <paramref name="slot"/>.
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

            if op == WifiOpQueryStatus {
                var bits uint64 = 0UL
                if _selfTestOk {
                    bits = bits | 1UL
                }
                if IwlAx211Firmware.ManifestLoaded {
                    bits = bits | 2UL
                }
                if IwlAx211Firmware.FullUcodeLoaded {
                    bits = bits | 4UL
                }
                if IwlAx211Hardware.HardwareDetected {
                    bits = bits | 8UL
                }
                if IwlAx211Hardware.FirmwareReady {
                    bits = bits | 16UL
                }
                if _netBridgeAttached {
                    bits = bits | 32UL
                }
                if Ieee80211Station.TargetConfigured {
                    bits = bits | 64UL
                }
                r0 = bits |
                (uint64(Ieee80211Station.State & 0xFFU) << 8) |
                (uint64(Ieee80211Station.ActiveChannel) << 16) |
                (uint64(IwlAx211Hardware.LeasedVidDid) << 32)
                r1 = _activeMac48
                r2 = (Ieee80211Station.TxDataFrames & 0xFFFFFFFFUL) | (Ieee80211Station.RxDataFrames << 32)
                r3 = (Ieee80211Station.EapolMicFailures & 0xFFFFUL) |
                ((Ieee80211Station.CcmpReplayDrops & 0xFFFFUL) << 16) |
                (Ieee80211Station.EapolCompletions << 32)
            } else if op == WifiOpConfigureNetwork {
                st = HandleConfigureNetwork(ringAddr, a0, a1, a2, out r0, out r1)
            } else if op == WifiOpInjectSim80211Rx {
                st = HandleInjectSim80211Rx(ringAddr, a0, a1, out r0, out r1, out r2, out r3)
            } else if op == WifiOpPopSim80211Tx {
                st = HandlePopSim80211Tx(ringAddr, out r0, out r1)
            } else if op == WifiOpSimEthIo {
                st = HandleSimEthIo(ringAddr, fl, a0, a1, out r0)
            } else {
                st = SipServiceProtocol.RpcErrInvalid
            }

            let _ = SipServiceProtocol.PushResponseAndSignal(ep, ringAddr, st, reqId, r0, r1, r2, r3)
        }
        return processed
    }

    /// Configures target SSID, WPA2 passphrase, channel, and optional simulated MAC from a client RPC ring payload.
    /// @param ringAddr Mapped 4 KB client ring virtual base address.
    /// @param channelArg Requested channel number (0 defaults to 44).
    /// @param simMacArg Optional non-zero 48-bit MAC address override when hardware is absent.
    /// @param persistCache Non-zero to persist the derived PMK cache to `/apps/basalt.iwlwifi/data/pmk.bin`.
    /// @param outR0 Receives the first 8 bytes of the derived PMK packed little-endian.
    /// @param outR1 Receives the active station state.
    /// @returns RpcOk on success, or RpcErrInvalid.
    private func HandleConfigureNetwork(
        ringAddr uint64,
        channelArg uint64,
        simMacArg uint64,
        persistCache uint64,
        out outR0 uint64,
        out outR1 uint64
    ) int32 {
        outR0 = 0UL
        outR1 = 0UL
        let ssidLen = int32(SipAbi.ReadU8(ringAddr + SipServiceProtocol.RingPathOffset + 0UL))
        let passLen = int32(SipAbi.ReadU8(ringAddr + SipServiceProtocol.RingPathOffset + 1UL))
        if ssidLen <= 0 || ssidLen > 32 || passLen < 8 || passLen > 63 {
            return SipServiceProtocol.RpcErrInvalid
        }
        var i int32 = 0
        while i < ssidLen {
            _cfgSsid[i] = SipAbi.ReadU8(ringAddr + SipServiceProtocol.RingPathOffset + 2UL + uint64(i))
            i = i + 1
        }
        i = 0
        while i < passLen {
            _cfgPsk[i] = SipAbi.ReadU8(ringAddr + SipServiceProtocol.RingPathOffset + 2UL + uint64(ssidLen + i))
            i = i + 1
        }
        if !IwlAx211Hardware.HardwareDetected && simMacArg != 0UL {
            _activeMac48 = simMacArg
        }
        _rpcSimMode = !IwlAx211Hardware.HardwareDetected || simMacArg != 0UL
        DeriveOrLoadCachedPmk(_cfgSsid, ssidLen, _cfgPsk, passLen, _pmkTmp, persistCache != 0UL)
        let ch = if channelArg != 0UL {
            uint16(channelArg & 0xFFFFUL)
        } else {
            44U
        }
        if !Ieee80211Station.ConfigureTarget(_cfgSsid, 0, ssidLen, _pmkTmp, ch, _activeMac48) {
            return SipServiceProtocol.RpcErrInvalid
        }
        outR0 = SipServiceProtocol.ReadU64Le(_pmkTmp, 0)
        outR1 = uint64(Ieee80211Station.State)
        return SipServiceProtocol.RpcOk
    }

    /// Injects one simulated 802.11 RX MPDU from the client ring scratch buffer into <see cref="Ieee80211Station"/>.
    /// @param ringAddr Mapped 4 KB client ring virtual base address.
    /// @param byteLen MPDU byte length (`24..768`).
    /// @param rxChannel Channel number passed to the station state machine.
    /// @param outR0 Receives updated station state.
    /// @param outR1 Receives pending outbound 802.11 TX MPDU count.
    /// @param outR2 Receives pending inbound decoded Ethernet II frame count.
    /// @param outR3 Receives packed `(CcmpReplayDrops << 32) | (EapolMicFailures & 0xFFFFFFFF)`.
    /// @returns RpcOk on success, or RpcErrInvalid.
    private func HandleInjectSim80211Rx(
        ringAddr uint64,
        byteLen uint64,
        rxChannel uint64,
        out outR0 uint64,
        out outR1 uint64,
        out outR2 uint64,
        out outR3 uint64
    ) int32 {
        outR0 = 0UL
        outR1 = 0UL
        outR2 = 0UL
        outR3 = 0UL
        if byteLen < 24UL || byteLen > 768UL {
            return SipServiceProtocol.RpcErrInvalid
        }
        let len = int32(byteLen)
        var i int32 = 0
        while i < len {
            _simBuf[i] = SipAbi.ReadU8(ringAddr + SipServiceProtocol.RingPathOffset + uint64(i))
            i = i + 1
        }
        Ieee80211Station.Process80211Rx(_simBuf, 0, len, uint16(rxChannel & 0xFFFFUL))
        outR0 = uint64(Ieee80211Station.State)
        outR1 = uint64(Ieee80211Station.PendingTxCount())
        outR2 = uint64(Ieee80211Station.PendingEthRxCount())
        outR3 = (Ieee80211Station.EapolMicFailures & 0xFFFFFFFFUL) | (Ieee80211Station.CcmpReplayDrops << 32)
        return SipServiceProtocol.RpcOk
    }

    /// Pops one queued outbound 802.11 TX MPDU into the client ring scratch buffer.
    /// @param ringAddr Mapped 4 KB client ring virtual base address.
    /// @param outR0 Receives popped MPDU byte length (0 if empty).
    /// @param outR1 Receives current station state.
    /// @returns RpcOk.
    private func HandlePopSim80211Tx(ringAddr uint64, out outR0 uint64, out outR1 uint64) int32 {
        let len = Ieee80211Station.PopTxMpdu(_simBuf, 768)
        var i int32 = 0
        while i < len {
            SipAbi.WriteU8(ringAddr + SipServiceProtocol.RingPathOffset + uint64(i), _simBuf[i])
            i = i + 1
        }
        SipAbi.MemoryFence()
        outR0 = uint64(len)
        outR1 = uint64(Ieee80211Station.State)
        return SipServiceProtocol.RpcOk
    }

    /// Handles simulated Ethernet TX (`fl=0`), Ethernet RX drain (`fl=1`), or live `DirOpAttachNetLink` test (`fl=2`).
    /// @param ringAddr Mapped 4 KB client ring virtual base address.
    /// @param fl Sub-operation selector (`0`=push Ethernet TX, `1`=pop Ethernet RX, `2`=attach external bridge).
    /// @param a0 Frame length (`fl=0`) or MAC48 (`fl=2`).
    /// @param a1 Packed PCI VID/DID (`fl=2`).
    /// @param outR0 Receives pending TX count (`fl=0`) or popped Ethernet length (`fl=1`).
    /// @returns RpcOk or an explicit negative RPC error code.
    private func HandleSimEthIo(ringAddr uint64, fl uint32, a0 uint64, a1 uint64, out outR0 uint64) int32 {
        outR0 = 0UL
        if fl == 0U {
            if a0 < 14UL || a0 > 768UL {
                return SipServiceProtocol.RpcErrInvalid
            }
            let len = int32(a0)
            var i int32 = 0
            while i < len {
                _simBuf[i] = SipAbi.ReadU8(ringAddr + SipServiceProtocol.RingPathOffset + uint64(i))
                i = i + 1
            }
            if !Ieee80211Station.EncapsulateEthernetTx(_simBuf, 0, len) {
                return SipServiceProtocol.RpcErrDenied
            }
            outR0 = uint64(Ieee80211Station.PendingTxCount())
            return SipServiceProtocol.RpcOk
        }
        if fl == 1U {
            let rxLen = Ieee80211Station.PopEthRxFrame(_simBuf, 768)
            var i int32 = 0
            while i < rxLen {
                SipAbi.WriteU8(ringAddr + SipServiceProtocol.RingPathOffset + uint64(i), _simBuf[i])
                i = i + 1
            }
            SipAbi.MemoryFence()
            outR0 = uint64(rxLen)
            return SipServiceProtocol.RpcOk
        }
        if fl == 2U {
            let mac = if a0 != 0UL {
                a0
            } else {
                _activeMac48
            }
            let vid = if a1 != 0UL {
                a1
            } else {
                0x51F08086UL
            }
            return TryAttachNetBridge(mac, vid)
        }
        return SipServiceProtocol.RpcErrInvalid
    }

    /// Loads or derives the 32-byte WPA2-Personal PMK, using `/apps/basalt.iwlwifi/data/pmk.bin` keyed by `SHA-256(ssid || 0 || psk)` to skip 4,096-round PBKDF2 on repeat boots.
    /// @param ssid SSID byte array.
    /// @param ssidLen SSID byte length.
    /// @param psk Passphrase byte array.
    /// @param pskLen Passphrase byte length.
    /// @param outPmk32 Receives the 32-byte PMK.
    /// @param allowWriteCache True to persist newly derived PMK into `/apps/basalt.iwlwifi/data/pmk.bin`.
    private func DeriveOrLoadCachedPmk(
        ssid[]uint8,
        ssidLen int32,
        psk[]uint8,
        pskLen int32,
        outPmk32[]uint8,
        allowWriteCache bool
    ) void {
        let sep = [1]uint8{}
        sep[0] = 0U
        let hasher = Sha256Hasher.Create()
        hasher.Update(ssid, 0, ssidLen)
        hasher.Update(sep, 0, 1)
        hasher.Update(psk, 0, pskLen)
        hasher.Finish(_credHash, 0)

        if _appFsEp != 0UL && ReadAppSmallFile("/data/pmk.bin", _pmkCacheRec, 64) == 64 {
            if BasaltCrypto.ConstantTimeEquals(_pmkCacheRec, 0, _credHash, 0, 32) {
                var i int32 = 0
                while i < 32 {
                    outPmk32[i] = _pmkCacheRec[32 + i]
                    i = i + 1
                }
                return
            }
        }

        Wpa2Crypto.DerivePmkPbkdf2(psk, 0, pskLen, ssid, 0, ssidLen, outPmk32)
        if allowWriteCache && _appFsEp != 0UL && _dataDirIno != 0U {
            var i int32 = 0
            while i < 32 {
                _pmkCacheRec[i] = _credHash[i]
                _pmkCacheRec[32 + i] = outPmk32[i]
                i = i + 1
            }
            WriteDataFile("pmk.bin", _pmkCacheRec, 64)
        }
    }

    /// Applies freshly loaded or hot-reloaded `wifi.cfg` credentials and initializes the dual-band scan state.
    /// @param ssidLen Parsed SSID byte length.
    /// @param pskLen Parsed WPA2 passphrase byte length.
    /// @param hintChannel Optional preferred channel (`0` for automatic dual-band sweep).
    /// @param cfgHash 64-bit FNV-1a hash of the raw `wifi.cfg` bytes.
    /// @param nowTsc Current calibrated TSC timestamp.
    private func ApplyLoadedWifiConfig(
        ssidLen int32,
        pskLen int32,
        hintChannel uint16,
        cfgHash uint64,
        nowTsc uint64
    ) void {
        _rpcSimMode = false
        _lastWifiCfgHash = cfgHash
        _configuredHintChannel = hintChannel
        _hintDwellsRemaining = if hintChannel != 0U {
            4
        } else {
            0
        }
        _scanIdx = 0
        let startCh = if hintChannel != 0U {
            hintChannel
        } else {
            ScanChannelAt(0)
        }
        DeriveOrLoadCachedPmk(_cfgSsid, ssidLen, _cfgPsk, pskLen, _pmkTmp, true)
        if IwlAx211Hardware.HardwareDetected && IwlAx211Hardware.FirmwareReady {
            IwlAx211Hardware.ResetApAssociation(_tscHz)
        }
        if Ieee80211Station.ConfigureTarget(_cfgSsid, 0, ssidLen, _pmkTmp, startCh, _activeMac48) {
            _lastScanRetryTsc = nowTsc
            _stateEnteredTsc = nowTsc
            _trackedState = Ieee80211Station.State
        }
    }

    /// Advances the physical radio to the next channel in the 37-channel 2.4 GHz and 5 GHz sweep, transmitting an active Probe Request on non-DFS channels.
    private func AdvanceDualBandScanChannel() void {
        var nextCh uint16 = 1U
        if _configuredHintChannel != 0U && _hintDwellsRemaining > 0 {
            nextCh = _configuredHintChannel
            _hintDwellsRemaining = _hintDwellsRemaining - 1
        } else {
            _scanIdx = _scanIdx + 1
            if _scanIdx >= 37 {
                _scanIdx = 0
                if _configuredHintChannel != 0U {
                    _hintDwellsRemaining = 2
                }
            }
            nextCh = ScanChannelAt(_scanIdx)
        }
        Ieee80211Station.ActiveChannel = nextCh
        if !IsDfsChannel(nextCh) {
            Ieee80211Station.RequeueActiveProbe()
        }
    }

    /// Returns true when <paramref name="ch"/> falls in the 5 GHz DFS passive-only range (`52..144`).
    /// @param ch 802.11 channel number.
    /// @returns True for DFS channels requiring passive Beacon discovery first.
    private func IsDfsChannel(ch uint16) bool -> ch >= 52U && ch <= 144U

    /// Maps scan index (`0..36`) to the ordered 2.4 GHz and 5 GHz channel table prioritizing primary non-DFS channels first.
    /// @param idx Scan table index (`0..36`).
    /// @returns IEEE 802.11 channel number.
    private func ScanChannelAt(idx int32) uint16 {
        if idx == 0 {
            return 1U
        }
        if idx == 1 {
            return 6U
        }
        if idx == 2 {
            return 11U
        }
        if idx == 3 {
            return 36U
        }
        if idx == 4 {
            return 40U
        }
        if idx == 5 {
            return 44U
        }
        if idx == 6 {
            return 48U
        }
        if idx == 7 {
            return 149U
        }
        if idx == 8 {
            return 153U
        }
        if idx == 9 {
            return 157U
        }
        if idx == 10 {
            return 161U
        }
        if idx == 11 {
            return 165U
        }
        if idx == 12 {
            return 2U
        }
        if idx == 13 {
            return 3U
        }
        if idx == 14 {
            return 4U
        }
        if idx == 15 {
            return 5U
        }
        if idx == 16 {
            return 7U
        }
        if idx == 17 {
            return 8U
        }
        if idx == 18 {
            return 9U
        }
        if idx == 19 {
            return 10U
        }
        if idx == 20 {
            return 12U
        }
        if idx == 21 {
            return 13U
        }
        if idx == 22 {
            return 52U
        }
        if idx == 23 {
            return 56U
        }
        if idx == 24 {
            return 60U
        }
        if idx == 25 {
            return 64U
        }
        if idx == 26 {
            return 100U
        }
        if idx == 27 {
            return 104U
        }
        if idx == 28 {
            return 108U
        }
        if idx == 29 {
            return 112U
        }
        if idx == 30 {
            return 116U
        }
        if idx == 31 {
            return 120U
        }
        if idx == 32 {
            return 124U
        }
        if idx == 33 {
            return 128U
        }
        if idx == 34 {
            return 132U
        }
        if idx == 35 {
            return 136U
        }
        if idx == 36 {
            return 140U
        }
        return 144U
    }

    /// Reads and parses `/apps/basalt.iwlwifi/data/wifi.cfg` supporting line-oriented `key=value` entries (including spaces and optional quotes) as well as single-line whitespace-delimited tokens.
    /// @param outSsidLen Receives parsed SSID byte length (0 if absent).
    /// @param outPskLen Receives parsed passphrase byte length (0 if absent).
    /// @param outChannel Receives parsed channel hint (`0` when unspecified for automatic dual-band scan).
    /// @param outRawHash Receives a 64-bit FNV-1a hash of the raw file bytes for hot-reload change detection.
    private func LoadWifiConfig(
        out outSsidLen int32,
        out outPskLen int32,
        out outChannel uint16,
        out outRawHash uint64
    ) void {
        outSsidLen = 0
        outPskLen = 0
        outChannel = 0U
        outRawHash = 0UL
        let n = ReadAppSmallFile("/data/wifi.cfg", _simBuf, 512)
        if n <= 0 {
            return
        }
        var hash uint64 = 0xCBF29CE484222325UL
        var hIdx int32 = 0
        while hIdx < n {
            hash = (hash ^ uint64(_simBuf[hIdx])) * 0x00000100000001B3UL
            hIdx = hIdx + 1
        }
        outRawHash = hash

        var pos int32 = 0
        while pos < n {
            let lineStart = pos
            while pos < n && _simBuf[pos] != 0x0AU && _simBuf[pos] != 0x0DU {
                pos = pos + 1
            }
            let lineEnd = pos
            while pos < n && (_simBuf[pos] == 0x0AU || _simBuf[pos] == 0x0DU) {
                pos = pos + 1
            }
            var trimStart = lineStart
            var trimEnd = lineEnd
            while trimStart < trimEnd && (_simBuf[trimStart] == 0x20U || _simBuf[trimStart] == 0x09U) {
                trimStart = trimStart + 1
            }
            while trimEnd > trimStart && (_simBuf[trimEnd - 1] == 0x20U || _simBuf[trimEnd - 1] == 0x09U) {
                trimEnd = trimEnd - 1
            }
            if trimStart >= trimEnd || _simBuf[trimStart] == 0x23U {
                continue
            }
            var eqCount int32 = 0
            var firstEq int32 = -1
            var inQ = false
            var scan = trimStart
            while scan < trimEnd {
                let ch = _simBuf[scan]
                if ch == 0x22U {
                    inQ = !inQ
                } else if !inQ && (ch == 0x3DU || ch == 0x3AU) {
                    if firstEq < 0 {
                        firstEq = scan
                    }
                    eqCount = eqCount + 1
                }
                scan = scan + 1
            }
            if eqCount == 1 && firstEq > trimStart && (firstEq + 1) < trimEnd {
                ApplyWifiCfgKeyValue(
                    trimStart,
                    firstEq - trimStart,
                    firstEq + 1,
                    trimEnd - (firstEq + 1),
                    ref outSsidLen,
                    ref outPskLen,
                    ref outChannel
                )
            } else {
                var tok = trimStart
                while tok < trimEnd {
                    while tok < trimEnd && IsCfgDelimiter(_simBuf[tok]) {
                        tok = tok + 1
                    }
                    if tok >= trimEnd {
                        break
                    }
                    let tStart = tok
                    var tokQuoted = false
                    while tok < trimEnd {
                        let b = _simBuf[tok]
                        if b == 0x22U {
                            tokQuoted = !tokQuoted
                            tok = tok + 1
                        } else if !tokQuoted && IsCfgDelimiter(b) {
                            break
                        } else {
                            tok = tok + 1
                        }
                    }
                    let tEnd = tok
                    var eq int32 = -1
                    var k = tStart
                    while k < tEnd {
                        if _simBuf[k] == 0x3DU || _simBuf[k] == 0x3AU {
                            eq = k
                            break
                        }
                        k = k + 1
                    }
                    if eq > tStart && (eq + 1) < tEnd {
                        ApplyWifiCfgKeyValue(
                            tStart,
                            eq - tStart,
                            eq + 1,
                            tEnd - (eq + 1),
                            ref outSsidLen,
                            ref outPskLen,
                            ref outChannel
                        )
                    }
                }
            }
        }
    }

    /// Applies one parsed `wifi.cfg` key/value slice, stripping optional matching double quotes around the value.
    /// @param keyOff Byte offset of the key inside <see cref="_simBuf"/>.
    /// @param keyLen Byte length of the key.
    /// @param rawValOff Byte offset of the value inside <see cref="_simBuf"/>.
    /// @param rawValLen Byte length of the value.
    /// @param outSsidLen Updated SSID byte length.
    /// @param outPskLen Updated passphrase byte length.
    /// @param outChannel Updated optional channel hint.
    private func ApplyWifiCfgKeyValue(
        keyOff int32,
        keyLen int32,
        rawValOff int32,
        rawValLen int32,
        ref outSsidLen int32,
        ref outPskLen int32,
        ref outChannel uint16
    ) void {
        var kOff = keyOff
        var kLen = keyLen
        while kLen > 0 && (_simBuf[kOff] == 0x20U || _simBuf[kOff] == 0x09U) {
            kOff = kOff + 1
            kLen = kLen - 1
        }
        while kLen > 0 && (_simBuf[kOff + kLen - 1] == 0x20U || _simBuf[kOff + kLen - 1] == 0x09U) {
            kLen = kLen - 1
        }
        var valOff = rawValOff
        var valLen = rawValLen
        while valLen > 0 && (_simBuf[valOff] == 0x20U || _simBuf[valOff] == 0x09U) {
            valOff = valOff + 1
            valLen = valLen - 1
        }
        while valLen > 0 && (_simBuf[valOff + valLen - 1] == 0x20U || _simBuf[valOff + valLen - 1] == 0x09U) {
            valLen = valLen - 1
        }
        if valLen >= 2 && _simBuf[valOff] == 0x22U && _simBuf[valOff + valLen - 1] == 0x22U {
            valOff = valOff + 1
            valLen = valLen - 2
        }
        if valLen <= 0 {
            return
        }
        if MatchAscii(_simBuf, kOff, kLen, "ssid") && valLen <= 32 {
            var i int32 = 0
            while i < valLen {
                _cfgSsid[i] = _simBuf[valOff + i]
                i = i + 1
            }
            outSsidLen = valLen
        } else if (
            MatchAscii(_simBuf, kOff, kLen, "psk") ||
                MatchAscii(_simBuf, kOff, kLen, "pass") ||
                MatchAscii(_simBuf, kOff, kLen, "passphrase")
        ) &&
            valLen <= 63 {
            var i int32 = 0
            while i < valLen {
                _cfgPsk[i] = _simBuf[valOff + i]
                i = i + 1
            }
            outPskLen = valLen
        } else if MatchAscii(_simBuf, kOff, kLen, "channel") {
            let parsed = ParseSmallUint(_simBuf, valOff, valLen)
            if parsed >= 1U && parsed <= 177U {
                outChannel = uint16(parsed)
            }
        } else if MatchAscii(_simBuf, kOff, kLen, "sim_bridge") {
            _cfgSimBridge = ParseSmallUint(_simBuf, valOff, valLen) != 0U
        }
    }

    /// Reads up to <paramref name="maxBytes"/> of a small file from the scoped `/apps/basalt.iwlwifi` FS session.
    /// @param relPath Relative path inside `/apps/basalt.iwlwifi` (for example `"/data/wifi.cfg"`).
    /// @param dst Destination byte array.
    /// @param maxBytes Maximum bytes to read (`<= 4096`).
    /// @returns Number of bytes read, or 0 if not found.
    private func ReadAppSmallFile(relPath string, dst[]uint8, maxBytes int32) int32 {
        if !WriteRingLiteral(AppFsRingBase, relPath) {
            return 0
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let lSt = SipServiceProtocol.CallSessionBlocking(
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
            uint64(relPath.Length),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if lSt != SipServiceProtocol.RpcOk || r0 == 0UL || (r2 & 0xFFFFUL) != 2UL {
            return 0
        }
        let ino = r0
        var vmo uint64 = 0UL
        var rwGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out vmo) != 0L || SipAbi.VmoGrant(vmo, rwRights, out rwGrant) != 0L {
            if vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            return 0
        }
        if !SipServiceProtocol.SendHandleBlocking(_appFsEp, rwGrant) {
            let _ = SipAbi.CapRevoke(rwGrant, 1UL)
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            return 0
        }
        let rSt = SipServiceProtocol.CallSessionBlocking(
            _appFsEp,
            AppFsRingBase,
            SipServiceProtocol.FsOpReadRange,
            0U,
            NextReqId(),
            ino,
            0UL,
            uint64(maxBytes),
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        var got int32 = 0
        if rSt == SipServiceProtocol.RpcOk && r0 > 0UL && SipAbi.VmoMap(
            0UL,
            vmo,
            ScratchVaddr,
            0UL,
            4096UL,
            SipAbi.ProtRead,
            out mapped
        ) == 0L {
            got = if int32(r0) > maxBytes {
                maxBytes
            } else {
                int32(r0)
            }
            var i int32 = 0
            while i < got {
                dst[i] = SipAbi.ReadU8(ScratchVaddr + uint64(i))
                i = i + 1
            }
            let _ = SipAbi.VmoUnmap(0UL, vmo, ScratchVaddr, 0UL, 4096UL)
        }
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        return got
    }

    /// Writes the status header and live hardware, firmware, and IEEE 802.11 station telemetry into `/apps/basalt.iwlwifi/data/status.txt`.
    private func PersistStatusMarker() void {
        var p int32 = 0
        AppendStatusLit(ref p, "IWLWIFI_OK_AX211_WPA2_CCMP\n")
        AppendStatusLit(ref p, "vid_did=0x")
        AppendStatusHex(ref p, uint64(IwlAx211Hardware.LeasedVidDid), 8)
        AppendStatusLit(ref p, "\nhw_rev=0x")
        AppendStatusHex(ref p, uint64(IwlAx211Hardware.HwRev), 8)
        AppendStatusLit(ref p, "\nhw_rf=0x")
        AppendStatusHex(ref p, uint64(IwlAx211Hardware.HwRfId), 8)
        AppendStatusLit(ref p, "\nmac=")
        AppendStatusMac(ref p, _activeMac48)
        AppendStatusLit(ref p, "\nucode_full=")
        AppendStatusU64(
            ref p,
            if IwlAx211Firmware.FullUcodeLoaded {
                1UL
            } else {
                0UL
            }
        )
        AppendStatusLit(ref p, "\npnvm=")
        AppendStatusU64(
            ref p,
            if IwlAx211Firmware.PnvmLoaded {
                1UL
            } else {
                0UL
            }
        )
        AppendStatusLit(ref p, "\npnvm_ok=")
        AppendStatusU64(
            ref p,
            if IwlAx211Hardware.PnvmInitOk {
                1UL
            } else {
                0UL
            }
        )
        AppendStatusLit(ref p, "\ninit_ok=")
        AppendStatusU64(
            ref p,
            if IwlAx211Hardware.InitCompleteOk {
                1UL
            } else {
                0UL
            }
        )
        AppendStatusLit(ref p, "\nfw_ready=")
        AppendStatusU64(
            ref p,
            if IwlAx211Hardware.FirmwareReady {
                1UL
            } else {
                0UL
            }
        )
        AppendStatusLit(ref p, "\nbridge=")
        AppendStatusU64(
            ref p,
            if _netBridgeAttached {
                1UL
            } else {
                0UL
            }
        )
        AppendStatusLit(ref p, "\nstate=")
        AppendStatusLit(ref p, DescribeStationState(Ieee80211Station.State))
        AppendStatusLit(ref p, "\nchannel=")
        AppendStatusU64(ref p, uint64(Ieee80211Station.ActiveChannel))
        AppendStatusLit(ref p, "\neapol_ok=")
        AppendStatusU64(ref p, Ieee80211Station.EapolCompletions)
        AppendStatusLit(ref p, "\nhw_rx=")
        AppendStatusU64(ref p, IwlAx211Hardware.HwRxMpdus)
        AppendStatusLit(ref p, "\nhw_tx=")
        AppendStatusU64(ref p, IwlAx211Hardware.HwTxMpdus)
        AppendStatusLit(ref p, "\nprobe_st=")
        AppendStatusI64(ref p, int64(IwlAx211Hardware.LastAcquireStatus))
        AppendStatusLit(ref p, "\nbar0_sz=")
        AppendStatusU64(ref p, IwlAx211Hardware.LastBar0Bytes)
        AppendStatusLit(ref p, "\nmap_st=")
        AppendStatusI64(ref p, IwlAx211Hardware.LastMapStatus)
        AppendStatusLit(ref p, "\nirq_st=")
        AppendStatusI64(ref p, IwlAx211Hardware.LastIrqStatus)
        AppendStatusLit(ref p, "\nboot_stg=0x")
        AppendStatusHex(ref p, uint64(IwlAx211Hardware.LastBootStage), 8)
        AppendStatusLit(ref p, "\nipc_st=0x")
        AppendStatusHex(ref p, uint64(IwlAx211Hardware.LastIpcStatus), 8)
        AppendStatusLit(ref p, "\ncsr_int=0x")
        AppendStatusHex(ref p, uint64(IwlAx211Hardware.LastCsrInt), 8)
        AppendStatusLit(ref p, "\nstep=")
        AppendStatusU64(ref p, uint64(IwlAx211Hardware.LastBringUpStep))
        AppendStatusLit(ref p, "\ncmd_err=0x")
        AppendStatusHex(ref p, uint64(IwlAx211Hardware.LastCmdErr), 8)
        AppendStatusLit(ref p, "\nfirst_err=0x")
        AppendStatusHex(ref p, uint64(IwlAx211Hardware.FirstCmdErr), 8)
        AppendStatusLit(ref p, "\nsw_cmd=0x")
        AppendStatusHex(ref p, uint64(IwlAx211Hardware.FwSwErrCmd), 8)
        AppendStatusLit(ref p, "\nfw_err=0x")
        AppendStatusHex(ref p, uint64(IwlAx211Hardware.FwAssertId), 8)
        AppendStatusLit(ref p, "\nfw_pc=0x")
        AppendStatusHex(ref p, uint64(IwlAx211Hardware.FwAssertPc), 8)
        AppendStatusLit(ref p, "\nfw_hcmd=0x")
        AppendStatusHex(ref p, uint64(IwlAx211Hardware.FwAssertCmd), 8)
        AppendStatusLit(ref p, "\naux_q=")
        AppendStatusU64(ref p, uint64(IwlAx211Hardware.AuxQueueId))
        AppendStatusLit(ref p, "\nroc_ok=")
        AppendStatusU64(ref p, uint64(IwlAx211Hardware.RocStartCount))
        AppendStatusLit(ref p, "\ntx_st=0x")
        AppendStatusHex(ref p, uint64(IwlAx211Hardware.LastTxStatus), 4)
        AppendStatusLit(ref p, "\nbssid=")
        if Ieee80211Station.HasBssid {
            Ieee80211Station.CopyApBssid(_bssidStatusBuf)
            let bssid48 = uint64(_bssidStatusBuf[0]) |
            (uint64(_bssidStatusBuf[1]) << 8) |
            (uint64(_bssidStatusBuf[2]) << 16) |
            (uint64(_bssidStatusBuf[3]) << 24) |
            (uint64(_bssidStatusBuf[4]) << 32) |
            (uint64(_bssidStatusBuf[5]) << 40)
            AppendStatusMac(ref p, bssid48)
        } else {
            AppendStatusLit(ref p, "none")
        }
        AppendStatusLit(ref p, "\ntries=")
        AppendStatusU64(ref p, uint64(_rapidBootTries))
        AppendStatusLit(ref p, "\n")
        _lastPersistedState = Ieee80211Station.State
        _lastStatusPersistTsc = SipAbi.ReadTsc()
        WriteDataFile("status.txt", _statusBuf, p)
    }

    /// Checks and updates `/apps/basalt.iwlwifi/data/boot.try` so repeated rapid Ring-0 hardware faults within the same boot stop after 3 attempts instead of looping indefinitely.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    /// @param outAllowBringUp Receives true when hardware firmware bring-up may proceed.
    /// @param outRapidTries Receives the rapid-attempt counter after this check.
    private func CheckAndRecordBootAttempt(tscHz uint64, out outAllowBringUp bool, out outRapidTries uint32) void {
        outAllowBringUp = true
        outRapidTries = 0U
        if _appFsEp == 0UL || _dataDirIno == 0U {
            return
        }
        let nowTsc = SipAbi.ReadTsc()
        var prevTries uint32 = 0U
        if ReadAppSmallFile("/data/boot.try", _bootTryBuf, 16) == 16 {
            let prevTsc = SipServiceProtocol.ReadU64Le(_bootTryBuf, 0)
            let storedTries = uint32(SipServiceProtocol.ReadU64Le(_bootTryBuf, 8) & 0xFFFFFFFFUL)
            let windowTicks = tscHz * 8UL
            if nowTsc >= prevTsc && (nowTsc - prevTsc) <= windowTicks {
                prevTries = storedTries
            }
        }
        if prevTries >= 3U {
            outAllowBringUp = false
            outRapidTries = prevTries
            return
        }
        let nextTries = prevTries + 1U
        SipServiceProtocol.WriteU64Le(_bootTryBuf, 0, nowTsc)
        SipServiceProtocol.WriteU64Le(_bootTryBuf, 8, uint64(nextTries))
        WriteDataFile("boot.try", _bootTryBuf, 16)
        outAllowBringUp = true
        outRapidTries = nextTries
    }

    /// Resets the rapid hardware-fault counter in `/apps/basalt.iwlwifi/data/boot.try` after `BringUpFirmware` returns normally.
    private func ClearBootAttemptGuard() void {
        if _appFsEp == 0UL || _dataDirIno == 0U {
            return
        }
        SipServiceProtocol.WriteU64Le(_bootTryBuf, 0, 0UL)
        SipServiceProtocol.WriteU64Le(_bootTryBuf, 8, 0UL)
        WriteDataFile("boot.try", _bootTryBuf, 16)
    }

    /// Returns a concise ASCII state name for an <see cref="Ieee80211Station"/> state code.
    /// @param st Station state constant.
    /// @returns Lowercase ASCII state label.
    private func DescribeStationState(st uint32) string {
        if st == Ieee80211Station.StateScanning {
            return "scanning"
        }
        if st == Ieee80211Station.StateAuthSent {
            return "auth_sent"
        }
        if st == Ieee80211Station.StateAssocSent {
            return "assoc_sent"
        }
        if st == Ieee80211Station.StateEapolWaitM1 {
            return "eapol_m1"
        }
        if st == Ieee80211Station.StateEapolWaitM3 {
            return "eapol_m3"
        }
        if st == Ieee80211Station.StateConnected {
            return "connected"
        }
        return "idle"
    }

    /// Appends an ASCII literal string into <see cref="_statusBuf"/> bounded by 1024 bytes.
    /// @param pos In/out write cursor inside <see cref="_statusBuf"/>.
    /// @param lit ASCII literal string to append.
    private func AppendStatusLit(ref pos int32, lit string) void {
        var i int32 = 0
        while i < lit.Length && pos < 1024 {
            _statusBuf[pos] = uint8(lit[i])
            pos = pos + 1
            i = i + 1
        }
    }

    /// Appends a base-10 unsigned integer into <see cref="_statusBuf"/> without heap allocations.
    /// @param pos In/out write cursor inside <see cref="_statusBuf"/>.
    /// @param val Unsigned 64-bit integer value.
    private func AppendStatusU64(ref pos int32, val uint64) void {
        if val == 0UL {
            if pos < 1024 {
                _statusBuf[pos] = 0x30U
                pos = pos + 1
            }
            return
        }
        var div uint64 = 1UL
        while (val / div) >= 10UL {
            div = div * 10UL
        }
        while div > 0UL && pos < 1024 {
            let d = (val / div) % 10UL
            _statusBuf[pos] = uint8(0x30UL + d)
            pos = pos + 1
            div = div / 10UL
        }
    }

    /// Appends a base-10 signed integer into <see cref="_statusBuf"/> without heap allocations.
    /// @param pos In/out write cursor inside <see cref="_statusBuf"/>.
    /// @param val Signed 64-bit integer value.
    private func AppendStatusI64(ref pos int32, val int64) void {
        if val < 0L {
            if pos < 1024 {
                _statusBuf[pos] = 0x2DU
                pos = pos + 1
            }
            AppendStatusU64(ref pos, uint64(0L - val))
        } else {
            AppendStatusU64(ref pos, uint64(val))
        }
    }

    /// Appends a fixed-width uppercase hexadecimal value into <see cref="_statusBuf"/>.
    /// @param pos In/out write cursor inside <see cref="_statusBuf"/>.
    /// @param val Unsigned 64-bit value.
    /// @param digits Number of hex digits to emit.
    private func AppendStatusHex(ref pos int32, val uint64, digits int32) void {
        var d = digits - 1
        while d >= 0 && pos < 1024 {
            let nib = uint32((val >> (d * 4)) & 0xFUL)
            _statusBuf[pos] = if nib < 10U {
                uint8(0x30U + nib)
            } else {
                uint8(0x41U + (nib - 10U))
            }
            pos = pos + 1
            d = d - 1
        }
    }

    /// Appends a colon-separated 6-byte Ethernet MAC address into <see cref="_statusBuf"/>.
    /// @param pos In/out write cursor inside <see cref="_statusBuf"/>.
    /// @param mac48 Little-endian packed 48-bit MAC address.
    private func AppendStatusMac(ref pos int32, mac48 uint64) void {
        var b int32 = 0
        while b < 6 {
            if b > 0 && pos < 1024 {
                _statusBuf[pos] = 0x3AU
                pos = pos + 1
            }
            let octet = (mac48 >> (b * 8)) & 0xFFUL
            AppendStatusHex(ref pos, octet, 2)
            b = b + 1
        }
    }

    /// Writes a small byte slice into `/apps/basalt.iwlwifi/data/<leafName>`.
    /// @param leafName File name inside `/apps/basalt.iwlwifi/data/`.
    /// @param data Source payload byte array.
    /// @param len Byte length (`1..4096`).
    private func WriteDataFile(leafName string, data[]uint8, len int32) void {
        if len <= 0 || len > 4096 || _appFsEp == 0UL || _dataDirIno == 0U {
            return
        }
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
        while i < len {
            SipAbi.WriteU8(ScratchVaddr + uint64(i), data[i])
            i = i + 1
        }
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, vmo, ScratchVaddr, 0UL, 4096UL)
        if SipAbi.VmoGrant(vmo, roRights, out roGrant) != 0L ||
            !WriteRingLiteral(AppFsRingBase, leafName) ||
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
            uint64(len),
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(leafName.Length),
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipAbi.CapRevoke(vmo, 1UL)
    }

    /// Resolves the `/data` subdirectory inode inside the service's scoped `/apps/basalt.iwlwifi` FS.ROOT session.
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

    /// Returns true when <paramref name="b"/> is a whitespace or line delimiter in `wifi.cfg`.
    /// @param b ASCII byte to inspect.
    /// @returns True for space, tab, CR, or LF.
    private func IsCfgDelimiter(b uint8) bool -> b == 0x20U || b == 0x09U || b == 0x0AU || b == 0x0DU

    /// Returns true when a byte slice matches an ASCII literal exactly.
    /// @param buf Source byte array.
    /// @param off Starting offset in <paramref name="buf"/>.
    /// @param len Slice byte length.
    /// @param lit Expected ASCII string literal.
    /// @returns True on exact byte match.
    private func MatchAscii(buf[]uint8, off int32, len int32, lit string) bool {
        if len != lit.Length {
            return false
        }
        var i int32 = 0
        while i < len {
            if buf[off + i] != uint8(lit[i]) {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Parses a short base-10 unsigned integer from an ASCII byte slice.
    /// @param buf Source byte array.
    /// @param off Starting offset.
    /// @param len Slice length.
    /// @returns Parsed unsigned integer, or 0 on non-digit input.
    private func ParseSmallUint(buf[]uint8, off int32, len int32) uint32 {
        var acc uint32 = 0U
        var i int32 = 0
        while i < len {
            let b = buf[off + i]
            if b < 0x30U || b > 0x39U {
                return 0U
            }
            acc = (acc * 10U) + uint32(b - 0x30U)
            i = i + 1
        }
        return acc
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

    /// Releases all client sessions, NET.EXE bridge, AX211 hardware DMA/BAR0/IRQ handles, firmware VMOs, and bootstrap resources cleanly.
    /// @param ctrlRingVmo Supervisor control ring VMO grant.
    /// @param dirRingVmo Filtered SUP.DIR ring VMO grant.
    /// @param appFsRingVmo Scoped `/apps/basalt.iwlwifi` FS ring VMO grant, or 0.
    /// @param waitVmo WaitSetWait handle-array VMO, or 0.
    private func CleanupAndExit(ctrlRingVmo uint64, dirRingVmo uint64, appFsRingVmo uint64, waitVmo uint64) void {
        var c int32 = 0
        while c < MaxClients {
            CloseClientSlot(c)
            c = c + 1
        }
        DetachLocalNetBridge()
        IwlAx211Hardware.Shutdown()
        IwlAx211Firmware.Shutdown()
        if _pkgFsEp != 0UL {
            let _ = SipAbi.CapRevoke(_pkgFsEp, 0UL)
            _pkgFsEp = 0UL
        }
        if _pkgFsRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _pkgFsRingVmo, PkgFsRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_pkgFsRingVmo, 1UL)
            _pkgFsRingVmo = 0UL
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
