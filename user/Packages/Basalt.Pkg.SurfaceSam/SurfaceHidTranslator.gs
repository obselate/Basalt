package Basalt.Pkg.SurfaceSam

import Basalt.Sip.Common

/// Parsed keyboard, relative mouse, and precision touchpad bit layout for one Surface HID instance (`IID`).
public class SurfaceHidInstanceFormat {
    /// True when a Keyboard Application Collection was parsed or defaulted for this instance.
    public var HasKeyboard bool = false

    /// Expected Report ID for keyboard input reports (0 when unprefixed).
    public var KbdReportId uint32 = 0U

    /// True when keyboard modifier bits (usages 0xE0..0xE7) are present at <see cref="ModBitOffset"/>.
    public var HasModBits bool = false

    /// Bit offset of the 8-bit keyboard modifier bitmask.
    public var ModBitOffset uint32 = 0U

    /// Bit offset of the 8-bit keyboard usage array (6KRO).
    public var ArrayBitOffset uint32 = 0U

    /// Number of 8-bit keyboard usage array entries (0..16).
    public var ArrayCount uint32 = 0U

    /// Bit offset of the 1-bit NKRO keyboard usage bitmap.
    public var BitmapBitOffset uint32 = 0U

    /// Number of 1-bit NKRO keyboard usage bitmap bits (0..256).
    public var BitmapBitCount uint32 = 0U

    /// Starting HID Page 0x07 usage ID corresponding to bit 0 of the NKRO bitmap.
    public var BitmapUsageMin uint32 = 0U

    /// True when a Relative Mouse Application Collection was parsed or defaulted for this instance.
    public var HasMouse bool = false

    /// Expected Report ID for relative mouse input reports (0 when unprefixed).
    public var MouseReportId uint32 = 0U

    /// Bit offset of mouse button bits (Usage Page 0x09).
    public var ButtonBitOffset uint32 = 0U

    /// Number of mouse button bits (0..8).
    public var ButtonBitCount uint32 = 0U

    /// Bit offset of signed relative mouse X delta (Usage 0x30).
    public var XBitOffset uint32 = 0U

    /// Bit width of signed relative mouse X delta (8..32).
    public var XBitSize uint32 = 0U

    /// Bit offset of signed relative mouse Y delta (Usage 0x31).
    public var YBitOffset uint32 = 0U

    /// Bit width of signed relative mouse Y delta (8..32).
    public var YBitSize uint32 = 0U

    /// True when a Digitizer Precision Touchpad collection (`UP=0x0D, U=0x05`) was parsed.
    public var HasTouchpad bool = false

    /// Expected Report ID for Precision Touchpad input reports.
    public var TouchReportId uint32 = 0U

    /// Bit offset of the first finger Tip Switch bit (`UP=0x0D, U=0x42`).
    public var TouchTipBitOffset uint32 = 0U

    /// Bit offset of the physical clickpad button bit (`UP=0x09, U=0x01`), or `0xFFFFFFFFU` when absent.
    public var TouchBtnBitOffset uint32 = 0xFFFFFFFFU

    /// Bit offset of the first finger absolute X coordinate (`UP=0x01, U=0x30`).
    public var TouchXBitOffset uint32 = 0U

    /// Bit width of the first finger absolute X coordinate.
    public var TouchXBitSize uint32 = 0U

    /// Bit offset of the first finger absolute Y coordinate (`UP=0x01, U=0x31`).
    public var TouchYBitOffset uint32 = 0U

    /// Bit width of the first finger absolute Y coordinate.
    public var TouchYBitSize uint32 = 0U

    /// True when a Digitizer Device Configuration Input Mode feature report (`UP=0x0D, U=0x52`) was discovered.
    public var HasInputModeFeature bool = false

    /// Report ID of the Input Mode feature report used to request native relative Mouse mode.
    public var InputModeReportId uint8 = 0U

    /// Initializes a cleared <see cref="SurfaceHidInstanceFormat"/>.
    public init() {
        Reset()
    }

    /// Resets all keyboard, mouse, and touchpad layout fields.
    public func Reset() void {
        HasKeyboard = false
        KbdReportId = 0U
        HasModBits = false
        ModBitOffset = 0U
        ArrayBitOffset = 0U
        ArrayCount = 0U
        BitmapBitOffset = 0U
        BitmapBitCount = 0U
        BitmapUsageMin = 0U
        HasMouse = false
        MouseReportId = 0U
        ButtonBitOffset = 0U
        ButtonBitCount = 0U
        XBitOffset = 0U
        XBitSize = 0U
        YBitOffset = 0U
        YBitSize = 0U
        HasTouchpad = false
        TouchReportId = 0U
        TouchTipBitOffset = 0U
        TouchBtnBitOffset = 0xFFFFFFFFU
        TouchXBitOffset = 0U
        TouchXBitSize = 0U
        TouchYBitOffset = 0U
        TouchYBitSize = 0U
        HasInputModeFeature = false
        InputModeReportId = 0U
    }
}

/// Manages Surface SAM power-on wake, KIP detachable cover hotplug, Surface HID descriptor fetching and parsing, and HID.IN event injection.
public shared class SurfaceHidTranslator {
    /// SAM Target Category for system and power-state notifications (`SSAM_SSH_TC_SAM`).
    private const TcSam uint8 = 0x01U

    /// SAM Target Category for detachable Keyboard and Peripheral hub (`SSAM_SSH_TC_KIP`).
    private const TcKip uint8 = 0x0EU

    /// SAM Target Category for generic Surface HID input (`SSAM_SSH_TC_HID`).
    private const TcHid uint8 = 0x15U

    /// SAM Target Category for extended event registry (`SSAM_SSH_TC_REG`).
    private const TcReg uint8 = 0x21U

    /// SAM command ID for enabling events via `SSAM_EVENT_REGISTRY_SAM`.
    private const CidSamEventEnable uint8 = 0x0BU

    /// SAM command ID for display-on notification releasing latched wakeup events.
    private const CidSamDisplayOn uint8 = 0x16U

    /// SAM command ID for D0-entry notification waking the EC out of low-power mode.
    private const CidSamD0Entry uint8 = 0x34U

    /// KIP command ID for enabling events via `SSAM_EVENT_REGISTRY_KIP`.
    private const CidKipEventEnable uint8 = 0x27U

    /// KIP command ID for querying and receiving detachable cover connection state.
    private const CidKipConnection uint8 = 0x2CU

    /// Extended registry command ID for enabling events on `SSAM_EVENT_REGISTRY_REG`.
    private const CidRegEventEnable uint8 = 0x01U

    /// Surface HID command ID for sending a feature report (`SURFACE_HID_CID_SET_FEATURE_REPORT`).
    private const CidHidSetFeature uint8 = 0x03U

    /// Surface HID command ID for fetching descriptor slices (`SURFACE_HID_CID_GET_DESCRIPTOR`).
    private const CidHidGetDescriptor uint8 = 0x04U

    /// Maximum supported HID instance IDs tracked simultaneously (`IID 0..7`).
    private const MaxInstances int32 = 8

    /// Maximum HID Report Descriptor byte length fetched from the EC.
    private const MaxReportDescBytes int32 = 4096

    /// True when the KIP detachable keyboard cover is reported connected.
    public var KipConnected bool = false

    /// True when at least one Surface HID keyboard instance is configured.
    public var KeyboardReady bool = false

    /// True when at least one Surface HID mouse or touchpad instance is configured.
    public var TouchpadReady bool = false

    /// Cumulative keyboard key press events injected into HID.IN.
    public var InjectedKeys uint64 = 0UL

    /// Cumulative relative pointer motion deltas injected into HID.IN.
    public var InjectedMoves uint64 = 0UL

    /// Cumulative pointer button updates injected into HID.IN.
    public var InjectedButtons uint64 = 0UL

    /// True when the initial `CidSamD0Entry` wake command received an ACK and response.
    public var D0EntryOk bool = false

    /// True when the initial `CidSamDisplayOn` wake command received an ACK and response.
    public var DisplayOnOk bool = false

    /// Bitmask of Surface HID instance IDs (`1 << iid`) whose 9-byte HID descriptor was fetched.
    public var LoadedIidMask uint32 = 0U

    /// Bitmask of Surface HID instance IDs (`1 << iid`) whose event notification stream was enabled.
    public var RegEnabledMask uint32 = 0U

    /// True when a KIP cover attach event scheduled a 250 ms delayed HID re-enumeration.
    private var _pendingKipReenum bool = false

    /// TSC deadline at which pending KIP HID re-enumeration should execute.
    private var _kipReenumDeadlineTsc uint64 = 0UL

    /// Connected HID.IN client session channel endpoint handle, or 0.
    private var _hidEp uint64 = 0UL

    /// Mapped 4 KB HID.IN client session ring base address, or 0.
    private var _hidRingBase uint64 = 0UL

    /// Monotonic RPC request ID counter for outbound HID.IN calls.
    private var _hidReqId uint64 = 1UL

    /// True when Caps Lock toggle state is currently active.
    private var _capsLock bool = false

    /// Per-instance parsed HID formats (`IID 0..7`).
    private var _formats[]SurfaceHidInstanceFormat = [8]SurfaceHidInstanceFormat{}

    /// Per-instance 256-bit previous keyboard usage bitmap (`MaxInstances * 8` 32-bit words).
    private var _prevKeyBits[]uint32 = [64]uint32{}

    /// Reusable 256-bit current keyboard usage bitmap during decoding.
    private var _curKeyBits[]uint32 = [8]uint32{}

    /// Per-instance previous mouse/touchpad button bitmask.
    private var _prevButtons[]uint32 = [8]uint32{}

    /// Per-instance previous Precision Touchpad active-finger flag.
    private var _touchActive[]uint8 = [8]uint8{}

    /// Per-instance previous Precision Touchpad absolute X coordinate.
    private var _prevTouchX[]int32 = [8]int32{}

    /// Per-instance previous Precision Touchpad absolute Y coordinate.
    private var _prevTouchY[]int32 = [8]int32{}

    /// Reusable 4,096-byte HID Report Descriptor assembly buffer.
    private var _repDescBuf[]uint8 = [4096]uint8{}

    /// Reusable 10-byte `surface_hid_buffer_slice` request buffer.
    private var _sliceReqBuf[]uint8 = [16]uint8{}

    /// Reusable 128-byte `surface_hid_buffer_slice` response buffer.
    private var _sliceRespBuf[]uint8 = [160]uint8{}

    /// Reusable 5-byte `ssh_notification_params` request buffer.
    private var _evEnableBuf[]uint8 = [8]uint8{}

    /// Reusable 16-byte short command response buffer.
    private var _shortRespBuf[]uint8 = [16]uint8{}

    /// Reusable 2-byte feature report payload buffer.
    private var _featBuf[]uint8 = [4]uint8{}

    /// Parser global stack for Usage Page (max depth 4).
    private var _stkPage[]uint32 = [4]uint32{}

    /// Parser global stack for Report Size (max depth 4).
    private var _stkSize[]uint32 = [4]uint32{}

    /// Parser global stack for Report Count (max depth 4).
    private var _stkCount[]uint32 = [4]uint32{}

    /// Per-Report-ID running bit offset table (`0..255`) for Report Descriptor parsing.
    private var _bitPos[]uint32 = [256]uint32{}

    /// Per-Report-ID initialization flags (`0..255`) for Report Descriptor parsing.
    private var _bitInit[]uint8 = [256]uint8{}

    /// Local item usage accumulator (up to 16 entries per Main item).
    private var _usages[]uint32 = [16]uint32{}

    /// Initializes default per-instance HID formats and resets all translator state.
    public func Reset() void {
        KipConnected = false
        KeyboardReady = false
        TouchpadReady = false
        InjectedKeys = 0UL
        InjectedMoves = 0UL
        InjectedButtons = 0UL
        D0EntryOk = false
        DisplayOnOk = false
        LoadedIidMask = 0U
        RegEnabledMask = 0U
        _pendingKipReenum = false
        _kipReenumDeadlineTsc = 0UL
        _capsLock = false
        var i int32 = 0
        while i < MaxInstances {
            if _formats[i] == nil {
                _formats[i] = SurfaceHidInstanceFormat()
            } else {
                _formats[i].Reset()
            }
            _prevButtons[i] = 0U
            _touchActive[i] = 0U
            _prevTouchX[i] = 0
            _prevTouchY[i] = 0
            i = i + 1
        }
        var w int32 = 0
        while w < 64 {
            _prevKeyBits[w] = 0U
            w = w + 1
        }
        ConfigureDefaultKipFormats()
    }

    /// Binds or detaches the connected HID.IN client endpoint used for injecting translated events.
    /// @param hidEp Connected HID.IN client endpoint handle, or 0 when detached.
    /// @param hidRingBase Mapped 4 KB HID.IN session ring virtual base address.
    public func BindHidSink(hidEp uint64, hidRingBase uint64) void {
        _hidEp = hidEp
        _hidRingBase = hidRingBase
    }

    /// Wakes the physical Surface SAM EC, enables KIP hotplug notifications, and enumerates attached HID descriptors.
    /// @param tscHz Platform calibrated hardware timer frequency in Hz.
    public func InitializeHardwareSession(tscHz uint64) void {
        var rLen int32 = 0
        D0EntryOk = SshProtocol.SendRequestSync(
            TcSam,
            SshProtocol.TidSam,
            0U,
            CidSamD0Entry,
            true,
            _evEnableBuf,
            0,
            _shortRespBuf,
            16,
            out rLen,
            tscHz
        )
        DisplayOnOk = SshProtocol.SendRequestSync(
            TcSam,
            SshProtocol.TidSam,
            0U,
            CidSamDisplayOn,
            true,
            _evEnableBuf,
            0,
            _shortRespBuf,
            16,
            out rLen,
            tscHz
        )
        SshProtocol.DrainForMs(25UL, tscHz)

        _evEnableBuf[0] = TcKip
        _evEnableBuf[1] = 0x01U
        _evEnableBuf[2] = TcKip
        _evEnableBuf[3] = 0U
        _evEnableBuf[4] = 0U
        let _ = SshProtocol.SendRequestSync(
            TcSam,
            SshProtocol.TidSam,
            0U,
            CidSamEventEnable,
            true,
            _evEnableBuf,
            5,
            _shortRespBuf,
            16,
            out rLen,
            tscHz
        )

        var shouldEnumKip = true
        if SshProtocol.SendRequestSync(
            TcKip,
            SshProtocol.TidSam,
            0U,
            CidKipConnection,
            true,
            _evEnableBuf,
            0,
            _shortRespBuf,
            16,
            out rLen,
            tscHz
        ) &&
            rLen >= 1 {
            KipConnected = _shortRespBuf[0] != 0U
            shouldEnumKip = KipConnected
        }

        if shouldEnumKip {
            if !EnumerateHidTarget(SshProtocol.TidKip, tscHz) {
                let _ = EnumerateHidTarget(SshProtocol.TidSam, tscHz)
            }
        } else {
            let delayTicks = if tscHz >= 1000UL {
                (tscHz * 250UL) / 1000UL
            } else {
                500000000UL
            }
            _kipReenumDeadlineTsc = SipAbi.ReadTsc() + delayTicks
            _pendingKipReenum = true
        }
    }

    /// Executes any pending 250 ms post-attach KIP HID re-enumeration once its settle deadline has elapsed.
    /// @param tscHz Platform calibrated hardware timer frequency in Hz.
    public func TickPendingHotplug(tscHz uint64) void {
        if !_pendingKipReenum {
            return
        }
        if SipAbi.ReadTsc() >= _kipReenumDeadlineTsc {
            _pendingKipReenum = false
            let _ = EnumerateHidTarget(SshProtocol.TidKip, tscHz)
        }
    }

    /// Parses a raw HID Report Descriptor slice and applies it to <paramref name="iid"/>.
    /// @param iid Surface HID instance identifier (`0..7`).
    /// @param descBuf Source byte array containing the HID Report Descriptor.
    /// @param descLen Byte length of the HID Report Descriptor.
    /// @returns True when a Keyboard, Relative Mouse, or Precision Touchpad collection was parsed.
    public func ParseReportDescriptorForInstance(iid uint8, descBuf[]uint8, descLen int32) bool {
        let slot = int32(iid)
        if slot < 0 || slot >= MaxInstances || descLen < 6 {
            return false
        }
        let fmt = _formats[slot]
        let ok = ParseReportDescriptor(descBuf, descLen, fmt)
        if ok {
            if fmt.HasKeyboard {
                KeyboardReady = true
            }
            if fmt.HasMouse || fmt.HasTouchpad {
                TouchpadReady = true
            }
        }
        return ok
    }

    /// Dispatches an asynchronous SSH event frame from SAM or KIP (hotplug or HID input report).
    /// @param tc Target category byte (`0x0E` KIP or `0x15` HID).
    /// @param sid Source target identifier (`0x01` SAM or `0x02` KIP).
    /// @param iid Source instance identifier (`0..7`).
    /// @param cid Event command identifier (`0x2C` KIP connection or `0x00` HID input report).
    /// @param buf Backing buffer containing the event payload.
    /// @param dataOff Starting byte offset of event payload inside <paramref name="buf"/>.
    /// @param dataLen Event payload byte length.
    /// @param tscHz Platform calibrated hardware timer frequency in Hz.
    public func HandleEvent(
        tc uint8,
        sid uint8,
        iid uint8,
        cid uint8,
        buf[]uint8,
        dataOff int32,
        dataLen int32,
        tscHz uint64
    ) void {
        let _ = sid
        if tc == TcKip && cid == CidKipConnection && dataLen >= 1 {
            let nowConn = buf[dataOff] != 0U
            KipConnected = nowConn
            if nowConn {
                let delayTicks = if tscHz >= 1000UL {
                    (tscHz * 250UL) / 1000UL
                } else {
                    500000000UL
                }
                _kipReenumDeadlineTsc = SipAbi.ReadTsc() + delayTicks
                _pendingKipReenum = true
            } else {
                _pendingKipReenum = false
                ClearAllHeldInputs()
            }
            return
        }

        if tc == TcHid && cid == 0U && dataLen >= 1 {
            DecodeHidInputReport(iid, buf, dataOff, dataLen)
        }
    }

    /// Populates sensible default Type Cover KIP formats for `IID 1`, `IID 2`, and `IID 3` prior to live EC descriptor queries.
    private func ConfigureDefaultKipFormats() void {
        RestoreDefaultKipFormatForIid(1U)
        RestoreDefaultKipFormatForIid(2U)
        RestoreDefaultKipFormatForIid(3U)
    }

    /// Populates the default Surface Type Cover KIP HID layout for one specific instance identifier (`1..3`).
    /// @param iid Surface HID instance identifier (`1..3`).
    private func RestoreDefaultKipFormatForIid(iid uint8) void {
        if iid == 1U || iid == 2U {
            let k = _formats[int32(iid)]
            k.Reset()
            k.HasKeyboard = true
            k.KbdReportId = 1U
            k.HasModBits = true
            k.ModBitOffset = 8U
            k.ArrayBitOffset = 24U
            k.ArrayCount = 6U
        } else if iid == 3U {
            let m = _formats[3]
            m.Reset()
            m.HasMouse = true
            m.MouseReportId = 2U
            m.ButtonBitOffset = 8U
            m.ButtonBitCount = 5U
            m.XBitOffset = 16U
            m.XBitSize = 8U
            m.YBitOffset = 24U
            m.YBitSize = 8U
        }
    }

    /// Probes HID instances `1..6` on <paramref name="tid"/>, loads descriptors, requests mouse mode if present, and registers HID input notifications.
    /// @param tid SSH target identifier (`TidKip` or `TidSam`).
    /// @param tscHz Platform calibrated hardware timer frequency in Hz.
    /// @returns True when at least one HID instance responded and enabled events.
    private func EnumerateHidTarget(tid uint8, tscHz uint64) bool {
        var anyOk = false
        var iid uint8 = 1U
        while iid <= 6U {
            if LoadInstanceDescriptors(tid, iid, tscHz) {
                anyOk = true
            }
            iid = uint8(uint32(iid) + 1U)
        }
        return anyOk
    }

    /// Fetches the 9-byte HID descriptor and full Report Descriptor slices for `(tid, iid)`, applies Input Mode if present, and enables HID notifications.
    /// @param tid SSH target identifier (`TidKip` or `TidSam`).
    /// @param iid Surface HID instance identifier (`1..6`).
    /// @param tscHz Platform calibrated hardware timer frequency in Hz.
    /// @returns True when descriptors loaded and HID events were enabled.
    private func LoadInstanceDescriptors(tid uint8, iid uint8, tscHz uint64) bool {
        var rLen int32 = 0
        if !FetchDescriptorEntry(tid, iid, 0U, _shortRespBuf, 9, out rLen, tscHz) || rLen < 9 {
            return false
        }
        if _shortRespBuf[0] != 9U || _shortRespBuf[1] != 0x21U || _shortRespBuf[6] != 0x22U {
            return false
        }
        LoadedIidMask = LoadedIidMask | (1U << int32(iid))
        let repDescLen = int32(_shortRespBuf[7]) | (int32(_shortRespBuf[8]) << 8)
        var parsedOk = false
        if repDescLen >= 6 && repDescLen <= MaxReportDescBytes {
            var gotDescLen int32 = 0
            if FetchDescriptorEntry(tid, iid, 1U, _repDescBuf, repDescLen, out gotDescLen, tscHz) &&
                gotDescLen == repDescLen {
                parsedOk = ParseReportDescriptorForInstance(iid, _repDescBuf, gotDescLen)
            }
        }

        let fmt = _formats[int32(iid)]
        if !parsedOk && tid == SshProtocol.TidKip {
            RestoreDefaultKipFormatForIid(iid)
            if fmt.HasKeyboard {
                KeyboardReady = true
            }
            if fmt.HasMouse || fmt.HasTouchpad {
                TouchpadReady = true
            }
        }
        if parsedOk && fmt.HasInputModeFeature && fmt.InputModeReportId != 0U {
            _featBuf[0] = fmt.InputModeReportId
            _featBuf[1] = 0x00U
            var featRespLen int32 = 0
            let _ = SshProtocol.SendRequestSync(
                TcHid,
                tid,
                iid,
                CidHidSetFeature,
                false,
                _featBuf,
                2,
                _shortRespBuf,
                16,
                out featRespLen,
                tscHz
            )
        }

        _evEnableBuf[0] = TcHid
        _evEnableBuf[1] = 0x00U
        _evEnableBuf[2] = TcHid
        _evEnableBuf[3] = 0U
        _evEnableBuf[4] = iid
        var evRespLen int32 = 0
        var regOk = SshProtocol.SendRequestSync(
            TcReg,
            tid,
            0U,
            CidRegEventEnable,
            true,
            _evEnableBuf,
            5,
            _shortRespBuf,
            16,
            out evRespLen,
            tscHz
        )
        if !regOk && tid == SshProtocol.TidKip {
            regOk = SshProtocol.SendRequestSync(
                TcKip,
                SshProtocol.TidKip,
                0U,
                CidKipEventEnable,
                true,
                _evEnableBuf,
                5,
                _shortRespBuf,
                16,
                out evRespLen,
                tscHz
            )
        }
        if regOk {
            RegEnabledMask = RegEnabledMask | (1U << int32(iid))
        }
        SshProtocol.DrainForMs(3UL, tscHz)
        return parsedOk || fmt.HasKeyboard || fmt.HasMouse || fmt.HasTouchpad
    }

    /// Fetches a Surface HID descriptor entry (`0` = HID descriptor, `1` = Report Descriptor) in 118-byte (`0x76`) slices.
    /// @param tid SSH target identifier.
    /// @param iid Surface HID instance identifier.
    /// @param entry Descriptor entry selector (`0`, `1`, or `2`).
    /// @param dst Destination byte array.
    /// @param expectedLen Expected total descriptor length in bytes.
    /// @param outLen Receives total copied byte length.
    /// @param tscHz Platform calibrated hardware timer frequency in Hz.
    /// @returns True when slices completed cleanly.
    private func FetchDescriptorEntry(
        tid uint8,
        iid uint8,
        entry uint8,
        dst[]uint8,
        expectedLen int32,
        out outLen int32,
        tscHz uint64
    ) bool {
        outLen = 0
        let chunkMax int32 = 0x76
        var offset int32 = 0
        var sliceIter int32 = 0
        while offset < expectedLen && sliceIter < 48 {
            _sliceReqBuf[0] = entry
            _sliceReqBuf[1] = uint8(offset & 0xFF)
            _sliceReqBuf[2] = uint8((offset >> 8) & 0xFF)
            _sliceReqBuf[3] = uint8((offset >> 16) & 0xFF)
            _sliceReqBuf[4] = uint8((offset >> 24) & 0xFF)
            _sliceReqBuf[5] = uint8(chunkMax & 0xFF)
            _sliceReqBuf[6] = uint8((chunkMax >> 8) & 0xFF)
            _sliceReqBuf[7] = 0U
            _sliceReqBuf[8] = 0U
            _sliceReqBuf[9] = 0U

            var respBytes int32 = 0
            if !SshProtocol.SendRequestSync(
                TcHid,
                tid,
                iid,
                CidHidGetDescriptor,
                true,
                _sliceReqBuf,
                10,
                _sliceRespBuf,
                128,
                out respBytes,
                tscHz
            ) ||
                respBytes < 10 {
                return false
            }

            let rxOff = int32(_sliceRespBuf[1]) | (int32(_sliceRespBuf[2]) << 8) | (int32(_sliceRespBuf[3]) << 16)
            let rxLen = int32(_sliceRespBuf[5]) | (int32(_sliceRespBuf[6]) << 8) | (int32(_sliceRespBuf[7]) << 16)
            let isEnd = _sliceRespBuf[9] != 0U
            if rxOff < 0 || rxOff > expectedLen || rxLen < 0 || rxLen > chunkMax || (10 + rxLen) > respBytes {
                return false
            }
            var copyLen = rxLen
            if (rxOff + copyLen) > expectedLen {
                copyLen = expectedLen - rxOff
            }
            var i int32 = 0
            while i < copyLen {
                dst[rxOff + i] = _sliceRespBuf[10 + i]
                i = i + 1
            }
            offset = rxOff + copyLen
            if isEnd || copyLen == 0 {
                break
            }
            sliceIter = sliceIter + 1
        }
        outLen = offset
        return offset > 0
    }

    /// Parses a USB HID 1.11 Report Descriptor into keyboard, relative mouse, precision touchpad, and Input Mode feature fields.
    /// @param desc Source HID Report Descriptor byte array.
    /// @param descLen Byte length of <paramref name="desc"/>.
    /// @param fmt Target <see cref="SurfaceHidInstanceFormat"/> populated in place.
    /// @returns True when at least one supported input collection was extracted.
    private func ParseReportDescriptor(desc[]uint8, descLen int32, fmt SurfaceHidInstanceFormat) bool {
        fmt.Reset()
        var z int32 = 0
        while z < 256 {
            _bitPos[z] = 0U
            _bitInit[z] = 0U
            z = z + 1
        }

        var stkDepth int32 = 0
        var usagePage uint32 = 0U
        var reportSize uint32 = 0U
        var reportCount uint32 = 0U
        var curReportId uint32 = 0U
        var colDepth uint32 = 0U
        var appKind uint32 = 0U

        var usageCount int32 = 0
        var usageMin uint32 = 0U
        var hasRange = false

        var pos int32 = 0
        while pos < descLen {
            let hdr = uint32(desc[pos])
            pos = pos + 1
            if hdr == 0xFEU {
                if pos + 2 > descLen {
                    break
                }
                let longLen = int32(desc[pos])
                pos = pos + 2 + longLen
                continue
            }

            let sizeCode = hdr & 3U
            let dataBytes int32 = if sizeCode == 3U {
                4
            } else {
                int32(sizeCode)
            }
            if pos + dataBytes > descLen {
                break
            }

            var uVal uint32 = 0U
            if dataBytes == 1 {
                uVal = uint32(desc[pos])
            } else if dataBytes == 2 {
                uVal = uint32(desc[pos]) | (uint32(desc[pos + 1]) << 8)
            } else if dataBytes == 4 {
                uVal = uint32(desc[pos]) |
                (uint32(desc[pos + 1]) << 8) |
                (uint32(desc[pos + 2]) << 16) |
                (uint32(desc[pos + 3]) << 24)
            }
            pos = pos + dataBytes

            let tagType = hdr & 0xFCU
            if tagType == 0x04U {
                usagePage = uVal
            } else if tagType == 0x74U {
                reportSize = uVal
            } else if tagType == 0x94U {
                reportCount = uVal
            } else if tagType == 0x84U {
                curReportId = uVal & 0xFFU
            } else if tagType == 0xA4U {
                if stkDepth < 4 {
                    _stkPage[stkDepth] = usagePage
                    _stkSize[stkDepth] = reportSize
                    _stkCount[stkDepth] = reportCount
                    stkDepth = stkDepth + 1
                }
            } else if tagType == 0xB4U {
                if stkDepth > 0 {
                    stkDepth = stkDepth - 1
                    usagePage = _stkPage[stkDepth]
                    reportSize = _stkSize[stkDepth]
                    reportCount = _stkCount[stkDepth]
                }
            } else if tagType == 0x08U {
                if usageCount < 16 {
                    _usages[usageCount] = uVal & 0xFFFFU
                    usageCount = usageCount + 1
                }
            } else if tagType == 0x18U {
                usageMin = uVal & 0xFFFFU
                hasRange = true
            } else if tagType == 0x28U {
                hasRange = true
            } else if tagType == 0xA0U {
                if colDepth == 0U && uVal == 1U {
                    let topUsage = if usageCount > 0 {
                        _usages[0]
                    } else if hasRange {
                        usageMin
                    } else {
                        0U
                    }
                    if usagePage == 0x01U && (topUsage == 0x06U || topUsage == 0x07U) {
                        appKind = 1U
                    } else if usagePage == 0x01U && (topUsage == 0x02U || topUsage == 0x01U) {
                        appKind = 2U
                    } else if usagePage == 0x0DU && topUsage == 0x05U {
                        appKind = 3U
                    } else if usagePage == 0x0DU && topUsage == 0x0EU {
                        appKind = 4U
                    } else {
                        appKind = 0U
                    }
                }
                colDepth = colDepth + 1U
                usageCount = 0
                usageMin = 0U
                hasRange = false
            } else if tagType == 0xC0U {
                if colDepth > 0U {
                    colDepth = colDepth - 1U
                    if colDepth == 0U {
                        appKind = 0U
                    }
                }
                usageCount = 0
                usageMin = 0U
                hasRange = false
            } else if tagType == 0x80U {
                let totalBits = reportSize * reportCount
                let idSlot = int32(curReportId & 0xFFU)
                if _bitInit[idSlot] == 0U {
                    _bitInit[idSlot] = 1U
                    _bitPos[idSlot] = if curReportId != 0U {
                        8U
                    } else {
                        0U
                    }
                }
                let startBit = _bitPos[idSlot]
                let isConst = (uVal & 1U) != 0U
                let isVar = (uVal & 2U) != 0U
                let isRel = (uVal & 4U) != 0U

                if !isConst && totalBits > 0U {
                    if appKind == 1U && (!fmt.HasKeyboard || fmt.KbdReportId == curReportId) {
                        if usagePage == 0x07U &&
                            isVar &&
                            reportSize == 1U &&
                            hasRange &&
                            usageMin == 0xE0U &&
                            reportCount >= 8U {
                            fmt.HasKeyboard = true
                            fmt.KbdReportId = curReportId
                            fmt.HasModBits = true
                            fmt.ModBitOffset = startBit
                        } else if usagePage == 0x07U &&
                            !isVar &&
                            reportSize == 8U &&
                            reportCount >= 1U &&
                            fmt.ArrayCount == 0U {
                            fmt.HasKeyboard = true
                            fmt.KbdReportId = curReportId
                            fmt.ArrayBitOffset = startBit
                            fmt.ArrayCount = if reportCount > 16U {
                                16U
                            } else {
                                reportCount
                            }
                        } else if usagePage == 0x07U &&
                            isVar &&
                            reportSize == 1U &&
                            reportCount >= 16U &&
                            (!hasRange || usageMin < 0xE0U) &&
                            fmt.BitmapBitCount == 0U {
                            fmt.HasKeyboard = true
                            fmt.KbdReportId = curReportId
                            fmt.BitmapBitOffset = startBit
                            fmt.BitmapBitCount = if reportCount > 256U {
                                256U
                            } else {
                                reportCount
                            }
                            fmt.BitmapUsageMin = if hasRange {
                                usageMin
                            } else {
                                0U
                            }
                        }
                    } else if appKind == 2U && (!fmt.HasMouse || fmt.MouseReportId == curReportId) {
                        if usagePage == 0x09U &&
                            isVar &&
                            reportSize == 1U &&
                            reportCount >= 1U &&
                            fmt.ButtonBitCount == 0U {
                            fmt.HasMouse = true
                            fmt.MouseReportId = curReportId
                            fmt.ButtonBitOffset = startBit
                            fmt.ButtonBitCount = if reportCount > 8U {
                                8U
                            } else {
                                reportCount
                            }
                        } else if usagePage == 0x01U && isVar && isRel && reportSize >= 8U && reportSize <= 32U {
                            var k uint32 = 0U
                            while k < reportCount {
                                let u = if int32(k) < usageCount {
                                    _usages[int32(k)]
                                } else if hasRange {
                                    usageMin + k
                                } else {
                                    0U
                                }
                                if u == 0x30U && fmt.XBitSize == 0U {
                                    fmt.HasMouse = true
                                    fmt.MouseReportId = curReportId
                                    fmt.XBitOffset = startBit + (k * reportSize)
                                    fmt.XBitSize = reportSize
                                } else if u == 0x31U && fmt.YBitSize == 0U {
                                    fmt.HasMouse = true
                                    fmt.MouseReportId = curReportId
                                    fmt.YBitOffset = startBit + (k * reportSize)
                                    fmt.YBitSize = reportSize
                                }
                                k = k + 1U
                            }
                        }
                    } else if appKind == 3U && (!fmt.HasTouchpad || fmt.TouchReportId == curReportId) {
                        if usagePage == 0x0DU && isVar && reportSize == 1U && fmt.TouchTipBitOffset == 0U {
                            var k uint32 = 0U
                            while k < reportCount {
                                let u = if int32(k) < usageCount {
                                    _usages[int32(k)]
                                } else if hasRange {
                                    usageMin + k
                                } else {
                                    0U
                                }
                                if u == 0x42U {
                                    fmt.HasTouchpad = true
                                    fmt.TouchReportId = curReportId
                                    fmt.TouchTipBitOffset = startBit + k
                                    break
                                }
                                k = k + 1U
                            }
                        } else if usagePage == 0x09U &&
                            isVar &&
                            reportSize == 1U &&
                            fmt.TouchBtnBitOffset == 0xFFFFFFFFU {
                            fmt.HasTouchpad = true
                            fmt.TouchReportId = curReportId
                            fmt.TouchBtnBitOffset = startBit
                        } else if usagePage == 0x01U && isVar && !isRel && reportSize >= 8U && reportSize <= 32U {
                            var k uint32 = 0U
                            while k < reportCount {
                                let u = if int32(k) < usageCount {
                                    _usages[int32(k)]
                                } else if hasRange {
                                    usageMin + k
                                } else {
                                    0U
                                }
                                if u == 0x30U && fmt.TouchXBitSize == 0U {
                                    fmt.HasTouchpad = true
                                    fmt.TouchReportId = curReportId
                                    fmt.TouchXBitOffset = startBit + (k * reportSize)
                                    fmt.TouchXBitSize = reportSize
                                } else if u == 0x31U && fmt.TouchYBitSize == 0U {
                                    fmt.HasTouchpad = true
                                    fmt.TouchReportId = curReportId
                                    fmt.TouchYBitOffset = startBit + (k * reportSize)
                                    fmt.TouchYBitSize = reportSize
                                }
                                k = k + 1U
                            }
                        }
                    }
                }
                _bitPos[idSlot] = startBit + totalBits
                usageCount = 0
                usageMin = 0U
                hasRange = false
            } else if tagType == 0xB0U {
                if appKind == 4U && usagePage == 0x0DU && curReportId != 0U && !fmt.HasInputModeFeature {
                    var k int32 = 0
                    while k < usageCount {
                        if _usages[k] == 0x52U {
                            fmt.HasInputModeFeature = true
                            fmt.InputModeReportId = uint8(curReportId)
                            break
                        }
                        k = k + 1
                    }
                }
                usageCount = 0
                usageMin = 0U
                hasRange = false
            } else if tagType == 0x90U {
                usageCount = 0
                usageMin = 0U
                hasRange = false
            }
        }

        if fmt.HasKeyboard && fmt.ArrayCount == 0U && fmt.BitmapBitCount == 0U {
            fmt.HasKeyboard = false
        }
        if fmt.HasMouse && (fmt.XBitSize == 0U || fmt.YBitSize == 0U) {
            fmt.HasMouse = false
        }
        if fmt.HasTouchpad && (fmt.TouchXBitSize == 0U || fmt.TouchYBitSize == 0U) {
            fmt.HasTouchpad = false
        }
        return fmt.HasKeyboard || fmt.HasMouse || fmt.HasTouchpad
    }

    /// Decodes a raw Surface HID input report for <paramref name="iid"/> and injects translated keyboard or pointer events into HID.IN.
    /// @param iid Surface HID instance identifier (`0..7`).
    /// @param buf Backing array containing the raw HID input report.
    /// @param off Starting byte offset inside <paramref name="buf"/>.
    /// @param len Report byte length.
    private func DecodeHidInputReport(iid uint8, buf[]uint8, off int32, len int32) void {
        let slot = int32(iid)
        if slot < 0 || slot >= MaxInstances || len <= 0 {
            return
        }
        let fmt = _formats[slot]
        let leadByte = uint32(buf[off])

        if fmt.HasKeyboard && (fmt.KbdReportId == 0U || leadByte == fmt.KbdReportId) {
            DecodeKeyboardPayload(slot, fmt, buf, off, len)
            return
        }
        if fmt.HasMouse && (fmt.MouseReportId == 0U || leadByte == fmt.MouseReportId) {
            DecodeRelativeMousePayload(slot, fmt, buf, off, len)
            return
        }
        if fmt.HasTouchpad && (fmt.TouchReportId == 0U || leadByte == fmt.TouchReportId) {
            DecodePrecisionTouchpadPayload(slot, fmt, buf, off, len)
        }
    }

    /// Decodes a 6KRO or NKRO HID keyboard report into edge-triggered ASCII and special key events injected via HID.IN.
    /// @param slot Instance slot index (`0..7`).
    /// @param fmt Parsed keyboard format for <paramref name="slot"/>.
    /// @param buf Report byte buffer.
    /// @param off Starting byte offset.
    /// @param len Report byte length.
    private func DecodeKeyboardPayload(
        slot int32,
        fmt SurfaceHidInstanceFormat,
        buf[]uint8,
        off int32,
        len int32
    ) void {
        var rawMods uint32 = 0U
        if fmt.HasModBits {
            rawMods = ReadUnsignedBits(buf, off, len, fmt.ModBitOffset, 8U)
        }
        var z int32 = 0
        while z < 8 {
            _curKeyBits[z] = 0U
            z = z + 1
        }
        if fmt.ArrayCount > 0U {
            var i uint32 = 0U
            while i < fmt.ArrayCount {
                let usage = ReadUnsignedBits(buf, off, len, fmt.ArrayBitOffset + (i * 8U), 8U)
                if usage == 1U {
                    return
                }
                if usage >= 0xE0U && usage <= 0xE7U {
                    rawMods = rawMods | (1U << int32(usage - 0xE0U))
                } else if usage >= 4U && usage < 256U {
                    let w = int32(usage >> 5)
                    _curKeyBits[w] = _curKeyBits[w] | (1U << int32(usage & 31U))
                }
                i = i + 1U
            }
        }
        if fmt.BitmapBitCount > 0U {
            let maxBits = uint32(len) * 8U
            var b uint32 = 0U
            while b < fmt.BitmapBitCount {
                let absBit = fmt.BitmapBitOffset + b
                if absBit >= maxBits {
                    break
                }
                let bVal = uint32(buf[off + int32(absBit >> 3)])
                if ((bVal >> int32(absBit & 7U)) & 1U) != 0U {
                    let u = fmt.BitmapUsageMin + b
                    if u >= 0xE0U && u <= 0xE7U {
                        rawMods = rawMods | (1U << int32(u - 0xE0U))
                    } else if u >= 4U && u < 256U {
                        let w = int32(u >> 5)
                        _curKeyBits[w] = _curKeyBits[w] | (1U << int32(u & 31U))
                    }
                }
                b = b + 1U
            }
        }

        var mods uint32 = 0U
        if (rawMods & 0x22U) != 0U {
            mods = mods | InputNetworkProtocol.ModShift
        }
        if (rawMods & 0x11U) != 0U {
            mods = mods | InputNetworkProtocol.ModCtrl
        }
        if (rawMods & 0x44U) != 0U {
            mods = mods | InputNetworkProtocol.ModAlt
        }

        let prevBase = slot * 8
        var wIdx int32 = 0
        while wIdx < 8 {
            let newly = _curKeyBits[wIdx] & (_prevKeyBits[prevBase + wIdx] ^ 0xFFFFFFFFU)
            if newly != 0U {
                var bit int32 = 0
                while bit < 32 {
                    if ((newly >> bit) & 1U) != 0U {
                        let usage = uint32((wIdx * 32) + bit)
                        if usage == 0x39U {
                            _capsLock = !_capsLock
                        } else {
                            let isAlpha = usage >= 0x04U && usage <= 0x1DU
                            let shifted = if isAlpha {
                                ((mods & InputNetworkProtocol.ModShift) != 0U) != _capsLock
                            } else {
                                (mods & InputNetworkProtocol.ModShift) != 0U
                            }
                            let keyCode = TranslateHidUsage(usage, shifted)
                            if keyCode != 0U {
                                InjectToHidIn(1U, (uint64(mods) << 16) | uint64(keyCode), 0UL, 0UL)
                                InjectedKeys = InjectedKeys + 1UL
                            }
                        }
                    }
                    bit = bit + 1
                }
            }
            _prevKeyBits[prevBase + wIdx] = _curKeyBits[wIdx]
            wIdx = wIdx + 1
        }
    }

    /// Decodes a relative HID mouse report and injects motion deltas and button updates via HID.IN.
    /// @param slot Instance slot index (`0..7`).
    /// @param fmt Parsed relative mouse format for <paramref name="slot"/>.
    /// @param buf Report byte buffer.
    /// @param off Starting byte offset.
    /// @param len Report byte length.
    private func DecodeRelativeMousePayload(
        slot int32,
        fmt SurfaceHidInstanceFormat,
        buf[]uint8,
        off int32,
        len int32
    ) void {
        let totalBits = uint32(len) * 8U
        if fmt.XBitSize == 0U ||
            fmt.YBitSize == 0U ||
            (fmt.XBitOffset + fmt.XBitSize) > totalBits ||
            (fmt.YBitOffset + fmt.YBitSize) > totalBits {
            return
        }
        let buttons = if fmt.ButtonBitCount > 0U {
            ReadUnsignedBits(buf, off, len, fmt.ButtonBitOffset, fmt.ButtonBitCount)
        } else {
            _prevButtons[slot]
        }
        let dx = ReadSignedBits(buf, off, len, fmt.XBitOffset, fmt.XBitSize)
        let dy = ReadSignedBits(buf, off, len, fmt.YBitOffset, fmt.YBitSize)

        var flags uint32 = 0U
        var packedDelta uint64 = 0UL
        if dx != 0 || dy != 0 {
            flags = flags | 2U
            packedDelta = uint64(uint32(dx)) | (uint64(uint32(dy)) << 32)
            InjectedMoves = InjectedMoves + 1UL
        }
        if buttons != _prevButtons[slot] {
            flags = flags | 4U
            _prevButtons[slot] = buttons
            InjectedButtons = InjectedButtons + 1UL
        }
        if flags != 0U {
            InjectToHidIn(flags, 0UL, packedDelta, uint64(buttons))
        }
    }

    /// Decodes a single-finger Precision Touchpad report into scaled relative pointer deltas and clickpad button updates.
    /// @param slot Instance slot index (`0..7`).
    /// @param fmt Parsed touchpad format for <paramref name="slot"/>.
    /// @param buf Report byte buffer.
    /// @param off Starting byte offset.
    /// @param len Report byte length.
    private func DecodePrecisionTouchpadPayload(
        slot int32,
        fmt SurfaceHidInstanceFormat,
        buf[]uint8,
        off int32,
        len int32
    ) void {
        let totalBits = uint32(len) * 8U
        if fmt.TouchXBitSize == 0U ||
            fmt.TouchYBitSize == 0U ||
            (fmt.TouchXBitOffset + fmt.TouchXBitSize) > totalBits ||
            (fmt.TouchYBitOffset + fmt.TouchYBitSize) > totalBits {
            return
        }
        let tipDown = ReadUnsignedBits(buf, off, len, fmt.TouchTipBitOffset, 1U) != 0U
        let curX = int32(ReadUnsignedBits(buf, off, len, fmt.TouchXBitOffset, fmt.TouchXBitSize))
        let curY = int32(ReadUnsignedBits(buf, off, len, fmt.TouchYBitOffset, fmt.TouchYBitSize))
        let btn = if fmt.TouchBtnBitOffset != 0xFFFFFFFFU && (fmt.TouchBtnBitOffset + 1U) <= totalBits {
            ReadUnsignedBits(buf, off, len, fmt.TouchBtnBitOffset, 1U)
        } else {
            _prevButtons[slot]
        }

        var flags uint32 = 0U
        var packedDelta uint64 = 0UL
        if tipDown {
            if _touchActive[slot] != 0U {
                let dx = (curX - _prevTouchX[slot]) / 4
                let dy = (curY - _prevTouchY[slot]) / 4
                if dx != 0 || dy != 0 {
                    flags = flags | 2U
                    packedDelta = uint64(uint32(dx)) | (uint64(uint32(dy)) << 32)
                    InjectedMoves = InjectedMoves + 1UL
                }
            }
            _touchActive[slot] = 1U
            _prevTouchX[slot] = curX
            _prevTouchY[slot] = curY
        } else {
            _touchActive[slot] = 0U
        }

        if btn != _prevButtons[slot] {
            flags = flags | 4U
            _prevButtons[slot] = btn
            InjectedButtons = InjectedButtons + 1UL
        }
        if flags != 0U {
            InjectToHidIn(flags, 0UL, packedDelta, uint64(btn))
        }
    }

    /// Clears all held key bitmaps, touch contacts, and active buttons when the KIP cover detaches.
    private func ClearAllHeldInputs() void {
        var w int32 = 0
        while w < 64 {
            _prevKeyBits[w] = 0U
            w = w + 1
        }
        var hadButton = false
        var i int32 = 0
        while i < MaxInstances {
            if _prevButtons[i] != 0U {
                hadButton = true
                _prevButtons[i] = 0U
            }
            _touchActive[i] = 0U
            i = i + 1
        }
        if hadButton {
            InjectToHidIn(4U, 0UL, 0UL, 0UL)
        }
    }

    /// Sends one `HidOpInjectEvent` RPC to the connected HID.IN service when bound.
    /// @param flags Active payload mask (`1`=key, `2`=motion, `4`=buttons).
    /// @param packedKey Packed `((mods << 16) | keyCode)` payload.
    /// @param packedDelta Packed `((dy << 32) | dx)` payload.
    /// @param buttons Button bitmask.
    private func InjectToHidIn(flags uint32, packedKey uint64, packedDelta uint64, buttons uint64) void {
        if _hidEp == 0UL || _hidRingBase == 0UL {
            return
        }
        let curReq = _hidReqId
        _hidReqId = _hidReqId + 1UL
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let _ = SipServiceProtocol.CallSessionBlocking(
            _hidEp,
            _hidRingBase,
            InputNetworkProtocol.HidOpInjectEvent,
            flags,
            curReq,
            packedKey,
            packedDelta,
            buttons,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
    }

    /// Reads an unsigned little-endian bitfield from <paramref name="buf"/> at <paramref name="off"/>.
    /// @param buf Source byte array.
    /// @param off Starting byte offset of the report inside <paramref name="buf"/>.
    /// @param byteLen Valid byte length of the report.
    /// @param bitOffset Zero-based starting bit offset.
    /// @param bitCount Number of bits to extract (1..32).
    /// @returns Extracted unsigned integer value, or 0 when out of bounds.
    private func ReadUnsignedBits(buf[]uint8, off int32, byteLen int32, bitOffset uint32, bitCount uint32) uint32 {
        if bitCount == 0U || bitCount > 32U || (bitOffset + bitCount) > (uint32(byteLen) * 8U) {
            return 0U
        }
        var res uint32 = 0U
        var i uint32 = 0U
        while i < bitCount {
            let absBit = bitOffset + i
            let bVal = uint32(buf[off + int32(absBit >> 3)])
            if ((bVal >> int32(absBit & 7U)) & 1U) != 0U {
                res = res | (1U << int32(i))
            }
            i = i + 1U
        }
        return res
    }

    /// Reads a signed two's-complement little-endian bitfield from <paramref name="buf"/> at <paramref name="off"/>.
    /// @param buf Source byte array.
    /// @param off Starting byte offset of the report inside <paramref name="buf"/>.
    /// @param byteLen Valid byte length of the report.
    /// @param bitOffset Zero-based starting bit offset.
    /// @param bitCount Number of bits to extract (1..32).
    /// @returns Sign-extended 32-bit integer value, or 0 when out of bounds.
    private func ReadSignedBits(buf[]uint8, off int32, byteLen int32, bitOffset uint32, bitCount uint32) int32 {
        let raw = ReadUnsignedBits(buf, off, byteLen, bitOffset, bitCount)
        if bitCount == 0U || bitCount >= 32U {
            return int32(raw)
        }
        let signBit = 1U << int32(bitCount - 1U)
        if (raw & signBit) != 0U {
            let mask = 0xFFFFFFFFU << int32(bitCount)
            return int32(raw | mask)
        }
        return int32(raw)
    }

    /// Translates a USB HID Keyboard Usage ID (Page 0x07) into a Basalt ASCII byte or special navigation key code.
    /// @param usage USB HID usage code (Page 0x07).
    /// @param shifted True when Shift or effective Caps Lock capitalization applies.
    /// @returns Printable ASCII byte, control key, special navigation code, or 0 when unmapped.
    public func TranslateHidUsage(usage uint32, shifted bool) uint32 {
        if usage >= 0x04U && usage <= 0x1DU {
            let baseChar = if shifted {
                0x41U
            } else {
                0x61U
            }
            return baseChar + (usage - 0x04U)
        }
        if usage >= 0x1EU && usage <= 0x27U {
            if !shifted {
                if usage == 0x27U {
                    return 0x30U
                }
                return 0x31U + (usage - 0x1EU)
            }
            if usage == 0x1EU {
                return 0x21U
            }
            if usage == 0x1FU {
                return 0x40U
            }
            if usage == 0x20U {
                return 0x23U
            }
            if usage == 0x21U {
                return 0x24U
            }
            if usage == 0x22U {
                return 0x25U
            }
            if usage == 0x23U {
                return 0x5EU
            }
            if usage == 0x24U {
                return 0x26U
            }
            if usage == 0x25U {
                return 0x2AU
            }
            if usage == 0x26U {
                return 0x28U
            }
            return 0x29U
        }
        if usage == 0x28U || usage == 0x58U {
            return 0x0AU
        }
        if usage == 0x29U {
            return 0x1BU
        }
        if usage == 0x2AU {
            return 0x08U
        }
        if usage == 0x2BU {
            return 0x09U
        }
        if usage == 0x2CU {
            return 0x20U
        }
        if usage == 0x2DU {
            return if shifted {
                0x5FU
            } else {
                0x2DU
            }
        }
        if usage == 0x2EU {
            return if shifted {
                0x2BU
            } else {
                0x3DU
            }
        }
        if usage == 0x2FU {
            return if shifted {
                0x7BU
            } else {
                0x5BU
            }
        }
        if usage == 0x30U {
            return if shifted {
                0x7DU
            } else {
                0x5DU
            }
        }
        if usage == 0x31U {
            return if shifted {
                0x7CU
            } else {
                0x5CU
            }
        }
        if usage == 0x33U {
            return if shifted {
                0x3AU
            } else {
                0x3BU
            }
        }
        if usage == 0x34U {
            return if shifted {
                0x22U
            } else {
                0x27U
            }
        }
        if usage == 0x35U {
            return if shifted {
                0x7EU
            } else {
                0x60U
            }
        }
        if usage == 0x36U {
            return if shifted {
                0x3CU
            } else {
                0x2CU
            }
        }
        if usage == 0x37U {
            return if shifted {
                0x3EU
            } else {
                0x2EU
            }
        }
        if usage == 0x38U {
            return if shifted {
                0x3FU
            } else {
                0x2FU
            }
        }
        if usage == 0x4AU {
            return InputNetworkProtocol.KeyHome
        }
        if usage == 0x4BU {
            return InputNetworkProtocol.KeyPageUp
        }
        if usage == 0x4CU {
            return InputNetworkProtocol.KeyDelete
        }
        if usage == 0x4DU {
            return InputNetworkProtocol.KeyEnd
        }
        if usage == 0x4EU {
            return InputNetworkProtocol.KeyPageDown
        }
        if usage == 0x4FU {
            return InputNetworkProtocol.KeyRight
        }
        if usage == 0x50U {
            return InputNetworkProtocol.KeyLeft
        }
        if usage == 0x51U {
            return InputNetworkProtocol.KeyDown
        }
        if usage == 0x52U {
            return InputNetworkProtocol.KeyUp
        }
        if usage == 0x54U {
            return 0x2FU
        }
        if usage == 0x55U {
            return 0x2AU
        }
        if usage == 0x56U {
            return 0x2DU
        }
        if usage == 0x57U {
            return 0x2BU
        }
        if usage >= 0x59U && usage <= 0x61U {
            return 0x31U + (usage - 0x59U)
        }
        if usage == 0x62U {
            return 0x30U
        }
        if usage == 0x63U {
            return 0x2EU
        }
        return 0U
    }
}
