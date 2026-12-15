package Basalt.Sip.UsbInput

import Basalt.Sip.Common

/// Shared unified keyboard and pointer event state aggregated across all PCIe xHCI controllers, USB hubs, and injected Ring-3 input driver packages.
public shared class HidInputState {
    /// Bitmask of enumerated USB device classes (bit 0 = keyboard, bit 1 = mouse, bit 2 = USB mass storage, bit 3 = USB hub).
    public var EnumeratedMask uint32 = 0U

    /// First active keyboard xHCI Slot ID reported in HidOpQueryStatus diagnostics.
    public var KbdSlot uint32 = 0U

    /// First active mouse xHCI Slot ID reported in HidOpQueryStatus diagnostics.
    public var MouseSlot uint32 = 0U

    /// Current clamped pointer X coordinate in desktop pixels.
    public var CursorX uint32 = 0U

    /// Current clamped pointer Y coordinate in desktop pixels.
    public var CursorY uint32 = 0U

    /// Maximum inclusive desktop X coordinate for pointer clamping.
    public var MaxCursorX uint32 = 639U

    /// Maximum inclusive desktop Y coordinate for pointer clamping.
    public var MaxCursorY uint32 = 479U

    /// Latest aggregated pointer button bitmask.
    public var CurrentButtons uint32 = 0U

    /// Non-zero when cursor coordinates or button state changed since the last HidOpAwaitEvents response.
    public var PointerDirty uint32 = 0U

    /// Cumulative keyboard key press events decoded across all active input sources.
    public var TotalKeys uint64 = 0UL

    /// Cumulative pointer motion reports decoded across all active input sources.
    public var TotalPointerMoves uint64 = 0UL

    /// Cumulative left-button press transitions decoded across all active input sources.
    public var TotalButtonDowns uint64 = 0UL

    /// Cumulative hardware MSI-X interrupts processed across all active xHCI controllers.
    public var IrqCount uint64 = 0UL

    /// Packed ASCII bytes of the first eight keyboard presses for automated qualification checks.
    public var PackedAscii uint64 = 0UL

    /// Circular 64-entry keyboard event ring storing packed ((mods << 16) | keyCode) words.
    private var _keyEvtRing[]uint32 = [64]uint32{}

    /// Read head index into <see cref="_keyEvtRing"/>.
    private var _keyEvtHead uint32 = 0U

    /// Write tail index into <see cref="_keyEvtRing"/>.
    private var _keyEvtTail uint32 = 0U

    /// Resets all aggregated HID counters, cursor bounds, and queued events on service startup.
    public func Reset() void {
        EnumeratedMask = 0U
        KbdSlot = 0U
        MouseSlot = 0U
        CursorX = 0U
        CursorY = 0U
        MaxCursorX = 639U
        MaxCursorY = 479U
        CurrentButtons = 0U
        PointerDirty = 0U
        TotalKeys = 0UL
        TotalPointerMoves = 0UL
        TotalButtonDowns = 0UL
        IrqCount = 0UL
        PackedAscii = 0UL
        _keyEvtHead = 0U
        _keyEvtTail = 0U
    }

    /// Configures desktop cursor clamping bounds and centers the cursor for interactive HiDPI sessions.
    /// @param width Active desktop width in pixels.
    /// @param height Active desktop height in pixels.
    public func SetCursorBounds(width uint32, height uint32) void {
        if width >= 64U && height >= 64U && width <= 4096U && height <= 4096U {
            MaxCursorX = width - 1U
            MaxCursorY = height - 1U
            CursorX = width / 2U
            CursorY = height / 2U
            PointerDirty = 1U
        }
    }

    /// Returns the number of unread keyboard events queued in the circular event ring.
    /// @returns Count of pending keyboard events (0..63).
    public func PendingKeyEventCount() uint32 -> (_keyEvtTail - _keyEvtHead) & 63U

    /// Pops the next queued packed keyboard event ((mods << 16) | keyCode), or returns 0 when empty.
    /// @returns Packed 32-bit keyboard event, or 0 when empty.
    public func PopKeyEvent() uint32 {
        if _keyEvtHead == _keyEvtTail {
            return 0U
        }
        let ev = _keyEvtRing[int32(_keyEvtHead & 63U)]
        _keyEvtHead = (_keyEvtHead + 1U) & 63U
        return ev
    }

    /// Enqueues a single translated keyboard event into the shared ring and updates diagnostic counters.
    /// @param mods Modifier bitmask (ModShift | ModCtrl | ModAlt).
    /// @param keyCode ASCII byte or InputNetworkProtocol special key code.
    public func PushKeyEvent(mods uint32, keyCode uint32) void {
        if keyCode == 0U {
            return
        }
        if keyCode < 0x80U && TotalKeys < 8UL {
            PackedAscii = PackedAscii | (uint64(keyCode) << int32(TotalKeys * 8UL))
        }
        TotalKeys = TotalKeys + 1UL
        let nextTail = (_keyEvtTail + 1U) & 63U
        if nextTail != _keyEvtHead {
            _keyEvtRing[int32(_keyEvtTail & 63U)] = (mods << 16) | (keyCode & 0xFFFFU)
            _keyEvtTail = nextTail
        }
    }

    /// Injects keyboard, relative pointer motion, or button state from an external Ring-3 input package (such as a Surface Aggregator driver).
    /// @param flags Bitmask selecting active payloads (1=key event, 2=relative motion, 4=buttons).
    /// @param packedKey Packed ((mods << 16) | keyCode) event when bit 0 is set.
    /// @param packedDeltaXY Packed signed 32-bit deltas ((dy << 32) | dx) when bit 1 is set.
    /// @param buttons New pointer button bitmask when bit 2 is set.
    /// @returns True when at least one input event was enqueued or changed state.
    public func InjectExternalEvent(flags uint32, packedKey uint64, packedDeltaXY uint64, buttons uint64) bool {
        var changed = false
        if (flags & 1U) != 0U {
            let code = uint32(packedKey & 0xFFFFUL)
            let mods = uint32((packedKey >> 16) & 0xFFFFUL)
            if code != 0U {
                PushKeyEvent(mods, code)
                changed = true
            }
        }
        if (flags & 2U) != 0U {
            let dx = int32(uint32(packedDeltaXY & 0xFFFFFFFFUL))
            let dy = int32(uint32(packedDeltaXY >> 32))
            if ApplyMotionDelta(dx, dy) {
                changed = true
            }
        }
        if (flags & 4U) != 0U {
            let btn = uint32(buttons & 0xFFUL)
            if (btn & 1U) != 0U && (CurrentButtons & 1U) == 0U {
                TotalButtonDowns = TotalButtonDowns + 1UL
            }
            if btn != CurrentButtons {
                CurrentButtons = btn
                PointerDirty = 1U
                changed = true
            }
        }
        return changed
    }

    /// Decodes a USB Keyboard HID report (Boot 6KRO, Report-ID-prefixed, or NKRO bitmap) into edge-triggered key events using <paramref name="fmt"/>.
    /// @param bufAddr Mapped DMA virtual address of the HID report buffer.
    /// @param actualLen Valid transferred byte length of the HID report.
    /// @param fmt Parsed or boot-configured bit layout for this keyboard pipe.
    /// @param prevKeyBits Shared 256-bit per-pipe previous usage bitmap array (pipeIndex * 8 words).
    /// @param prevBitBase Starting word index into <paramref name="prevKeyBits"/> (pipeIndex * 8).
    /// @returns True when at least one new key press was decoded.
    public func DecodeKeyboardReport(
        bufAddr uint64,
        actualLen uint32,
        fmt HidPipeFormat,
        prevKeyBits[]uint32,
        prevBitBase int32
    ) bool {
        if actualLen == 0U || fmt.Kind != 1U {
            return false
        }
        if fmt.ReportId != 0U && uint32(SipAbi.ReadU8(bufAddr)) != fmt.ReportId {
            return false
        }

        var rawMods uint32 = 0U
        if fmt.HasModBits {
            rawMods = HidReportDescriptorParser.ReadUnsignedBits(bufAddr, actualLen, fmt.ModBitOffset, 8U)
        }

        let curBits = [8]uint32{}
        if fmt.ArrayCount > 0U {
            var i uint32 = 0U
            while i < fmt.ArrayCount {
                let usage = HidReportDescriptorParser.ReadUnsignedBits(
                    bufAddr,
                    actualLen,
                    fmt.ArrayBitOffset + (i * 8U),
                    8U
                )
                if usage == 1U {
                    return false
                }
                if usage >= 0xE0U && usage <= 0xE7U {
                    rawMods = rawMods | (1U << int32(usage - 0xE0U))
                } else if usage >= 4U && usage < 256U {
                    let w = int32(usage >> 5)
                    curBits[w] = curBits[w] | (1U << int32(usage & 31U))
                }
                i = i + 1U
            }
        }

        if fmt.BitmapBitCount > 0U {
            let maxBits = actualLen * 8U
            var b uint32 = 0U
            while b < fmt.BitmapBitCount {
                let absBit = fmt.BitmapBitOffset + b
                if absBit >= maxBits {
                    break
                }
                let bVal = uint32(SipAbi.ReadU8(bufAddr + uint64(absBit >> 3)))
                if ((bVal >> int32(absBit & 7U)) & 1U) != 0U {
                    let u = fmt.BitmapUsageMin + b
                    if u >= 0xE0U && u <= 0xE7U {
                        rawMods = rawMods | (1U << int32(u - 0xE0U))
                    } else if u >= 4U && u < 256U {
                        let w = int32(u >> 5)
                        curBits[w] = curBits[w] | (1U << int32(u & 31U))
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
        let shifted = (mods & InputNetworkProtocol.ModShift) != 0U

        var added = false
        var wIdx int32 = 0
        while wIdx < 8 {
            let newly = curBits[wIdx] & (prevKeyBits[prevBitBase + wIdx] ^ 0xFFFFFFFFU)
            if newly != 0U {
                var bit int32 = 0
                while bit < 32 {
                    if ((newly >> bit) & 1U) != 0U {
                        let usage = uint32((wIdx * 32) + bit)
                        let keyCode = TranslateHidUsage(usage, shifted)
                        if keyCode != 0U {
                            PushKeyEvent(mods, keyCode)
                            added = true
                        }
                    }
                    bit = bit + 1
                }
            }
            prevKeyBits[prevBitBase + wIdx] = curBits[wIdx]
            wIdx = wIdx + 1
        }
        return added
    }

    /// Decodes a USB Mouse HID report (Boot 8-bit or Report-Descriptor 12/16-bit signed relative) into clamped screen cursor coordinates and button transitions.
    /// @param bufAddr Mapped DMA virtual address of the HID report buffer.
    /// @param actualLen Valid transferred byte length of the HID report.
    /// @param fmt Parsed or boot-configured bit layout for this mouse pipe.
    /// @param prevButtons Per-pipe previous button bitmask updated in place.
    /// @returns True when pointer coordinates or button state changed.
    public func DecodeMouseReport(bufAddr uint64, actualLen uint32, fmt HidPipeFormat, ref prevButtons uint32) bool {
        if actualLen == 0U || fmt.Kind != 2U {
            return false
        }
        if fmt.ReportId != 0U && uint32(SipAbi.ReadU8(bufAddr)) != fmt.ReportId {
            return false
        }
        let totalBits = actualLen * 8U
        if fmt.XBitSize == 0U ||
            fmt.YBitSize == 0U ||
            (fmt.XBitOffset + fmt.XBitSize) > totalBits ||
            (fmt.YBitOffset + fmt.YBitSize) > totalBits {
            return false
        }

        let buttons = if fmt.ButtonBitCount > 0U {
            HidReportDescriptorParser.ReadUnsignedBits(bufAddr, actualLen, fmt.ButtonBitOffset, fmt.ButtonBitCount)
        } else {
            prevButtons
        }
        let dx = HidReportDescriptorParser.ReadSignedBits(bufAddr, actualLen, fmt.XBitOffset, fmt.XBitSize)
        let dy = HidReportDescriptorParser.ReadSignedBits(bufAddr, actualLen, fmt.YBitOffset, fmt.YBitSize)

        var changed = ApplyMotionDelta(dx, dy)
        if buttons != prevButtons {
            PointerDirty = 1U
            changed = true
        }
        if (buttons & 1U) != 0U && (prevButtons & 1U) == 0U {
            TotalButtonDowns = TotalButtonDowns + 1UL
        }
        CurrentButtons = buttons
        prevButtons = buttons
        return changed
    }

    /// Applies relative signed pointer deltas to the shared cursor with desktop bounds clamping.
    /// @param dx Signed horizontal delta in pixels.
    /// @param dy Signed vertical delta in pixels.
    /// @returns True when cursor moved.
    private func ApplyMotionDelta(dx int32, dy int32) bool {
        if dx == 0 && dy == 0 {
            return false
        }
        var nx = int32(CursorX) + dx
        if nx < 0 {
            nx = 0
        } else if nx > int32(MaxCursorX) {
            nx = int32(MaxCursorX)
        }
        var ny = int32(CursorY) + dy
        if ny < 0 {
            ny = 0
        } else if ny > int32(MaxCursorY) {
            ny = int32(MaxCursorY)
        }
        CursorX = uint32(nx)
        CursorY = uint32(ny)
        TotalPointerMoves = TotalPointerMoves + 1UL
        PointerDirty = 1U
        return true
    }

    /// Translates a standard USB HID Keyboard Usage ID (Page 0x07) into an ASCII byte or special navigation key code.
    /// @param usage USB HID usage code (Page 0x07).
    /// @param shifted True when Left or Right Shift is held.
    /// @returns Printable ASCII byte, control key, special key code (0x101..0x109), or 0 for unmapped usages.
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
