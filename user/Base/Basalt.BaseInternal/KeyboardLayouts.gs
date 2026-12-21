package Basalt.Sip.Common

/// Built-in USB HID Usage Page 0x07 keyboard layout tables supporting US, UK, DE, FR, Colemak, and Dvorak mappings.
public shared class KeyboardLayouts {
    /// Layout identifier for US QWERTY.
    public const LayoutUs uint32 = 0U

    /// Layout identifier for UK QWERTY.
    public const LayoutUk uint32 = 1U

    /// Layout identifier for German QWERTZ.
    public const LayoutDe uint32 = 2U

    /// Layout identifier for French AZERTY.
    public const LayoutFr uint32 = 3U

    /// Layout identifier for US Colemak.
    public const LayoutColemak uint32 = 4U

    /// Layout identifier for US Dvorak.
    public const LayoutDvorak uint32 = 5U

    /// Total number of built-in keyboard layout tables.
    public const LayoutCount uint32 = 6U

    /// Lowercase letter table for Colemak indexed by HID usage minus 0x04 (`a`..`z`).
    private var _colemakAlpha[]uint8 = [26]uint8{
        97U,
        98U,
        99U,
        115U,
        102U,
        116U,
        100U,
        104U,
        117U,
        110U,
        101U,
        105U,
        109U,
        107U,
        121U,
        59U,
        113U,
        112U,
        114U,
        103U,
        108U,
        118U,
        119U,
        120U,
        106U,
        122U
    }

    /// Lowercase letter table for Dvorak indexed by HID usage minus 0x04 (`a`..`z`).
    private var _dvorakAlpha[]uint8 = [26]uint8{
        97U,
        120U,
        106U,
        101U,
        46U,
        117U,
        105U,
        100U,
        99U,
        104U,
        116U,
        110U,
        109U,
        98U,
        114U,
        108U,
        39U,
        112U,
        111U,
        121U,
        103U,
        107U,
        44U,
        113U,
        102U,
        59U
    }

    /// Shifted symbol table for Dvorak letter keys indexed by HID usage minus 0x04 (`a`..`z`).
    private var _dvorakAlphaShift[]uint8 = [26]uint8{
        65U,
        88U,
        74U,
        69U,
        62U,
        85U,
        73U,
        68U,
        67U,
        72U,
        84U,
        78U,
        77U,
        66U,
        82U,
        76U,
        34U,
        80U,
        79U,
        89U,
        71U,
        75U,
        60U,
        81U,
        70U,
        58U
    }

    /// Returns the short lowercase identifier name for <paramref name="layoutId"/>.
    /// @param layoutId Keyboard layout identifier (`0..5`).
    /// @returns Static layout identifier literal.
    public func GetName(layoutId uint32) string {
        if layoutId == LayoutUk {
            return "uk"
        }
        if layoutId == LayoutDe {
            return "de"
        }
        if layoutId == LayoutFr {
            return "fr"
        }
        if layoutId == LayoutColemak {
            return "colemak"
        }
        if layoutId == LayoutDvorak {
            return "dvorak"
        }
        return "us"
    }

    /// Returns a human-readable layout description for <paramref name="layoutId"/>.
    /// @param layoutId Keyboard layout identifier (`0..5`).
    /// @returns Static layout description literal.
    public func GetDescription(layoutId uint32) string {
        if layoutId == LayoutUk {
            return "UK QWERTY (ISO)"
        }
        if layoutId == LayoutDe {
            return "German QWERTZ"
        }
        if layoutId == LayoutFr {
            return "French AZERTY"
        }
        if layoutId == LayoutColemak {
            return "US Colemak"
        }
        if layoutId == LayoutDvorak {
            return "US Dvorak"
        }
        return "US QWERTY"
    }

    /// Parses a case-insensitive ASCII layout name slice into a layout identifier (`0..5`), or returns `-1` when unknown.
    /// @param buf Source ASCII buffer.
    /// @param off Starting byte offset.
    /// @param len Byte length to match.
    /// @returns Layout identifier (`0..5`), or `-1` when unrecognized.
    public func ParseName(buf[]uint8, off int32, len int32) int32 {
        if MatchesLower(buf, off, len, "us") {
            return int32(LayoutUs)
        }
        if MatchesLower(buf, off, len, "uk") || MatchesLower(buf, off, len, "gb") {
            return int32(LayoutUk)
        }
        if MatchesLower(buf, off, len, "de") {
            return int32(LayoutDe)
        }
        if MatchesLower(buf, off, len, "fr") {
            return int32(LayoutFr)
        }
        if MatchesLower(buf, off, len, "colemak") {
            return int32(LayoutColemak)
        }
        if MatchesLower(buf, off, len, "dvorak") {
            return int32(LayoutDvorak)
        }
        return -1
    }

    /// Translates a USB HID Keyboard Usage ID (Page 0x07) using <paramref name="layoutId"/> into an ASCII byte or special navigation key code.
    /// @param layoutId Active keyboard layout identifier (`0..5`).
    /// @param usage USB HID usage code (Page 0x07).
    /// @param shifted True when Left or Right Shift is held.
    /// @returns Printable ASCII byte, control key, special key code (0x101..0x109), or 0 for unmapped usages.
    public func TranslateHidUsage(layoutId uint32, usage uint32, shifted bool) uint32 {
        let common = TranslateCommonControlAndNav(usage)
        if common != 0U {
            return common
        }
        if layoutId == LayoutUk {
            return TranslateUk(usage, shifted)
        }
        if layoutId == LayoutDe {
            return TranslateDe(usage, shifted)
        }
        if layoutId == LayoutFr {
            return TranslateFr(usage, shifted)
        }
        if layoutId == LayoutColemak {
            return TranslateColemak(usage, shifted)
        }
        if layoutId == LayoutDvorak {
            return TranslateDvorak(usage, shifted)
        }
        return TranslateUs(usage, shifted)
    }

    /// Translates layout-independent Enter, Escape, Backspace, Tab, Space, navigation keys, and numeric keypad usages.
    /// @param usage USB HID usage code (Page 0x07).
    /// @returns Control byte, navigation key code, keypad ASCII byte, or 0 if layout-dependent.
    private func TranslateCommonControlAndNav(usage uint32) uint32 {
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
        if usage >= 0x3AU && usage <= 0x45U {
            return InputNetworkProtocol.KeyF1 + (usage - 0x3AU)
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

    /// Translates printable HID usages according to US QWERTY.
    /// @param usage USB HID usage code.
    /// @param shifted True when Shift is held.
    /// @returns Printable ASCII byte, or 0 when unmapped.
    private func TranslateUs(usage uint32, shifted bool) uint32 {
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
        if usage == 0x31U || usage == 0x64U {
            return if shifted {
                0x7CU
            } else {
                0x5CU
            }
        }
        if usage == 0x32U {
            return if shifted {
                0x7EU
            } else {
                0x23U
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
        return 0U
    }

    /// Translates printable HID usages according to UK ISO QWERTY.
    /// @param usage USB HID usage code.
    /// @param shifted True when Shift is held.
    /// @returns Printable ASCII byte, or 0 when unmapped.
    private func TranslateUk(usage uint32, shifted bool) uint32 {
        if usage == 0x1FU && shifted {
            return 0x22U
        }
        if usage == 0x34U {
            return if shifted {
                0x40U
            } else {
                0x27U
            }
        }
        if usage == 0x31U || usage == 0x32U {
            return if shifted {
                0x7EU
            } else {
                0x23U
            }
        }
        if usage == 0x64U {
            return if shifted {
                0x7CU
            } else {
                0x5CU
            }
        }
        return TranslateUs(usage, shifted)
    }

    /// Translates printable HID usages according to German QWERTZ (ASCII subset).
    /// @param usage USB HID usage code.
    /// @param shifted True when Shift is held.
    /// @returns Printable ASCII byte, or 0 when unmapped.
    private func TranslateDe(usage uint32, shifted bool) uint32 {
        if usage == 0x1CU {
            return if shifted {
                0x5AU
            } else {
                0x7AU
            }
        }
        if usage == 0x1DU {
            return if shifted {
                0x59U
            } else {
                0x79U
            }
        }
        if usage == 0x1FU && shifted {
            return 0x22U
        }
        if usage == 0x23U && shifted {
            return 0x26U
        }
        if usage == 0x24U && shifted {
            return 0x2FU
        }
        if usage == 0x25U && shifted {
            return 0x28U
        }
        if usage == 0x26U && shifted {
            return 0x29U
        }
        if usage == 0x27U && shifted {
            return 0x3DU
        }
        if usage == 0x2DU {
            return if shifted {
                0x3FU
            } else {
                0x2DU
            }
        }
        if usage == 0x30U {
            return if shifted {
                0x2AU
            } else {
                0x2BU
            }
        }
        if usage == 0x31U || usage == 0x32U {
            return if shifted {
                0x27U
            } else {
                0x23U
            }
        }
        if usage == 0x36U {
            return if shifted {
                0x3BU
            } else {
                0x2CU
            }
        }
        if usage == 0x37U {
            return if shifted {
                0x3AU
            } else {
                0x2EU
            }
        }
        if usage == 0x38U {
            return if shifted {
                0x5FU
            } else {
                0x2DU
            }
        }
        if usage == 0x64U {
            return if shifted {
                0x3EU
            } else {
                0x3CU
            }
        }
        return TranslateUs(usage, shifted)
    }

    /// Translates printable HID usages according to French AZERTY (ASCII subset).
    /// @param usage USB HID usage code.
    /// @param shifted True when Shift is held.
    /// @returns Printable ASCII byte, or 0 when unmapped.
    private func TranslateFr(usage uint32, shifted bool) uint32 {
        if usage == 0x04U {
            return if shifted {
                0x51U
            } else {
                0x71U
            }
        }
        if usage == 0x14U {
            return if shifted {
                0x41U
            } else {
                0x61U
            }
        }
        if usage == 0x1AU {
            return if shifted {
                0x5AU
            } else {
                0x7AU
            }
        }
        if usage == 0x1DU {
            return if shifted {
                0x57U
            } else {
                0x77U
            }
        }
        if usage == 0x33U {
            return if shifted {
                0x4DU
            } else {
                0x6DU
            }
        }
        if usage == 0x10U {
            return if shifted {
                0x3FU
            } else {
                0x2CU
            }
        }
        if usage == 0x36U {
            return if shifted {
                0x2EU
            } else {
                0x3BU
            }
        }
        if usage == 0x37U {
            return if shifted {
                0x2FU
            } else {
                0x3AU
            }
        }
        if usage == 0x38U {
            return if shifted {
                0x21U
            } else {
                0x21U
            }
        }
        if usage >= 0x1EU && usage <= 0x27U {
            if shifted {
                if usage == 0x27U {
                    return 0x30U
                }
                return 0x31U + (usage - 0x1EU)
            }
            if usage == 0x1EU {
                return 0x26U
            }
            if usage == 0x20U {
                return 0x22U
            }
            if usage == 0x21U {
                return 0x27U
            }
            if usage == 0x22U {
                return 0x28U
            }
            if usage == 0x23U {
                return 0x2DU
            }
            if usage == 0x25U {
                return 0x5FU
            }
            if usage == 0x27U {
                return 0x40U
            }
        }
        if usage == 0x2DU {
            return if shifted {
                0x29U
            } else {
                0x29U
            }
        }
        if usage == 0x2EU {
            return if shifted {
                0x2BU
            } else {
                0x3DU
            }
        }
        if usage == 0x64U {
            return if shifted {
                0x3EU
            } else {
                0x3CU
            }
        }
        return TranslateUs(usage, shifted)
    }

    /// Translates printable HID usages according to US Colemak.
    /// @param usage USB HID usage code.
    /// @param shifted True when Shift is held.
    /// @returns Printable ASCII byte, or 0 when unmapped.
    private func TranslateColemak(usage uint32, shifted bool) uint32 {
        if usage >= 0x04U && usage <= 0x1DU {
            let ch = uint32(_colemakAlpha[int32(usage - 0x04U)])
            if ch == 59U {
                return if shifted {
                    58U
                } else {
                    59U
                }
            }
            return if shifted {
                ch - 32U
            } else {
                ch
            }
        }
        if usage == 0x33U {
            return if shifted {
                0x4FU
            } else {
                0x6FU
            }
        }
        return TranslateUs(usage, shifted)
    }

    /// Translates printable HID usages according to US Dvorak.
    /// @param usage USB HID usage code.
    /// @param shifted True when Shift is held.
    /// @returns Printable ASCII byte, or 0 when unmapped.
    private func TranslateDvorak(usage uint32, shifted bool) uint32 {
        if usage >= 0x04U && usage <= 0x1DU {
            let idx = int32(usage - 0x04U)
            return if shifted {
                uint32(_dvorakAlphaShift[idx])
            } else {
                uint32(_dvorakAlpha[idx])
            }
        }
        if usage == 0x2DU {
            return if shifted {
                0x7BU
            } else {
                0x5BU
            }
        }
        if usage == 0x2EU {
            return if shifted {
                0x7DU
            } else {
                0x5DU
            }
        }
        if usage == 0x2FU {
            return if shifted {
                0x3FU
            } else {
                0x2FU
            }
        }
        if usage == 0x30U {
            return if shifted {
                0x2BU
            } else {
                0x3DU
            }
        }
        if usage == 0x33U {
            return if shifted {
                0x53U
            } else {
                0x73U
            }
        }
        if usage == 0x34U {
            return if shifted {
                0x5FU
            } else {
                0x2DU
            }
        }
        if usage == 0x36U {
            return if shifted {
                0x57U
            } else {
                0x77U
            }
        }
        if usage == 0x37U {
            return if shifted {
                0x56U
            } else {
                0x76U
            }
        }
        if usage == 0x38U {
            return if shifted {
                0x5AU
            } else {
                0x7AU
            }
        }
        return TranslateUs(usage, shifted)
    }

    /// Performs a case-insensitive ASCII comparison between a buffer slice and a lowercase literal.
    /// @param buf Source ASCII buffer.
    /// @param off Starting offset.
    /// @param len Slice byte length.
    /// @param lit Expected lowercase literal.
    /// @returns True when lengths and ASCII characters match ignoring case.
    private func MatchesLower(buf[]uint8, off int32, len int32, lit string) bool {
        if len != lit.Length {
            return false
        }
        var i int32 = 0
        while i < len {
            var b = buf[off + i]
            if b >= 65U && b <= 90U {
                b = b + 32U
            }
            if uint32(b) != uint32(lit[i]) {
                return false
            }
            i = i + 1
        }
        return true
    }
}
