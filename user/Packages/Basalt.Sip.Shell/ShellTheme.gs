package Basalt.Sip.Shell

import Basalt.Desktop.Sdk
import Basalt.Sip.Common

/// Provides Basalt mineral palettes, copper active accents, prism glyph rendering, and allocation-free ASCII formatters for Shell v1.
public shared class ShellTheme {
    /// Active compositor theme preset identifier (`0`=Slate Dark, `1`=Midnight Indigo, `2`=Graphite Light).
    public var ActiveTheme uint32 = VulkanCapsuleProtocol.CompThemeSlateDark

    /// Restrained copper accent highlighting focus, active icons, and selected controls.
    public const AccentCopper uint32 = 0xFFD97736U

    /// Muted copper highlight for hovered interactive elements.
    public const AccentCopperSoft uint32 = 0xFFE59A63U

    /// Subtle success status tint for grant and online indicators.
    public const StatusOk uint32 = 0xFF4ADE80U

    /// Subtle alert tint for attention dots and destructive actions.
    public const StatusAlert uint32 = 0xFFEF4444U

    /// Reusable 24-byte scratch array for unsigned decimal conversion.
    private var _digits[]uint8 = [24]uint8{}

    /// Returns the translucent or solid surface fill color for Shell overlays.
    /// @returns 32-bit B8G8R8A8 surface color.
    public func PanelBg() uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeMidnightIndigo {
            return 0xF0121028U
        }
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return 0xF0F1EFEAU
        }
        return 0xF0141922U
    }

    /// Returns the elevated card fill color inside Start, Switcher, and dialogs.
    /// @returns 32-bit B8G8R8A8 card fill color.
    public func CardBg() uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeMidnightIndigo {
            return 0xFF1D1A3DU
        }
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return 0xFFFFFFFFU
        }
        return 0xFF1D2430U
    }

    /// Returns the hovered or selected row/cell fill color.
    /// @returns 32-bit B8G8R8A8 hover fill color.
    public func HoverBg() uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeMidnightIndigo {
            return 0xFF2B2656U
        }
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return 0xFFE4E0D8U
        }
        return 0xFF2A3445U
    }

    /// Returns the fine hairline border color for Shell surfaces.
    /// @returns 32-bit B8G8R8A8 border color.
    public func Border() uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeMidnightIndigo {
            return 0xFF3E3875U
        }
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return 0xFFC5BFB2U
        }
        return 0xFF333D4EU
    }

    /// Returns the primary readable text foreground color.
    /// @returns 32-bit B8G8R8A8 foreground color.
    public func TextPrimary() uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return 0xFF1E2228U
        }
        return 0xFFF2F4F8U
    }

    /// Returns the secondary muted text foreground color.
    /// @returns 32-bit B8G8R8A8 muted foreground color.
    public func TextMuted() uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return 0xFF5D626CU
        }
        return 0xFF98A3B3U
    }

    /// Returns the dim backdrop color behind trusted overlays.
    /// @returns 32-bit B8G8R8A8 scrim color.
    public func Scrim() uint32 -> 0xB80A0D12U

    /// Draws the geometric Basalt prism symbol with no wordmark at the specified top-left position.
    /// @param win Target window surface.
    /// @param x Left pixel coordinate.
    /// @param y Top pixel coordinate.
    /// @param size Square pixel dimension.
    /// @param color 32-bit B8G8R8A8 prism fill color.
    public func DrawBasaltSymbol(win BasaltWindow, x int32, y int32, size uint32, color uint32) void {
        if size < 8U {
            return
        }
        let s = int32(size)
        let cx = x + (s / 2)
        let halfTop = s / 4
        let halfBot = (s * 42) / 100
        var row int32 = 0
        while row < s {
            let py = y + row
            if py >= 0 && py < int32(win.Height) {
                var span int32 = 0
                if row < (s / 3) {
                    span = (halfTop * (row + 1)) / (s / 3)
                } else {
                    let frac = row - (s / 3)
                    let rem = s - (s / 3)
                    span = halfTop + (((halfBot - halfTop) * frac) / rem)
                }
                let x0 = cx - span
                let x1 = cx + span
                if x0 < int32(win.Width) && x1 >= 0 {
                    let cx0 = if x0 < 0 {
                        0U
                    } else {
                        uint32(x0)
                    }
                    let cx1 = if x1 >= int32(win.Width) {
                        win.Width - 1U
                    } else {
                        uint32(x1)
                    }
                    if cx1 >= cx0 {
                        win.FillRect(cx0, uint32(py), (cx1 - cx0) + 1U, 1U, color)
                    }
                }
            }
            row = row + 1
        }
        let cutH = if size >= 16U {
            size / 8U
        } else {
            1U
        }
        let cutY = uint32(y + ((s * 62) / 100))
        let cutX = uint32(x + ((s * 28) / 100))
        let cutW = uint32((s * 44) / 100)
        if cutX + cutW < win.Width && cutY + cutH < win.Height {
            win.FillRect(cutX, cutY, cutW, cutH, PanelBg())
        }
    }

    /// Appends one ASCII byte into <paramref name="dst"/> when capacity allows.
    /// @param dst Target byte buffer.
    /// @param len Current length updated in place.
    /// @param cap Maximum capacity of <paramref name="dst"/>.
    /// @param b ASCII byte value.
    public func AppendChar(dst[]uint8, ref len int32, cap int32, b uint8) void {
        if len < cap {
            dst[len] = b
            len = len + 1
        }
    }

    /// Appends an ASCII string literal into <paramref name="dst"/> without allocating.
    /// @param dst Target byte buffer.
    /// @param len Current length updated in place.
    /// @param cap Maximum capacity of <paramref name="dst"/>.
    /// @param text ASCII string literal.
    public func AppendLiteral(dst[]uint8, ref len int32, cap int32, text string) void {
        var i int32 = 0
        while i < text.Length && len < cap {
            dst[len] = uint8(text[i])
            len = len + 1
            i = i + 1
        }
    }

    /// Appends an unsigned 64-bit decimal integer into <paramref name="dst"/> without allocating.
    /// @param dst Target byte buffer.
    /// @param len Current length updated in place.
    /// @param cap Maximum capacity of <paramref name="dst"/>.
    /// @param value Unsigned integer to format.
    public func AppendU64(dst[]uint8, ref len int32, cap int32, value uint64) void {
        if value == 0UL {
            AppendChar(dst, ref len, cap, 48U)
            return
        }
        var count int32 = 0
        var cur = value
        while cur > 0UL && count < 24 {
            _digits[count] = uint8(48UL + (cur % 10UL))
            cur = cur / 10UL
            count = count + 1
        }
        var k = count - 1
        while k >= 0 && len < cap {
            dst[len] = _digits[k]
            len = len + 1
            k = k - 1
        }
    }

    /// Appends a two-digit zero-padded decimal value (`00..99`).
    /// @param dst Target byte buffer.
    /// @param len Current length updated in place.
    /// @param cap Maximum capacity of <paramref name="dst"/>.
    /// @param value Value clamped to `0..99`.
    public func AppendTwoDigits(dst[]uint8, ref len int32, cap int32, value uint64) void {
        let v = value % 100UL
        AppendChar(dst, ref len, cap, uint8(48UL + (v / 10UL)))
        AppendChar(dst, ref len, cap, uint8(48UL + (v % 10UL)))
    }

    /// Formats a Unix UTC timestamp into `YYYY-MM-DD HH:MM` in <paramref name="dst"/>.
    /// @param unixSeconds Unix epoch timestamp in seconds.
    /// @param dst Target ASCII buffer.
    /// @param len Current length updated in place.
    /// @param cap Maximum capacity of <paramref name="dst"/>.
    public func AppendUtcDateTime(unixSeconds uint64, dst[]uint8, ref len int32, cap int32) void {
        let days = unixSeconds / 86400UL
        let sod = unixSeconds % 86400UL
        let hour = sod / 3600UL
        let min = (sod % 3600UL) / 60UL
        let z = days + 719468UL
        let era = z / 146097UL
        let doe = z - (era * 146097UL)
        let yoe = (doe - (doe / 1460UL) + (doe / 36524UL) - (doe / 146096UL)) / 365UL
        var y = yoe + (era * 400UL)
        let doy = doe - ((365UL * yoe) + (yoe / 4UL) - (yoe / 100UL))
        let mp = ((5UL * doy) + 2UL) / 153UL
        let d = doy - (((153UL * mp) + 2UL) / 5UL) + 1UL
        let m = if mp < 10UL {
            mp + 3UL
        } else {
            mp - 9UL
        }
        if m <= 2UL {
            y = y + 1UL
        }
        AppendU64(dst, ref len, cap, y)
        AppendChar(dst, ref len, cap, 45U)
        AppendTwoDigits(dst, ref len, cap, m)
        AppendChar(dst, ref len, cap, 45U)
        AppendTwoDigits(dst, ref len, cap, d)
        AppendChar(dst, ref len, cap, 32U)
        AppendTwoDigits(dst, ref len, cap, hour)
        AppendChar(dst, ref len, cap, 58U)
        AppendTwoDigits(dst, ref len, cap, min)
    }

    /// Returns true when two ASCII byte slices match case-insensitively.
    /// @param a First byte array.
    /// @param aOff Start offset in <paramref name="a"/>.
    /// @param aLen Length in <paramref name="a"/>.
    /// @param b Second byte array.
    /// @param bOff Start offset in <paramref name="b"/>.
    /// @param bLen Length in <paramref name="b"/>.
    /// @returns True when equal ignoring ASCII case.
    public func SliceEqualsIgnoreCase(a[]uint8, aOff int32, aLen int32, b[]uint8, bOff int32, bLen int32) bool {
        if aLen != bLen {
            return false
        }
        var i int32 = 0
        while i < aLen {
            if ToLowerAscii(a[aOff + i]) != ToLowerAscii(b[bOff + i]) {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Returns true when ASCII slice <paramref name="hay"/> begins with <paramref name="needle"/> ignoring ASCII case.
    /// @param hay Candidate byte slice.
    /// @param hayOff Start offset in <paramref name="hay"/>.
    /// @param hayLen Length in <paramref name="hay"/>.
    /// @param needle Prefix byte slice.
    /// @param needleOff Start offset in <paramref name="needle"/>.
    /// @param needleLen Prefix byte length.
    /// @returns True when prefixed.
    public func SliceStartsWithIgnoreCase(
        hay[]uint8,
        hayOff int32,
        hayLen int32,
        needle[]uint8,
        needleOff int32,
        needleLen int32
    ) bool {
        if needleLen > hayLen {
            return false
        }
        var i int32 = 0
        while i < needleLen {
            if ToLowerAscii(hay[hayOff + i]) != ToLowerAscii(needle[needleOff + i]) {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Returns true when ASCII slice <paramref name="hay"/> contains <paramref name="needle"/> ignoring ASCII case.
    /// @param hay Candidate byte slice.
    /// @param hayOff Start offset in <paramref name="hay"/>.
    /// @param hayLen Length in <paramref name="hay"/>.
    /// @param needle Substring byte slice.
    /// @param needleLen Substring byte length.
    /// @returns True when found.
    public func SliceContainsIgnoreCase(hay[]uint8, hayOff int32, hayLen int32, needle[]uint8, needleLen int32) bool {
        if needleLen == 0 {
            return true
        }
        if needleLen > hayLen {
            return false
        }
        let maxStart = hayLen - needleLen
        var start int32 = 0
        while start <= maxStart {
            if SliceStartsWithIgnoreCase(hay, hayOff + start, hayLen - start, needle, 0, needleLen) {
                return true
            }
            start = start + 1
        }
        return false
    }

    /// Converts an ASCII uppercase letter (`A..Z`) to lowercase (`a..z`).
    /// @param ch Input ASCII byte.
    /// @returns Lowercased byte.
    public func ToLowerAscii(ch uint8) uint8 {
        if ch >= 65U && ch <= 90U {
            return ch + 32U
        }
        return ch
    }
}
