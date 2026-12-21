package Basalt.Sip.Shell

import Basalt.Desktop.Sdk
import Basalt.Sip.Common

/// Renders the active compositor window list over <see cref="BasaltDesktopSession.ListWindows"/> and hit-tests row clicks for window focusing.
public class InspectorView {
    /// Maximum active windows cached per refresh.
    private const MaxListed int32 = 32

    /// Cached window metadata records populated by <see cref="Refresh"/>.
    private var _windows[]BasaltWindowInfo = [32]BasaltWindowInfo{}

    /// Valid entry count currently stored in <see cref="_windows"/>.
    private var _count int32 = 0

    /// Reusable ASCII scratch buffer for formatting window title and dimension rows.
    private var _rowBuf[]uint8 = [96]uint8{}

    /// Reusable 12-byte decimal digit formatting scratch buffer avoiding per-frame heap allocations.
    private var _digitTmp[]uint8 = [12]uint8{}

    /// Initializes a new empty active window inspector.
    public init() { }

    /// Refreshes the cached active window list from <paramref name="desktop"/> via `CompOpListWindows`.
    /// @param desktop Connected UI.COMP desktop session.
    public func Refresh(desktop BasaltDesktopSession) void {
        var n int32 = 0
        if desktop.ListWindows(_windows, out n) == SipServiceProtocol.RpcOk {
            _count = n
        } else {
            _count = 0
        }
    }

    /// Renders the active window table into <paramref name="win"/> using <see cref="BasaltDesktopCanvas"/>.
    /// @param win Target inspector <see cref="BasaltWindow"/>.
    /// @param scale Active integer HiDPI UI scale factor (1 or 2).
    public func Render(win BasaltWindow, scale uint32) void {
        let s = if scale >= 2U {
            2U
        } else {
            1U
        }
        let w = win.Width
        let h = win.Height
        let pad = 12U * s
        win.FillSolid(0xFF0F172AU)

        let headerH = 30U * s
        win.FillRect(0U, 0U, w, headerH, 0xFF162033U)
        win.FillRect(0U, headerH - s, w, s, 0xFF334155U)
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(pad),
            int32(10U * s),
            "ACTIVE WINDOWS (Click to focus)",
            0xFF38BDF8U,
            s
        )

        let listTop = headerH + (10U * s)
        let rowH = 24U * s
        var r int32 = 0
        while r < _count {
            let ry = listTop + (uint32(r) * rowH)
            if (ry + rowH) > h {
                break
            }
            let info = _windows[r]
            let rowBg = if info.IsFocused {
                0xFF1E3A5FU
            } else if (r & 1) == 1 {
                0xFF131D31U
            } else {
                0xFF0F172AU
            }
            let rowBorder = if info.IsFocused {
                0xFF38BDF8U
            } else {
                0x00000000U
            }
            if w > (pad * 2U) {
                BasaltDesktopCanvas.FillRoundedRect(
                    win,
                    int32(pad - (4U * s)),
                    int32(ry),
                    w - ((pad - (4U * s)) * 2U),
                    rowH - (2U * s),
                    4U * s,
                    if info.IsFocused {
                        s
                    } else {
                        0U
                    },
                    rowBg,
                    rowBorder
                )
            }

            var len int32 = 0
            AppendChar(_rowBuf, ref len, 96, 35U)
            AppendU32(_rowBuf, ref len, 96, info.WindowId)
            AppendChar(_rowBuf, ref len, 96, 32U)
            let tLen = info.CopyTitleAscii(_rowBuf, len, 16)
            if tLen > 0 {
                len = len + tLen
            } else {
                AppendLiteral(_rowBuf, ref len, 96, "(untitled)")
            }
            AppendLiteral(_rowBuf, ref len, 96, "  ")
            AppendU32(_rowBuf, ref len, 96, info.Width)
            AppendChar(_rowBuf, ref len, 96, 120U)
            AppendU32(_rowBuf, ref len, 96, info.Height)
            if info.IsFocused {
                AppendLiteral(_rowBuf, ref len, 96, " *")
            }

            let fg = if info.IsFocused {
                0xFFF8FAFCU
            } else if info.IsChromeless {
                0xFF94A3B8U
            } else {
                0xFFE2E8F0U
            }
            BasaltDesktopCanvas.DrawTextAa(win, int32(pad), int32(ry + (7U * s)), _rowBuf, 0, len, fg, s)
            r = r + 1
        }

        if _count == 0 {
            BasaltDesktopCanvas.DrawTextAa(win, int32(pad), int32(listTop), "(no active windows)", 0xFF64748BU, s)
        }
    }

    /// Hit-tests a window-local pointer Y coordinate against rendered window rows and returns the clicked non-chromeless window identifier, or 0.
    /// @param relY Window-local pointer Y coordinate.
    /// @param scale Active integer HiDPI UI scale factor (1 or 2).
    /// @returns Clicked one-based window identifier, or 0 when no focusable row matched.
    public func HitTestRow(relY uint32, scale uint32) uint32 {
        let s = if scale >= 2U {
            2U
        } else {
            1U
        }
        let listTop = (30U * s) + (10U * s)
        let rowH = 24U * s
        if relY < listTop {
            return 0U
        }
        let idx = int32((relY - listTop) / rowH)
        if idx < 0 || idx >= _count {
            return 0U
        }
        let info = _windows[idx]
        if info.IsChromeless {
            return 0U
        }
        return info.WindowId
    }

    /// Appends one ASCII byte into <paramref name="dst"/>.
    /// @param dst Target byte buffer.
    /// @param len Current length updated in place.
    /// @param cap Maximum capacity of <paramref name="dst"/>.
    /// @param b ASCII byte to append.
    private func AppendChar(dst[]uint8, ref len int32, cap int32, b uint8) void {
        if len < cap {
            dst[len] = b
            len = len + 1
        }
    }

    /// Appends an ASCII string literal into <paramref name="dst"/>.
    /// @param dst Target byte buffer.
    /// @param len Current length updated in place.
    /// @param cap Maximum capacity of <paramref name="dst"/>.
    /// @param text ASCII literal to append.
    private func AppendLiteral(dst[]uint8, ref len int32, cap int32, text string) void {
        var i int32 = 0
        while i < text.Length && len < cap {
            dst[len] = uint8(text[i])
            len = len + 1
            i = i + 1
        }
    }

    /// Appends an unsigned 32-bit decimal integer into <paramref name="dst"/>.
    /// @param dst Target byte buffer.
    /// @param len Current length updated in place.
    /// @param cap Maximum capacity of <paramref name="dst"/>.
    /// @param value Unsigned integer to format.
    private func AppendU32(dst[]uint8, ref len int32, cap int32, value uint32) void {
        if value == 0U {
            AppendChar(dst, ref len, cap, 48U)
            return
        }
        var dCount int32 = 0
        var cur = value
        while cur > 0U && dCount < 12 {
            _digitTmp[dCount] = uint8(48U + (cur % 10U))
            cur = cur / 10U
            dCount = dCount + 1
        }
        var k = dCount - 1
        while k >= 0 {
            AppendChar(dst, ref len, cap, _digitTmp[k])
            k = k - 1
        }
    }
}
