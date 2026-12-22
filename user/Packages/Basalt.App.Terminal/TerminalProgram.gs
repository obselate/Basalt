package Basalt.App.Terminal

import Basalt.Desktop.Sdk
import Basalt.Sdk
import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Standalone Ring-3 graphical terminal package (`basalt.terminal`) using shared inline title bar chrome and tickless Event Port waiting.
public shared class TerminalProgram {
    /// Maximum scrollback lines stored in the circular terminal buffer.
    private const MaxLines int32 = 32

    /// Maximum ASCII characters per scrollback line.
    private const LineStride int32 = 80

    /// Maximum command line input length.
    private const MaxInput int32 = 64

    /// Circular scrollback ASCII storage (`MaxLines * LineStride`).
    private var _lines[]uint8 = [2560]uint8{}

    /// Valid lengths per scrollback line slot.
    private var _lineLens[]int32 = [32]int32{}

    /// Total lines appended to scrollback.
    private var _lineTotal int32 = 0

    /// Vertical scroll offset in lines from the bottom of scrollback.
    private var _scrollBack int32 = 0

    /// Active command line input buffer.
    private var _input[]uint8 = [64]uint8{}

    /// Current length of <see cref="_input"/>.
    private var _inputLen int32 = 0

    /// Last executed command buffer recalled with `Up` arrow.
    private var _lastCmd[]uint8 = [64]uint8{}

    /// Length of <see cref="_lastCmd"/>.
    private var _lastCmdLen int32 = 0

    /// Active tab index (`0` or `1`).
    private var _activeTab int32 = 0

    /// Reusable 80-byte formatting buffer.
    private var _fmt[]uint8 = [80]uint8{}

    /// Reusable 64-byte history persistence buffer.
    private var _histBuf[]uint8 = [64]uint8{}

    /// Primary SIP entry point invoked by SipStart.
    /// @param ctrlEp Supervisor bootstrap channel endpoint handle.
    /// @param reserved Unused secondary entry argument.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(ctrlEp uint64, reserved uint64) void {
        let _ = reserved
        var app BasaltApp? = nil
        if !BasaltApp.TryAttach(ctrlEp, out app) || app == nil {
            return
        }
        let exitCode = Run(app)
        app.Exit(exitCode)
        app.Dispose()
    }

    /// Runs the terminal window lifecycle until closed or `exit` is entered.
    /// @param app Attached foreground or detached `KindApp` runtime context.
    /// @returns Zero on clean exit, or a non-zero diagnostic code.
    private func Run(app BasaltApp) int32 {
        var desktop BasaltDesktopSession? = nil
        if BasaltDesktopSession.Connect(app.Directory, out desktop) != SipServiceProtocol.RpcOk || desktop == nil {
            return 2
        }
        if desktop.SubscribeEvents() != SipServiceProtocol.RpcOk {
            desktop.Dispose()
            return 3
        }
        var geom BasaltDesktopGeometry = default
        let _ = desktop.QueryDesktopGeometry(out geom)
        let scale = if geom.UiScale >= 2U {
            2U
        } else {
            1U
        }
        let winW = if geom.Width > 700U {
            460U * scale
        } else {
            420U
        }
        let winH = if geom.Height > 500U {
            280U * scale
        } else {
            240U
        }
        let winX = 48U
        let winY = 48U
        var win BasaltWindow? = nil
        if desktop.CreateWindow(
            winX,
            winY,
            winW,
            winH,
            20U,
            out win,
            VulkanCapsuleProtocol.WindowFlagSharedTitleBar,
            "Terminal"
        ) != SipServiceProtocol.RpcOk ||
            win == nil {
            desktop.Dispose()
            return 4
        }
        let _ = win.SetSharedTitleBarRegion(uint16(80U * scale), 0U, uint16(180U * scale), uint16(24U * scale))
        ResetLines()
        LoadHistory(app.AppFs)
        Render(win, scale)

        var running = true
        var ev BasaltWindowEvent = default
        while running {
            let st = desktop.WaitEvent(out ev, SipAbi.NoDeadline)
            if st == -10 {
                break
            }
            var dirty = false
            while true {
                if ev.Kind == VulkanCapsuleProtocol.CompEventCloseRequested {
                    running = false
                    break
                }
                if ev.Kind == VulkanCapsuleProtocol.CompEventPointerWheel {
                    let dy = int32(ev.Param1)
                    if dy > 0 && _scrollBack < MaxLines {
                        _scrollBack = _scrollBack + 1
                        dirty = true
                    } else if dy < 0 && _scrollBack > 0 {
                        _scrollBack = _scrollBack - 1
                        dirty = true
                    }
                } else if ev.Kind == VulkanCapsuleProtocol.CompEventKeyDown {
                    if HandleKey(app, ev.KeyCode, ev.UnicodeChar, ref running) {
                        dirty = true
                    }
                }
                if !desktop.PollEvent(out ev) {
                    break
                }
            }
            if running && dirty {
                Render(win, scale)
            }
        }

        win.Dispose()
        desktop.Dispose()
        return 0
    }

    /// Processes one terminal key press.
    /// @param app Runtime app context for clock and persistence.
    /// @param keyCode Key code or ASCII byte.
    /// @param unicodeChar Printable ASCII character or 0.
    /// @param running Set false when `exit` is executed.
    /// @returns True when the terminal surface needs repaint.
    private func HandleKey(app BasaltApp, keyCode uint32, unicodeChar uint32, ref running bool) bool {
        if keyCode == 10U || keyCode == 13U {
            ExecuteCommand(app, ref running)
            return true
        }
        if keyCode == 8U || keyCode == 127U {
            if _inputLen > 0 {
                _inputLen = _inputLen - 1
                return true
            }
            return false
        }
        if keyCode == InputNetworkProtocol.KeyUp && _lastCmdLen > 0 {
            var i int32 = 0
            while i < _lastCmdLen && i < MaxInput {
                _input[i] = _lastCmd[i]
                i = i + 1
            }
            _inputLen = _lastCmdLen
            return true
        }
        if keyCode == InputNetworkProtocol.KeyDown {
            _inputLen = 0
            return true
        }
        if keyCode == 0x09U {
            _activeTab = 1 - _activeTab
            return true
        }
        if unicodeChar >= 32U && unicodeChar <= 126U && _inputLen < MaxInput {
            _input[_inputLen] = uint8(unicodeChar)
            _inputLen = _inputLen + 1
            return true
        }
        return false
    }

    /// Executes the built-in command currently buffered in <see cref="_input"/>.
    /// @param app Runtime app context for scoped storage.
    /// @param running Set false when `exit` runs.
    private func ExecuteCommand(app BasaltApp, ref running bool) void {
        if _inputLen == 0 {
            PushLiteral("> ")
            return
        }
        var k int32 = 0
        while k < _inputLen {
            _lastCmd[k] = _input[k]
            k = k + 1
        }
        _lastCmdLen = _inputLen
        SaveHistory(app.AppFs)

        var pLen int32 = 0
        AppendLiteral(_fmt, ref pLen, LineStride, "> ")
        var c int32 = 0
        while c < _inputLen && pLen < LineStride {
            _fmt[pLen] = _input[c]
            pLen = pLen + 1
            c = c + 1
        }
        PushSlice(_fmt, pLen)

        if EqualsLiteral("clear") {
            ResetLines()
        } else if EqualsLiteral("help") {
            PushLiteral("Commands: help clear clock uname echo exit")
        } else if EqualsLiteral("uname") {
            PushLiteral("Basalt OS (ZeroCore Ring-3 Terminal v1)")
        } else if EqualsLiteral("clock") {
            var cLen int32 = 0
            AppendLiteral(_fmt, ref cLen, LineStride, "UTC epoch s: ")
            AppendU64(_fmt, ref cLen, LineStride, BasaltClock.NowUtcSeconds())
            PushSlice(_fmt, cLen)
        } else if EqualsLiteral("exit") {
            running = false
        } else if _inputLen >= 5 &&
            _input[0] == 101U &&
            _input[1] == 99U &&
            _input[2] == 104U &&
            _input[3] == 111U &&
            _input[4] == 32U {
            var eLen int32 = 0
            var i int32 = 5
            while i < _inputLen && eLen < LineStride {
                _fmt[eLen] = _input[i]
                eLen = eLen + 1
                i = i + 1
            }
            PushSlice(_fmt, eLen)
        } else {
            PushLiteral("Unknown command (type help)")
        }
        _inputLen = 0
        _scrollBack = 0
    }

    /// Renders and presents the terminal surface.
    /// @param win Target terminal window.
    /// @param s HiDPI scale factor.
    private func Render(win BasaltWindow, s uint32) void {
        let w = win.Width
        let h = win.Height
        let pad = 12U * s
        win.FillSolid(0xFF10151CU)

        let tabH = 26U * s
        win.FillRect(0U, 0U, w, tabH, 0xFF171E28U)
        win.FillRect(0U, tabH - s, w, s, 0xFF2B3442U)
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(pad),
            int32(8U * s),
            "Tab 1",
            if _activeTab == 0 {
                0xFFD97736U
            } else {
                0xFF8B95A5U
            },
            s
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(pad + (56U * s)),
            int32(8U * s),
            "Tab 2",
            if _activeTab == 1 {
                0xFFD97736U
            } else {
                0xFF8B95A5U
            },
            s
        )

        let lineH = 16U * s
        let promptH = 28U * s
        let bodyTop = tabH + (8U * s)
        let promptY = if h > (promptH + pad) {
            h - promptH - pad
        } else {
            bodyTop
        }
        let maxRows = if promptY > bodyTop {
            int32((promptY - bodyTop) / lineH)
        } else {
            0
        }
        let avail = if _lineTotal < MaxLines {
            _lineTotal
        } else {
            MaxLines
        }
        let startOffset = if _scrollBack < avail {
            _scrollBack
        } else {
            0
        }
        let endIdx = _lineTotal - startOffset
        let firstIdx = if endIdx > maxRows {
            endIdx - maxRows
        } else {
            0
        }
        var row int32 = 0
        var idx = firstIdx
        while idx < endIdx && row < maxRows {
            let slot = idx % MaxLines
            BasaltDesktopCanvas.DrawTextAa(
                win,
                int32(pad),
                int32(bodyTop + (uint32(row) * lineH)),
                _lines,
                slot * LineStride,
                _lineLens[slot],
                0xFFE2E8F0U,
                s
            )
            idx = idx + 1
            row = row + 1
        }
        BasaltDesktopCanvas.FillRoundedRect(
            win,
            int32(pad),
            int32(promptY),
            w - (pad * 2U),
            promptH,
            4U * s,
            s,
            0xFF171E28U,
            0xFFD97736U
        )
        BasaltDesktopCanvas.DrawTextAa(win, int32(pad + (8U * s)), int32(promptY + (8U * s)), ">", 0xFFD97736U, s)
        if _inputLen > 0 {
            BasaltDesktopCanvas.DrawTextAa(
                win,
                int32(pad + (22U * s)),
                int32(promptY + (8U * s)),
                _input,
                0,
                _inputLen,
                0xFFF8FAFCU,
                s
            )
        }
        let _ = win.Present(VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash)
    }

    /// Initializes the scrollback banner.
    private func ResetLines() void {
        _lineTotal = 0
        _scrollBack = 0
        PushLiteral("Basalt Terminal ready. Type 'help'.")
    }

    /// Appends a string literal to scrollback.
    /// @param text Short ASCII line.
    private func PushLiteral(text string) void {
        var len int32 = 0
        AppendLiteral(_fmt, ref len, LineStride, text)
        PushSlice(_fmt, len)
    }

    /// Appends bytes from <paramref name="src"/> to scrollback.
    /// @param src Source ASCII buffer.
    /// @param len Valid length in <paramref name="src"/>.
    private func PushSlice(src[]uint8, len int32) void {
        let slot = _lineTotal % MaxLines
        let baseOff = slot * LineStride
        let cnt = if len > LineStride {
            LineStride
        } else {
            len
        }
        var i int32 = 0
        while i < cnt {
            _lines[baseOff + i] = src[i]
            i = i + 1
        }
        _lineLens[slot] = cnt
        _lineTotal = _lineTotal + 1
    }

    /// Compares <see cref="_input"/> against an ASCII literal.
    /// @param literal Expected command literal.
    /// @returns True when matched.
    private func EqualsLiteral(literal string) bool {
        if _inputLen != literal.Length {
            return false
        }
        var i int32 = 0
        while i < _inputLen {
            if _input[i] != uint8(literal[i]) {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Loads the last command from `/data/history.txt` when storage is granted.
    /// @param fs Optional scoped filesystem handle.
    private func LoadHistory(fs BasaltFs?) void {
        if fs == nil {
            return
        }
        var n int32 = 0
        if fs.ReadAllBytes("/data/history.txt", _histBuf, out n) == SipServiceProtocol.RpcOk && n > 0 {
            var i int32 = 0
            while i < n && i < MaxInput {
                _lastCmd[i] = _histBuf[i]
                i = i + 1
            }
            _lastCmdLen = i
        }
    }

    /// Persists the last command to `/data/history.txt` when storage is granted.
    /// @param fs Optional scoped filesystem handle.
    private func SaveHistory(fs BasaltFs?) void {
        if fs == nil || _lastCmdLen <= 0 {
            return
        }
        var i int32 = 0
        while i < _lastCmdLen {
            _histBuf[i] = _lastCmd[i]
            i = i + 1
        }
        let _ = fs.WriteAllBytes("/data", "history.txt", _histBuf, _lastCmdLen)
    }

    /// Appends an ASCII literal into <paramref name="dst"/>.
    /// @param dst Target buffer.
    /// @param len Current length updated in place.
    /// @param cap Maximum capacity.
    /// @param text String literal.
    private func AppendLiteral(dst[]uint8, ref len int32, cap int32, text string) void {
        var i int32 = 0
        while i < text.Length && len < cap {
            dst[len] = uint8(text[i])
            len = len + 1
            i = i + 1
        }
    }

    /// Appends an unsigned 64-bit decimal value into <paramref name="dst"/>.
    /// @param dst Target buffer.
    /// @param len Current length updated in place.
    /// @param cap Maximum capacity.
    /// @param value Integer to format.
    private func AppendU64(dst[]uint8, ref len int32, cap int32, value uint64) void {
        if value == 0UL {
            if len < cap {
                dst[len] = 48U
                len = len + 1
            }
            return
        }
        let tmp = [24]uint8{}
        var cnt int32 = 0
        var cur = value
        while cur > 0UL && cnt < 24 {
            tmp[cnt] = uint8(48UL + (cur % 10UL))
            cur = cur / 10UL
            cnt = cnt + 1
        }
        var k = cnt - 1
        while k >= 0 && len < cap {
            dst[len] = tmp[k]
            len = len + 1
            k = k - 1
        }
    }
}
