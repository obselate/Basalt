package Basalt.Sip.Shell

import Basalt.Desktop.Sdk
import Basalt.Sdk
import Basalt.Sip.Common

/// Renders the lower-left Open Edge shell surface and its multi-window popover list, implementing quick-return and maximized auto-hide.
public shared class OpenEdgeView {
    /// Maximum app icons concurrently displayed on Open Edge.
    private const MaxEdgeIcons int32 = 12

    /// Maximum window entries shown inside an app's multi-window popover list.
    private const MaxPopoverRows int32 = 10

    /// Transparent bottom-left Open Edge overlay window.
    public var EdgeWindow BasaltWindow? = nil

    /// Popover window list for multi-window apps (`WindowFlagPopupMenu`).
    public var PopoverWindow BasaltWindow? = nil

    /// True while Open Edge is hidden because a maximized or fullscreen window occupies the workspace.
    public var IsAutoHidden bool = false

    /// True while Open Edge was temporarily revealed over a maximized window via lower-left dwell or `Super`.
    public var IsRevealedOverMax bool = false

    /// App slot index whose window list popover is currently open, or `-1`.
    public var PopoverAppIdx int32 = -1

    /// Screen width and height cached for positioning.
    private var _deskW uint32 = 1024U

    /// Screen height cached for positioning.
    private var _deskH uint32 = 768U

    /// Integer HiDPI scale factor (1 or 2).
    private var _scale uint32 = 1U

    /// Ordered app slot indices rendered after the Basalt symbol.
    private var _iconApps[]int32 = [12]int32{}

    /// Valid count in <see cref="_iconApps"/>.
    private var _iconCount int32 = 0

    /// Cached fixed-order window IDs inside the open popover list.
    private var _popWinIds[]uint32 = [10]uint32{}

    /// Cached window pin numbers inside the open popover list.
    private var _popWinPins[]uint32 = [10]uint32{}

    /// Cached popover title ASCII scratch (`MaxPopoverRows * 24`).
    private var _popTitles[]uint8 = [240]uint8{}

    /// Cached popover title lengths.
    private var _popTitleLens[]int32 = [10]int32{}

    /// Number of valid rows in the open popover list.
    private var _popCount int32 = 0

    /// Reusable scratch buffer for formatting icon and row text.
    private var _tmpBuf[]uint8 = [48]uint8{}

    /// Height in pixels of the Open Edge bar.
    /// @returns Bar height in pixels.
    public func BarHeight() uint32 -> 42U * _scale

    /// Width in pixels of one icon cell.
    /// @returns Icon cell width in pixels.
    private func CellWidth() uint32 -> 40U * _scale

    /// Creates the bottom-left Open Edge overlay window and registers shell insets with `UI.COMP`.
    /// @param desktop Connected `UI.COMP` session.
    /// @param deskW Desktop width in pixels.
    /// @param deskH Desktop height in pixels.
    /// @param scale Integer HiDPI scale factor.
    /// @returns True when created cleanly.
    public func Initialize(desktop BasaltDesktopSession, deskW uint32, deskH uint32, scale uint32) bool {
        _deskW = deskW
        _deskH = deskH
        _scale = if scale >= 2U {
            2U
        } else {
            1U
        }
        IsAutoHidden = false
        IsRevealedOverMax = false
        PopoverAppIdx = -1
        RebuildIconList()
        let _ = desktop.RegisterShellInsets(0U, 0U, 0U, BarHeight() + (6U * _scale), true)
        return EnsureEdgeWindow(desktop)
    }

    /// Synchronizes auto-hide state when the active workspace maximizes or unmaximizes a window.
    /// @param desktop Connected `UI.COMP` session.
    /// @param hasMaximized True when a maximized or fullscreen window is visible on the active workspace.
    public func SyncMaximizedVisibility(desktop BasaltDesktopSession, hasMaximized bool) void {
        if hasMaximized {
            if !IsRevealedOverMax && !IsAutoHidden {
                IsAutoHidden = true
                ClosePopover()
                DestroyEdgeWindow()
            }
        } else {
            if IsAutoHidden || IsRevealedOverMax {
                IsAutoHidden = false
                IsRevealedOverMax = false
                let _ = EnsureEdgeWindow(desktop)
            }
        }
    }

    /// Temporarily reveals Open Edge over a maximized window (called only by `ShellActionRevealOpenEdge` or `ShellActionToggleStart`).
    /// @param desktop Connected `UI.COMP` session.
    public func RevealOverMaximized(desktop BasaltDesktopSession) void {
        IsAutoHidden = false
        IsRevealedOverMax = true
        let _ = EnsureEdgeWindow(desktop)
        Render(desktop)
    }

    /// Rebuilds the ordered icon list (pinned apps stay when closed, unpinned apps appear only while running).
    public func RebuildIconList() void {
        _iconCount = 0
        var i int32 = 0
        while i < ShellStateStore.AppCount && _iconCount < MaxEdgeIcons {
            if ShellStateStore.AppPinned[i] != 0U || ShellStateStore.AppWinCount[i] > 0 {
                _iconApps[_iconCount] = i
                _iconCount = _iconCount + 1
            }
            i = i + 1
        }
    }

    /// Renders and presents the Open Edge surface directly over the wallpaper.
    /// @param desktop Connected `UI.COMP` session.
    public func Render(desktop BasaltDesktopSession) void {
        let _ = desktop
        RebuildIconList()
        let win BasaltWindow? = EdgeWindow
        if win == nil {
            return
        }
        let s = _scale
        let w = win.Width
        let h = win.Height
        let cellW = CellWidth()
        win.FillSolid(0x00000000U)

        BasaltDesktopCanvas.FillRoundedRect(win, 0, 0, w, h, 6U * s, s, ShellTheme.PanelBg(), ShellTheme.Border())
        ShellTheme.DrawBasaltSymbol(win, int32(10U * s), int32(10U * s), 22U * s, ShellTheme.AccentCopper)

        var idx int32 = 0
        while idx < _iconCount {
            let appIdx = _iconApps[idx]
            let x = (4U * s) + (uint32(idx + 1) * cellW)
            if x + cellW > w {
                break
            }
            let running = ShellStateStore.AppWinCount[appIdx] > 0
            let isFocusedApp = IsAppFocused(appIdx)
            if isFocusedApp {
                BasaltDesktopCanvas.FillRoundedRect(
                    win,
                    int32(x + (2U * s)),
                    int32(4U * s),
                    cellW - (4U * s),
                    h - (8U * s),
                    4U * s,
                    s,
                    ShellTheme.HoverBg(),
                    ShellTheme.AccentCopper
                )
            } else if running {
                BasaltDesktopCanvas.FillRoundedRect(
                    win,
                    int32(x + (2U * s)),
                    int32(4U * s),
                    cellW - (4U * s),
                    h - (8U * s),
                    4U * s,
                    0U,
                    ShellTheme.CardBg(),
                    0U
                )
            }
            let glyph = if ShellStateStore.AppLabelLens[appIdx] > 0 {
                ShellStateStore.AppLabels[appIdx * ShellStateStore.AppLabelStride]
            } else {
                63U
            }
            _tmpBuf[0] = glyph
            BasaltDesktopCanvas.DrawTextAa(
                win,
                int32(x + (cellW / 2U) - (3U * s)),
                int32(14U * s),
                _tmpBuf,
                0,
                1,
                if isFocusedApp {
                    ShellTheme.AccentCopper
                } else {
                    ShellTheme.TextPrimary()
                },
                s
            )
            if running {
                let dotW = if ShellStateStore.AppWinCount[appIdx] > 1 {
                    14U * s
                } else {
                    8U * s
                }
                win.FillRect(
                    x + ((cellW - dotW) / 2U),
                    h - (5U * s),
                    dotW,
                    2U * s,
                    if isFocusedApp {
                        ShellTheme.AccentCopper
                    } else {
                        ShellTheme.TextMuted()
                    }
                )
            }
            if ShellStateStore.AppAttention[appIdx] != 0U {
                win.FillRect(x + cellW - (9U * s), 6U * s, 4U * s, 4U * s, ShellTheme.StatusAlert)
            }
            idx = idx + 1
        }
        let _ = win.Present(VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash)
    }

    /// Handles a left or right pointer click inside the Open Edge window according to Decision 1.
    /// @param desktop Connected `UI.COMP` session.
    /// @param dir Connected `SUP.DIR` session for launching closed apps.
    /// @param relX Window-local pointer X coordinate.
    /// @param buttonMask Pointer button mask (`1`=left, `2`=right).
    /// @param toggleStart Receives true when the Basalt symbol was clicked to toggle Start.
    /// @returns True when any shell state or window changed.
    public func HandleClick(
        desktop BasaltDesktopSession,
        dir ServiceSession,
        relX uint32,
        buttonMask uint32,
        out toggleStart bool
    ) bool {
        toggleStart = false
        let cellW = CellWidth()
        let col = int32(relX / cellW)
        if col <= 0 {
            ClosePopover()
            toggleStart = true
            return true
        }
        let iconIdx = col - 1
        if iconIdx < 0 || iconIdx >= _iconCount {
            return false
        }
        let appIdx = _iconApps[iconIdx]
        let winCount = ShellStateStore.AppWinCount[appIdx]
        let isRight = (buttonMask & 2U) != 0U

        if winCount == 0 {
            ClosePopover()
            let pkgId = ShellStateStore.GetAppPackageIdString(appIdx)
            if pkgId.Length > 0 {
                var launchTag uint64 = 0UL
                let _ = BasaltSystemDirectory.LaunchApp(dir, pkgId, out launchTag)
            }
            return true
        }

        if winCount == 1 {
            ClosePopover()
            let winId = ShellStateStore.AppLastWinId[appIdx]
            if IsWindowFocused(winId) {
                let _ = desktop.SetWindowState(winId, VulkanCapsuleProtocol.WindowActionMinimize)
            } else {
                let _ = desktop.FocusWindow(winId)
            }
            return true
        }

        if isRight || IsAppFocused(appIdx) {
            OpenPopover(desktop, appIdx, uint32(col) * cellW)
            return true
        }

        ClosePopover()
        let lastId = ShellStateStore.AppLastWinId[appIdx]
        if lastId != 0U {
            let _ = desktop.FocusWindow(lastId)
        }
        return true
    }

    /// Handles a click inside an open app window-list popover.
    /// @param desktop Connected `UI.COMP` session.
    /// @param relY Window-local Y coordinate inside the popover.
    /// @returns True when handled.
    public func HandlePopoverClick(desktop BasaltDesktopSession, relY uint32) bool {
        if PopoverWindow == nil {
            return false
        }
        let rowH = 26U * _scale
        let idx = int32(relY / rowH)
        if idx >= 0 && idx < _popCount {
            let targetWin = _popWinIds[idx]
            ClosePopover()
            let _ = desktop.FocusWindow(targetWin)
            return true
        }
        ClosePopover()
        return true
    }

    /// Opens the fixed-order multi-window popover list above <paramref name="anchorX"/> (pins first, then recent unpinned).
    /// @param desktop Connected `UI.COMP` session.
    /// @param appIdx App slot index with two or more open windows.
    /// @param anchorX Desktop X anchor position for the popover.
    public func OpenPopover(desktop BasaltDesktopSession, appIdx int32, anchorX uint32) void {
        ClosePopover()
        _popCount = 0
        var pass int32 = 0
        while pass < 2 {
            var i int32 = 0
            while i < ShellStateStore.WindowCount && _popCount < MaxPopoverRows {
                let info = ShellStateStore.Windows[i]
                let wantPinned = pass == 0
                let isPinned = info.PinNumber >= 1U && info.PinNumber <= 9U
                if isPinned == wantPinned && ShellStateStore.WindowBelongsToApp(info, appIdx) {
                    _popWinIds[_popCount] = info.WindowId
                    _popWinPins[_popCount] = info.PinNumber
                    let tLen = info.CopyTitleAscii(_tmpBuf, 0, 24)
                    var c int32 = 0
                    while c < tLen {
                        _popTitles[(_popCount * 24) + c] = _tmpBuf[c]
                        c = c + 1
                    }
                    _popTitleLens[_popCount] = tLen
                    _popCount = _popCount + 1
                }
                i = i + 1
            }
            pass = pass + 1
        }
        if _popCount == 0 {
            return
        }
        let popW = 220U * _scale
        let popH = uint32(_popCount) * (26U * _scale)
        let popY = if _deskH > (BarHeight() + popH + (12U * _scale)) {
            _deskH - BarHeight() - popH - (12U * _scale)
        } else {
            8U * _scale
        }
        let popX = if anchorX + popW > _deskW {
            _deskW - popW - (4U * _scale)
        } else {
            anchorX
        }
        var win BasaltWindow? = nil
        if desktop.CreateWindow(
            popX,
            popY,
            popW,
            popH,
            95U,
            out win,
            VulkanCapsuleProtocol.WindowFlagChromeless | VulkanCapsuleProtocol.WindowFlagPopupMenu,
            "APP.POPOVER"
        ) != SipServiceProtocol.RpcOk ||
            win == nil {
            return
        }
        PopoverWindow = win
        PopoverAppIdx = appIdx
        RenderPopover()
    }

    /// Closes the multi-window popover list if open.
    public func ClosePopover() void {
        let pop BasaltWindow? = PopoverWindow
        if pop != nil {
            pop.Dispose()
            PopoverWindow = nil
        }
        PopoverAppIdx = -1
        _popCount = 0
    }

    /// Tears down all Open Edge windows cleanly.
    public func Shutdown() void {
        ClosePopover()
        DestroyEdgeWindow()
    }

    /// Returns true when the currently focused window belongs to <paramref name="appIdx"/>.
    /// @param appIdx Zero-based app slot index.
    /// @returns True when focused.
    private func IsAppFocused(appIdx int32) bool {
        var i int32 = 0
        while i < ShellStateStore.WindowCount {
            let info = ShellStateStore.Windows[i]
            if info.IsFocused && ShellStateStore.WindowBelongsToApp(info, appIdx) {
                return true
            }
            i = i + 1
        }
        return false
    }

    /// Returns true when window <paramref name="winId"/> currently holds keyboard focus.
    /// @param winId One-based window identifier.
    /// @returns True when focused.
    private func IsWindowFocused(winId uint32) bool {
        var i int32 = 0
        while i < ShellStateStore.WindowCount {
            if ShellStateStore.Windows[i].WindowId == winId {
                return ShellStateStore.Windows[i].IsFocused
            }
            i = i + 1
        }
        return false
    }

    /// Ensures the Open Edge bottom-left overlay window exists with sized width.
    /// @param desktop Connected `UI.COMP` session.
    /// @returns True when active.
    private func EnsureEdgeWindow(desktop BasaltDesktopSession) bool {
        if EdgeWindow != nil {
            return true
        }
        let maxW = if _deskW > (16U * _scale) {
            _deskW - (16U * _scale)
        } else {
            _deskW
        }
        let desiredW = (8U * _scale) + (uint32(MaxEdgeIcons + 1) * CellWidth())
        let edgeW = if desiredW < maxW {
            desiredW
        } else {
            maxW
        }
        let edgeH = BarHeight()
        let edgeY = if _deskH > (edgeH + (6U * _scale)) {
            _deskH - edgeH - (6U * _scale)
        } else {
            0U
        }
        var win BasaltWindow? = nil
        if desktop.CreateWindow(
            6U * _scale,
            edgeY,
            edgeW,
            edgeH,
            90U,
            out win,
            VulkanCapsuleProtocol.WindowFlagChromeless |
            VulkanCapsuleProtocol.WindowFlagShellOverlay |
            VulkanCapsuleProtocol.WindowFlagTransparent,
            "OPEN.EDGE"
        ) != SipServiceProtocol.RpcOk ||
            win == nil {
            return false
        }
        EdgeWindow = win
        return true
    }

    /// Disposes the Open Edge window when auto-hidden or shutting down.
    private func DestroyEdgeWindow() void {
        let win BasaltWindow? = EdgeWindow
        if win != nil {
            win.Dispose()
            EdgeWindow = nil
        }
    }

    /// Renders and presents the open multi-window popover list.
    private func RenderPopover() void {
        let pop BasaltWindow? = PopoverWindow
        if pop == nil {
            return
        }
        let s = _scale
        let rowH = 26U * s
        pop.FillSolid(ShellTheme.PanelBg())
        BasaltDesktopCanvas.FillRoundedRect(
            pop,
            0,
            0,
            pop.Width,
            pop.Height,
            4U * s,
            s,
            ShellTheme.PanelBg(),
            ShellTheme.Border()
        )
        var r int32 = 0
        while r < _popCount {
            let ry = uint32(r) * rowH
            var len int32 = 0
            if _popWinPins[r] >= 1U && _popWinPins[r] <= 9U {
                ShellTheme.AppendChar(_tmpBuf, ref len, 48, 91U)
                ShellTheme.AppendU64(_tmpBuf, ref len, 48, uint64(_popWinPins[r]))
                ShellTheme.AppendLiteral(_tmpBuf, ref len, 48, "] ")
            }
            var c int32 = 0
            while c < _popTitleLens[r] && len < 48 {
                _tmpBuf[len] = _popTitles[(r * 24) + c]
                len = len + 1
                c = c + 1
            }
            BasaltDesktopCanvas.DrawTextAa(
                pop,
                int32(10U * s),
                int32(ry + (7U * s)),
                _tmpBuf,
                0,
                len,
                ShellTheme.TextPrimary(),
                s
            )
            r = r + 1
        }
        let _ = pop.Present(VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash)
    }
}
