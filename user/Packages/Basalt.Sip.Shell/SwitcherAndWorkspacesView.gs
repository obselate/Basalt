package Basalt.Sip.Shell

import Basalt.Desktop.Sdk
import Basalt.Sip.Common

/// Renders the `Alt + Tab` Pinned Switcher, `Super + Tab` Workspace Overview, and `Alt + Space` Window Menu overlays.
public shared class SwitcherAndWorkspacesView {
    /// Active Alt+Tab switcher overlay window, or nil when closed.
    public var SwitcherWindow BasaltWindow? = nil

    /// Active workspace overview overlay window, or nil when closed.
    public var WorkspaceWindow BasaltWindow? = nil

    /// Active window context menu popover, or nil when closed.
    public var MenuWindow BasaltWindow? = nil

    /// Target window ID for the open window menu.
    public var MenuTargetWinId uint32 = 0U

    /// Fixed-order snapshot of window IDs captured when the switcher opened.
    private var _swWinIds[]uint32 = [32]uint32{}

    /// Fixed-order snapshot of pin numbers (`0` or `1..9`) in the open switcher.
    private var _swPins[]uint32 = [32]uint32{}

    /// Fixed-order snapshot of window titles in the open switcher.
    private var _swTitles[]uint8 = [768]uint8{}

    /// Lengths of titles in <see cref="_swTitles"/>.
    private var _swTitleLens[]int32 = [32]int32{}

    /// Number of valid entries in the open switcher snapshot.
    private var _swCount int32 = 0

    /// Currently highlighted row index inside the open switcher.
    private var _swSelected int32 = 0

    /// Cached desktop width.
    private var _deskW uint32 = 1024U

    /// Cached desktop height.
    private var _deskH uint32 = 768U

    /// Cached HiDPI scale factor.
    private var _scale uint32 = 1U

    /// Cached workspace count shown in the overview.
    private var _wsCount uint32 = 1U

    /// Active workspace ID shown in the overview.
    private var _wsActive uint32 = 0U

    /// Reusable ASCII formatting scratch buffer.
    private var _fmt[]uint8 = [64]uint8{}

    /// Opens the Alt+Tab Pinned Switcher capturing pinned windows (`1..9`) first and recent unpinned below in fixed order.
    /// @param desktop Connected `UI.COMP` session.
    /// @param deskW Desktop width in pixels.
    /// @param deskH Desktop height in pixels.
    /// @param scale Integer HiDPI scale factor.
    /// @returns True when displayed.
    public func OpenSwitcher(desktop BasaltDesktopSession, deskW uint32, deskH uint32, scale uint32) bool {
        CloseSwitcher()
        _deskW = deskW
        _deskH = deskH
        _scale = if scale >= 2U {
            2U
        } else {
            1U
        }
        _swCount = 0
        var pass int32 = 0
        while pass < 2 {
            var i int32 = 0
            while i < ShellStateStore.WindowCount && _swCount < 32 {
                let info = ShellStateStore.Windows[i]
                let isOverlay = (
                    info.Flags & (
                        VulkanCapsuleProtocol.WindowFlagShellOverlay | VulkanCapsuleProtocol.WindowFlagTrustedOverlay
                    )
                ) != 0U
                if !isOverlay && !info.IsChromeless {
                    let isPinned = info.PinNumber >= 1U && info.PinNumber <= 9U
                    if isPinned == (pass == 0) {
                        _swWinIds[_swCount] = info.WindowId
                        _swPins[_swCount] = info.PinNumber
                        let tLen = info.CopyTitleAscii(_fmt, 0, 24)
                        var c int32 = 0
                        while c < tLen {
                            _swTitles[(_swCount * 24) + c] = _fmt[c]
                            c = c + 1
                        }
                        _swTitleLens[_swCount] = tLen
                        _swCount = _swCount + 1
                    }
                }
                i = i + 1
            }
            pass = pass + 1
        }
        if _swCount == 0 {
            return false
        }
        _swSelected = if _swCount > 1 {
            1
        } else {
            0
        }
        let s = _scale
        let winW = 360U * s
        let winH = (44U * s) + (uint32(_swCount) * (28U * s))
        let maxH = if deskH > (40U * s) {
            deskH - (40U * s)
        } else {
            deskH
        }
        let effH = if winH < maxH {
            winH
        } else {
            maxH
        }
        var win BasaltWindow? = nil
        if desktop.CreateWindow(
            (deskW - winW) / 2U,
            (deskH - effH) / 2U,
            winW,
            effH,
            96U,
            out win,
            VulkanCapsuleProtocol.WindowFlagChromeless | VulkanCapsuleProtocol.WindowFlagShellOverlay,
            "ALT.TAB"
        ) != SipServiceProtocol.RpcOk ||
            win == nil {
            return false
        }
        SwitcherWindow = win
        RenderSwitcher()
        return true
    }

    /// Moves the switcher highlight forward or backward without mutating focus order.
    /// @param delta Signed step (`+1` or `-1`).
    public func StepSwitcher(delta int32) void {
        if SwitcherWindow == nil || _swCount <= 0 {
            return
        }
        var next = (_swSelected + delta) % _swCount
        if next < 0 {
            next = next + _swCount
        }
        _swSelected = next
        RenderSwitcher()
    }

    /// Commits the highlighted switcher window and closes the switcher overlay.
    /// @param desktop Connected `UI.COMP` session.
    public func CommitSwitcher(desktop BasaltDesktopSession) void {
        if SwitcherWindow == nil {
            return
        }
        let targetWin = if _swSelected >= 0 && _swSelected < _swCount {
            _swWinIds[_swSelected]
        } else {
            0U
        }
        CloseSwitcher()
        if targetWin != 0U {
            let _ = desktop.FocusWindow(targetWin)
        }
    }

    /// Closes the switcher overlay without changing focus.
    public func CloseSwitcher() void {
        let win BasaltWindow? = SwitcherWindow
        if win != nil {
            win.Dispose()
            SwitcherWindow = nil
        }
        _swCount = 0
    }

    /// Opens the linked Workspace Overview overlay (`Super + Tab`).
    /// @param desktop Connected `UI.COMP` session.
    /// @param deskW Desktop width in pixels.
    /// @param deskH Desktop height in pixels.
    /// @param scale Integer HiDPI scale factor.
    /// @returns True when displayed.
    public func OpenWorkspaces(desktop BasaltDesktopSession, deskW uint32, deskH uint32, scale uint32) bool {
        CloseWorkspaces()
        _deskW = deskW
        _deskH = deskH
        _scale = if scale >= 2U {
            2U
        } else {
            1U
        }
        var fw uint32 = 0U
        var n0 uint64 = 0UL
        var n1 uint64 = 0UL
        let _ = desktop.QueryWorkspace(out _wsActive, out _wsCount, out fw, out n0, out n1)
        let s = _scale
        let winW = 420U * s
        let winH = 220U * s
        var win BasaltWindow? = nil
        if desktop.CreateWindow(
            (deskW - winW) / 2U,
            (deskH - winH) / 2U,
            winW,
            winH,
            95U,
            out win,
            VulkanCapsuleProtocol.WindowFlagChromeless | VulkanCapsuleProtocol.WindowFlagShellOverlay,
            "WORKSPACES"
        ) != SipServiceProtocol.RpcOk ||
            win == nil {
            return false
        }
        WorkspaceWindow = win
        RenderWorkspaces()
        return true
    }

    /// Handles clicks inside Workspace Overview (switch workspace or create new linked workspace).
    /// @param desktop Connected `UI.COMP` session.
    /// @param relX Window-local X coordinate.
    /// @param relY Window-local Y coordinate.
    /// @returns True when handled.
    public func HandleWorkspaceClick(desktop BasaltDesktopSession, relX uint32, relY uint32) bool {
        let win BasaltWindow? = WorkspaceWindow
        if win == nil {
            return false
        }
        let s = _scale
        if relY >= (win.Height - (42U * s)) {
            var newId uint32 = 0U
            if desktop.CreateWorkspace("Workspace", out newId) == SipServiceProtocol.RpcOk {
                _wsCount = _wsCount + 1U
                RenderWorkspaces()
            }
            return true
        }
        if relY >= (42U * s) {
            let wsIdx = uint32((relY - (42U * s)) / (32U * s))
            if wsIdx < _wsCount {
                let _ = desktop.SwitchWorkspace(wsIdx)
                CloseWorkspaces()
                return true
            }
        }
        let _ = relX
        return false
    }

    /// Closes the Workspace Overview overlay.
    public func CloseWorkspaces() void {
        let win BasaltWindow? = WorkspaceWindow
        if win != nil {
            win.Dispose()
            WorkspaceWindow = nil
        }
    }

    /// Opens the window management menu (`Alt + Space` or title symbol click) for <paramref name="targetWinId"/>.
    /// @param desktop Connected `UI.COMP` session.
    /// @param deskW Desktop width in pixels.
    /// @param deskH Desktop height in pixels.
    /// @param scale Integer HiDPI scale factor.
    /// @param targetWinId Target one-based window identifier.
    /// @returns True when opened.
    public func OpenWindowMenu(
        desktop BasaltDesktopSession,
        deskW uint32,
        deskH uint32,
        scale uint32,
        targetWinId uint32
    ) bool {
        CloseMenu()
        if targetWinId == 0U {
            return false
        }
        _deskW = deskW
        _deskH = deskH
        _scale = if scale >= 2U {
            2U
        } else {
            1U
        }
        MenuTargetWinId = targetWinId
        let s = _scale
        let menuW = 200U * s
        let menuH = 196U * s
        var win BasaltWindow? = nil
        if desktop.CreateWindow(
            (deskW - menuW) / 2U,
            (deskH - menuH) / 2U,
            menuW,
            menuH,
            97U,
            out win,
            VulkanCapsuleProtocol.WindowFlagChromeless | VulkanCapsuleProtocol.WindowFlagPopupMenu,
            "WIN.MENU"
        ) != SipServiceProtocol.RpcOk ||
            win == nil {
            return false
        }
        MenuWindow = win
        RenderMenu()
        return true
    }

    /// Handles a click on one of the window menu actions.
    /// @param desktop Connected `UI.COMP` session.
    /// @param relY Window-local Y coordinate.
    /// @returns True when handled.
    public func HandleMenuClick(desktop BasaltDesktopSession, relY uint32) bool {
        if MenuWindow == nil {
            return false
        }
        let s = _scale
        let row = int32(relY / (28U * s))
        let target = MenuTargetWinId
        CloseMenu()
        if target == 0U {
            return true
        }
        if row == 0 {
            let _ = desktop.SetWindowState(target, VulkanCapsuleProtocol.WindowActionSnapLeft)
        } else if row == 1 {
            let _ = desktop.SetWindowState(target, VulkanCapsuleProtocol.WindowActionSnapRight)
        } else if row == 2 {
            let _ = desktop.SetWindowState(target, VulkanCapsuleProtocol.WindowActionMaximize)
        } else if row == 3 {
            let _ = desktop.SetWindowState(target, VulkanCapsuleProtocol.WindowActionMinimize)
        } else if row == 4 {
            let _ = desktop.SetWindowState(target, VulkanCapsuleProtocol.WindowActionToggleAlwaysOnTop)
        } else if row == 5 {
            let _ = desktop.SetWindowPin(target, 1U)
        } else if row == 6 {
            let _ = desktop.CloseWindow(target)
        }
        return true
    }

    /// Closes the window management menu if open.
    public func CloseMenu() void {
        let win BasaltWindow? = MenuWindow
        if win != nil {
            win.Dispose()
            MenuWindow = nil
        }
        MenuTargetWinId = 0U
    }

    /// Tears down all switcher, workspace, and menu overlays.
    public func Shutdown() void {
        CloseSwitcher()
        CloseWorkspaces()
        CloseMenu()
    }

    /// Renders and presents the Alt+Tab Pinned Switcher overlay.
    private func RenderSwitcher() void {
        let win BasaltWindow? = SwitcherWindow
        if win == nil {
            return
        }
        let s = _scale
        win.FillSolid(ShellTheme.PanelBg())
        BasaltDesktopCanvas.FillRoundedRect(
            win,
            0,
            0,
            win.Width,
            win.Height,
            6U * s,
            s,
            ShellTheme.PanelBg(),
            ShellTheme.AccentCopper
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(14U * s),
            int32(12U * s),
            "Windows (1-9 Pins, Tab Next, Esc Cancel)",
            ShellTheme.AccentCopper,
            s
        )
        var r int32 = 0
        while r < _swCount {
            let ry = (38U * s) + (uint32(r) * (28U * s))
            if (ry + (26U * s)) > win.Height {
                break
            }
            if r == _swSelected {
                BasaltDesktopCanvas.FillRoundedRect(
                    win,
                    int32(10U * s),
                    int32(ry),
                    win.Width - (20U * s),
                    24U * s,
                    4U * s,
                    0U,
                    ShellTheme.HoverBg(),
                    0U
                )
            }
            var len int32 = 0
            if _swPins[r] >= 1U && _swPins[r] <= 9U {
                ShellTheme.AppendChar(_fmt, ref len, 64, 91U)
                ShellTheme.AppendU64(_fmt, ref len, 64, uint64(_swPins[r]))
                ShellTheme.AppendLiteral(_fmt, ref len, 64, "] ")
            }
            var c int32 = 0
            while c < _swTitleLens[r] && len < 64 {
                _fmt[len] = _swTitles[(r * 24) + c]
                len = len + 1
                c = c + 1
            }
            BasaltDesktopCanvas.DrawTextAa(
                win,
                int32(18U * s),
                int32(ry + (6U * s)),
                _fmt,
                0,
                len,
                ShellTheme.TextPrimary(),
                s
            )
            r = r + 1
        }
        let _ = win.Present(VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash)
    }

    /// Renders and presents the linked Workspace Overview overlay.
    private func RenderWorkspaces() void {
        let win BasaltWindow? = WorkspaceWindow
        if win == nil {
            return
        }
        let s = _scale
        win.FillSolid(ShellTheme.PanelBg())
        BasaltDesktopCanvas.FillRoundedRect(
            win,
            0,
            0,
            win.Width,
            win.Height,
            6U * s,
            s,
            ShellTheme.PanelBg(),
            ShellTheme.Border()
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(14U * s),
            int32(14U * s),
            "Linked Workspaces",
            ShellTheme.AccentCopper,
            s
        )
        var i uint32 = 0U
        while i < _wsCount && i < 4U {
            let ry = (42U * s) + (i * (32U * s))
            BasaltDesktopCanvas.FillRoundedRect(
                win,
                int32(14U * s),
                int32(ry),
                win.Width - (28U * s),
                28U * s,
                4U * s,
                s,
                if i == _wsActive {
                    ShellTheme.HoverBg()
                } else {
                    ShellTheme.CardBg()
                },
                if i == _wsActive {
                    ShellTheme.AccentCopper
                } else {
                    ShellTheme.Border()
                }
            )
            var len int32 = 0
            ShellTheme.AppendLiteral(_fmt, ref len, 64, "Workspace ")
            ShellTheme.AppendU64(_fmt, ref len, 64, uint64(i + 1U))
            BasaltDesktopCanvas.DrawTextAa(
                win,
                int32(26U * s),
                int32(ry + (8U * s)),
                _fmt,
                0,
                len,
                ShellTheme.TextPrimary(),
                s
            )
            i = i + 1U
        }
        BasaltDesktopCanvas.FillRoundedRect(
            win,
            int32(14U * s),
            int32(win.Height - (38U * s)),
            160U * s,
            26U * s,
            4U * s,
            s,
            ShellTheme.CardBg(),
            ShellTheme.AccentCopper
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(26U * s),
            int32(win.Height - (31U * s)),
            "+ New Workspace",
            ShellTheme.TextPrimary(),
            s
        )
        let _ = win.Present(VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash)
    }

    /// Renders and presents the window context menu popover.
    private func RenderMenu() void {
        let win BasaltWindow? = MenuWindow
        if win == nil {
            return
        }
        let s = _scale
        win.FillSolid(ShellTheme.PanelBg())
        BasaltDesktopCanvas.FillRoundedRect(
            win,
            0,
            0,
            win.Width,
            win.Height,
            4U * s,
            s,
            ShellTheme.PanelBg(),
            ShellTheme.Border()
        )
        let rowH = 28U * s
        BasaltDesktopCanvas.DrawTextAa(win, int32(14U * s), int32(8U * s), "Snap Left", ShellTheme.TextPrimary(), s)
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(14U * s),
            int32(rowH + (8U * s)),
            "Snap Right",
            ShellTheme.TextPrimary(),
            s
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(14U * s),
            int32((rowH * 2U) + (8U * s)),
            "Maximize",
            ShellTheme.TextPrimary(),
            s
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(14U * s),
            int32((rowH * 3U) + (8U * s)),
            "Minimize",
            ShellTheme.TextPrimary(),
            s
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(14U * s),
            int32((rowH * 4U) + (8U * s)),
            "Always on Top",
            ShellTheme.TextPrimary(),
            s
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(14U * s),
            int32((rowH * 5U) + (8U * s)),
            "Pin as 1",
            ShellTheme.TextPrimary(),
            s
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(14U * s),
            int32((rowH * 6U) + (8U * s)),
            "Close",
            ShellTheme.StatusAlert,
            s
        )
        let _ = win.Present(VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash)
    }
}
