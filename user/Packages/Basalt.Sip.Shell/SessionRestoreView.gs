package Basalt.Sip.Shell

import Basalt.Desktop.Sdk
import Basalt.Sdk
import Basalt.Sip.Common

/// Renders the optional opt-in restart session restore prompt listing previously open eligible apps unchecked by default.
public shared class SessionRestoreView {
    /// Active session restore overlay window, or nil when closed.
    public var RestoreWindow BasaltWindow? = nil

    /// Cached HiDPI scale factor.
    private var _scale uint32 = 1U

    /// Opens the session restore checklist when at least one eligible candidate exists.
    /// @param desktop Connected `UI.COMP` session.
    /// @param deskW Desktop width in pixels.
    /// @param deskH Desktop height in pixels.
    /// @param scale Integer HiDPI scale factor.
    /// @returns True when displayed.
    public func Open(desktop BasaltDesktopSession, deskW uint32, deskH uint32, scale uint32) bool {
        Close()
        if SessionPlacementStore.RestorePkgCount <= 0 {
            return false
        }
        _scale = if scale >= 2U {
            2U
        } else {
            1U
        }
        let s = _scale
        let winW = 360U * s
        let winH = (96U * s) + (uint32(SessionPlacementStore.RestorePkgCount) * (28U * s))
        let maxH = if deskH > (60U * s) {
            deskH - (60U * s)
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
            "SESSION.RESTORE"
        ) != SipServiceProtocol.RpcOk ||
            win == nil {
            return false
        }
        RestoreWindow = win
        Render()
        return true
    }

    /// Handles a left click inside the restore checklist (toggle checkboxes, Restore Selected, or Start Fresh).
    /// @param dir Connected `SUP.DIR` session used to launch selected apps.
    /// @param relX Window-local pointer X coordinate.
    /// @param relY Window-local pointer Y coordinate.
    /// @returns True when handled.
    public func HandleClick(dir ServiceSession, relX uint32, relY uint32) bool {
        let win BasaltWindow? = RestoreWindow
        if win == nil {
            return false
        }
        let s = _scale
        let footerY = win.Height - (42U * s)
        if relY >= footerY {
            if relX >= (win.Width / 2U) {
                var i int32 = 0
                while i < SessionPlacementStore.RestorePkgCount {
                    if SessionPlacementStore.RestoreSelected[i] {
                        let pkgId = SessionPlacementStore.GetRestorePackageIdString(i)
                        if pkgId.Length > 0 {
                            var tag uint64 = 0UL
                            let _ = BasaltSystemDirectory.LaunchApp(dir, pkgId, out tag)
                        }
                    }
                    i = i + 1
                }
            }
            SessionPlacementStore.RestorePkgCount = 0
            Close()
            return true
        }
        if relY >= (42U * s) {
            let row = int32((relY - (42U * s)) / (28U * s))
            if row >= 0 && row < SessionPlacementStore.RestorePkgCount {
                SessionPlacementStore.RestoreSelected[row] = !SessionPlacementStore.RestoreSelected[row]
                Render()
                return true
            }
        }
        return false
    }

    /// Handles `Escape` dismissal without launching any candidates.
    /// @param keyCode Key code delivered to the restore prompt.
    /// @returns True when dismissed.
    public func HandleKey(keyCode uint32) bool {
        if RestoreWindow != nil && keyCode == 0x1BU {
            SessionPlacementStore.RestorePkgCount = 0
            Close()
            return true
        }
        return false
    }

    /// Closes the session restore checklist overlay.
    public func Close() void {
        let win BasaltWindow? = RestoreWindow
        if win != nil {
            win.Dispose()
            RestoreWindow = nil
        }
    }

    /// Renders and presents the session restore checklist.
    private func Render() void {
        let win BasaltWindow? = RestoreWindow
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
            int32(14U * s),
            "Restore Previous Windows",
            ShellTheme.AccentCopper,
            s
        )
        var r int32 = 0
        while r < SessionPlacementStore.RestorePkgCount {
            let ry = (42U * s) + (uint32(r) * (28U * s))
            if (ry + (26U * s)) > (win.Height - (42U * s)) {
                break
            }
            let checked = SessionPlacementStore.RestoreSelected[r]
            BasaltDesktopCanvas.FillRoundedRect(
                win,
                int32(14U * s),
                int32(ry + (4U * s)),
                16U * s,
                16U * s,
                2U * s,
                s,
                if checked {
                    ShellTheme.AccentCopper
                } else {
                    ShellTheme.CardBg()
                },
                ShellTheme.Border()
            )
            BasaltDesktopCanvas.DrawTextAa(
                win,
                int32(38U * s),
                int32(ry + (6U * s)),
                SessionPlacementStore.RestorePkgIds,
                r * SessionPlacementStore.RestoreIdStride,
                SessionPlacementStore.RestorePkgLens[r],
                ShellTheme.TextPrimary(),
                s
            )
            r = r + 1
        }
        let by = win.Height - (38U * s)
        BasaltDesktopCanvas.FillRoundedRect(
            win,
            int32(14U * s),
            int32(by),
            140U * s,
            26U * s,
            4U * s,
            s,
            ShellTheme.CardBg(),
            ShellTheme.Border()
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(36U * s),
            int32(by + (7U * s)),
            "Start Fresh",
            ShellTheme.TextPrimary(),
            s
        )
        BasaltDesktopCanvas.FillRoundedRect(
            win,
            int32(win.Width - (154U * s)),
            int32(by),
            140U * s,
            26U * s,
            4U * s,
            s,
            ShellTheme.HoverBg(),
            ShellTheme.AccentCopper
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(win.Width - (140U * s)),
            int32(by + (7U * s)),
            "Restore Selected",
            ShellTheme.TextPrimary(),
            s
        )
        let _ = win.Present(VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash)
    }
}
