package Basalt.Sip.Shell

import Basalt.Desktop.Sdk
import Basalt.Sdk
import Basalt.Sip.Common

/// Renders the topmost `WindowFlagTrustedOverlay` fullscreen and stalled-app recovery card triggered by `Super + Escape`.
public shared class RecoveryOverlayView {
    /// Recovery action code returning control to the desktop without closing the window.
    public const ActionReturnToDesktop uint32 = 0U

    /// Recovery action code resuming the responsive target window.
    public const ActionResumeApp uint32 = 1U

    /// Recovery action code force-closing the target window directly via `UI.COMP`.
    public const ActionForceClose uint32 = 2U

    /// Active topmost recovery overlay window, or nil when closed.
    public var OverlayWindow BasaltWindow? = nil

    /// Target window identifier captured when `Super + Escape` fired, or 0.
    public var TargetWinId uint32 = 0U

    /// True when pointer capture was released on entry.
    public var WasCaptured bool = false

    /// True when borderless fullscreen was exited on entry.
    public var WasFullscreen bool = false

    /// True when the target window had an unanswered liveness ping.
    public var IsStalled bool = false

    /// Currently highlighted button index (`0`=Return, `1`=Resume, `2`=Force Close).
    public var SelectedAction uint32 = ActionReturnToDesktop

    /// Target window title bytes copied from `UI.COMP`.
    private var _targetTitle[]uint8 = [24]uint8{}

    /// Valid length of <see cref="_targetTitle"/>.
    private var _targetTitleLen int32 = 0

    /// Cached desktop width for hit testing and layout.
    private var _deskW uint32 = 1024U

    /// Cached desktop height for hit testing and layout.
    private var _deskH uint32 = 768U

    /// Cached HiDPI scale factor.
    private var _scale uint32 = 1U

    /// Reusable window query scratch buffer.
    private var _listBuf[]BasaltWindowInfo = [64]BasaltWindowInfo{}

    /// Opens the topmost recovery overlay for <paramref name="targetWinId"/> with flags emitted by `Super + Escape`.
    /// @param desktop Connected `UI.COMP` session.
    /// @param deskW Desktop width in pixels.
    /// @param deskH Desktop height in pixels.
    /// @param scale Integer HiDPI scale factor.
    /// @param targetWinId Target window identifier, or 0 when unfocused.
    /// @param flags Recovery flags bitmask (`bit0`=wasFullscreen, `bit1`=wasCaptured, `bit2`=isStalled).
    /// @returns True when displayed cleanly.
    public func Open(
        desktop BasaltDesktopSession,
        deskW uint32,
        deskH uint32,
        scale uint32,
        targetWinId uint32,
        flags uint32
    ) bool {
        Close()
        _deskW = deskW
        _deskH = deskH
        _scale = if scale >= 2U {
            2U
        } else {
            1U
        }
        TargetWinId = targetWinId
        WasFullscreen = (flags & 1U) != 0U
        WasCaptured = (flags & 2U) != 0U
        IsStalled = (flags & 4U) != 0U
        SelectedAction = ActionReturnToDesktop
        _targetTitleLen = 0
        if targetWinId != 0U {
            var cnt int32 = 0
            if desktop.ListWindows(_listBuf, out cnt) == SipServiceProtocol.RpcOk {
                var i int32 = 0
                while i < cnt {
                    if _listBuf[i].WindowId == targetWinId {
                        _targetTitleLen = _listBuf[i].CopyTitleAscii(_targetTitle, 0, 24)
                        break
                    }
                    i = i + 1
                }
            }
            var responsive = true
            var pendingNonce uint32 = 0U
            var elapsedCycles uint64 = 0UL
            if desktop.QueryWindowResponsive(
                targetWinId,
                out responsive,
                out pendingNonce,
                out elapsedCycles
            ) == SipServiceProtocol.RpcOk &&
                !responsive {
                IsStalled = true
            }
        }
        var win BasaltWindow? = nil
        if desktop.CreateWindow(
            0U,
            0U,
            deskW,
            deskH,
            101U,
            out win,
            VulkanCapsuleProtocol.WindowFlagChromeless | VulkanCapsuleProtocol.WindowFlagTrustedOverlay,
            "RECOVERY"
        ) != SipServiceProtocol.RpcOk ||
            win == nil {
            return false
        }
        OverlayWindow = win
        Render()
        return true
    }

    /// Handles a left click inside the recovery card.
    /// @param desktop Connected `UI.COMP` session.
    /// @param relX Screen X coordinate.
    /// @param relY Screen Y coordinate.
    /// @returns True when a button action executed and dismissed the overlay.
    public func HandleClick(desktop BasaltDesktopSession, relX uint32, relY uint32) bool {
        if OverlayWindow == nil {
            return false
        }
        let s = _scale
        let cardW = 420U * s
        let cardH = 200U * s
        let cx = (_deskW - cardW) / 2U
        let cy = (_deskH - cardH) / 2U
        let btnW = 120U * s
        let btnH = 30U * s
        let btnY = cy + cardH - btnH - (18U * s)
        let b0X = cx + (16U * s)
        let b1X = cx + (150U * s)
        let b2X = cx + (284U * s)
        if relY >= btnY && relY < (btnY + btnH) {
            if relX >= b0X && relX < (b0X + btnW) {
                ExecuteAction(desktop, ActionReturnToDesktop)
                return true
            }
            if relX >= b1X && relX < (b1X + btnW) {
                ExecuteAction(desktop, ActionResumeApp)
                return true
            }
            if relX >= b2X && relX < (b2X + btnW) {
                ExecuteAction(desktop, ActionForceClose)
                return true
            }
        }
        return false
    }

    /// Handles keyboard navigation and confirmation (`Escape` returns to desktop, `Tab`/arrows cycle, `Enter` executes).
    /// @param desktop Connected `UI.COMP` session.
    /// @param keyCode Key code delivered to the recovery overlay.
    /// @returns True when handled.
    public func HandleKey(desktop BasaltDesktopSession, keyCode uint32) bool {
        if OverlayWindow == nil {
            return false
        }
        if keyCode == 0x1BU {
            ExecuteAction(desktop, ActionReturnToDesktop)
            return true
        }
        if keyCode == InputNetworkProtocol.KeyLeft {
            SelectedAction = if SelectedAction == 0U {
                2U
            } else {
                SelectedAction - 1U
            }
            Render()
            return true
        }
        if keyCode == 0x09U || keyCode == InputNetworkProtocol.KeyRight {
            SelectedAction = (SelectedAction + 1U) % 3U
            Render()
            return true
        }
        if keyCode == 10U || keyCode == 13U {
            ExecuteAction(desktop, SelectedAction)
            return true
        }
        return false
    }

    /// Force-closes the target window directly through `UI.COMP` without waiting for client responsiveness, then closes recovery.
    /// @param desktop Connected `UI.COMP` session.
    public func ForceCloseTarget(desktop BasaltDesktopSession) void {
        let target = TargetWinId
        Close()
        if target != 0U {
            let _ = desktop.CloseWindow(target)
        }
        OpenEdgeView.RevealOverMaximized(desktop)
    }

    /// Dismisses the recovery overlay without closing the target window.
    public func Close() void {
        let win BasaltWindow? = OverlayWindow
        if win != nil {
            win.Dispose()
            OverlayWindow = nil
        }
    }

    /// Executes the selected recovery action and dismisses the overlay.
    /// @param desktop Connected `UI.COMP` session.
    /// @param action Recovery action constant (`Action*`).
    private func ExecuteAction(desktop BasaltDesktopSession, action uint32) void {
        let target = TargetWinId
        if action == ActionForceClose {
            ForceCloseTarget(desktop)
            return
        }
        Close()
        if action == ActionResumeApp && target != 0U {
            let _ = desktop.FocusWindow(target)
            return
        }
        OpenEdgeView.RevealOverMaximized(desktop)
    }

    /// Renders the dimmed backdrop and centered recovery action card.
    private func Render() void {
        let win BasaltWindow? = OverlayWindow
        if win == nil {
            return
        }
        let s = _scale
        win.FillSolid(ShellTheme.Scrim())
        let cardW = 420U * s
        let cardH = 200U * s
        let cx = (_deskW - cardW) / 2U
        let cy = (_deskH - cardH) / 2U
        BasaltDesktopCanvas.FillRoundedRect(
            win,
            int32(cx),
            int32(cy),
            cardW,
            cardH,
            6U * s,
            s,
            ShellTheme.PanelBg(),
            ShellTheme.AccentCopper
        )
        ShellTheme.DrawBasaltSymbol(win, int32(cx + (18U * s)), int32(cy + (16U * s)), 18U * s, ShellTheme.AccentCopper)
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(cx + (44U * s)),
            int32(cy + (19U * s)),
            "DESKTOP RECOVERY",
            ShellTheme.AccentCopper,
            s
        )
        if _targetTitleLen > 0 {
            BasaltDesktopCanvas.DrawTextAa(
                win,
                int32(cx + (18U * s)),
                int32(cy + (54U * s)),
                _targetTitle,
                0,
                _targetTitleLen,
                ShellTheme.TextPrimary(),
                s
            )
        } else {
            BasaltDesktopCanvas.DrawTextAa(
                win,
                int32(cx + (18U * s)),
                int32(cy + (54U * s)),
                "Active Desktop Session",
                ShellTheme.TextPrimary(),
                s
            )
        }
        let captureText = if WasCaptured {
            "Input capture released"
        } else if WasFullscreen {
            "Exited borderless fullscreen"
        } else {
            "Super + Escape recovery active"
        }
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(cx + (18U * s)),
            int32(cy + (80U * s)),
            captureText,
            ShellTheme.TextMuted(),
            s
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(cx + (18U * s)),
            int32(cy + (104U * s)),
            if IsStalled {
                "Status: App not responding"
            } else {
                "Status: Responsive"
            },
            if IsStalled {
                ShellTheme.StatusAlert
            } else {
                ShellTheme.StatusOk
            },
            s
        )

        let btnW = 120U * s
        let btnH = 30U * s
        let btnY = cy + cardH - btnH - (18U * s)
        RenderButton(
            win,
            cx + (16U * s),
            btnY,
            btnW,
            btnH,
            s,
            "Desktop",
            SelectedAction == ActionReturnToDesktop,
            false
        )
        RenderButton(win, cx + (150U * s), btnY, btnW, btnH, s, "Resume App", SelectedAction == ActionResumeApp, false)
        RenderButton(win, cx + (284U * s), btnY, btnW, btnH, s, "Force Close", SelectedAction == ActionForceClose, true)
        let _ = win.Present(VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash)
    }

    /// Draws one recovery action button.
    /// @param win Target overlay window.
    /// @param x Button left X coordinate.
    /// @param y Button top Y coordinate.
    /// @param w Button width.
    /// @param h Button height.
    /// @param s HiDPI scale factor.
    /// @param label Short ASCII button label.
    /// @param selected True when keyboard-focused.
    /// @param danger True for destructive Force Close styling.
    private func RenderButton(
        win BasaltWindow,
        x uint32,
        y uint32,
        w uint32,
        h uint32,
        s uint32,
        label string,
        selected bool,
        danger bool
    ) void {
        let border = if selected {
            if danger {
                ShellTheme.StatusAlert
            } else {
                ShellTheme.AccentCopper
            }
        } else {
            ShellTheme.Border()
        }
        BasaltDesktopCanvas.FillRoundedRect(
            win,
            int32(x),
            int32(y),
            w,
            h,
            4U * s,
            s,
            if selected {
                ShellTheme.HoverBg()
            } else {
                ShellTheme.CardBg()
            },
            border
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(x + (14U * s)),
            int32(y + (9U * s)),
            label,
            if danger {
                ShellTheme.StatusAlert
            } else {
                ShellTheme.TextPrimary()
            },
            s
        )
    }
}
