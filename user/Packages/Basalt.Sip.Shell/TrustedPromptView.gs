package Basalt.Sip.Shell

import Basalt.Desktop.Sdk
import Basalt.Sip.Common

/// Renders the topmost `WindowFlagTrustedOverlay` permission prompt with simple Grant and Decline buttons.
public shared class TrustedPromptView {
    /// Active topmost trusted prompt overlay window, or nil when closed.
    public var PromptWindow BasaltWindow? = nil

    /// True while the Grant button holds keyboard focus (false means Decline holds focus).
    public var FocusGrant bool = false

    /// Last user decision (`0`=pending, `1`=granted, `2`=declined).
    public var LastDecision uint32 = 0U

    /// Active requester ASCII text.
    private var _requester string = ""

    /// Active target resource ASCII text.
    private var _resource string = ""

    /// Active requested rights ASCII text.
    private var _rights string = ""

    /// Active grant lifetime ASCII text.
    private var _lifetime string = ""

    /// Desktop dimensions cached for hit-testing.
    private var _deskW uint32 = 1024U

    /// Desktop height cached for hit-testing.
    private var _deskH uint32 = 768U

    /// HiDPI scale factor.
    private var _scale uint32 = 1U

    /// Opens the topmost trusted permission prompt dimming the desktop behind a centered Grant/Decline card.
    /// @param desktop Connected `UI.COMP` session.
    /// @param deskW Desktop width in pixels.
    /// @param deskH Desktop height in pixels.
    /// @param scale Integer HiDPI scale factor.
    /// @param requester Requesting application label.
    /// @param resource Target resource or folder description.
    /// @param rights Requested rights description.
    /// @param lifetime Grant duration description.
    /// @returns True when displayed cleanly.
    public func Open(
        desktop BasaltDesktopSession,
        deskW uint32,
        deskH uint32,
        scale uint32,
        requester string,
        resource string,
        rights string,
        lifetime string
    ) bool {
        Close()
        _deskW = deskW
        _deskH = deskH
        _scale = if scale >= 2U {
            2U
        } else {
            1U
        }
        _requester = requester
        _resource = resource
        _rights = rights
        _lifetime = lifetime
        FocusGrant = false
        LastDecision = 0U
        var win BasaltWindow? = nil
        if desktop.CreateWindow(
            0U,
            0U,
            deskW,
            deskH,
            100U,
            out win,
            VulkanCapsuleProtocol.WindowFlagChromeless | VulkanCapsuleProtocol.WindowFlagTrustedOverlay,
            "TRUSTED.PROMPT"
        ) != SipServiceProtocol.RpcOk ||
            win == nil {
            return false
        }
        PromptWindow = win
        Render()
        return true
    }

    /// Handles a left click inside the trusted permission prompt card.
    /// @param relX Screen X coordinate.
    /// @param relY Screen Y coordinate.
    /// @returns Decision code (`0`=still open, `1`=granted, `2`=declined).
    public func HandleClick(relX uint32, relY uint32) uint32 {
        if PromptWindow == nil {
            return 0U
        }
        let s = _scale
        let cardW = 360U * s
        let cardH = 190U * s
        let cx = (_deskW - cardW) / 2U
        let cy = (_deskH - cardH) / 2U
        let btnW = 110U * s
        let btnH = 30U * s
        let btnY = cy + cardH - btnH - (18U * s)
        let declineX = cx + (18U * s)
        let grantX = cx + cardW - btnW - (18U * s)
        if relY >= btnY && relY < (btnY + btnH) {
            if relX >= declineX && relX < (declineX + btnW) {
                LastDecision = 2U
                Close()
                return 2U
            }
            if relX >= grantX && relX < (grantX + btnW) {
                LastDecision = 1U
                Close()
                return 1U
            }
        }
        return 0U
    }

    /// Handles keyboard navigation and confirmation (`Escape` declines, `Tab`/`Arrow` swaps focus, `Enter` confirms).
    /// @param keyCode Key code delivered to the trusted prompt.
    /// @returns Decision code (`0`=still open, `1`=granted, `2`=declined).
    public func HandleKey(keyCode uint32) uint32 {
        if PromptWindow == nil {
            return 0U
        }
        if keyCode == 0x1BU {
            LastDecision = 2U
            Close()
            return 2U
        }
        if keyCode == 0x09U || keyCode == InputNetworkProtocol.KeyLeft || keyCode == InputNetworkProtocol.KeyRight {
            FocusGrant = !FocusGrant
            Render()
            return 0U
        }
        if keyCode == 10U || keyCode == 13U {
            LastDecision = if FocusGrant {
                1U
            } else {
                2U
            }
            Close()
            return LastDecision
        }
        return 0U
    }

    /// Dismisses the active trusted permission prompt overlay.
    public func Close() void {
        let win BasaltWindow? = PromptWindow
        if win != nil {
            win.Dispose()
            PromptWindow = nil
        }
    }

    /// Renders the dimmed backdrop and Grant/Decline card.
    private func Render() void {
        let win BasaltWindow? = PromptWindow
        if win == nil {
            return
        }
        let s = _scale
        win.FillSolid(ShellTheme.Scrim())
        let cardW = 360U * s
        let cardH = 190U * s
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
            "PERMISSION REQUEST",
            ShellTheme.AccentCopper,
            s
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(cx + (18U * s)),
            int32(cy + (54U * s)),
            _requester,
            ShellTheme.TextPrimary(),
            s
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(cx + (18U * s)),
            int32(cy + (78U * s)),
            _resource,
            ShellTheme.TextMuted(),
            s
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(cx + (18U * s)),
            int32(cy + (98U * s)),
            _rights,
            ShellTheme.TextMuted(),
            s
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(cx + (18U * s)),
            int32(cy + (118U * s)),
            _lifetime,
            ShellTheme.TextMuted(),
            s
        )

        let btnW = 110U * s
        let btnH = 30U * s
        let btnY = cy + cardH - btnH - (18U * s)
        let declineX = cx + (18U * s)
        let grantX = cx + cardW - btnW - (18U * s)

        BasaltDesktopCanvas.FillRoundedRect(
            win,
            int32(declineX),
            int32(btnY),
            btnW,
            btnH,
            4U * s,
            s,
            if !FocusGrant {
                ShellTheme.HoverBg()
            } else {
                ShellTheme.CardBg()
            },
            if !FocusGrant {
                ShellTheme.AccentCopper
            } else {
                ShellTheme.Border()
            }
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(declineX + (30U * s)),
            int32(btnY + (9U * s)),
            "Decline",
            ShellTheme.TextPrimary(),
            s
        )

        BasaltDesktopCanvas.FillRoundedRect(
            win,
            int32(grantX),
            int32(btnY),
            btnW,
            btnH,
            4U * s,
            s,
            if FocusGrant {
                ShellTheme.HoverBg()
            } else {
                ShellTheme.CardBg()
            },
            if FocusGrant {
                ShellTheme.StatusOk
            } else {
                ShellTheme.Border()
            }
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(grantX + (36U * s)),
            int32(btnY + (9U * s)),
            "Grant",
            ShellTheme.TextPrimary(),
            s
        )
        let _ = win.Present(VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash)
    }
}
