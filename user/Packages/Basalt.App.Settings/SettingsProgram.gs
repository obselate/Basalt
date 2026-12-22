package Basalt.App.Settings

import Basalt.Desktop.Sdk
import Basalt.Sdk
import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Standalone Ring-3 Settings application package (`basalt.settings`) managing desktop theme, display info, notification duration, and package permissions.
public shared class SettingsProgram {
    /// Cached installed package records from `DirOpPkgList`.
    private var _pkgs[]BasaltPackageSummary = [16]BasaltPackageSummary{}

    /// Valid package count.
    private var _pkgCount int32 = 0

    /// Currently active theme preset identifier (`0..2`).
    private var _activeTheme uint32 = 0U

    /// Active notification toast duration in seconds.
    private var _notifSec uint32 = 5U

    /// Cached display width in pixels.
    private var _dispW uint32 = 1024U

    /// Cached display height in pixels.
    private var _dispH uint32 = 768U

    /// Cached HiDPI scale factor.
    private var _dispScale uint32 = 1U

    /// Reusable 64-byte ASCII row buffer.
    private var _row[]uint8 = [64]uint8{}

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

    /// Runs the Settings window event loop until closed.
    /// @param app Attached `KindApp` runtime context.
    /// @returns Zero on clean exit, or a non-zero diagnostic code.
    private func Run(app BasaltApp) int32 {
        let dir ServiceSession? = app.Directory
        if dir == nil {
            return 2
        }
        if app.ArgEquals(0, "verify-desktop-v1") {
            return RunVerifyDesktopV1(app, dir)
        }
        var optDesktop BasaltDesktopSession? = nil
        if BasaltDesktopSession.Connect(dir, out optDesktop) != SipServiceProtocol.RpcOk || optDesktop == nil {
            return 2
        }
        let desktop BasaltDesktopSession = optDesktop
        if desktop.SubscribeEvents() != SipServiceProtocol.RpcOk {
            desktop.Dispose()
            return 3
        }
        var shellSvc ServiceSession? = nil
        var info BasaltDisplayInfo = default
        if desktop.QueryDisplayInfo(out info) == SipServiceProtocol.RpcOk {
            _dispW = info.Width
            _dispH = info.Height
            _dispScale = info.UiScale
        }
        let _ = BasaltSystemDirectory.ListPackages(dir, _pkgs, out _pkgCount)

        let scale = if _dispScale >= 2U {
            2U
        } else {
            1U
        }
        let winW = if _dispW > 720U {
            460U * scale
        } else {
            420U
        }
        let winH = if _dispH > 500U {
            280U * scale
        } else {
            240U
        }
        var optWin BasaltWindow? = nil
        if desktop.CreateWindow(
            192U,
            120U,
            winW,
            winH,
            23U,
            out optWin,
            VulkanCapsuleProtocol.WindowFlagSharedTitleBar,
            "Settings"
        ) != SipServiceProtocol.RpcOk ||
            optWin == nil {
            if shellSvc != nil {
                shellSvc.Dispose()
            }
            desktop.Dispose()
            return 4
        }
        let win BasaltWindow = optWin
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
                if ev.Kind == VulkanCapsuleProtocol.CompEventPointerDown {
                    let s = scale
                    if ev.Y >= (42U * s) && ev.Y < (72U * s) {
                        let picked = uint32(ev.X / (140U * s))
                        if picked <= VulkanCapsuleProtocol.CompThemeGraphiteLight {
                            _activeTheme = picked
                            if shellSvc == nil {
                                let _ = ServiceSession.Connect(
                                    dir,
                                    VulkanCapsuleProtocol.ServiceTagUiShell,
                                    out shellSvc
                                )
                            }
                            if shellSvc != nil {
                                let _ = shellSvc.Call(VulkanCapsuleProtocol.ShellOpSetTheme, 0U, uint64(picked))
                            }
                            dirty = true
                        }
                    } else if ev.Y >= (112U * s) && ev.Y < (140U * s) {
                        _notifSec = if _notifSec >= 9U {
                            2U
                        } else {
                            _notifSec + 1U
                        }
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
        if shellSvc != nil {
            shellSvc.Dispose()
        }
        desktop.Dispose()
        return 0
    }

    /// Renders and presents the Settings window.
    /// @param win Target Settings window.
    /// @param s HiDPI scale factor.
    private func Render(win BasaltWindow, s uint32) void {
        let pad = 14U * s
        win.FillSolid(0xFF10151CU)
        BasaltDesktopCanvas.DrawTextAa(win, int32(pad), int32(14U * s), "Appearance (Theme)", 0xFFD97736U, s)
        RenderThemeButton(win, pad, 42U * s, 128U * s, 26U * s, s, "Slate Dark", _activeTheme == 0U)
        RenderThemeButton(win, pad + (136U * s), 42U * s, 128U * s, 26U * s, s, "Midnight", _activeTheme == 1U)
        RenderThemeButton(win, pad + (272U * s), 42U * s, 128U * s, 26U * s, s, "Graphite", _activeTheme == 2U)

        var len int32 = 0
        AppendLiteral(_row, ref len, 64, "Display: ")
        AppendU32(_row, ref len, 64, _dispW)
        AppendChar(_row, ref len, 64, 120U)
        AppendU32(_row, ref len, 64, _dispH)
        AppendLiteral(_row, ref len, 64, "  Scale: ")
        AppendU32(_row, ref len, 64, _dispScale)
        AppendChar(_row, ref len, 64, 120U)
        BasaltDesktopCanvas.DrawTextAa(win, int32(pad), int32(84U * s), _row, 0, len, 0xFFE2E8F0U, s)

        len = 0
        AppendLiteral(_row, ref len, 64, "Notification Toast Duration: ")
        AppendU32(_row, ref len, 64, _notifSec)
        AppendChar(_row, ref len, 64, 115U)
        BasaltDesktopCanvas.DrawTextAa(win, int32(pad), int32(118U * s), _row, 0, len, 0xFFE2E8F0U, s)

        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(pad),
            int32(150U * s),
            "Installed Package Permissions",
            0xFFD97736U,
            s
        )
        var r int32 = 0
        while r < _pkgCount && r < 4 {
            let ry = (174U * s) + (uint32(r) * (20U * s))
            if (ry + (20U * s)) > win.Height {
                break
            }
            let n = _pkgs[r].CopyIdAscii(_row, 0, 48)
            BasaltDesktopCanvas.DrawTextAa(win, int32(pad), int32(ry), _row, 0, n, 0xFFCBD5E1U, s)
            r = r + 1
        }
        let _ = win.Present(VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash)
    }

    /// Draws one selectable theme button.
    /// @param win Target Settings window.
    /// @param x Button X coordinate.
    /// @param y Button Y coordinate.
    /// @param w Button width.
    /// @param h Button height.
    /// @param s HiDPI scale factor.
    /// @param label Button text literal.
    /// @param active True when currently selected.
    private func RenderThemeButton(
        win BasaltWindow,
        x uint32,
        y uint32,
        w uint32,
        h uint32,
        s uint32,
        label string,
        active bool
    ) void {
        BasaltDesktopCanvas.FillRoundedRect(
            win,
            int32(x),
            int32(y),
            w,
            h,
            4U * s,
            s,
            if active {
                0xFF2B3442U
            } else {
                0xFF171E28U
            },
            if active {
                0xFFD97736U
            } else {
                0xFF333D4EU
            }
        )
        BasaltDesktopCanvas.DrawTextAa(win, int32(x + (14U * s)), int32(y + (7U * s)), label, 0xFFF2F4F8U, s)
    }

    /// Appends one ASCII byte into <paramref name="dst"/>.
    /// @param dst Target buffer.
    /// @param len Current length updated in place.
    /// @param cap Maximum capacity.
    /// @param b ASCII byte.
    private func AppendChar(dst[]uint8, ref len int32, cap int32, b uint8) void {
        if len < cap {
            dst[len] = b
            len = len + 1
        }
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

    /// Appends an unsigned 32-bit decimal integer into <paramref name="dst"/>.
    /// @param dst Target buffer.
    /// @param len Current length updated in place.
    /// @param cap Maximum capacity.
    /// @param val Integer value.
    private func AppendU32(dst[]uint8, ref len int32, cap int32, val uint32) void {
        if val == 0U {
            AppendChar(dst, ref len, cap, 48U)
            return
        }
        let tmp = [12]uint8{}
        var c int32 = 0
        var v = val
        while v > 0U && c < 12 {
            tmp[c] = uint8(48U + (v % 10U))
            v = v / 10U
            c = c + 1
        }
        var k = c - 1
        while k >= 0 && len < cap {
            dst[len] = tmp[k]
            len = len + 1
            k = k - 1
        }
    }

    /// Invokes privileged `ShellOpVerifyDesktopV1` using `basalt.settings` (`sys.shell`) and prints the result marker.
    /// @param app Attached `KindApp` runtime context.
    /// @param dir Connected `SUP.DIR` session.
    /// @returns Zero on full `0xFF` pass mask, `16` on connect failure, or `17` on verification failure.
    private func RunVerifyDesktopV1(app BasaltApp, dir ServiceSession) int32 {
        var shellSvc ServiceSession? = nil
        let connSt = ServiceSession.Connect(dir, VulkanCapsuleProtocol.ServiceTagUiShell, out shellSvc)
        if connSt != SipServiceProtocol.RpcOk || shellSvc == nil {
            app.WriteLine("ERR: UI.SHELL connect failed")
            return 16
        }
        let reply = shellSvc.Call(VulkanCapsuleProtocol.ShellOpVerifyDesktopV1)
        shellSvc.Dispose()
        if !reply.IsOk || reply.Res0 != 0xFFUL {
            app.Write("ERR: ShellOpVerifyDesktopV1 mask=")
            app.WriteUInt64(reply.Res0)
            app.WriteLine("")
            return 17
        }
        app.WriteLine("DESKTOP_V1_VERIFY_OK")
        return 0
    }
}
