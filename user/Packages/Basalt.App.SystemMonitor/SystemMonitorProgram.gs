package Basalt.App.SystemMonitor

import Basalt.Desktop.Sdk
import Basalt.Sdk
import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Standalone Ring-3 System Monitor package (`basalt.sysmon`) displaying live Services, Packages, and Windows.
public shared class SystemMonitorProgram {
    /// Cached service records from `DirOpListServices`.
    private var _svcs[]BasaltServiceEntry = [16]BasaltServiceEntry{}

    /// Valid service record count.
    private var _svcCount int32 = 0

    /// Cached installed package records from `DirOpPkgList`.
    private var _pkgs[]BasaltPackageSummary = [16]BasaltPackageSummary{}

    /// Valid package record count.
    private var _pkgCount int32 = 0

    /// Cached window records from `CompOpListWindows`.
    private var _wins[]BasaltWindowInfo = [32]BasaltWindowInfo{}

    /// Valid window record count.
    private var _winCount int32 = 0

    /// Active tab index (`0`=Services, `1`=Packages, `2`=Windows).
    private var _tab int32 = 0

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

    /// Runs the System Monitor event loop until closed.
    /// @param app Attached `KindApp` runtime context.
    /// @returns Zero on clean exit, or a non-zero diagnostic code.
    private func Run(app BasaltApp) int32 {
        let dir ServiceSession? = app.Directory
        if dir == nil {
            return 2
        }
        var desktop BasaltDesktopSession? = nil
        if BasaltDesktopSession.Connect(dir, out desktop) != SipServiceProtocol.RpcOk || desktop == nil {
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
        let winW = if geom.Width > 720U {
            460U * scale
        } else {
            420U
        }
        let winH = if geom.Height > 500U {
            280U * scale
        } else {
            240U
        }
        var win BasaltWindow? = nil
        if desktop.CreateWindow(
            144U,
            96U,
            winW,
            winH,
            22U,
            out win,
            VulkanCapsuleProtocol.WindowFlagSharedTitleBar,
            "System Monitor"
        ) != SipServiceProtocol.RpcOk ||
            win == nil {
            desktop.Dispose()
            return 4
        }
        RefreshAll(dir, desktop)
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
                    if ev.Y < (28U * s) {
                        if ev.X < (90U * s) {
                            _tab = 0
                        } else if ev.X < (180U * s) {
                            _tab = 1
                        } else if ev.X < (270U * s) {
                            _tab = 2
                        }
                        RefreshAll(dir, desktop)
                        dirty = true
                    } else if _tab == 2 {
                        let row = int32((ev.Y - (36U * s)) / (20U * s))
                        if row >= 0 && row < _winCount {
                            let _ = desktop.FocusWindow(_wins[row].WindowId)
                        }
                    }
                } else if ev.Kind == VulkanCapsuleProtocol.CompEventKeyDown {
                    if ev.KeyCode == 0x09U {
                        _tab = (_tab + 1) % 3
                        RefreshAll(dir, desktop)
                        dirty = true
                    } else if ev.KeyCode == 114U || ev.KeyCode == 82U {
                        RefreshAll(dir, desktop)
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

    /// Queries services, packages, and windows from `SUP.DIR` and `UI.COMP`.
    /// @param dir Connected `SUP.DIR` session.
    /// @param desktop Connected `UI.COMP` session.
    private func RefreshAll(dir ServiceSession, desktop BasaltDesktopSession) void {
        let _ = BasaltSystemDirectory.ListServices(dir, _svcs, out _svcCount)
        let _ = BasaltSystemDirectory.ListPackages(dir, _pkgs, out _pkgCount)
        let _ = desktop.ListWindows(_wins, out _winCount)
    }

    /// Renders and presents the active System Monitor tab.
    /// @param win Target System Monitor window.
    /// @param s HiDPI scale factor.
    private func Render(win BasaltWindow, s uint32) void {
        let w = win.Width
        let pad = 12U * s
        win.FillSolid(0xFF10151CU)
        let tabH = 28U * s
        win.FillRect(0U, 0U, w, tabH, 0xFF171E28U)
        win.FillRect(0U, tabH - s, w, s, 0xFF2B3442U)
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(pad),
            int32(8U * s),
            "Services",
            if _tab == 0 {
                0xFFD97736U
            } else {
                0xFF98A3B3U
            },
            s
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(96U * s),
            int32(8U * s),
            "Packages",
            if _tab == 1 {
                0xFFD97736U
            } else {
                0xFF98A3B3U
            },
            s
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(186U * s),
            int32(8U * s),
            "Windows",
            if _tab == 2 {
                0xFFD97736U
            } else {
                0xFF98A3B3U
            },
            s
        )
        let rowH = 20U * s
        let startY = tabH + (8U * s)
        if _tab == 0 {
            var r int32 = 0
            while r < _svcCount {
                let ry = startY + (uint32(r) * rowH)
                if (ry + rowH) > win.Height {
                    break
                }
                var len int32 = 0
                AppendTag(_row, ref len, 64, _svcs[r].ServiceTag)
                AppendLiteral(
                    _row,
                    ref len,
                    64,
                    if _svcs[r].IsHealthy {
                        "  online"
                    } else {
                        "  offline"
                    }
                )
                BasaltDesktopCanvas.DrawTextAa(win, int32(pad), int32(ry), _row, 0, len, 0xFFE2E8F0U, s)
                r = r + 1
            }
        } else if _tab == 1 {
            var r int32 = 0
            while r < _pkgCount {
                let ry = startY + (uint32(r) * rowH)
                if (ry + rowH) > win.Height {
                    break
                }
                let len = _pkgs[r].CopyIdAscii(_row, 0, 48)
                BasaltDesktopCanvas.DrawTextAa(win, int32(pad), int32(ry), _row, 0, len, 0xFFE2E8F0U, s)
                r = r + 1
            }
        } else {
            var r int32 = 0
            while r < _winCount {
                let ry = startY + (uint32(r) * rowH)
                if (ry + rowH) > win.Height {
                    break
                }
                var len int32 = 0
                AppendChar(_row, ref len, 64, 35U)
                AppendU32(_row, ref len, 64, _wins[r].WindowId)
                AppendChar(_row, ref len, 64, 32U)
                let tLen = _wins[r].CopyTitleAscii(_row, len, 24)
                len = len + tLen
                BasaltDesktopCanvas.DrawTextAa(win, int32(pad), int32(ry), _row, 0, len, 0xFFE2E8F0U, s)
                r = r + 1
            }
        }
        let _ = win.Present(VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash)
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

    /// Appends an 8-byte little-endian ASCII service tag into <paramref name="dst"/>.
    /// @param dst Target buffer.
    /// @param len Current length updated in place.
    /// @param cap Maximum capacity.
    /// @param tag Packed 8-byte ASCII service tag.
    private func AppendTag(dst[]uint8, ref len int32, cap int32, tag uint64) void {
        var i int32 = 0
        while i < 8 && len < cap {
            let b = uint8((tag >> (i * 8)) & 0xFFUL)
            if b == 0U {
                break
            }
            dst[len] = b
            len = len + 1
            i = i + 1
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
}
