package Basalt.App.Files

import Basalt.Desktop.Sdk
import Basalt.Sdk
import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Standalone Ring-3 graphical file browser package (`basalt.files`) scoped to its own `/apps/basalt.files` BasaltFS v2 subtree.
public shared class FilesProgram {
    /// Maximum cached directory entries shown in the list pane.
    private const MaxEntries int32 = 24

    /// Maximum ASCII bytes per entry name.
    private const NameStride int32 = 32

    /// Raw VMO scratch buffer for `ListDirRaw` decoding (4 KB).
    private var _dirBuf[]uint8 = [4096]uint8{}

    /// Parsed entry names (`MaxEntries * NameStride`).
    private var _names[]uint8 = [768]uint8{}

    /// Valid lengths per entry name.
    private var _nameLens[]int32 = [24]int32{}

    /// Entry kind flags (`1`=file, `2`=directory).
    private var _kinds[]uint32 = [24]uint32{}

    /// Number of valid entries in the current directory view.
    private var _entryCount int32 = 0

    /// Selected row index.
    private var _selected int32 = 0

    /// Sample file preview buffer.
    private var _preview[]uint8 = [128]uint8{}

    /// Valid byte length in <see cref="_preview"/>.
    private var _previewLen int32 = 0

    /// Counter for created sample notes.
    private var _noteSeq uint32 = 1U

    /// Active directory inode (`1` is root of scoped subtree).
    private var _curInode uint32 = 1U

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

    /// Runs the Files window event loop until closed.
    /// @param app Attached `KindApp` runtime context.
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
            96U,
            72U,
            winW,
            winH,
            21U,
            out win,
            VulkanCapsuleProtocol.WindowFlagSharedTitleBar,
            "Files"
        ) != SipServiceProtocol.RpcOk ||
            win == nil {
            desktop.Dispose()
            return 4
        }
        let _ = win.SetSharedTitleBarRegion(uint16(72U * scale), 0U, uint16(200U * scale), uint16(24U * scale))
        RefreshDir(app.AppFs)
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
                if ev.Kind == VulkanCapsuleProtocol.CompEventKeyDown {
                    if ev.KeyCode == InputNetworkProtocol.KeyUp && _selected > 0 {
                        _selected = _selected - 1
                        dirty = true
                    } else if ev.KeyCode == InputNetworkProtocol.KeyDown && (_selected + 1) < _entryCount {
                        _selected = _selected + 1
                        dirty = true
                    } else if ev.KeyCode == 110U || ev.KeyCode == 78U {
                        CreateSampleFile(app.AppFs)
                        RefreshDir(app.AppFs)
                        dirty = true
                    } else if ev.KeyCode == 114U || ev.KeyCode == 82U {
                        RefreshDir(app.AppFs)
                        dirty = true
                    }
                } else if ev.Kind == VulkanCapsuleProtocol.CompEventPointerDown {
                    let s = scale
                    if ev.Y < (28U * s) {
                        if ev.X > (win.Width - (120U * s)) {
                            CreateSampleFile(app.AppFs)
                        }
                        RefreshDir(app.AppFs)
                        dirty = true
                    } else {
                        let row = int32((ev.Y - (36U * s)) / (22U * s))
                        if row >= 0 && row < _entryCount {
                            _selected = row
                            dirty = true
                        }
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

    /// Reads entries from <see cref="_curInode"/> via `ListDirRaw` into fixed ASCII arrays.
    /// @param fs Optional scoped filesystem client.
    private func RefreshDir(fs BasaltFs?) void {
        _entryCount = 0
        _previewLen = 0
        if fs == nil {
            return
        }
        var stat BasaltFsStat = default
        if fs.Lookup("/data", out stat, 0U) == SipServiceProtocol.RpcOk {
            _curInode = stat.Inode
        }
        var count uint32 = 0U
        var nextCursor uint64 = 0UL
        if fs.ListDirRaw(_curInode, 0UL, _dirBuf, out count, out nextCursor) != SipServiceProtocol.RpcOk {
            return
        }
        var i uint32 = 0U
        var off int32 = 0
        while i < count && _entryCount < MaxEntries && (off + 32) <= 4096 {
            let kind = uint32(_dirBuf[off + 4])
            let nameLen = int32(_dirBuf[off + 6]) | (int32(_dirBuf[off + 7]) << 8)
            if nameLen > 0 && (off + 32 + nameLen) <= 4096 {
                let slot = _entryCount
                let copyLen = if nameLen > NameStride {
                    NameStride
                } else {
                    nameLen
                }
                var k int32 = 0
                while k < copyLen {
                    _names[(slot * NameStride) + k] = _dirBuf[off + 32 + k]
                    k = k + 1
                }
                _nameLens[slot] = copyLen
                _kinds[slot] = kind
                _entryCount = _entryCount + 1
            }
            let recLen = (32 + nameLen + 7) & (-8)
            off = off + recLen
            i = i + 1U
        }
        if _selected >= _entryCount {
            _selected = 0
        }
    }

    /// Writes a small sample text note into `/data/` inside the app's scoped filesystem.
    /// @param fs Optional scoped filesystem client.
    private func CreateSampleFile(fs BasaltFs?) void {
        if fs == nil {
            return
        }
        let text = "Basalt Files note\n"
        var len int32 = 0
        while len < text.Length && len < 128 {
            _preview[len] = uint8(text[len])
            len = len + 1
        }
        _previewLen = len
        let name = if (_noteSeq & 1U) == 1U {
            "note-a.txt"
        } else {
            "note-b.txt"
        }
        _noteSeq = _noteSeq + 1U
        let _ = fs.WriteAllBytes("/data", name, _preview, len)
    }

    /// Renders and presents the Files browser window.
    /// @param win Target Files window.
    /// @param s HiDPI scale factor.
    private func Render(win BasaltWindow, s uint32) void {
        let w = win.Width
        let pad = 12U * s
        win.FillSolid(0xFF10151CU)
        let headerH = 28U * s
        win.FillRect(0U, 0U, w, headerH, 0xFF171E28U)
        win.FillRect(0U, headerH - s, w, s, 0xFF2B3442U)
        BasaltDesktopCanvas.DrawTextAa(win, int32(pad), int32(8U * s), "/data", 0xFFD97736U, s)
        BasaltDesktopCanvas.DrawTextAa(win, int32(w - (116U * s)), int32(8U * s), "[N] New  [R] Ref", 0xFF98A3B3U, s)
        let sideW = 110U * s
        win.FillRect(sideW, headerH, s, win.Height - headerH, 0xFF2B3442U)
        BasaltDesktopCanvas.DrawTextAa(win, int32(pad), int32(headerH + (12U * s)), "App Data", 0xFFE2E8F0U, s)
        let listX = sideW + (12U * s)
        var r int32 = 0
        while r < _entryCount {
            let ry = headerH + (8U * s) + (uint32(r) * (22U * s))
            if (ry + (22U * s)) > win.Height {
                break
            }
            if r == _selected {
                win.FillRect(listX - (4U * s), ry, w - listX - (8U * s), 20U * s, 0xFF253041U)
            }
            BasaltDesktopCanvas.DrawTextAa(
                win,
                int32(listX),
                int32(ry + (4U * s)),
                _names,
                r * NameStride,
                _nameLens[r],
                if _kinds[r] == 2U {
                    0xFFD97736U
                } else {
                    0xFFE2E8F0U
                },
                s
            )
            r = r + 1
        }
        if _entryCount == 0 {
            BasaltDesktopCanvas.DrawTextAa(
                win,
                int32(listX),
                int32(headerH + (14U * s)),
                "(empty directory - press N)",
                0xFF64748BU,
                s
            )
        }
        let _ = win.Present(VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash)
    }
}
