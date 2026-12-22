package Basalt.Sip.Shell

import Basalt.Desktop.Sdk
import Basalt.Sdk
import Basalt.Sip.Common

/// Renders the Start overlay (Pinned grid + folders, All Apps alphabetical index + search, Quick Settings, and Notifications) and the single temporary toast surface.
public shared class StartView {
    /// View mode showing pinned apps and Start folders.
    public const ModePinned uint32 = 0U

    /// View mode showing the alphabetical All Apps list, A-Z rail, and search input.
    public const ModeAllApps uint32 = 1U

    /// View mode showing Quick Settings controls (display, sound, network, DND, battery, Settings).
    public const ModeQuickSettings uint32 = 2U

    /// View mode showing notification history.
    public const ModeNotifications uint32 = 3U

    /// Active Start overlay window, or nil when closed.
    public var StartWindow BasaltWindow? = nil

    /// Single temporary toast notification window, or nil when hidden.
    public var ToastWindow BasaltWindow? = nil

    /// Current Start panel mode (`ModePinned`..`ModeNotifications`).
    public var ActiveMode uint32 = ModePinned

    /// Open Start folder index overlay, or `-1` when no folder pop-up is open.
    public var OpenFolderIdx int32 = -1

    /// Current ASCII search query active only inside `ModeAllApps`.
    private var _searchBuf[]uint8 = [32]uint8{}

    /// Valid byte length of <see cref="_searchBuf"/>.
    private var _searchLen int32 = 0

    /// Filtered and sorted app slot indices displayed in `ModeAllApps`.
    private var _sortedApps[]int32 = [32]int32{}

    /// Valid count in <see cref="_sortedApps"/>.
    private var _sortedCount int32 = 0

    /// Scroll row offset inside `ModeAllApps`.
    private var _allScroll int32 = 0

    /// Selected row index inside `ModeAllApps` for keyboard launch.
    private var _allSelected int32 = 0

    /// Cached desktop width for positioning.
    private var _deskW uint32 = 1024U

    /// Cached desktop height for positioning.
    private var _deskH uint32 = 768U

    /// Cached HiDPI scale factor.
    private var _scale uint32 = 1U

    /// Reusable ASCII scratch buffer for headers, dates, and labels.
    private var _fmt[]uint8 = [96]uint8{}

    /// Opens or closes the Start overlay at the given <paramref name="mode"/>.
    /// @param desktop Connected `UI.COMP` session.
    /// @param deskW Desktop width in pixels.
    /// @param deskH Desktop height in pixels.
    /// @param scale Integer HiDPI scale factor.
    /// @param mode Initial Start view mode.
    /// @param edgeBarH Pixel height of the Open Edge bar below Start.
    /// @returns True when open.
    public func Open(
        desktop BasaltDesktopSession,
        deskW uint32,
        deskH uint32,
        scale uint32,
        mode uint32,
        edgeBarH uint32
    ) bool {
        _deskW = deskW
        _deskH = deskH
        _scale = if scale >= 2U {
            2U
        } else {
            1U
        }
        ActiveMode = mode
        OpenFolderIdx = -1
        if mode == ModeNotifications {
            ShellStateStore.NotifUnread = 0
        }
        RebuildAllAppsList()
        if StartWindow == nil {
            let maxW = if deskW > (16U * _scale) {
                deskW - (16U * _scale)
            } else {
                deskW
            }
            let maxH = if deskH > (edgeBarH + (20U * _scale)) {
                deskH - edgeBarH - (20U * _scale)
            } else {
                deskH
            }
            let winW = if (420U * _scale) < maxW {
                420U * _scale
            } else {
                maxW
            }
            let winH = if (420U * _scale) < maxH {
                420U * _scale
            } else {
                maxH
            }
            let winY = if deskH > (edgeBarH + winH + (12U * _scale)) {
                deskH - edgeBarH - winH - (12U * _scale)
            } else {
                4U * _scale
            }
            var win BasaltWindow? = nil
            if desktop.CreateWindow(
                6U * _scale,
                winY,
                winW,
                winH,
                94U,
                out win,
                VulkanCapsuleProtocol.WindowFlagChromeless | VulkanCapsuleProtocol.WindowFlagShellOverlay,
                "START.MENU"
            ) != SipServiceProtocol.RpcOk ||
                win == nil {
                return false
            }
            StartWindow = win
        }
        Render()
        return true
    }

    /// Closes the Start overlay window and resets any open folder pop-up.
    public func Close() void {
        OpenFolderIdx = -1
        let win BasaltWindow? = StartWindow
        if win != nil {
            win.Dispose()
            StartWindow = nil
        }
    }

    /// Updates or dismisses the single temporary toast notification window.
    /// @param desktop Connected `UI.COMP` session.
    /// @param deskW Desktop width in pixels.
    /// @param deskH Desktop height in pixels.
    /// @param scale Integer HiDPI scale factor.
    public func SyncToast(desktop BasaltDesktopSession, deskW uint32, deskH uint32, scale uint32) void {
        _deskW = deskW
        _deskH = deskH
        _scale = if scale >= 2U {
            2U
        } else {
            1U
        }
        if !ShellStateStore.ToastVisible {
            let old BasaltWindow? = ToastWindow
            if old != nil {
                old.Dispose()
                ToastWindow = nil
            }
            return
        }
        let s = _scale
        if ToastWindow == nil {
            let tw = if (280U * s) < (deskW / 2U) {
                280U * s
            } else {
                deskW / 2U
            }
            let th = 42U * s
            let tx = if deskW > (tw + (12U * s)) {
                deskW - tw - (12U * s)
            } else {
                0U
            }
            let ty = 12U * s
            var win BasaltWindow? = nil
            if desktop.CreateWindow(
                tx,
                ty,
                tw,
                th,
                98U,
                out win,
                VulkanCapsuleProtocol.WindowFlagChromeless | VulkanCapsuleProtocol.WindowFlagShellOverlay,
                "TOAST"
            ) != SipServiceProtocol.RpcOk ||
                win == nil {
                return
            }
            ToastWindow = win
        }
        let toast BasaltWindow? = ToastWindow
        if toast != nil {
            let slot = ShellStateStore.ToastSlot
            toast.FillSolid(ShellTheme.PanelBg())
            BasaltDesktopCanvas.FillRoundedRect(
                toast,
                0,
                0,
                toast.Width,
                toast.Height,
                4U * s,
                s,
                ShellTheme.PanelBg(),
                ShellTheme.AccentCopper
            )
            BasaltDesktopCanvas.DrawTextAa(
                toast,
                int32(12U * s),
                int32(14U * s),
                ShellStateStore.NotifTexts,
                slot * ShellStateStore.NotifTextStride,
                ShellStateStore.NotifLens[slot],
                ShellTheme.TextPrimary(),
                s
            )
            let _ = toast.Present(
                VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash
            )
        }
    }

    /// Handles a left click inside the Start overlay.
    /// @param desktop Connected `UI.COMP` session.
    /// @param dir Connected `SUP.DIR` session.
    /// @param relX Window-local pointer X coordinate.
    /// @param relY Window-local pointer Y coordinate.
    /// @param openWorkspaces Receives true when the user clicked Workspaces in the footer.
    /// @param closeStart Receives true when Start should dismiss after launching an action.
    /// @returns True when state changed.
    public func HandleClick(
        desktop BasaltDesktopSession,
        dir ServiceSession,
        relX uint32,
        relY uint32,
        out openWorkspaces bool,
        out closeStart bool
    ) bool {
        openWorkspaces = false
        closeStart = false
        let win BasaltWindow? = StartWindow
        if win == nil {
            return false
        }
        let s = _scale
        let w = win.Width
        let h = win.Height
        let headerH = 40U * s
        let footerH = 38U * s

        if relY < headerH {
            if relX >= (w - (96U * s)) {
                ActiveMode = if ActiveMode == ModeNotifications {
                    ModePinned
                } else {
                    ModeNotifications
                }
                if ActiveMode == ModeNotifications {
                    ShellStateStore.NotifUnread = 0
                }
                OpenFolderIdx = -1
                Render()
                return true
            }
            return false
        }

        if relY >= (h - footerH) {
            if relX < (120U * s) {
                ActiveMode = if ActiveMode == ModeQuickSettings {
                    ModePinned
                } else {
                    ModeQuickSettings
                }
                OpenFolderIdx = -1
                Render()
                return true
            }
            if relX >= (w - (86U * s)) {
                SessionPlacementStore.SaveCleanSession()
                let _ = BasaltSystemDirectory.RequestPower(dir, false)
                closeStart = true
                return true
            }
            if relX >= (w - (176U * s)) {
                openWorkspaces = true
                closeStart = true
                return true
            }
            return false
        }

        let bodyY = relY - headerH
        if ActiveMode == ModePinned {
            return HandlePinnedClick(dir, relX, bodyY, w, out closeStart)
        }
        if ActiveMode == ModeAllApps {
            return HandleAllAppsClick(dir, relX, bodyY, w, out closeStart)
        }
        if ActiveMode == ModeQuickSettings {
            return HandleQuickSettingsClick(desktop, dir, relX, bodyY, w, out closeStart)
        }
        if ActiveMode == ModeNotifications {
            return HandleNotificationClick(desktop, bodyY, out closeStart)
        }
        return false
    }

    /// Handles pointer wheel scrolling inside `ModeAllApps`.
    /// @param relX Window-local pointer X coordinate.
    /// @param deltaY Signed vertical scroll delta.
    /// @returns True when scroll offset changed.
    public func HandleWheel(relX uint32, deltaY int32) bool {
        let win BasaltWindow? = StartWindow
        if win == nil || ActiveMode != ModeAllApps {
            return false
        }
        let step = if deltaY > 0 {
            -1
        } else {
            1
        }
        let _ = relX
        let next = _allScroll + step
        if next >= 0 && next < _sortedCount {
            _allScroll = next
            Render()
            return true
        }
        return false
    }

    /// Handles keyboard input inside Start (`Escape` closes folder pop-up or Start, typing in Pinned jumps to All Apps search, Enter launches).
    /// @param dir Connected `SUP.DIR` session.
    /// @param keyCode ASCII key code or `InputNetworkProtocol.Key*`.
    /// @param unicodeChar Printable ASCII character or 0.
    /// @param closeStart Receives true when Start should close.
    /// @returns True when handled.
    public func HandleKey(dir ServiceSession, keyCode uint32, unicodeChar uint32, out closeStart bool) bool {
        closeStart = false
        if StartWindow == nil {
            return false
        }
        if keyCode == 0x1BU {
            if OpenFolderIdx >= 0 {
                OpenFolderIdx = -1
                Render()
            } else {
                closeStart = true
            }
            return true
        }
        if ActiveMode == ModePinned && unicodeChar >= 33U && unicodeChar <= 126U {
            ActiveMode = ModeAllApps
            _searchBuf[0] = uint8(unicodeChar)
            _searchLen = 1
            _allScroll = 0
            _allSelected = 0
            RebuildAllAppsList()
            Render()
            return true
        }
        if ActiveMode == ModeAllApps {
            if keyCode == 8U || keyCode == 127U {
                if _searchLen > 0 {
                    _searchLen = _searchLen - 1
                    _allScroll = 0
                    _allSelected = 0
                    RebuildAllAppsList()
                    Render()
                }
                return true
            }
            if keyCode == InputNetworkProtocol.KeyUp {
                if _allSelected > 0 {
                    _allSelected = _allSelected - 1
                    Render()
                }
                return true
            }
            if keyCode == InputNetworkProtocol.KeyDown {
                if (_allSelected + 1) < _sortedCount {
                    _allSelected = _allSelected + 1
                    Render()
                }
                return true
            }
            if (keyCode == 10U || keyCode == 13U) && _allSelected >= 0 && _allSelected < _sortedCount {
                LaunchAppIndex(dir, _sortedApps[_allSelected])
                closeStart = true
                return true
            }
            if unicodeChar >= 32U && unicodeChar <= 126U && _searchLen < 32 {
                _searchBuf[_searchLen] = uint8(unicodeChar)
                _searchLen = _searchLen + 1
                _allScroll = 0
                _allSelected = 0
                RebuildAllAppsList()
                Render()
                return true
            }
        }
        return false
    }

    /// Rebuilds the alphabetically sorted and search-filtered app index list (exact and prefix matches first).
    public func RebuildAllAppsList() void {
        _sortedCount = 0
        var pass int32 = 0
        while pass < 2 {
            var i int32 = 0
            while i < ShellStateStore.AppCount && _sortedCount < ShellStateStore.MaxApps {
                let lblOff = i * ShellStateStore.AppLabelStride
                let lblLen = ShellStateStore.AppLabelLens[i]
                var include = false
                if _searchLen == 0 {
                    include = pass == 0
                } else {
                    let isPrefix = ShellTheme.SliceStartsWithIgnoreCase(
                        ShellStateStore.AppLabels,
                        lblOff,
                        lblLen,
                        _searchBuf,
                        0,
                        _searchLen
                    )
                    let isContains = ShellTheme.SliceContainsIgnoreCase(
                        ShellStateStore.AppLabels,
                        lblOff,
                        lblLen,
                        _searchBuf,
                        _searchLen
                    )
                    include = if pass == 0 {
                        isPrefix
                    } else {
                        !isPrefix && isContains
                    }
                }
                if include {
                    _sortedApps[_sortedCount] = i
                    _sortedCount = _sortedCount + 1
                }
                i = i + 1
            }
            pass = pass + 1
        }
        var a int32 = 0
        while a < _sortedCount {
            var b = a + 1
            while b < _sortedCount {
                if _searchLen == 0 && CompareAppLabels(_sortedApps[b], _sortedApps[a]) < 0 {
                    let tmp = _sortedApps[a]
                    _sortedApps[a] = _sortedApps[b]
                    _sortedApps[b] = tmp
                }
                b = b + 1
            }
            a = a + 1
        }
    }

    /// Renders and presents the Start overlay surface.
    public func Render() void {
        let win BasaltWindow? = StartWindow
        if win == nil {
            return
        }
        let s = _scale
        let w = win.Width
        let h = win.Height
        let headerH = 40U * s
        let footerH = 38U * s

        win.FillSolid(ShellTheme.PanelBg())
        BasaltDesktopCanvas.FillRoundedRect(win, 0, 0, w, h, 6U * s, s, ShellTheme.PanelBg(), ShellTheme.Border())

        var clockLen int32 = 0
        let nowUtc = BasaltClock.NowUtcSeconds()
        if nowUtc > 0UL {
            ShellTheme.AppendUtcDateTime(nowUtc, _fmt, ref clockLen, 96)
        } else {
            ShellTheme.AppendLiteral(_fmt, ref clockLen, 96, "UTC --:--")
        }
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(14U * s),
            int32(14U * s),
            _fmt,
            0,
            clockLen,
            ShellTheme.TextPrimary(),
            s
        )

        var nLen int32 = 0
        ShellTheme.AppendLiteral(_fmt, ref nLen, 96, "Alerts ")
        ShellTheme.AppendU64(_fmt, ref nLen, 96, uint64(ShellStateStore.NotifUnread))
        BasaltDesktopCanvas.FillRoundedRect(
            win,
            int32(w - (94U * s)),
            int32(8U * s),
            80U * s,
            24U * s,
            4U * s,
            s,
            if ActiveMode == ModeNotifications {
                ShellTheme.HoverBg()
            } else {
                ShellTheme.CardBg()
            },
            ShellTheme.Border()
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(w - (84U * s)),
            int32(14U * s),
            _fmt,
            0,
            nLen,
            ShellTheme.TextPrimary(),
            s
        )
        win.FillRect(0U, headerH - s, w, s, ShellTheme.Border())

        if ActiveMode == ModePinned {
            RenderPinnedBody(win, headerH, h - footerH, s)
        } else if ActiveMode == ModeAllApps {
            RenderAllAppsBody(win, headerH, h - footerH, s)
        } else if ActiveMode == ModeQuickSettings {
            RenderQuickSettingsBody(win, headerH, h - footerH, s)
        } else {
            RenderNotificationsBody(win, headerH, h - footerH, s)
        }

        let fy = h - footerH
        win.FillRect(0U, fy, w, s, ShellTheme.Border())
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(14U * s),
            int32(fy + (12U * s)),
            "Quick Settings",
            if ActiveMode == ModeQuickSettings {
                ShellTheme.AccentCopper
            } else {
                ShellTheme.TextPrimary()
            },
            s
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(w - (168U * s)),
            int32(fy + (12U * s)),
            "Workspaces",
            ShellTheme.TextPrimary(),
            s
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(w - (76U * s)),
            int32(fy + (12U * s)),
            "Power",
            ShellTheme.StatusAlert,
            s
        )
        let _ = win.Present(VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash)
    }

    /// Renders the Pinned grid body and optional folder pop-up card.
    /// @param win Start overlay window.
    /// @param topY Body top Y coordinate.
    /// @param botY Body bottom Y coordinate.
    /// @param s HiDPI scale factor.
    private func RenderPinnedBody(win BasaltWindow, topY uint32, botY uint32, s uint32) void {
        let _ = botY
        let w = win.Width
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(14U * s),
            int32(topY + (10U * s)),
            "Pinned",
            ShellTheme.TextPrimary(),
            s
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(w - (74U * s)),
            int32(topY + (10U * s)),
            "All apps >",
            ShellTheme.AccentCopper,
            s
        )
        let cols = 4
        let cellW = (w - (28U * s)) / uint32(cols)
        let cellH = 62U * s
        var placed int32 = 0
        var i int32 = 0
        while i < ShellStateStore.AppCount && placed < 12 {
            if ShellStateStore.AppPinned[i] != 0U && !ShellStateStore.IsAppInAnyFolder(i) {
                let col = placed % cols
                let row = placed / cols
                let cx = (14U * s) + (uint32(col) * cellW)
                let cy = topY + (34U * s) + (uint32(row) * cellH)
                BasaltDesktopCanvas.FillRoundedRect(
                    win,
                    int32(cx + (4U * s)),
                    int32(cy + (4U * s)),
                    cellW - (8U * s),
                    cellH - (8U * s),
                    4U * s,
                    s,
                    ShellTheme.CardBg(),
                    ShellTheme.Border()
                )
                BasaltDesktopCanvas.DrawTextAa(
                    win,
                    int32(cx + (12U * s)),
                    int32(cy + (24U * s)),
                    ShellStateStore.AppLabels,
                    i * ShellStateStore.AppLabelStride,
                    ShellStateStore.AppLabelLens[i],
                    ShellTheme.TextPrimary(),
                    s
                )
                placed = placed + 1
            }
            i = i + 1
        }
        var f int32 = 0
        while f < ShellStateStore.FolderCount && placed < 12 {
            let col = placed % cols
            let row = placed / cols
            let cx = (14U * s) + (uint32(col) * cellW)
            let cy = topY + (34U * s) + (uint32(row) * cellH)
            BasaltDesktopCanvas.FillRoundedRect(
                win,
                int32(cx + (4U * s)),
                int32(cy + (4U * s)),
                cellW - (8U * s),
                cellH - (8U * s),
                4U * s,
                s,
                ShellTheme.HoverBg(),
                ShellTheme.AccentCopper
            )
            BasaltDesktopCanvas.DrawTextAa(
                win,
                int32(cx + (12U * s)),
                int32(cy + (24U * s)),
                ShellStateStore.FolderNames,
                f * ShellStateStore.AppLabelStride,
                ShellStateStore.FolderNameLens[f],
                ShellTheme.TextPrimary(),
                s
            )
            placed = placed + 1
            f = f + 1
        }
        if OpenFolderIdx >= 0 && OpenFolderIdx < ShellStateStore.FolderCount {
            let popW = w - (64U * s)
            let popH = 140U * s
            let popX = 32U * s
            let popY = topY + (70U * s)
            BasaltDesktopCanvas.FillRoundedRect(
                win,
                int32(popX),
                int32(popY),
                popW,
                popH,
                6U * s,
                s,
                ShellTheme.PanelBg(),
                ShellTheme.AccentCopper
            )
            BasaltDesktopCanvas.DrawTextAa(
                win,
                int32(popX + (12U * s)),
                int32(popY + (12U * s)),
                ShellStateStore.FolderNames,
                OpenFolderIdx * ShellStateStore.AppLabelStride,
                ShellStateStore.FolderNameLens[OpenFolderIdx],
                ShellTheme.AccentCopper,
                s
            )
            let baseOff = OpenFolderIdx * ShellStateStore.MaxFolderApps
            var m int32 = 0
            while m < ShellStateStore.FolderAppCounts[OpenFolderIdx] {
                let appIdx = ShellStateStore.FolderAppIndices[baseOff + m]
                BasaltDesktopCanvas.DrawTextAa(
                    win,
                    int32(popX + (14U * s)),
                    int32(popY + (40U * s) + (uint32(m) * (22U * s))),
                    ShellStateStore.AppLabels,
                    appIdx * ShellStateStore.AppLabelStride,
                    ShellStateStore.AppLabelLens[appIdx],
                    ShellTheme.TextPrimary(),
                    s
                )
                m = m + 1
            }
        }
    }

    /// Renders the alphabetical All Apps list, A-Z rail, and search box.
    /// @param win Start overlay window.
    /// @param topY Body top Y coordinate.
    /// @param botY Body bottom Y coordinate.
    /// @param s HiDPI scale factor.
    private func RenderAllAppsBody(win BasaltWindow, topY uint32, botY uint32, s uint32) void {
        let w = win.Width
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(14U * s),
            int32(topY + (10U * s)),
            "< Pinned",
            ShellTheme.AccentCopper,
            s
        )
        BasaltDesktopCanvas.FillRoundedRect(
            win,
            int32(84U * s),
            int32(topY + (6U * s)),
            w - (112U * s),
            24U * s,
            4U * s,
            s,
            ShellTheme.CardBg(),
            ShellTheme.Border()
        )
        if _searchLen > 0 {
            BasaltDesktopCanvas.DrawTextAa(
                win,
                int32(92U * s),
                int32(topY + (12U * s)),
                _searchBuf,
                0,
                _searchLen,
                ShellTheme.TextPrimary(),
                s
            )
        } else {
            BasaltDesktopCanvas.DrawTextAa(
                win,
                int32(92U * s),
                int32(topY + (12U * s)),
                "Search apps...",
                ShellTheme.TextMuted(),
                s
            )
        }
        let rowH = 26U * s
        var row int32 = 0
        var idx = _allScroll
        while idx < _sortedCount {
            let ry = topY + (38U * s) + (uint32(row) * rowH)
            if (ry + rowH) > botY {
                break
            }
            let appIdx = _sortedApps[idx]
            if idx == _allSelected {
                BasaltDesktopCanvas.FillRoundedRect(
                    win,
                    int32(12U * s),
                    int32(ry),
                    w - (46U * s),
                    rowH - (2U * s),
                    4U * s,
                    0U,
                    ShellTheme.HoverBg(),
                    0U
                )
            }
            BasaltDesktopCanvas.DrawTextAa(
                win,
                int32(20U * s),
                int32(ry + (7U * s)),
                ShellStateStore.AppLabels,
                appIdx * ShellStateStore.AppLabelStride,
                ShellStateStore.AppLabelLens[appIdx],
                ShellTheme.TextPrimary(),
                s
            )
            idx = idx + 1
            row = row + 1
        }
        var ch uint32 = 65U
        var ly uint32 = topY + (38U * s)
        while ch <= 90U && (ly + (10U * s)) < botY {
            _fmt[0] = uint8(ch)
            BasaltDesktopCanvas.DrawTextAa(win, int32(w - (20U * s)), int32(ly), _fmt, 0, 1, ShellTheme.TextMuted(), s)
            ch = ch + 2U
            ly = ly + (14U * s)
        }
    }

    /// Renders Quick Settings controls inside Start.
    /// @param win Start overlay window.
    /// @param topY Body top Y coordinate.
    /// @param botY Body bottom Y coordinate.
    /// @param s HiDPI scale factor.
    private func RenderQuickSettingsBody(win BasaltWindow, topY uint32, botY uint32, s uint32) void {
        let _ = botY
        let w = win.Width
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(14U * s),
            int32(topY + (12U * s)),
            "Quick Settings",
            ShellTheme.AccentCopper,
            s
        )
        RenderQuickRow(win, topY + (44U * s), w, s, "Display Brightness", ShellStateStore.Brightness)
        RenderQuickRow(
            win,
            topY + (84U * s),
            w,
            s,
            if ShellStateStore.Muted {
                "Sound (Muted)"
            } else {
                "Sound Volume (No Audio Driver)"
            },
            if ShellStateStore.Muted {
                0U
            } else {
                ShellStateStore.Volume
            }
        )
        var netLen int32 = 0
        if ShellStateStore.WifiInstalled && ShellStateStore.WifiState == 6U {
            ShellTheme.AppendLiteral(_fmt, ref netLen, 96, "Network: Wi-Fi Connected")
        } else if ShellStateStore.WifiInstalled && ShellStateStore.WifiState == 1U {
            ShellTheme.AppendLiteral(_fmt, ref netLen, 96, "Network: Wi-Fi Scanning")
        } else if ShellStateStore.NetNicKind != InputNetworkProtocol.NicKindNone && ShellStateStore.NetIpv4 != 0U {
            ShellTheme.AppendLiteral(_fmt, ref netLen, 96, "Network: Ethernet ")
            ShellTheme.AppendU64(_fmt, ref netLen, 96, uint64((ShellStateStore.NetIpv4 >> 24) & 0xFFU))
            ShellTheme.AppendChar(_fmt, ref netLen, 96, 46U)
            ShellTheme.AppendU64(_fmt, ref netLen, 96, uint64((ShellStateStore.NetIpv4 >> 16) & 0xFFU))
            ShellTheme.AppendChar(_fmt, ref netLen, 96, 46U)
            ShellTheme.AppendU64(_fmt, ref netLen, 96, uint64((ShellStateStore.NetIpv4 >> 8) & 0xFFU))
            ShellTheme.AppendChar(_fmt, ref netLen, 96, 46U)
            ShellTheme.AppendU64(_fmt, ref netLen, 96, uint64(ShellStateStore.NetIpv4 & 0xFFU))
        } else {
            ShellTheme.AppendLiteral(_fmt, ref netLen, 96, "Network: Offline (Click DHCP)")
        }
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(16U * s),
            int32(topY + (130U * s)),
            _fmt,
            0,
            netLen,
            ShellTheme.TextPrimary(),
            s
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(16U * s),
            int32(topY + (162U * s)),
            if ShellStateStore.DoNotDisturb {
                "Do Not Disturb: ON"
            } else {
                "Do Not Disturb: OFF"
            },
            ShellTheme.TextPrimary(),
            s
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(16U * s),
            int32(topY + (194U * s)),
            "Power: AC / Unknown (No Battery Driver)",
            ShellTheme.TextMuted(),
            s
        )
        BasaltDesktopCanvas.FillRoundedRect(
            win,
            int32(14U * s),
            int32(topY + (232U * s)),
            140U * s,
            28U * s,
            4U * s,
            s,
            ShellTheme.CardBg(),
            ShellTheme.AccentCopper
        )
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(28U * s),
            int32(topY + (240U * s)),
            "Open Settings",
            ShellTheme.TextPrimary(),
            s
        )
    }

    /// Draws one percentage slider row in Quick Settings.
    /// @param win Start overlay window.
    /// @param y Row top pixel coordinate.
    /// @param w Start overlay width.
    /// @param s HiDPI scale factor.
    /// @param label Row title literal.
    /// @param pct Percentage value (`0..100`).
    private func RenderQuickRow(win BasaltWindow, y uint32, w uint32, s uint32, label string, pct uint32) void {
        BasaltDesktopCanvas.DrawTextAa(win, int32(16U * s), int32(y), label, ShellTheme.TextPrimary(), s)
        let barW = w - (36U * s)
        let fillW = (barW * pct) / 100U
        win.FillRect(16U * s, y + (18U * s), barW, 6U * s, ShellTheme.CardBg())
        win.FillRect(16U * s, y + (18U * s), fillW, 6U * s, ShellTheme.AccentCopper)
    }

    /// Renders the scrollable notification history list inside Start.
    /// @param win Start overlay window.
    /// @param topY Body top Y coordinate.
    /// @param botY Body bottom Y coordinate.
    /// @param s HiDPI scale factor.
    private func RenderNotificationsBody(win BasaltWindow, topY uint32, botY uint32, s uint32) void {
        BasaltDesktopCanvas.DrawTextAa(
            win,
            int32(14U * s),
            int32(topY + (12U * s)),
            "Notifications",
            ShellTheme.AccentCopper,
            s
        )
        let count = if ShellStateStore.NotifTotal < ShellStateStore.MaxNotifications {
            ShellStateStore.NotifTotal
        } else {
            ShellStateStore.MaxNotifications
        }
        var row int32 = 0
        while row < count {
            let slot = (ShellStateStore.NotifTotal - 1 - row) % ShellStateStore.MaxNotifications
            let ry = topY + (40U * s) + (uint32(row) * (28U * s))
            if (ry + (26U * s)) > botY {
                break
            }
            BasaltDesktopCanvas.FillRoundedRect(
                win,
                int32(14U * s),
                int32(ry),
                win.Width - (28U * s),
                24U * s,
                4U * s,
                0U,
                ShellTheme.CardBg(),
                0U
            )
            BasaltDesktopCanvas.DrawTextAa(
                win,
                int32(22U * s),
                int32(ry + (6U * s)),
                ShellStateStore.NotifTexts,
                slot * ShellStateStore.NotifTextStride,
                ShellStateStore.NotifLens[slot],
                ShellTheme.TextPrimary(),
                s
            )
            row = row + 1
        }
    }

    /// Handles a click in the Pinned body.
    /// @param dir Connected `SUP.DIR` session.
    /// @param relX Body-local X coordinate.
    /// @param bodyY Body-local Y coordinate.
    /// @param w Window width.
    /// @param closeStart Receives true when Start should close.
    /// @returns True when handled.
    private func HandlePinnedClick(dir ServiceSession, relX uint32, bodyY uint32, w uint32, out closeStart bool) bool {
        closeStart = false
        let s = _scale
        if bodyY < (30U * s) && relX >= (w - (90U * s)) {
            ActiveMode = ModeAllApps
            RebuildAllAppsList()
            Render()
            return true
        }
        if OpenFolderIdx >= 0 {
            OpenFolderIdx = -1
            Render()
            return true
        }
        if bodyY >= (34U * s) {
            let cols = 4
            let cellW = (w - (28U * s)) / uint32(cols)
            let cellH = 62U * s
            let col = int32((relX - (14U * s)) / cellW)
            let row = int32((bodyY - (34U * s)) / cellH)
            let target = (row * cols) + col
            var placed int32 = 0
            var i int32 = 0
            while i < ShellStateStore.AppCount {
                if ShellStateStore.AppPinned[i] != 0U && !ShellStateStore.IsAppInAnyFolder(i) {
                    if placed == target {
                        LaunchAppIndex(dir, i)
                        closeStart = true
                        return true
                    }
                    placed = placed + 1
                }
                i = i + 1
            }
            var f int32 = 0
            while f < ShellStateStore.FolderCount {
                if placed == target {
                    OpenFolderIdx = f
                    Render()
                    return true
                }
                placed = placed + 1
                f = f + 1
            }
        }
        return false
    }

    /// Handles a click in the All Apps body.
    /// @param dir Connected `SUP.DIR` session.
    /// @param relX Body-local X coordinate.
    /// @param bodyY Body-local Y coordinate.
    /// @param w Window width.
    /// @param closeStart Receives true when Start should close.
    /// @returns True when handled.
    private func HandleAllAppsClick(dir ServiceSession, relX uint32, bodyY uint32, w uint32, out closeStart bool) bool {
        closeStart = false
        let s = _scale
        if bodyY < (30U * s) && relX < (80U * s) {
            ActiveMode = ModePinned
            _searchLen = 0
            Render()
            return true
        }
        if relX >= (w - (32U * s)) && bodyY >= (38U * s) {
            let letterIdx = int32((bodyY - (38U * s)) / (14U * s)) * 2
            if letterIdx >= 0 && letterIdx < 26 {
                let targetCh = uint8(65 + letterIdx)
                var i int32 = 0
                while i < _sortedCount {
                    let appIdx = _sortedApps[i]
                    if ShellStateStore.AppLabelLens[appIdx] > 0 &&
                        ShellStateStore.AppLabels[appIdx * ShellStateStore.AppLabelStride] >= targetCh {
                        _allScroll = i
                        _allSelected = i
                        break
                    }
                    i = i + 1
                }
                Render()
                return true
            }
        }
        if bodyY >= (38U * s) {
            let row = _allScroll + int32((bodyY - (38U * s)) / (26U * s))
            if row >= 0 && row < _sortedCount {
                LaunchAppIndex(dir, _sortedApps[row])
                closeStart = true
                return true
            }
        }
        return false
    }

    /// Handles a click in Quick Settings.
    /// @param desktop Connected `UI.COMP` session.
    /// @param dir Connected `SUP.DIR` session.
    /// @param relX Body-local X coordinate.
    /// @param bodyY Body-local Y coordinate.
    /// @param w Window width.
    /// @param closeStart Receives true when Start should close.
    /// @returns True when handled.
    private func HandleQuickSettingsClick(
        desktop BasaltDesktopSession,
        dir ServiceSession,
        relX uint32,
        bodyY uint32,
        w uint32,
        out closeStart bool
    ) bool {
        closeStart = false
        let s = _scale
        let barW = w - (36U * s)
        if bodyY >= (44U * s) && bodyY < (80U * s) {
            let raw = if relX > (16U * s) {
                ((relX - (16U * s)) * 100U) / barW
            } else {
                10U
            }
            ShellStateStore.Brightness = if raw < 10U {
                10U
            } else if raw > 100U {
                100U
            } else {
                raw
            }
            let _ = desktop.SetBrightness(ShellStateStore.Brightness)
            ShellStateStore.SavePrefs()
            Render()
            return true
        }
        if bodyY >= (84U * s) && bodyY < (120U * s) {
            let raw = if relX > (16U * s) {
                ((relX - (16U * s)) * 100U) / barW
            } else {
                0U
            }
            ShellStateStore.Volume = if raw > 100U {
                100U
            } else {
                raw
            }
            ShellStateStore.Muted = ShellStateStore.Volume == 0U
            ShellStateStore.SavePrefs()
            Render()
            return true
        }
        if bodyY >= (124U * s) && bodyY < (154U * s) {
            let _ = ShellStateStore.RenewDhcp(dir)
            Render()
            return true
        }
        if bodyY >= (156U * s) && bodyY < (186U * s) {
            ShellStateStore.DoNotDisturb = !ShellStateStore.DoNotDisturb
            ShellStateStore.SavePrefs()
            Render()
            return true
        }
        if bodyY >= (228U * s) && bodyY < (264U * s) {
            var tag uint64 = 0UL
            let _ = BasaltSystemDirectory.LaunchApp(dir, "basalt.settings", out tag)
            closeStart = true
            return true
        }
        return false
    }

    /// Handles a click in the notification history list.
    /// @param desktop Connected `UI.COMP` session.
    /// @param bodyY Body-local Y coordinate.
    /// @param closeStart Receives true when Start should close.
    /// @returns True when handled.
    private func HandleNotificationClick(desktop BasaltDesktopSession, bodyY uint32, out closeStart bool) bool {
        closeStart = false
        let s = _scale
        if bodyY < (40U * s) {
            return false
        }
        let row = int32((bodyY - (40U * s)) / (28U * s))
        let count = if ShellStateStore.NotifTotal < ShellStateStore.MaxNotifications {
            ShellStateStore.NotifTotal
        } else {
            ShellStateStore.MaxNotifications
        }
        if row >= 0 && row < count {
            let slot = (ShellStateStore.NotifTotal - 1 - row) % ShellStateStore.MaxNotifications
            let kind = ShellStateStore.NotifKinds[slot]
            if kind == 1U {
                ActiveMode = ModeQuickSettings
                Render()
                return true
            }
            if kind == 2U && ShellStateStore.NotifWinIds[slot] != 0U {
                let _ = desktop.FocusWindow(ShellStateStore.NotifWinIds[slot])
                closeStart = true
                return true
            }
        }
        return false
    }

    /// Launches the package at app slot <paramref name="appIdx"/> detached via `SUP.DIR`.
    /// @param dir Connected `SUP.DIR` session.
    /// @param appIdx Zero-based app slot index.
    private func LaunchAppIndex(dir ServiceSession, appIdx int32) void {
        let pkgId = ShellStateStore.GetAppPackageIdString(appIdx)
        if pkgId.Length > 0 {
            var tag uint64 = 0UL
            let _ = BasaltSystemDirectory.LaunchApp(dir, pkgId, out tag)
        }
    }

    /// Compares two app display labels alphabetically ignoring ASCII case.
    /// @param a First app slot index.
    /// @param b Second app slot index.
    /// @returns Negative when `a < b`, positive when `a > b`, or 0.
    private func CompareAppLabels(a int32, b int32) int32 {
        let aOff = a * ShellStateStore.AppLabelStride
        let bOff = b * ShellStateStore.AppLabelStride
        let aLen = ShellStateStore.AppLabelLens[a]
        let bLen = ShellStateStore.AppLabelLens[b]
        let minLen = if aLen < bLen {
            aLen
        } else {
            bLen
        }
        var i int32 = 0
        while i < minLen {
            let ca = ShellTheme.ToLowerAscii(ShellStateStore.AppLabels[aOff + i])
            let cb = ShellTheme.ToLowerAscii(ShellStateStore.AppLabels[bOff + i])
            if ca != cb {
                return int32(ca) - int32(cb)
            }
            i = i + 1
        }
        return aLen - bLen
    }
}
