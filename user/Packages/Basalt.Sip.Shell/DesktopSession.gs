package Basalt.Sip.Shell

import Basalt.Desktop.Sdk
import Basalt.Sdk
import Basalt.Sip.Common

/// Manages the interactive desktop shell surfaces (TopBar, Session window, and Window Inspector) purely over <see cref="BasaltDesktopSession"/> and <see cref="BasaltDesktopCanvas"/>.
public shared class DesktopSession {
    /// Maximum editable ASCII characters on the interactive session input line.
    private const MaxInputLen int32 = 96

    /// Maximum stored lines in the session scratch log.
    private const MaxLogLines int32 = 16

    /// Maximum ASCII characters stored per session log line.
    private const LogLineStride int32 = 96

    /// Active desktop width in pixels reported by UI.COMP.
    public var DeskWidth uint32 = 1024U

    /// Active desktop height in pixels reported by UI.COMP.
    public var DeskHeight uint32 = 768U

    /// Active integer HiDPI scale factor (1 or 2).
    public var UiScale uint32 = 1U

    /// Active desktop chrome theme preset identifier (0..2).
    public var ActiveTheme uint32 = VulkanCapsuleProtocol.CompThemeSlateDark

    /// One-based identifier of the currently focused compositor window observed by Shell.
    public var FocusedWinId uint32 = 0U

    /// Most recent presentation duration in microseconds.
    public var LastFrameUs uint64 = 0UL

    /// Cumulative compositor events processed by this desktop session.
    public var EventCount uint64 = 0UL

    /// Diagnostic startup error code when <see cref="Initialize"/> returns false.
    public var LastInitError uint64 = 0UL

    /// Active UI.COMP desktop SDK session.
    private var _desktop BasaltDesktopSession? = nil

    /// Optional scoped `/apps/basalt.desktop` filesystem client for persisted shell preferences.
    private var _appFs BasaltFs? = nil

    /// Calibrated platform TSC frequency in Hz from Supervisor bootstrap.
    private var _tscHz uint64 = 2000000000UL

    /// Registered UI.COMP event wake channel handle bound to <see cref="BasaltServiceHost"/>.
    private var _eventWakeHandle uint64 = 0UL

    /// Chromeless full-width top telemetry and window switcher bar.
    private var _topBarWin BasaltWindow? = nil

    /// Pixel height of the chromeless TopBar.
    private var _topBarH uint32 = 34U

    /// Primary interactive desktop session window.
    private var _sessionWin BasaltWindow? = nil

    /// Initial X coordinate for the session window.
    private var _sessX uint32 = 14U

    /// Initial Y coordinate for the session window.
    private var _sessY uint32 = 68U

    /// Initial width for the session window.
    private var _sessW uint32 = 600U

    /// Initial height for the session window.
    private var _sessH uint32 = 420U

    /// Secondary active window list inspector window.
    private var _inspectorWin BasaltWindow? = nil

    /// Initial X coordinate for the inspector window.
    private var _inspX uint32 = 628U

    /// Initial Y coordinate for the inspector window.
    private var _inspY uint32 = 68U

    /// Initial width for the inspector window.
    private var _inspW uint32 = 380U

    /// Initial height for the inspector window.
    private var _inspH uint32 = 420U

    /// Active window list inspector renderer and hit-tester.
    private var _inspector InspectorView = InspectorView()

    /// Cached active window count from the latest `QueryStats` or `ListWindows` poll.
    private var _activeWindowCount uint32 = 0U

    /// Cached GPU backend identifier reported by UI.COMP.
    private var _gpuBackend uint32 = 0U

    /// Current interactive session input line ASCII bytes.
    private var _inputBuf[]uint8 = [96]uint8{}

    /// Current byte length of <see cref="_inputBuf"/>.
    private var _inputLen int32 = 0

    /// Circular session log ASCII character storage (`MaxLogLines * LogLineStride`).
    private var _logChars[]uint8 = [1536]uint8{}

    /// Valid byte lengths per circular session log line.
    private var _logLens[]int32 = [16]int32{}

    /// Total lines pushed into the session log.
    private var _logTotal int32 = 0

    /// Reusable scratch buffer for formatting TopBar and session status lines.
    private var _fmtBuf[]uint8 = [160]uint8{}

    /// Reusable 16-byte buffer for persisting the active theme preference.
    private var _cfgBuf[]uint8 = [16]uint8{}

    /// Reusable 24-byte decimal digit formatting scratch buffer avoiding per-frame heap allocations.
    private var _digitTmp[]uint8 = [24]uint8{}

    /// Connects to UI.COMP, subscribes to tickless SPSC events, restores persisted theme state, and presents the initial desktop surfaces.
    /// @param host Active <see cref="BasaltServiceHost"/> instance.
    /// @returns True when the desktop session initialized cleanly.
    public func Initialize(host BasaltServiceHost) bool {
        LastInitError = 0UL
        EventCount = 0UL
        _tscHz = if host.TscHz >= 1000000UL {
            host.TscHz
        } else {
            2000000000UL
        }
        _appFs = host.AppFs

        let dir ServiceSession? = host.Directory
        if dir == nil {
            LastInitError = 0xDEAD9001UL
            return false
        }

        var desktop BasaltDesktopSession? = nil
        if BasaltDesktopSession.Connect(dir, out desktop) != SipServiceProtocol.RpcOk || desktop == nil {
            LastInitError = 0xDEAD9002UL
            return false
        }
        _desktop = desktop

        if desktop.SubscribeEvents() != SipServiceProtocol.RpcOk {
            LastInitError = 0xDEAD9003UL
            Shutdown(host)
            return false
        }
        _eventWakeHandle = desktop.EventWaitHandle
        if _eventWakeHandle != 0UL {
            let _ = host.AddWaitHandle(_eventWakeHandle)
        }

        var geom BasaltDesktopGeometry = default
        if desktop.QueryDesktopGeometry(out geom) == SipServiceProtocol.RpcOk &&
            geom.Width >= 320U &&
            geom.Height >= 200U {
            DeskWidth = geom.Width
            DeskHeight = geom.Height
            UiScale = if geom.UiScale >= 2U {
                2U
            } else {
                1U
            }
            FocusedWinId = geom.FocusedWindowId
        } else {
            DeskWidth = 1024U
            DeskHeight = 768U
            UiScale = 1U
        }

        LoadPersistedTheme()
        let _ = desktop.SetTheme(ActiveTheme)
        RefreshStats(desktop)
        ComputeWindowGeometry()
        ResetLog()

        if !CreateTopBarWindow(desktop) || !CreateSessionWindow(desktop) || !CreateInspectorWindow(desktop) {
            LastInitError = 0xDEAD9004UL
            Shutdown(host)
            return false
        }

        let sess BasaltWindow? = _sessionWin
        if sess != nil {
            let _ = sess.Focus()
            FocusedWinId = sess.WindowId
        }

        _inspector.Refresh(desktop)
        RefreshStats(desktop)
        RenderAndPresentAll()
        return true
    }

    /// Returns a bitmask of currently open built-in shell windows (bit 0=TopBar, bit 1=Session, bit 2=Inspector).
    /// @returns Active shell window presence bitmask.
    public func OpenWindowMask() uint32 {
        var mask uint32 = 0U
        if _topBarWin != nil {
            mask = mask | 1U
        }
        if _sessionWin != nil {
            mask = mask | 2U
        }
        if _inspectorWin != nil {
            mask = mask | 4U
        }
        return mask
    }

    /// Updates the compositor chrome theme preset (0..2), persists it to `/apps/basalt.desktop/data/theme.cfg` when available, and repaints shell surfaces.
    /// @param themeId Target theme preset identifier (`0`..`2`).
    /// @returns RpcOk on success, or RpcErrInvalid when out of range.
    public func SetTheme(themeId uint32) int32 {
        if themeId > VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return SipServiceProtocol.RpcErrInvalid
        }
        let desktop BasaltDesktopSession? = _desktop
        if desktop == nil {
            return SipServiceProtocol.RpcErrPeerClosed
        }
        let st = desktop.SetTheme(themeId)
        if st != SipServiceProtocol.RpcOk {
            return st
        }
        ActiveTheme = themeId
        SavePersistedTheme()
        RenderAndPresentTopBar()
        RenderAndPresentSession()
        return SipServiceProtocol.RpcOk
    }

    /// Opens or focuses a built-in shell window (`1`=Session, `2`=Windows Inspector).
    /// @param which Window selector (`1` or `2`).
    /// @returns RpcOk on success, or a negative RPC error code.
    public func ToggleWindow(which uint32) int32 {
        let desktop BasaltDesktopSession? = _desktop
        if desktop == nil {
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if which == 1U {
            if _sessionWin == nil && !CreateSessionWindow(desktop) {
                return SipServiceProtocol.RpcErrNoSpace
            }
            let sess BasaltWindow? = _sessionWin
            if sess != nil {
                let _ = sess.Focus()
                FocusedWinId = sess.WindowId
            }
            RefreshStats(desktop)
            _inspector.Refresh(desktop)
            RenderAndPresentAll()
            return SipServiceProtocol.RpcOk
        }
        if which == 2U {
            if _inspectorWin == nil && !CreateInspectorWindow(desktop) {
                return SipServiceProtocol.RpcErrNoSpace
            }
            let insp BasaltWindow? = _inspectorWin
            if insp != nil {
                let _ = insp.Focus()
                FocusedWinId = insp.WindowId
            }
            RefreshStats(desktop)
            _inspector.Refresh(desktop)
            RenderAndPresentAll()
            return SipServiceProtocol.RpcOk
        }
        return SipServiceProtocol.RpcErrInvalid
    }

    /// Executes the live Desktop GUI v1 compositor verification suite using `UI.SHELL`'s privileged session.
    /// @param host Active service host providing `SUP.DIR` and calibrated TSC frequency.
    /// @param outPassMask Receives the bitmask of passed check groups.
    /// @returns RpcOk when all checks passed, or a negative RPC error code.
    public func VerifyDesktopV1(host BasaltServiceHost, out outPassMask uint64) int32 {
        outPassMask = 0UL
        let desktop BasaltDesktopSession? = _desktop
        let dir ServiceSession? = host.Directory
        if desktop == nil || dir == nil {
            return SipServiceProtocol.RpcErrPeerClosed
        }
        return ShellDesktopV1SelfTest.Run(desktop, dir, _tscHz, out outPassMask)
    }

    /// Drains all pending events from the UI.COMP SPSC event ring without blocking and repaints affected windows.
    /// @param host Active service host instance.
    /// @returns True when at least one compositor event was processed.
    public func PumpCompositorEvents(host BasaltServiceHost) bool {
        let _ = host
        let desktop BasaltDesktopSession? = _desktop
        if desktop == nil {
            return false
        }

        var didWork = false
        var dirtyTop = false
        var dirtySess = false
        var dirtyInsp = false
        var count int32 = 0
        while count < 32 {
            var ev BasaltWindowEvent = default
            if !desktop.PollEvent(out ev) {
                break
            }
            count = count + 1
            didWork = true
            EventCount = EventCount + 1UL
            HandleCompositorEvent(desktop, ev, ref dirtyTop, ref dirtySess, ref dirtyInsp)
        }

        if dirtyTop || dirtySess || dirtyInsp {
            RefreshStats(desktop)
            if dirtyInsp {
                _inspector.Refresh(desktop)
            }
            if dirtyTop {
                RenderAndPresentTopBar()
            }
            if dirtySess {
                RenderAndPresentSession()
            }
            if dirtyInsp {
                RenderAndPresentInspector()
            }
        }
        return didWork
    }

    /// Handles closure of the UI.COMP event wake endpoint registered on <paramref name="host"/>.
    /// @param host Active service host instance.
    /// @param handle Closed extra wait handle.
    public func HandleExtraHandleClosed(host BasaltServiceHost, handle uint64) void {
        if handle != 0UL && handle == _eventWakeHandle {
            _eventWakeHandle = 0UL
            Shutdown(host)
            host.RequestStop()
        }
    }

    /// Destroys all owned shell windows, unbinds the event wake handle, and disposes the UI.COMP session cleanly.
    /// @param host Active service host instance.
    public func Shutdown(host BasaltServiceHost) void {
        if _eventWakeHandle != 0UL {
            host.RemoveWaitHandle(_eventWakeHandle)
            _eventWakeHandle = 0UL
        }
        let top BasaltWindow? = _topBarWin
        if top != nil {
            top.Dispose()
            _topBarWin = nil
        }
        let sess BasaltWindow? = _sessionWin
        if sess != nil {
            sess.Dispose()
            _sessionWin = nil
        }
        let insp BasaltWindow? = _inspectorWin
        if insp != nil {
            insp.Dispose()
            _inspectorWin = nil
        }
        let desktop BasaltDesktopSession? = _desktop
        if desktop != nil {
            desktop.Dispose()
            _desktop = nil
        }
        _appFs = nil
        FocusedWinId = 0U
    }

    /// Dispatches one decoded <see cref="BasaltWindowEvent"/> to the TopBar, Session window, or Window Inspector.
    /// @param desktop Active UI.COMP desktop session.
    /// @param ev Decoded compositor event.
    /// @param dirtyTop Set true when the TopBar needs repaint.
    /// @param dirtySess Set true when the Session window needs repaint.
    /// @param dirtyInsp Set true when the Window Inspector needs repaint.
    private func HandleCompositorEvent(
        desktop BasaltDesktopSession,
        ev BasaltWindowEvent,
        ref dirtyTop bool,
        ref dirtySess bool,
        ref dirtyInsp bool
    ) void {
        let top BasaltWindow? = _topBarWin
        let sess BasaltWindow? = _sessionWin
        let insp BasaltWindow? = _inspectorWin
        let topId = if top != nil {
            top.WindowId
        } else {
            0U
        }
        let sessId = if sess != nil {
            sess.WindowId
        } else {
            0U
        }
        let inspId = if insp != nil {
            insp.WindowId
        } else {
            0U
        }

        if ev.Kind == VulkanCapsuleProtocol.CompEventCloseRequested {
            if ev.WindowId == sessId && sess != nil {
                sess.Dispose()
                _sessionWin = nil
                if FocusedWinId == sessId {
                    FocusedWinId = 0U
                }
                dirtyTop = true
                dirtyInsp = true
            } else if ev.WindowId == inspId && insp != nil {
                insp.Dispose()
                _inspectorWin = nil
                if FocusedWinId == inspId {
                    FocusedWinId = 0U
                }
                dirtyTop = true
            }
            return
        }

        if ev.Kind == VulkanCapsuleProtocol.CompEventFocusChanged {
            if ev.IsFocused {
                FocusedWinId = ev.WindowId
            } else if FocusedWinId == ev.WindowId {
                FocusedWinId = 0U
            }
            dirtyTop = true
            dirtySess = true
            dirtyInsp = true
            return
        }

        if ev.Kind == VulkanCapsuleProtocol.CompEventResized {
            if ev.WindowId == sessId && sess != nil && ev.Width >= 160U && ev.Height >= 120U {
                if sess.Resize(ev.Width, ev.Height) == SipServiceProtocol.RpcOk {
                    dirtySess = true
                }
            } else if ev.WindowId == inspId && insp != nil && ev.Width >= 160U && ev.Height >= 120U {
                if insp.Resize(ev.Width, ev.Height) == SipServiceProtocol.RpcOk {
                    dirtyInsp = true
                }
            }
            return
        }

        if ev.Kind == VulkanCapsuleProtocol.CompEventPointerDown && ev.Param2 == 0U {
            if ev.WindowId == topId {
                HandleTopBarClick(desktop, ev.X, ref dirtyTop, ref dirtySess, ref dirtyInsp)
            } else if ev.WindowId == inspId && insp != nil {
                let clickedWin = _inspector.HitTestRow(ev.Y, UiScale)
                if clickedWin != 0U {
                    let _ = desktop.FocusWindow(clickedWin)
                    FocusedWinId = clickedWin
                    dirtyTop = true
                    dirtyInsp = true
                } else {
                    dirtyInsp = true
                }
            }
            return
        }

        if ev.Kind == VulkanCapsuleProtocol.CompEventKeyDown && ev.WindowId == sessId && sess != nil {
            HandleSessionKeyDown(ev.KeyCode, ev.KeyModifiers, ref dirtySess)
        }
    }

    /// Handles clicks on the TopBar quick-action buttons `[Theme]`, `[Session]`, and `[Windows]`.
    /// @param desktop Active UI.COMP desktop session.
    /// @param relX Window-local pointer X coordinate inside TopBar.
    /// @param dirtyTop Set true when TopBar needs repaint.
    /// @param dirtySess Set true when Session window needs repaint.
    /// @param dirtyInsp Set true when Inspector window needs repaint.
    private func HandleTopBarClick(
        desktop BasaltDesktopSession,
        relX uint32,
        ref dirtyTop bool,
        ref dirtySess bool,
        ref dirtyInsp bool
    ) void {
        let btnW = 78U * UiScale
        let gap = 8U * UiScale
        if DeskWidth <= ((btnW * 3U) + (gap * 4U)) {
            return
        }
        let winX = DeskWidth - btnW - gap
        let sessX = winX - btnW - gap
        let themeX = sessX - btnW - gap

        if relX >= themeX && relX < (themeX + btnW) {
            let nextTheme = (ActiveTheme + 1U) % 3U
            if desktop.SetTheme(nextTheme) == SipServiceProtocol.RpcOk {
                ActiveTheme = nextTheme
                SavePersistedTheme()
            }
            dirtyTop = true
            dirtySess = true
        } else if relX >= sessX && relX < (sessX + btnW) {
            if _sessionWin == nil {
                let _ = CreateSessionWindow(desktop)
            }
            let sess BasaltWindow? = _sessionWin
            if sess != nil {
                let _ = sess.Focus()
                FocusedWinId = sess.WindowId
            }
            dirtyTop = true
            dirtySess = true
            dirtyInsp = true
        } else if relX >= winX && relX < (winX + btnW) {
            if _inspectorWin == nil {
                let _ = CreateInspectorWindow(desktop)
            }
            let insp BasaltWindow? = _inspectorWin
            if insp != nil {
                let _ = insp.Focus()
                FocusedWinId = insp.WindowId
            }
            dirtyTop = true
            dirtyInsp = true
        }
    }

    /// Processes one keyboard key-down event delivered to the focused desktop session window.
    /// @param keyCode ASCII character or `InputNetworkProtocol.Key*` special key code.
    /// @param modifiers Modifier bitmask (`InputNetworkProtocol.Mod*`).
    /// @param dirtySess Set true when the session window needs repaint.
    private func HandleSessionKeyDown(keyCode uint32, modifiers uint32, ref dirtySess bool) void {
        let ctrlHeld = (modifiers & InputNetworkProtocol.ModCtrl) != 0U
        if ctrlHeld && (keyCode == 108U || keyCode == 76U) {
            ResetLog()
            dirtySess = true
            return
        }
        if keyCode == 10U || keyCode == 13U {
            if _inputLen > 0 {
                PushLogSlice(_inputBuf, 0, _inputLen)
                _inputLen = 0
                dirtySess = true
            }
            return
        }
        if keyCode == 8U || keyCode == 127U {
            if _inputLen > 0 {
                _inputLen = _inputLen - 1
                dirtySess = true
            }
            return
        }
        if keyCode >= 32U && keyCode <= 126U && _inputLen < MaxInputLen {
            _inputBuf[_inputLen] = uint8(keyCode)
            _inputLen = _inputLen + 1
            dirtySess = true
        }
    }

    /// Computes initial window geometry scaled for the active desktop resolution and HiDPI factor.
    private func ComputeWindowGeometry() void {
        let gap = 14U * UiScale
        let titleH = 26U * UiScale
        _topBarH = 34U * UiScale
        _sessX = gap
        _sessY = _topBarH + titleH + (8U * UiScale)
        let usableW = if DeskWidth > (gap * 3U) {
            DeskWidth - (gap * 3U)
        } else {
            480U
        }
        _sessW = (usableW * 60U) / 100U
        if _sessW < 240U {
            _sessW = 240U
        }
        _sessH = if DeskHeight > (_sessY + gap + 120U) {
            DeskHeight - _sessY - gap
        } else {
            240U
        }
        _inspX = _sessX + _sessW + gap
        _inspY = _sessY
        _inspW = if usableW > _sessW {
            usableW - _sessW
        } else {
            200U
        }
        if _inspW < 180U {
            _inspW = 180U
        }
        _inspH = _sessH
    }

    /// Creates the chromeless TopBar window through <see cref="BasaltDesktopSession"/>.
    /// @param desktop Active UI.COMP desktop session.
    /// @returns True when created cleanly.
    private func CreateTopBarWindow(desktop BasaltDesktopSession) bool {
        var win BasaltWindow? = nil
        let st = desktop.CreateWindow(
            0U,
            0U,
            DeskWidth,
            _topBarH,
            100U,
            out win,
            VulkanCapsuleProtocol.WindowFlagChromeless,
            "BASALT.TOPBAR"
        )
        if st != SipServiceProtocol.RpcOk || win == nil {
            return false
        }
        _topBarWin = win
        return true
    }

    /// Creates the primary interactive Desktop Session window through <see cref="BasaltDesktopSession"/>.
    /// @param desktop Active UI.COMP desktop session.
    /// @returns True when created cleanly.
    private func CreateSessionWindow(desktop BasaltDesktopSession) bool {
        var win BasaltWindow? = nil
        let st = desktop.CreateWindow(_sessX, _sessY, _sessW, _sessH, 2U, out win, 0U, "DESKTOP.SHELL")
        if st != SipServiceProtocol.RpcOk || win == nil {
            return false
        }
        _sessionWin = win
        return true
    }

    /// Creates the secondary Window Inspector window through <see cref="BasaltDesktopSession"/>.
    /// @param desktop Active UI.COMP desktop session.
    /// @returns True when created cleanly.
    private func CreateInspectorWindow(desktop BasaltDesktopSession) bool {
        var win BasaltWindow? = nil
        let st = desktop.CreateWindow(_inspX, _inspY, _inspW, _inspH, 1U, out win, 0U, "WINDOWS")
        if st != SipServiceProtocol.RpcOk || win == nil {
            return false
        }
        _inspectorWin = win
        return true
    }

    /// Refreshes cached compositor window count and GPU backend metadata.
    /// @param desktop Active UI.COMP desktop session.
    private func RefreshStats(desktop BasaltDesktopSession) void {
        var stats BasaltDesktopStats = default
        if desktop.QueryStats(out stats) == SipServiceProtocol.RpcOk {
            _activeWindowCount = stats.ActiveWindows
            _gpuBackend = stats.GpuBackendKind
        }
    }

    /// Renders and presents all currently open shell windows.
    private func RenderAndPresentAll() void {
        RenderAndPresentTopBar()
        RenderAndPresentSession()
        RenderAndPresentInspector()
    }

    /// Renders and presents the chromeless TopBar surface.
    private func RenderAndPresentTopBar() void {
        let top BasaltWindow? = _topBarWin
        if top == nil {
            return
        }
        let w = top.Width
        let h = top.Height
        let s = UiScale
        BasaltDesktopCanvas.FillLinearGradientRect(top, 0, 0, w, h, 0xFF0F172AU, 0xFF0B1120U, false)
        top.FillRect(0U, h - s, w, s, 0xFF38BDF8U)

        var len int32 = 0
        AppendLiteral(_fmtBuf, ref len, 160, "BASALT DESKTOP  ")
        AppendU64(_fmtBuf, ref len, 160, uint64(DeskWidth))
        AppendLiteral(_fmtBuf, ref len, 160, "x")
        AppendU64(_fmtBuf, ref len, 160, uint64(DeskHeight))
        AppendLiteral(_fmtBuf, ref len, 160, "  WIN:")
        AppendU64(_fmtBuf, ref len, 160, uint64(_activeWindowCount))
        AppendLiteral(_fmtBuf, ref len, 160, "  FRAME:")
        AppendU64(_fmtBuf, ref len, 160, LastFrameUs)
        AppendLiteral(_fmtBuf, ref len, 160, "us")
        BasaltDesktopCanvas.DrawTextAa(top, int32(12U * s), int32(12U * s), _fmtBuf, 0, len, 0xFFE2E8F0U, s)

        let btnW = 78U * s
        let btnH = 22U * s
        let btnY = 6U * s
        let gap = 8U * s
        if w > ((btnW * 3U) + (gap * 4U)) {
            let winX = w - btnW - gap
            let sessX = winX - btnW - gap
            let themeX = sessX - btnW - gap
            let themeLabel = if ActiveTheme == VulkanCapsuleProtocol.CompThemeMidnightIndigo {
                "Indigo"
            } else if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
                "Light"
            } else {
                "Slate"
            }
            DrawTopButton(top, themeX, btnY, btnW, btnH, themeLabel, ActiveTheme != 0U)
            DrawTopButton(top, sessX, btnY, btnW, btnH, "Session", _sessionWin != nil)
            DrawTopButton(top, winX, btnY, btnW, btnH, "Windows", _inspectorWin != nil)
        }
        PresentTimed(top)
    }

    /// Draws one rounded TopBar quick-action button using <see cref="BasaltDesktopCanvas"/>.
    /// @param win TopBar window surface.
    /// @param x Button left X coordinate.
    /// @param y Button top Y coordinate.
    /// @param w Button width in pixels.
    /// @param h Button height in pixels.
    /// @param label Short button label.
    /// @param active True when highlighted.
    private func DrawTopButton(
        win BasaltWindow,
        x uint32,
        y uint32,
        w uint32,
        h uint32,
        label string,
        active bool
    ) void {
        let s = UiScale
        let fill = if active {
            0xFF1E293BU
        } else {
            0xFF131D31U
        }
        let border = if active {
            0xFF38BDF8U
        } else {
            0xFF475569U
        }
        BasaltDesktopCanvas.FillRoundedRect(win, int32(x), int32(y), w, h, 4U * s, s, fill, border)
        BasaltDesktopCanvas.DrawTextAa(win, int32(x + (10U * s)), int32(y + (7U * s)), label, 0xFFF8FAFCU, s)
    }

    /// Renders and presents the primary Desktop Session status and interactive input window.
    private func RenderAndPresentSession() void {
        let sess BasaltWindow? = _sessionWin
        if sess == nil {
            return
        }
        let w = sess.Width
        let h = sess.Height
        let s = UiScale
        let pad = 14U * s
        sess.FillSolid(0xFF0A0F1CU)

        let cardH = 68U * s
        if w > (pad * 2U) && h > (cardH + (pad * 2U)) {
            BasaltDesktopCanvas.FillRoundedRect(
                sess,
                int32(pad),
                int32(pad),
                w - (pad * 2U),
                cardH,
                8U * s,
                s,
                0xFF111827U,
                0xFF334155U
            )
            BasaltDesktopCanvas.DrawTextAa(
                sess,
                int32(pad + (12U * s)),
                int32(pad + (12U * s)),
                "Basalt Desktop Session (UI.SHELL)",
                0xFF38BDF8U,
                s
            )

            var len int32 = 0
            AppendLiteral(_fmtBuf, ref len, 160, "GPU:")
            AppendLiteral(
                _fmtBuf,
                ref len,
                160,
                if _gpuBackend == VulkanCapsuleProtocol.GpuBackendVirtioVtd {
                    "VirtIO-GPU"
                } else if _gpuBackend == VulkanCapsuleProtocol.GpuBackendVendorPcie {
                    "Vendor-PCIe"
                } else {
                    "UEFI-GOP"
                }
            )
            AppendLiteral(_fmtBuf, ref len, 160, "  SCALE:")
            AppendU64(_fmtBuf, ref len, 160, uint64(s))
            AppendLiteral(_fmtBuf, ref len, 160, "x  FOCUS:#")
            AppendU64(_fmtBuf, ref len, 160, uint64(FocusedWinId))
            BasaltDesktopCanvas.DrawTextAa(
                sess,
                int32(pad + (12U * s)),
                int32(pad + (36U * s)),
                _fmtBuf,
                0,
                len,
                0xFFCBD5E1U,
                s
            )
        }

        let logTop = pad + cardH + (14U * s)
        let lineH = 16U * s
        let promptH = 30U * s
        let promptY = if h > (promptH + pad) {
            h - promptH - pad
        } else {
            logTop
        }

        let visibleCount = if _logTotal < MaxLogLines {
            _logTotal
        } else {
            MaxLogLines
        }
        let oldest = if _logTotal > MaxLogLines {
            _logTotal - MaxLogLines
        } else {
            0
        }
        var row int32 = 0
        while row < visibleCount {
            let py = logTop + (uint32(row) * lineH)
            if (py + lineH) > promptY {
                break
            }
            let slot = (oldest + row) % MaxLogLines
            BasaltDesktopCanvas.DrawTextAa(
                sess,
                int32(pad),
                int32(py),
                _logChars,
                slot * LogLineStride,
                _logLens[slot],
                0xFFE2E8F0U,
                s
            )
            row = row + 1
        }

        if w > (pad * 2U) && promptY > logTop {
            BasaltDesktopCanvas.FillRoundedRect(
                sess,
                int32(pad),
                int32(promptY),
                w - (pad * 2U),
                promptH,
                6U * s,
                s,
                0xFF111827U,
                0xFF38BDF8U
            )
            BasaltDesktopCanvas.DrawTextAa(
                sess,
                int32(pad + (10U * s)),
                int32(promptY + (10U * s)),
                ">",
                0xFF38BDF8U,
                s
            )
            if _inputLen > 0 {
                BasaltDesktopCanvas.DrawTextAa(
                    sess,
                    int32(pad + (24U * s)),
                    int32(promptY + (10U * s)),
                    _inputBuf,
                    0,
                    _inputLen,
                    0xFFF8FAFCU,
                    s
                )
            }
            let caretX = pad + (24U * s) + (uint32(_inputLen) * (6U * s))
            if caretX + (2U * s) < (w - pad) {
                sess.FillRect(caretX, promptY + (8U * s), 2U * s, 12U * s, 0xFF38BDF8U)
            }
        }
        PresentTimed(sess)
    }

    /// Renders and presents the secondary Window Inspector surface.
    private func RenderAndPresentInspector() void {
        let insp BasaltWindow? = _inspectorWin
        if insp == nil {
            return
        }
        _inspector.Render(insp, UiScale)
        PresentTimed(insp)
    }

    /// Presents <paramref name="win"/> to UI.COMP and updates <see cref="LastFrameUs"/>.
    /// @param win Target window to present.
    private func PresentTimed(win BasaltWindow) void {
        let t0 = SipAbi.ReadTsc()
        let _ = win.Present(VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash)
        let dt = SipAbi.ReadTsc() - t0
        if _tscHz >= 1000000UL {
            LastFrameUs = dt / (_tscHz / 1000000UL)
        }
    }

    /// Resets the session scratch log with initial status banner lines.
    private func ResetLog() void {
        _logTotal = 0
        PushLogLiteral("Input routed by UI.COMP over Ring-0 Event Port")
        PushLogLiteral("Click Windows rows to focus or type below (Ctrl+L clears)")
    }

    /// Appends an ASCII string literal to the circular session log.
    /// @param text Short ASCII status line.
    private func PushLogLiteral(text string) void {
        var len int32 = 0
        AppendLiteral(_fmtBuf, ref len, LogLineStride, text)
        PushLogSlice(_fmtBuf, 0, len)
    }

    /// Copies an ASCII byte slice into the next circular session log slot.
    /// @param src Source ASCII byte array.
    /// @param offset Starting index in <paramref name="src"/>.
    /// @param len Byte length to store.
    private func PushLogSlice(src[]uint8, offset int32, len int32) void {
        let slot = _logTotal % MaxLogLines
        let dstOff = slot * LogLineStride
        let count = if len > LogLineStride {
            LogLineStride
        } else {
            len
        }
        var i int32 = 0
        while i < count {
            _logChars[dstOff + i] = src[offset + i]
            i = i + 1
        }
        _logLens[slot] = count
        _logTotal = _logTotal + 1
    }

    /// Restores the saved theme preset from `/apps/basalt.desktop/data/theme.cfg` when scoped storage is granted.
    private func LoadPersistedTheme() void {
        let fs BasaltFs? = _appFs
        if fs == nil {
            return
        }
        var bytesRead int32 = 0
        if fs.ReadAllBytes("/data/theme.cfg", _cfgBuf, out bytesRead) == SipServiceProtocol.RpcOk && bytesRead >= 1 {
            let b = _cfgBuf[0]
            if b >= 48U && b <= 50U {
                ActiveTheme = uint32(b - 48U)
            }
        }
    }

    /// Persists <see cref="ActiveTheme"/> into `/apps/basalt.desktop/data/theme.cfg` when scoped storage is granted.
    private func SavePersistedTheme() void {
        let fs BasaltFs? = _appFs
        if fs == nil {
            return
        }
        _cfgBuf[0] = uint8(48U + (ActiveTheme % 3U))
        _cfgBuf[1] = 10U
        let _ = fs.WriteAllBytes("/data", "theme.cfg", _cfgBuf, 2)
    }

    /// Appends an ASCII string literal into <paramref name="dst"/> without allocating.
    /// @param dst Target ASCII byte buffer.
    /// @param len Current byte length updated in place.
    /// @param cap Maximum capacity of <paramref name="dst"/>.
    /// @param text ASCII literal to append.
    private func AppendLiteral(dst[]uint8, ref len int32, cap int32, text string) void {
        var i int32 = 0
        while i < text.Length && len < cap {
            dst[len] = uint8(text[i])
            len = len + 1
            i = i + 1
        }
    }

    /// Appends an unsigned 64-bit decimal integer into <paramref name="dst"/> without allocating.
    /// @param dst Target ASCII byte buffer.
    /// @param len Current byte length updated in place.
    /// @param cap Maximum capacity of <paramref name="dst"/>.
    /// @param value Unsigned value to format.
    private func AppendU64(dst[]uint8, ref len int32, cap int32, value uint64) void {
        if value == 0UL {
            if len < cap {
                dst[len] = 48U
                len = len + 1
            }
            return
        }
        var dCount int32 = 0
        var cur = value
        while cur > 0UL && dCount < 24 {
            _digitTmp[dCount] = uint8(48UL + (cur % 10UL))
            cur = cur / 10UL
            dCount = dCount + 1
        }
        var k = dCount - 1
        while k >= 0 && len < cap {
            dst[len] = _digitTmp[k]
            len = len + 1
            k = k - 1
        }
    }
}
