package Basalt.Sip.Shell

import Basalt.Desktop.Sdk
import Basalt.Sdk
import Basalt.Sip.Common

/// Coordinates Desktop Shell v1 Open Edge, Start, Pinned Switcher, Workspace Overview, Window Menu, and Trusted Permission Prompts over <see cref="BasaltDesktopSession"/>.
public shared class DesktopSession {
    /// Active desktop width in pixels reported by `UI.COMP`.
    public var DeskWidth uint32 = 1024U

    /// Active desktop height in pixels reported by `UI.COMP`.
    public var DeskHeight uint32 = 768U

    /// Active integer HiDPI scale factor (1 or 2).
    public var UiScale uint32 = 1U

    /// Active desktop chrome theme preset identifier (`0..2`).
    public var ActiveTheme uint32 = VulkanCapsuleProtocol.CompThemeSlateDark

    /// One-based identifier of the currently focused compositor window observed by Shell.
    public var FocusedWinId uint32 = 0U

    /// Most recent presentation duration in microseconds.
    public var LastFrameUs uint64 = 0UL

    /// Cumulative compositor events processed by this desktop session.
    public var EventCount uint64 = 0UL

    /// Diagnostic startup error code when <see cref="Initialize"/> returns false.
    public var LastInitError uint64 = 0UL

    /// Active `UI.COMP` desktop SDK session.
    private var _desktop BasaltDesktopSession? = nil

    /// Active `SUP.DIR` session used for launching split `.bpkg` apps and listing packages.
    private var _dir ServiceSession? = nil

    /// Calibrated platform TSC frequency in Hertz from Supervisor bootstrap.
    private var _tscHz uint64 = 2000000000UL

    /// Registered `UI.COMP` event wake channel handle bound to <see cref="BasaltServiceHost"/>.
    private var _eventWakeHandle uint64 = 0UL

    /// Cached active workspace identifier.
    private var _activeWs uint32 = 0U

    /// Connects to `UI.COMP`, subscribes to tickless SPSC shell events, initializes Open Edge, and renders initial shell surfaces.
    /// @param host Active <see cref="BasaltServiceHost"/> instance.
    /// @returns True when Shell v1 initialized cleanly.
    public func Initialize(host BasaltServiceHost) bool {
        LastInitError = 0UL
        EventCount = 0UL
        _tscHz = if host.TscHz >= 1000000UL {
            host.TscHz
        } else {
            2000000000UL
        }
        let dir ServiceSession? = host.Directory
        if dir == nil {
            LastInitError = 0xDEAD9001UL
            return false
        }
        _dir = dir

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

        ShellStateStore.Initialize(host.AppFs, dir)
        SessionPlacementStore.Initialize(host.AppFs)
        ActiveTheme = ShellTheme.ActiveTheme
        let _ = desktop.SetTheme(ActiveTheme)
        let _ = desktop.SetBrightness(ShellStateStore.Brightness)
        ShellStateStore.RefreshWindows(desktop, _activeWs)

        if !OpenEdgeView.Initialize(desktop, DeskWidth, DeskHeight, UiScale) {
            LastInitError = 0xDEAD9004UL
            Shutdown(host)
            return false
        }
        SessionPlacementStore.LoadPendingSession()
        if SessionPlacementStore.RestorePkgCount > 0 {
            let _ = SessionRestoreView.Open(desktop, DeskWidth, DeskHeight, UiScale)
        }
        let t0 = SipAbi.ReadTsc()
        OpenEdgeView.Render(desktop)
        StartView.SyncToast(desktop, DeskWidth, DeskHeight, UiScale)
        if _tscHz >= 1000000UL {
            LastFrameUs = (SipAbi.ReadTsc() - t0) / (_tscHz / 1000000UL)
        }
        return true
    }

    /// Returns the Shell v1 state bitmask (`bit0`=Open Edge, `bit1`=Start, `bit2`=Switcher, `bit3`=Workspaces, `bit4`=Trusted Prompt, `bit5`=Revealed over max, `bit6`=Recovery, `bit7`=Session Restore, `bit8`=Open Edge mode).
    /// @returns Active Shell v1 state bitmask.
    public func OpenWindowMask() uint32 {
        var mask uint32 = 256U
        if OpenEdgeView.EdgeWindow != nil {
            mask = mask | 1U
        }
        if StartView.StartWindow != nil {
            mask = mask | 2U
        }
        if SwitcherAndWorkspacesView.SwitcherWindow != nil {
            mask = mask | 4U
        }
        if SwitcherAndWorkspacesView.WorkspaceWindow != nil {
            mask = mask | 8U
        }
        if TrustedPromptView.PromptWindow != nil {
            mask = mask | 16U
        }
        if OpenEdgeView.IsRevealedOverMax {
            mask = mask | 32U
        }
        if RecoveryOverlayView.OverlayWindow != nil {
            mask = mask | 64U
        }
        if SessionRestoreView.RestoreWindow != nil {
            mask = mask | 128U
        }
        return mask
    }

    /// Updates the compositor chrome theme preset (`0..2`), persists preferences, and repaints open Shell overlays.
    /// @param themeId Target theme preset identifier (`0..2`).
    /// @returns RpcOk on success, or a negative RPC error code.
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
        ShellTheme.ActiveTheme = themeId
        ShellStateStore.SavePrefs()
        OpenEdgeView.Render(desktop)
        if StartView.StartWindow != nil {
            StartView.Render()
        }
        return SipServiceProtocol.RpcOk
    }

    /// Toggles a Shell v1 surface (`1`=Start, `2`=Workspace Overview, `3`=Quick Settings).
    /// @param which Surface selector (`1..3`).
    /// @returns RpcOk on success, or a negative RPC error code.
    public func ToggleWindow(which uint32) int32 {
        let desktop BasaltDesktopSession? = _desktop
        if desktop == nil {
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if which == 1U {
            ToggleStart(desktop, StartView.ModePinned)
            return SipServiceProtocol.RpcOk
        }
        if which == 2U {
            if SwitcherAndWorkspacesView.WorkspaceWindow != nil {
                SwitcherAndWorkspacesView.CloseWorkspaces()
            } else {
                StartView.Close()
                let _ = SwitcherAndWorkspacesView.OpenWorkspaces(desktop, DeskWidth, DeskHeight, UiScale)
            }
            return SipServiceProtocol.RpcOk
        }
        if which == 3U {
            ToggleStart(desktop, StartView.ModeQuickSettings)
            return SipServiceProtocol.RpcOk
        }
        return SipServiceProtocol.RpcErrInvalid
    }

    /// Executes the live Desktop GUI v1 and Shell v1 verification suite using `UI.SHELL`'s privileged session.
    /// @param host Active service host providing `SUP.DIR` and calibrated TSC frequency.
    /// @param outPassMask Receives the bitmask of passed check groups (`0x7F` on full pass).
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

    /// Drains all pending events from the `UI.COMP` SPSC event ring without blocking and updates Shell v1 views.
    /// @param host Active service host instance.
    /// @returns True when at least one compositor event was processed.
    public func PumpCompositorEvents(host BasaltServiceHost) bool {
        let _ = host
        let desktop BasaltDesktopSession? = _desktop
        let dir ServiceSession? = _dir
        if desktop == nil || dir == nil {
            return false
        }
        var didWork = false
        var needEdgeRedraw = false
        var ev BasaltWindowEvent = default
        var drained int32 = 0
        while drained < 64 && desktop.PollEvent(out ev) {
            drained = drained + 1
            EventCount = EventCount + 1UL
            didWork = true
            HandleSingleEvent(desktop, dir, ev, ref needEdgeRedraw)
        }
        if ShellStateStore.TickToast(SipAbi.ReadTsc()) {
            StartView.SyncToast(desktop, DeskWidth, DeskHeight, UiScale)
            didWork = true
        }
        if needEdgeRedraw {
            ShellStateStore.RefreshWindows(desktop, _activeWs)
            SessionPlacementStore.OnWindowsRefreshed(desktop, DeskWidth, DeskHeight, UiScale)
            OpenEdgeView.SyncMaximizedVisibility(desktop, ShellStateStore.ActiveWorkspaceHasMaximized)
            let t0 = SipAbi.ReadTsc()
            OpenEdgeView.Render(desktop)
            if _tscHz >= 1000000UL {
                LastFrameUs = (SipAbi.ReadTsc() - t0) / (_tscHz / 1000000UL)
            }
        }
        return didWork
    }

    /// Handles closure of the `UI.COMP` wake endpoint when the compositor stops or restarts.
    /// @param host Active service host instance.
    /// @param handle Closed extra wait handle.
    public func HandleExtraHandleClosed(host BasaltServiceHost, handle uint64) void {
        if handle != 0UL && handle == _eventWakeHandle {
            Shutdown(host)
        }
    }

    /// Tears down all Shell v1 overlays and disconnects from `UI.COMP`.
    /// @param host Active service host instance.
    public func Shutdown(host BasaltServiceHost) void {
        if _eventWakeHandle != 0UL {
            host.RemoveWaitHandle(_eventWakeHandle)
            _eventWakeHandle = 0UL
        }
        let preDesk BasaltDesktopSession? = _desktop
        if preDesk != nil {
            ShellStateStore.RefreshWindows(preDesk, _activeWs)
        }
        SessionPlacementStore.SaveCleanSession()
        RecoveryOverlayView.Close()
        SessionRestoreView.Close()
        TrustedPromptView.Close()
        SwitcherAndWorkspacesView.Shutdown()
        StartView.Close()
        OpenEdgeView.Shutdown()
        let toast BasaltWindow? = StartView.ToastWindow
        if toast != nil {
            toast.Dispose()
            StartView.ToastWindow = nil
        }
        let desktop BasaltDesktopSession? = _desktop
        if desktop != nil {
            desktop.Dispose()
            _desktop = nil
        }
    }

    /// Routes one decoded compositor event to the matching Shell v1 overlay or action handler.
    /// @param desktop Connected `UI.COMP` session.
    /// @param dir Connected `SUP.DIR` session.
    /// @param ev Decoded compositor event record.
    /// @param needEdgeRedraw Set true when Open Edge needs to repaint.
    private func HandleSingleEvent(
        desktop BasaltDesktopSession,
        dir ServiceSession,
        ev BasaltWindowEvent,
        ref needEdgeRedraw bool
    ) void {
        if ev.Kind == VulkanCapsuleProtocol.CompEventFocusChanged {
            if ev.IsFocused {
                FocusedWinId = ev.WindowId
            }
            needEdgeRedraw = true
            return
        }
        if ev.Kind == VulkanCapsuleProtocol.CompEventStateChanged {
            needEdgeRedraw = true
            return
        }
        if ev.Kind == VulkanCapsuleProtocol.CompEventWindowMenuRequested {
            let _ = SwitcherAndWorkspacesView.OpenWindowMenu(desktop, DeskWidth, DeskHeight, UiScale, ev.WindowId)
            return
        }
        if ev.Kind == VulkanCapsuleProtocol.CompEventShellAction {
            HandleShellAction(desktop, ev.Param0, ev.Param1, ev.Param2, ref needEdgeRedraw)
            return
        }
        if ev.Kind == VulkanCapsuleProtocol.CompEventPointerDown {
            let rec BasaltWindow? = RecoveryOverlayView.OverlayWindow
            if rec != nil && ev.WindowId == rec.WindowId {
                let _ = RecoveryOverlayView.HandleClick(desktop, ev.X, ev.Y)
                needEdgeRedraw = true
                return
            }
            let trust BasaltWindow? = TrustedPromptView.PromptWindow
            if trust != nil && ev.WindowId == trust.WindowId {
                let _ = TrustedPromptView.HandleClick(ev.X, ev.Y)
                return
            }
            let res BasaltWindow? = SessionRestoreView.RestoreWindow
            if res != nil && ev.WindowId == res.WindowId {
                let _ = SessionRestoreView.HandleClick(dir, ev.X, ev.Y)
                needEdgeRedraw = true
                return
            }
            let menu BasaltWindow? = SwitcherAndWorkspacesView.MenuWindow
            if menu != nil && ev.WindowId == menu.WindowId {
                let _ = SwitcherAndWorkspacesView.HandleMenuClick(desktop, ev.Y)
                needEdgeRedraw = true
                return
            }
            let pop BasaltWindow? = OpenEdgeView.PopoverWindow
            if pop != nil && ev.WindowId == pop.WindowId {
                let _ = OpenEdgeView.HandlePopoverClick(desktop, ev.Y)
                needEdgeRedraw = true
                return
            }
            let edge BasaltWindow? = OpenEdgeView.EdgeWindow
            if edge != nil && ev.WindowId == edge.WindowId {
                var toggleStart = false
                let _ = OpenEdgeView.HandleClick(desktop, dir, ev.X, ev.Param2, out toggleStart)
                if toggleStart {
                    ToggleStart(desktop, StartView.ModePinned)
                }
                needEdgeRedraw = true
                return
            }
            let start BasaltWindow? = StartView.StartWindow
            if start != nil && ev.WindowId == start.WindowId {
                var openWs = false
                var closeStart = false
                let _ = StartView.HandleClick(desktop, dir, ev.X, ev.Y, out openWs, out closeStart)
                if closeStart {
                    StartView.Close()
                }
                if openWs {
                    let _ = SwitcherAndWorkspacesView.OpenWorkspaces(desktop, DeskWidth, DeskHeight, UiScale)
                }
                needEdgeRedraw = true
                return
            }
            let wsWin BasaltWindow? = SwitcherAndWorkspacesView.WorkspaceWindow
            if wsWin != nil && ev.WindowId == wsWin.WindowId {
                let _ = SwitcherAndWorkspacesView.HandleWorkspaceClick(desktop, ev.X, ev.Y)
                needEdgeRedraw = true
                return
            }
            return
        }
        if ev.Kind == VulkanCapsuleProtocol.CompEventPointerWheel {
            let start BasaltWindow? = StartView.StartWindow
            if start != nil && ev.WindowId == start.WindowId {
                let _ = StartView.HandleWheel(ev.X, int32(ev.Param1))
            }
            return
        }
        if ev.Kind == VulkanCapsuleProtocol.CompEventKeyDown {
            let rec BasaltWindow? = RecoveryOverlayView.OverlayWindow
            if rec != nil {
                let _ = RecoveryOverlayView.HandleKey(desktop, ev.KeyCode)
                needEdgeRedraw = true
                return
            }
            let trust BasaltWindow? = TrustedPromptView.PromptWindow
            if trust != nil {
                let _ = TrustedPromptView.HandleKey(ev.KeyCode)
                return
            }
            let res BasaltWindow? = SessionRestoreView.RestoreWindow
            if res != nil && SessionRestoreView.HandleKey(ev.KeyCode) {
                needEdgeRedraw = true
                return
            }
            let start BasaltWindow? = StartView.StartWindow
            if start != nil {
                var closeStart = false
                if StartView.HandleKey(dir, ev.KeyCode, ev.UnicodeChar, out closeStart) {
                    if closeStart {
                        StartView.Close()
                    }
                    needEdgeRedraw = true
                }
                return
            }
            if ev.KeyCode == 0x1BU {
                OpenEdgeView.ClosePopover()
                SwitcherAndWorkspacesView.CloseMenu()
                SwitcherAndWorkspacesView.CloseWorkspaces()
                SwitcherAndWorkspacesView.CloseSwitcher()
            }
        }
    }

    /// Dispatches privileged compositor `ShellAction*` notifications.
    /// @param desktop Connected `UI.COMP` session.
    /// @param action Action code (`ShellAction*`).
    /// @param param1 Optional action parameter (pin number, step direction, target window ID, or workspace ID).
    /// @param param2 Optional secondary action flags.
    /// @param needEdgeRedraw Set true when Open Edge needs to repaint.
    private func HandleShellAction(
        desktop BasaltDesktopSession,
        action uint32,
        param1 uint32,
        param2 uint32,
        ref needEdgeRedraw bool
    ) void {
        if action == VulkanCapsuleProtocol.ShellActionToggleStart {
            if ShellStateStore.ActiveWorkspaceHasMaximized {
                OpenEdgeView.RevealOverMaximized(desktop)
            }
            ToggleStart(desktop, StartView.ModePinned)
            needEdgeRedraw = true
        } else if action == VulkanCapsuleProtocol.ShellActionRevealOpenEdge {
            OpenEdgeView.RevealOverMaximized(desktop)
            needEdgeRedraw = true
        } else if action == VulkanCapsuleProtocol.ShellActionSwitcherOpen {
            ShellStateStore.RefreshWindows(desktop, _activeWs)
            let _ = SwitcherAndWorkspacesView.OpenSwitcher(desktop, DeskWidth, DeskHeight, UiScale)
        } else if action == VulkanCapsuleProtocol.ShellActionSwitcherStep {
            SwitcherAndWorkspacesView.StepSwitcher(
                if param1 == 0xFFFFFFFFU {
                    -1
                } else {
                    1
                }
            )
        } else if action == VulkanCapsuleProtocol.ShellActionSwitcherCommit {
            SwitcherAndWorkspacesView.CommitSwitcher(desktop)
            needEdgeRedraw = true
        } else if action == VulkanCapsuleProtocol.ShellActionSwitcherCancel {
            SwitcherAndWorkspacesView.CloseSwitcher()
        } else if action == VulkanCapsuleProtocol.ShellActionSwitcherPinJump {
            SwitcherAndWorkspacesView.CloseSwitcher()
            needEdgeRedraw = true
        } else if action == VulkanCapsuleProtocol.ShellActionWorkspaceOverview {
            if SwitcherAndWorkspacesView.WorkspaceWindow != nil {
                SwitcherAndWorkspacesView.CloseWorkspaces()
            } else {
                StartView.Close()
                let _ = SwitcherAndWorkspacesView.OpenWorkspaces(desktop, DeskWidth, DeskHeight, UiScale)
            }
        } else if action == VulkanCapsuleProtocol.ShellActionWorkspaceChanged {
            _activeWs = param1
            needEdgeRedraw = true
        } else if action == VulkanCapsuleProtocol.ShellActionAttentionChanged ||
            action == VulkanCapsuleProtocol.ShellActionWindowListChanged {
            needEdgeRedraw = true
        } else if action == VulkanCapsuleProtocol.ShellActionFullscreenRecovery {
            OpenEdgeView.RevealOverMaximized(desktop)
            let _ = RecoveryOverlayView.Open(desktop, DeskWidth, DeskHeight, UiScale, param1, param2)
            needEdgeRedraw = true
        }
    }

    /// Opens Start at <paramref name="mode"/> or closes it if already open in that mode.
    /// @param desktop Connected `UI.COMP` session.
    /// @param mode Target Start panel mode.
    private func ToggleStart(desktop BasaltDesktopSession, mode uint32) void {
        if StartView.StartWindow != nil && StartView.ActiveMode == mode {
            StartView.Close()
            return
        }
        SwitcherAndWorkspacesView.CloseWorkspaces()
        SwitcherAndWorkspacesView.CloseMenu()
        OpenEdgeView.ClosePopover()
        let dir ServiceSession? = _dir
        if dir != nil {
            ShellStateStore.RefreshInstalledApps(dir)
        }
        if mode == StartView.ModeQuickSettings {
            let dirQs ServiceSession? = _dir
            if dirQs != nil {
                let _ = ShellStateStore.RefreshNetworkStatus(dirQs)
            }
        }
        let _ = StartView.Open(desktop, DeskWidth, DeskHeight, UiScale, mode, OpenEdgeView.BarHeight())
    }
}
