package Basalt.Sip.Compositor

import Basalt.Sip.Common

/// Routes Desktop GUI v1 global keyboard shortcuts, Super tap-on-release, Alt+Tab switcher state, Escape cancellation, pointer scroll wheel routing, and double-click detection.
public shared class CompositorInputRouter {
    /// True while the standalone Super modifier key is held down.
    private var _superDown bool = false

    /// True if any key combination occurred while Super was held, suppressing Start on release.
    private var _superComboUsed bool = false

    /// True while the Alt + Tab window switcher session is active.
    private var _altTabActive bool = false

    /// Timestamp of the last primary mouse click for double-click detection.
    private var _lastClickTsc uint64 = 0UL

    /// X coordinate of the last primary mouse click.
    private var _lastClickX uint32 = 0U

    /// Y coordinate of the last primary mouse click.
    private var _lastClickY uint32 = 0U

    /// Hit target kind of the last primary mouse click.
    private var _lastClickHit uint32 = 0U

    /// Target window identifier of the last primary mouse click.
    private var _lastClickWinId uint32 = 0U

    /// Monotonic TSC frequency in Hz used for the 450 ms double-click window.
    private var _tscHz uint64 = 2000000000UL

    /// Resets all keyboard chord and double-click tracking state.
    public func Reset() void {
        _superDown = false
        _superComboUsed = false
        _altTabActive = false
        _lastClickTsc = 0UL
        _lastClickX = 0U
        _lastClickY = 0U
        _lastClickHit = 0U
        _lastClickWinId = 0U
    }

    /// Detects whether a primary click matches the previous click within 450 ms and 6 px.
    /// @param x Pointer X coordinate.
    /// @param y Pointer Y coordinate.
    /// @param hitKind Hit kind identifier (`CompositorInlineChrome.Hit*` or divider tag).
    /// @param winId Target window identifier, or 0 for a divider.
    /// @returns True when this click completes a double-click gesture.
    public func CheckDoubleClick(x uint32, y uint32, hitKind uint32, winId uint32) bool {
        let now = SipAbi.ReadTsc()
        let windowCycles = (_tscHz * 45UL) / 100UL
        let dx = if x >= _lastClickX {
            x - _lastClickX
        } else {
            _lastClickX - x
        }
        let dy = if y >= _lastClickY {
            y - _lastClickY
        } else {
            _lastClickY - y
        }
        let isDouble = _lastClickTsc != 0UL &&
            now >= _lastClickTsc &&
            (now - _lastClickTsc) <= windowCycles &&
            dx <= 6U &&
            dy <= 6U &&
            hitKind == _lastClickHit &&
            winId == _lastClickWinId
        if isDouble {
            _lastClickTsc = 0UL
            return true
        }
        _lastClickTsc = now
        _lastClickX = x
        _lastClickY = y
        _lastClickHit = hitKind
        _lastClickWinId = winId
        return false
    }

    /// Processes Desktop GUI v1 global shortcuts before ordinary application key delivery.
    /// @param keyCode ASCII character or `InputNetworkProtocol.Key*` special key code.
    /// @param mods Keyboard modifier bitmask (`InputNetworkProtocol.Mod*`).
    /// @param unicodeChar Decoded Unicode code point, or 0.
    /// @param isRelease True for key release, false for key press.
    /// @returns True when consumed by the compositor or shell, false to forward to the focused window.
    public func HandleInteractiveKey(keyCode uint32, mods uint32, unicodeChar uint32, isRelease bool) bool {
        let _ = unicodeChar
        let hasShift = (mods & InputNetworkProtocol.ModShift) != 0U
        let hasCtrl = (mods & InputNetworkProtocol.ModCtrl) != 0U
        let hasAlt = (mods & InputNetworkProtocol.ModAlt) != 0U
        let hasSuper = (mods & InputNetworkProtocol.ModSuper) != 0U

        if keyCode == InputNetworkProtocol.KeySuper {
            if !isRelease {
                _superDown = true
                _superComboUsed = false
            } else {
                if _superDown && !_superComboUsed {
                    CompositorWorkspaceManager.EmitShellAction(VulkanCapsuleProtocol.ShellActionToggleStart, 0U, 0U)
                }
                _superDown = false
                _superComboUsed = false
            }
            return true
        }

        if keyCode == InputNetworkProtocol.KeyAlt && isRelease && _altTabActive {
            _altTabActive = false
            CompositorWorkspaceManager.EmitShellAction(VulkanCapsuleProtocol.ShellActionSwitcherCommit, 0U, 0U)
            return true
        }

        if !isRelease && (_superDown || hasSuper) {
            _superComboUsed = true
        }

        if isRelease {
            return false
        }

        if hasSuper && keyCode == 0x1BU {
            _altTabActive = false
            let wasCaptured = CompositorScene.ReleasePointerCapture()
            let curFocusedId = CompositorScene.FocusedWindowId
            let curFocusedSlot = if curFocusedId > 0U && curFocusedId <= uint32(CompositorScene.MaxWindows) {
                int32(curFocusedId - 1U)
            } else {
                -1
            }
            var wasFullscreen = false
            var isStalled = false
            if curFocusedSlot >= 0 {
                if (
                    CompositorScene.GetWindowFlags(curFocusedSlot) &
                    VulkanCapsuleProtocol.WindowFlagBorderlessFullscreen
                ) != 0U {
                    wasFullscreen = true
                    let _ = CompositorLayoutEngine.ApplyWindowAction(
                        curFocusedSlot,
                        VulkanCapsuleProtocol.WindowActionExitFullscreen
                    )
                }
                isStalled = CompositorScene.IsWindowStalled(curFocusedSlot)
                if !isStalled && CompositorScene.GetPendingPingNonce(curFocusedSlot) == 0U {
                    let _ = CompositorScene.PingWindow(curFocusedId, 0U)
                }
            }
            let recFlags = (
                if wasFullscreen {
                    1U
                } else {
                    0U
                }
            ) |
            (
                if wasCaptured {
                    2U
                } else {
                    0U
                }
            ) |
            (
                if isStalled {
                    4U
                } else {
                    0U
                }
            )
            CompositorWorkspaceManager.EmitShellAction(
                VulkanCapsuleProtocol.ShellActionFullscreenRecovery,
                curFocusedId,
                recFlags
            )
            return true
        }

        if _altTabActive {
            if keyCode == 0x1BU {
                _altTabActive = false
                CompositorWorkspaceManager.EmitShellAction(VulkanCapsuleProtocol.ShellActionSwitcherCancel, 0U, 0U)
                return true
            }
            if keyCode >= 0x31U && keyCode <= 0x39U {
                let pin = keyCode - 0x30U
                _altTabActive = false
                CompositorWorkspaceManager.EmitShellAction(VulkanCapsuleProtocol.ShellActionSwitcherPinJump, pin, 0U)
                let targetWinId = CompositorWorkspaceManager.ResolvePin(pin)
                if targetWinId != 0U {
                    CompositorScene.FocusAndJumpToWindow(targetWinId)
                }
                return true
            }
            if keyCode == 0x09U && hasAlt {
                let step = if hasShift {
                    0xFFFFFFFFU
                } else {
                    1U
                }
                CompositorWorkspaceManager.EmitShellAction(VulkanCapsuleProtocol.ShellActionSwitcherStep, step, 0U)
                return true
            }
        }

        if hasAlt && keyCode == 0x09U {
            _altTabActive = true
            let step = if hasShift {
                0xFFFFFFFFU
            } else {
                1U
            }
            CompositorWorkspaceManager.EmitShellAction(VulkanCapsuleProtocol.ShellActionSwitcherOpen, 0U, 0U)
            CompositorWorkspaceManager.EmitShellAction(VulkanCapsuleProtocol.ShellActionSwitcherStep, step, 0U)
            return true
        }

        let focusedId = CompositorScene.FocusedWindowId
        let focusedSlot = if focusedId > 0U && focusedId <= uint32(CompositorScene.MaxWindows) {
            int32(focusedId - 1U)
        } else {
            -1
        }

        if keyCode == 0x1BU {
            if CompositorLayoutEngine.CancelActiveDrag() {
                return true
            }
            let popupSlot = CompositorWorkspaceManager.GetTopPopupSlot()
            if popupSlot >= 0 {
                CompositorScene.RequestCloseWindow(popupSlot)
                return true
            }
            return false
        }

        if hasAlt && keyCode == 0x20U && focusedSlot >= 0 {
            CompositorScene.RequestWindowMenu(focusedSlot)
            return true
        }

        if hasAlt && keyCode == InputNetworkProtocol.KeyF4 && focusedSlot >= 0 {
            CompositorScene.RequestCloseWindow(focusedSlot)
            return true
        }

        if hasSuper && !hasCtrl && !hasAlt && !hasShift && keyCode == 0x09U {
            CompositorWorkspaceManager.EmitShellAction(VulkanCapsuleProtocol.ShellActionWorkspaceOverview, 0U, 0U)
            return true
        }

        if hasSuper && hasCtrl && !hasAlt {
            if keyCode == InputNetworkProtocol.KeyLeft {
                CompositorScene.SwitchWorkspaceDeltaInternal(-1)
                return true
            }
            if keyCode == InputNetworkProtocol.KeyRight {
                CompositorScene.SwitchWorkspaceDeltaInternal(1)
                return true
            }
        }

        if hasSuper && hasShift && !hasCtrl && !hasAlt {
            let ws = CompositorWorkspaceManager.ActiveWorkspace
            if keyCode == InputNetworkProtocol.KeyLeft {
                let _ = CompositorLayoutEngine.AdjustDivider(ws, VulkanCapsuleProtocol.FlushAxisVertical, -5, true)
                return true
            }
            if keyCode == InputNetworkProtocol.KeyRight {
                let _ = CompositorLayoutEngine.AdjustDivider(ws, VulkanCapsuleProtocol.FlushAxisVertical, 5, true)
                return true
            }
            if keyCode == InputNetworkProtocol.KeyUp || keyCode == InputNetworkProtocol.KeyDown {
                let axis = ResolveFocusedHorizontalAxis(focusedSlot)
                let delta = if keyCode == InputNetworkProtocol.KeyUp {
                    -5
                } else {
                    5
                }
                let _ = CompositorLayoutEngine.AdjustDivider(ws, axis, delta, true)
                return true
            }
        }

        if hasSuper && !hasCtrl && !hasAlt && !hasShift && focusedSlot >= 0 {
            if keyCode == InputNetworkProtocol.KeyLeft {
                let _ = CompositorLayoutEngine.ApplyWindowAction(
                    focusedSlot,
                    VulkanCapsuleProtocol.WindowActionSnapLeft
                )
                return true
            }
            if keyCode == InputNetworkProtocol.KeyRight {
                let _ = CompositorLayoutEngine.ApplyWindowAction(
                    focusedSlot,
                    VulkanCapsuleProtocol.WindowActionSnapRight
                )
                return true
            }
            if keyCode == InputNetworkProtocol.KeyUp {
                let _ = CompositorLayoutEngine.ApplyWindowAction(
                    focusedSlot,
                    VulkanCapsuleProtocol.WindowActionMaximize
                )
                return true
            }
            if keyCode == InputNetworkProtocol.KeyDown {
                let curState = CompositorLayoutEngine.GetWindowState(focusedSlot)
                let action = if curState == VulkanCapsuleProtocol.WindowStateFloating {
                    VulkanCapsuleProtocol.WindowActionMinimize
                } else {
                    VulkanCapsuleProtocol.WindowActionRestoreStep
                }
                let _ = CompositorLayoutEngine.ApplyWindowAction(focusedSlot, action)
                if curState == VulkanCapsuleProtocol.WindowStateFloating {
                    CompositorScene.RestoreFallbackFocusAfterHide(focusedSlot)
                }
                return true
            }
        }

        return false
    }

    /// Selects the horizontal Flush divider axis corresponding to the column containing <paramref name="focusedSlot"/>.
    /// @param focusedSlot Zero-based focused window slot, or -1.
    /// @returns `FlushAxisHorizontalLeft` or `FlushAxisHorizontalRight`.
    private func ResolveFocusedHorizontalAxis(focusedSlot int32) uint32 {
        if focusedSlot >= 0 {
            let st = CompositorLayoutEngine.GetWindowState(focusedSlot)
            if st == VulkanCapsuleProtocol.WindowStateSnapTopRight ||
                st == VulkanCapsuleProtocol.WindowStateSnapBottomRight ||
                st == VulkanCapsuleProtocol.WindowStateSnapRight {
                return VulkanCapsuleProtocol.FlushAxisHorizontalRight
            }
        }
        return VulkanCapsuleProtocol.FlushAxisHorizontalLeft
    }
}
