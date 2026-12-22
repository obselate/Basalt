package Basalt.Sip.Compositor

import Basalt.Sip.Common

/// Manages Open Edge usable insets, Flush split dividers, step-by-step placement history, drag transactions with Escape cancel, placement memory, and display-disconnect recovery.
public shared class CompositorLayoutEngine {
    /// Drag transaction mode: idle.
    public const DragNone uint32 = 0U

    /// Drag transaction mode: moving a window.
    public const DragMove uint32 = 1U

    /// Drag transaction mode: resizing a floating window edge or corner.
    public const DragResize uint32 = 2U

    /// Drag transaction mode: moving a shared Flush split divider.
    public const DragDivider uint32 = 3U

    /// Divider hit identifier: no divider.
    public const DividerHitNone uint32 = 0U

    /// Divider hit identifier: shared vertical column divider.
    public const DividerHitVertical uint32 = 1U

    /// Divider hit identifier: left column horizontal divider.
    public const DividerHitHorizLeft uint32 = 2U

    /// Divider hit identifier: right column horizontal divider.
    public const DividerHitHorizRight uint32 = 3U

    /// Divider hit identifier: aligned four-quadrant intersection.
    public const DividerHitIntersection uint32 = 4U

    /// Open Edge reserved left inset in pixels.
    public var InsetLeft uint32 = 0U

    /// Open Edge reserved top inset in pixels.
    public var InsetTop uint32 = 0U

    /// Open Edge reserved right inset in pixels.
    public var InsetRight uint32 = 0U

    /// Open Edge reserved bottom inset in pixels.
    public var InsetBottom uint32 = 0U

    /// True while Open Edge is temporarily revealed over a maximized window.
    public var OpenEdgeRevealed bool = false

    /// Active drag transaction mode (`Drag*`).
    public var DragMode uint32 = 0U

    /// Zero-based window slot currently participating in a move or resize drag, or -1.
    public var DragSlot int32 = -1

    /// Active chrome hit kind (`CompositorInlineChrome.Hit*`) for resize drags.
    public var DragHit uint32 = 0U

    /// Divider axis (`DividerHit*`) currently hovered or dragged, or `DividerHitNone`.
    public var HighlightDivider uint32 = 0U

    /// True when a snap preview overlay should be drawn during a move drag.
    public var PreviewValid bool = false

    /// Snap preview action (`VulkanCapsuleProtocol.WindowAction*`) while dragging.
    public var PreviewAction uint32 = 0U

    /// Snap preview rectangle left X coordinate.
    public var PreviewX uint32 = 0U

    /// Snap preview rectangle top Y coordinate.
    public var PreviewY uint32 = 0U

    /// Snap preview rectangle width.
    public var PreviewW uint32 = 0U

    /// Snap preview rectangle height.
    public var PreviewH uint32 = 0U

    /// True when simulated secondary logical display 1 is currently connected.
    public var Display1Enabled bool = false

    /// Simulated secondary logical display 1 origin X coordinate.
    public var Display1X uint32 = 0U

    /// Simulated secondary logical display 1 origin Y coordinate.
    public var Display1Y uint32 = 0U

    /// Simulated secondary logical display 1 width in pixels.
    public var Display1W uint32 = 0U

    /// Simulated secondary logical display 1 height in pixels.
    public var Display1H uint32 = 0U

    /// Saved secondary logical display 1 origin X across disconnect/reconnect cycles.
    private var _savedDisp1X uint32 = 0U

    /// Saved secondary logical display 1 origin Y across disconnect/reconnect cycles.
    private var _savedDisp1Y uint32 = 0U

    /// Saved secondary logical display 1 width across disconnect/reconnect cycles.
    private var _savedDisp1W uint32 = 0U

    /// Saved secondary logical display 1 height across disconnect/reconnect cycles.
    private var _savedDisp1H uint32 = 0U

    /// Per-workspace vertical Flush divider X positions.
    private var _splitX[]uint32 = [8]uint32{}

    /// Per-workspace left column horizontal Flush divider Y positions.
    private var _splitYLeft[]uint32 = [8]uint32{}

    /// Per-workspace right column horizontal Flush divider Y positions.
    private var _splitYRight[]uint32 = [8]uint32{}

    /// Per-window active `WindowState*` constant.
    private var _winState[]uint32 = [64]uint32{}

    /// Per-window saved floating X coordinate.
    private var _winFloatX[]uint32 = [64]uint32{}

    /// Per-window saved floating Y coordinate.
    private var _winFloatY[]uint32 = [64]uint32{}

    /// Per-window saved floating width.
    private var _winFloatW[]uint32 = [64]uint32{}

    /// Per-window saved floating height.
    private var _winFloatH[]uint32 = [64]uint32{}

    /// Per-window state captured immediately prior to maximizing.
    private var _winPreMaxState[]uint32 = [64]uint32{}

    /// Per-window X coordinate captured immediately prior to maximizing.
    private var _winPreMaxX[]uint32 = [64]uint32{}

    /// Per-window Y coordinate captured immediately prior to maximizing.
    private var _winPreMaxY[]uint32 = [64]uint32{}

    /// Per-window width captured immediately prior to maximizing.
    private var _winPreMaxW[]uint32 = [64]uint32{}

    /// Per-window height captured immediately prior to maximizing.
    private var _winPreMaxH[]uint32 = [64]uint32{}

    /// Per-window state captured immediately prior to borderless fullscreen.
    private var _winPreFsState[]uint32 = [64]uint32{}

    /// Per-window X coordinate captured immediately prior to borderless fullscreen.
    private var _winPreFsX[]uint32 = [64]uint32{}

    /// Per-window Y coordinate captured immediately prior to borderless fullscreen.
    private var _winPreFsY[]uint32 = [64]uint32{}

    /// Per-window width captured immediately prior to borderless fullscreen.
    private var _winPreFsW[]uint32 = [64]uint32{}

    /// Per-window height captured immediately prior to borderless fullscreen.
    private var _winPreFsH[]uint32 = [64]uint32{}

    /// Per-window state captured immediately prior to minimizing.
    private var _winPreMinState[]uint32 = [64]uint32{}

    /// Per-window displaced flag set when a secondary display disconnects.
    private var _winDisplaced[]uint32 = [64]uint32{}

    /// Per-window original X coordinate saved during display-disconnect recovery.
    private var _winSavedDispX[]uint32 = [64]uint32{}

    /// Per-window original Y coordinate saved during display-disconnect recovery.
    private var _winSavedDispY[]uint32 = [64]uint32{}

    /// Per-window original width saved during display-disconnect recovery.
    private var _winSavedDispW[]uint32 = [64]uint32{}

    /// Per-window original height saved during display-disconnect recovery.
    private var _winSavedDispH[]uint32 = [64]uint32{}

    /// Pointer-to-window X offset at start of drag.
    private var _dragOffX int32 = 0

    /// Pointer-to-window Y offset at start of drag.
    private var _dragOffY int32 = 0

    /// Pointer X coordinate captured at start of resize or divider drag.
    private var _dragStartPx int32 = 0

    /// Pointer Y coordinate captured at start of resize or divider drag.
    private var _dragStartPy int32 = 0

    /// Drag transaction snapshot window X coordinate.
    private var _snapX uint32 = 0U

    /// Drag transaction snapshot window Y coordinate.
    private var _snapY uint32 = 0U

    /// Drag transaction snapshot window width.
    private var _snapW uint32 = 0U

    /// Drag transaction snapshot window height.
    private var _snapH uint32 = 0U

    /// Drag transaction snapshot window state.
    private var _snapState uint32 = 0U

    /// Drag transaction snapshot workspace identifier.
    private var _dragWs uint32 = 0U

    /// Drag transaction snapshot vertical divider X position.
    private var _snapSplitX uint32 = 0U

    /// Drag transaction snapshot left horizontal divider Y position.
    private var _snapSplitYLeft uint32 = 0U

    /// Drag transaction snapshot right horizontal divider Y position.
    private var _snapSplitYRight uint32 = 0U

    /// True once a snapped window has been pulled off its snap slot during the current move drag.
    private var _dragPulledUnsnap bool = false

    /// Placement memory entry valid flags.
    private var _memValid[]uint32 = [32]uint32{}

    /// Placement memory lookup keys (appGroupTag or title0).
    private var _memKey[]uint64 = [32]uint64{}

    /// Placement memory saved floating X coordinates.
    private var _memX[]uint32 = [32]uint32{}

    /// Placement memory saved floating Y coordinates.
    private var _memY[]uint32 = [32]uint32{}

    /// Placement memory saved floating widths.
    private var _memW[]uint32 = [32]uint32{}

    /// Placement memory saved floating heights.
    private var _memH[]uint32 = [32]uint32{}

    /// Placement memory saved maximized flags.
    private var _memMax[]uint32 = [32]uint32{}

    /// Next eviction index for placement memory ring.
    private var _memNextIdx int32 = 0

    /// Resets insets, dividers, drag state, placement memory, display topology, and all per-window layout records.
    public func Reset() void {
        InsetLeft = 0U
        InsetTop = 0U
        InsetRight = 0U
        InsetBottom = 0U
        OpenEdgeRevealed = false
        DragMode = DragNone
        DragSlot = -1
        DragHit = 0U
        HighlightDivider = DividerHitNone
        PreviewValid = false
        PreviewAction = 0U
        PreviewX = 0U
        PreviewY = 0U
        PreviewW = 0U
        PreviewH = 0U
        Display1Enabled = false
        Display1X = 0U
        Display1Y = 0U
        Display1W = 0U
        Display1H = 0U
        _savedDisp1X = 0U
        _savedDisp1Y = 0U
        _savedDisp1W = 0U
        _savedDisp1H = 0U
        _memNextIdx = 0
        var w int32 = 0
        while w < CompositorWorkspaceManager.MaxWorkspaces {
            _splitX[w] = 0U
            _splitYLeft[w] = 0U
            _splitYRight[w] = 0U
            w = w + 1
        }
        var m int32 = 0
        while m < 32 {
            _memValid[m] = 0U
            _memKey[m] = 0UL
            m = m + 1
        }
        var s int32 = 0
        while s < CompositorScene.MaxWindows {
            ResetWindow(s)
            s = s + 1
        }
    }

    /// Initializes layout state for a newly created window slot.
    /// @param slot Zero-based window slot index.
    /// @param x Initial client X coordinate.
    /// @param y Initial client Y coordinate.
    /// @param w Initial client width.
    /// @param h Initial client height.
    public func InitWindow(slot int32, x uint32, y uint32, w uint32, h uint32) void {
        _winState[slot] = VulkanCapsuleProtocol.WindowStateFloating
        _winFloatX[slot] = x
        _winFloatY[slot] = y
        _winFloatW[slot] = w
        _winFloatH[slot] = h
        _winPreMaxState[slot] = VulkanCapsuleProtocol.WindowStateFloating
        _winPreMaxX[slot] = x
        _winPreMaxY[slot] = y
        _winPreMaxW[slot] = w
        _winPreMaxH[slot] = h
        _winPreFsState[slot] = VulkanCapsuleProtocol.WindowStateFloating
        _winPreFsX[slot] = x
        _winPreFsY[slot] = y
        _winPreFsW[slot] = w
        _winPreFsH[slot] = h
        _winPreMinState[slot] = VulkanCapsuleProtocol.WindowStateFloating
        _winDisplaced[slot] = 0U
        _winSavedDispX[slot] = 0U
        _winSavedDispY[slot] = 0U
        _winSavedDispW[slot] = 0U
        _winSavedDispH[slot] = 0U
    }

    /// Clears layout state and cancels any drag referencing window <paramref name="slot"/>.
    /// @param slot Zero-based window slot index.
    public func ResetWindow(slot int32) void {
        if DragSlot == slot {
            DragMode = DragNone
            DragSlot = -1
            PreviewValid = false
        }
        _winState[slot] = VulkanCapsuleProtocol.WindowStateFloating
        _winDisplaced[slot] = 0U
        _winFloatX[slot] = 0U
        _winFloatY[slot] = 0U
        _winFloatW[slot] = 0U
        _winFloatH[slot] = 0U
    }

    /// Returns the active `WindowState*` constant for window <paramref name="slot"/>.
    /// @param slot Zero-based window slot index.
    /// @returns Decoded `WindowState*` value.
    public func GetWindowState(slot int32) uint32 -> _winState[slot]

    /// Returns true when window <paramref name="slot"/> is currently displaced from a disconnected secondary display.
    /// @param slot Zero-based window slot index.
    /// @returns True when displaced.
    public func IsWindowDisplaced(slot int32) bool -> _winDisplaced[slot] != 0U

    /// Clears the displaced flag after explicit user placement on the primary display.
    /// @param slot Zero-based window slot index.
    public func ClearDisplaced(slot int32) void {
        _winDisplaced[slot] = 0U
    }

    /// Updates saved floating bounds for window <paramref name="slot"/> when manually moved or resized while floating.
    /// @param slot Zero-based window slot index.
    /// @param x Floating client X coordinate.
    /// @param y Floating client Y coordinate.
    /// @param w Floating client width.
    /// @param h Floating client height.
    public func UpdateFloatingBounds(slot int32, x uint32, y uint32, w uint32, h uint32) void {
        if _winState[slot] == VulkanCapsuleProtocol.WindowStateFloating {
            _winFloatX[slot] = x
            _winFloatY[slot] = y
            _winFloatW[slot] = w
            _winFloatH[slot] = h
        }
    }

    /// Updates Open Edge reserved display insets.
    /// @param left Left inset in pixels.
    /// @param top Top inset in pixels.
    /// @param right Right inset in pixels.
    /// @param bottom Bottom inset in pixels.
    public func SetShellInsets(left uint32, top uint32, right uint32, bottom uint32) void {
        InsetLeft = left
        InsetTop = top
        InsetRight = right
        InsetBottom = bottom
    }

    /// Computes the usable rectangle inside display 0 after subtracting Open Edge reserved insets.
    /// @param outX Receives usable left X coordinate.
    /// @param outY Receives usable top Y coordinate.
    /// @param outW Receives usable width.
    /// @param outH Receives usable height.
    public func GetUsableRect(out outX uint32, out outY uint32, out outW uint32, out outH uint32) void {
        let deskW = CompositorScene.ActiveWidth
        let deskH = CompositorScene.ActiveHeight
        let lx = if InsetLeft < (deskW / 3U) {
            InsetLeft
        } else {
            0U
        }
        let ty = if InsetTop < (deskH / 3U) {
            InsetTop
        } else {
            0U
        }
        let rx = if InsetRight < (deskW / 3U) {
            InsetRight
        } else {
            0U
        }
        let by = if InsetBottom < (deskH / 3U) {
            InsetBottom
        } else {
            0U
        }
        outX = lx
        outY = ty
        outW = if deskW > (lx + rx + 120U) {
            deskW - lx - rx
        } else {
            deskW
        }
        outH = if deskH > (ty + by + 80U) {
            deskH - ty - by
        } else {
            deskH
        }
    }

    /// Clamps a target window origin within the active virtual desktop (display 0 plus optional connected display 1).
    /// @param reqX Requested client X coordinate.
    /// @param reqY Requested client Y coordinate.
    /// @param winW Window width.
    /// @param outX Receives clamped X coordinate.
    /// @param outY Receives clamped Y coordinate.
    public func ClampWindowPosition(reqX uint32, reqY uint32, winW uint32, out outX uint32, out outY uint32) void {
        let _ = winW
        if Display1Enabled {
            let maxVirtX = MaxU32(CompositorScene.ActiveWidth, Display1X + Display1W)
            let maxVirtY = MaxU32(CompositorScene.ActiveHeight, Display1Y + Display1H)
            outX = if (uint64(reqX) + 64UL) > uint64(maxVirtX) && maxVirtX > 64U {
                maxVirtX - 64U
            } else {
                reqX
            }
            outY = if (uint64(reqY) + 32UL) > uint64(maxVirtY) && maxVirtY > 32U {
                maxVirtY - 32U
            } else {
                reqY
            }
            return
        }
        outX = if (uint64(reqX) + 64UL) > uint64(CompositorScene.ActiveWidth) && CompositorScene.ActiveWidth > 64U {
            CompositorScene.ActiveWidth - 64U
        } else {
            reqX
        }
        outY = if (uint64(reqY) + 32UL) > uint64(CompositorScene.ActiveHeight) && CompositorScene.ActiveHeight > 32U {
            CompositorScene.ActiveHeight - 32U
        } else {
            reqY
        }
    }

    /// Returns true when any active non-overlay window on the active workspace is maximized or fullscreen.
    /// @param activeWs Zero-based active workspace index.
    /// @returns True when Open Edge should auto-hide unless revealed.
    public func HasMaximizedOrFullscreenOnWorkspace(activeWs uint32) bool {
        var s int32 = 0
        while s < CompositorScene.MaxWindows {
            if CompositorScene.IsWindowActive(s) && CompositorWorkspaceManager.GetWindowWorkspace(s) == activeWs {
                let st = _winState[s]
                if st == VulkanCapsuleProtocol.WindowStateMaximized ||
                    st == VulkanCapsuleProtocol.WindowStateFullscreen {
                    return true
                }
            }
            s = s + 1
        }
        return false
    }

    /// Returns true when a borderless fullscreen window occupies the active workspace.
    /// @param activeWs Zero-based active workspace index.
    /// @returns True when Open Edge must remain strictly hidden.
    public func HasFullscreenOnWorkspace(activeWs uint32) bool {
        var s int32 = 0
        while s < CompositorScene.MaxWindows {
            if CompositorScene.IsWindowActive(s) && CompositorWorkspaceManager.GetWindowWorkspace(s) == activeWs &&
                _winState[s] == VulkanCapsuleProtocol.WindowStateFullscreen {
                return true
            }
            s = s + 1
        }
        return false
    }

    /// Applies a Desktop GUI v1 window state transition action without rearranging unrelated windows.
    /// @param slot Zero-based target window slot.
    /// @param action Action constant (`VulkanCapsuleProtocol.WindowAction*`).
    /// @returns RpcOk on success, or RpcErrInvalid for unknown actions.
    public func ApplyWindowAction(slot int32, action uint32) int32 {
        if action == VulkanCapsuleProtocol.WindowActionToggleAlwaysOnTop {
            let flags = CompositorScene.GetWindowFlags(slot)
            let enable = (flags & VulkanCapsuleProtocol.WindowFlagAlwaysOnTop) == 0U
            CompositorScene.SetWindowFlagBitInternal(slot, VulkanCapsuleProtocol.WindowFlagAlwaysOnTop, enable)
            CompositorScene.RebuildZOrderPublic()
            CompositorScene.MarkWindowDirtyPublic(slot)
            CompositorWorkspaceManager.EmitShellAction(
                VulkanCapsuleProtocol.ShellActionWindowListChanged,
                CompositorScene.GetWindowId(slot),
                0U
            )
            return SipServiceProtocol.RpcOk
        }

        let curState = _winState[slot]
        let wx = CompositorScene.GetWindowX(slot)
        let wy = CompositorScene.GetWindowY(slot)
        let ww = CompositorScene.GetWindowW(slot)
        let wh = CompositorScene.GetWindowH(slot)
        let ws = CompositorWorkspaceManager.GetWindowWorkspace(slot)

        if action == VulkanCapsuleProtocol.WindowActionMinimize {
            if curState == VulkanCapsuleProtocol.WindowStateMinimized {
                return SipServiceProtocol.RpcOk
            }
            _winPreMinState[slot] = curState
            _winState[slot] = VulkanCapsuleProtocol.WindowStateMinimized
            CompositorScene.MarkWindowDirtyPublic(slot)
            CompositorScene.NotifyStateChanged(slot, VulkanCapsuleProtocol.WindowStateMinimized)
            return SipServiceProtocol.RpcOk
        }

        if action == VulkanCapsuleProtocol.WindowActionMaximize {
            if curState == VulkanCapsuleProtocol.WindowStateMaximized {
                return SipServiceProtocol.RpcOk
            }
            if curState == VulkanCapsuleProtocol.WindowStateFloating {
                _winFloatX[slot] = wx
                _winFloatY[slot] = wy
                _winFloatW[slot] = ww
                _winFloatH[slot] = wh
            }
            _winPreMaxState[slot] = curState
            _winPreMaxX[slot] = wx
            _winPreMaxY[slot] = wy
            _winPreMaxW[slot] = ww
            _winPreMaxH[slot] = wh
            _winState[slot] = VulkanCapsuleProtocol.WindowStateMaximized
            ClearDisplaced(slot)
            ComputeMaximizedRect(out var mx, out var my, out var mw, out var mh)
            CompositorScene.SetWindowGeometryInternal(slot, mx, my, mw, mh, true)
            CompositorScene.NotifyStateChanged(slot, VulkanCapsuleProtocol.WindowStateMaximized)
            return SipServiceProtocol.RpcOk
        }

        if action == VulkanCapsuleProtocol.WindowActionFullscreen {
            if curState == VulkanCapsuleProtocol.WindowStateFullscreen {
                return SipServiceProtocol.RpcOk
            }
            _winPreFsState[slot] = curState
            _winPreFsX[slot] = wx
            _winPreFsY[slot] = wy
            _winPreFsW[slot] = ww
            _winPreFsH[slot] = wh
            _winState[slot] = VulkanCapsuleProtocol.WindowStateFullscreen
            CompositorScene.SetWindowFlagBitInternal(slot, VulkanCapsuleProtocol.WindowFlagBorderlessFullscreen, true)
            CompositorScene.SetWindowGeometryInternal(
                slot,
                0U,
                0U,
                CompositorScene.ActiveWidth,
                CompositorScene.ActiveHeight,
                true
            )
            CompositorScene.NotifyStateChanged(slot, VulkanCapsuleProtocol.WindowStateFullscreen)
            return SipServiceProtocol.RpcOk
        }

        if action == VulkanCapsuleProtocol.WindowActionExitFullscreen {
            if curState != VulkanCapsuleProtocol.WindowStateFullscreen {
                return SipServiceProtocol.RpcOk
            }
            CompositorScene.SetWindowFlagBitInternal(slot, VulkanCapsuleProtocol.WindowFlagBorderlessFullscreen, false)
            _winState[slot] = _winPreFsState[slot]
            CompositorScene.SetWindowGeometryInternal(
                slot,
                _winPreFsX[slot],
                _winPreFsY[slot],
                _winPreFsW[slot],
                _winPreFsH[slot],
                true
            )
            CompositorScene.NotifyStateChanged(slot, _winState[slot])
            return SipServiceProtocol.RpcOk
        }

        if action >= VulkanCapsuleProtocol.WindowActionSnapLeft &&
            action <= VulkanCapsuleProtocol
            .WindowActionSnapBottomRight {
            let targetState = action
            if curState == VulkanCapsuleProtocol.WindowStateFloating {
                _winFloatX[slot] = wx
                _winFloatY[slot] = wy
                _winFloatW[slot] = ww
                _winFloatH[slot] = wh
            }
            _winState[slot] = targetState
            ClearDisplaced(slot)
            EnsureSplitDefaults(ws)
            ComputeSnapRect(ws, targetState, out var sx, out var sy, out var sw, out var sh)
            CompositorScene.SetWindowGeometryInternal(slot, sx, sy, sw, sh, true)
            CompositorScene.NotifyStateChanged(slot, targetState)
            return SipServiceProtocol.RpcOk
        }

        if action == VulkanCapsuleProtocol.WindowActionRestoreStep {
            if curState == VulkanCapsuleProtocol.WindowStateFullscreen {
                return ApplyWindowAction(slot, VulkanCapsuleProtocol.WindowActionExitFullscreen)
            }
            if curState == VulkanCapsuleProtocol.WindowStateMinimized {
                _winState[slot] = _winPreMinState[slot]
                CompositorScene.MarkWindowDirtyPublic(slot)
                CompositorScene.NotifyStateChanged(slot, _winState[slot])
                return SipServiceProtocol.RpcOk
            }
            if curState == VulkanCapsuleProtocol.WindowStateMaximized {
                let prev = _winPreMaxState[slot]
                _winState[slot] = prev
                if prev >= VulkanCapsuleProtocol.WindowStateSnapLeft &&
                    prev <= VulkanCapsuleProtocol
                    .WindowStateSnapBottomRight {
                    EnsureSplitDefaults(ws)
                    ComputeSnapRect(ws, prev, out var rx, out var ry, out var rw, out var rh)
                    CompositorScene.SetWindowGeometryInternal(slot, rx, ry, rw, rh, true)
                } else {
                    CompositorScene.SetWindowGeometryInternal(
                        slot,
                        _winPreMaxX[slot],
                        _winPreMaxY[slot],
                        _winPreMaxW[slot],
                        _winPreMaxH[slot],
                        true
                    )
                }
                CompositorScene.NotifyStateChanged(slot, _winState[slot])
                return SipServiceProtocol.RpcOk
            }
            if curState >= VulkanCapsuleProtocol.WindowStateSnapLeft &&
                curState <= VulkanCapsuleProtocol
                .WindowStateSnapBottomRight {
                _winState[slot] = VulkanCapsuleProtocol.WindowStateFloating
                CompositorScene.SetWindowGeometryInternal(
                    slot,
                    _winFloatX[slot],
                    _winFloatY[slot],
                    _winFloatW[slot],
                    _winFloatH[slot],
                    true
                )
                CompositorScene.NotifyStateChanged(slot, VulkanCapsuleProtocol.WindowStateFloating)
                return SipServiceProtocol.RpcOk
            }
            return SipServiceProtocol.RpcOk
        }

        return SipServiceProtocol.RpcErrInvalid
    }

    /// Adjusts or centers a Flush split divider on <paramref name="ws"/> and reflows only snapped windows in that workspace.
    /// @param ws Zero-based workspace identifier.
    /// @param axis Flush axis constant (`VulkanCapsuleProtocol.FlushAxis*`).
    /// @param value Absolute pixel coordinate or signed percentage step when <paramref name="isPercentStep"/> is true.
    /// @param isPercentStep True to apply a signed percentage step of usable axis span.
    /// @returns RpcOk on success, or RpcErrInvalid when axis is unknown.
    public func AdjustDivider(ws uint32, axis uint32, value int32, isPercentStep bool) int32 {
        if ws >= uint32(CompositorWorkspaceManager.MaxWorkspaces) {
            return SipServiceProtocol.RpcErrInvalid
        }
        EnsureSplitDefaults(ws)
        GetUsableRect(out var ux, out var uy, out var uw, out var uh)
        let idx = int32(ws)
        let scale = CompositorScene.UiScale
        let minW = 120U * scale
        let minH = 80U * scale
        let alignThresh = 8U * scale

        if axis == VulkanCapsuleProtocol.FlushAxisCenterVertical {
            _splitX[idx] = ux + (uw / 2U)
        } else if axis == VulkanCapsuleProtocol.FlushAxisCenterHorizontal {
            let midY = uy + (uh / 2U)
            _splitYLeft[idx] = midY
            _splitYRight[idx] = midY
        } else if axis == VulkanCapsuleProtocol.FlushAxisCenterAll {
            _splitX[idx] = ux + (uw / 2U)
            let midY = uy + (uh / 2U)
            _splitYLeft[idx] = midY
            _splitYRight[idx] = midY
        } else if axis == VulkanCapsuleProtocol.FlushAxisVertical {
            let curX = int32(_splitX[idx])
            let targetX = if isPercentStep {
                curX + ((int32(uw) * value) / 100)
            } else {
                value
            }
            _splitX[idx] = ClampU32(targetX, ux + minW, ux + uw - minW)
            HighlightDivider = DividerHitVertical
        } else if axis == VulkanCapsuleProtocol.FlushAxisHorizontalLeft {
            let curY = int32(_splitYLeft[idx])
            let targetY = if isPercentStep {
                curY + ((int32(uh) * value) / 100)
            } else {
                value
            }
            let clamped = ClampU32(targetY, uy + minH, uy + uh - minH)
            _splitYLeft[idx] = if AbsDiffU32(clamped, _splitYRight[idx]) <= alignThresh {
                _splitYRight[idx]
            } else {
                clamped
            }
            HighlightDivider = DividerHitHorizLeft
        } else if axis == VulkanCapsuleProtocol.FlushAxisHorizontalRight {
            let curY = int32(_splitYRight[idx])
            let targetY = if isPercentStep {
                curY + ((int32(uh) * value) / 100)
            } else {
                value
            }
            let clamped = ClampU32(targetY, uy + minH, uy + uh - minH)
            _splitYRight[idx] = if AbsDiffU32(clamped, _splitYLeft[idx]) <= alignThresh {
                _splitYLeft[idx]
            } else {
                clamped
            }
            HighlightDivider = DividerHitHorizRight
        } else {
            return SipServiceProtocol.RpcErrInvalid
        }

        ReflowSnappedWindows(ws)
        return SipServiceProtocol.RpcOk
    }

    /// Hit-tests shared Flush split dividers on <paramref name="ws"/> using a wider invisible grab band.
    /// @param ws Zero-based workspace index.
    /// @param px Desktop pointer X coordinate.
    /// @param py Desktop pointer Y coordinate.
    /// @returns One of the `DividerHit*` constants.
    public func HitTestFlushDivider(ws uint32, px uint32, py uint32) uint32 {
        if ws >= uint32(CompositorWorkspaceManager.MaxWorkspaces) {
            return DividerHitNone
        }
        var hasLeft = false
        var hasRight = false
        var hasLeftStack = false
        var hasRightStack = false
        var s int32 = 0
        while s < CompositorScene.MaxWindows {
            if CompositorScene.IsWindowActive(s) && CompositorWorkspaceManager.GetWindowWorkspace(s) == ws {
                let st = _winState[s]
                if st == VulkanCapsuleProtocol.WindowStateSnapLeft {
                    hasLeft = true
                } else if st == VulkanCapsuleProtocol.WindowStateSnapRight {
                    hasRight = true
                } else if st == VulkanCapsuleProtocol.WindowStateSnapTopLeft ||
                    st == VulkanCapsuleProtocol.WindowStateSnapBottomLeft {
                    hasLeft = true
                    hasLeftStack = true
                } else if st == VulkanCapsuleProtocol.WindowStateSnapTopRight ||
                    st == VulkanCapsuleProtocol.WindowStateSnapBottomRight {
                    hasRight = true
                    hasRightStack = true
                }
            }
            s = s + 1
        }
        if !hasLeft && !hasRight {
            return DividerHitNone
        }
        EnsureSplitDefaults(ws)
        let idx = int32(ws)
        let sx = _splitX[idx]
        let syl = _splitYLeft[idx]
        let syr = _splitYRight[idx]
        let grab = 5U * CompositorScene.UiScale
        let nearV = hasLeft && hasRight && AbsDiffU32(px, sx) <= grab
        let nearHL = hasLeftStack && px <= (sx + grab) && AbsDiffU32(py, syl) <= grab
        let nearHR = hasRightStack &&
            px >= (
            if sx > grab {
                sx - grab
            } else {
                0U
            }
        ) &&
            AbsDiffU32(py, syr) <= grab
        if nearV && nearHL && nearHR && AbsDiffU32(syl, syr) <= (8U * CompositorScene.UiScale) {
            return DividerHitIntersection
        }
        if nearV {
            return DividerHitVertical
        }
        if nearHL {
            return DividerHitHorizLeft
        }
        if nearHR {
            return DividerHitHorizRight
        }
        return DividerHitNone
    }

    /// Starts an interactive window move drag with Escape rollback snapshot.
    /// @param slot Zero-based window slot index.
    /// @param px Pointer X coordinate at drag start.
    /// @param py Pointer Y coordinate at drag start.
    public func BeginMoveDrag(slot int32, px uint32, py uint32) void {
        DragMode = DragMove
        DragSlot = slot
        DragHit = CompositorInlineChrome.HitDragTitle
        _dragOffX = int32(px) - int32(CompositorScene.GetWindowX(slot))
        _dragOffY = int32(py) - int32(CompositorScene.GetWindowY(slot))
        _dragStartPx = int32(px)
        _dragStartPy = int32(py)
        _snapX = CompositorScene.GetWindowX(slot)
        _snapY = CompositorScene.GetWindowY(slot)
        _snapW = CompositorScene.GetWindowW(slot)
        _snapH = CompositorScene.GetWindowH(slot)
        _snapState = _winState[slot]
        _dragPulledUnsnap = false
        PreviewValid = false
    }

    /// Starts an interactive window edge or corner resize drag with Escape rollback snapshot.
    /// @param slot Zero-based window slot index.
    /// @param hitKind Resize hit constant (`CompositorInlineChrome.HitResize*`).
    /// @param px Pointer X coordinate at drag start.
    /// @param py Pointer Y coordinate at drag start.
    public func BeginResizeDrag(slot int32, hitKind uint32, px uint32, py uint32) void {
        DragMode = DragResize
        DragSlot = slot
        DragHit = hitKind
        _dragStartPx = int32(px)
        _dragStartPy = int32(py)
        _snapX = CompositorScene.GetWindowX(slot)
        _snapY = CompositorScene.GetWindowY(slot)
        _snapW = CompositorScene.GetWindowW(slot)
        _snapH = CompositorScene.GetWindowH(slot)
        _snapState = _winState[slot]
        PreviewValid = false
    }

    /// Starts an interactive Flush split divider drag with Escape rollback snapshot.
    /// @param ws Zero-based workspace index.
    /// @param divHit Divider hit constant (`DividerHit*`).
    /// @param px Pointer X coordinate at drag start.
    /// @param py Pointer Y coordinate at drag start.
    public func BeginDividerDrag(ws uint32, divHit uint32, px uint32, py uint32) void {
        EnsureSplitDefaults(ws)
        let idx = int32(ws)
        DragMode = DragDivider
        DragSlot = -1
        DragHit = divHit
        HighlightDivider = divHit
        _dragWs = ws
        _dragStartPx = int32(px)
        _dragStartPy = int32(py)
        _snapSplitX = _splitX[idx]
        _snapSplitYLeft = _splitYLeft[idx]
        _snapSplitYRight = _splitYRight[idx]
        PreviewValid = false
    }

    /// Updates the active drag transaction for pointer movement to (<paramref name="px"/>, <paramref name="py"/>).
    /// @param px Current desktop pointer X coordinate.
    /// @param py Current desktop pointer Y coordinate.
    public func UpdateActiveDrag(px uint32, py uint32) void {
        if DragMode == DragMove && DragSlot >= 0 && CompositorScene.IsWindowActive(DragSlot) {
            if _snapState >= VulkanCapsuleProtocol.WindowStateSnapLeft &&
                _snapState <= VulkanCapsuleProtocol.WindowStateSnapBottomRight &&
                !_dragPulledUnsnap {
                let dx = AbsDiffU32(px, uint32(_dragStartPx))
                let dy = AbsDiffU32(py, uint32(_dragStartPy))
                if dx >= 6U || dy >= 6U {
                    _dragPulledUnsnap = true
                    _winState[DragSlot] = VulkanCapsuleProtocol.WindowStateFloating
                    let fw = if _winFloatW[DragSlot] >= 64U {
                        _winFloatW[DragSlot]
                    } else {
                        _snapW
                    }
                    let fh = if _winFloatH[DragSlot] >= 48U {
                        _winFloatH[DragSlot]
                    } else {
                        _snapH
                    }
                    _dragOffX = int32(fw / 2U)
                    _dragOffY = 0
                    let rawX = int32(px) - _dragOffX
                    let tx = if rawX < 0 {
                        0U
                    } else {
                        uint32(rawX)
                    }
                    CompositorScene.SetWindowGeometryInternal(DragSlot, tx, py, fw, fh, true)
                }
            } else {
                let rawX = int32(px) - _dragOffX
                let rawY = int32(py) - _dragOffY
                let tx = if rawX < 0 {
                    0U
                } else {
                    uint32(rawX)
                }
                let ty = if rawY < 0 {
                    0U
                } else {
                    uint32(rawY)
                }
                let _ = CompositorScene.MoveWindow(-1, CompositorScene.GetWindowId(DragSlot), tx, ty)
            }
            UpdateSnapPreview(px, py)
            return
        }

        if DragMode == DragResize && DragSlot >= 0 && CompositorScene.IsWindowActive(DragSlot) {
            let dx = int32(px) - _dragStartPx
            let dy = int32(py) - _dragStartPy
            let minW = 120U * CompositorScene.UiScale
            let minH = 80U * CompositorScene.UiScale
            var nx = int32(_snapX)
            var ny = int32(_snapY)
            var nw = int32(_snapW)
            var nh = int32(_snapH)
            if DragHit == CompositorInlineChrome.HitResizeL ||
                DragHit == CompositorInlineChrome.HitResizeTL ||
                DragHit == CompositorInlineChrome
                .HitResizeBL {
                nx = int32(_snapX) + dx
                nw = int32(_snapW) - dx
                if nw < int32(minW) {
                    nx = int32(_snapX + _snapW - minW)
                    nw = int32(minW)
                }
            }
            if DragHit == CompositorInlineChrome.HitResizeR ||
                DragHit == CompositorInlineChrome.HitResizeTR ||
                DragHit == CompositorInlineChrome.HitResizeBR {
                nw = int32(_snapW) + dx
                if nw < int32(minW) {
                    nw = int32(minW)
                }
            }
            if DragHit == CompositorInlineChrome.HitResizeT ||
                DragHit == CompositorInlineChrome.HitResizeTL ||
                DragHit == CompositorInlineChrome
                .HitResizeTR {
                ny = int32(_snapY) + dy
                nh = int32(_snapH) - dy
                if nh < int32(minH) {
                    ny = int32(_snapY + _snapH - minH)
                    nh = int32(minH)
                }
            }
            if DragHit == CompositorInlineChrome.HitResizeB ||
                DragHit == CompositorInlineChrome.HitResizeBL ||
                DragHit == CompositorInlineChrome.HitResizeBR {
                nh = int32(_snapH) + dy
                if nh < int32(minH) {
                    nh = int32(minH)
                }
            }
            if nx < 0 {
                nx = 0
            }
            if ny < 0 {
                ny = 0
            }
            ClearDisplaced(DragSlot)
            CompositorScene.SetWindowGeometryInternal(DragSlot, uint32(nx), uint32(ny), uint32(nw), uint32(nh), true)
            _winFloatX[DragSlot] = uint32(nx)
            _winFloatY[DragSlot] = uint32(ny)
            _winFloatW[DragSlot] = uint32(nw)
            _winFloatH[DragSlot] = uint32(nh)
            return
        }

        if DragMode == DragDivider {
            if DragHit == DividerHitVertical {
                let _ = AdjustDivider(_dragWs, VulkanCapsuleProtocol.FlushAxisVertical, int32(px), false)
            } else if DragHit == DividerHitHorizLeft {
                let _ = AdjustDivider(_dragWs, VulkanCapsuleProtocol.FlushAxisHorizontalLeft, int32(py), false)
            } else if DragHit == DividerHitHorizRight {
                let _ = AdjustDivider(_dragWs, VulkanCapsuleProtocol.FlushAxisHorizontalRight, int32(py), false)
            } else if DragHit == DividerHitIntersection {
                let _ = AdjustDivider(_dragWs, VulkanCapsuleProtocol.FlushAxisVertical, int32(px), false)
                let _ = AdjustDivider(_dragWs, VulkanCapsuleProtocol.FlushAxisHorizontalLeft, int32(py), false)
                let _ = AdjustDivider(_dragWs, VulkanCapsuleProtocol.FlushAxisHorizontalRight, int32(py), false)
            }
        }
    }

    /// Commits the active drag transaction, snapping if released over an edge or corner preview.
    public func FinishActiveDrag() void {
        if DragMode == DragMove && DragSlot >= 0 && CompositorScene.IsWindowActive(DragSlot) && PreviewValid {
            let slot = DragSlot
            let action = PreviewAction
            PreviewValid = false
            DragMode = DragNone
            DragSlot = -1
            let _ = ApplyWindowAction(slot, action)
            return
        }
        DragMode = DragNone
        DragSlot = -1
        PreviewValid = false
        HighlightDivider = DividerHitNone
    }

    /// Cancels an active move, resize, or Flush divider drag and restores the exact pre-drag geometry.
    /// @returns True when a drag transaction was cancelled.
    public func CancelActiveDrag() bool {
        if DragMode == DragNone {
            return false
        }
        if (DragMode == DragMove || DragMode == DragResize) && DragSlot >= 0 && CompositorScene.IsWindowActive(
            DragSlot
        ) {
            _winState[DragSlot] = _snapState
            CompositorScene.SetWindowGeometryInternal(DragSlot, _snapX, _snapY, _snapW, _snapH, true)
        } else if DragMode == DragDivider {
            let idx = int32(_dragWs)
            _splitX[idx] = _snapSplitX
            _splitYLeft[idx] = _snapSplitYLeft
            _splitYRight[idx] = _snapSplitYRight
            ReflowSnappedWindows(_dragWs)
        }
        DragMode = DragNone
        DragSlot = -1
        PreviewValid = false
        HighlightDivider = DividerHitNone
        return true
    }

    /// Records the window's placement into the bounded 32-slot placement memory keyed by group tag or title.
    /// @param key Application group tag or inline title word 0.
    /// @param x Saved floating X coordinate.
    /// @param y Saved floating Y coordinate.
    /// @param w Saved floating width.
    /// @param h Saved floating height.
    /// @param maximized True when last state was maximized.
    public func RecordPlacement(key uint64, x uint32, y uint32, w uint32, h uint32, maximized bool) void {
        if key == 0UL {
            return
        }
        var i int32 = 0
        while i < 32 {
            if _memValid[i] != 0U && _memKey[i] == key {
                _memX[i] = x
                _memY[i] = y
                _memW[i] = w
                _memH[i] = h
                _memMax[i] = if maximized {
                    1U
                } else {
                    0U
                }
                return
            }
            i = i + 1
        }
        let dst = _memNextIdx & 31
        _memNextIdx = _memNextIdx + 1
        _memValid[dst] = 1U
        _memKey[dst] = key
        _memX[dst] = x
        _memY[dst] = y
        _memW[dst] = w
        _memH[dst] = h
        _memMax[dst] = if maximized {
            1U
        } else {
            0U
        }
    }

    /// Executes simulated logical display topology operations (`Query`, `SetSecondary`, `Disconnect`, `Reconnect`).
    /// @param op Operation constant (`VulkanCapsuleProtocol.DisplayTopoOp*`).
    /// @param displayId Target logical display identifier (1 for secondary display).
    /// @param x Logical display origin X.
    /// @param y Logical display origin Y.
    /// @param w Logical display width.
    /// @param h Logical display height.
    /// @param outR0 Receives packed `(displayCount << 32) | secondaryEnabled`.
    /// @returns RpcOk on success, or RpcErrInvalid for unsupported requests.
    public func SimulateTopology(
        op uint32,
        displayId uint32,
        x uint32,
        y uint32,
        w uint32,
        h uint32,
        out outR0 uint64
    ) int32 {
        outR0 = 0UL
        if op == VulkanCapsuleProtocol.DisplayTopoOpQuery {
            let cnt = if Display1Enabled {
                2UL
            } else {
                1UL
            }
            outR0 = (cnt << 32) | (
                if Display1Enabled {
                    1UL
                } else {
                    0UL
                }
            )
            return SipServiceProtocol.RpcOk
        }
        if displayId != 1U {
            return SipServiceProtocol.RpcErrInvalid
        }
        if op == VulkanCapsuleProtocol.DisplayTopoOpSetSecondary {
            if w < 120U || h < 80U {
                return SipServiceProtocol.RpcErrInvalid
            }
            Display1Enabled = true
            Display1X = x
            Display1Y = y
            Display1W = w
            Display1H = h
            _savedDisp1X = x
            _savedDisp1Y = y
            _savedDisp1W = w
            _savedDisp1H = h
            outR0 = (2UL << 32) | 1UL
            return SipServiceProtocol.RpcOk
        }
        if op == VulkanCapsuleProtocol.DisplayTopoOpDisconnect {
            if !Display1Enabled {
                outR0 = 1UL << 32
                return SipServiceProtocol.RpcOk
            }
            let d1x0 = Display1X
            let d1y0 = Display1Y
            let d1x1 = Display1X + Display1W
            let d1y1 = Display1Y + Display1H
            Display1Enabled = false
            GetUsableRect(out var ux, out var uy, out var uw, out var uh)
            let titleH = CompositorInlineChrome.TitleBarH(CompositorScene.UiScale)
            var s int32 = 0
            while s < CompositorScene.MaxWindows {
                if CompositorScene.IsWindowActive(s) {
                    let wx = CompositorScene.GetWindowX(s)
                    let wy = CompositorScene.GetWindowY(s)
                    let ww = CompositorScene.GetWindowW(s)
                    let wh = CompositorScene.GetWindowH(s)
                    if wx >= d1x0 && wx < d1x1 && wy >= d1y0 && wy < d1y1 {
                        _winDisplaced[s] = 1U
                        _winSavedDispX[s] = wx
                        _winSavedDispY[s] = wy
                        _winSavedDispW[s] = ww
                        _winSavedDispH[s] = wh
                        let targetW = if ww > uw {
                            uw
                        } else {
                            ww
                        }
                        let targetH = if wh > (uh - titleH) && uh > titleH {
                            uh - titleH
                        } else {
                            wh
                        }
                        let targetX = ux +
                            (
                            if uw > targetW {
                                (uw - targetW) / 2U
                            } else {
                                0U
                            }
                        )
                        let targetY = uy + titleH + 8U
                        CompositorScene.SetWindowGeometryInternal(s, targetX, targetY, targetW, targetH, true)
                    }
                }
                s = s + 1
            }
            outR0 = 1UL << 32
            return SipServiceProtocol.RpcOk
        }
        if op == VulkanCapsuleProtocol.DisplayTopoOpReconnect {
            if _savedDisp1W < 120U || _savedDisp1H < 80U {
                return SipServiceProtocol.RpcErrInvalid
            }
            Display1Enabled = true
            Display1X = _savedDisp1X
            Display1Y = _savedDisp1Y
            Display1W = _savedDisp1W
            Display1H = _savedDisp1H
            var s int32 = 0
            while s < CompositorScene.MaxWindows {
                if CompositorScene.IsWindowActive(s) && _winDisplaced[s] != 0U {
                    CompositorScene.SetWindowGeometryInternal(
                        s,
                        _winSavedDispX[s],
                        _winSavedDispY[s],
                        _winSavedDispW[s],
                        _winSavedDispH[s],
                        true
                    )
                    _winDisplaced[s] = 0U
                }
                s = s + 1
            }
            outR0 = (2UL << 32) | 1UL
            return SipServiceProtocol.RpcOk
        }
        return SipServiceProtocol.RpcErrInvalid
    }

    /// Initializes Flush divider positions for <paramref name="ws"/> to the center of the usable display area when unset.
    /// @param ws Zero-based workspace identifier.
    private func EnsureSplitDefaults(ws uint32) void {
        let idx = int32(ws)
        GetUsableRect(out var ux, out var uy, out var uw, out var uh)
        if _splitX[idx] == 0U || _splitX[idx] <= ux || _splitX[idx] >= (ux + uw) {
            _splitX[idx] = ux + (uw / 2U)
        }
        if _splitYLeft[idx] == 0U || _splitYLeft[idx] <= uy || _splitYLeft[idx] >= (uy + uh) {
            _splitYLeft[idx] = uy + (uh / 2U)
        }
        if _splitYRight[idx] == 0U || _splitYRight[idx] <= uy || _splitYRight[idx] >= (uy + uh) {
            _splitYRight[idx] = uy + (uh / 2U)
        }
    }

    /// Computes full-display maximized client bounds filling display 0 including Inline title bar inset.
    /// @param outX Receives client left X coordinate.
    /// @param outY Receives client top Y coordinate.
    /// @param outW Receives client width.
    /// @param outH Receives client height.
    private func ComputeMaximizedRect(out outX uint32, out outY uint32, out outW uint32, out outH uint32) void {
        let scale = CompositorScene.UiScale
        let border = CompositorInlineChrome.BorderPx(scale)
        let titleH = CompositorInlineChrome.TitleBarH(scale)
        let chromeTop = titleH + border
        outX = border
        outY = chromeTop
        outW = if CompositorScene.ActiveWidth > ((border * 2U) + 64U) {
            CompositorScene.ActiveWidth - (border * 2U)
        } else {
            64U
        }
        outH = if CompositorScene.ActiveHeight > (chromeTop + border + 48U) {
            CompositorScene.ActiveHeight - chromeTop - border
        } else {
            48U
        }
    }

    /// Computes client coordinates for a Flush split half or quadrant sharing a single hairline divider.
    /// @param ws Zero-based workspace identifier.
    /// @param state Snap state (`WindowStateSnapLeft` .. `WindowStateSnapBottomRight`).
    /// @param outX Receives client left X coordinate.
    /// @param outY Receives client top Y coordinate.
    /// @param outW Receives client width.
    /// @param outH Receives client height.
    private func ComputeSnapRect(
        ws uint32,
        state uint32,
        out outX uint32,
        out outY uint32,
        out outW uint32,
        out outH uint32
    ) void {
        let idx = int32(ws)
        GetUsableRect(out var ux, out var uy, out var uw, out var uh)
        let scale = CompositorScene.UiScale
        let border = CompositorInlineChrome.BorderPx(scale)
        let titleH = CompositorInlineChrome.TitleBarH(scale)
        let chromeTop = titleH + border
        let sx = _splitX[idx]
        let syl = _splitYLeft[idx]
        let syr = _splitYRight[idx]

        if state == VulkanCapsuleProtocol.WindowStateSnapLeft {
            outX = ux + border
            outY = uy + chromeTop
            outW = if sx > (ux + (border * 2U) + 64U) {
                sx - ux - (border * 2U)
            } else {
                64U
            }
            outH = if uh > (chromeTop + border + 48U) {
                uh - chromeTop - border
            } else {
                48U
            }
            return
        }
        if state == VulkanCapsuleProtocol.WindowStateSnapRight {
            outX = sx
            outY = uy + chromeTop
            outW = if (ux + uw) > (sx + border + 64U) {
                (ux + uw) - sx - border
            } else {
                64U
            }
            outH = if uh > (chromeTop + border + 48U) {
                uh - chromeTop - border
            } else {
                48U
            }
            return
        }
        if state == VulkanCapsuleProtocol.WindowStateSnapTopLeft {
            outX = ux + border
            outY = uy + chromeTop
            outW = if sx > (ux + (border * 2U) + 64U) {
                sx - ux - (border * 2U)
            } else {
                64U
            }
            outH = if syl > (uy + chromeTop + border + 48U) {
                syl - uy - chromeTop - border
            } else {
                48U
            }
            return
        }
        if state == VulkanCapsuleProtocol.WindowStateSnapBottomLeft {
            outX = ux + border
            outY = syl + titleH
            outW = if sx > (ux + (border * 2U) + 64U) {
                sx - ux - (border * 2U)
            } else {
                64U
            }
            outH = if (uy + uh) > (outY + border + 48U) {
                (uy + uh) - outY - border
            } else {
                48U
            }
            return
        }
        if state == VulkanCapsuleProtocol.WindowStateSnapTopRight {
            outX = sx
            outY = uy + chromeTop
            outW = if (ux + uw) > (sx + border + 64U) {
                (ux + uw) - sx - border
            } else {
                64U
            }
            outH = if syr > (uy + chromeTop + border + 48U) {
                syr - uy - chromeTop - border
            } else {
                48U
            }
            return
        }
        outX = sx
        outY = syr + titleH
        outW = if (ux + uw) > (sx + border + 64U) {
            (ux + uw) - sx - border
        } else {
            64U
        }
        outH = if (uy + uh) > (outY + border + 48U) {
            (uy + uh) - outY - border
        } else {
            48U
        }
    }

    /// Recomputes geometry for every snapped window on workspace <paramref name="ws"/> after a Flush divider change.
    /// @param ws Zero-based workspace identifier.
    private func ReflowSnappedWindows(ws uint32) void {
        var s int32 = 0
        while s < CompositorScene.MaxWindows {
            if CompositorScene.IsWindowActive(s) && CompositorWorkspaceManager.GetWindowWorkspace(s) == ws {
                let st = _winState[s]
                if st >= VulkanCapsuleProtocol.WindowStateSnapLeft &&
                    st <= VulkanCapsuleProtocol
                    .WindowStateSnapBottomRight {
                    ComputeSnapRect(ws, st, out var sx, out var sy, out var sw, out var sh)
                    CompositorScene.SetWindowGeometryInternal(s, sx, sy, sw, sh, true)
                }
            }
            s = s + 1
        }
    }

    /// Emits a highlighted hairline overlay for the currently hovered or dragged Flush split divider.
    /// @param cmdBuf Writable command buffer virtual base.
    /// @param cursor Command buffer byte cursor updated in place.
    /// @param cmdLimit Exclusive command buffer limit.
    /// @param scX0 Active scissor left X.
    /// @param scY0 Active scissor top Y.
    /// @param scX1 Active scissor exclusive right X.
    /// @param scY1 Active scissor exclusive bottom Y.
    public func EmitActiveDividerHighlight(
        cmdBuf uint64,
        ref cursor uint64,
        cmdLimit uint64,
        scX0 uint32,
        scY0 uint32,
        scX1 uint32,
        scY1 uint32
    ) void {
        if HighlightDivider == DividerHitNone {
            return
        }
        let ws = CompositorWorkspaceManager.ActiveWorkspace
        if ws >= uint32(CompositorWorkspaceManager.MaxWorkspaces) {
            return
        }
        EnsureSplitDefaults(ws)
        GetUsableRect(out var ux, out var uy, out var uw, out var uh)
        let idx = int32(ws)
        let border = CompositorInlineChrome.BorderPx(CompositorScene.UiScale)
        let sx = _splitX[idx]
        let syl = _splitYLeft[idx]
        let syr = _splitYRight[idx]
        if HighlightDivider == DividerHitVertical || HighlightDivider == DividerHitIntersection {
            let lineX = if sx > border {
                sx - border
            } else {
                0U
            }
            CompositorInlineChrome.EmitFlushDividerOverlay(
                cmdBuf,
                ref cursor,
                cmdLimit,
                lineX,
                uy,
                border * 2U,
                uh,
                true,
                scX0,
                scY0,
                scX1,
                scY1
            )
        }
        if HighlightDivider == DividerHitHorizLeft || HighlightDivider == DividerHitIntersection {
            let lineY = if syl > border {
                syl - border
            } else {
                0U
            }
            let segW = if sx > ux {
                sx - ux
            } else {
                0U
            }
            CompositorInlineChrome.EmitFlushDividerOverlay(
                cmdBuf,
                ref cursor,
                cmdLimit,
                ux,
                lineY,
                segW,
                border * 2U,
                true,
                scX0,
                scY0,
                scX1,
                scY1
            )
        }
        if HighlightDivider == DividerHitHorizRight || HighlightDivider == DividerHitIntersection {
            let lineY = if syr > border {
                syr - border
            } else {
                0U
            }
            let segW = if (ux + uw) > sx {
                (ux + uw) - sx
            } else {
                0U
            }
            CompositorInlineChrome.EmitFlushDividerOverlay(
                cmdBuf,
                ref cursor,
                cmdLimit,
                sx,
                lineY,
                segW,
                border * 2U,
                true,
                scX0,
                scY0,
                scX1,
                scY1
            )
        }
    }

    /// Evaluates edge and corner snap preview rects during an active window move drag.
    /// @param px Current desktop pointer X coordinate.
    /// @param py Current desktop pointer Y coordinate.
    private func UpdateSnapPreview(px uint32, py uint32) void {
        let edge = 12U * CompositorScene.UiScale
        let corner = 96U * CompositorScene.UiScale
        let deskW = CompositorScene.ActiveWidth
        let deskH = CompositorScene.ActiveHeight
        let ws = CompositorWorkspaceManager.ActiveWorkspace
        var action uint32 = 0U
        if py <= edge {
            action = VulkanCapsuleProtocol.WindowActionMaximize
        } else if px <= edge {
            if py <= corner {
                action = VulkanCapsuleProtocol.WindowActionSnapTopLeft
            } else if py >= (
                if deskH > corner {
                    deskH - corner
                } else {
                    0U
                }
            ) {
                action = VulkanCapsuleProtocol.WindowActionSnapBottomLeft
            } else {
                action = VulkanCapsuleProtocol.WindowActionSnapLeft
            }
        } else if px >= (
            if deskW > edge {
                deskW - edge
            } else {
                0U
            }
        ) {
            if py <= corner {
                action = VulkanCapsuleProtocol.WindowActionSnapTopRight
            } else if py >= (
                if deskH > corner {
                    deskH - corner
                } else {
                    0U
                }
            ) {
                action = VulkanCapsuleProtocol.WindowActionSnapBottomRight
            } else {
                action = VulkanCapsuleProtocol.WindowActionSnapRight
            }
        }
        if action == 0U {
            PreviewValid = false
            return
        }
        EnsureSplitDefaults(ws)
        PreviewValid = true
        PreviewAction = action
        if action == VulkanCapsuleProtocol.WindowActionMaximize {
            ComputeMaximizedRect(out PreviewX, out PreviewY, out PreviewW, out PreviewH)
        } else {
            ComputeSnapRect(ws, action, out PreviewX, out PreviewY, out PreviewW, out PreviewH)
        }
    }

    /// Returns absolute difference between two unsigned 32-bit coordinates.
    /// @param a First value.
    /// @param b Second value.
    /// @returns Unsigned absolute difference.
    private func AbsDiffU32(a uint32, b uint32) uint32 -> if a >= b {
        a - b
    } else {
        b - a
    }

    /// Returns the larger of two unsigned 32-bit values.
    /// @param a First value.
    /// @param b Second value.
    /// @returns Maximum value.
    private func MaxU32(a uint32, b uint32) uint32 -> if a >= b {
        a
    } else {
        b
    }

    /// Clamps a signed value into `[minVal, maxVal]` safely.
    /// @param val Candidate signed coordinate.
    /// @param minVal Inclusive minimum.
    /// @param maxVal Inclusive maximum.
    /// @returns Clamped unsigned coordinate.
    private func ClampU32(val int32, minVal uint32, maxVal uint32) uint32 {
        if val <= int32(minVal) {
            return minVal
        }
        if val >= int32(maxVal) {
            return maxVal
        }
        return uint32(val)
    }
}
