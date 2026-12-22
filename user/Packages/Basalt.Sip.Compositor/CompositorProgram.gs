package Basalt.Sip.Compositor

import Basalt.Sdk
import Basalt.Sdk.Abi
import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Request and lifecycle handler dispatching UI.COMP client RPCs and interactive HID.IN input over <see cref="BasaltServiceHost"/> and Ring-0 Call 9 Event Ports.
public class CompositorServiceHandler : IServiceRequestHandler, IServiceLifecycleHandler {
    /// True once <see cref="OnShutdown"/> has torn down the compositor scene and event hub.
    public var SceneShutDown bool = false

    /// True when running in interactive desktop mode with USB HID input routing enabled.
    private var _interactive bool = false

    /// Active HID.IN service session owned by UI.COMP in interactive mode, or nil when unavailable.
    private var _hidSession ServiceSession? = nil

    /// True while one non-blocking HidOpAwaitEvents RPC is parked on <see cref="_hidSession"/>.
    private var _hidAwaitInFlight bool = false

    /// Monotonic correlation counter for asynchronous HID.IN event requests.
    private var _hidReqId uint64 = 1UL

    /// Last pointer X coordinate observed from HID.IN.
    private var _hidPrevX uint32 = 0U

    /// Last pointer Y coordinate observed from HID.IN.
    private var _hidPrevY uint32 = 0U

    /// Last pointer button bitmask observed from HID.IN.
    private var _hidPrevButtons uint32 = 0U

    /// Last active keyboard modifier bitmask observed from HID.IN for pointer wheel routing.
    private var _hidLastMods uint32 = 0U

    /// Initializes a new UI.COMP service request handler.
    /// @param interactive True when running in interactive desktop mode with USB HID access.
    public init(interactive bool) {
        _interactive = interactive
    }

    /// Connects UI.COMP directly to HID.IN in interactive mode, synchronizes pointer bounds, and arms asynchronous Event Port delivery.
    /// @param host Active service host instance.
    public func AttachHidInput(host BasaltServiceHost) void {
        if !_interactive || _hidSession != nil {
            return
        }
        let dir ServiceSession? = host.Directory
        if dir == nil {
            return
        }
        var hid ServiceSession? = nil
        if ServiceSession.Connect(dir, InputNetworkProtocol.ServiceTagHidIn, out hid) != SipServiceProtocol.RpcOk ||
            hid == nil {
            return
        }
        let boundsReply = hid.Call(
            InputNetworkProtocol.HidOpSetBounds,
            0U,
            uint64(CompositorScene.ActiveWidth),
            uint64(CompositorScene.ActiveHeight)
        )
        if boundsReply.IsOk {
            _hidPrevX = uint32(boundsReply.Res0 & 0xFFFFFFFFUL)
            _hidPrevY = uint32(boundsReply.Res0 >> 32)
            CompositorScene.CursorX = _hidPrevX
            CompositorScene.CursorY = _hidPrevY
        }
        if !host.AddWaitHandle(hid.Endpoint) {
            hid.Dispose()
            return
        }
        _hidSession = hid
        _hidAwaitInFlight = false
        ArmHidAwait(hid)
    }

    /// Handles one decoded client RPC request with Supervisor-stamped caller capability enforcement.
    /// @param request Decoded UI.COMP client RPC request.
    /// @returns Structured four-word RPC reply.
    public func HandleRequest(request ServiceRequest) RpcReply {
        let slot = request.ClientSlot
        let ep = request.ClientEndpoint
        let op = request.OpCode
        let fl = request.Flags
        let a0 = request.Arg0
        let a1 = request.Arg1
        let a2 = request.Arg2
        let a3 = request.Arg3
        let n0 = request.Name0
        let n1 = request.Name1
        let isPrivOrShell = request.IsPrivilegedCaller ||
            ((request.CallerCapabilities & PackageCapability.SysShell) != PackageCapability.None)
        let ownerScope = if isPrivOrShell {
            -1
        } else {
            slot
        }

        var status int32 = SipServiceProtocol.RpcOk
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL

        if op == VulkanCapsuleProtocol.CompOpCreateWindow {
            let privFlagMask = VulkanCapsuleProtocol.WindowFlagTrustedOverlay |
            VulkanCapsuleProtocol.WindowFlagShellOverlay
            if !isPrivOrShell && (fl & privFlagMask) != 0U {
                status = SipServiceProtocol.RpcErrDenied
            } else {
                let x = uint32(a0 & 0xFFFFFFFFUL)
                let y = uint32(a0 >> 32)
                let w = uint32(a1 & 0xFFFFFFFFUL)
                let h = uint32(a1 >> 32)
                let zOrder = uint32(a2 & 0xFFFFFFFFUL)
                var winId uint32 = 0U
                status = CompositorScene.CreateWindow(slot, isPrivOrShell, x, y, w, h, zOrder, fl, n0, n1, out winId)
                r0 = uint64(winId)
            }
        } else if op == VulkanCapsuleProtocol.CompOpAttachSwapchainVmo {
            let winId = uint32(a0 & 0xFFFFFFFFUL)
            let stride = uint32(a1 & 0xFFFFFFFFUL)
            let newW = uint32(a3 & 0xFFFFFFFFUL)
            let newH = uint32(a3 >> 32)
            if (fl & VulkanCapsuleProtocol.AttachFlagServerAlloc) != 0U {
                var clientGrant uint64 = 0UL
                status = CompositorScene.AttachServerAllocatedSwapchain(
                    slot,
                    winId,
                    stride,
                    a2,
                    newW,
                    newH,
                    out clientGrant
                )
                if status == SipServiceProtocol.RpcOk && !SipServiceProtocol.SendHandleBlocking(ep, clientGrant) {
                    let _ = SipAbi.CapRevoke(clientGrant, 1UL)
                    status = SipServiceProtocol.RpcErrPeerClosed
                }
            } else {
                var surfVmo uint64 = 0UL
                if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out surfVmo) {
                    status = SipServiceProtocol.RpcErrInvalid
                } else {
                    status = CompositorScene.AttachSwapchainVmo(slot, winId, surfVmo, stride, a2, newW, newH)
                    if status != SipServiceProtocol.RpcOk {
                        let _ = SipAbi.CapRevoke(surfVmo, 1UL)
                    }
                }
            }
        } else if op == VulkanCapsuleProtocol.CompOpPresentWindow {
            let winId = uint32(a0 & 0xFFFFFFFFUL)
            status = CompositorScene.PresentDesktop(slot, winId, fl, a1, a2, out r0, out r1, out r2, out r3)
        } else if op == VulkanCapsuleProtocol.CompOpDestroyWindow {
            status = CompositorScene.DestroyWindow(slot, uint32(a0 & 0xFFFFFFFFUL))
        } else if op == VulkanCapsuleProtocol.CompOpQueryStats {
            r0 = CompositorScene.CountActiveWindows()
            r1 = CompositorScene.CompositedFrames
            r2 = CompositorScene.LastFrameHash
            r3 = (uint64(CompositorScene.GpuReconnectCount) << 32) | uint64(CompositorScene.GpuBackendKind)
        } else if op == VulkanCapsuleProtocol.CompOpQueryPacingStats {
            r0 = CompositorScene.CompositedFrames
            r1 = CompositorScene.PartialDamageFrames
            r2 = CompositorScene.LastFrameCycles
            r3 = CompositorScene.MaxFrameCycles
        } else if op == VulkanCapsuleProtocol.CompOpPointerInput {
            if !isPrivOrShell {
                status = SipServiceProtocol.RpcErrDenied
            } else {
                let ptrX = uint32(a0 & 0xFFFFFFFFUL)
                let ptrY = uint32(a0 >> 32)
                let buttons = uint32(a1 & 0xFFFFFFFFUL)
                var focusedId uint32 = 0U
                var topZ uint32 = 0U
                var hitWinId uint32 = 0U
                var closedWinId uint32 = 0U
                status = CompositorScene.HandlePointerInput(
                    ptrX,
                    ptrY,
                    buttons,
                    out focusedId,
                    out topZ,
                    out hitWinId,
                    out closedWinId
                )
                r0 = uint64(focusedId)
                r1 = uint64(topZ)
                r2 = (uint64(CompositorScene.CursorY) << 32) | uint64(CompositorScene.CursorX)
                r3 = (uint64(closedWinId) << 32) | uint64(hitWinId)
            }
        } else if op == VulkanCapsuleProtocol.CompOpListWindows {
            var listVmo uint64 = 0UL
            if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out listVmo) {
                status = SipServiceProtocol.RpcErrInvalid
            } else if !isPrivOrShell {
                let _ = SipAbi.CapRevoke(listVmo, 1UL)
                status = SipServiceProtocol.RpcErrDenied
            } else {
                status = CompositorScene.ListWindows(listVmo, out r0)
            }
        } else if op == VulkanCapsuleProtocol.CompOpFocusWindow {
            status = CompositorScene.FocusWindow(ownerScope, uint32(a0 & 0xFFFFFFFFUL), out r0)
        } else if op == VulkanCapsuleProtocol.CompOpMoveWindow {
            status = CompositorScene.MoveWindow(
                ownerScope,
                uint32(a0 & 0xFFFFFFFFUL),
                uint32(a1 & 0xFFFFFFFFUL),
                uint32(a1 >> 32)
            )
        } else if op == VulkanCapsuleProtocol.CompOpResizeWindow {
            status = CompositorScene.ResizeWindow(
                ownerScope,
                uint32(a0 & 0xFFFFFFFFUL),
                uint32(a1 & 0xFFFFFFFFUL),
                uint32(a1 >> 32)
            )
        } else if op == VulkanCapsuleProtocol.CompOpCloseWindow {
            status = CompositorScene.DestroyWindow(ownerScope, uint32(a0 & 0xFFFFFFFFUL))
        } else if op == VulkanCapsuleProtocol.CompOpPresentDesktop {
            if !isPrivOrShell {
                status = SipServiceProtocol.RpcErrDenied
            } else {
                let presentFlags = if fl == 0U {
                    VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash
                } else {
                    fl
                }
                status = CompositorScene.PresentCurrentDesktop(presentFlags, out r0, out r1, out r2, out r3)
            }
        } else if op == VulkanCapsuleProtocol.CompOpQueryDesktopGeometry {
            r0 = (uint64(CompositorScene.ActiveHeight) << 32) | uint64(CompositorScene.ActiveWidth)
            r1 = uint64(CompositorScene.UiScale)
            r2 = (uint64(CompositorScene.CursorY) << 32) | uint64(CompositorScene.CursorX)
            r3 = uint64(CompositorScene.FocusedWindowId)
        } else if op == VulkanCapsuleProtocol.CompOpKeyInput {
            if !isPrivOrShell {
                status = SipServiceProtocol.RpcErrDenied
            } else {
                let packedKey = uint32(a0 & 0xFFFFFFFFUL)
                let unicodeChar = uint32(a1 & 0xFFFFFFFFUL)
                let isRelease = (fl & VulkanCapsuleProtocol.CompKeyFlagRelease) != 0U
                status = CompositorScene.HandleKeyInput(packedKey, unicodeChar, isRelease)
                r0 = uint64(CompositorScene.FocusedWindowId)
            }
        } else if op == VulkanCapsuleProtocol.CompOpPollEvent {
            var evWin uint32 = 0U
            var evKind uint32 = 0U
            var p0 uint32 = 0U
            var p1 uint32 = 0U
            var p2 uint32 = 0U
            var p3 uint32 = 0U
            var evTs uint64 = 0UL
            if CompositorEventHub.TryPoll(slot, out evWin, out evKind, out p0, out p1, out p2, out p3, out evTs) {
                r0 = (uint64(evWin) << 32) | uint64(evKind)
                r1 = (uint64(p1) << 32) | uint64(p0)
                r2 = (uint64(p3) << 32) | uint64(p2)
                r3 = evTs
            }
        } else if op == VulkanCapsuleProtocol.CompOpSubscribeEvents {
            var evRingVmo uint64 = 0UL
            var evWakeEp uint64 = 0UL
            if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out evRingVmo) {
                status = SipServiceProtocol.RpcErrInvalid
            } else if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out evWakeEp) {
                let _ = SipAbi.CapRevoke(evRingVmo, 1UL)
                status = SipServiceProtocol.RpcErrInvalid
            } else {
                status = CompositorEventHub.SubscribeClient(slot, evRingVmo, evWakeEp)
                if status != SipServiceProtocol.RpcOk {
                    let _ = SipAbi.CapRevoke(evWakeEp, 0UL)
                    let _ = SipAbi.CapRevoke(evRingVmo, 1UL)
                }
            }
        } else if op == VulkanCapsuleProtocol.CompOpSetWindowTitle {
            status = CompositorScene.SetWindowTitle(ownerScope, uint32(a0 & 0xFFFFFFFFUL), a1, a2)
        } else if op == VulkanCapsuleProtocol.CompOpSetTheme {
            if !isPrivOrShell {
                status = SipServiceProtocol.RpcErrDenied
            } else {
                status = CompositorScene.SetTheme(uint32(a0 & 0xFFFFFFFFUL))
            }
        } else if op == VulkanCapsuleProtocol.CompOpQueryDisplayInfo {
            r0 = (uint64(CompositorScene.ActiveHeight) << 32) | uint64(CompositorScene.ActiveWidth)
            r1 = (uint64(CompositorScene.RefreshMilliHz) << 32) |
            ((uint64(CompositorScene.DisplayCount & 0xFFFFU) << 16) | uint64(CompositorScene.UiScale & 0xFFFFU))
            r2 = CompositorScene.CompositedFrames
            r3 = CompositorScene.LastPresentTsc
        } else if op == VulkanCapsuleProtocol.CompOpSetWindowState {
            let winId = uint32(a0 & 0xFFFFFFFFUL)
            let action = uint32(a1 & 0xFFFFFFFFUL)
            if winId == 0U {
                status = SipServiceProtocol.RpcErrInvalid
            } else {
                let targetSlot = CompositorScene.FindWindowSlot(winId)
                if targetSlot < 0 {
                    status = SipServiceProtocol.RpcErrNotFound
                } else if ownerScope >= 0 && CompositorScene.GetWindowOwner(targetSlot) != ownerScope {
                    status = SipServiceProtocol.RpcErrDenied
                } else {
                    status = CompositorLayoutEngine.ApplyWindowAction(targetSlot, action)
                    if status == SipServiceProtocol.RpcOk && action == VulkanCapsuleProtocol.WindowActionMinimize {
                        if CompositorScene.CapturedWinId == winId {
                            let _ = CompositorScene.ReleasePointerCapture()
                        }
                        if CompositorScene.FocusedWindowId == winId {
                            CompositorScene.RestoreFallbackFocusAfterHide(targetSlot)
                        }
                    }
                }
            }
        } else if op == VulkanCapsuleProtocol.CompOpSetWindowPin {
            if !isPrivOrShell {
                status = SipServiceProtocol.RpcErrDenied
            } else {
                status = CompositorWorkspaceManager.SetWindowPin(uint32(a0 & 0xFFFFFFFFUL), uint32(a1 & 0xFFFFFFFFUL))
            }
        } else if op == VulkanCapsuleProtocol.CompOpSetWindowWorkspace {
            if !isPrivOrShell {
                status = SipServiceProtocol.RpcErrDenied
            } else {
                let winId = uint32(a0 & 0xFFFFFFFFUL)
                let wsId = uint32(a1 & 0xFFFFFFFFUL)
                if winId == 0U {
                    status = SipServiceProtocol.RpcErrInvalid
                } else {
                    let targetSlot = CompositorScene.FindWindowSlot(winId)
                    if targetSlot < 0 {
                        status = SipServiceProtocol.RpcErrNotFound
                    } else {
                        status = CompositorWorkspaceManager.MoveWindowToWorkspace(targetSlot, wsId)
                        if status == SipServiceProtocol.RpcOk {
                            CompositorScene.MarkWindowDirtyPublic(targetSlot)
                        }
                    }
                }
            }
        } else if op == VulkanCapsuleProtocol.CompOpManageWorkspace {
            if !isPrivOrShell {
                status = SipServiceProtocol.RpcErrDenied
            } else if fl == VulkanCapsuleProtocol.WorkspaceOpQuery {
                CompositorWorkspaceManager.QueryWorkspace(out r0, out r1, out r2, out r3)
            } else if fl == VulkanCapsuleProtocol.WorkspaceOpSwitchTo {
                var restoreId uint32 = 0U
                status = CompositorWorkspaceManager.SwitchWorkspace(uint32(a0 & 0xFFFFFFFFUL), out restoreId)
                if status == SipServiceProtocol.RpcOk {
                    CompositorScene.FocusedWindowId = restoreId
                    if restoreId != 0U {
                        let _ = CompositorScene.FocusWindow(-1, restoreId, out var z)
                        let _ = z
                    }
                    r0 = uint64(restoreId)
                }
            } else if fl == VulkanCapsuleProtocol.WorkspaceOpSwitchDelta {
                CompositorScene.SwitchWorkspaceDeltaInternal(int32(uint32(a0 & 0xFFFFFFFFUL)))
                r0 = uint64(CompositorWorkspaceManager.ActiveWorkspace)
                r1 = uint64(CompositorScene.FocusedWindowId)
            } else if fl == VulkanCapsuleProtocol.WorkspaceOpCreate {
                var newWsId uint32 = 0U
                status = CompositorWorkspaceManager.CreateWorkspace(a1, a2, out newWsId)
                r0 = uint64(newWsId)
            } else if fl == VulkanCapsuleProtocol.WorkspaceOpRename {
                status = CompositorWorkspaceManager.RenameWorkspace(uint32(a0 & 0xFFFFFFFFUL), a1, a2)
            } else if fl == VulkanCapsuleProtocol.WorkspaceOpRemoveEmpty {
                status = CompositorWorkspaceManager.RemoveEmptyWorkspace(uint32(a0 & 0xFFFFFFFFUL))
            } else {
                status = SipServiceProtocol.RpcErrInvalid
            }
        } else if op == VulkanCapsuleProtocol.CompOpSetWindowRelation {
            let winId = uint32(a0 & 0xFFFFFFFFUL)
            if winId == 0U {
                status = SipServiceProtocol.RpcErrInvalid
            } else {
                let targetSlot = CompositorScene.FindWindowSlot(winId)
                if targetSlot < 0 {
                    status = SipServiceProtocol.RpcErrNotFound
                } else if ownerScope >= 0 && CompositorScene.GetWindowOwner(targetSlot) != ownerScope {
                    status = SipServiceProtocol.RpcErrDenied
                } else if fl == VulkanCapsuleProtocol.WindowRelationOpSet {
                    let parentId = uint32(a1 & 0xFFFFFFFFUL)
                    let isModal = (a1 >> 32) != 0UL
                    var parentOk = true
                    if parentId != 0U {
                        let parentSlot = CompositorScene.FindWindowSlot(parentId)
                        if parentSlot < 0 {
                            status = SipServiceProtocol.RpcErrNotFound
                            parentOk = false
                        } else if parentSlot == targetSlot {
                            status = SipServiceProtocol.RpcErrInvalid
                            parentOk = false
                        } else if ownerScope >= 0 && CompositorScene.GetWindowOwner(parentSlot) != ownerScope {
                            status = SipServiceProtocol.RpcErrDenied
                            parentOk = false
                        }
                    }
                    if parentOk {
                        CompositorWorkspaceManager.SetRelation(targetSlot, parentId, a2)
                        CompositorScene.SetWindowFlagBitInternal(
                            targetSlot,
                            VulkanCapsuleProtocol.WindowFlagModal,
                            isModal
                        )
                        CompositorScene.RebuildZOrderPublic()
                        CompositorScene.MarkWindowDirtyPublic(targetSlot)
                    }
                } else if fl == VulkanCapsuleProtocol.WindowRelationOpSharedRect {
                    let sx = uint32(a1 & 0xFFFFUL)
                    let sy = uint32((a1 >> 16) & 0xFFFFUL)
                    let sw = uint32((a1 >> 32) & 0xFFFFUL)
                    let sh = uint32((a1 >> 48) & 0xFFFFUL)
                    CompositorWorkspaceManager.SetSharedTitleRect(targetSlot, sx, sy, sw, sh)
                } else if fl == VulkanCapsuleProtocol.WindowRelationOpAttention {
                    CompositorWorkspaceManager.SetAttention(targetSlot, a1 != 0UL)
                } else {
                    status = SipServiceProtocol.RpcErrInvalid
                }
            }
        } else if op == VulkanCapsuleProtocol.CompOpAdjustFlushDivider {
            if !isPrivOrShell {
                status = SipServiceProtocol.RpcErrDenied
            } else {
                let axis = uint32(a0 & 0xFFFFFFFFUL)
                let val = int32(uint32(a1 & 0xFFFFFFFFUL))
                let isPct = (fl & 1U) != 0U
                status = CompositorLayoutEngine.AdjustDivider(
                    CompositorWorkspaceManager.ActiveWorkspace,
                    axis,
                    val,
                    isPct
                )
            }
        } else if op == VulkanCapsuleProtocol.CompOpSetShellInsets {
            if !isPrivOrShell {
                status = SipServiceProtocol.RpcErrDenied
            } else {
                let left = uint32(a0 & 0xFFFFFFFFUL)
                let top = uint32(a0 >> 32)
                let right = uint32(a1 & 0xFFFFFFFFUL)
                let bottom = uint32(a1 >> 32)
                CompositorLayoutEngine.SetShellInsets(left, top, right, bottom)
                if (fl & 1U) != 0U {
                    CompositorWorkspaceManager.ShellSubscriberSlot = slot
                }
            }
        } else if op == VulkanCapsuleProtocol.CompOpPointerWheel {
            if !isPrivOrShell {
                status = SipServiceProtocol.RpcErrDenied
            } else {
                let px = uint32(a0 & 0xFFFFFFFFUL)
                let py = uint32(a0 >> 32)
                let dx = uint32(a1 & 0xFFFFFFFFUL)
                let dy = uint32(a1 >> 32)
                let mods = uint32(a2 & 0xFFFFFFFFUL)
                status = CompositorScene.HandlePointerWheel(px, py, dx, dy, mods)
            }
        } else if op == VulkanCapsuleProtocol.CompOpSimulateDisplayTopology {
            if !isPrivOrShell {
                status = SipServiceProtocol.RpcErrDenied
            } else {
                let dispId = uint32(a0 & 0xFFFFFFFFUL)
                let dx = uint32(a1 & 0xFFFFFFFFUL)
                let dy = uint32(a1 >> 32)
                let dw = uint32(a2 & 0xFFFFFFFFUL)
                let dh = uint32(a2 >> 32)
                status = CompositorLayoutEngine.SimulateTopology(fl, dispId, dx, dy, dw, dh, out r0)
            }
        } else if op == VulkanCapsuleProtocol.CompOpSetPointerCapture {
            status = CompositorScene.SetPointerCapture(ownerScope, uint32(a0 & 0xFFFFFFFFUL), a1 != 0UL)
        } else if op == VulkanCapsuleProtocol.CompOpPingClient {
            let pingWinId = uint32(a0 & 0xFFFFFFFFUL)
            let pingNonce = uint32(a1 & 0xFFFFFFFFUL)
            if fl == 0U {
                if !isPrivOrShell {
                    status = SipServiceProtocol.RpcErrDenied
                } else {
                    status = CompositorScene.PingWindow(pingWinId, pingNonce)
                }
            } else if fl == 1U {
                status = CompositorScene.PongWindow(ownerScope, pingWinId, pingNonce)
            } else if fl == 2U {
                if !isPrivOrShell {
                    status = SipServiceProtocol.RpcErrDenied
                } else {
                    var responsive = true
                    var pendingNonce uint32 = 0U
                    var elapsedCycles uint64 = 0UL
                    status = CompositorScene.QueryWindowResponsive(
                        pingWinId,
                        out responsive,
                        out pendingNonce,
                        out elapsedCycles
                    )
                    r0 = if responsive {
                        1UL
                    } else {
                        0UL
                    }
                    r1 = uint64(pendingNonce)
                    r2 = elapsedCycles
                }
            } else {
                status = SipServiceProtocol.RpcErrInvalid
            }
        } else if op == VulkanCapsuleProtocol.CompOpSetBrightness {
            if fl == 1U {
                r0 = uint64(CompositorScene.DisplayBrightness)
            } else if fl == 0U {
                if !isPrivOrShell {
                    status = SipServiceProtocol.RpcErrDenied
                } else {
                    status = CompositorScene.SetBrightness(uint32(a0 & 0xFFFFFFFFUL))
                    r0 = uint64(CompositorScene.DisplayBrightness)
                }
            } else {
                status = SipServiceProtocol.RpcErrInvalid
            }
        } else {
            status = SipServiceProtocol.RpcErrInvalid
        }

        return RpcReply(status, r0, r1, r2, r3)
    }

    /// Drains completed asynchronous HID.IN event responses and composites any resulting pointer or window chrome damage.
    /// @param host Active service host instance.
    /// @returns True when at least one HID event batch was processed.
    public func OnPoll(host BasaltServiceHost) bool {
        let _ = host
        let hid ServiceSession? = _hidSession
        if hid == nil || !_hidAwaitInFlight {
            return false
        }
        var didWork = false
        var needPresent = false
        var drained int32 = 0
        while drained < 16 {
            var st int32 = 0
            var rId uint64 = 0UL
            var e0 uint64 = 0UL
            var e1 uint64 = 0UL
            var e2 uint64 = 0UL
            var e3 uint64 = 0UL
            if !SipServiceProtocol.TryPopResponse(hid.RingAddress, out st, out rId, out e0, out e1, out e2, out e3) {
                break
            }
            drained = drained + 1
            didWork = true
            _hidAwaitInFlight = false
            if st == SipServiceProtocol.RpcOk {
                let cx = uint32(e1 & 0xFFFFFFFFUL)
                let cy = uint32(e1 >> 32)
                let buttons = uint32(e2 & 0xFFFFFFFFUL)
                let wheelX = InputNetworkProtocol.UnpackHidWheelX(e2)
                let wheelY = InputNetworkProtocol.UnpackHidWheelY(e2)
                if cx != _hidPrevX || cy != _hidPrevY || buttons != _hidPrevButtons {
                    _hidPrevX = cx
                    _hidPrevY = cy
                    _hidPrevButtons = buttons
                    var focusedId uint32 = 0U
                    var topZ uint32 = 0U
                    var hitWinId uint32 = 0U
                    var closedWinId uint32 = 0U
                    let _ = CompositorScene.HandlePointerInput(
                        cx,
                        cy,
                        buttons,
                        out focusedId,
                        out topZ,
                        out hitWinId,
                        out closedWinId
                    )
                    needPresent = true
                }
                if wheelX != 0 || wheelY != 0 {
                    let _ = CompositorScene.HandlePointerWheel(
                        CompositorScene.CursorX,
                        CompositorScene.CursorY,
                        uint32(wheelX),
                        uint32(wheelY),
                        _hidLastMods
                    )
                }
                let ev0 = uint32(e0 & 0xFFFFFFFFUL)
                let ev1 = uint32(e0 >> 32)
                if ev0 != 0U {
                    DispatchHidKey(ev0)
                }
                if ev1 != 0U {
                    DispatchHidKey(ev1)
                }
            }
            ArmHidAwait(hid)
        }
        if needPresent {
            var f0 uint64 = 0UL
            var f1 uint64 = 0UL
            var f2 uint64 = 0UL
            var f3 uint64 = 0UL
            let _ = CompositorScene.PresentCurrentDesktop(
                VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash,
                out f0,
                out f1,
                out f2,
                out f3
            )
        }
        return didWork
    }

    /// Reclaims all windows and event rings belonging to disconnected client <paramref name="clientSlot"/>.
    /// @param clientSlot Zero-based disconnected client session slot.
    public func OnClientDisconnected(clientSlot int32) void {
        if CompositorWorkspaceManager.ShellSubscriberSlot == clientSlot {
            CompositorWorkspaceManager.ShellSubscriberSlot = -1
        }
        CompositorScene.DestroyAllWindowsForSession(clientSlot)
        CompositorEventHub.ClearClient(clientSlot)
    }

    /// Shuts down the compositor scene, HID.IN input session, and GPU.VK session prior to replying to `CtrlOpShutdown`.
    /// @param host Active service host instance.
    /// @returns Total composited desktop frame count.
    public func OnShutdown(host BasaltServiceHost) uint64 {
        CloseHidSession(host)
        CompositorEventHub.ClearAll()
        CompositorScene.Shutdown()
        SceneShutDown = true
        return CompositorScene.CompositedFrames
    }

    /// Handles closure of any extra wait handle registered on <paramref name="host"/>.
    /// @param host Active service host instance.
    /// @param handle Closed extra handle.
    public func OnExtraHandleClosed(host BasaltServiceHost, handle uint64) void {
        let hid ServiceSession? = _hidSession
        if hid != nil && hid.Endpoint == handle {
            CloseHidSession(host)
        }
    }

    /// Arms one non-blocking `HidOpAwaitEvents` request on <paramref name="hid"/> so hardware HID interrupts wake UI.COMP's Event Port.
    /// @param hid Connected HID.IN service session.
    private func ArmHidAwait(hid ServiceSession) void {
        _hidReqId = _hidReqId + 1UL
        if SipServiceProtocol.SendRequestAndSignal(
            hid.Endpoint,
            hid.RingAddress,
            InputNetworkProtocol.HidOpAwaitEvents,
            0U,
            _hidReqId,
            1UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL
        ) == SipServiceProtocol.RpcOk {
            _hidAwaitInFlight = true
        }
    }

    /// Decodes a packed HID key press or release event and routes it to the compositor input pipeline.
    /// @param packedKey Packed key event (low 16 bits key code, high 16 bits modifier and release bitmask).
    private func DispatchHidKey(packedKey uint32) void {
        let isRelease = InputNetworkProtocol.IsHidKeyRelease(packedKey)
        let code = packedKey & 0xFFFFU
        let cleanMods = (packedKey >> 16) & (~InputNetworkProtocol.ModRelease)
        _hidLastMods = cleanMods
        let cleanPacked = (cleanMods << 16) | code
        let unicodeChar = if !isRelease && code >= 32U && code <= 126U {
            code
        } else {
            0U
        }
        let _ = CompositorScene.HandleKeyInput(cleanPacked, unicodeChar, isRelease)
    }

    /// Closes the active HID.IN service session and unbinds its endpoint from <paramref name="host"/>.
    /// @param host Active service host instance.
    private func CloseHidSession(host BasaltServiceHost) void {
        let hid ServiceSession? = _hidSession
        if hid != nil {
            host.RemoveWaitHandle(hid.Endpoint)
            hid.Dispose()
            _hidSession = nil
        }
        _hidAwaitInFlight = false
    }
}

/// Multi-client Ring-3 G# Vulkan desktop compositor SIP serving UI.COMP over <see cref="BasaltServiceHost"/> and zero-copy swapchain VMO rings.
public shared class CompositorProgram {
    /// Primary SIP entry point invoked by SipStart with the Supervisor control channel endpoint in slot 0.
    /// @param ctrlEp Packed Supervisor control channel endpoint handle.
    /// @param reserved Unused secondary entry argument.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(ctrlEp uint64, reserved uint64) void {
        let _ = reserved
        let host BasaltServiceHost? = BasaltServiceHost.Bootstrap(ctrlEp, 0)
        if host == nil {
            return
        }

        let interactive = (host.GrantedCapabilities & PackageCapability.UsbHid) != PackageCapability.None
        let dir ServiceSession? = host.Directory
        if !CompositorScene.Initialize(dir, interactive) {
            host.SignalFailure(
                if CompositorScene.LastInitError != 0UL {
                    CompositorScene.LastInitError
                } else {
                    0xDEAD3C10UL
                }
            )
            host.Dispose()
            return
        }

        let handler = CompositorServiceHandler(interactive)
        handler.AttachHidInput(host)
        host.SignalReady()
        host.Run(handler)
        if !handler.SceneShutDown {
            let _ = handler.OnShutdown(host)
        }
        host.Dispose()
    }
}
