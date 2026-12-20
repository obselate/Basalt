package Basalt.Sip.Compositor

import Basalt.Sdk
import Basalt.Sdk.Abi
import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Request and lifecycle handler dispatching UI.COMP client RPCs over <see cref="BasaltServiceHost"/> and Ring-0 Call 9 Event Ports.
public class CompositorServiceHandler : IServiceRequestHandler, IServiceLifecycleHandler {
    /// True once <see cref="OnShutdown"/> has torn down the compositor scene and event hub.
    public var SceneShutDown bool = false

    /// Initializes a new UI.COMP service request handler.
    public init() { }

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
            ((request.CallerCapabilities & PackageCapability.UsbHid) != PackageCapability.None)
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
            let x = uint32(a0 & 0xFFFFFFFFUL)
            let y = uint32(a0 >> 32)
            let w = uint32(a1 & 0xFFFFFFFFUL)
            let h = uint32(a1 >> 32)
            let zOrder = uint32(a2 & 0xFFFFFFFFUL)
            var winId uint32 = 0U
            status = CompositorScene.CreateWindow(slot, x, y, w, h, zOrder, fl, n0, n1, out winId)
            r0 = uint64(winId)
        } else if op == VulkanCapsuleProtocol.CompOpAttachSwapchainVmo {
            var surfVmo uint64 = 0UL
            if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out surfVmo) {
                status = SipServiceProtocol.RpcErrInvalid
            } else {
                let winId = uint32(a0 & 0xFFFFFFFFUL)
                let stride = uint32(a1 & 0xFFFFFFFFUL)
                let newW = uint32(a3 & 0xFFFFFFFFUL)
                let newH = uint32(a3 >> 32)
                status = CompositorScene.AttachSwapchainVmo(slot, winId, surfVmo, stride, a2, newW, newH)
                if status != SipServiceProtocol.RpcOk {
                    let _ = SipAbi.CapRevoke(surfVmo, 1UL)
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
        } else {
            status = SipServiceProtocol.RpcErrInvalid
        }

        return RpcReply(status, r0, r1, r2, r3)
    }

    /// Idle poll hook returning false so the compositor sleeps ticklessly on its Ring-0 Event Port.
    /// @param host Active service host instance.
    /// @returns Always false.
    public func OnPoll(host BasaltServiceHost) bool {
        let _ = host
        return false
    }

    /// Reclaims all windows and event rings belonging to disconnected client <paramref name="clientSlot"/>.
    /// @param clientSlot Zero-based disconnected client session slot.
    public func OnClientDisconnected(clientSlot int32) void {
        CompositorScene.DestroyAllWindowsForSession(clientSlot)
        CompositorEventHub.ClearClient(clientSlot)
    }

    /// Shuts down the compositor scene and GPU.VK session prior to replying to `CtrlOpShutdown`.
    /// @param host Active service host instance.
    /// @returns Total composited desktop frame count.
    public func OnShutdown(host BasaltServiceHost) uint64 {
        let _ = host
        CompositorEventHub.ClearAll()
        CompositorScene.Shutdown()
        SceneShutDown = true
        return CompositorScene.CompositedFrames
    }

    /// Handles closure of any extra wait handle registered on <paramref name="host"/>.
    /// @param host Active service host instance.
    /// @param handle Closed extra handle.
    public func OnExtraHandleClosed(host BasaltServiceHost, handle uint64) void {
        let _ = host
        let _ = handle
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

        let handler = CompositorServiceHandler()
        host.SignalReady()
        host.Run(handler)
        if !handler.SceneShutDown {
            CompositorEventHub.ClearAll()
            CompositorScene.Shutdown()
        }
        host.Dispose()
    }
}
