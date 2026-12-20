package Basalt.Sip.Compositor

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Multi-client Ring-3 G# Vulkan desktop compositor SIP serving UI.COMP over zero-copy swapchain VMO rings.
public shared class CompositorProgram {
    /// Maximum concurrent client sessions supported by COMP.EXE.
    private const MaxClients int32 = 15

    /// Maximum client RPC requests processed per session per service loop iteration to prevent starvation.
    private const MaxRequestsPerTurn int32 = 16

    /// Virtual mapping base for the 4 KB Supervisor control session ring.
    private const CtrlRingVaddr uint64 = 0x0000008001000000UL

    /// Virtual mapping base for the 4 KB Supervisor SUP.DIR directory ring.
    private const DirRingVaddr uint64 = 0x0000008001010000UL

    /// Virtual mapping base for the 4 KB WaitSetWait handle array VMO.
    private const WaitArrayVaddr uint64 = 0x0000008001020000UL

    /// Virtual mapping base for client session ring VMOs (4 KB per client).
    private const ClientRingBase uint64 = 0x0000008001100000UL

    /// Per-client session active flags.
    private var _clientActive[]uint32 = [15]uint32{}

    /// Per-client channel endpoint handles.
    private var _clientEp[]uint64 = [15]uint64{}

    /// Per-client 4 KB session ring VMO grants.
    private var _clientRingVmo[]uint64 = [15]uint64{}

    /// Primary SIP entry point invoked by SipStart with the Supervisor control channel endpoint in slot 0.
    /// @param ctrlEp Packed Supervisor control channel endpoint handle.
    /// @param reserved Unused secondary entry argument.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(ctrlEp uint64, reserved uint64) void {
        let _ = reserved
        var ctrlRingVmo uint64 = 0UL
        var dirEp uint64 = 0UL
        var dirRingVmo uint64 = 0UL
        var recvOk bool = SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ctrlRingVmo)
        if recvOk {
            recvOk = SipServiceProtocol.RecvHandleBlocking(ctrlEp, out dirEp)
        }
        if recvOk {
            recvOk = SipServiceProtocol.RecvHandleBlocking(ctrlEp, out dirRingVmo)
        }
        if !recvOk {
            CleanupBootstrap(ctrlRingVmo, dirEp, dirRingVmo, 0UL)
            return
        }

        var mapped uint64 = 0UL
        var waitVmo uint64 = 0UL
        var mapOk bool = SipAbi.VmoMap(
            0UL,
            ctrlRingVmo,
            CtrlRingVaddr,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) == 0L
        if mapOk {
            mapOk = SipAbi.VmoMap(0UL, dirRingVmo, DirRingVaddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L
        }
        if mapOk {
            mapOk = SipAbi.VmoCreate(4096UL, out waitVmo) == 0L
        }
        if mapOk {
            mapOk = SipAbi.VmoMap(0UL, waitVmo, WaitArrayVaddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L
        }
        if !mapOk {
            CleanupBootstrap(ctrlRingVmo, dirEp, dirRingVmo, waitVmo)
            return
        }

        SipAbi.MemoryFence()
        let startupDims = SipAbi.ReadU64(CtrlRingVaddr + 0x28UL)
        let startupInteractive = SipAbi.ReadU64(CtrlRingVaddr + 0x30UL)
        let reqW = uint32(startupDims & 0xFFFFFFFFUL)
        let reqH = uint32(startupDims >> 32)
        if !CompositorScene.Initialize(dirEp, DirRingVaddr, reqW, reqH, startupInteractive != 0UL) {
            SipAbi.WriteU64(CtrlRingVaddr + 0x20UL, 0xDEAD3C10UL)
            SipAbi.MemoryFence()
            let _ = SipAbi.RingSignal(ctrlEp)
            CleanupBootstrap(ctrlRingVmo, dirEp, dirRingVmo, waitVmo)
            return
        }

        SipServiceProtocol.InitSessionRing(CtrlRingVaddr, 1U)
        SipAbi.WriteU64(CtrlRingVaddr + 0x20UL, 1UL)
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(ctrlEp)

        var running = true
        var sceneShutDown = false
        while running {
            var didWork = false
            var op uint32 = 0U
            var fl uint32 = 0U
            var reqId uint64 = 0UL
            var a0 uint64 = 0UL
            var a1 uint64 = 0UL
            var a2 uint64 = 0UL
            var a3 uint64 = 0UL
            var n0 uint64 = 0UL
            var n1 uint64 = 0UL
            while SipServiceProtocol.TryPopRequest(
                CtrlRingVaddr,
                out op,
                out fl,
                out reqId,
                out a0,
                out a1,
                out a2,
                out a3,
                out n0,
                out n1
            ) {
                didWork = true
                if op == SipServiceProtocol.CtrlOpAcceptClient {
                    let st = AcceptClientSession(ctrlEp)
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        ctrlEp,
                        CtrlRingVaddr,
                        st,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                } else if op == SipServiceProtocol.CtrlOpShutdown {
                    CloseAllClients()
                    CompositorEventHub.ClearAll()
                    CompositorScene.Shutdown()
                    sceneShutDown = true
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        ctrlEp,
                        CtrlRingVaddr,
                        SipServiceProtocol.RpcOk,
                        reqId,
                        CompositorScene.CompositedFrames,
                        CompositorScene.LastFrameHash,
                        uint64(CompositorScene.GpuReconnectCount),
                        0UL
                    )
                    running = false
                    break
                } else {
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        ctrlEp,
                        CtrlRingVaddr,
                        SipServiceProtocol.RpcErrInvalid,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                }
            }

            if !running {
                break
            }

            var c int32 = 0
            while c < MaxClients {
                if _clientActive[c] != 0U {
                    if SipAbi.FastChannelPoll(_clientEp[c]) == -10L {
                        CloseClientSlot(c)
                        didWork = true
                    } else if ProcessClientRequests(c) {
                        didWork = true
                    }
                }
                c = c + 1
            }

            if didWork {
                continue
            }

            var waitCount uint64 = 0UL
            SipAbi.WriteU64(WaitArrayVaddr + (waitCount * 8UL), ctrlEp)
            waitCount = waitCount + 1UL
            c = 0
            while c < MaxClients {
                if _clientActive[c] != 0U {
                    SipAbi.WriteU64(WaitArrayVaddr + (waitCount * 8UL), _clientEp[c])
                    waitCount = waitCount + 1UL
                }
                c = c + 1
            }
            SipAbi.MemoryFence()

            var signaledIdx uint64 = 0UL
            let wSt = SipAbi.WaitSetWait(waitVmo, 0UL, waitCount, SipAbi.WaitAny, SipAbi.NoDeadline, out signaledIdx)
            if wSt == -10L {
                CleanupClosedClients()
                var ctrlPoll uint64 = 0UL
                if SipAbi.WaitSetWait(0UL, ctrlEp, 1UL, SipAbi.WaitAny, 0UL, out ctrlPoll) == -10L {
                    break
                }
            } else if wSt != 0L {
                break
            }
        }

        if !sceneShutDown {
            CloseAllClients()
            CompositorEventHub.ClearAll()
            CompositorScene.Shutdown()
        }
        CleanupBootstrap(ctrlRingVmo, dirEp, dirRingVmo, waitVmo)
    }

    /// Accepts a linearly transferred UI.COMP client session endpoint and 4 KB ring grant from Supervisor.
    /// @param ctrlEp Control channel endpoint receiving the two handles.
    /// @returns RpcOk on success, or a negative RPC error code.
    private func AcceptClientSession(ctrlEp uint64) int32 {
        var cliEp uint64 = 0UL
        var ringVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out cliEp) {
            return SipServiceProtocol.RpcErrInvalid
        }
        if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ringVmo) {
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            return SipServiceProtocol.RpcErrInvalid
        }

        var slot int32 = -1
        var i int32 = 0
        while i < MaxClients {
            if _clientActive[i] == 0U {
                slot = i
                break
            }
            i = i + 1
        }
        if slot < 0 {
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrNoSpace
        }

        let ringAddr = ClientRingBase + (uint64(slot) * 4096UL)
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, ringVmo, ringAddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }

        _clientActive[slot] = 1U
        _clientEp[slot] = cliEp
        _clientRingVmo[slot] = ringVmo
        return SipServiceProtocol.RpcOk
    }

    /// Processes up to MaxRequestsPerTurn pending UI.COMP RPC requests queued by client session <paramref name="slot"/>.
    /// @param slot Zero-based client session slot index (0..14).
    /// @returns True when at least one request was processed.
    private func ProcessClientRequests(slot int32) bool {
        let ep = _clientEp[slot]
        let ring = ClientRingBase + (uint64(slot) * 4096UL)
        var handled = false
        var processed int32 = 0

        var op uint32 = 0U
        var fl uint32 = 0U
        var reqId uint64 = 0UL
        var a0 uint64 = 0UL
        var a1 uint64 = 0UL
        var a2 uint64 = 0UL
        var a3 uint64 = 0UL
        var n0 uint64 = 0UL
        var n1 uint64 = 0UL
        while processed < MaxRequestsPerTurn && SipServiceProtocol.TryPopRequest(
            ring,
            out op,
            out fl,
            out reqId,
            out a0,
            out a1,
            out a2,
            out a3,
            out n0,
            out n1
        ) {
            handled = true
            processed = processed + 1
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
                let presentFlags = if fl == 0U {
                    VulkanCapsuleProtocol.PresentFlagMirrorGop
                } else {
                    fl
                }
                status = CompositorScene.PresentDesktop(
                    slot,
                    winId,
                    presentFlags,
                    a1,
                    a2,
                    out r0,
                    out r1,
                    out r2,
                    out r3
                )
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
                var focusedId uint32 = 0U
                var topZ uint32 = 0U
                var hitWinId uint32 = 0U
                var closedWinId uint32 = 0U
                status = CompositorScene.HandlePointerInput(
                    uint32(a0 & 0xFFFFFFFFUL),
                    uint32(a0 >> 32),
                    uint32(a1 & 0xFFFFFFFFUL),
                    out focusedId,
                    out topZ,
                    out hitWinId,
                    out closedWinId
                )
                r0 = uint64(focusedId)
                r1 = uint64(topZ)
                r2 = (uint64(CompositorScene.CursorY) << 32) | uint64(CompositorScene.CursorX)
                r3 = (uint64(closedWinId) << 32) | uint64(hitWinId)
            } else if op == VulkanCapsuleProtocol.CompOpListWindows {
                var listVmo uint64 = 0UL
                if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out listVmo) {
                    status = SipServiceProtocol.RpcErrInvalid
                } else {
                    status = CompositorScene.ListWindows(listVmo, out r0)
                }
            } else if op == VulkanCapsuleProtocol.CompOpFocusWindow {
                status = CompositorScene.FocusWindow(uint32(a0 & 0xFFFFFFFFUL), out r0)
            } else if op == VulkanCapsuleProtocol.CompOpMoveWindow {
                status = CompositorScene.MoveWindow(
                    uint32(a0 & 0xFFFFFFFFUL),
                    uint32(a1 & 0xFFFFFFFFUL),
                    uint32(a1 >> 32)
                )
            } else if op == VulkanCapsuleProtocol.CompOpResizeWindow {
                status = CompositorScene.ResizeWindow(
                    uint32(a0 & 0xFFFFFFFFUL),
                    uint32(a1 & 0xFFFFFFFFUL),
                    uint32(a1 >> 32)
                )
            } else if op == VulkanCapsuleProtocol.CompOpCloseWindow {
                status = CompositorScene.DestroyWindow(-1, uint32(a0 & 0xFFFFFFFFUL))
            } else if op == VulkanCapsuleProtocol.CompOpPresentDesktop {
                let presentFlags = if fl == 0U {
                    VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash
                } else {
                    fl
                }
                status = CompositorScene.PresentCurrentDesktop(presentFlags, out r0, out r1, out r2, out r3)
            } else if op == VulkanCapsuleProtocol.CompOpQueryDesktopGeometry {
                r0 = (uint64(CompositorScene.ActiveHeight) << 32) | uint64(CompositorScene.ActiveWidth)
                r1 = uint64(CompositorScene.UiScale)
                r2 = (uint64(CompositorScene.CursorY) << 32) | uint64(CompositorScene.CursorX)
                r3 = uint64(CompositorScene.FocusedWindowId)
            } else if op == VulkanCapsuleProtocol.CompOpKeyInput {
                let packedKey = uint32(a0 & 0xFFFFFFFFUL)
                let unicodeChar = uint32(a1 & 0xFFFFFFFFUL)
                let isRelease = (fl & VulkanCapsuleProtocol.CompKeyFlagRelease) != 0U
                status = CompositorScene.HandleKeyInput(packedKey, unicodeChar, isRelease)
                r0 = uint64(CompositorScene.FocusedWindowId)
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
                status = CompositorScene.SetWindowTitle(slot, uint32(a0 & 0xFFFFFFFFUL), a1, a2)
            } else if op == VulkanCapsuleProtocol.CompOpSetTheme {
                status = CompositorScene.SetTheme(uint32(a0 & 0xFFFFFFFFUL))
            } else {
                status = SipServiceProtocol.RpcErrInvalid
            }

            let _ = SipServiceProtocol.PushResponseAndSignal(ep, ring, status, reqId, r0, r1, r2, r3)
        }
        return handled
    }

    /// Polls active client endpoints and reclaims windows and handles for any disconnected client.
    private func CleanupClosedClients() void {
        var i int32 = 0
        while i < MaxClients {
            if _clientActive[i] != 0U {
                var idx uint64 = 0UL
                if SipAbi.WaitSetWait(0UL, _clientEp[i], 1UL, SipAbi.WaitAny, 0UL, out idx) == -10L {
                    CloseClientSlot(i)
                }
            }
            i = i + 1
        }
    }

    /// Closes all active client sessions cleanly.
    private func CloseAllClients() void {
        var i int32 = 0
        while i < MaxClients {
            if _clientActive[i] != 0U {
                CloseClientSlot(i)
            }
            i = i + 1
        }
    }

    /// Closes one client session slot and destroys any windows owned by it.
    /// @param slot Zero-based client session slot index.
    private func CloseClientSlot(slot int32) void {
        CompositorScene.DestroyAllWindowsForSession(slot)
        CompositorEventHub.ClearClient(slot)
        if _clientEp[slot] != 0UL {
            let _ = SipAbi.CapRevoke(_clientEp[slot], 0UL)
            _clientEp[slot] = 0UL
        }
        if _clientRingVmo[slot] != 0UL {
            let ringAddr = ClientRingBase + (uint64(slot) * 4096UL)
            let _ = SipAbi.VmoUnmap(0UL, _clientRingVmo[slot], ringAddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_clientRingVmo[slot], 1UL)
            _clientRingVmo[slot] = 0UL
        }
        _clientActive[slot] = 0U
    }

    /// Unmaps and closes all bootstrap control, directory, and wait-set handles.
    /// @param ctrlRingVmo Supervisor control ring VMO grant.
    /// @param dirEp Supervisor directory channel endpoint handle.
    /// @param dirRingVmo Supervisor directory ring VMO grant.
    /// @param waitVmo Local 4 KB WaitSetWait handle array VMO.
    private func CleanupBootstrap(ctrlRingVmo uint64, dirEp uint64, dirRingVmo uint64, waitVmo uint64) void {
        if waitVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, waitVmo, WaitArrayVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(waitVmo, 1UL)
        }
        if dirEp != 0UL {
            let _ = SipAbi.CapRevoke(dirEp, 0UL)
        }
        if dirRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, dirRingVmo, DirRingVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(dirRingVmo, 1UL)
        }
        if ctrlRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, ctrlRingVmo, CtrlRingVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
        }
    }
}
