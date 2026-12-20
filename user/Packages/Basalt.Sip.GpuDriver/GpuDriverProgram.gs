package Basalt.Sip.GpuDriver

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Multi-client Ring-3 G# Vulkan GPU driver capsule serving GPU.VK over zero-copy session rings, VT-d DMA, MSI-X, and GOP WC scanout.
public shared class GpuDriverProgram {
    /// Maximum concurrent client sessions supported by GPUDRV.EXE.
    private const MaxClients int32 = 15

    /// Maximum client RPC requests processed per session per service loop iteration to prevent starvation.
    private const MaxRequestsPerTurn int32 = 16

    /// Maximum concurrently registered Vulkan timeline semaphore VMOs.
    private const MaxTimelines int32 = 64

    /// Virtual mapping base for the 4 KB Supervisor control session ring.
    private const CtrlRingVaddr uint64 = 0x0000008001000000UL

    /// Virtual mapping base for the 4 KB WaitSetWait handle array VMO.
    private const WaitArrayVaddr uint64 = 0x0000008001010000UL

    /// Virtual mapping base for client session ring VMOs (4 KB per client).
    private const ClientRingBase uint64 = 0x0000008001100000UL

    /// Virtual mapping base for per-session Vulkan command buffer VMOs (64 KB per client).
    private const ClientCmdBase uint64 = 0x0000008001200000UL

    /// Virtual mapping base for shared 4 KB Vulkan timeline semaphore VMOs (4 KB per semaphore).
    private const TimelineBase uint64 = 0x0000008001300000UL

    /// Per-client session active flags.
    private var _clientActive[]uint32 = [15]uint32{}

    /// Per-client channel endpoint handles.
    private var _clientEp[]uint64 = [15]uint64{}

    /// Per-client 4 KB session ring VMO grants.
    private var _clientRingVmo[]uint64 = [15]uint64{}

    /// Per-client registered command buffer VMO grants.
    private var _clientCmdVmo[]uint64 = [15]uint64{}

    /// Per-client registered command buffer byte lengths.
    private var _clientCmdBytes[]uint64 = [15]uint64{}

    /// Per-timeline semaphore active flags.
    private var _tlActive[]uint32 = [64]uint32{}

    /// Per-timeline semaphore owning client session indices.
    private var _tlOwner[]int32 = [64]int32{}

    /// Per-timeline semaphore 4 KB shared VMO grants.
    private var _tlVmo[]uint64 = [64]uint64{}

    /// Cumulative presented frame count across all clients.
    private var _presentedFrames uint64 = 0UL

    /// Primary SIP entry point invoked by SipStart with the Supervisor control channel endpoint in slot 0.
    /// @param ctrlEp Packed Supervisor control channel endpoint handle.
    /// @param reserved Unused secondary entry argument.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(ctrlEp uint64, reserved uint64) void {
        let _ = reserved
        var ctrlRingVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ctrlRingVmo) {
            return
        }

        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, ctrlRingVmo, CtrlRingVaddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
            return
        }

        SipAbi.MemoryFence()
        let hasDevCap = SipAbi.ReadU64(CtrlRingVaddr + 0x08UL)
        let gopByteLen = SipAbi.ReadU64(CtrlRingVaddr + 0x20UL)
        let gopDims = SipAbi.ReadU64(CtrlRingVaddr + 0x28UL)
        let gopFmtStride = SipAbi.ReadU64(CtrlRingVaddr + 0x30UL)
        let hasVendorDevCap = SipAbi.ReadU64(CtrlRingVaddr + 0x38UL)
        let vendorIdsAndMsix = SipAbi.ReadU64(CtrlRingVaddr + 0x40UL)
        let vendorMmioBar = SipAbi.ReadU64(CtrlRingVaddr + 0x48UL)
        let vendorVramBar = SipAbi.ReadU64(CtrlRingVaddr + 0x50UL)
        let vendorBar0Phys = SipAbi.ReadU64(CtrlRingVaddr + 0x58UL)
        let gopPhysBase = SipAbi.ReadU64(CtrlRingVaddr + 0x60UL)
        let gopWidth = uint32(gopDims & 0xFFFFFFFFUL)
        let gopHeight = uint32(gopDims >> 32)
        let gopStride = uint32(gopFmtStride & 0xFFFFFFFFUL)
        let gopFormat = uint32(gopFmtStride >> 32)

        var devCap uint64 = 0UL
        if hasDevCap != 0UL {
            if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out devCap) {
                SignalFailureAndCleanup(ctrlEp, ctrlRingVmo, 0UL, 0xDEAD3C01UL)
                return
            }
        }

        var vendorDevCap uint64 = 0UL
        if hasVendorDevCap != 0UL {
            if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out vendorDevCap) {
                if devCap != 0UL {
                    let _ = SipAbi.CapRevoke(devCap, 0UL)
                }
                SignalFailureAndCleanup(ctrlEp, ctrlRingVmo, 0UL, 0xDEAD3C05UL)
                return
            }
        }

        var gopVmo uint64 = 0UL
        if gopByteLen > 0UL {
            if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out gopVmo) {
                if devCap != 0UL {
                    let _ = SipAbi.CapRevoke(devCap, 0UL)
                }
                if vendorDevCap != 0UL {
                    let _ = SipAbi.CapRevoke(vendorDevCap, 0UL)
                }
                SignalFailureAndCleanup(ctrlEp, ctrlRingVmo, 0UL, 0xDEAD3C02UL)
                return
            }
        }

        var waitVmo uint64 = 0UL
        var waitOk bool = SipAbi.VmoCreate(4096UL, out waitVmo) == 0L
        if waitOk {
            waitOk = SipAbi.VmoMap(0UL, waitVmo, WaitArrayVaddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L
        }
        if !waitOk {
            if devCap != 0UL {
                let _ = SipAbi.CapRevoke(devCap, 0UL)
            }
            if vendorDevCap != 0UL {
                let _ = SipAbi.CapRevoke(vendorDevCap, 0UL)
            }
            if gopVmo != 0UL {
                let _ = SipAbi.CapRevoke(gopVmo, 1UL)
            }
            SignalFailureAndCleanup(ctrlEp, ctrlRingVmo, waitVmo, 0xDEAD3C03UL)
            return
        }

        if vendorDevCap != 0UL {
            if !VendorPcieGpuDevice.Initialize(
                vendorDevCap,
                vendorIdsAndMsix,
                vendorMmioBar,
                vendorVramBar,
                vendorBar0Phys,
                gopPhysBase,
                gopWidth,
                gopHeight,
                gopStride,
                gopFormat
            ) {
                let vErr = if VendorPcieGpuDevice.LastInitError != 0UL {
                    VendorPcieGpuDevice.LastInitError
                } else {
                    0xDEAD3C60UL
                }
                VendorPcieGpuDevice.ShutdownHardware()
                if devCap != 0UL {
                    let _ = SipAbi.CapRevoke(devCap, 0UL)
                }
                if gopVmo != 0UL {
                    let _ = SipAbi.CapRevoke(gopVmo, 1UL)
                }
                SignalFailureAndCleanup(ctrlEp, ctrlRingVmo, waitVmo, vErr)
                return
            }
        }

        let virtioOk = VirtioGpuDevice.Initialize(devCap, gopVmo, gopByteLen, gopWidth, gopHeight, gopStride, gopFormat)
        if !virtioOk && !VendorPcieGpuDevice.IsActive {
            let errCode = if VirtioGpuDevice.LastInitError != 0UL {
                VirtioGpuDevice.LastInitError
            } else {
                0xDEAD3C04UL
            }
            VirtioGpuDevice.ShutdownHardware()
            VendorPcieGpuDevice.ShutdownHardware()
            SignalFailureAndCleanup(ctrlEp, ctrlRingVmo, waitVmo, errCode)
            return
        }

        let startupBackend = if VirtioGpuDevice.BackendKind != VulkanCapsuleProtocol.GpuBackendVirtioVtd &&
            VendorPcieGpuDevice.IsActive {
            VulkanCapsuleProtocol.GpuBackendVendorPcie
        } else {
            VirtioGpuDevice.BackendKind
        }

        _presentedFrames = 0UL
        SipServiceProtocol.InitSessionRing(CtrlRingVaddr, 1U)
        SipAbi.WriteU64(CtrlRingVaddr + 0x20UL, 1UL)
        SipAbi.WriteU64(CtrlRingVaddr + 0x28UL, uint64(startupBackend))
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(ctrlEp)

        var running = true
        var hardwareShutDown = false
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
                    VulkanCommandProcessor.UnregisterAllForSession(-1)
                    CloseAllTimelines(-1)
                    VendorPcieGpuDevice.ShutdownHardware()
                    VirtioGpuDevice.ShutdownHardware()
                    hardwareShutDown = true
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        ctrlEp,
                        CtrlRingVaddr,
                        SipServiceProtocol.RpcOk,
                        reqId,
                        _presentedFrames,
                        VirtioGpuDevice.DmaCmdCount + VendorPcieGpuDevice.HwBlitCount,
                        VirtioGpuDevice.MsixIrqCount,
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

        if !hardwareShutDown {
            CloseAllClients()
            VulkanCommandProcessor.UnregisterAllForSession(-1)
            CloseAllTimelines(-1)
            VendorPcieGpuDevice.ShutdownHardware()
            VirtioGpuDevice.ShutdownHardware()
        }
        let _ = SipAbi.VmoUnmap(0UL, waitVmo, WaitArrayVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(waitVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, ctrlRingVmo, CtrlRingVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
    }

    /// Writes a diagnostic failure code into the control ring, signals Supervisor, and cleans up bootstrap handles.
    /// @param ctrlEp Control channel endpoint.
    /// @param ctrlRingVmo Control ring VMO grant.
    /// @param waitVmo Optional wait-array VMO handle.
    /// @param code Diagnostic failure code.
    private func SignalFailureAndCleanup(ctrlEp uint64, ctrlRingVmo uint64, waitVmo uint64, code uint64) void {
        SipAbi.WriteU64(CtrlRingVaddr + 0x20UL, code)
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(ctrlEp)
        if waitVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, waitVmo, WaitArrayVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(waitVmo, 1UL)
        }
        let _ = SipAbi.VmoUnmap(0UL, ctrlRingVmo, CtrlRingVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
    }

    /// Accepts a linearly transferred client session endpoint and 4 KB session ring grant from Supervisor.
    /// @param ctrlEp Control channel endpoint receiving the two handles.
    /// @returns RpcOk on success, or an explicit error code.
    private func AcceptClientSession(ctrlEp uint64) int32 {
        var clientEp uint64 = 0UL
        var ringVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out clientEp) {
            return SipServiceProtocol.RpcErrInvalid
        }
        if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ringVmo) {
            let _ = SipAbi.CapRevoke(clientEp, 0UL)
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
            let _ = SipAbi.CapRevoke(clientEp, 0UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrNoSpace
        }

        let ringVaddr = ClientRingBase + (uint64(slot) * 4096UL)
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, ringVmo, ringVaddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(clientEp, 0UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }

        _clientActive[slot] = 1U
        _clientEp[slot] = clientEp
        _clientRingVmo[slot] = ringVmo
        _clientCmdVmo[slot] = 0UL
        _clientCmdBytes[slot] = 0UL
        return SipServiceProtocol.RpcOk
    }

    /// Processes up to MaxRequestsPerTurn pending GPU.VK RPC requests queued by client session <paramref name="slot"/>.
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

            if op == VulkanCapsuleProtocol.VkOpQueryPhysicalDevice {
                if VirtioGpuDevice.BackendKind != VulkanCapsuleProtocol.GpuBackendVirtioVtd &&
                    VendorPcieGpuDevice
                    .IsActive {
                    r0 = (uint64(VendorPcieGpuDevice.DeviceId) << 16) | uint64(VendorPcieGpuDevice.VendorId)
                    r1 = uint64(VulkanCapsuleProtocol.GpuBackendVendorPcie)
                    r2 = (uint64(VirtioGpuDevice.DisplayHeight) << 32) | uint64(VirtioGpuDevice.DisplayWidth)
                    r3 = VendorPcieGpuDevice.HwBlitCount
                } else {
                    r0 = (uint64(VirtioGpuDevice.DeviceId) << 16) | uint64(VirtioGpuDevice.VendorId)
                    r1 = (uint64(VirtioGpuDevice.NegotiatedFeaturesWord1) << 32) | uint64(VirtioGpuDevice.BackendKind)
                    r2 = (uint64(VirtioGpuDevice.DisplayHeight) << 32) | uint64(VirtioGpuDevice.DisplayWidth)
                    r3 = (VirtioGpuDevice.MsixIrqCount << 32) | (VirtioGpuDevice.DmaCmdCount & 0xFFFFFFFFUL)
                }
            } else if op == VulkanCapsuleProtocol.VkOpQueryVendorGpu {
                if !VendorPcieGpuDevice.IsActive {
                    status = SipServiceProtocol.RpcErrNotFound
                } else {
                    r0 = (uint64(VendorPcieGpuDevice.DeviceId) << 16) | uint64(VendorPcieGpuDevice.VendorId)
                    r1 = (VendorPcieGpuDevice.MmioMappedBytes << 32) | (
                        VendorPcieGpuDevice.VramMappedBytes & 0xFFFFFFFFUL
                    )
                    r2 = VendorPcieGpuDevice.HwBlitCount
                    r3 = VendorPcieGpuDevice.ComputeScanoutHash()
                }
            } else if op == VulkanCapsuleProtocol.VkOpRegisterImageVmo {
                var imgVmo uint64 = 0UL
                if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out imgVmo) {
                    status = SipServiceProtocol.RpcErrInvalid
                } else {
                    let w = uint32(a0 & 0xFFFFFFFFUL)
                    let h = uint32(a0 >> 32)
                    let stride = uint32(a1 & 0xFFFFFFFFUL)
                    let fmt = uint32(a1 >> 32)
                    if fmt != VulkanCapsuleProtocol.VkFormatB8G8R8A8Unorm &&
                        fmt != VulkanCapsuleProtocol.VkFormatR8Unorm {
                        let _ = SipAbi.CapRevoke(imgVmo, 1UL)
                        status = SipServiceProtocol.RpcErrInvalid
                    } else {
                        var imgId uint32 = 0U
                        var iova uint64 = 0UL
                        status = VulkanCommandProcessor.RegisterImage(
                            slot,
                            imgVmo,
                            w,
                            h,
                            stride,
                            fmt,
                            a2,
                            out imgId,
                            out iova
                        )
                        if status != SipServiceProtocol.RpcOk {
                            let _ = SipAbi.CapRevoke(imgVmo, 1UL)
                        } else {
                            r0 = uint64(imgId)
                            r1 = iova
                        }
                    }
                }
            } else if op == VulkanCapsuleProtocol.VkOpUnregisterImageVmo {
                status = VulkanCommandProcessor.UnregisterImage(slot, uint32(a0 & 0xFFFFFFFFUL))
            } else if op == VulkanCapsuleProtocol.VkOpRegisterCommandVmo {
                status = HandleRegisterCommandVmo(slot, ep, a0)
            } else if op == VulkanCapsuleProtocol.VkOpCreateTimelineSemaphore {
                var tlId uint32 = 0U
                status = HandleCreateTimeline(slot, ep, a0, out tlId)
                r0 = uint64(tlId)
            } else if op == VulkanCapsuleProtocol.VkOpDestroyTimelineSemaphore {
                status = HandleDestroyTimeline(slot, uint32(a0 & 0xFFFFFFFFUL))
            } else if op == VulkanCapsuleProtocol.VkOpSubmitCommandBuffer {
                status = HandleSubmitCommandBuffer(slot, fl, a0, a1, a2, a3, out r0, out r1)
            } else if op == VulkanCapsuleProtocol.VkOpPresentScanout {
                status = HandlePresentScanout(slot, a0, a1, a2, a3, n0, out r0, out r1, out r2, out r3)
            } else if op == VulkanCapsuleProtocol.VkOpInjectCrashForTest && a0 == SipServiceProtocol.CrashInjectMagic {
                SipAbi.WriteU64(0UL, 0xDEAD3C99UL)
            } else {
                status = SipServiceProtocol.RpcErrInvalid
            }

            let _ = SipServiceProtocol.PushResponseAndSignal(ep, ring, status, reqId, r0, r1, r2, r3)
        }
        return handled
    }

    /// Maps a per-session read-only Vulkan command buffer VMO grant (4 KB to 64 KB).
    /// @param slot Zero-based client session index.
    /// @param ep Client channel endpoint receiving the VMO grant.
    /// @param byteLen Page-aligned byte length of the command buffer VMO.
    /// @returns RpcOk on success, or a negative RPC error code.
    private func HandleRegisterCommandVmo(slot int32, ep uint64, byteLen uint64) int32 {
        var cmdVmo uint64 = 0UL
        if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out cmdVmo) {
            return SipServiceProtocol.RpcErrInvalid
        }
        if byteLen < 4096UL || byteLen > 65536UL || (byteLen & 4095UL) != 0UL {
            let _ = SipAbi.CapRevoke(cmdVmo, 1UL)
            return SipServiceProtocol.RpcErrInvalid
        }

        let mapAddr = ClientCmdBase + (uint64(slot) * 65536UL)
        if _clientCmdVmo[slot] != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _clientCmdVmo[slot], mapAddr, 0UL, _clientCmdBytes[slot])
            let _ = SipAbi.CapRevoke(_clientCmdVmo[slot], 1UL)
            _clientCmdVmo[slot] = 0UL
            _clientCmdBytes[slot] = 0UL
        }

        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, cmdVmo, mapAddr, 0UL, byteLen, SipAbi.ProtRead, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(cmdVmo, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        _clientCmdVmo[slot] = cmdVmo
        _clientCmdBytes[slot] = byteLen
        return SipServiceProtocol.RpcOk
    }

    /// Maps a client-transferred 4 KB Vulkan timeline semaphore VMO grant and initializes its counter.
    /// @param slot Owning client session index.
    /// @param ep Client channel endpoint receiving the 4 KB VMO grant.
    /// @param initialValue Initial monotonic 64-bit timeline counter value.
    /// @param outTimelineId Receives the one-based timeline semaphore identifier (1..64).
    /// @returns RpcOk on success, or a negative RPC error code.
    private func HandleCreateTimeline(slot int32, ep uint64, initialValue uint64, out outTimelineId uint32) int32 {
        outTimelineId = 0U
        var tlVmo uint64 = 0UL
        if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out tlVmo) {
            return SipServiceProtocol.RpcErrInvalid
        }

        var idx int32 = -1
        var i int32 = 0
        while i < MaxTimelines {
            if _tlActive[i] == 0U {
                idx = i
                break
            }
            i = i + 1
        }
        if idx < 0 {
            let _ = SipAbi.CapRevoke(tlVmo, 1UL)
            return SipServiceProtocol.RpcErrNoSpace
        }

        let mapAddr = TimelineBase + (uint64(idx) * 4096UL)
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, tlVmo, mapAddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(tlVmo, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }

        SipAbi.WriteU64(mapAddr + 0x00UL, initialValue)
        SipAbi.MemoryFence()
        _tlActive[idx] = 1U
        _tlOwner[idx] = slot
        _tlVmo[idx] = tlVmo
        outTimelineId = uint32(idx + 1)
        return SipServiceProtocol.RpcOk
    }

    /// Unmaps and closes one timeline semaphore slot owned by <paramref name="slot"/>.
    /// @param slot Calling client session index, or -1 for shutdown.
    /// @param timelineId One-based timeline semaphore identifier (1..8).
    /// @returns RpcOk on success, or a negative RPC error code.
    private func HandleDestroyTimeline(slot int32, timelineId uint32) int32 {
        if timelineId == 0U || timelineId > uint32(MaxTimelines) {
            return SipServiceProtocol.RpcErrInvalid
        }
        let idx = int32(timelineId - 1U)
        if _tlActive[idx] == 0U {
            return SipServiceProtocol.RpcErrNotFound
        }
        if slot >= 0 && _tlOwner[idx] != slot {
            return SipServiceProtocol.RpcErrDenied
        }
        let mapAddr = TimelineBase + (uint64(idx) * 4096UL)
        if _tlVmo[idx] != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _tlVmo[idx], mapAddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_tlVmo[idx], 1UL)
        }
        _tlActive[idx] = 0U
        _tlOwner[idx] = -1
        _tlVmo[idx] = 0UL
        return SipServiceProtocol.RpcOk
    }

    /// Executes a validated Vulkan command stream with optional timeline semaphore wait and signal advancement.
    /// @param slot Calling client session index.
    /// @param submitFlags Submission flags bitmask (SubmitFlagSkipHash skips full-target digest computation).
    /// @param offsetAndLen Low 32 bits command byte offset, high 32 bits command byte length.
    /// @param waitAndSignalIds Low 32 bits wait timeline ID, high 32 bits signal timeline ID.
    /// @param waitValue Minimum counter value required on the wait timeline semaphore.
    /// @param signalValue New monotonic counter value written to the signal timeline semaphore.
    /// @param outCmdCount Receives the number of executed Vulkan commands.
    /// @param outTargetHash Receives the 64-bit FNV-1a digest of the rendered target image, or 0 when skipped.
    /// @returns RpcOk on success, or a negative RPC error code.
    private func HandleSubmitCommandBuffer(
        slot int32,
        submitFlags uint32,
        offsetAndLen uint64,
        waitAndSignalIds uint64,
        waitValue uint64,
        signalValue uint64,
        out outCmdCount uint64,
        out outTargetHash uint64
    ) int32 {
        outCmdCount = 0UL
        outTargetHash = 0UL
        if _clientCmdVmo[slot] == 0UL {
            return SipServiceProtocol.RpcErrInvalid
        }

        let cmdOff = offsetAndLen & 0xFFFFFFFFUL
        let cmdLen = offsetAndLen >> 32
        if cmdLen == 0UL || cmdOff > _clientCmdBytes[slot] || cmdLen > (_clientCmdBytes[slot] - cmdOff) {
            return SipServiceProtocol.RpcErrInvalid
        }

        let waitTlId = uint32(waitAndSignalIds & 0xFFFFFFFFUL)
        let sigTlId = uint32(waitAndSignalIds >> 32)
        if waitTlId != 0U {
            if !CheckTimelineSatisfied(slot, waitTlId, waitValue) {
                return SipServiceProtocol.RpcErrInvalid
            }
        }
        if sigTlId != 0U {
            if !ValidateTimelineOwned(slot, sigTlId) {
                return SipServiceProtocol.RpcErrDenied
            }
        }

        let cmdAddr = ClientCmdBase + (uint64(slot) * 65536UL) + cmdOff
        let computeHash = (submitFlags & VulkanCapsuleProtocol.SubmitFlagSkipHash) == 0U
        let execSt = VulkanCommandProcessor.ExecuteCommandStream(
            slot,
            cmdAddr,
            cmdLen,
            computeHash,
            out outCmdCount,
            out outTargetHash
        )
        if execSt != SipServiceProtocol.RpcOk {
            return execSt
        }

        if sigTlId != 0U {
            AdvanceTimeline(sigTlId, signalValue)
        }
        return SipServiceProtocol.RpcOk
    }

    /// Presents a registered image VMO to virtio-gpu-pci DMA and or UEFI GOP WC scanout and advances an optional timeline semaphore.
    /// @param slot Calling client session index.
    /// @param imgAndFlags Low 32 bits image ID, high 32 bits present flags.
    /// @param xyPacked Low 32 bits dirty X, high 32 bits dirty Y.
    /// @param whPacked Low 32 bits dirty width, high 32 bits dirty height.
    /// @param signalValue Optional timeline value to publish upon present completion.
    /// @param signalTlIdWord Optional one-based timeline semaphore identifier in low 32 bits.
    /// @param outFrameSeq Receives cumulative presented frame count.
    /// @param outFrameHash Receives the 64-bit FNV-1a digest of the presented image.
    /// @param outDmaCmds Receives cumulative hardware VirtIO GPU DMA command count.
    /// @param outMsixIrqs Receives cumulative hardware MSI-X interrupt count.
    /// @returns RpcOk on success, or a negative RPC error code.
    private func HandlePresentScanout(
        slot int32,
        imgAndFlags uint64,
        xyPacked uint64,
        whPacked uint64,
        signalValue uint64,
        signalTlIdWord uint64,
        out outFrameSeq uint64,
        out outFrameHash uint64,
        out outDmaCmds uint64,
        out outMsixIrqs uint64
    ) int32 {
        outFrameSeq = 0UL
        outFrameHash = 0UL
        outDmaCmds = VirtioGpuDevice.DmaCmdCount
        outMsixIrqs = VirtioGpuDevice.MsixIrqCount

        let imgId = uint32(imgAndFlags & 0xFFFFFFFFUL)
        let flags = uint32(imgAndFlags >> 32)
        if imgId == 0U || imgId > uint32(VulkanCommandProcessor.MaxImages) {
            return SipServiceProtocol.RpcErrInvalid
        }
        let imgSlot = int32(imgId - 1U)
        if VulkanCommandProcessor.Active[imgSlot] == 0U ||
            VulkanCommandProcessor.OwnerSession[imgSlot] != slot ||
            VulkanCommandProcessor.ImageFormat[imgSlot] != VulkanCapsuleProtocol.VkFormatB8G8R8A8Unorm {
            return SipServiceProtocol.RpcErrDenied
        }

        let sigTlId = uint32(signalTlIdWord & 0xFFFFFFFFUL)
        if sigTlId != 0U && !ValidateTimelineOwned(slot, sigTlId) {
            return SipServiceProtocol.RpcErrDenied
        }

        let imgW = VulkanCommandProcessor.Width[imgSlot]
        let imgH = VulkanCommandProcessor.Height[imgSlot]
        let stride = VulkanCommandProcessor.StrideBytes[imgSlot]
        let srcVaddr = VulkanCommandProcessor.MappedVirt[imgSlot]

        let dx = uint32(xyPacked & 0xFFFFFFFFUL)
        let dy = uint32(xyPacked >> 32)
        var dw = uint32(whPacked & 0xFFFFFFFFUL)
        var dh = uint32(whPacked >> 32)
        if dw == 0U {
            dw = imgW
        }
        if dh == 0U {
            dh = imgH
        }
        if dx >= imgW ||
            dy >= imgH ||
            (uint64(dx) + uint64(dw)) > uint64(imgW) ||
            (uint64(dy) + uint64(dh)) > uint64(imgH) {
            return SipServiceProtocol.RpcErrInvalid
        }

        let forceGopOnly = (flags & VulkanCapsuleProtocol.PresentFlagForceGopOnly) != 0U
        let mirrorGop = (flags & VulkanCapsuleProtocol.PresentFlagMirrorGop) != 0U
        let skipHash = (flags & VulkanCapsuleProtocol.PresentFlagSkipHash) != 0U

        if VirtioGpuDevice.BackendKind == VulkanCapsuleProtocol.GpuBackendVirtioVtd && !forceGopOnly {
            let resId = VulkanCommandProcessor.VirtioResId[imgSlot]
            if !VirtioGpuDevice.PresentVirtio2D(resId, imgW, imgH, stride, dx, dy, dw, dh) {
                return SipServiceProtocol.RpcErrIo
            }
            if VendorPcieGpuDevice.IsActive {
                let _ = VendorPcieGpuDevice.PresentFrameRect(srcVaddr, imgW, imgH, stride, dx, dy, dw, dh)
            }
            if mirrorGop {
                let _ = VirtioGpuDevice.BlitToGopWc(srcVaddr, stride, dx, dy, dw, dh)
            }
        } else if VendorPcieGpuDevice.IsActive && !forceGopOnly {
            if !VendorPcieGpuDevice.PresentFrameRect(srcVaddr, imgW, imgH, stride, dx, dy, dw, dh) {
                return SipServiceProtocol.RpcErrIo
            }
            if mirrorGop && !VendorPcieGpuDevice.SharesGopAperture {
                let _ = VirtioGpuDevice.BlitToGopWc(srcVaddr, stride, dx, dy, dw, dh)
            }
        } else {
            if !VirtioGpuDevice.BlitToGopWc(srcVaddr, stride, dx, dy, dw, dh) {
                return SipServiceProtocol.RpcErrIo
            }
        }

        let hashBytes = uint64(stride) * uint64(imgH)
        let digest = if skipHash {
            0UL
        } else {
            VulkanCapsuleProtocol.ComputeFnv1a64Aligned8(srcVaddr, hashBytes)
        }
        _presentedFrames = _presentedFrames + 1UL

        if sigTlId != 0U {
            AdvanceTimeline(sigTlId, signalValue)
        }

        outFrameSeq = _presentedFrames
        outFrameHash = digest
        outDmaCmds = VirtioGpuDevice.DmaCmdCount + VendorPcieGpuDevice.HwBlitCount
        outMsixIrqs = VirtioGpuDevice.MsixIrqCount
        return SipServiceProtocol.RpcOk
    }

    /// Validates that <paramref name="tlId"/> is active and owned by <paramref name="slot"/>.
    /// @param slot Calling client session index.
    /// @param tlId One-based timeline semaphore identifier.
    /// @returns True when owned and active.
    private func ValidateTimelineOwned(slot int32, tlId uint32) bool {
        if tlId == 0U || tlId > uint32(MaxTimelines) {
            return false
        }
        let idx = int32(tlId - 1U)
        return _tlActive[idx] != 0U && _tlOwner[idx] == slot
    }

    /// Checks whether timeline semaphore <paramref name="tlId"/> has reached at least <paramref name="minValue"/>.
    /// @param slot Calling client session index.
    /// @param tlId One-based timeline semaphore identifier.
    /// @param minValue Minimum required 64-bit timeline counter value.
    /// @returns True when owned and current value is greater than or equal to <paramref name="minValue"/>.
    private func CheckTimelineSatisfied(slot int32, tlId uint32, minValue uint64) bool {
        if !ValidateTimelineOwned(slot, tlId) {
            return false
        }
        let mapAddr = TimelineBase + (uint64(tlId - 1U) * 4096UL)
        SipAbi.MemoryFence()
        return SipAbi.ReadU64(mapAddr + 0x00UL) >= minValue
    }

    /// Advances timeline semaphore <paramref name="tlId"/> monotonically to <paramref name="newValue"/>.
    /// @param tlId One-based timeline semaphore identifier.
    /// @param newValue Target 64-bit monotonic value.
    private func AdvanceTimeline(tlId uint32, newValue uint64) void {
        let mapAddr = TimelineBase + (uint64(tlId - 1U) * 4096UL)
        let cur = SipAbi.ReadU64(mapAddr + 0x00UL)
        if newValue > cur {
            SipAbi.WriteU64(mapAddr + 0x00UL, newValue)
            SipAbi.MemoryFence()
        }
    }

    /// Polls active client endpoints and reclaims resources for any peer that closed its channel.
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

    /// Closes all active client sessions and releases their command rings, images, and timelines.
    private func CloseAllClients() void {
        var i int32 = 0
        while i < MaxClients {
            if _clientActive[i] != 0U {
                CloseClientSlot(i)
            }
            i = i + 1
        }
    }

    /// Releases every timeline semaphore owned by <paramref name="slot"/>, or all timelines when negative.
    /// @param slot Target session index, or -1 for full shutdown.
    private func CloseAllTimelines(slot int32) void {
        var i int32 = 0
        while i < MaxTimelines {
            if _tlActive[i] != 0U {
                if slot < 0 || _tlOwner[i] == slot {
                    let _ = HandleDestroyTimeline(-1, uint32(i + 1))
                }
            }
            i = i + 1
        }
    }

    /// Closes one client session slot and reclaims all images, timelines, command buffer, and session ring handles owned by it.
    /// @param slot Zero-based client session slot index (0..14).
    private func CloseClientSlot(slot int32) void {
        VulkanCommandProcessor.UnregisterAllForSession(slot)
        CloseAllTimelines(slot)
        if _clientCmdVmo[slot] != 0UL {
            let cmdAddr = ClientCmdBase + (uint64(slot) * 65536UL)
            let _ = SipAbi.VmoUnmap(0UL, _clientCmdVmo[slot], cmdAddr, 0UL, _clientCmdBytes[slot])
            let _ = SipAbi.CapRevoke(_clientCmdVmo[slot], 1UL)
            _clientCmdVmo[slot] = 0UL
            _clientCmdBytes[slot] = 0UL
        }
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
}
