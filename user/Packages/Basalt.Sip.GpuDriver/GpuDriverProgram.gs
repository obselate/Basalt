package Basalt.Sip.GpuDriver

import Basalt.Sdk
import Basalt.Sdk.Abi
import Basalt.Sdk.Driver
import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Request and lifecycle handler serving GPU.VK client RPCs over <see cref="BasaltServiceHost"/> and Ring-0 Call 9 Event Ports.
public class GpuDriverServiceHandler : IServiceRequestHandler, IServiceLifecycleHandler {
    /// Maximum concurrently registered Vulkan command buffer VMOs across all clients.
    private const MaxCmdBuffers int32 = 128

    /// Maximum concurrently registered command buffers permitted per client session.
    private const MaxCmdBuffersPerClient int32 = 16

    /// Initial dynamically growable per-client fallback command-buffer ID table capacity.
    private const InitialClientCapacity int32 = 16

    /// Maximum concurrently registered Vulkan timeline semaphore VMOs.
    private const MaxTimelines int32 = 256

    /// Maximum concurrently parked timeline waiters and deferred command submissions.
    private const MaxPendingWaiters int32 = 64

    /// Pending waiter kind indicating an empty slot.
    private const WaitKindEmpty uint32 = 0U

    /// Pending waiter kind indicating a deferred `VkOpWaitTimeline` request.
    private const WaitKindWait uint32 = 1U

    /// Pending waiter kind indicating a deferred `VkOpSubmitCommandBuffer` request.
    private const WaitKindSubmit uint32 = 2U

    /// True once <see cref="ShutdownHardwareAndResources"/> has run cleanly.
    public var HardwareShutDown bool = false

    /// Initializes a new GPU.VK service request handler.
    public init() { }

    /// Owning service host used to deliver deferred replies once timeline waits are satisfied.
    private var _host BasaltServiceHost? = nil

    /// Binds the owning <see cref="BasaltServiceHost"/> for deferred timeline reply delivery.
    /// @param host Active service host instance.
    public func SetHost(host BasaltServiceHost?) void {
        _host = host
    }

    /// Active leased VirtIO-GPU PCIe device wrapper, or nil when absent.
    private var _virtioPcie PcieDevice? = nil

    /// Active leased vendor PCIe GPU device wrapper (AMD, Intel, or NVIDIA), or nil when absent.
    private var _vendorPcie PcieDevice? = nil

    /// Active leased UEFI GOP WC framebuffer wrapper, or nil when absent.
    private var _gopFb GopFramebuffer? = nil

    /// Current allocated capacity of per-client fallback command-buffer ID array.
    private var _cmdCap int32 = 16

    /// Per-client most recently registered one-based command buffer identifier for legacy `cmdBufId == 0` submits.
    private var _clientLastCmdId[]uint32 = [16]uint32{}

    /// Per-slot active flags for the global command buffer pool.
    private var _cmdActive[]uint32 = [128]uint32{}

    /// Per-slot owning client session index for the global command buffer pool.
    private var _cmdOwner[]int32 = [128]int32{}

    /// Per-slot registered command buffer VMO grants.
    private var _cmdVmo[]uint64 = [128]uint64{}

    /// Per-slot mapped virtual base addresses allocated via <see cref="BasaltVaAllocator"/> for command buffer VMOs.
    private var _cmdAddr[]uint64 = [128]uint64{}

    /// Per-slot registered command buffer byte lengths.
    private var _cmdBytes[]uint64 = [128]uint64{}

    /// Per-timeline semaphore active flags.
    private var _tlActive[]uint32 = [256]uint32{}

    /// Per-timeline semaphore owning client session indices.
    private var _tlOwner[]int32 = [256]int32{}

    /// Per-timeline semaphore 4 KB shared VMO grants.
    private var _tlVmo[]uint64 = [256]uint64{}

    /// Per-timeline semaphore mapped virtual base addresses allocated via <see cref="BasaltVaAllocator"/>.
    private var _tlAddr[]uint64 = [256]uint64{}

    /// Per-timeline semaphore writable flags (1 when RW and signalable, 0 when RO wait-only).
    private var _tlWritable[]uint32 = [256]uint32{}

    /// Pending timeline waiter kind (0=empty, 1=wait, 2=deferred submit).
    private var _waitKind[]uint32 = [64]uint32{}

    /// Pending waiter owning client session slot.
    private var _waitClientSlot[]int32 = [64]int32{}

    /// Pending waiter original RPC request correlation ID.
    private var _waitReqId[]uint64 = [64]uint64{}

    /// Pending waiter one-based timeline identifier to monitor.
    private var _waitTlId[]uint32 = [64]uint32{}

    /// Pending waiter target 64-bit timeline counter threshold.
    private var _waitTargetVal[]uint64 = [64]uint64{}

    /// Deferred submit flags bitmask.
    private var _waitSubmitFlags[]uint32 = [64]uint32{}

    /// Deferred submit command byte offset within client command buffer.
    private var _waitCmdOff[]uint64 = [64]uint64{}

    /// Deferred submit command byte length.
    private var _waitCmdLen[]uint64 = [64]uint64{}

    /// Deferred submit explicit one-based command buffer identifier (0 uses client latest).
    private var _waitCmdBufId[]uint32 = [64]uint32{}

    /// Deferred submit optional signal timeline identifier.
    private var _waitSigTlId[]uint32 = [64]uint32{}

    /// Deferred submit optional signal value.
    private var _waitSigVal[]uint64 = [64]uint64{}

    /// Maximum concurrently parked `VkOpWaitVSync` waiters.
    private const MaxVsyncWaiters int32 = 16

    /// Cumulative presented frame count across all clients.
    private var _presentedFrames uint64 = 0UL

    /// Monotonic VSync sequence advancing on both scanout presents and timed idle vblank wakeups.
    private var _vblankSeq uint64 = 0UL

    /// Calibrated platform TSC frequency in Hz used for VSync period math and bounded DMA timeouts.
    private var _tscHz uint64 = 2000000000UL

    /// Parked VSync waiter active flags.
    private var _vsyncActive[]uint32 = [16]uint32{}

    /// Parked VSync waiter client session slots.
    private var _vsyncClientSlot[]int32 = [16]int32{}

    /// Parked VSync waiter RPC correlation IDs.
    private var _vsyncReqId[]uint64 = [16]uint64{}

    /// Parked VSync waiter minimum target presentation sequence.
    private var _vsyncTargetSeq[]uint64 = [16]uint64{}

    /// Parked VSync waiter estimated vblank fallback deadline TSC timestamp.
    private var _vsyncDeadlineTsc[]uint64 = [16]uint64{}

    /// Count of currently parked `VkOpWaitVSync` waiters.
    private var _vsyncActiveCount int32 = 0

    /// Acquires UEFI GOP and PCIe Class 0x03 display devices via <paramref name="directory"/> and initializes GPU hardware backends.
    /// @param directory Connected Supervisor SUP.DIR service session.
    /// @param tscHz Calibrated platform TSC frequency in Hz.
    /// @param outErrCode Receives a diagnostic failure code on initialization failure, or 0 on success.
    /// @returns True when at least one hardware scanout backend initialized cleanly.
    public func InitializeHardware(directory ServiceSession?, tscHz uint64, out outErrCode uint64) bool {
        outErrCode = 0UL
        _presentedFrames = 0UL
        _vblankSeq = 0UL
        _tscHz = if tscHz >= 1000000UL {
            tscHz
        } else {
            2000000000UL
        }
        if directory == nil {
            outErrCode = 0xDEAD3C01UL
            return false
        }

        var gop GopFramebuffer? = nil
        if GopFramebuffer.TryAcquire(directory, out gop) == SipServiceProtocol.RpcOk && gop != nil {
            _gopFb = gop
        }

        let gopVmo = if let fb = _gopFb {
            fb.Handle
        } else {
            0UL
        }
        let gopByteLen = if let fb = _gopFb {
            fb.ByteLength
        } else {
            0UL
        }
        let gopPhysBase = if let fb = _gopFb {
            fb.PhysicalBase
        } else {
            0UL
        }
        let gopWidth = if let fb = _gopFb {
            fb.Width
        } else {
            0U
        }
        let gopHeight = if let fb = _gopFb {
            fb.Height
        } else {
            0U
        }
        let gopStride = if let fb = _gopFb {
            fb.PixelsPerScanLine
        } else {
            0U
        }
        let gopFormat = if let fb = _gopFb {
            fb.PixelFormat
        } else {
            1U
        }

        var virtioDev PcieDevice? = nil
        if PcieDevice.TryAcquire(
            directory,
            0x030000U,
            PciClassMatchMode.BaseClass8Bit,
            0x10501AF4U,
            out virtioDev
        ) == SipServiceProtocol.RpcOk &&
            virtioDev != nil {
            let _ = virtioDev.QueryBars(directory)
            if (virtioDev.HasVirtioCaps || virtioDev.GetBarSize(4U) >= 0x4000UL) && virtioDev.MsixVectorCount >= 2U {
                _virtioPcie = virtioDev
            } else {
                virtioDev.Dispose()
            }
        }

        var vendorDev PcieDevice? = nil
        if !TryAcquireVendorGpu(directory, VulkanCapsuleProtocol.PciVendorAmd, out vendorDev) {
            if !TryAcquireVendorGpu(directory, VulkanCapsuleProtocol.PciVendorIntel, out vendorDev) {
                let _ = TryAcquireVendorGpu(directory, VulkanCapsuleProtocol.PciVendorNvidia, out vendorDev)
            }
        }
        if let vDev = vendorDev {
            if TryExtractVendorGpuBars(vDev, out var mmioBar, out var vramBar, out var vramPhys) {
                _vendorPcie = vDev
                let vendorIdsAndMsix = uint64(vDev.VendorDeviceId) | (uint64(vDev.MsixVectorCount) << 32)
                if !VendorPcieGpuDevice.Initialize(
                    vDev,
                    vendorIdsAndMsix,
                    mmioBar,
                    vramBar,
                    vramPhys,
                    gopPhysBase,
                    gopWidth,
                    gopHeight,
                    gopStride,
                    gopFormat
                ) {
                    outErrCode = if VendorPcieGpuDevice.LastInitError != 0UL {
                        VendorPcieGpuDevice.LastInitError
                    } else {
                        0xDEAD3C60UL
                    }
                    ShutdownHardwareAndResources()
                    return false
                }
            } else {
                vDev.Dispose()
            }
        }

        let virtioOk = VirtioGpuDevice.Initialize(
            _virtioPcie,
            _tscHz,
            gopVmo,
            gopByteLen,
            gopWidth,
            gopHeight,
            gopStride,
            gopFormat
        )
        if !virtioOk && !VendorPcieGpuDevice.IsActive {
            outErrCode = if VirtioGpuDevice.LastInitError != 0UL {
                VirtioGpuDevice.LastInitError
            } else {
                0xDEAD3C04UL
            }
            ShutdownHardwareAndResources()
            return false
        }
        return true
    }

    /// Handles one decoded GPU.VK client RPC request with Supervisor-stamped caller privilege checks.
    /// @param request Decoded GPU.VK client RPC request.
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
            if !IsScanoutAuthorized(request) {
                status = SipServiceProtocol.RpcErrDenied
            } else if !VendorPcieGpuDevice.IsActive {
                status = SipServiceProtocol.RpcErrNotFound
            } else {
                r0 = (uint64(VendorPcieGpuDevice.DeviceId) << 16) | uint64(VendorPcieGpuDevice.VendorId)
                r1 = (VendorPcieGpuDevice.MmioMappedBytes << 32) | (VendorPcieGpuDevice.VramMappedBytes & 0xFFFFFFFFUL)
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
                if fmt != VulkanCapsuleProtocol.VkFormatB8G8R8A8Unorm && fmt != VulkanCapsuleProtocol.VkFormatR8Unorm {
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
                        IsScanoutAuthorized(request),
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
            var cmdBufId uint32 = 0U
            status = HandleRegisterCommandVmo(slot, ep, a0, out cmdBufId)
            r0 = uint64(cmdBufId)
        } else if op == VulkanCapsuleProtocol.VkOpUnregisterCommandVmo {
            status = HandleUnregisterCommandVmo(slot, uint32(a0 & 0xFFFFFFFFUL))
        } else if op == VulkanCapsuleProtocol.VkOpCreateTimelineSemaphore {
            var tlId uint32 = 0U
            status = HandleCreateOrImportTimeline(slot, ep, a0, true, out tlId)
            r0 = uint64(tlId)
        } else if op == VulkanCapsuleProtocol.VkOpImportTimelineSemaphore {
            var tlId uint32 = 0U
            status = HandleCreateOrImportTimeline(slot, ep, 0UL, false, out tlId)
            r0 = uint64(tlId)
        } else if op == VulkanCapsuleProtocol.VkOpDestroyTimelineSemaphore {
            status = HandleDestroyTimeline(slot, uint32(a0 & 0xFFFFFFFFUL))
        } else if op == VulkanCapsuleProtocol.VkOpSignalTimeline {
            status = HandleSignalTimeline(slot, uint32(a0 & 0xFFFFFFFFUL), a1, out r0)
        } else if op == VulkanCapsuleProtocol.VkOpWaitTimeline {
            var deferred = false
            status = HandleWaitTimeline(slot, request.RequestId, uint32(a0 & 0xFFFFFFFFUL), a1, out r0, out deferred)
            if deferred {
                return RpcReply.Deferred
            }
        } else if op == VulkanCapsuleProtocol.VkOpSubmitCommandBuffer {
            var deferred = false
            status = HandleSubmitCommandBuffer(
                slot,
                request.RequestId,
                fl,
                a0,
                a1,
                a2,
                a3,
                uint32(n0 & 0xFFFFFFFFUL),
                out r0,
                out r1,
                out deferred
            )
            if deferred {
                return RpcReply.Deferred
            }
        } else if op == VulkanCapsuleProtocol.VkOpQueryDisplayInfo {
            let useVendor = VirtioGpuDevice.BackendKind != VulkanCapsuleProtocol.GpuBackendVirtioVtd &&
                VendorPcieGpuDevice.IsActive
            let dispW = if useVendor {
                VendorPcieGpuDevice.DisplayWidth
            } else {
                VirtioGpuDevice.DisplayWidth
            }
            let dispH = if useVendor {
                VendorPcieGpuDevice.DisplayHeight
            } else {
                VirtioGpuDevice.DisplayHeight
            }
            let uiScale uint32 = if dispW >= 1920U {
                2U
            } else {
                1U
            }
            let lastTsc = if useVendor {
                VendorPcieGpuDevice.LastPresentTsc
            } else {
                VirtioGpuDevice.LastPresentTsc
            }
            r0 = (uint64(dispH) << 32) | uint64(dispW)
            r1 = (uint64(VirtioGpuDevice.RefreshMilliHz) << 32) |
            ((uint64(VirtioGpuDevice.DisplayCount & 0xFFFFU) << 16) | uint64(uiScale & 0xFFFFU))
            r2 = _vblankSeq
            r3 = lastTsc
        } else if op == VulkanCapsuleProtocol.VkOpWaitVSync {
            var deferred = false
            status = HandleWaitVSync(slot, request.RequestId, a0, out r0, out r1, out r2, out r3, out deferred)
            if deferred {
                return RpcReply.Deferred
            }
        } else if op == VulkanCapsuleProtocol.VkOpPresentScanout {
            if !IsScanoutAuthorized(request) {
                status = SipServiceProtocol.RpcErrDenied
            } else {
                status = HandlePresentScanout(slot, a0, a1, a2, a3, n0, out r0, out r1, out r2, out r3)
            }
        } else if op == VulkanCapsuleProtocol.VkOpInjectCrashForTest {
            if !request.IsPrivilegedCaller {
                status = SipServiceProtocol.RpcErrDenied
            } else if a0 != SipServiceProtocol.CrashInjectMagic {
                status = SipServiceProtocol.RpcErrInvalid
            } else {
                SipAbi.WriteU64(0UL, 0xDEAD3C99UL)
            }
        } else {
            status = SipServiceProtocol.RpcErrInvalid
        }

        return RpcReply(status, r0, r1, r2, r3)
    }

    /// Wakes parked `VkOpWaitVSync` waiters whose estimated vblank deadline has elapsed on an idle desktop.
    /// @param host Active service host instance.
    /// @returns True when at least one VSync waiter was woken.
    public func OnPoll(host BasaltServiceHost) bool {
        if _vsyncActiveCount <= 0 {
            if host.PollIntervalMs != 0UL {
                host.PollIntervalMs = 0UL
            }
            return false
        }
        let nowTsc = SipAbi.ReadTsc()
        let rate = VirtioGpuDevice.RefreshMilliHz
        let nextVblank = ComputeNextVblankTsc(nowTsc, rate)
        var woke = false
        var i int32 = 0
        while i < MaxVsyncWaiters {
            if _vsyncActive[i] != 0U && nowTsc >= _vsyncDeadlineTsc[i] {
                if _vsyncTargetSeq[i] > _vblankSeq {
                    _vblankSeq = _vsyncTargetSeq[i]
                }
                let cSlot = _vsyncClientSlot[i]
                let rId = _vsyncReqId[i]
                _vsyncActive[i] = 0U
                _vsyncActiveCount = _vsyncActiveCount - 1
                let _ = host.TrySendReply(
                    cSlot,
                    rId,
                    RpcReply(SipServiceProtocol.RpcOk, _vblankSeq, nowTsc, nextVblank, uint64(rate))
                )
                woke = true
            }
            i = i + 1
        }
        if _vsyncActiveCount <= 0 {
            _vsyncActiveCount = 0
            host.PollIntervalMs = 0UL
        }
        return woke
    }

    /// Reclaims all pending waiters, registered images, timeline semaphores, and command buffers belonging to disconnected client <paramref name="clientSlot"/>.
    /// @param clientSlot Zero-based disconnected client session slot.
    public func OnClientDisconnected(clientSlot int32) void {
        CancelWaitersForClient(clientSlot)
        CancelVsyncWaitersForClient(clientSlot)
        VulkanCommandProcessor.UnregisterAllForSession(clientSlot)
        CloseAllTimelines(clientSlot)
        CloseClientCommandBuffer(clientSlot)
    }

    /// Resets hardware and releases all client and PCIe/GOP resources prior to replying to `CtrlOpShutdown`.
    /// @param host Active service host instance.
    /// @returns Total presented frame count.
    public func OnShutdown(host BasaltServiceHost) uint64 {
        let _ = host
        ShutdownHardwareAndResources()
        return _presentedFrames
    }

    /// Handles closure of any extra wait handle registered on <paramref name="host"/>.
    /// @param host Active service host instance.
    /// @param handle Closed extra wait handle.
    public func OnExtraHandleClosed(host BasaltServiceHost, handle uint64) void {
        let _ = host
        let _ = handle
    }

    /// Reclaims all images, timelines, command buffers, GPU hardware state, and SDK PCIe/GOP leases cleanly.
    public func ShutdownHardwareAndResources() void {
        if HardwareShutDown {
            return
        }
        HardwareShutDown = true
        CancelWaitersForClient(-1)
        CancelVsyncWaitersForClient(-1)
        CloseAllCommandBuffers(-1)
        VulkanCommandProcessor.UnregisterAllForSession(-1)
        CloseAllTimelines(-1)
        VendorPcieGpuDevice.ShutdownHardware()
        VirtioGpuDevice.ShutdownHardware()
        if let vp = _vendorPcie {
            vp.Dispose()
            _vendorPcie = nil
        }
        if let vp = _virtioPcie {
            vp.Dispose()
            _virtioPcie = nil
        }
        if let fb = _gopFb {
            fb.Dispose()
            _gopFb = nil
        }
    }

    /// Attempts to acquire and query BAR metadata for a vendor PCIe Class 0x03 GPU matching <paramref name="vendorId"/>.
    /// @param directory Connected Supervisor SUP.DIR service session.
    /// @param vendorId Target 16-bit PCI Vendor ID.
    /// @param outDevice Receives the acquired <see cref="PcieDevice"/> on success, or nil.
    /// @returns True when a matching vendor GPU was leased and its BARs queried.
    private func TryAcquireVendorGpu(directory ServiceSession, vendorId uint16, out outDevice PcieDevice?) bool {
        outDevice = nil
        var dev PcieDevice? = nil
        if PcieDevice.TryAcquire(
            directory,
            0x030000U,
            PciClassMatchMode.BaseClass8Bit,
            uint32(vendorId),
            out dev
        ) != SipServiceProtocol.RpcOk ||
            dev == nil {
            return false
        }
        let _ = dev.QueryBars(directory)
        outDevice = dev
        return true
    }

    /// Extracts packed MMIO BAR, linear VRAM BAR, and VRAM physical base descriptors from a queried vendor <see cref="PcieDevice"/>.
    /// @param dev Queried vendor GPU device wrapper.
    /// @param outMmioBar Receives packed `(mmioIdx << 56) | mmioSize`.
    /// @param outVramBar Receives packed `(vramIdx << 56) | vramSize`.
    /// @param outVramPhys Receives linear VRAM physical base address.
    /// @returns True when valid MMIO and VRAM BARs were found.
    private func TryExtractVendorGpuBars(
        dev PcieDevice,
        out outMmioBar uint64,
        out outVramBar uint64,
        out outVramPhys uint64
    ) bool {
        outMmioBar = 0UL
        outVramBar = 0UL
        outVramPhys = 0UL
        let bar0 = dev.GetBarSize(0U)
        let bar1 = dev.GetBarSize(1U)
        let bar2 = dev.GetBarSize(2U)
        let bar5 = dev.GetBarSize(5U)
        let bar0Phys = dev.Bar0PhysicalBase
        let secPhys = dev.SecondaryBarPhysicalBase

        var mmioIdx uint64 = 2UL
        var mmioSize uint64 = bar2
        var vramIdx uint64 = 0UL
        var vramSize uint64 = bar0
        var vramPhys uint64 = bar0Phys

        if dev.VendorId == VulkanCapsuleProtocol.PciVendorAmd {
            if bar5 >= 0x4000UL && bar2 < 0x4000UL {
                mmioIdx = 5UL
                mmioSize = bar5
            }
        } else if dev.VendorId == VulkanCapsuleProtocol.PciVendorIntel {
            mmioIdx = 0UL
            mmioSize = bar0
            vramIdx = 2UL
            vramSize = bar2
            vramPhys = if secPhys != 0UL {
                secPhys
            } else {
                bar0Phys
            }
        } else if dev.VendorId == VulkanCapsuleProtocol.PciVendorNvidia {
            mmioIdx = 0UL
            mmioSize = bar0
            vramIdx = 1UL
            vramSize = bar1
            vramPhys = if secPhys != 0UL {
                secPhys
            } else {
                bar0Phys
            }
        }

        if mmioSize < 0x4000UL || vramSize < 0x400000UL {
            return false
        }
        outMmioBar = (mmioIdx << 56) | (mmioSize & 0x00FFFFFFFFFFFFFFUL)
        outVramBar = (vramIdx << 56) | (vramSize & 0x00FFFFFFFFFFFFFFUL)
        outVramPhys = vramPhys
        return true
    }

    /// Ensures the dynamically growable per-client fallback command-buffer ID array can index <paramref name="slot"/>.
    /// @param slot Zero-based client session slot index.
    private func EnsureCmdCapacity(slot int32) void {
        if slot < _cmdCap {
            return
        }
        var nextCap = _cmdCap
        while nextCap <= slot {
            nextCap = nextCap * 2
        }
        let nextLast = [nextCap]uint32{}
        var i int32 = 0
        while i < _cmdCap {
            nextLast[i] = _clientLastCmdId[i]
            i = i + 1
        }
        _clientLastCmdId = nextLast
        _cmdCap = nextCap
    }

    /// Resolves an explicit one-based command buffer ID (or 0 for the client's most recently registered buffer) to a validated pool slot.
    /// @param clientSlot Owning client session slot index.
    /// @param cmdBufId One-based command buffer ID, or 0 for legacy default slot.
    /// @returns Zero-based pool slot index (0..127), or -1 if invalid or not owned.
    private func ResolveCommandBufferSlot(clientSlot int32, cmdBufId uint32) int32 {
        var effId = cmdBufId
        if effId == 0U {
            if clientSlot < 0 || clientSlot >= _cmdCap {
                return -1
            }
            effId = _clientLastCmdId[clientSlot]
        }
        if effId == 0U || effId > uint32(MaxCmdBuffers) {
            return -1
        }
        let idx = int32(effId - 1U)
        if _cmdActive[idx] == 0U || _cmdOwner[idx] != clientSlot {
            return -1
        }
        return idx
    }

    /// Validates that command buffer pool slot <paramref name="idx"/> still has a live VMO mapping before reading it.
    /// @param idx Zero-based command buffer pool slot index.
    /// @returns True when live and safe to read.
    private func ValidateCmdBufLive(idx int32) bool {
        if idx < 0 || idx >= MaxCmdBuffers || _cmdActive[idx] == 0U || _cmdVmo[idx] == 0UL || _cmdAddr[idx] == 0UL {
            return false
        }
        if SipAbi.VmoProtect(0UL, _cmdVmo[idx], _cmdAddr[idx], 0UL, 4096UL, SipAbi.ProtRead) != 0L {
            let _ = HandleUnregisterCommandVmo(-1, uint32(idx + 1))
            return false
        }
        return true
    }

    /// Unmaps, releases VA, and revokes one command buffer pool slot owned by <paramref name="slot"/>.
    /// @param slot Calling client session index, or -1 for forced teardown.
    /// @param cmdBufId One-based command buffer identifier (1..128).
    /// @returns RpcOk on success, or a negative RPC error code.
    private func HandleUnregisterCommandVmo(slot int32, cmdBufId uint32) int32 {
        if cmdBufId == 0U || cmdBufId > uint32(MaxCmdBuffers) {
            return SipServiceProtocol.RpcErrInvalid
        }
        let idx = int32(cmdBufId - 1U)
        if _cmdActive[idx] == 0U {
            return SipServiceProtocol.RpcErrNotFound
        }
        let owner = _cmdOwner[idx]
        if slot >= 0 && owner != slot {
            return SipServiceProtocol.RpcErrDenied
        }
        let addr = _cmdAddr[idx]
        let bytes = _cmdBytes[idx]
        if _cmdVmo[idx] != 0UL {
            if addr != 0UL && bytes > 0UL {
                let _ = SipAbi.VmoUnmap(0UL, _cmdVmo[idx], addr, 0UL, bytes)
                BasaltVaAllocator.Release(addr, bytes)
            }
            let _ = SipAbi.CapRevoke(_cmdVmo[idx], 1UL)
        }
        _cmdActive[idx] = 0U
        _cmdOwner[idx] = -1
        _cmdVmo[idx] = 0UL
        _cmdAddr[idx] = 0UL
        _cmdBytes[idx] = 0UL
        if owner >= 0 && owner < _cmdCap && _clientLastCmdId[owner] == cmdBufId {
            _clientLastCmdId[owner] = 0U
        }
        return SipServiceProtocol.RpcOk
    }

    /// Releases every command buffer owned by <paramref name="slot"/>, or all slots when negative.
    /// @param slot Target client session slot index, or -1 for full shutdown.
    private func CloseAllCommandBuffers(slot int32) void {
        var i int32 = 0
        while i < MaxCmdBuffers {
            if _cmdActive[i] != 0U && (slot < 0 || _cmdOwner[i] == slot) {
                let _ = HandleUnregisterCommandVmo(-1, uint32(i + 1))
            }
            i = i + 1
        }
        if slot >= 0 && slot < _cmdCap {
            _clientLastCmdId[slot] = 0U
        }
    }

    /// Unmaps, releases VA, and revokes all registered command buffer VMOs owned by <paramref name="slot"/>.
    /// @param slot Zero-based client session slot index.
    private func CloseClientCommandBuffer(slot int32) void {
        CloseAllCommandBuffers(slot)
    }

    /// Maps a read-only Vulkan command buffer VMO grant (4 KB to 64 KB) into the multi-buffer pool using <see cref="BasaltVaAllocator"/>.
    /// @param slot Zero-based client session index.
    /// @param ep Client channel endpoint receiving the VMO grant.
    /// @param byteLen Page-aligned byte length of the command buffer VMO.
    /// @param outCmdBufId Receives the allocated one-based command buffer identifier (1..128).
    /// @returns RpcOk on success, or a negative RPC error code.
    private func HandleRegisterCommandVmo(slot int32, ep uint64, byteLen uint64, out outCmdBufId uint32) int32 {
        outCmdBufId = 0U
        var cmdVmo uint64 = 0UL
        if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out cmdVmo) {
            return SipServiceProtocol.RpcErrInvalid
        }
        if slot < 0 || byteLen < 4096UL || byteLen > 65536UL || (byteLen & 4095UL) != 0UL {
            let _ = SipAbi.CapRevoke(cmdVmo, 1UL)
            return SipServiceProtocol.RpcErrInvalid
        }
        var ownedCount int32 = 0
        var freeIdx int32 = -1
        var i int32 = 0
        while i < MaxCmdBuffers {
            if _cmdActive[i] == 0U {
                if freeIdx < 0 {
                    freeIdx = i
                }
            } else if _cmdOwner[i] == slot {
                ownedCount = ownedCount + 1
            }
            i = i + 1
        }
        if freeIdx < 0 || ownedCount >= MaxCmdBuffersPerClient {
            let _ = SipAbi.CapRevoke(cmdVmo, 1UL)
            return SipServiceProtocol.RpcErrNoSpace
        }
        EnsureCmdCapacity(slot)

        let mapAddr = BasaltVaAllocator.Allocate(byteLen)
        if mapAddr == 0UL {
            let _ = SipAbi.CapRevoke(cmdVmo, 1UL)
            return SipServiceProtocol.RpcErrNoSpace
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, cmdVmo, mapAddr, 0UL, byteLen, SipAbi.ProtRead, out mapped) != 0L {
            BasaltVaAllocator.Release(mapAddr, byteLen)
            let _ = SipAbi.CapRevoke(cmdVmo, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        _cmdActive[freeIdx] = 1U
        _cmdOwner[freeIdx] = slot
        _cmdVmo[freeIdx] = cmdVmo
        _cmdAddr[freeIdx] = mapAddr
        _cmdBytes[freeIdx] = byteLen
        outCmdBufId = uint32(freeIdx + 1)
        _clientLastCmdId[slot] = outCmdBufId
        return SipServiceProtocol.RpcOk
    }

    /// Returns true when <paramref name="request"/> is authorized for hardware display scanout and vendor GPU telemetry.
    /// @param request Decoded incoming GPU.VK client request.
    /// @returns True for privileged Base OS callers or packages granted `PackageCapability.PciDisplay`.
    private func IsScanoutAuthorized(request ServiceRequest) bool {
        if request.IsPrivilegedCaller {
            return true
        }
        return (request.CallerCapabilities & PackageCapability.PciDisplay) != PackageCapability.None
    }

    /// Maps a client-transferred 4 KB Vulkan timeline semaphore VMO grant via <see cref="BasaltVaAllocator"/>, optionally initializing its counter.
    /// @param slot Owning client session index.
    /// @param ep Client channel endpoint receiving the 4 KB VMO grant.
    /// @param initialValue Initial monotonic 64-bit timeline counter value (used only when <paramref name="initializeValue"/> is true).
    /// @param initializeValue True for `VkOpCreateTimelineSemaphore` (requires RW and writes <paramref name="initialValue"/>), false for `VkOpImportTimelineSemaphore` (preserves current value and permits RO wait-only import).
    /// @param outTimelineId Receives the one-based timeline semaphore identifier (1..256).
    /// @returns RpcOk on success, or a negative RPC error code.
    private func HandleCreateOrImportTimeline(
        slot int32,
        ep uint64,
        initialValue uint64,
        initializeValue bool,
        out outTimelineId uint32
    ) int32 {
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

        let mapAddr = BasaltVaAllocator.Allocate(4096UL)
        if mapAddr == 0UL {
            let _ = SipAbi.CapRevoke(tlVmo, 1UL)
            return SipServiceProtocol.RpcErrNoSpace
        }
        var mapped uint64 = 0UL
        var writable uint32 = 1U
        if SipAbi.VmoMap(0UL, tlVmo, mapAddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            if initializeValue {
                BasaltVaAllocator.Release(mapAddr, 4096UL)
                let _ = SipAbi.CapRevoke(tlVmo, 1UL)
                return SipServiceProtocol.RpcErrDenied
            }
            writable = 0U
            if SipAbi.VmoMap(0UL, tlVmo, mapAddr, 0UL, 4096UL, SipAbi.ProtRead, out mapped) != 0L {
                BasaltVaAllocator.Release(mapAddr, 4096UL)
                let _ = SipAbi.CapRevoke(tlVmo, 1UL)
                return SipServiceProtocol.RpcErrDenied
            }
        }

        if initializeValue {
            SipAbi.WriteU64(mapAddr + 0x00UL, initialValue)
            SipAbi.MemoryFence()
        }
        _tlActive[idx] = 1U
        _tlOwner[idx] = slot
        _tlVmo[idx] = tlVmo
        _tlAddr[idx] = mapAddr
        _tlWritable[idx] = writable
        outTimelineId = uint32(idx + 1)
        return SipServiceProtocol.RpcOk
    }

    /// Unmaps, releases VA, fails orphaned waiters, and closes one timeline semaphore slot owned by <paramref name="slot"/>.
    /// @param slot Calling client session index, or -1 for shutdown.
    /// @param timelineId One-based timeline semaphore identifier (1..256).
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
        FailWaitersForTimeline(timelineId)
        let mapAddr = _tlAddr[idx]
        if _tlVmo[idx] != 0UL {
            if mapAddr != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, _tlVmo[idx], mapAddr, 0UL, 4096UL)
                BasaltVaAllocator.Release(mapAddr, 4096UL)
            }
            let _ = SipAbi.CapRevoke(_tlVmo[idx], 1UL)
        }
        _tlActive[idx] = 0U
        _tlOwner[idx] = -1
        _tlVmo[idx] = 0UL
        _tlAddr[idx] = 0UL
        _tlWritable[idx] = 0U
        return SipServiceProtocol.RpcOk
    }

    /// Monotonically advances a writable timeline semaphore and wakes any satisfied waiters or deferred submits.
    /// @param slot Calling client session index.
    /// @param timelineId One-based timeline semaphore identifier.
    /// @param signalValue Target 64-bit monotonic value.
    /// @param outCurrentValue Receives the resulting 64-bit timeline counter value.
    /// @returns RpcOk on success, or RpcErrDenied if not owned and writable.
    private func HandleSignalTimeline(
        slot int32,
        timelineId uint32,
        signalValue uint64,
        out outCurrentValue uint64
    ) int32 {
        outCurrentValue = 0UL
        if !ValidateTimelineWritable(slot, timelineId) {
            return SipServiceProtocol.RpcErrDenied
        }
        AdvanceTimeline(timelineId, signalValue)
        outCurrentValue = ReadTimelineValue(timelineId)
        DrainSatisfiedWaiters()
        return SipServiceProtocol.RpcOk
    }

    /// Completes immediately when <paramref name="timelineId"/> has reached <paramref name="targetValue"/>, or parks a deferred reply until signaled.
    /// @param slot Calling client session index.
    /// @param reqId Request correlation ID for deferred reply delivery.
    /// @param timelineId One-based timeline semaphore identifier.
    /// @param targetValue Minimum 64-bit timeline counter value to wait for.
    /// @param outObservedValue Receives the current 64-bit counter value on immediate satisfaction.
    /// @param outDeferred Receives true when parked for asynchronous completion.
    /// @returns RpcOk on immediate satisfaction, or a negative RPC error code.
    private func HandleWaitTimeline(
        slot int32,
        reqId uint64,
        timelineId uint32,
        targetValue uint64,
        out outObservedValue uint64,
        out outDeferred bool
    ) int32 {
        outObservedValue = 0UL
        outDeferred = false
        if !ValidateTimelineOwned(slot, timelineId) {
            return SipServiceProtocol.RpcErrDenied
        }
        let cur = ReadTimelineValue(timelineId)
        if cur >= targetValue {
            outObservedValue = cur
            return SipServiceProtocol.RpcOk
        }
        if _host == nil {
            return SipServiceProtocol.RpcErrInvalid
        }
        let wIdx = AllocateWaitSlot()
        if wIdx < 0 {
            return SipServiceProtocol.RpcErrNoSpace
        }
        _waitKind[wIdx] = WaitKindWait
        _waitClientSlot[wIdx] = slot
        _waitReqId[wIdx] = reqId
        _waitTlId[wIdx] = timelineId
        _waitTargetVal[wIdx] = targetValue
        _waitSubmitFlags[wIdx] = 0U
        _waitCmdOff[wIdx] = 0UL
        _waitCmdLen[wIdx] = 0UL
        _waitSigTlId[wIdx] = 0U
        _waitSigVal[wIdx] = 0UL
        outDeferred = true
        return SipServiceProtocol.RpcOk
    }

    /// Executes a validated Vulkan command stream immediately or parks it when its wait timeline semaphore has not yet reached <paramref name="waitValue"/>.
    /// @param slot Calling client session index.
    /// @param reqId Request correlation ID for deferred completion.
    /// @param submitFlags Submission flags bitmask (SubmitFlagSkipHash skips full-target digest computation).
    /// @param offsetAndLen Low 32 bits command byte offset, high 32 bits command byte length.
    /// @param waitAndSignalIds Low 32 bits wait timeline ID, high 32 bits signal timeline ID.
    /// @param waitValue Minimum counter value required on the wait timeline semaphore.
    /// @param signalValue New monotonic counter value written to the signal timeline semaphore.
    /// @param cmdBufId Optional explicit one-based command buffer ID (0 selects client's latest registered buffer).
    /// @param outCmdCount Receives the number of executed Vulkan commands on immediate execution.
    /// @param outTargetHash Receives the 64-bit FNV-1a digest of the rendered target image, or 0 when skipped.
    /// @param outDeferred Receives true when parked awaiting <paramref name="waitValue"/>.
    /// @returns RpcOk on success, or a negative RPC error code.
    private func HandleSubmitCommandBuffer(
        slot int32,
        reqId uint64,
        submitFlags uint32,
        offsetAndLen uint64,
        waitAndSignalIds uint64,
        waitValue uint64,
        signalValue uint64,
        cmdBufId uint32,
        out outCmdCount uint64,
        out outTargetHash uint64,
        out outDeferred bool
    ) int32 {
        outCmdCount = 0UL
        outTargetHash = 0UL
        outDeferred = false
        let cmdSlot = ResolveCommandBufferSlot(slot, cmdBufId)
        if cmdSlot < 0 {
            return SipServiceProtocol.RpcErrInvalid
        }

        let cmdOff = offsetAndLen & 0xFFFFFFFFUL
        let cmdLen = offsetAndLen >> 32
        if cmdLen == 0UL || cmdOff > _cmdBytes[cmdSlot] || cmdLen > (_cmdBytes[cmdSlot] - cmdOff) {
            return SipServiceProtocol.RpcErrInvalid
        }

        let waitTlId = uint32(waitAndSignalIds & 0xFFFFFFFFUL)
        let sigTlId = uint32(waitAndSignalIds >> 32)
        if sigTlId != 0U && !ValidateTimelineWritable(slot, sigTlId) {
            return SipServiceProtocol.RpcErrDenied
        }
        if waitTlId != 0U {
            if !ValidateTimelineOwned(slot, waitTlId) {
                return SipServiceProtocol.RpcErrDenied
            }
            if ReadTimelineValue(waitTlId) < waitValue {
                if _host == nil {
                    return SipServiceProtocol.RpcErrInvalid
                }
                let wIdx = AllocateWaitSlot()
                if wIdx < 0 {
                    return SipServiceProtocol.RpcErrNoSpace
                }
                _waitKind[wIdx] = WaitKindSubmit
                _waitClientSlot[wIdx] = slot
                _waitReqId[wIdx] = reqId
                _waitTlId[wIdx] = waitTlId
                _waitTargetVal[wIdx] = waitValue
                _waitSubmitFlags[wIdx] = submitFlags
                _waitCmdOff[wIdx] = cmdOff
                _waitCmdLen[wIdx] = cmdLen
                _waitCmdBufId[wIdx] = uint32(cmdSlot + 1)
                _waitSigTlId[wIdx] = sigTlId
                _waitSigVal[wIdx] = signalValue
                outDeferred = true
                return SipServiceProtocol.RpcOk
            }
        }

        if !ValidateCmdBufLive(cmdSlot) {
            return SipServiceProtocol.RpcErrDenied
        }
        let cmdAddr = _cmdAddr[cmdSlot] + cmdOff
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
            DrainSatisfiedWaiters()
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
            VulkanCommandProcessor.ImageFormat[imgSlot] != VulkanCapsuleProtocol.VkFormatB8G8R8A8Unorm ||
            !VulkanCommandProcessor.IsImageLive(imgSlot) {
            return SipServiceProtocol.RpcErrDenied
        }

        let sigTlId = uint32(signalTlIdWord & 0xFFFFFFFFUL)
        if sigTlId != 0U && !ValidateTimelineWritable(slot, sigTlId) {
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
        if _presentedFrames > _vblankSeq {
            _vblankSeq = _presentedFrames
        }
        WakeVsyncWaiters()

        if sigTlId != 0U {
            AdvanceTimeline(sigTlId, signalValue)
            DrainSatisfiedWaiters()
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

    /// Validates that <paramref name="tlId"/> is active, owned by <paramref name="slot"/>, and mapped read-write.
    /// @param slot Calling client session index.
    /// @param tlId One-based timeline semaphore identifier.
    /// @returns True when owned and writable.
    private func ValidateTimelineWritable(slot int32, tlId uint32) bool {
        if tlId == 0U || tlId > uint32(MaxTimelines) {
            return false
        }
        let idx = int32(tlId - 1U)
        return _tlActive[idx] != 0U && _tlOwner[idx] == slot && _tlWritable[idx] != 0U
    }

    /// Reads the current 64-bit monotonic value published at offset 0 of timeline <paramref name="tlId"/>.
    /// @param tlId One-based active timeline semaphore identifier.
    /// @returns Current 64-bit timeline counter value, or 0 if revoked.
    private func ReadTimelineValue(tlId uint32) uint64 {
        let idx = int32(tlId - 1U)
        let mapAddr = _tlAddr[idx]
        if mapAddr == 0UL || _tlVmo[idx] == 0UL {
            return 0UL
        }
        let prot = if _tlWritable[idx] != 0U {
            SipAbi.ProtReadWrite
        } else {
            SipAbi.ProtRead
        }
        if SipAbi.VmoProtect(0UL, _tlVmo[idx], mapAddr, 0UL, 4096UL, prot) != 0L {
            let _ = HandleDestroyTimeline(-1, tlId)
            return 0UL
        }
        SipAbi.MemoryFence()
        return SipAbi.ReadU64(mapAddr + 0x00UL)
    }

    /// Advances writable timeline semaphore <paramref name="tlId"/> monotonically to <paramref name="newValue"/>.
    /// @param tlId One-based timeline semaphore identifier.
    /// @param newValue Target 64-bit monotonic value.
    private func AdvanceTimeline(tlId uint32, newValue uint64) void {
        let idx = int32(tlId - 1U)
        let mapAddr = _tlAddr[idx]
        if mapAddr == 0UL || _tlVmo[idx] == 0UL || _tlWritable[idx] == 0U {
            return
        }
        if SipAbi.VmoProtect(0UL, _tlVmo[idx], mapAddr, 0UL, 4096UL, SipAbi.ProtReadWrite) != 0L {
            let _ = HandleDestroyTimeline(-1, tlId)
            return
        }
        SipAbi.MemoryFence()
        let cur = SipAbi.ReadU64(mapAddr + 0x00UL)
        if newValue > cur {
            SipAbi.WriteU64(mapAddr + 0x00UL, newValue)
            SipAbi.MemoryFence()
        }
    }

    /// Finds an empty slot in the pending timeline waiter table.
    /// @returns Zero-based waiter slot index, or -1 when full.
    private func AllocateWaitSlot() int32 {
        var i int32 = 0
        while i < MaxPendingWaiters {
            if _waitKind[i] == WaitKindEmpty {
                return i
            }
            i = i + 1
        }
        return -1
    }

    /// Drains all parked timeline waits and deferred submits whose underlying timeline VMO counter has reached its target threshold.
    private func DrainSatisfiedWaiters() void {
        if let host = _host {
            var pass int32 = 0
            while pass < MaxPendingWaiters {
                var progressed = false
                var i int32 = 0
                while i < MaxPendingWaiters {
                    let kind = _waitKind[i]
                    if kind == WaitKindEmpty {
                        i = i + 1
                        continue
                    }
                    let tlId = _waitTlId[i]
                    if tlId == 0U || tlId > uint32(MaxTimelines) || _tlActive[int32(tlId - 1U)] == 0U {
                        let cSlot = _waitClientSlot[i]
                        let rId = _waitReqId[i]
                        _waitKind[i] = WaitKindEmpty
                        let _ = host.TrySendReply(
                            cSlot,
                            rId,
                            RpcReply(SipServiceProtocol.RpcErrPeerClosed, 0UL, 0UL, 0UL, 0UL)
                        )
                        progressed = true
                        i = i + 1
                        continue
                    }
                    let cur = ReadTimelineValue(tlId)
                    if cur < _waitTargetVal[i] {
                        i = i + 1
                        continue
                    }

                    let cSlot = _waitClientSlot[i]
                    let rId = _waitReqId[i]
                    let sFlags = _waitSubmitFlags[i]
                    let cmdOff = _waitCmdOff[i]
                    let cmdLen = _waitCmdLen[i]
                    let cmdBufId = _waitCmdBufId[i]
                    let sigTlId = _waitSigTlId[i]
                    let sigVal = _waitSigVal[i]
                    _waitKind[i] = WaitKindEmpty
                    progressed = true

                    if kind == WaitKindWait {
                        let _ = host.TrySendReply(cSlot, rId, RpcReply(SipServiceProtocol.RpcOk, cur, 0UL, 0UL, 0UL))
                    } else {
                        var execCmds uint64 = 0UL
                        var targetHash uint64 = 0UL
                        var st int32 = SipServiceProtocol.RpcErrInvalid
                        let cmdSlot = ResolveCommandBufferSlot(cSlot, cmdBufId)
                        if cmdSlot >= 0 && cmdOff <= _cmdBytes[cmdSlot] && cmdLen <= (_cmdBytes[cmdSlot] - cmdOff) {
                            if !ValidateCmdBufLive(cmdSlot) {
                                st = SipServiceProtocol.RpcErrDenied
                            } else {
                                let computeHash = (sFlags & VulkanCapsuleProtocol.SubmitFlagSkipHash) == 0U
                                st = VulkanCommandProcessor.ExecuteCommandStream(
                                    cSlot,
                                    _cmdAddr[cmdSlot] + cmdOff,
                                    cmdLen,
                                    computeHash,
                                    out execCmds,
                                    out targetHash
                                )
                                if st == SipServiceProtocol.RpcOk &&
                                    sigTlId != 0U &&
                                    ValidateTimelineWritable(cSlot, sigTlId) {
                                    AdvanceTimeline(sigTlId, sigVal)
                                }
                            }
                        }
                        let _ = host.TrySendReply(cSlot, rId, RpcReply(st, execCmds, targetHash, 0UL, 0UL))
                    }
                    i = i + 1
                }
                if !progressed {
                    break
                }
                pass = pass + 1
            }
        }
    }

    /// Cancels all parked timeline waiters owned by <paramref name="clientSlot"/>, or all slots when negative.
    /// @param clientSlot Disconnected client slot index, or -1 for shutdown.
    private func CancelWaitersForClient(clientSlot int32) void {
        var i int32 = 0
        while i < MaxPendingWaiters {
            if _waitKind[i] != WaitKindEmpty && (clientSlot < 0 || _waitClientSlot[i] == clientSlot) {
                _waitKind[i] = WaitKindEmpty
            }
            i = i + 1
        }
    }

    /// Computes the next estimated vblank TSC timestamp for <paramref name="nowTsc"/> and <paramref name="refreshMilliHz"/>.
    /// @param nowTsc Current monotonic TSC timestamp.
    /// @param refreshMilliHz Refresh rate in millihertz.
    /// @returns Estimated next vblank TSC timestamp.
    private func ComputeNextVblankTsc(nowTsc uint64, refreshMilliHz uint32) uint64 {
        let rate = if refreshMilliHz > 0U {
            uint64(refreshMilliHz)
        } else {
            60000UL
        }
        let period = (_tscHz * 1000UL) / rate
        if period == 0UL {
            return nowTsc
        }
        let rem = nowTsc % period
        return nowTsc + (period - rem)
    }

    /// Returns immediate VSync timing when <paramref name="minSeq"/> is 0 or already presented, or parks a deferred reply until the next present.
    /// @param slot Calling client session slot.
    /// @param reqId Request correlation ID.
    /// @param minSeq Minimum presentation sequence required (0 for immediate timing query).
    /// @param outSeq Receives the current presentation sequence.
    /// @param outNowTsc Receives the current monotonic TSC timestamp.
    /// @param outNextVblank Receives the estimated next vblank TSC timestamp.
    /// @param outRefreshMilliHz Receives the active refresh rate in millihertz.
    /// @param outDeferred Receives true when parked awaiting a future present.
    /// @returns RpcOk on success, or RpcErrNoSpace if all waiter slots are occupied.
    private func HandleWaitVSync(
        slot int32,
        reqId uint64,
        minSeq uint64,
        out outSeq uint64,
        out outNowTsc uint64,
        out outNextVblank uint64,
        out outRefreshMilliHz uint64,
        out outDeferred bool
    ) int32 {
        outSeq = _vblankSeq
        let nowTsc = SipAbi.ReadTsc()
        let rate = VirtioGpuDevice.RefreshMilliHz
        outNowTsc = nowTsc
        outNextVblank = ComputeNextVblankTsc(nowTsc, rate)
        outRefreshMilliHz = uint64(rate)
        outDeferred = false
        if minSeq == 0UL || minSeq <= _vblankSeq {
            return SipServiceProtocol.RpcOk
        }
        if _host == nil {
            return SipServiceProtocol.RpcErrInvalid
        }
        let rateEff = if rate > 0U {
            uint64(rate)
        } else {
            60000UL
        }
        let period = (_tscHz * 1000UL) / rateEff
        let delta = minSeq - _vblankSeq
        let clampedPeriods = if delta > 60UL {
            60UL
        } else {
            delta
        }
        var i int32 = 0
        while i < MaxVsyncWaiters {
            if _vsyncActive[i] == 0U {
                _vsyncActive[i] = 1U
                _vsyncClientSlot[i] = slot
                _vsyncReqId[i] = reqId
                _vsyncTargetSeq[i] = minSeq
                _vsyncDeadlineTsc[i] = outNextVblank + ((clampedPeriods - 1UL) * period)
                _vsyncActiveCount = _vsyncActiveCount + 1
                if let host = _host {
                    host.PollIntervalMs = 8UL
                }
                outDeferred = true
                return SipServiceProtocol.RpcOk
            }
            i = i + 1
        }
        return SipServiceProtocol.RpcErrNoSpace
    }

    /// Wakes all parked `VkOpWaitVSync` waiters satisfied by <see cref="_vblankSeq"/>.
    private func WakeVsyncWaiters() void {
        if let host = _host {
            let nowTsc = SipAbi.ReadTsc()
            let rate = VirtioGpuDevice.RefreshMilliHz
            let nextVblank = ComputeNextVblankTsc(nowTsc, rate)
            var i int32 = 0
            while i < MaxVsyncWaiters {
                if _vsyncActive[i] != 0U && _vblankSeq >= _vsyncTargetSeq[i] {
                    let cSlot = _vsyncClientSlot[i]
                    let rId = _vsyncReqId[i]
                    _vsyncActive[i] = 0U
                    _vsyncActiveCount = _vsyncActiveCount - 1
                    let _ = host.TrySendReply(
                        cSlot,
                        rId,
                        RpcReply(SipServiceProtocol.RpcOk, _vblankSeq, nowTsc, nextVblank, uint64(rate))
                    )
                }
                i = i + 1
            }
            if _vsyncActiveCount <= 0 {
                _vsyncActiveCount = 0
                host.PollIntervalMs = 0UL
            }
        }
    }

    /// Cancels all parked VSync waiters belonging to <paramref name="clientSlot"/>, or all slots when negative.
    /// @param clientSlot Disconnected client slot index, or -1 for shutdown.
    private func CancelVsyncWaitersForClient(clientSlot int32) void {
        var i int32 = 0
        while i < MaxVsyncWaiters {
            if _vsyncActive[i] != 0U && (clientSlot < 0 || _vsyncClientSlot[i] == clientSlot) {
                _vsyncActive[i] = 0U
                _vsyncActiveCount = _vsyncActiveCount - 1
            }
            i = i + 1
        }
        if _vsyncActiveCount <= 0 {
            _vsyncActiveCount = 0
            if let host = _host {
                host.PollIntervalMs = 0UL
            }
        }
    }

    /// Fails any parked waiters referencing <paramref name="timelineId"/> before that timeline is destroyed.
    /// @param timelineId One-based timeline semaphore identifier being destroyed.
    private func FailWaitersForTimeline(timelineId uint32) void {
        var i int32 = 0
        while i < MaxPendingWaiters {
            if _waitKind[i] != WaitKindEmpty && (_waitTlId[i] == timelineId || _waitSigTlId[i] == timelineId) {
                let cSlot = _waitClientSlot[i]
                let rId = _waitReqId[i]
                _waitKind[i] = WaitKindEmpty
                if let host = _host {
                    let _ = host.TrySendReply(
                        cSlot,
                        rId,
                        RpcReply(SipServiceProtocol.RpcErrPeerClosed, 0UL, 0UL, 0UL, 0UL)
                    )
                }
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
}

/// Multi-client Ring-3 G# Vulkan GPU driver capsule serving GPU.VK over <see cref="BasaltServiceHost"/>, VT-d DMA, MSI-X, and GOP WC scanout.
public shared class GpuDriverProgram {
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

        let handler = GpuDriverServiceHandler()
        handler.SetHost(host)
        let dir ServiceSession? = host.Directory
        var errCode uint64 = 0UL
        if !handler.InitializeHardware(dir, host.TscHz, out errCode) {
            host.SignalFailure(
                if errCode != 0UL {
                    errCode
                } else {
                    0xDEAD3C04UL
                }
            )
            host.Dispose()
            return
        }

        host.SignalReady()
        host.Run(handler)
        handler.ShutdownHardwareAndResources()
        host.Dispose()
    }
}
