package Basalt.Sip.GpuDriver

import Basalt.Sdk
import Basalt.Sdk.Abi
import Basalt.Sdk.Driver
import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Request and lifecycle handler serving GPU.VK client RPCs over <see cref="BasaltServiceHost"/> and Ring-0 Call 9 Event Ports.
public class GpuDriverServiceHandler : IServiceRequestHandler, IServiceLifecycleHandler {
    /// Initial dynamically growable per-client command buffer table capacity.
    private const InitialClientCapacity int32 = 16

    /// Maximum concurrently registered Vulkan timeline semaphore VMOs.
    private const MaxTimelines int32 = 64

    /// Virtual mapping base for shared 4 KB Vulkan timeline semaphore VMOs (4 KB per semaphore).
    private const TimelineBase uint64 = 0x0000008001300000UL

    /// True once <see cref="ShutdownHardwareAndResources"/> has run cleanly.
    public var HardwareShutDown bool = false

    /// Initializes a new GPU.VK service request handler.
    public init() { }

    /// Active leased VirtIO-GPU PCIe device wrapper, or nil when absent.
    private var _virtioPcie PcieDevice? = nil

    /// Active leased vendor PCIe GPU device wrapper (AMD, Intel, or NVIDIA), or nil when absent.
    private var _vendorPcie PcieDevice? = nil

    /// Active leased UEFI GOP WC framebuffer wrapper, or nil when absent.
    private var _gopFb GopFramebuffer? = nil

    /// Current allocated capacity of per-client command buffer arrays.
    private var _cmdCap int32 = 16

    /// Per-client registered command buffer VMO grants.
    private var _clientCmdVmo[]uint64 = [16]uint64{}

    /// Per-client mapped virtual base addresses allocated via <see cref="BasaltVaAllocator"/> for command buffer VMOs.
    private var _clientCmdAddr[]uint64 = [16]uint64{}

    /// Per-client registered command buffer byte lengths.
    private var _clientCmdBytes[]uint64 = [16]uint64{}

    /// Per-timeline semaphore active flags.
    private var _tlActive[]uint32 = [64]uint32{}

    /// Per-timeline semaphore owning client session indices.
    private var _tlOwner[]int32 = [64]int32{}

    /// Per-timeline semaphore 4 KB shared VMO grants.
    private var _tlVmo[]uint64 = [64]uint64{}

    /// Cumulative presented frame count across all clients.
    private var _presentedFrames uint64 = 0UL

    /// Acquires UEFI GOP and PCIe Class 0x03 display devices via <paramref name="directory"/> and initializes GPU hardware backends.
    /// @param directory Connected Supervisor SUP.DIR service session.
    /// @param outErrCode Receives a diagnostic failure code on initialization failure, or 0 on success.
    /// @returns True when at least one hardware scanout backend initialized cleanly.
    public func InitializeHardware(directory ServiceSession?, out outErrCode uint64) bool {
        outErrCode = 0UL
        _presentedFrames = 0UL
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
            if virtioDev.GetBarSize(4U) >= 0x4000UL && virtioDev.MsixVectorCount >= 2U {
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
                    vDev.Handle,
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

        let virtioHandle = if let vp = _virtioPcie {
            vp.Handle
        } else {
            0UL
        }
        let virtioOk = VirtioGpuDevice.Initialize(
            virtioHandle,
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
            if !VendorPcieGpuDevice.IsActive {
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

    /// Idle poll hook returning false so the GPU driver sleeps ticklessly on its Ring-0 Event Port.
    /// @param host Active service host instance.
    /// @returns Always false.
    public func OnPoll(host BasaltServiceHost) bool {
        let _ = host
        return false
    }

    /// Reclaims all registered images, timeline semaphores, and command buffers belonging to disconnected client <paramref name="clientSlot"/>.
    /// @param clientSlot Zero-based disconnected client session slot.
    public func OnClientDisconnected(clientSlot int32) void {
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
        var i int32 = 0
        while i < _cmdCap {
            CloseClientCommandBuffer(i)
            i = i + 1
        }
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

    /// Ensures the dynamically growable per-client command buffer tables can index <paramref name="slot"/>.
    /// @param slot Zero-based client session slot index.
    private func EnsureCmdCapacity(slot int32) void {
        if slot < _cmdCap {
            return
        }
        var nextCap = _cmdCap
        while nextCap <= slot {
            nextCap = nextCap * 2
        }
        let nextVmo = [nextCap]uint64{}
        let nextAddr = [nextCap]uint64{}
        let nextBytes = [nextCap]uint64{}
        var i int32 = 0
        while i < _cmdCap {
            nextVmo[i] = _clientCmdVmo[i]
            nextAddr[i] = _clientCmdAddr[i]
            nextBytes[i] = _clientCmdBytes[i]
            i = i + 1
        }
        _clientCmdVmo = nextVmo
        _clientCmdAddr = nextAddr
        _clientCmdBytes = nextBytes
        _cmdCap = nextCap
    }

    /// Unmaps, releases VA, and revokes any registered command buffer VMO owned by <paramref name="slot"/>.
    /// @param slot Zero-based client session slot index.
    private func CloseClientCommandBuffer(slot int32) void {
        if slot < 0 || slot >= _cmdCap || _clientCmdVmo[slot] == 0UL {
            return
        }
        let addr = _clientCmdAddr[slot]
        let bytes = _clientCmdBytes[slot]
        if addr != 0UL && bytes > 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _clientCmdVmo[slot], addr, 0UL, bytes)
            BasaltVaAllocator.Release(addr, bytes)
        }
        let _ = SipAbi.CapRevoke(_clientCmdVmo[slot], 1UL)
        _clientCmdVmo[slot] = 0UL
        _clientCmdAddr[slot] = 0UL
        _clientCmdBytes[slot] = 0UL
    }

    /// Maps a per-session read-only Vulkan command buffer VMO grant (4 KB to 64 KB) using <see cref="BasaltVaAllocator"/>.
    /// @param slot Zero-based client session index.
    /// @param ep Client channel endpoint receiving the VMO grant.
    /// @param byteLen Page-aligned byte length of the command buffer VMO.
    /// @returns RpcOk on success, or a negative RPC error code.
    private func HandleRegisterCommandVmo(slot int32, ep uint64, byteLen uint64) int32 {
        var cmdVmo uint64 = 0UL
        if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out cmdVmo) {
            return SipServiceProtocol.RpcErrInvalid
        }
        if slot < 0 || byteLen < 4096UL || byteLen > 65536UL || (byteLen & 4095UL) != 0UL {
            let _ = SipAbi.CapRevoke(cmdVmo, 1UL)
            return SipServiceProtocol.RpcErrInvalid
        }
        EnsureCmdCapacity(slot)
        CloseClientCommandBuffer(slot)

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
        _clientCmdVmo[slot] = cmdVmo
        _clientCmdAddr[slot] = mapAddr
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
    /// @param timelineId One-based timeline semaphore identifier (1..64).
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
        if slot < 0 || slot >= _cmdCap || _clientCmdVmo[slot] == 0UL || _clientCmdAddr[slot] == 0UL {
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

        let cmdAddr = _clientCmdAddr[slot] + cmdOff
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
        let dir ServiceSession? = host.Directory
        var errCode uint64 = 0UL
        if !handler.InitializeHardware(dir, out errCode) {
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
