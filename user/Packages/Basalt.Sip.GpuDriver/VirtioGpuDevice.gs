package Basalt.Sip.GpuDriver

import Basalt.Sip.Common

/// Drives modern VirtIO 1.0+ PCIe virtio-gpu-pci under Intel VT-d DMA and MSI-X with UEFI GOP write-combining scanout mirror and fallback.
public shared class VirtioGpuDevice {
    /// Virtual mapping base for PCIe BAR 4 (16 KB VirtIO modern capability aperture).
    public const Bar4VirtBase uint64 = 0x0000008002000000UL

    /// Virtual mapping base for the 64 KB VirtIO split virtqueue and command/response DMA VMO.
    public const DmaVirtBase uint64 = 0x0000008003000000UL

    /// Virtual mapping base for the UEFI GOP write-combining physical MMIO framebuffer VMO.
    public const GopVirtBase uint64 = 0x0000008010000000UL

    /// Non-identity 4 GB IOVA base for the 64 KB VirtIO queue and command/response DMA VMO.
    public const QueueIova uint64 = 0x0000000100000000UL

    /// Non-identity 8 GB IOVA base for registered client image VMOs (64 MB stride per slot).
    public const ImageIovaBase uint64 = 0x0000000200000000UL

    /// Per-slot IOVA stride (64 MB) separating VT-d DMA image backing apertures for HiDPI scanout surfaces.
    public const ImageIovaStride uint64 = 0x04000000UL

    /// Byte length of the VirtIO queue and command/response DMA VMO (64 KB).
    public const DmaVmoBytes uint64 = 65536UL

    /// Maximum UEFI GOP bytes mapped locally (64 MB for HiDPI scanout apertures).
    public const MaxGopMapBytes uint64 = 67108864UL

    /// Byte offset to the VirtIO Available Ring inside the 64 KB DMA VMO.
    private const AvailOff uint64 = 0x1000UL

    /// Byte offset to the VirtIO Used Ring inside the 64 KB DMA VMO.
    private const UsedOff uint64 = 0x2000UL

    /// Byte offset to the VirtIO GPU command request staging page inside the 64 KB DMA VMO.
    private const ReqOff uint64 = 0x4000UL

    /// Byte offset to the VirtIO GPU command response staging page inside the 64 KB DMA VMO.
    private const RespOff uint64 = 0x5000UL

    /// VirtIO GPU command identifier for GET_DISPLAY_INFO.
    private const CmdGetDisplayInfo uint32 = 0x0100U

    /// VirtIO GPU command identifier for RESOURCE_CREATE_2D.
    private const CmdResourceCreate2D uint32 = 0x0101U

    /// VirtIO GPU command identifier for RESOURCE_UNREF.
    private const CmdResourceUnref uint32 = 0x0102U

    /// VirtIO GPU command identifier for SET_SCANOUT.
    private const CmdSetScanout uint32 = 0x0103U

    /// VirtIO GPU command identifier for RESOURCE_FLUSH.
    private const CmdResourceFlush uint32 = 0x0104U

    /// VirtIO GPU command identifier for TRANSFER_TO_HOST_2D.
    private const CmdTransferToHost2D uint32 = 0x0105U

    /// VirtIO GPU command identifier for RESOURCE_ATTACH_BACKING.
    private const CmdResourceAttachBacking uint32 = 0x0106U

    /// VirtIO GPU command identifier for RESOURCE_DETACH_BACKING.
    private const CmdResourceDetachBacking uint32 = 0x0107U

    /// VirtIO GPU response code indicating command completion with no payload.
    private const RespOkNoData uint32 = 0x1100U

    /// VirtIO GPU response code indicating GET_DISPLAY_INFO payload returned cleanly.
    private const RespOkDisplayInfo uint32 = 0x1101U

    /// VirtIO GPU 2D pixel format code matching VK_FORMAT_B8G8R8A8_UNORM.
    private const VirtioFormatB8G8R8A8Unorm uint32 = 1U

    /// Active backend kind (GpuBackendVirtioVtd or GpuBackendGopFallback).
    public var BackendKind uint32 = VulkanCapsuleProtocol.GpuBackendGopFallback

    /// Negotiated VirtIO feature bits word 1 (expected 0x03 for VERSION_1 and ACCESS_PLATFORM).
    public var NegotiatedFeaturesWord1 uint32 = 0U

    /// Hardware PCI Vendor ID (0x1AF4 for VirtIO, or 0x1234 for GOP fallback).
    public var VendorId uint16 = 0U

    /// Hardware PCI Device ID (0x1050 for VirtIO GPU, or 0x1111 for GOP fallback).
    public var DeviceId uint16 = 0U

    /// Active scanout width reported by VirtIO or GOP.
    public var DisplayWidth uint32 = VulkanCapsuleProtocol.DesktopWidth

    /// Active scanout height reported by VirtIO or GOP.
    public var DisplayHeight uint32 = VulkanCapsuleProtocol.DesktopHeight

    /// Cumulative count of completed hardware VirtIO GPU DMA commands.
    public var DmaCmdCount uint64 = 0UL

    /// Cumulative count of hardware MSI-X controlq interrupts handled via WaitSetWait.
    public var MsixIrqCount uint64 = 0UL

    /// Derived DeviceCap lease handle for virtio-gpu-pci, or 0 in GOP fallback mode.
    private var _devCap uint64 = 0UL

    /// 64 KB DMA VMO backing VirtIO descriptors, rings, and command/response staging pages.
    private var _dmaVmo uint64 = 0UL

    /// Kernel-mediated MSI-X IRQ event handle for VirtIO config vector 0.
    private var _cfgIrq uint64 = 0UL

    /// Kernel-mediated MSI-X IRQ event handle for VirtIO controlq vector 1.
    private var _ctrlIrq uint64 = 0UL

    /// Hardware controlq descriptor ring size reported by COMMON_CFG.
    private var _queueSize uint16 = 0U

    /// Ring-3 MMIO virtual address for kicking controlq inside BAR 4 NOTIFY_CFG.
    private var _notifyVirtAddr uint64 = 0UL

    /// Next Available Ring index to publish on controlq.
    private var _availIdx uint16 = 0U

    /// Last observed Used Ring index processed from controlq.
    private var _lastUsedIdx uint16 = 0U

    /// Currently active VirtIO GPU scanout 0 resource identifier, or 0 if unset.
    private var _activeScanoutResId uint32 = 0U

    /// Active scanout 0 width in pixels.
    private var _activeScanoutW uint32 = 0U

    /// Active scanout 0 height in pixels.
    private var _activeScanoutH uint32 = 0U

    /// Monotonic VirtIO GPU 2D resource identifier allocator.
    private var _nextResourceId uint32 = 1U

    /// Derived RW write-combining UEFI GOP framebuffer VMO grant, or 0 if absent.
    private var _gopVmo uint64 = 0UL

    /// Mapped byte length of the UEFI GOP framebuffer VMO.
    private var _gopMappedBytes uint64 = 0UL

    /// Visible UEFI GOP framebuffer width in pixels.
    private var _gopWidth uint32 = 0U

    /// Visible UEFI GOP framebuffer height in pixels.
    private var _gopHeight uint32 = 0U

    /// UEFI GOP scanline stride in 32-bit pixels.
    private var _gopStridePixels uint32 = 0U

    /// UEFI GOP pixel format (0=RGBX, 1=BGRX).
    private var _gopPixelFormat uint32 = 1U

    /// True when PCIe BAR 4 is mapped at <see cref="Bar4VirtBase"/> and safe to issue a hardware reset write.
    private var _bar4Mapped bool = false

    /// Last hardware bring-up diagnostic code (0 on success, or 0xDEAD3C2x on failure).
    public var LastInitError uint64 = 0UL

    /// Initializes the VirtIO GPU PCIe VT-d backend when <paramref name="devCap"/> is non-zero and maps the optional UEFI GOP WC mirror VMO.
    /// @param devCap Derived DeviceCap lease for virtio-gpu-pci, or 0 for GOP-only fallback.
    /// @param gopVmo Optional derived RW write-combining GOP framebuffer VMO grant, or 0.
    /// @param gopByteLen Total byte length of the GOP framebuffer VMO.
    /// @param gopWidth Visible GOP horizontal resolution in pixels.
    /// @param gopHeight Visible GOP vertical resolution in pixels.
    /// @param gopStridePixels GOP scanline stride in 32-bit pixels.
    /// @param gopPixelFormat UEFI GOP pixel format (0=RGBX, 1=BGRX).
    /// @returns True when at least one hardware scanout backend initialized cleanly.
    public func Initialize(
        devCap uint64,
        gopVmo uint64,
        gopByteLen uint64,
        gopWidth uint32,
        gopHeight uint32,
        gopStridePixels uint32,
        gopPixelFormat uint32
    ) bool {
        _devCap = devCap
        _dmaVmo = 0UL
        _cfgIrq = 0UL
        _ctrlIrq = 0UL
        _queueSize = 0U
        _notifyVirtAddr = 0UL
        _availIdx = 0U
        _lastUsedIdx = 0U
        _activeScanoutResId = 0U
        _activeScanoutW = 0U
        _activeScanoutH = 0U
        _nextResourceId = 1U
        _bar4Mapped = false
        DmaCmdCount = 0UL
        MsixIrqCount = 0UL
        NegotiatedFeaturesWord1 = 0U
        LastInitError = 0UL

        _gopVmo = gopVmo
        _gopMappedBytes = 0UL
        _gopWidth = gopWidth
        _gopHeight = gopHeight
        _gopStridePixels = gopStridePixels
        _gopPixelFormat = gopPixelFormat

        if _gopVmo != 0UL && gopByteLen >= 4096UL && gopWidth > 0U && gopHeight > 0U && gopStridePixels >= gopWidth {
            let mapLen = if gopByteLen > MaxGopMapBytes {
                MaxGopMapBytes
            } else {
                gopByteLen
            }
            var gopMapped uint64 = 0UL
            if SipAbi.VmoMap(0UL, _gopVmo, GopVirtBase, 0UL, mapLen, SipAbi.ProtReadWrite, out gopMapped) == 0L {
                _gopMappedBytes = mapLen
                DisplayWidth = gopWidth
                DisplayHeight = gopHeight
            }
        }

        if _devCap == 0UL {
            if _gopMappedBytes == 0UL {
                if _gopVmo != 0UL {
                    let _ = SipAbi.CapRevoke(_gopVmo, 1UL)
                    _gopVmo = 0UL
                }
                return false
            }
            BackendKind = VulkanCapsuleProtocol.GpuBackendGopFallback
            VendorId = 0x1234U
            DeviceId = 0x1111U
            return true
        }

        if !InitVirtioPciHardware() {
            ShutdownVirtioPciOnly()
            if _gopMappedBytes > 0UL {
                BackendKind = VulkanCapsuleProtocol.GpuBackendGopFallback
                VendorId = 0x1234U
                DeviceId = 0x1111U
                return true
            }
            ShutdownHardware()
            return false
        }

        BackendKind = VulkanCapsuleProtocol.GpuBackendVirtioVtd
        VendorId = 0x1AF4U
        DeviceId = 0x1050U
        return true
    }

    /// Maps BAR 4, binds the 64 KB DMA VMO and MSI-X vectors, negotiates VirtIO 1.0+ ACCESS_PLATFORM, and proves controlq DMA via GET_DISPLAY_INFO.
    /// @returns True when virtio-gpu-pci completed bring-up and responded to GET_DISPLAY_INFO over VT-d DMA + MSI-X.
    private func InitVirtioPciHardware() bool {
        var barVirt uint64 = 0UL
        var dmaMapped uint64 = 0UL
        if SipAbi.MmioMapBar(_devCap, 4UL, Bar4VirtBase, out barVirt) != 0L {
            LastInitError = 0xDEAD3C21UL
            return false
        }
        _bar4Mapped = true
        if SipAbi.VmoCreate(DmaVmoBytes, out _dmaVmo) != 0L {
            LastInitError = 0xDEAD3C22UL
            return false
        }
        if SipAbi.VmoMap(0UL, _dmaVmo, DmaVirtBase, 0UL, DmaVmoBytes, SipAbi.ProtReadWrite, out dmaMapped) != 0L {
            LastInitError = 0xDEAD3C23UL
            return false
        }
        if SipAbi.IommuBindVmo(_devCap, _dmaVmo, QueueIova, SipAbi.DmaReadWrite) != 0L {
            LastInitError = 0xDEAD3C24UL
            return false
        }
        if SipAbi.IrqBindEvent(_devCap, 0UL, out _cfgIrq) != 0L {
            LastInitError = 0xDEAD3C25UL
            return false
        }
        if SipAbi.IrqBindEvent(_devCap, 1UL, out _ctrlIrq) != 0L {
            LastInitError = 0xDEAD3C26UL
            return false
        }

        SipAbi.MemZero(DmaVirtBase, DmaVmoBytes)
        SipAbi.MemoryFence()

        let common = Bar4VirtBase
        SipAbi.WriteU8(common + 0x14UL, 0U)
        SipAbi.MemoryFence()
        var resetSpins uint64 = 0UL
        while SipAbi.ReadU8(common + 0x14UL) != 0U && resetSpins < 100000UL {
            SipAbi.SpinPause()
            resetSpins = resetSpins + 1UL
        }
        if SipAbi.ReadU8(common + 0x14UL) != 0U {
            LastInitError = 0xDEAD3C27UL
            return false
        }

        SipAbi.WriteU8(common + 0x14UL, 1U)
        SipAbi.MemoryFence()
        SipAbi.WriteU8(common + 0x14UL, 3U)
        SipAbi.MemoryFence()

        SipAbi.WriteU32(common + 0x00UL, 0U)
        SipAbi.MemoryFence()
        let _ = SipAbi.ReadU32(common + 0x04UL)

        SipAbi.WriteU32(common + 0x00UL, 1U)
        SipAbi.MemoryFence()
        let featWord1 = SipAbi.ReadU32(common + 0x04UL)
        if (featWord1 & 0x03U) != 0x03U {
            LastInitError = 0xDEAD3C28UL | (uint64(featWord1) << 32)
            return false
        }

        SipAbi.WriteU32(common + 0x08UL, 0U)
        SipAbi.MemoryFence()
        SipAbi.WriteU32(common + 0x0CUL, 0U)
        SipAbi.MemoryFence()

        SipAbi.WriteU32(common + 0x08UL, 1U)
        SipAbi.MemoryFence()
        SipAbi.WriteU32(common + 0x0CUL, 0x03U)
        SipAbi.MemoryFence()
        NegotiatedFeaturesWord1 = 0x03U

        SipAbi.WriteU8(common + 0x14UL, 11U)
        SipAbi.MemoryFence()
        if (SipAbi.ReadU8(common + 0x14UL) & 8U) == 0U {
            LastInitError = 0xDEAD3C29UL
            return false
        }

        SipAbi.WriteU16(common + 0x10UL, 0U)
        SipAbi.MemoryFence()
        if SipAbi.ReadU16(common + 0x10UL) != 0U {
            LastInitError = 0xDEAD3C2AUL
            return false
        }

        SipAbi.WriteU16(common + 0x16UL, 0U)
        SipAbi.MemoryFence()
        let hwQueueSize = SipAbi.ReadU16(common + 0x18UL)
        if hwQueueSize < 8U || hwQueueSize > 256U {
            LastInitError = 0xDEAD3C2BUL | (uint64(hwQueueSize) << 32)
            return false
        }
        _queueSize = hwQueueSize

        let descIova = QueueIova
        let availIova = QueueIova + AvailOff
        let usedIova = QueueIova + UsedOff
        SipAbi.WriteU32(common + 0x20UL, uint32(descIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(common + 0x24UL, uint32(descIova >> 32))
        SipAbi.WriteU32(common + 0x28UL, uint32(availIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(common + 0x2CUL, uint32(availIova >> 32))
        SipAbi.WriteU32(common + 0x30UL, uint32(usedIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(common + 0x34UL, uint32(usedIova >> 32))
        SipAbi.MemoryFence()

        SipAbi.WriteU16(common + 0x1AUL, 1U)
        SipAbi.MemoryFence()
        if SipAbi.ReadU16(common + 0x1AUL) != 1U {
            LastInitError = 0xDEAD3C2CUL
            return false
        }

        let notifyOff = uint64(SipAbi.ReadU16(common + 0x1EUL))
        _notifyVirtAddr = Bar4VirtBase + 0x3000UL + (notifyOff * 4UL)

        SipAbi.WriteU16(common + 0x1CUL, 1U)
        SipAbi.MemoryFence()

        SipAbi.WriteU8(common + 0x14UL, 15U)
        SipAbi.MemoryFence()

        if !ProbeDisplayInfo() {
            LastInitError = 0xDEAD3C2DUL
            return false
        }
        return true
    }

    /// Executes VIRTIO_GPU_CMD_GET_DISPLAY_INFO over controlq DMA and MSI-X WaitSetWait.
    /// @returns True when virtio-gpu-pci returned VIRTIO_GPU_RESP_OK_DISPLAY_INFO.
    private func ProbeDisplayInfo() bool {
        let req = DmaVirtBase + ReqOff
        let resp = DmaVirtBase + RespOff
        SipAbi.MemZero(req, 64UL)
        SipAbi.MemZero(resp, 512UL)
        SipAbi.WriteU32(req + 0x00UL, CmdGetDisplayInfo)
        if !SubmitControlCommand(24U, 408U) {
            return false
        }
        let respType = SipAbi.ReadU32(resp + 0x00UL)
        if respType != RespOkDisplayInfo {
            return false
        }
        let w = SipAbi.ReadU32(resp + 0x20UL)
        let h = SipAbi.ReadU32(resp + 0x24UL)
        if w > 0U && h > 0U {
            DisplayWidth = w
            DisplayHeight = h
        }
        return true
    }

    /// Binds a registered image VMO into the VT-d IOMMU domain and attaches it as a VirtIO GPU 2D resource when hardware VirtIO is active.
    /// @param slotIdx Zero-based image slot index (0..15) determining its non-identity IOVA.
    /// @param imgVmo Derived image VMO handle with Map and Read rights.
    /// @param byteLen Page-aligned byte length of the image VMO.
    /// @param width Image width in pixels.
    /// @param height Image height in pixels.
    /// @param outResId Receives the allocated non-zero VirtIO 2D resource identifier, or 0 in GOP fallback mode.
    /// @param outIova Receives the bound non-identity IOVA, or 0 in GOP fallback mode.
    /// @returns True on success.
    public func AttachImageResource(
        slotIdx uint32,
        imgVmo uint64,
        byteLen uint64,
        width uint32,
        height uint32,
        out outResId uint32,
        out outIova uint64
    ) bool {
        outResId = 0U
        outIova = 0UL
        if BackendKind != VulkanCapsuleProtocol.GpuBackendVirtioVtd || _devCap == 0UL {
            return true
        }
        if slotIdx >= uint32(VulkanCommandProcessor.MaxImages) || byteLen == 0UL || byteLen > ImageIovaStride {
            return false
        }

        let iova = ImageIovaBase + (uint64(slotIdx) * ImageIovaStride)
        if SipAbi.IommuBindVmo(_devCap, imgVmo, iova, SipAbi.DmaRead) != 0L {
            return false
        }

        let resId = _nextResourceId
        _nextResourceId = if _nextResourceId == 0xFFFFFFFFU {
            1U
        } else {
            _nextResourceId + 1U
        }

        let req = DmaVirtBase + ReqOff
        let resp = DmaVirtBase + RespOff
        SipAbi.MemZero(req, 64UL)
        SipAbi.MemZero(resp, 64UL)
        SipAbi.WriteU32(req + 0x00UL, CmdResourceCreate2D)
        SipAbi.WriteU32(req + 0x18UL, resId)
        SipAbi.WriteU32(req + 0x1CUL, VirtioFormatB8G8R8A8Unorm)
        SipAbi.WriteU32(req + 0x20UL, width)
        SipAbi.WriteU32(req + 0x24UL, height)
        if !SubmitControlCommand(40U, 24U) || SipAbi.ReadU32(resp + 0x00UL) != RespOkNoData {
            let _ = SipAbi.IommuUnbindVmo(_devCap, imgVmo, iova)
            return false
        }

        SipAbi.MemZero(req, 64UL)
        SipAbi.MemZero(resp, 64UL)
        SipAbi.WriteU32(req + 0x00UL, CmdResourceAttachBacking)
        SipAbi.WriteU32(req + 0x18UL, resId)
        SipAbi.WriteU32(req + 0x1CUL, 1U)
        SipAbi.WriteU64(req + 0x20UL, iova)
        SipAbi.WriteU32(req + 0x28UL, uint32(byteLen))
        SipAbi.WriteU32(req + 0x2CUL, 0U)
        if !SubmitControlCommand(48U, 24U) || SipAbi.ReadU32(resp + 0x00UL) != RespOkNoData {
            UnrefResourceOnly(resId)
            let _ = SipAbi.IommuUnbindVmo(_devCap, imgVmo, iova)
            return false
        }

        outResId = resId
        outIova = iova
        return true
    }

    /// Detaches and destroys a VirtIO 2D resource and unbinds its VMO from the VT-d IOMMU domain.
    /// @param imgVmo Image VMO handle previously bound.
    /// @param resId Allocated VirtIO 2D resource identifier, or 0.
    /// @param iova Non-identity IOVA bound for the image, or 0.
    public func DetachImageResource(imgVmo uint64, resId uint32, iova uint64) void {
        if BackendKind != VulkanCapsuleProtocol.GpuBackendVirtioVtd || _devCap == 0UL {
            return
        }
        if resId != 0U {
            if _activeScanoutResId == resId {
                let req0 = DmaVirtBase + ReqOff
                let resp0 = DmaVirtBase + RespOff
                SipAbi.MemZero(req0, 64UL)
                SipAbi.MemZero(resp0, 64UL)
                SipAbi.WriteU32(req0 + 0x00UL, CmdSetScanout)
                SipAbi.WriteU32(req0 + 0x28UL, 0U)
                SipAbi.WriteU32(req0 + 0x2CUL, 0U)
                let _ = SubmitControlCommand(48U, 24U)
                _activeScanoutResId = 0U
                _activeScanoutW = 0U
                _activeScanoutH = 0U
            }

            let req = DmaVirtBase + ReqOff
            let resp = DmaVirtBase + RespOff
            SipAbi.MemZero(req, 64UL)
            SipAbi.MemZero(resp, 64UL)
            SipAbi.WriteU32(req + 0x00UL, CmdResourceDetachBacking)
            SipAbi.WriteU32(req + 0x18UL, resId)
            let _ = SubmitControlCommand(32U, 24U)
            UnrefResourceOnly(resId)
        }
        if imgVmo != 0UL && iova != 0UL {
            let _ = SipAbi.IommuUnbindVmo(_devCap, imgVmo, iova)
        }
    }

    /// Presents a VirtIO GPU 2D resource to scanout 0 via SET_SCANOUT, TRANSFER_TO_HOST_2D, and RESOURCE_FLUSH over VT-d DMA + MSI-X.
    /// @param resId VirtIO 2D resource identifier.
    /// @param imgWidth Full image width in pixels.
    /// @param imgHeight Full image height in pixels.
    /// @param strideBytes Image row stride in bytes.
    /// @param dirtyX Dirty rectangle left X coordinate.
    /// @param dirtyY Dirty rectangle top Y coordinate.
    /// @param dirtyW Dirty rectangle width in pixels.
    /// @param dirtyH Dirty rectangle height in pixels.
    /// @returns True when all VirtIO GPU DMA commands returned VIRTIO_GPU_RESP_OK_NODATA.
    public func PresentVirtio2D(
        resId uint32,
        imgWidth uint32,
        imgHeight uint32,
        strideBytes uint32,
        dirtyX uint32,
        dirtyY uint32,
        dirtyW uint32,
        dirtyH uint32
    ) bool {
        if BackendKind != VulkanCapsuleProtocol.GpuBackendVirtioVtd || resId == 0U || dirtyW == 0U || dirtyH == 0U {
            return false
        }
        if dirtyX >= imgWidth ||
            dirtyY >= imgHeight ||
            (uint64(dirtyX) + uint64(dirtyW)) > uint64(imgWidth) ||
            (uint64(dirtyY) + uint64(dirtyH)) > uint64(imgHeight) {
            return false
        }

        let req = DmaVirtBase + ReqOff
        let resp = DmaVirtBase + RespOff

        if _activeScanoutResId != resId || _activeScanoutW != imgWidth || _activeScanoutH != imgHeight {
            SipAbi.MemZero(req, 64UL)
            SipAbi.MemZero(resp, 64UL)
            SipAbi.WriteU32(req + 0x00UL, CmdSetScanout)
            SipAbi.WriteU32(req + 0x18UL, 0U)
            SipAbi.WriteU32(req + 0x1CUL, 0U)
            SipAbi.WriteU32(req + 0x20UL, imgWidth)
            SipAbi.WriteU32(req + 0x24UL, imgHeight)
            SipAbi.WriteU32(req + 0x28UL, 0U)
            SipAbi.WriteU32(req + 0x2CUL, resId)
            if !SubmitControlCommand(48U, 24U) || SipAbi.ReadU32(resp + 0x00UL) != RespOkNoData {
                return false
            }
            _activeScanoutResId = resId
            _activeScanoutW = imgWidth
            _activeScanoutH = imgHeight
        }

        let offset = (uint64(dirtyY) * uint64(strideBytes)) + (uint64(dirtyX) * 4UL)
        SipAbi.MemZero(req, 64UL)
        SipAbi.MemZero(resp, 64UL)
        SipAbi.WriteU32(req + 0x00UL, CmdTransferToHost2D)
        SipAbi.WriteU32(req + 0x18UL, dirtyX)
        SipAbi.WriteU32(req + 0x1CUL, dirtyY)
        SipAbi.WriteU32(req + 0x20UL, dirtyW)
        SipAbi.WriteU32(req + 0x24UL, dirtyH)
        SipAbi.WriteU64(req + 0x28UL, offset)
        SipAbi.WriteU32(req + 0x30UL, resId)
        if !SubmitControlCommand(56U, 24U) || SipAbi.ReadU32(resp + 0x00UL) != RespOkNoData {
            return false
        }

        SipAbi.MemZero(req, 64UL)
        SipAbi.MemZero(resp, 64UL)
        SipAbi.WriteU32(req + 0x00UL, CmdResourceFlush)
        SipAbi.WriteU32(req + 0x18UL, dirtyX)
        SipAbi.WriteU32(req + 0x1CUL, dirtyY)
        SipAbi.WriteU32(req + 0x20UL, dirtyW)
        SipAbi.WriteU32(req + 0x24UL, dirtyH)
        SipAbi.WriteU32(req + 0x28UL, resId)
        if !SubmitControlCommand(48U, 24U) || SipAbi.ReadU32(resp + 0x00UL) != RespOkNoData {
            return false
        }

        return true
    }

    /// Blits a B8G8R8A8 image rectangle directly into the write-combining UEFI GOP framebuffer VMO when mapped.
    /// @param srcVaddr Mapped readable virtual base address of the source B8G8R8A8 image.
    /// @param srcStrideBytes Row stride of the source image in bytes.
    /// @param dirtyX Dirty rectangle left X coordinate.
    /// @param dirtyY Dirty rectangle top Y coordinate.
    /// @param dirtyW Dirty rectangle width in pixels.
    /// @param dirtyH Dirty rectangle height in pixels.
    /// @returns True when the GOP framebuffer was mapped and updated cleanly.
    public func BlitToGopWc(
        srcVaddr uint64,
        srcStrideBytes uint32,
        dirtyX uint32,
        dirtyY uint32,
        dirtyW uint32,
        dirtyH uint32
    ) bool {
        if _gopMappedBytes == 0UL || _gopWidth == 0U || _gopHeight == 0U {
            return false
        }
        if dirtyX >= _gopWidth || dirtyY >= _gopHeight || dirtyW == 0U || dirtyH == 0U {
            return true
        }

        let remW = uint64(_gopWidth - dirtyX)
        let copyW = if uint64(dirtyW) > remW {
            uint32(remW)
        } else {
            dirtyW
        }
        let remH = uint64(_gopHeight - dirtyY)
        var copyH = if uint64(dirtyH) > remH {
            uint32(remH)
        } else {
            dirtyH
        }

        let dstStrideBytes = uint64(_gopStridePixels) * 4UL
        let maxRows = uint32(_gopMappedBytes / dstStrideBytes)
        if dirtyY >= maxRows {
            return true
        }
        let remRows = uint64(maxRows - dirtyY)
        if uint64(copyH) > remRows {
            copyH = uint32(remRows)
        }

        let rowBytes = uint64(copyW) * 4UL
        var row uint32 = 0U
        while row < copyH {
            let y = dirtyY + row
            let srcRow = srcVaddr + (uint64(y) * uint64(srcStrideBytes)) + (uint64(dirtyX) * 4UL)
            let dstRow = GopVirtBase + (uint64(y) * dstStrideBytes) + (uint64(dirtyX) * 4UL)
            if _gopPixelFormat == 1U {
                SipAbi.MemCopy(dstRow, srcRow, rowBytes)
            } else {
                var col uint32 = 0U
                while col < copyW {
                    let bgra = SipAbi.ReadU32(srcRow + (uint64(col) * 4UL))
                    let b = bgra & 0xFFU
                    let g = (bgra >> 8) & 0xFFU
                    let r = (bgra >> 16) & 0xFFU
                    let rgba = 0xFF000000U | (b << 16) | (g << 8) | r
                    SipAbi.WriteU32(dstRow + (uint64(col) * 4UL), rgba)
                    col = col + 1U
                }
            }
            row = row + 1U
        }
        SipAbi.MemoryFence()
        return true
    }

    /// Resets VirtIO PCIe hardware and releases PCIe DMA, IRQ, and DeviceCap resources while preserving any mapped GOP VMO.
    private func ShutdownVirtioPciOnly() void {
        if _bar4Mapped && _devCap != 0UL {
            SipAbi.WriteU8(Bar4VirtBase + 0x14UL, 0U)
            SipAbi.MemoryFence()
        }
        _bar4Mapped = false
        if _ctrlIrq != 0UL {
            let _ = SipAbi.CapRevoke(_ctrlIrq, 0UL)
            _ctrlIrq = 0UL
        }
        if _cfgIrq != 0UL {
            let _ = SipAbi.CapRevoke(_cfgIrq, 0UL)
            _cfgIrq = 0UL
        }
        if _dmaVmo != 0UL {
            if _devCap != 0UL {
                let _ = SipAbi.IommuUnbindVmo(_devCap, _dmaVmo, QueueIova)
            }
            let _ = SipAbi.VmoUnmap(0UL, _dmaVmo, DmaVirtBase, 0UL, DmaVmoBytes)
            let _ = SipAbi.CapRevoke(_dmaVmo, 1UL)
            _dmaVmo = 0UL
        }
        if _devCap != 0UL {
            let _ = SipAbi.CapRevoke(_devCap, 0UL)
            _devCap = 0UL
        }
    }

    /// Resets VirtIO hardware, unbinds DMA VMOs, revokes IRQ and DeviceCap handles, and unmaps local hardware VMOs.
    public func ShutdownHardware() void {
        ShutdownVirtioPciOnly()
        if _gopVmo != 0UL {
            if _gopMappedBytes > 0UL {
                let _ = SipAbi.VmoUnmap(0UL, _gopVmo, GopVirtBase, 0UL, _gopMappedBytes)
                _gopMappedBytes = 0UL
            }
            let _ = SipAbi.CapRevoke(_gopVmo, 1UL)
            _gopVmo = 0UL
        }
    }

    /// Releases a VirtIO 2D resource handle without touching IOMMU bindings.
    /// @param resId Resource identifier to unref.
    private func UnrefResourceOnly(resId uint32) void {
        let req = DmaVirtBase + ReqOff
        let resp = DmaVirtBase + RespOff
        SipAbi.MemZero(req, 64UL)
        SipAbi.MemZero(resp, 64UL)
        SipAbi.WriteU32(req + 0x00UL, CmdResourceUnref)
        SipAbi.WriteU32(req + 0x18UL, resId)
        let _ = SubmitControlCommand(32U, 24U)
    }

    /// Submits one request/response descriptor chain on VirtIO controlq and blocks on MSI-X WaitSetWait until used.idx advances.
    /// @param reqLen Byte length of the staged request at ReqOff.
    /// @param respLen Byte length of the staged response buffer at RespOff.
    /// @returns True when hardware completed the descriptor chain cleanly.
    private func SubmitControlCommand(reqLen uint32, respLen uint32) bool {
        if _queueSize == 0U || _ctrlIrq == 0UL {
            return false
        }

        let d0 = DmaVirtBase + 0x00UL
        SipAbi.WriteU64(d0 + 0x00UL, QueueIova + ReqOff)
        SipAbi.WriteU32(d0 + 0x08UL, reqLen)
        SipAbi.WriteU16(d0 + 0x0CUL, 1U)
        SipAbi.WriteU16(d0 + 0x0EUL, 1U)

        let d1 = DmaVirtBase + 0x10UL
        SipAbi.WriteU64(d1 + 0x00UL, QueueIova + RespOff)
        SipAbi.WriteU32(d1 + 0x08UL, respLen)
        SipAbi.WriteU16(d1 + 0x0CUL, 2U)
        SipAbi.WriteU16(d1 + 0x0EUL, 0U)

        let availBase = DmaVirtBase + AvailOff
        let slot = uint64(_availIdx % _queueSize)
        SipAbi.WriteU16(availBase + 4UL + (slot * 2UL), 0U)
        SipAbi.MemoryFence()
        _availIdx = _availIdx + 1U
        SipAbi.WriteU16(availBase + 2UL, _availIdx)
        SipAbi.MemoryFence()

        SipAbi.WriteU16(_notifyVirtAddr, 0U)
        SipAbi.MemoryFence()

        let usedIdxAddr = DmaVirtBase + UsedOff + 2UL
        var curUsed = SipAbi.ReadU16(usedIdxAddr)
        while curUsed == _lastUsedIdx {
            var waitIdx uint64 = 0UL
            let wSt = SipAbi.WaitSetWait(0UL, _ctrlIrq, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
            if wSt != 0L {
                return false
            }
            MsixIrqCount = MsixIrqCount + 1UL
            SipAbi.MemoryFence()
            curUsed = SipAbi.ReadU16(usedIdxAddr)
        }
        _lastUsedIdx = curUsed
        DmaCmdCount = DmaCmdCount + 1UL
        return true
    }
}
