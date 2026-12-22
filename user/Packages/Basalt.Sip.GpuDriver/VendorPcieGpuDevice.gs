package Basalt.Sip.GpuDriver

import Basalt.Sdk
import Basalt.Sdk.Abi
import Basalt.Sdk.Driver
import Basalt.Sip.Common

/// Drives bare-metal vendor PCIe Class 0x03 GPUs (AMD Radeon CRTC and 2D blit engine, Intel, and NVIDIA ReBAR VRAM apertures) inside the Ring-3 IOMMU capsule.
public shared class VendorPcieGpuDevice {
    /// Non-identity 4 GB IOVA base for the vendor GPU 64 KB DMA command ring VMO.
    public const QueueIova uint64 = 0x0000000100000000UL

    /// Byte length of the vendor GPU command ring DMA VMO (64 KB).
    public const DmaVmoBytes uint64 = 65536UL

    /// Maximum linear VRAM BAR aperture mapped by Call 13 (64 GB for full ReBAR GPUs).
    private const MaxMappedVramBytes uint64 = 68719476736UL

    /// Offscreen VRAM byte offset used as the source surface for AMD Radeon hardware 2D GUI engine blits (2 MB).
    private const StagingVramOffset uint64 = 0x00200000UL

    /// Radeon MMIO register offset for CRTC_GEN_CNTL.
    private const RegCrtcGenCntl uint64 = 0x0050UL

    /// Radeon MMIO register offset for CRTC_EXT_CNTL.
    private const RegCrtcExtCntl uint64 = 0x0054UL

    /// Radeon MMIO register offset for CRTC_H_TOTAL_DISP.
    private const RegCrtcHTotalDisp uint64 = 0x0200UL

    /// Radeon MMIO register offset for CRTC_V_TOTAL_DISP.
    private const RegCrtcVTotalDisp uint64 = 0x0208UL

    /// Radeon MMIO register offset for CRTC_OFFSET.
    private const RegCrtcOffset uint64 = 0x0224UL

    /// Radeon MMIO register offset for CRTC_PITCH.
    private const RegCrtcPitch uint64 = 0x022CUL

    /// Radeon 2D engine MMIO register offset for SRC_PITCH_OFFSET.
    private const RegSrcPitchOffset uint64 = 0x1428UL

    /// Radeon 2D engine MMIO register offset for DST_PITCH_OFFSET.
    private const RegDstPitchOffset uint64 = 0x142CUL

    /// Radeon 2D engine MMIO register offset for SRC_Y_X.
    private const RegSrcYX uint64 = 0x1434UL

    /// Radeon 2D engine MMIO register offset for DST_Y_X.
    private const RegDstYX uint64 = 0x1438UL

    /// Radeon 2D engine MMIO register offset for DST_HEIGHT_WIDTH (triggers 2D blit).
    private const RegDstHeightWidth uint64 = 0x143CUL

    /// Radeon 2D engine MMIO register offset for DP_GUI_MASTER_CNTL.
    private const RegDpGuiMasterCntl uint64 = 0x146CUL

    /// Radeon 2D engine MMIO register offset for DP_CNTL.
    private const RegDpCntl uint64 = 0x16C0UL

    /// Radeon 2D engine MMIO register offset for DEFAULT_SC_BOTTOM_RIGHT.
    private const RegDefaultScBottomRight uint64 = 0x16E8UL

    /// Non-zero when a vendor PCIe Class 0x03 GPU initialized cleanly inside GPUDRV.EXE.
    public var IsActive bool = false

    /// Discovered PCI Vendor ID (0x1002 AMD, 0x8086 Intel, or 0x10DE NVIDIA).
    public var VendorId uint16 = 0U

    /// Discovered PCI Device ID of the vendor GPU.
    public var DeviceId uint16 = 0U

    /// Mapped byte length of the vendor GPU MMIO control register BAR.
    public var MmioMappedBytes uint64 = 0UL

    /// Mapped byte length of the vendor GPU linear VRAM BAR aperture.
    public var VramMappedBytes uint64 = 0UL

    /// Cumulative count of hardware VRAM scanout presents or 2D engine blits executed.
    public var HwBlitCount uint64 = 0UL

    /// 64-bit FNV-1a digest read back directly from active hardware VRAM scanout memory after the most recent present.
    public var LastVramScanoutHash uint64 = 0UL

    /// Diagnostic code recorded if vendor PCIe GPU initialization fails.
    public var LastInitError uint64 = 0UL

    /// Active hardware scanout width in pixels exposed to `GPU.VK` display queries.
    public var DisplayWidth uint32 = VulkanCapsuleProtocol.DesktopWidth

    /// Active hardware scanout height in pixels exposed to `GPU.VK` display queries.
    public var DisplayHeight uint32 = VulkanCapsuleProtocol.DesktopHeight

    /// Monotonic TSC timestamp recorded after the most recent vendor GPU present.
    public var LastPresentTsc uint64 = 0UL

    /// True when the active vendor VRAM BAR aperture directly backs the live UEFI GOP framebuffer.
    public var SharesGopAperture bool = false

    /// Derived DeviceCap lease handle for the vendor PCIe GPU.
    private var _devCap uint64 = 0UL

    /// Dynamically mapped virtual base address for the vendor GPU MMIO register BAR.
    private var _mmioVirt uint64 = 0UL

    /// Dynamically mapped virtual base address for the vendor GPU linear VRAM BAR.
    private var _vramVirt uint64 = 0UL

    /// Dynamically allocated virtual base address for the 64 KB DMA command ring VMO.
    private var _dmaVirt uint64 = 0UL

    /// 64 KB DMA command ring VMO bound into the vendor GPU IOMMU domain.
    private var _dmaVmo uint64 = 0UL

    /// Optional kernel-mediated MSI-X or MSI IRQ event handle.
    private var _irqHandle uint64 = 0UL

    /// True when direct AMD Radeon RV100 or Rage128 CRTC and 2D GUI hardware blit registers are active.
    private var _useRadeon2DEngine bool = false

    /// Active byte offset inside mapped BAR VRAM where scanout pixels reside.
    private var _scanoutVramOffset uint64 = 0UL

    /// Active hardware scanout width in pixels.
    private var _scanoutWidth uint32 = VulkanCapsuleProtocol.DesktopWidth

    /// Active hardware scanout height in pixels.
    private var _scanoutHeight uint32 = VulkanCapsuleProtocol.DesktopHeight

    /// Active hardware scanout stride in bytes.
    private var _scanoutStrideBytes uint32 = VulkanCapsuleProtocol.DesktopStrideBytes

    /// Active UEFI GOP pixel format when <see cref="SharesGopAperture"/> is true (0=RGBX, 1=BGRX).
    private var _scanoutPixelFormat uint32 = 1U

    /// Initializes the bare-metal vendor PCIe GPU backend, mapping MMIO and WC VRAM BARs via <see cref="PcieDevice.MapBar"/> and binding an IOMMU command ring.
    /// @param vendorDev Leased vendor PCIe GPU <see cref="PcieDevice"/> wrapper.
    /// @param vendorAndDevicePacked Low 16 bits Vendor ID, bits 31..16 Device ID, high 32 bits MSI-X vector count.
    /// @param mmioBarPacked Bits 63..56 MMIO BAR index, bits 55..0 BAR byte size.
    /// @param vramBarPacked Bits 63..56 VRAM BAR index, bits 55..0 BAR byte size.
    /// @param vramPhysBase Physical base address of the linear VRAM BAR for bare-metal UEFI GOP aperture overlap detection.
    /// @param gopPhysBase Physical base address of the UEFI GOP framebuffer, or 0.
    /// @param gopWidth Visible UEFI GOP horizontal resolution in pixels, or 0.
    /// @param gopHeight Visible UEFI GOP vertical resolution in pixels, or 0.
    /// @param gopStridePixels UEFI GOP scanline pitch in 32-bit pixels, or 0.
    /// @param gopPixelFormat UEFI GOP pixel format (0=RGBX, 1=BGRX).
    /// @returns True when the vendor PCIe GPU initialized cleanly.
    public func Initialize(
        vendorDev PcieDevice?,
        vendorAndDevicePacked uint64,
        mmioBarPacked uint64,
        vramBarPacked uint64,
        vramPhysBase uint64,
        gopPhysBase uint64,
        gopWidth uint32,
        gopHeight uint32,
        gopStridePixels uint32,
        gopPixelFormat uint32
    ) bool {
        IsActive = false
        VendorId = 0U
        DeviceId = 0U
        MmioMappedBytes = 0UL
        VramMappedBytes = 0UL
        HwBlitCount = 0UL
        LastVramScanoutHash = 0UL
        LastInitError = 0UL
        LastPresentTsc = 0UL
        SharesGopAperture = false
        _devCap = 0UL
        _mmioVirt = 0UL
        _vramVirt = 0UL
        _dmaVirt = 0UL
        _dmaVmo = 0UL
        _irqHandle = 0UL
        _useRadeon2DEngine = false
        _scanoutVramOffset = 0UL
        _scanoutWidth = VulkanCapsuleProtocol.DesktopWidth
        _scanoutHeight = VulkanCapsuleProtocol.DesktopHeight
        _scanoutStrideBytes = VulkanCapsuleProtocol.DesktopStrideBytes
        _scanoutPixelFormat = 1U
        DisplayWidth = _scanoutWidth
        DisplayHeight = _scanoutHeight

        if vendorDev == nil || vendorDev.Handle == 0UL {
            return false
        }
        let devCap = vendorDev.Handle
        _devCap = devCap

        VendorId = uint16(vendorAndDevicePacked & 0xFFFFUL)
        DeviceId = uint16((vendorAndDevicePacked >> 16) & 0xFFFFUL)
        let msixCount = vendorAndDevicePacked >> 32
        let mmioBarIdx = mmioBarPacked >> 56
        let mmioSize = mmioBarPacked & 0x00FFFFFFFFFFFFFFUL
        let vramBarIdx = vramBarPacked >> 56
        let vramSize = vramBarPacked & 0x00FFFFFFFFFFFFFFUL

        if mmioBarIdx >= 6UL || vramBarIdx >= 6UL || mmioSize < 0x4000UL || vramSize < 0x400000UL {
            LastInitError = 0xDEAD3C61UL
            ShutdownHardware()
            return false
        }

        let clampedVram = if vramSize > MaxMappedVramBytes {
            MaxMappedVramBytes
        } else {
            vramSize
        }

        var mmioVirt uint64 = 0UL
        if vendorDev.MapBar(uint32(mmioBarIdx), out mmioVirt, mmioSize) != BasaltStatus.Ok {
            LastInitError = 0xDEAD3C62UL
            ShutdownHardware()
            return false
        }
        _mmioVirt = mmioVirt
        MmioMappedBytes = mmioSize

        var vramVirt uint64 = 0UL
        if vendorDev.MapBar(uint32(vramBarIdx), out vramVirt, clampedVram) != BasaltStatus.Ok {
            LastInitError = 0xDEAD3C63UL
            ShutdownHardware()
            return false
        }
        _vramVirt = vramVirt
        VramMappedBytes = clampedVram

        let dmaVa = BasaltVaAllocator.Allocate(DmaVmoBytes)
        if dmaVa == 0UL {
            LastInitError = 0xDEAD3C64UL
            ShutdownHardware()
            return false
        }
        _dmaVirt = dmaVa
        var dmaMapped uint64 = 0UL
        if SipAbi.VmoCreate(DmaVmoBytes, out _dmaVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _dmaVmo,
            _dmaVirt,
            0UL,
            DmaVmoBytes,
            SipAbi.ProtReadWrite,
            out dmaMapped
        ) != 0L ||
            SipAbi.IommuBindVmo(devCap, _dmaVmo, QueueIova, SipAbi.DmaReadWrite) != 0L {
            LastInitError = 0xDEAD3C64UL
            ShutdownHardware()
            return false
        }
        SipAbi.MemZero(_dmaVirt, DmaVmoBytes)

        if msixCount > 0UL {
            var irqH uint64 = 0UL
            if SipAbi.IrqBindEvent(devCap, 0UL, out irqH) == 0L {
                _irqHandle = irqH
            }
        }

        if VendorId == VulkanCapsuleProtocol.PciVendorAmd &&
            (DeviceId == 0x5159U || DeviceId == 0x5046U || DeviceId == 0x5056U) &&
            clampedVram >= 0x00400000UL {
            _useRadeon2DEngine = true
            _scanoutVramOffset = 0UL
            _scanoutWidth = VulkanCapsuleProtocol.DesktopWidth
            _scanoutHeight = VulkanCapsuleProtocol.DesktopHeight
            _scanoutStrideBytes = VulkanCapsuleProtocol.DesktopStrideBytes
            ConfigureRadeonCrtc()
        } else if vramPhysBase != 0UL && gopPhysBase >= vramPhysBase && (gopPhysBase - vramPhysBase) < clampedVram {
            _scanoutVramOffset = gopPhysBase - vramPhysBase
            SharesGopAperture = true
            if gopWidth >= VulkanCapsuleProtocol.DesktopWidth && gopWidth <= 4096U {
                _scanoutWidth = gopWidth
            }
            if gopHeight >= VulkanCapsuleProtocol.DesktopHeight && gopHeight <= 4096U {
                _scanoutHeight = gopHeight
            }
            if gopStridePixels >= _scanoutWidth && gopStridePixels <= 16384U {
                _scanoutStrideBytes = gopStridePixels * 4U
            } else {
                _scanoutStrideBytes = _scanoutWidth * 4U
            }
            _scanoutPixelFormat = gopPixelFormat
        }
        DisplayWidth = _scanoutWidth
        DisplayHeight = _scanoutHeight

        IsActive = true
        return true
    }

    /// Programs AMD Radeon RV100 or Rage128 CRTC registers for 640x480 32-bpp B8G8R8A8 linear scanout at VRAM offset 0.
    private func ConfigureRadeonCrtc() void {
        let crtcGen = (6U << 8) | (1U << 24) | (1U << 25)
        let hTotalDisp = (((_scanoutWidth / 8U) - 1U) << 16) | ((800U / 8U) - 1U)
        let vTotalDisp = ((_scanoutHeight - 1U) << 16) | (525U - 1U)
        SipAbi.WriteU32(_mmioVirt + RegCrtcExtCntl, 0x00008048U)
        SipAbi.WriteU32(_mmioVirt + RegCrtcGenCntl, crtcGen)
        SipAbi.WriteU32(_mmioVirt + RegCrtcHTotalDisp, hTotalDisp)
        SipAbi.WriteU32(_mmioVirt + RegCrtcVTotalDisp, vTotalDisp)
        SipAbi.WriteU32(_mmioVirt + RegCrtcOffset, 0U)
        SipAbi.WriteU32(_mmioVirt + RegCrtcPitch, _scanoutWidth / 8U)
        SipAbi.WriteU32(_mmioVirt + RegDefaultScBottomRight, 0x1FFF1FFFU)
        SipAbi.MemoryFence()
    }

    /// Presents a composited B8G8R8A8 frame into hardware vendor GPU VRAM using full-frame coordinates.
    /// @param srcVaddr Readable virtual base address of the source swapchain image.
    /// @param width Frame width in pixels.
    /// @param height Frame height in pixels.
    /// @param strideBytes Source row stride in bytes.
    /// @returns True when the hardware present succeeded.
    public func PresentFrame(srcVaddr uint64, width uint32, height uint32, strideBytes uint32) bool ->
    PresentFrameRect(srcVaddr, width, height, strideBytes, 0U, 0U, width, height)

    /// Presents a clipped dirty rectangle of a B8G8R8A8 frame into hardware vendor GPU VRAM without PCIe VRAM readback stalls.
    /// @param srcVaddr Readable virtual base address of the source swapchain image.
    /// @param width Frame width in pixels.
    /// @param height Frame height in pixels.
    /// @param strideBytes Source row stride in bytes.
    /// @param dirtyX Dirty rectangle left X coordinate in pixels.
    /// @param dirtyY Dirty rectangle top Y coordinate in pixels.
    /// @param dirtyW Dirty rectangle width in pixels.
    /// @param dirtyH Dirty rectangle height in pixels.
    /// @returns True when the hardware sub-rectangle present succeeded.
    public func PresentFrameRect(
        srcVaddr uint64,
        width uint32,
        height uint32,
        strideBytes uint32,
        dirtyX uint32,
        dirtyY uint32,
        dirtyW uint32,
        dirtyH uint32
    ) bool {
        if !IsActive ||
            srcVaddr < 0x10000UL ||
            width == 0U ||
            height == 0U ||
            uint64(strideBytes) < (uint64(width) * 4UL) {
            return false
        }
        if dirtyX >= width ||
            dirtyY >= height ||
            dirtyW == 0U ||
            dirtyH == 0U ||
            (uint64(dirtyX) + uint64(dirtyW)) > uint64(width) ||
            (uint64(dirtyY) + uint64(dirtyH)) > uint64(height) {
            return false
        }
        if dirtyX >= _scanoutWidth || dirtyY >= _scanoutHeight {
            return true
        }
        let remScanW = _scanoutWidth - dirtyX
        let copyW = if dirtyW > remScanW {
            remScanW
        } else {
            dirtyW
        }
        let remScanH = _scanoutHeight - dirtyY
        let copyH = if dirtyH > remScanH {
            remScanH
        } else {
            dirtyH
        }

        let frameBytes = uint64(strideBytes) * uint64(height)
        let stride64 = uint64(strideBytes)
        let rowCopyBytes = uint64(copyW) * 4UL
        let xByteOff = uint64(dirtyX) * 4UL

        if _useRadeon2DEngine && (StagingVramOffset + frameBytes) <= VramMappedBytes {
            if dirtyX == 0U && copyW == width {
                let bandOff = uint64(dirtyY) * stride64
                SipAbi.MemCopy(_vramVirt + StagingVramOffset + bandOff, srcVaddr + bandOff, uint64(copyH) * stride64)
            } else {
                var row uint32 = 0U
                while row < copyH {
                    let off = (uint64(dirtyY + row) * stride64) + xByteOff
                    SipAbi.MemCopy(_vramVirt + StagingVramOffset + off, srcVaddr + off, rowCopyBytes)
                    row = row + 1U
                }
            }
            SipAbi.MemoryFence()

            let pitchField = (strideBytes >> 6) << 22
            let srcPitchOff = pitchField | uint32(StagingVramOffset >> 10)
            let dstPitchOff = pitchField | uint32(_scanoutVramOffset >> 10)
            let guiMaster = 0x03U | (15U << 4) | (6U << 8) | (3U << 12) | (0xCCU << 16) | (2U << 24)
            let yxPacked = ((dirtyY & 0x3FFFU) << 16) | (dirtyX & 0x3FFFU)
            let hwPacked = ((copyH & 0x3FFFU) << 16) | (copyW & 0x3FFFU)

            SipAbi.WriteU32(_mmioVirt + RegDefaultScBottomRight, 0x1FFF1FFFU)
            SipAbi.WriteU32(_mmioVirt + RegSrcPitchOffset, srcPitchOff)
            SipAbi.WriteU32(_mmioVirt + RegDstPitchOffset, dstPitchOff)
            SipAbi.WriteU32(_mmioVirt + RegDpGuiMasterCntl, guiMaster)
            SipAbi.WriteU32(_mmioVirt + RegDpCntl, 0x03U)
            SipAbi.WriteU32(_mmioVirt + RegSrcYX, yxPacked)
            SipAbi.WriteU32(_mmioVirt + RegDstYX, yxPacked)
            SipAbi.WriteU32(_mmioVirt + RegDstHeightWidth, hwPacked)
            SipAbi.MemoryFence()

            HwBlitCount = HwBlitCount + 1UL
            LastPresentTsc = SipAbi.ReadTsc()
            return true
        }

        let dstStride64 = if SharesGopAperture {
            uint64(_scanoutStrideBytes)
        } else {
            stride64
        }
        if (xByteOff + rowCopyBytes) > dstStride64 {
            return false
        }
        let dstRequiredBytes = dstStride64 * uint64(copyH + dirtyY)
        if dstRequiredBytes > VramMappedBytes || _scanoutVramOffset > (VramMappedBytes - dstRequiredBytes) {
            return false
        }
        if SharesGopAperture && _scanoutPixelFormat == 0U {
            var row uint32 = 0U
            while row < copyH {
                let y = uint64(dirtyY + row)
                let srcRow = srcVaddr + (y * stride64) + xByteOff
                let dstRow = _vramVirt + _scanoutVramOffset + (y * dstStride64) + xByteOff
                var col uint32 = 0U
                while col < copyW {
                    let bgra = SipAbi.ReadU32(srcRow + (uint64(col) * 4UL))
                    let rgba = (bgra & 0xFF00FF00U) | ((bgra & 0x00FF0000U) >> 16) | ((bgra & 0x000000FFU) << 16)
                    SipAbi.WriteU32(dstRow + (uint64(col) * 4UL), rgba)
                    col = col + 1U
                }
                row = row + 1U
            }
        } else if !SharesGopAperture && dirtyX == 0U && copyW == width {
            let bandOff = uint64(dirtyY) * stride64
            SipAbi.MemCopy(_vramVirt + _scanoutVramOffset + bandOff, srcVaddr + bandOff, uint64(copyH) * stride64)
        } else {
            var row uint32 = 0U
            while row < copyH {
                let y = uint64(dirtyY + row)
                let srcOff = (y * stride64) + xByteOff
                let dstOff = (y * dstStride64) + xByteOff
                SipAbi.MemCopy(_vramVirt + _scanoutVramOffset + dstOff, srcVaddr + srcOff, rowCopyBytes)
                row = row + 1U
            }
        }
        SipAbi.MemoryFence()
        HwBlitCount = HwBlitCount + 1UL
        LastPresentTsc = SipAbi.ReadTsc()
        return true
    }

    /// Lazily computes and caches the 64-bit FNV-1a digest directly from active hardware VRAM scanout memory upon explicit query.
    /// @returns 64-bit FNV-1a digest of the hardware VRAM scanout aperture, or 0 when inactive.
    public func ComputeScanoutHash() uint64 {
        if !IsActive {
            return 0UL
        }
        let dstStride64 = uint64(_scanoutStrideBytes)
        let frameBytes = dstStride64 * uint64(_scanoutHeight)
        if (_scanoutVramOffset + frameBytes) > VramMappedBytes {
            return 0UL
        }
        SipAbi.MemoryFence()
        if _useRadeon2DEngine || !SharesGopAperture {
            LastVramScanoutHash = VulkanCapsuleProtocol.ComputeFnv1a64Aligned8(
                _vramVirt + _scanoutVramOffset,
                frameBytes
            )
            return LastVramScanoutHash
        }

        var hash uint64 = 0xCBF29CE484222325UL
        let prime uint64 = 0x00000100000001B3UL
        let rowBytes = uint64(_scanoutWidth) * 4UL
        var row uint32 = 0U
        while row < _scanoutHeight {
            let rowAddr = _vramVirt + _scanoutVramOffset + (uint64(row) * dstStride64)
            if _scanoutPixelFormat == 1U {
                var off uint64 = 0UL
                let alignedEnd = rowBytes & 0xFFFFFFFFFFFFFFF8UL
                while off < alignedEnd {
                    let word = SipAbi.ReadU64(rowAddr + off)
                    hash = (hash ^ (word & 0xFFUL)) * prime
                    hash = (hash ^ ((word >> 8) & 0xFFUL)) * prime
                    hash = (hash ^ ((word >> 16) & 0xFFUL)) * prime
                    hash = (hash ^ ((word >> 24) & 0xFFUL)) * prime
                    hash = (hash ^ ((word >> 32) & 0xFFUL)) * prime
                    hash = (hash ^ ((word >> 40) & 0xFFUL)) * prime
                    hash = (hash ^ ((word >> 48) & 0xFFUL)) * prime
                    hash = (hash ^ ((word >> 56) & 0xFFUL)) * prime
                    off = off + 8UL
                }
                while off < rowBytes {
                    let b = uint64(SipAbi.ReadU8(rowAddr + off))
                    hash = (hash ^ b) * prime
                    off = off + 1UL
                }
            } else {
                var col uint32 = 0U
                while col < _scanoutWidth {
                    let rgba = SipAbi.ReadU32(rowAddr + (uint64(col) * 4UL))
                    let bgra = (rgba & 0xFF00FF00U) | ((rgba & 0x00FF0000U) >> 16) | ((rgba & 0x000000FFU) << 16)
                    hash = (hash ^ uint64(bgra & 0xFFU)) * prime
                    hash = (hash ^ uint64((bgra >> 8) & 0xFFU)) * prime
                    hash = (hash ^ uint64((bgra >> 16) & 0xFFU)) * prime
                    hash = (hash ^ uint64((bgra >> 24) & 0xFFU)) * prime
                    col = col + 1U
                }
            }
            row = row + 1U
        }
        LastVramScanoutHash = hash
        return LastVramScanoutHash
    }

    /// Unbinds DMA rings, revokes IRQ handles, and releases the vendor GPU DeviceCap lease cleanly.
    public func ShutdownHardware() void {
        IsActive = false
        if _irqHandle != 0UL {
            let _ = SipAbi.CapRevoke(_irqHandle, 0UL)
            _irqHandle = 0UL
        }
        if _dmaVmo != 0UL {
            if _devCap != 0UL {
                let _ = SipAbi.IommuUnbindVmo(_devCap, _dmaVmo, QueueIova)
            }
            if _dmaVirt != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, _dmaVmo, _dmaVirt, 0UL, DmaVmoBytes)
                BasaltVaAllocator.Release(_dmaVirt, DmaVmoBytes)
                _dmaVirt = 0UL
            }
            let _ = SipAbi.CapRevoke(_dmaVmo, 1UL)
            _dmaVmo = 0UL
        } else if _dmaVirt != 0UL {
            BasaltVaAllocator.Release(_dmaVirt, DmaVmoBytes)
            _dmaVirt = 0UL
        }
        _mmioVirt = 0UL
        _vramVirt = 0UL
        _devCap = 0UL
        MmioMappedBytes = 0UL
        VramMappedBytes = 0UL
    }
}
