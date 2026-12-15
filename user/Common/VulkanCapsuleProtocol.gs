package Basalt.Sip.Common

/// Shared zero-copy Vulkan capsule ABI, command-buffer stream encoders, compositor RPC opcodes, and FNV-1a frame hashing helpers.
public shared class VulkanCapsuleProtocol {
    /// 8-byte little-endian ASCII image tag for GPUDRV.EXE.
    public const ImageTagGpuDrv uint64 = 0x0000565244555047UL

    /// 8-byte little-endian ASCII image tag for COMP.EXE.
    public const ImageTagComp uint64 = 0x00000000504D4F43UL

    /// 8-byte little-endian ASCII service tag for the Ring-3 Vulkan GPU driver capsule (GPU.VK).
    public const ServiceTagGpuVk uint64 = 0x00004B562E555047UL

    /// 8-byte little-endian ASCII service tag for the Ring-3 G# desktop compositor (UI.COMP).
    public const ServiceTagUiComp uint64 = 0x00504D4F432E4955UL

    /// GPU backend identifier indicating live hardware virtio-gpu-pci under Intel VT-d DMA and MSI-X.
    public const GpuBackendVirtioVtd uint32 = 1U

    /// GPU backend identifier indicating UEFI GOP write-combining physical MMIO framebuffer fallback.
    public const GpuBackendGopFallback uint32 = 2U

    /// GPU backend identifier indicating a bare-metal vendor PCIe Class 0x03 GPU hardware backend.
    public const GpuBackendVendorPcie uint32 = 3U

    /// PCI Vendor ID for VirtIO PCIe graphics adapters.
    public const PciVendorVirtio uint16 = 0x1AF4U

    /// PCI Vendor ID for AMD and ATI Radeon PCIe graphics adapters.
    public const PciVendorAmd uint16 = 0x1002U

    /// PCI Vendor ID for Intel PCIe graphics adapters.
    public const PciVendorIntel uint16 = 0x8086U

    /// PCI Vendor ID for NVIDIA PCIe graphics adapters.
    public const PciVendorNvidia uint16 = 0x10DEU

    /// Vulkan surface pixel format identifier matching VK_FORMAT_B8G8R8A8_UNORM.
    public const VkFormatB8G8R8A8Unorm uint32 = 44U

    /// Present flag forcing the UEFI GOP write-combining fallback scanout path without VirtIO DMA.
    public const PresentFlagForceGopOnly uint32 = 1U

    /// Present flag mirroring presented VirtIO GPU scanout pixels to the UEFI GOP write-combining framebuffer.
    public const PresentFlagMirrorGop uint32 = 2U

    /// Present flag skipping full-frame FNV-1a scanout readback on high-rate animation frames.
    public const PresentFlagSkipHash uint32 = 4U

    /// Command-buffer submission flag skipping full-target FNV-1a readback when caller does not consume the intermediate render hash.
    public const SubmitFlagSkipHash uint32 = 1U

    /// Default compositor desktop scanout width in pixels.
    public const DesktopWidth uint32 = 640U

    /// Default compositor desktop scanout height in pixels.
    public const DesktopHeight uint32 = 480U

    /// Default compositor desktop scanout stride in bytes (640 * 4).
    public const DesktopStrideBytes uint32 = 2560U

    /// Default compositor desktop scanout VMO byte length (640 * 480 * 4 = 1,228,800 bytes = 300 pages).
    public const DesktopByteLength uint64 = 1228800UL

    /// GPU.VK RPC opcode querying physical adapter identity, backend kind, scanout size, and DMA/IRQ counters.
    public const VkOpQueryPhysicalDevice uint32 = 1U

    /// GPU.VK RPC opcode registering a linearly transferred image VMO grant and binding it into hardware IOMMU SLPT.
    public const VkOpRegisterImageVmo uint32 = 2U

    /// GPU.VK RPC opcode detaching, unbinding, unmapping, and closing a registered image VMO slot.
    public const VkOpUnregisterImageVmo uint32 = 3U

    /// GPU.VK RPC opcode registering a per-session read-only Vulkan command buffer VMO grant.
    public const VkOpRegisterCommandVmo uint32 = 4U

    /// GPU.VK RPC opcode registering a 4 KiB shared Vulkan timeline semaphore VMO grant.
    public const VkOpCreateTimelineSemaphore uint32 = 5U

    /// GPU.VK RPC opcode unmapping and closing a registered Vulkan timeline semaphore VMO slot.
    public const VkOpDestroyTimelineSemaphore uint32 = 6U

    /// GPU.VK RPC opcode executing a bounded Vulkan command stream with optional timeline wait and signal values.
    public const VkOpSubmitCommandBuffer uint32 = 7U

    /// GPU.VK RPC opcode presenting a registered image VMO over virtio-gpu-pci DMA and or UEFI GOP WC scanout.
    public const VkOpPresentScanout uint32 = 8U

    /// GPU.VK RPC opcode querying bare-metal vendor PCIe GPU identity, mapped BAR sizes, hardware blit count, and VRAM scanout digest.
    public const VkOpQueryVendorGpu uint32 = 9U

    /// Controlled fault-injection opcode triggering deterministic GPUDRV.EXE crash for supervised VT-d respawn verification.
    public const VkOpInjectCrashForTest uint32 = 255U

    /// UI.COMP RPC opcode creating a positioned, Z-ordered compositor client window.
    public const CompOpCreateWindow uint32 = 1U

    /// UI.COMP RPC opcode attaching a client swapchain surface VMO grant to an existing window.
    public const CompOpAttachSwapchainVmo uint32 = 2U

    /// UI.COMP RPC opcode compositing all active windows and presenting the next double-buffered desktop frame.
    public const CompOpPresentWindow uint32 = 3U

    /// UI.COMP RPC opcode destroying a client window and releasing its swapchain VMO grants.
    public const CompOpDestroyWindow uint32 = 4U

    /// UI.COMP RPC opcode querying active window count, composited frame count, last frame digest, and GPU reconnect stats.
    public const CompOpQueryStats uint32 = 5U

    /// UI.COMP RPC opcode delivering pointer coordinates and button state for window hit-testing, focus, and Z-order raise.
    public const CompOpPointerInput uint32 = 6U

    /// Window creation flag marking a chromeless pinned surface such as the desktop top telemetry bar.
    public const WindowFlagChromeless uint32 = 1U

    /// UI.COMP RPC opcode querying composited frame count, partial-damage frame count, and recent/max frame cycle pacing counters.
    public const CompOpQueryPacingStats uint32 = 7U

    /// UI.COMP RPC opcode writing 64-byte active window records into a caller-transferred 4 KiB output VMO grant.
    public const CompOpListWindows uint32 = 8U

    /// UI.COMP RPC opcode focusing and raising a window by its one-based identifier.
    public const CompOpFocusWindow uint32 = 9U

    /// UI.COMP RPC opcode moving a window to new screen coordinates ((y << 32) | x).
    public const CompOpMoveWindow uint32 = 10U

    /// UI.COMP RPC opcode updating a window visible extent ((h << 32) | w).
    public const CompOpResizeWindow uint32 = 11U

    /// UI.COMP RPC opcode closing any active window by its one-based identifier.
    public const CompOpCloseWindow uint32 = 12U

    /// UI.COMP RPC opcode compositing and presenting any pending desktop, cursor, or window-chrome damage.
    public const CompOpPresentDesktop uint32 = 13U

    /// UI.COMP RPC opcode querying active desktop width, height, HiDPI UI scale, cursor coordinates, and focused window identifier.
    public const CompOpQueryDesktopGeometry uint32 = 14U

    /// Vulkan command packet opcode beginning a rendering pass on a registered target image (24 bytes).
    public const VkCmdBeginRendering uint32 = 1U

    /// Vulkan command packet opcode clearing a clipped axis-aligned rectangle (32 bytes).
    public const VkCmdClearColorRect uint32 = 2U

    /// Vulkan command packet opcode rasterizing a deterministic integer-barycentric gradient triangle (48 bytes).
    public const VkCmdDrawGradientTriangle uint32 = 3U

    /// Vulkan command packet opcode blitting a clipped source image region into the active render target (40 bytes).
    public const VkCmdBlitImage uint32 = 4U

    /// Vulkan command packet opcode executing a deterministic compute-style XOR tile fill (32 bytes).
    public const VkCmdComputeXorPattern uint32 = 5U

    /// Vulkan command packet opcode issuing an explicit memory pipeline barrier (16 bytes).
    public const VkCmdPipelineBarrier uint32 = 6U

    /// Vulkan command packet opcode ending the active rendering pass (16 bytes).
    public const VkCmdEndRendering uint32 = 7U

    /// Writes a 24-byte VkCmdBeginRendering packet into <paramref name="bufVaddr"/> at <paramref name="offset"/>.
    /// @param bufVaddr Writable command buffer virtual base address.
    /// @param offset Current 8-byte-aligned byte cursor inside the command buffer.
    /// @param targetImageId Registered target image identifier.
    /// @param loadOp Zero to preserve existing pixels, or 1 to clear the entire target image.
    /// @param clearColorBgra 32-bit B8G8R8A8 clear color value.
    /// @returns Updated byte offset after writing the packet.
    public func WriteCmdBeginRendering(
        bufVaddr uint64,
        offset uint64,
        targetImageId uint32,
        loadOp uint32,
        clearColorBgra uint32
    ) uint64 {
        let p = bufVaddr + offset
        SipAbi.WriteU32(p + 0x00UL, VkCmdBeginRendering)
        SipAbi.WriteU32(p + 0x04UL, 24U)
        SipAbi.WriteU32(p + 0x08UL, targetImageId)
        SipAbi.WriteU32(p + 0x0CUL, loadOp)
        SipAbi.WriteU32(p + 0x10UL, clearColorBgra)
        SipAbi.WriteU32(p + 0x14UL, 0U)
        return offset + 24UL
    }

    /// Writes a 32-byte VkCmdClearColorRect packet into <paramref name="bufVaddr"/> at <paramref name="offset"/>.
    /// @param bufVaddr Writable command buffer virtual base address.
    /// @param offset Current 8-byte-aligned byte cursor inside the command buffer.
    /// @param x Left pixel coordinate.
    /// @param y Top pixel coordinate.
    /// @param width Rectangle width in pixels.
    /// @param height Rectangle height in pixels.
    /// @param colorBgra 32-bit B8G8R8A8 fill color.
    /// @returns Updated byte offset after writing the packet.
    public func WriteCmdClearColorRect(
        bufVaddr uint64,
        offset uint64,
        x uint32,
        y uint32,
        width uint32,
        height uint32,
        colorBgra uint32
    ) uint64 {
        let p = bufVaddr + offset
        SipAbi.WriteU32(p + 0x00UL, VkCmdClearColorRect)
        SipAbi.WriteU32(p + 0x04UL, 32U)
        SipAbi.WriteU32(p + 0x08UL, x)
        SipAbi.WriteU32(p + 0x0CUL, y)
        SipAbi.WriteU32(p + 0x10UL, width)
        SipAbi.WriteU32(p + 0x14UL, height)
        SipAbi.WriteU32(p + 0x18UL, colorBgra)
        SipAbi.WriteU32(p + 0x1CUL, 0U)
        return offset + 32UL
    }

    /// Writes a 48-byte VkCmdDrawGradientTriangle packet into <paramref name="bufVaddr"/> at <paramref name="offset"/>.
    /// @param bufVaddr Writable command buffer virtual base address.
    /// @param offset Current 8-byte-aligned byte cursor inside the command buffer.
    /// @param x0 First vertex X coordinate.
    /// @param y0 First vertex Y coordinate.
    /// @param color0Bgra First vertex B8G8R8A8 color.
    /// @param x1 Second vertex X coordinate.
    /// @param y1 Second vertex Y coordinate.
    /// @param color1Bgra Second vertex B8G8R8A8 color.
    /// @param x2 Third vertex X coordinate.
    /// @param y2 Third vertex Y coordinate.
    /// @param color2Bgra Third vertex B8G8R8A8 color.
    /// @returns Updated byte offset after writing the packet.
    public func WriteCmdDrawGradientTriangle(
        bufVaddr uint64,
        offset uint64,
        x0 int32,
        y0 int32,
        color0Bgra uint32,
        x1 int32,
        y1 int32,
        color1Bgra uint32,
        x2 int32,
        y2 int32,
        color2Bgra uint32
    ) uint64 {
        let p = bufVaddr + offset
        SipAbi.WriteU32(p + 0x00UL, VkCmdDrawGradientTriangle)
        SipAbi.WriteU32(p + 0x04UL, 48U)
        SipAbi.WriteU32(p + 0x08UL, uint32(x0))
        SipAbi.WriteU32(p + 0x0CUL, uint32(y0))
        SipAbi.WriteU32(p + 0x10UL, color0Bgra)
        SipAbi.WriteU32(p + 0x14UL, uint32(x1))
        SipAbi.WriteU32(p + 0x18UL, uint32(y1))
        SipAbi.WriteU32(p + 0x1CUL, color1Bgra)
        SipAbi.WriteU32(p + 0x20UL, uint32(x2))
        SipAbi.WriteU32(p + 0x24UL, uint32(y2))
        SipAbi.WriteU32(p + 0x28UL, color2Bgra)
        SipAbi.WriteU32(p + 0x2CUL, 0U)
        return offset + 48UL
    }

    /// Writes a 40-byte VkCmdBlitImage packet into <paramref name="bufVaddr"/> at <paramref name="offset"/>.
    /// @param bufVaddr Writable command buffer virtual base address.
    /// @param offset Current 8-byte-aligned byte cursor inside the command buffer.
    /// @param srcImageId Registered source image identifier.
    /// @param blendMode Zero for opaque row copy, or 1 for SrcOver alpha blending.
    /// @param srcX Source region left X coordinate.
    /// @param srcY Source region top Y coordinate.
    /// @param dstX Destination region left X coordinate.
    /// @param dstY Destination region top Y coordinate.
    /// @param width Blit width in pixels.
    /// @param height Blit height in pixels.
    /// @returns Updated byte offset after writing the packet.
    public func WriteCmdBlitImage(
        bufVaddr uint64,
        offset uint64,
        srcImageId uint32,
        blendMode uint32,
        srcX uint32,
        srcY uint32,
        dstX uint32,
        dstY uint32,
        width uint32,
        height uint32
    ) uint64 {
        let p = bufVaddr + offset
        SipAbi.WriteU32(p + 0x00UL, VkCmdBlitImage)
        SipAbi.WriteU32(p + 0x04UL, 40U)
        SipAbi.WriteU32(p + 0x08UL, srcImageId)
        SipAbi.WriteU32(p + 0x0CUL, blendMode)
        SipAbi.WriteU32(p + 0x10UL, srcX)
        SipAbi.WriteU32(p + 0x14UL, srcY)
        SipAbi.WriteU32(p + 0x18UL, dstX)
        SipAbi.WriteU32(p + 0x1CUL, dstY)
        SipAbi.WriteU32(p + 0x20UL, width)
        SipAbi.WriteU32(p + 0x24UL, height)
        return offset + 40UL
    }

    /// Writes a 32-byte VkCmdComputeXorPattern packet into <paramref name="bufVaddr"/> at <paramref name="offset"/>.
    /// @param bufVaddr Writable command buffer virtual base address.
    /// @param offset Current 8-byte-aligned byte cursor inside the command buffer.
    /// @param x Region left X coordinate.
    /// @param y Region top Y coordinate.
    /// @param width Region width in pixels.
    /// @param height Region height in pixels.
    /// @param seedMask Deterministic 32-bit pattern bias.
    /// @returns Updated byte offset after writing the packet.
    public func WriteCmdComputeXorPattern(
        bufVaddr uint64,
        offset uint64,
        x uint32,
        y uint32,
        width uint32,
        height uint32,
        seedMask uint32
    ) uint64 {
        let p = bufVaddr + offset
        SipAbi.WriteU32(p + 0x00UL, VkCmdComputeXorPattern)
        SipAbi.WriteU32(p + 0x04UL, 32U)
        SipAbi.WriteU32(p + 0x08UL, x)
        SipAbi.WriteU32(p + 0x0CUL, y)
        SipAbi.WriteU32(p + 0x10UL, width)
        SipAbi.WriteU32(p + 0x14UL, height)
        SipAbi.WriteU32(p + 0x18UL, seedMask)
        SipAbi.WriteU32(p + 0x1CUL, 0U)
        return offset + 32UL
    }

    /// Writes a 16-byte VkCmdPipelineBarrier packet into <paramref name="bufVaddr"/> at <paramref name="offset"/>.
    /// @param bufVaddr Writable command buffer virtual base address.
    /// @param offset Current 8-byte-aligned byte cursor inside the command buffer.
    /// @param srcStageMask Source pipeline stage mask.
    /// @param dstStageMask Destination pipeline stage mask.
    /// @returns Updated byte offset after writing the packet.
    public func WriteCmdPipelineBarrier(
        bufVaddr uint64,
        offset uint64,
        srcStageMask uint32,
        dstStageMask uint32
    ) uint64 {
        let p = bufVaddr + offset
        SipAbi.WriteU32(p + 0x00UL, VkCmdPipelineBarrier)
        SipAbi.WriteU32(p + 0x04UL, 16U)
        SipAbi.WriteU32(p + 0x08UL, srcStageMask)
        SipAbi.WriteU32(p + 0x0CUL, dstStageMask)
        return offset + 16UL
    }

    /// Writes a 16-byte VkCmdEndRendering packet into <paramref name="bufVaddr"/> at <paramref name="offset"/>.
    /// @param bufVaddr Writable command buffer virtual base address.
    /// @param offset Current 8-byte-aligned byte cursor inside the command buffer.
    /// @param flags Optional end-of-pass flags.
    /// @returns Updated byte offset after writing the packet.
    public func WriteCmdEndRendering(bufVaddr uint64, offset uint64, flags uint32) uint64 {
        let p = bufVaddr + offset
        SipAbi.WriteU32(p + 0x00UL, VkCmdEndRendering)
        SipAbi.WriteU32(p + 0x04UL, 16U)
        SipAbi.WriteU32(p + 0x08UL, flags)
        SipAbi.WriteU32(p + 0x0CUL, 0U)
        return offset + 16UL
    }

    /// Computes a byte-exact 64-bit FNV-1a digest over <paramref name="byteLen"/> bytes using 8-byte aligned reads for high throughput.
    /// @param vaddr 8-byte-aligned readable virtual base address.
    /// @param byteLen Exact number of bytes to hash.
    /// @returns Standard 64-bit FNV-1a digest matching byte-wise hashing.
    public func ComputeFnv1a64Aligned8(vaddr uint64, byteLen uint64) uint64 {
        var hash uint64 = 0xCBF29CE484222325UL
        let prime uint64 = 0x00000100000001B3UL
        var offset uint64 = 0UL
        let alignedEnd = byteLen & 0xFFFFFFFFFFFFFFF8UL
        while offset < alignedEnd {
            let word = SipAbi.ReadU64(vaddr + offset)
            hash = (hash ^ (word & 0xFFUL)) * prime
            hash = (hash ^ ((word >> 8) & 0xFFUL)) * prime
            hash = (hash ^ ((word >> 16) & 0xFFUL)) * prime
            hash = (hash ^ ((word >> 24) & 0xFFUL)) * prime
            hash = (hash ^ ((word >> 32) & 0xFFUL)) * prime
            hash = (hash ^ ((word >> 40) & 0xFFUL)) * prime
            hash = (hash ^ ((word >> 48) & 0xFFUL)) * prime
            hash = (hash ^ ((word >> 56) & 0xFFUL)) * prime
            offset = offset + 8UL
        }
        while offset < byteLen {
            let b = uint64(SipAbi.ReadU8(vaddr + offset))
            hash = (hash ^ b) * prime
            offset = offset + 1UL
        }
        return hash
    }
}
