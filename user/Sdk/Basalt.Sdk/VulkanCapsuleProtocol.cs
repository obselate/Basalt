namespace Basalt.Sip.Common
{
    /// <summary>Shared zero-copy Vulkan capsule ABI, command-buffer stream encoders, compositor RPC opcodes, and FNV-1a frame hashing helpers.</summary>
    public static class VulkanCapsuleProtocol
    {
        /// <summary>8-byte little-endian ASCII image tag for GPUDRV.EXE.</summary>
        public const ulong ImageTagGpuDrv = 0x0000565244555047UL;

        /// <summary>8-byte little-endian ASCII image tag for COMP.EXE.</summary>
        public const ulong ImageTagComp = 0x00000000504D4F43UL;

        /// <summary>8-byte little-endian ASCII service tag for the Ring-3 Vulkan GPU driver capsule (GPU.VK).</summary>
        public const ulong ServiceTagGpuVk = 0x00004B562E555047UL;

        /// <summary>8-byte little-endian ASCII service tag for the Ring-3 desktop compositor (UI.COMP).</summary>
        public const ulong ServiceTagUiComp = 0x00504D4F432E4955UL;

        /// <summary>GPU backend identifier indicating live hardware virtio-gpu-pci under Intel VT-d DMA and MSI-X.</summary>
        public const uint GpuBackendVirtioVtd = 1U;

        /// <summary>GPU backend identifier indicating UEFI GOP write-combining physical MMIO framebuffer fallback.</summary>
        public const uint GpuBackendGopFallback = 2U;

        /// <summary>GPU backend identifier indicating a bare-metal vendor PCIe Class 0x03 GPU hardware backend.</summary>
        public const uint GpuBackendVendorPcie = 3U;

        /// <summary>PCI Vendor ID for VirtIO PCIe graphics adapters.</summary>
        public const ushort PciVendorVirtio = 0x1AF4;

        /// <summary>PCI Vendor ID for AMD and ATI Radeon PCIe graphics adapters.</summary>
        public const ushort PciVendorAmd = 0x1002;

        /// <summary>PCI Vendor ID for Intel PCIe graphics adapters.</summary>
        public const ushort PciVendorIntel = 0x8086;

        /// <summary>PCI Vendor ID for NVIDIA PCIe graphics adapters.</summary>
        public const ushort PciVendorNvidia = 0x10DE;

        /// <summary>Vulkan surface pixel format identifier matching VK_FORMAT_B8G8R8A8_UNORM.</summary>
        public const uint VkFormatB8G8R8A8Unorm = 44U;

        /// <summary>Present flag forcing the UEFI GOP write-combining fallback scanout path without VirtIO DMA.</summary>
        public const uint PresentFlagForceGopOnly = 1U;

        /// <summary>Present flag mirroring presented VirtIO GPU scanout pixels to the UEFI GOP write-combining framebuffer.</summary>
        public const uint PresentFlagMirrorGop = 2U;

        /// <summary>Present flag skipping full-frame FNV-1a scanout readback on high-rate animation frames.</summary>
        public const uint PresentFlagSkipHash = 4U;

        /// <summary>Command-buffer submission flag skipping full-target FNV-1a readback when caller does not consume the intermediate render hash.</summary>
        public const uint SubmitFlagSkipHash = 1U;

        /// <summary>Default compositor desktop scanout width in pixels.</summary>
        public const uint DesktopWidth = 640U;

        /// <summary>Default compositor desktop scanout height in pixels.</summary>
        public const uint DesktopHeight = 480U;

        /// <summary>Default compositor desktop scanout stride in bytes (640 * 4).</summary>
        public const uint DesktopStrideBytes = 2560U;

        /// <summary>Default compositor desktop scanout VMO byte length (640 * 480 * 4 = 1,228,800 bytes = 300 pages).</summary>
        public const ulong DesktopByteLength = 1228800UL;

        /// <summary>GPU.VK RPC opcode querying physical adapter identity, backend kind, scanout size, and DMA/IRQ counters.</summary>
        public const uint VkOpQueryPhysicalDevice = 1U;

        /// <summary>GPU.VK RPC opcode registering a linearly transferred image VMO grant and binding it into hardware IOMMU SLPT.</summary>
        public const uint VkOpRegisterImageVmo = 2U;

        /// <summary>GPU.VK RPC opcode detaching, unbinding, unmapping, and closing a registered image VMO slot.</summary>
        public const uint VkOpUnregisterImageVmo = 3U;

        /// <summary>GPU.VK RPC opcode registering a per-session read-only Vulkan command buffer VMO grant.</summary>
        public const uint VkOpRegisterCommandVmo = 4U;

        /// <summary>GPU.VK RPC opcode registering a 4 KB shared Vulkan timeline semaphore VMO grant.</summary>
        public const uint VkOpCreateTimelineSemaphore = 5U;

        /// <summary>GPU.VK RPC opcode unmapping and closing a registered Vulkan timeline semaphore VMO slot.</summary>
        public const uint VkOpDestroyTimelineSemaphore = 6U;

        /// <summary>GPU.VK RPC opcode executing a bounded Vulkan command stream with optional timeline wait and signal values.</summary>
        public const uint VkOpSubmitCommandBuffer = 7U;

        /// <summary>GPU.VK RPC opcode presenting a registered image VMO over virtio-gpu-pci DMA and/or UEFI GOP WC scanout.</summary>
        public const uint VkOpPresentScanout = 8U;

        /// <summary>GPU.VK RPC opcode querying bare-metal vendor PCIe GPU identity, mapped BAR sizes, hardware blit count, and VRAM scanout digest.</summary>
        public const uint VkOpQueryVendorGpu = 9U;

        /// <summary>Controlled fault-injection opcode triggering deterministic GPUDRV.EXE crash for supervised VT-d respawn verification.</summary>
        public const uint VkOpInjectCrashForTest = 255U;

        /// <summary>UI.COMP RPC opcode creating a positioned, Z-ordered compositor client window.</summary>
        public const uint CompOpCreateWindow = 1U;

        /// <summary>UI.COMP RPC opcode attaching a client swapchain surface VMO grant to an existing window.</summary>
        public const uint CompOpAttachSwapchainVmo = 2U;

        /// <summary>UI.COMP RPC opcode compositing all active windows and presenting the next double-buffered desktop frame.</summary>
        public const uint CompOpPresentWindow = 3U;

        /// <summary>UI.COMP RPC opcode destroying a client window and releasing its swapchain VMO grants.</summary>
        public const uint CompOpDestroyWindow = 4U;

        /// <summary>UI.COMP RPC opcode querying active window count, composited frame count, last frame digest, and GPU reconnect stats.</summary>
        public const uint CompOpQueryStats = 5U;

        /// <summary>UI.COMP RPC opcode delivering pointer coordinates and button state for window hit-testing, focus, and Z-order raise.</summary>
        public const uint CompOpPointerInput = 6U;

        /// <summary>Window creation flag marking a chromeless pinned surface such as the desktop top telemetry bar.</summary>
        public const uint WindowFlagChromeless = 1U;

        /// <summary>UI.COMP RPC opcode querying composited frame count, partial-damage frame count, and recent/max frame cycle pacing counters.</summary>
        public const uint CompOpQueryPacingStats = 7U;

        /// <summary>UI.COMP RPC opcode writing 64-byte active window records into a caller-transferred 4 KB output VMO grant.</summary>
        public const uint CompOpListWindows = 8U;

        /// <summary>UI.COMP RPC opcode focusing and raising a window by its one-based identifier.</summary>
        public const uint CompOpFocusWindow = 9U;

        /// <summary>UI.COMP RPC opcode moving a window to new screen coordinates ((y &lt;&lt; 32) | x).</summary>
        public const uint CompOpMoveWindow = 10U;

        /// <summary>UI.COMP RPC opcode updating a window visible extent ((h &lt;&lt; 32) | w).</summary>
        public const uint CompOpResizeWindow = 11U;

        /// <summary>UI.COMP RPC opcode closing any active window by its one-based identifier.</summary>
        public const uint CompOpCloseWindow = 12U;

        /// <summary>UI.COMP RPC opcode compositing and presenting any pending desktop, cursor, or window-chrome damage.</summary>
        public const uint CompOpPresentDesktop = 13U;

        /// <summary>UI.COMP RPC opcode querying active desktop width, height, HiDPI UI scale, cursor coordinates, and focused window identifier.</summary>
        public const uint CompOpQueryDesktopGeometry = 14U;

        /// <summary>Vulkan command packet opcode beginning a rendering pass on a registered target image (24 bytes).</summary>
        public const uint VkCmdBeginRendering = 1U;

        /// <summary>Vulkan command packet opcode clearing a clipped axis-aligned rectangle (32 bytes).</summary>
        public const uint VkCmdClearColorRect = 2U;

        /// <summary>Vulkan command packet opcode rasterizing a deterministic integer-barycentric gradient triangle (48 bytes).</summary>
        public const uint VkCmdDrawGradientTriangle = 3U;

        /// <summary>Vulkan command packet opcode blitting a clipped source image region into the active render target (40 bytes).</summary>
        public const uint VkCmdBlitImage = 4U;

        /// <summary>Vulkan command packet opcode executing a deterministic compute-style XOR tile fill (32 bytes).</summary>
        public const uint VkCmdComputeXorPattern = 5U;

        /// <summary>Vulkan command packet opcode issuing an explicit memory pipeline barrier (16 bytes).</summary>
        public const uint VkCmdPipelineBarrier = 6U;

        /// <summary>Vulkan command packet opcode ending the active rendering pass (16 bytes).</summary>
        public const uint VkCmdEndRendering = 7U;

        /// <summary>Writes a 24-byte VkCmdBeginRendering packet into <paramref name="bufVaddr"/> at <paramref name="offset"/>.</summary>
        /// <param name="bufVaddr">Writable command buffer virtual base address.</param>
        /// <param name="offset">Current 8-byte-aligned byte cursor inside the command buffer.</param>
        /// <param name="targetImageId">Registered target image identifier.</param>
        /// <param name="loadOp">Zero to preserve existing pixels, or 1 to clear the entire target image.</param>
        /// <param name="clearColorBgra">32-bit B8G8R8A8 clear color value.</param>
        /// <returns>Updated byte offset after writing the packet.</returns>
        public static ulong WriteCmdBeginRendering(ulong bufVaddr, ulong offset, uint targetImageId, uint loadOp, uint clearColorBgra)
        {
            ulong p = bufVaddr + offset;
            SipAbi.WriteU32(p + 0x00UL, VkCmdBeginRendering);
            SipAbi.WriteU32(p + 0x04UL, 24U);
            SipAbi.WriteU32(p + 0x08UL, targetImageId);
            SipAbi.WriteU32(p + 0x0CUL, loadOp);
            SipAbi.WriteU32(p + 0x10UL, clearColorBgra);
            SipAbi.WriteU32(p + 0x14UL, 0U);
            return offset + 24UL;
        }

        /// <summary>Writes a 32-byte VkCmdClearColorRect packet into <paramref name="bufVaddr"/> at <paramref name="offset"/>.</summary>
        /// <param name="bufVaddr">Writable command buffer virtual base address.</param>
        /// <param name="offset">Current 8-byte-aligned byte cursor inside the command buffer.</param>
        /// <param name="x">Left pixel coordinate.</param>
        /// <param name="y">Top pixel coordinate.</param>
        /// <param name="width">Rectangle width in pixels.</param>
        /// <param name="height">Rectangle height in pixels.</param>
        /// <param name="colorBgra">32-bit B8G8R8A8 fill color.</param>
        /// <returns>Updated byte offset after writing the packet.</returns>
        public static ulong WriteCmdClearColorRect(ulong bufVaddr, ulong offset, uint x, uint y, uint width, uint height, uint colorBgra)
        {
            ulong p = bufVaddr + offset;
            SipAbi.WriteU32(p + 0x00UL, VkCmdClearColorRect);
            SipAbi.WriteU32(p + 0x04UL, 32U);
            SipAbi.WriteU32(p + 0x08UL, x);
            SipAbi.WriteU32(p + 0x0CUL, y);
            SipAbi.WriteU32(p + 0x10UL, width);
            SipAbi.WriteU32(p + 0x14UL, height);
            SipAbi.WriteU32(p + 0x18UL, colorBgra);
            SipAbi.WriteU32(p + 0x1CUL, 0U);
            return offset + 32UL;
        }

        /// <summary>Writes a 48-byte VkCmdDrawGradientTriangle packet into <paramref name="bufVaddr"/> at <paramref name="offset"/>.</summary>
        /// <param name="bufVaddr">Writable command buffer virtual base address.</param>
        /// <param name="offset">Current 8-byte-aligned byte cursor inside the command buffer.</param>
        /// <param name="x0">First vertex X coordinate.</param>
        /// <param name="y0">First vertex Y coordinate.</param>
        /// <param name="color0Bgra">First vertex B8G8R8A8 color.</param>
        /// <param name="x1">Second vertex X coordinate.</param>
        /// <param name="y1">Second vertex Y coordinate.</param>
        /// <param name="color1Bgra">Second vertex B8G8R8A8 color.</param>
        /// <param name="x2">Third vertex X coordinate.</param>
        /// <param name="y2">Third vertex Y coordinate.</param>
        /// <param name="color2Bgra">Third vertex B8G8R8A8 color.</param>
        /// <returns>Updated byte offset after writing the packet.</returns>
        public static ulong WriteCmdDrawGradientTriangle(
            ulong bufVaddr,
            ulong offset,
            int x0,
            int y0,
            uint color0Bgra,
            int x1,
            int y1,
            uint color1Bgra,
            int x2,
            int y2,
            uint color2Bgra)
        {
            ulong p = bufVaddr + offset;
            SipAbi.WriteU32(p + 0x00UL, VkCmdDrawGradientTriangle);
            SipAbi.WriteU32(p + 0x04UL, 48U);
            SipAbi.WriteU32(p + 0x08UL, (uint)x0);
            SipAbi.WriteU32(p + 0x0CUL, (uint)y0);
            SipAbi.WriteU32(p + 0x10UL, color0Bgra);
            SipAbi.WriteU32(p + 0x14UL, (uint)x1);
            SipAbi.WriteU32(p + 0x18UL, (uint)y1);
            SipAbi.WriteU32(p + 0x1CUL, color1Bgra);
            SipAbi.WriteU32(p + 0x20UL, (uint)x2);
            SipAbi.WriteU32(p + 0x24UL, (uint)y2);
            SipAbi.WriteU32(p + 0x28UL, color2Bgra);
            SipAbi.WriteU32(p + 0x2CUL, 0U);
            return offset + 48UL;
        }

        /// <summary>Writes a 40-byte VkCmdBlitImage packet into <paramref name="bufVaddr"/> at <paramref name="offset"/>.</summary>
        /// <param name="bufVaddr">Writable command buffer virtual base address.</param>
        /// <param name="offset">Current 8-byte-aligned byte cursor inside the command buffer.</param>
        /// <param name="srcImageId">Registered source image identifier.</param>
        /// <param name="blendMode">Zero for opaque row copy, or 1 for SrcOver alpha blending.</param>
        /// <param name="srcX">Source region left X coordinate.</param>
        /// <param name="srcY">Source region top Y coordinate.</param>
        /// <param name="dstX">Destination region left X coordinate.</param>
        /// <param name="dstY">Destination region top Y coordinate.</param>
        /// <param name="width">Blit width in pixels.</param>
        /// <param name="height">Blit height in pixels.</param>
        /// <returns>Updated byte offset after writing the packet.</returns>
        public static ulong WriteCmdBlitImage(
            ulong bufVaddr,
            ulong offset,
            uint srcImageId,
            uint blendMode,
            uint srcX,
            uint srcY,
            uint dstX,
            uint dstY,
            uint width,
            uint height)
        {
            ulong p = bufVaddr + offset;
            SipAbi.WriteU32(p + 0x00UL, VkCmdBlitImage);
            SipAbi.WriteU32(p + 0x04UL, 40U);
            SipAbi.WriteU32(p + 0x08UL, srcImageId);
            SipAbi.WriteU32(p + 0x0CUL, blendMode);
            SipAbi.WriteU32(p + 0x10UL, srcX);
            SipAbi.WriteU32(p + 0x14UL, srcY);
            SipAbi.WriteU32(p + 0x18UL, dstX);
            SipAbi.WriteU32(p + 0x1CUL, dstY);
            SipAbi.WriteU32(p + 0x20UL, width);
            SipAbi.WriteU32(p + 0x24UL, height);
            return offset + 40UL;
        }

        /// <summary>Writes a 32-byte VkCmdComputeXorPattern packet into <paramref name="bufVaddr"/> at <paramref name="offset"/>.</summary>
        /// <param name="bufVaddr">Writable command buffer virtual base address.</param>
        /// <param name="offset">Current 8-byte-aligned byte cursor inside the command buffer.</param>
        /// <param name="x">Region left X coordinate.</param>
        /// <param name="y">Region top Y coordinate.</param>
        /// <param name="width">Region width in pixels.</param>
        /// <param name="height">Region height in pixels.</param>
        /// <param name="seedMask">Deterministic 32-bit pattern bias.</param>
        /// <returns>Updated byte offset after writing the packet.</returns>
        public static ulong WriteCmdComputeXorPattern(ulong bufVaddr, ulong offset, uint x, uint y, uint width, uint height, uint seedMask)
        {
            ulong p = bufVaddr + offset;
            SipAbi.WriteU32(p + 0x00UL, VkCmdComputeXorPattern);
            SipAbi.WriteU32(p + 0x04UL, 32U);
            SipAbi.WriteU32(p + 0x08UL, x);
            SipAbi.WriteU32(p + 0x0CUL, y);
            SipAbi.WriteU32(p + 0x10UL, width);
            SipAbi.WriteU32(p + 0x14UL, height);
            SipAbi.WriteU32(p + 0x18UL, seedMask);
            SipAbi.WriteU32(p + 0x1CUL, 0U);
            return offset + 32UL;
        }

        /// <summary>Writes a 16-byte VkCmdPipelineBarrier packet into <paramref name="bufVaddr"/> at <paramref name="offset"/>.</summary>
        /// <param name="bufVaddr">Writable command buffer virtual base address.</param>
        /// <param name="offset">Current 8-byte-aligned byte cursor inside the command buffer.</param>
        /// <param name="srcStageMask">Source pipeline stage mask.</param>
        /// <param name="dstStageMask">Destination pipeline stage mask.</param>
        /// <returns>Updated byte offset after writing the packet.</returns>
        public static ulong WriteCmdPipelineBarrier(ulong bufVaddr, ulong offset, uint srcStageMask, uint dstStageMask)
        {
            ulong p = bufVaddr + offset;
            SipAbi.WriteU32(p + 0x00UL, VkCmdPipelineBarrier);
            SipAbi.WriteU32(p + 0x04UL, 16U);
            SipAbi.WriteU32(p + 0x08UL, srcStageMask);
            SipAbi.WriteU32(p + 0x0CUL, dstStageMask);
            return offset + 16UL;
        }

        /// <summary>Writes a 16-byte VkCmdEndRendering packet into <paramref name="bufVaddr"/> at <paramref name="offset"/>.</summary>
        /// <param name="bufVaddr">Writable command buffer virtual base address.</param>
        /// <param name="offset">Current 8-byte-aligned byte cursor inside the command buffer.</param>
        /// <param name="flags">Optional end-of-pass flags.</param>
        /// <returns>Updated byte offset after writing the packet.</returns>
        public static ulong WriteCmdEndRendering(ulong bufVaddr, ulong offset, uint flags)
        {
            ulong p = bufVaddr + offset;
            SipAbi.WriteU32(p + 0x00UL, VkCmdEndRendering);
            SipAbi.WriteU32(p + 0x04UL, 16U);
            SipAbi.WriteU32(p + 0x08UL, flags);
            SipAbi.WriteU32(p + 0x0CUL, 0U);
            return offset + 16UL;
        }

        /// <summary>Computes a byte-exact 64-bit FNV-1a digest over <paramref name="byteLen"/> bytes using 8-byte aligned reads.</summary>
        /// <param name="vaddr">8-byte-aligned readable virtual base address.</param>
        /// <param name="byteLen">Exact number of bytes to hash.</param>
        /// <returns>Standard 64-bit FNV-1a digest matching byte-wise hashing.</returns>
        public static ulong ComputeFnv1a64Aligned8(ulong vaddr, ulong byteLen)
        {
            ulong hash = 0xCBF29CE484222325UL;
            const ulong prime = 0x00000100000001B3UL;
            ulong offset = 0UL;
            ulong alignedEnd = byteLen & 0xFFFFFFFFFFFFFFF8UL;
            while (offset < alignedEnd)
            {
                ulong word = SipAbi.ReadU64(vaddr + offset);
                hash = (hash ^ (word & 0xFFUL)) * prime;
                hash = (hash ^ ((word >> 8) & 0xFFUL)) * prime;
                hash = (hash ^ ((word >> 16) & 0xFFUL)) * prime;
                hash = (hash ^ ((word >> 24) & 0xFFUL)) * prime;
                hash = (hash ^ ((word >> 32) & 0xFFUL)) * prime;
                hash = (hash ^ ((word >> 40) & 0xFFUL)) * prime;
                hash = (hash ^ ((word >> 48) & 0xFFUL)) * prime;
                hash = (hash ^ ((word >> 56) & 0xFFUL)) * prime;
                offset += 8UL;
            }
            while (offset < byteLen)
            {
                ulong b = SipAbi.ReadU8(vaddr + offset);
                hash = (hash ^ b) * prime;
                offset++;
            }
            return hash;
        }
    }
}
