package Basalt.Sip.GpuDriver

import Basalt.Sdk
import Basalt.Sip.Common

/// Bounds-checked Ring-3 Vulkan command-buffer processor executing render passes, compute tiles, integer-barycentric triangles, UI primitives, and image blits.
public shared class VulkanCommandProcessor {
    /// Maximum number of concurrently registered image VMOs tracked by GPUDRV.EXE.
    public const MaxImages int32 = 256

    /// Maximum page-aligned byte length of a single registered image VMO (64 MB supporting 4K scanout surfaces).
    public const MaxImageBytes uint64 = 0x04000000UL

    /// Maximum depth of the render-pass hierarchical scissor clip stack.
    private const MaxScissorStack int32 = 16

    /// Per-slot active flags (non-zero when image slot is registered).
    public var Active[]uint32 = [256]uint32{}

    /// Per-slot owning client session index.
    public var OwnerSession[]int32 = [256]int32{}

    /// Per-slot derived VMO capability handles.
    public var VmoHandle[]uint64 = [256]uint64{}

    /// Per-slot mapped Ring-3 virtual base addresses allocated via <see cref="BasaltVaAllocator"/>.
    public var MappedVirt[]uint64 = [256]uint64{}

    /// Per-slot page-aligned mapped byte lengths.
    public var ByteLength[]uint64 = [256]uint64{}

    /// Per-slot image widths in pixels.
    public var Width[]uint32 = [256]uint32{}

    /// Per-slot image heights in pixels.
    public var Height[]uint32 = [256]uint32{}

    /// Per-slot row strides in bytes.
    public var StrideBytes[]uint32 = [256]uint32{}

    /// Per-slot image pixel format identifiers (VkFormatB8G8R8A8Unorm or VkFormatR8Unorm).
    public var ImageFormat[]uint32 = [256]uint32{}

    /// Per-slot writable mapping flags (1 when mapped RW, 0 when mapped RO).
    public var IsWritable[]uint32 = [256]uint32{}

    /// Per-slot VirtIO GPU 2D resource identifiers.
    public var VirtioResId[]uint32 = [256]uint32{}

    /// Per-slot bound non-identity VT-d IOVAs.
    public var BoundIova[]uint64 = [256]uint64{}

    /// Reusable render-pass scissor stack left X coordinates.
    private var _scStackX0[]uint32 = [16]uint32{}

    /// Reusable render-pass scissor stack top Y coordinates.
    private var _scStackY0[]uint32 = [16]uint32{}

    /// Reusable render-pass scissor stack exclusive right X coordinates.
    private var _scStackX1[]uint32 = [16]uint32{}

    /// Reusable render-pass scissor stack exclusive bottom Y coordinates.
    private var _scStackY1[]uint32 = [16]uint32{}

    /// Registers a client-transferred image VMO grant, maps it locally via <see cref="BasaltVaAllocator"/>, and optionally attaches BGRA8888 surfaces to hardware VirtIO GPU VT-d DMA.
    /// @param sessionIdx Owning client session index.
    /// @param imgVmo Linearly received derived VMO grant handle.
    /// @param width Image width in pixels.
    /// @param height Image height in pixels.
    /// @param strideBytes Row stride in bytes.
    /// @param pixelFormat Pixel format identifier (VkFormatB8G8R8A8Unorm or VkFormatR8Unorm).
    /// @param byteLen Page-aligned VMO byte length.
    /// @param allowScanoutDma True when the calling session holds scanout permission to bind VirtIO GPU 2D DMA resources.
    /// @param outImageId Receives the one-based image identifier (1..256).
    /// @param outIova Receives the bound non-identity VT-d IOVA, or 0 in GOP fallback, offscreen, or R8 mask mode.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func RegisterImage(
        sessionIdx int32,
        imgVmo uint64,
        width uint32,
        height uint32,
        strideBytes uint32,
        pixelFormat uint32,
        byteLen uint64,
        allowScanoutDma bool,
        out outImageId uint32,
        out outIova uint64
    ) int32 {
        outImageId = 0U
        outIova = 0UL
        if imgVmo == 0UL || width == 0U || height == 0U || width > 4096U || height > 4096U {
            return SipServiceProtocol.RpcErrInvalid
        }
        let isBgra = pixelFormat == VulkanCapsuleProtocol.VkFormatB8G8R8A8Unorm
        let isR8 = pixelFormat == VulkanCapsuleProtocol.VkFormatR8Unorm
        if !isBgra && !isR8 {
            return SipServiceProtocol.RpcErrInvalid
        }
        let minStride = if isBgra {
            uint64(width) * 4UL
        } else {
            uint64(width)
        }
        if (isBgra && (strideBytes & 3U) != 0U) ||
            uint64(strideBytes) < minStride ||
            (byteLen & 4095UL) != 0UL ||
            byteLen > MaxImageBytes {
            return SipServiceProtocol.RpcErrInvalid
        }
        let neededBytes = uint64(strideBytes) * uint64(height)
        if neededBytes == 0UL || neededBytes > byteLen {
            return SipServiceProtocol.RpcErrInvalid
        }

        var slot int32 = -1
        var i int32 = 0
        while i < MaxImages {
            if Active[i] == 0U {
                slot = i
                break
            }
            i = i + 1
        }
        if slot < 0 {
            return SipServiceProtocol.RpcErrNoSpace
        }

        let mapAddr = BasaltVaAllocator.Allocate(byteLen)
        if mapAddr == 0UL {
            return SipServiceProtocol.RpcErrNoSpace
        }
        var mapped uint64 = 0UL
        var writable uint32 = 1U
        if SipAbi.VmoMap(0UL, imgVmo, mapAddr, 0UL, byteLen, SipAbi.ProtReadWrite, out mapped) != 0L {
            writable = 0U
            if SipAbi.VmoMap(0UL, imgVmo, mapAddr, 0UL, byteLen, SipAbi.ProtRead, out mapped) != 0L {
                BasaltVaAllocator.Release(mapAddr, byteLen)
                return SipServiceProtocol.RpcErrDenied
            }
        }

        var resId uint32 = 0U
        var iova uint64 = 0UL
        if isBgra && allowScanoutDma {
            if !VirtioGpuDevice.AttachImageResource(uint32(slot), imgVmo, byteLen, width, height, out resId, out iova) {
                let _ = SipAbi.VmoUnmap(0UL, imgVmo, mapAddr, 0UL, byteLen)
                BasaltVaAllocator.Release(mapAddr, byteLen)
                return SipServiceProtocol.RpcErrIo
            }
        }

        Active[slot] = 1U
        OwnerSession[slot] = sessionIdx
        VmoHandle[slot] = imgVmo
        MappedVirt[slot] = mapAddr
        ByteLength[slot] = byteLen
        Width[slot] = width
        Height[slot] = height
        StrideBytes[slot] = strideBytes
        ImageFormat[slot] = pixelFormat
        IsWritable[slot] = writable
        VirtioResId[slot] = resId
        BoundIova[slot] = iova

        outImageId = uint32(slot + 1)
        outIova = iova
        return SipServiceProtocol.RpcOk
    }

    /// Detaches, unbinds, unmaps, releases VA, and closes a registered image slot belonging to <paramref name="sessionIdx"/>.
    /// @param sessionIdx Calling client session index, or -1 to force teardown during shutdown.
    /// @param imageId One-based image identifier (1..256).
    /// @returns RpcOk on success, or a negative RPC error code.
    public func UnregisterImage(sessionIdx int32, imageId uint32) int32 {
        if imageId == 0U || imageId > uint32(MaxImages) {
            return SipServiceProtocol.RpcErrInvalid
        }
        let slot = int32(imageId - 1U)
        if Active[slot] == 0U {
            return SipServiceProtocol.RpcErrNotFound
        }
        if sessionIdx >= 0 && OwnerSession[slot] != sessionIdx {
            return SipServiceProtocol.RpcErrDenied
        }

        let vmo = VmoHandle[slot]
        let mapAddr = MappedVirt[slot]
        let byteLen = ByteLength[slot]
        let resId = VirtioResId[slot]
        let iova = BoundIova[slot]

        if resId != 0U || iova != 0UL {
            VirtioGpuDevice.DetachImageResource(vmo, resId, iova)
        }
        if vmo != 0UL {
            if mapAddr != 0UL && byteLen > 0UL {
                let _ = SipAbi.VmoUnmap(0UL, vmo, mapAddr, 0UL, byteLen)
                BasaltVaAllocator.Release(mapAddr, byteLen)
            }
            let _ = SipAbi.CapRevoke(vmo, 1UL)
        }

        Active[slot] = 0U
        OwnerSession[slot] = -1
        VmoHandle[slot] = 0UL
        MappedVirt[slot] = 0UL
        ByteLength[slot] = 0UL
        Width[slot] = 0U
        Height[slot] = 0U
        StrideBytes[slot] = 0U
        ImageFormat[slot] = 0U
        IsWritable[slot] = 0U
        VirtioResId[slot] = 0U
        BoundIova[slot] = 0UL
        return SipServiceProtocol.RpcOk
    }

    /// Verifies that the VMO backing image <paramref name="slot"/> has not been revoked by its caller, unregistering it cleanly if dead.
    /// @param slot Zero-based registered image slot index (0..255).
    /// @returns True when the mapping is live and safe to dereference.
    public func IsImageLive(slot int32) bool {
        if slot < 0 || slot >= MaxImages || Active[slot] == 0U || VmoHandle[slot] == 0UL || MappedVirt[slot] == 0UL {
            return false
        }
        let prot = if IsWritable[slot] != 0U {
            SipAbi.ProtReadWrite
        } else {
            SipAbi.ProtRead
        }
        if SipAbi.VmoProtect(0UL, VmoHandle[slot], MappedVirt[slot], 0UL, 4096UL, prot) != 0L {
            let _ = UnregisterImage(-1, uint32(slot + 1))
            return false
        }
        return true
    }

    /// Releases every registered image owned by <paramref name="sessionIdx"/>, or all slots when <paramref name="sessionIdx"/> is negative.
    /// @param sessionIdx Target session index, or -1 for full shutdown.
    public func UnregisterAllForSession(sessionIdx int32) void {
        var i int32 = 0
        while i < MaxImages {
            if Active[i] != 0U {
                if sessionIdx < 0 || OwnerSession[i] == sessionIdx {
                    let _ = UnregisterImage(-1, uint32(i + 1))
                }
            }
            i = i + 1
        }
    }

    /// Parses and executes a validated Vulkan command stream inside <paramref name="cmdVaddr"/> for <paramref name="sessionIdx"/>.
    /// @param sessionIdx Calling client session index (0..14).
    /// @param cmdVaddr Mapped readable virtual base address of the command stream slice.
    /// @param cmdByteLen Exact byte length of the command stream slice.
    /// @param computeHash True to compute the full-target 64-bit FNV-1a digest after execution, or false to skip it.
    /// @param outCmdCount Receives the number of executed Vulkan command packets.
    /// @param outTargetHash Receives the 64-bit FNV-1a digest of the last rendered target image, or 0 if none or skipped.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func ExecuteCommandStream(
        sessionIdx int32,
        cmdVaddr uint64,
        cmdByteLen uint64,
        computeHash bool,
        out outCmdCount uint64,
        out outTargetHash uint64
    ) int32 {
        outCmdCount = 0UL
        outTargetHash = 0UL
        if cmdByteLen == 0UL || (cmdByteLen & 7UL) != 0UL {
            return SipServiceProtocol.RpcErrInvalid
        }

        var cursor uint64 = 0UL
        var executed uint64 = 0UL
        var activeSlot int32 = -1
        var lastRenderedSlot int32 = -1
        var scX0 uint32 = 0U
        var scY0 uint32 = 0U
        var scX1 uint32 = 0U
        var scY1 uint32 = 0U
        var scDepth int32 = 0

        while cursor < cmdByteLen {
            if (cmdByteLen - cursor) < 8UL {
                return SipServiceProtocol.RpcErrInvalid
            }
            let p = cmdVaddr + cursor
            let cmdType = SipAbi.ReadU32(p + 0x00UL)
            let pktLen = uint64(SipAbi.ReadU32(p + 0x04UL))
            if pktLen < 8UL || (pktLen & 7UL) != 0UL || pktLen > (cmdByteLen - cursor) {
                return SipServiceProtocol.RpcErrInvalid
            }

            if cmdType == VulkanCapsuleProtocol.VkCmdBeginRendering {
                if pktLen != 24UL || activeSlot >= 0 {
                    return SipServiceProtocol.RpcErrInvalid
                }
                let targetId = SipAbi.ReadU32(p + 0x08UL)
                let loadOp = SipAbi.ReadU32(p + 0x0CUL)
                let clearColor = SipAbi.ReadU32(p + 0x10UL)
                if targetId == 0U || targetId > uint32(MaxImages) {
                    return SipServiceProtocol.RpcErrInvalid
                }
                let slot = int32(targetId - 1U)
                if Active[slot] == 0U ||
                    OwnerSession[slot] != sessionIdx ||
                    IsWritable[slot] == 0U ||
                    ImageFormat[slot] != VulkanCapsuleProtocol.VkFormatB8G8R8A8Unorm ||
                    !IsImageLive(slot) {
                    return SipServiceProtocol.RpcErrDenied
                }
                activeSlot = slot
                lastRenderedSlot = slot
                scX0 = 0U
                scY0 = 0U
                scX1 = Width[slot]
                scY1 = Height[slot]
                scDepth = 0
                if loadOp == 1U {
                    FillRect(slot, 0U, 0U, Width[slot], Height[slot], clearColor, scX0, scY0, scX1, scY1)
                }
            } else if cmdType == VulkanCapsuleProtocol.VkCmdClearColorRect {
                if pktLen != 32UL || activeSlot < 0 {
                    return SipServiceProtocol.RpcErrInvalid
                }
                let rx = SipAbi.ReadU32(p + 0x08UL)
                let ry = SipAbi.ReadU32(p + 0x0CUL)
                let rw = SipAbi.ReadU32(p + 0x10UL)
                let rh = SipAbi.ReadU32(p + 0x14UL)
                let color = SipAbi.ReadU32(p + 0x18UL)
                FillRect(activeSlot, rx, ry, rw, rh, color, scX0, scY0, scX1, scY1)
            } else if cmdType == VulkanCapsuleProtocol.VkCmdDrawGradientTriangle {
                if pktLen != 48UL || activeSlot < 0 {
                    return SipServiceProtocol.RpcErrInvalid
                }
                let x0 = int32(SipAbi.ReadU32(p + 0x08UL))
                let y0 = int32(SipAbi.ReadU32(p + 0x0CUL))
                let c0 = SipAbi.ReadU32(p + 0x10UL)
                let x1 = int32(SipAbi.ReadU32(p + 0x14UL))
                let y1 = int32(SipAbi.ReadU32(p + 0x18UL))
                let c1 = SipAbi.ReadU32(p + 0x1CUL)
                let x2 = int32(SipAbi.ReadU32(p + 0x20UL))
                let y2 = int32(SipAbi.ReadU32(p + 0x24UL))
                let c2 = SipAbi.ReadU32(p + 0x28UL)
                RasterizeGradientTriangle(activeSlot, x0, y0, c0, x1, y1, c1, x2, y2, c2, scX0, scY0, scX1, scY1)
            } else if cmdType == VulkanCapsuleProtocol.VkCmdBlitImage {
                if pktLen != 40UL || activeSlot < 0 {
                    return SipServiceProtocol.RpcErrInvalid
                }
                let srcId = SipAbi.ReadU32(p + 0x08UL)
                let blendMode = SipAbi.ReadU32(p + 0x0CUL)
                let srcX = SipAbi.ReadU32(p + 0x10UL)
                let srcY = SipAbi.ReadU32(p + 0x14UL)
                let dstX = SipAbi.ReadU32(p + 0x18UL)
                let dstY = SipAbi.ReadU32(p + 0x1CUL)
                let bw = SipAbi.ReadU32(p + 0x20UL)
                let bh = SipAbi.ReadU32(p + 0x24UL)
                if srcId == 0U || srcId > uint32(MaxImages) {
                    return SipServiceProtocol.RpcErrInvalid
                }
                let srcSlot = int32(srcId - 1U)
                if Active[srcSlot] == 0U ||
                    OwnerSession[srcSlot] != sessionIdx ||
                    ImageFormat[srcSlot] != VulkanCapsuleProtocol.VkFormatB8G8R8A8Unorm ||
                    !IsImageLive(srcSlot) {
                    return SipServiceProtocol.RpcErrDenied
                }
                BlitImageRegion(srcSlot, activeSlot, blendMode, srcX, srcY, dstX, dstY, bw, bh, scX0, scY0, scX1, scY1)
            } else if cmdType == VulkanCapsuleProtocol.VkCmdComputeXorPattern {
                if pktLen != 32UL || activeSlot < 0 {
                    return SipServiceProtocol.RpcErrInvalid
                }
                let rx = SipAbi.ReadU32(p + 0x08UL)
                let ry = SipAbi.ReadU32(p + 0x0CUL)
                let rw = SipAbi.ReadU32(p + 0x10UL)
                let rh = SipAbi.ReadU32(p + 0x14UL)
                let seedMask = SipAbi.ReadU32(p + 0x18UL)
                ComputeXorTile(activeSlot, rx, ry, rw, rh, seedMask, scX0, scY0, scX1, scY1)
            } else if cmdType == VulkanCapsuleProtocol.VkCmdPipelineBarrier {
                if pktLen != 16UL {
                    return SipServiceProtocol.RpcErrInvalid
                }
                SipAbi.MemoryFence()
            } else if cmdType == VulkanCapsuleProtocol.VkCmdEndRendering {
                if pktLen != 16UL || activeSlot < 0 {
                    return SipServiceProtocol.RpcErrInvalid
                }
                SipAbi.MemoryFence()
                activeSlot = -1
                scDepth = 0
            } else if cmdType == VulkanCapsuleProtocol.VkCmdSetScissor {
                if pktLen != 24UL || activeSlot < 0 {
                    return SipServiceProtocol.RpcErrInvalid
                }
                let sx = SipAbi.ReadU32(p + 0x08UL)
                let sy = SipAbi.ReadU32(p + 0x0CUL)
                let sw = SipAbi.ReadU32(p + 0x10UL)
                let sh = SipAbi.ReadU32(p + 0x14UL)
                let imgW = Width[activeSlot]
                let imgH = Height[activeSlot]
                if sw == 0U || sh == 0U {
                    scX0 = 0U
                    scY0 = 0U
                    scX1 = imgW
                    scY1 = imgH
                } else {
                    scX0 = if sx > imgW {
                        imgW
                    } else {
                        sx
                    }
                    scY0 = if sy > imgH {
                        imgH
                    } else {
                        sy
                    }
                    let endX = uint64(scX0) + uint64(sw)
                    let endY = uint64(scY0) + uint64(sh)
                    scX1 = if endX > uint64(imgW) {
                        imgW
                    } else {
                        uint32(endX)
                    }
                    scY1 = if endY > uint64(imgH) {
                        imgH
                    } else {
                        uint32(endY)
                    }
                }
            } else if cmdType == VulkanCapsuleProtocol.VkCmdDrawRoundedRect {
                if pktLen != 48UL || activeSlot < 0 {
                    return SipServiceProtocol.RpcErrInvalid
                }
                VulkanUiPrimitives.DrawRoundedRect(
                    MappedVirt[activeSlot],
                    uint64(StrideBytes[activeSlot]),
                    scX0,
                    scY0,
                    scX1,
                    scY1,
                    int32(SipAbi.ReadU32(p + 0x08UL)),
                    int32(SipAbi.ReadU32(p + 0x0CUL)),
                    SipAbi.ReadU32(p + 0x10UL),
                    SipAbi.ReadU32(p + 0x14UL),
                    SipAbi.ReadU32(p + 0x18UL),
                    SipAbi.ReadU32(p + 0x1CUL),
                    SipAbi.ReadU32(p + 0x20UL),
                    SipAbi.ReadU32(p + 0x24UL),
                    SipAbi.ReadU32(p + 0x28UL)
                )
            } else if cmdType == VulkanCapsuleProtocol.VkCmdDrawBoxShadow {
                if pktLen != 48UL || activeSlot < 0 {
                    return SipServiceProtocol.RpcErrInvalid
                }
                let packedOff = SipAbi.ReadU32(p + 0x28UL)
                let offX = int32(int16(packedOff & 0xFFFFU))
                let offY = int32(int16(packedOff >> 16))
                VulkanUiPrimitives.DrawBoxShadow(
                    MappedVirt[activeSlot],
                    uint64(StrideBytes[activeSlot]),
                    scX0,
                    scY0,
                    scX1,
                    scY1,
                    int32(SipAbi.ReadU32(p + 0x08UL)),
                    int32(SipAbi.ReadU32(p + 0x0CUL)),
                    SipAbi.ReadU32(p + 0x10UL),
                    SipAbi.ReadU32(p + 0x14UL),
                    SipAbi.ReadU32(p + 0x18UL),
                    SipAbi.ReadU32(p + 0x1CUL),
                    int32(SipAbi.ReadU32(p + 0x20UL)),
                    SipAbi.ReadU32(p + 0x24UL),
                    offX,
                    offY
                )
            } else if cmdType == VulkanCapsuleProtocol.VkCmdDrawLinearGradientRect {
                if pktLen != 48UL || activeSlot < 0 {
                    return SipServiceProtocol.RpcErrInvalid
                }
                VulkanUiPrimitives.DrawLinearGradientRect(
                    MappedVirt[activeSlot],
                    uint64(StrideBytes[activeSlot]),
                    scX0,
                    scY0,
                    scX1,
                    scY1,
                    int32(SipAbi.ReadU32(p + 0x08UL)),
                    int32(SipAbi.ReadU32(p + 0x0CUL)),
                    SipAbi.ReadU32(p + 0x10UL),
                    SipAbi.ReadU32(p + 0x14UL),
                    SipAbi.ReadU32(p + 0x18UL),
                    SipAbi.ReadU32(p + 0x1CUL),
                    SipAbi.ReadU32(p + 0x20UL),
                    SipAbi.ReadU32(p + 0x24UL)
                )
            } else if cmdType == VulkanCapsuleProtocol.VkCmdBlitAlphaMask {
                if pktLen != 40UL || activeSlot < 0 {
                    return SipServiceProtocol.RpcErrInvalid
                }
                let srcId = SipAbi.ReadU32(p + 0x08UL)
                if srcId == 0U || srcId > uint32(MaxImages) {
                    return SipServiceProtocol.RpcErrInvalid
                }
                let srcSlot = int32(srcId - 1U)
                if Active[srcSlot] == 0U ||
                    OwnerSession[srcSlot] != sessionIdx ||
                    ImageFormat[srcSlot] != VulkanCapsuleProtocol.VkFormatR8Unorm ||
                    !IsImageLive(srcSlot) {
                    return SipServiceProtocol.RpcErrDenied
                }
                VulkanUiPrimitives.BlitAlphaMask(
                    MappedVirt[srcSlot],
                    Width[srcSlot],
                    Height[srcSlot],
                    uint64(StrideBytes[srcSlot]),
                    MappedVirt[activeSlot],
                    uint64(StrideBytes[activeSlot]),
                    scX0,
                    scY0,
                    scX1,
                    scY1,
                    SipAbi.ReadU32(p + 0x10UL),
                    SipAbi.ReadU32(p + 0x14UL),
                    int32(SipAbi.ReadU32(p + 0x18UL)),
                    int32(SipAbi.ReadU32(p + 0x1CUL)),
                    SipAbi.ReadU32(p + 0x20UL),
                    SipAbi.ReadU32(p + 0x24UL),
                    SipAbi.ReadU32(p + 0x0CUL)
                )
            } else if cmdType == VulkanCapsuleProtocol.VkCmdBlitImageScaled {
                if pktLen != 56UL || activeSlot < 0 {
                    return SipServiceProtocol.RpcErrInvalid
                }
                let srcId = SipAbi.ReadU32(p + 0x08UL)
                if srcId == 0U || srcId > uint32(MaxImages) {
                    return SipServiceProtocol.RpcErrInvalid
                }
                let srcSlot = int32(srcId - 1U)
                if Active[srcSlot] == 0U ||
                    OwnerSession[srcSlot] != sessionIdx ||
                    ImageFormat[srcSlot] != VulkanCapsuleProtocol.VkFormatB8G8R8A8Unorm ||
                    srcSlot == activeSlot ||
                    !IsImageLive(srcSlot) {
                    return SipServiceProtocol.RpcErrDenied
                }
                let modeWord = SipAbi.ReadU32(p + 0x0CUL)
                let blendMode = modeWord & 0xFFFFU
                let filterMode = modeWord >> 16
                VulkanUiPrimitives.BlitImageScaled(
                    MappedVirt[srcSlot],
                    Width[srcSlot],
                    Height[srcSlot],
                    uint64(StrideBytes[srcSlot]),
                    MappedVirt[activeSlot],
                    uint64(StrideBytes[activeSlot]),
                    scX0,
                    scY0,
                    scX1,
                    scY1,
                    blendMode,
                    filterMode,
                    SipAbi.ReadU32(p + 0x10UL),
                    SipAbi.ReadU32(p + 0x14UL),
                    SipAbi.ReadU32(p + 0x18UL),
                    SipAbi.ReadU32(p + 0x1CUL),
                    int32(SipAbi.ReadU32(p + 0x20UL)),
                    int32(SipAbi.ReadU32(p + 0x24UL)),
                    SipAbi.ReadU32(p + 0x28UL),
                    SipAbi.ReadU32(p + 0x2CUL),
                    SipAbi.ReadU32(p + 0x30UL)
                )
            } else if cmdType == VulkanCapsuleProtocol.VkCmdDrawLine {
                if pktLen != 40UL || activeSlot < 0 {
                    return SipServiceProtocol.RpcErrInvalid
                }
                VulkanUiPrimitives.DrawLine(
                    MappedVirt[activeSlot],
                    uint64(StrideBytes[activeSlot]),
                    scX0,
                    scY0,
                    scX1,
                    scY1,
                    int32(SipAbi.ReadU32(p + 0x08UL)),
                    int32(SipAbi.ReadU32(p + 0x0CUL)),
                    int32(SipAbi.ReadU32(p + 0x10UL)),
                    int32(SipAbi.ReadU32(p + 0x14UL)),
                    SipAbi.ReadU32(p + 0x18UL),
                    SipAbi.ReadU32(p + 0x1CUL)
                )
            } else if cmdType == VulkanCapsuleProtocol.VkCmdPushScissor {
                if pktLen != 24UL || activeSlot < 0 || scDepth >= MaxScissorStack {
                    return SipServiceProtocol.RpcErrInvalid
                }
                _scStackX0[scDepth] = scX0
                _scStackY0[scDepth] = scY0
                _scStackX1[scDepth] = scX1
                _scStackY1[scDepth] = scY1
                scDepth = scDepth + 1
                let sx = SipAbi.ReadU32(p + 0x08UL)
                let sy = SipAbi.ReadU32(p + 0x0CUL)
                let sw = SipAbi.ReadU32(p + 0x10UL)
                let sh = SipAbi.ReadU32(p + 0x14UL)
                let imgW = Width[activeSlot]
                let imgH = Height[activeSlot]
                let cx0 = if sx > imgW {
                    imgW
                } else {
                    sx
                }
                let cy0 = if sy > imgH {
                    imgH
                } else {
                    sy
                }
                let rawEndX = uint64(cx0) + uint64(sw)
                let rawEndY = uint64(cy0) + uint64(sh)
                let cx1 = if rawEndX > uint64(imgW) {
                    imgW
                } else {
                    uint32(rawEndX)
                }
                let cy1 = if rawEndY > uint64(imgH) {
                    imgH
                } else {
                    uint32(rawEndY)
                }
                if cx0 > scX0 {
                    scX0 = cx0
                }
                if cy0 > scY0 {
                    scY0 = cy0
                }
                if cx1 < scX1 {
                    scX1 = cx1
                }
                if cy1 < scY1 {
                    scY1 = cy1
                }
                if scX0 > scX1 {
                    scX1 = scX0
                }
                if scY0 > scY1 {
                    scY1 = scY0
                }
            } else if cmdType == VulkanCapsuleProtocol.VkCmdPopScissor {
                if pktLen != 16UL || activeSlot < 0 || scDepth <= 0 {
                    return SipServiceProtocol.RpcErrInvalid
                }
                scDepth = scDepth - 1
                scX0 = _scStackX0[scDepth]
                scY0 = _scStackY0[scDepth]
                scX1 = _scStackX1[scDepth]
                scY1 = _scStackY1[scDepth]
            } else {
                return SipServiceProtocol.RpcErrInvalid
            }

            executed = executed + 1UL
            cursor = cursor + pktLen
        }

        if activeSlot >= 0 {
            return SipServiceProtocol.RpcErrInvalid
        }

        outCmdCount = executed
        if computeHash && lastRenderedSlot >= 0 {
            let hashBytes = uint64(StrideBytes[lastRenderedSlot]) * uint64(Height[lastRenderedSlot])
            outTargetHash = VulkanCapsuleProtocol.ComputeFnv1a64Aligned8(MappedVirt[lastRenderedSlot], hashBytes)
        }
        return SipServiceProtocol.RpcOk
    }

    /// Fills a scissor-clipped axis-aligned rectangle in target image <paramref name="slot"/> with <paramref name="colorBgra"/> using 64-bit REP STOSQ stores.
    /// @param slot Zero-based registered target image slot.
    /// @param x Left X pixel coordinate.
    /// @param y Top Y pixel coordinate.
    /// @param w Rectangle width in pixels.
    /// @param h Rectangle height in pixels.
    /// @param colorBgra 32-bit B8G8R8A8 color value.
    /// @param scX0 Active scissor inclusive left X bound.
    /// @param scY0 Active scissor inclusive top Y bound.
    /// @param scX1 Active scissor exclusive right X bound.
    /// @param scY1 Active scissor exclusive bottom Y bound.
    private func FillRect(
        slot int32,
        x uint32,
        y uint32,
        w uint32,
        h uint32,
        colorBgra uint32,
        scX0 uint32,
        scY0 uint32,
        scX1 uint32,
        scY1 uint32
    ) void {
        let imgW = Width[slot]
        let imgH = Height[slot]
        if w == 0U || h == 0U || scX0 >= scX1 || scY0 >= scY1 {
            return
        }
        let startX = if x > scX0 {
            x
        } else {
            scX0
        }
        let startY = if y > scY0 {
            y
        } else {
            scY0
        }
        let rawEndX = uint64(x) + uint64(w)
        let rawEndY = uint64(y) + uint64(h)
        let endX = if rawEndX > uint64(scX1) {
            scX1
        } else {
            uint32(rawEndX)
        }
        let endY = if rawEndY > uint64(scY1) {
            scY1
        } else {
            uint32(rawEndY)
        }
        if startX >= endX || startY >= endY {
            return
        }
        let baseVirt = MappedVirt[slot]
        let stride = uint64(StrideBytes[slot])
        let fillW = uint64(endX - startX)
        if startX == 0U && endX == imgW && stride == (uint64(imgW) * 4UL) {
            SipAbi.FillU32(baseVirt + (uint64(startY) * stride), colorBgra, uint64(endY - startY) * fillW)
            return
        }
        let xOff = uint64(startX) * 4UL
        var py = startY
        while py < endY {
            SipAbi.FillU32(baseVirt + (uint64(py) * stride) + xOff, colorBgra, fillW)
            py = py + 1U
        }
    }

    /// Fills a scissor-clipped tile with a deterministic compute-style XOR pattern.
    /// @param slot Zero-based registered target image slot.
    /// @param x Region left X coordinate.
    /// @param y Region top Y coordinate.
    /// @param w Region width in pixels.
    /// @param h Region height in pixels.
    /// @param seedMask Deterministic 32-bit bias.
    /// @param scX0 Active scissor inclusive left X bound.
    /// @param scY0 Active scissor inclusive top Y bound.
    /// @param scX1 Active scissor exclusive right X bound.
    /// @param scY1 Active scissor exclusive bottom Y bound.
    private func ComputeXorTile(
        slot int32,
        x uint32,
        y uint32,
        w uint32,
        h uint32,
        seedMask uint32,
        scX0 uint32,
        scY0 uint32,
        scX1 uint32,
        scY1 uint32
    ) void {
        let imgW = Width[slot]
        let imgH = Height[slot]
        if x >= imgW || y >= imgH || w == 0U || h == 0U || scX0 >= scX1 || scY0 >= scY1 {
            return
        }
        let remW = uint64(imgW - x)
        let copyW = if uint64(w) > remW {
            uint32(remW)
        } else {
            w
        }
        let remH = uint64(imgH - y)
        let copyH = if uint64(h) > remH {
            uint32(remH)
        } else {
            h
        }
        let startX = if x > scX0 {
            x
        } else {
            scX0
        }
        let startY = if y > scY0 {
            y
        } else {
            scY0
        }
        let endX = if (x + copyW) < scX1 {
            x + copyW
        } else {
            scX1
        }
        let endY = if (y + copyH) < scY1 {
            y + copyH
        } else {
            scY1
        }
        if startX >= endX || startY >= endY {
            return
        }
        let baseVirt = MappedVirt[slot]
        let stride = uint64(StrideBytes[slot])
        var py = startY
        while py < endY {
            let dy = py - y
            let rowPtr = baseVirt + (uint64(py) * stride)
            var px = startX
            while px < endX {
                let dx = px - x
                let val = (((dx ^ dy) * 7U) + seedMask) & 0xFFU
                let r = val & 0x7FU
                let g = (val * 3U) & 0x7FU
                let b = (val * 5U) & 0xFFU
                let bgra = 0xFF000000U | (r << 16) | (g << 8) | b
                SipAbi.WriteU32(rowPtr + (uint64(px) * 4UL), bgra)
                px = px + 1U
            }
            py = py + 1U
        }
    }

    /// Rasterizes a scissor-clipped deterministic integer-barycentric gradient triangle into target image <paramref name="slot"/>.
    /// @param slot Zero-based registered target image slot.
    /// @param inX0 First vertex X coordinate.
    /// @param inY0 First vertex Y coordinate.
    /// @param inC0 First vertex B8G8R8A8 color.
    /// @param inX1 Second vertex X coordinate.
    /// @param inY1 Second vertex Y coordinate.
    /// @param inC1 Second vertex B8G8R8A8 color.
    /// @param inX2 Third vertex X coordinate.
    /// @param inY2 Third vertex Y coordinate.
    /// @param inC2 Third vertex B8G8R8A8 color.
    /// @param scX0 Active scissor inclusive left X bound.
    /// @param scY0 Active scissor inclusive top Y bound.
    /// @param scX1 Active scissor exclusive right X bound.
    /// @param scY1 Active scissor exclusive bottom Y bound.
    private func RasterizeGradientTriangle(
        slot int32,
        inX0 int32,
        inY0 int32,
        inC0 uint32,
        inX1 int32,
        inY1 int32,
        inC1 uint32,
        inX2 int32,
        inY2 int32,
        inC2 uint32,
        scX0 uint32,
        scY0 uint32,
        scX1 uint32,
        scY1 uint32
    ) void {
        if inX0 < -1000000 ||
            inX0 > 1000000 ||
            inY0 < -1000000 ||
            inY0 > 1000000 ||
            inX1 < -1000000 ||
            inX1 > 1000000 ||
            inY1 < -1000000 ||
            inY1 > 1000000 ||
            inX2 < -1000000 ||
            inX2 > 1000000 ||
            inY2 < -1000000 ||
            inY2 > 1000000 {
            return
        }
        let x0 = inX0
        let y0 = inY0
        let c0 = inC0
        var x1 = inX1
        var y1 = inY1
        var c1 = inC1
        var x2 = inX2
        var y2 = inY2
        var c2 = inC2

        let dx10 = int64(x1) - int64(x0)
        let dy20 = int64(y2) - int64(y0)
        let dy10 = int64(y1) - int64(y0)
        let dx20 = int64(x2) - int64(x0)
        var area = (dx10 * dy20) - (dy10 * dx20)
        if area == 0L {
            return
        }
        if area < 0L {
            let tx = x1
            let ty = y1
            let tc = c1
            x1 = x2
            y1 = y2
            c1 = c2
            x2 = tx
            y2 = ty
            c2 = tc
            area = -area
        }

        var minX = x0
        if x1 < minX {
            minX = x1
        }
        if x2 < minX {
            minX = x2
        }
        var maxX = x0
        if x1 > maxX {
            maxX = x1
        }
        if x2 > maxX {
            maxX = x2
        }
        var minY = y0
        if y1 < minY {
            minY = y1
        }
        if y2 < minY {
            minY = y2
        }
        var maxY = y0
        if y1 > maxY {
            maxY = y1
        }
        if y2 > maxY {
            maxY = y2
        }

        let limX = int32(scX1) - 1
        let limY = int32(scY1) - 1
        let clipMinX = int32(scX0)
        let clipMinY = int32(scY0)
        if minX < clipMinX {
            minX = clipMinX
        }
        if minY < clipMinY {
            minY = clipMinY
        }
        if maxX > limX {
            maxX = limX
        }
        if maxY > limY {
            maxY = limY
        }
        if minX > maxX || minY > maxY {
            return
        }

        let b0 = int64(c0 & 0xFFU)
        let g0 = int64((c0 >> 8) & 0xFFU)
        let r0 = int64((c0 >> 16) & 0xFFU)
        let a0 = int64((c0 >> 24) & 0xFFU)
        let b1 = int64(c1 & 0xFFU)
        let g1 = int64((c1 >> 8) & 0xFFU)
        let r1 = int64((c1 >> 16) & 0xFFU)
        let a1 = int64((c1 >> 24) & 0xFFU)
        let b2 = int64(c2 & 0xFFU)
        let g2 = int64((c2 >> 8) & 0xFFU)
        let r2 = int64((c2 >> 16) & 0xFFU)
        let a2 = int64((c2 >> 24) & 0xFFU)
        let allOpaque = a0 == 255L && a1 == 255L && a2 == 255L

        let e0x = int64(x2) - int64(x1)
        let e0y = int64(y2) - int64(y1)
        let e1x = int64(x0) - int64(x2)
        let e1y = int64(y0) - int64(y2)
        let e2x = int64(x1) - int64(x0)
        let e2y = int64(y1) - int64(y0)
        var downShift int32 = 0
        var scaledArea = area
        while scaledArea > 0x000000007FFFFFFFL {
            scaledArea = scaledArea >> 1
            downShift = downShift + 1
        }
        if scaledArea <= 0L {
            scaledArea = 1L
        }

        let baseVirt = MappedVirt[slot]
        let stride = uint64(StrideBytes[slot])
        var py = minY
        while py <= maxY {
            let rowPtr = baseVirt + (uint64(py) * stride)
            var px = minX
            while px <= maxX {
                let w0 = (e0x * (int64(py) - int64(y1))) - (e0y * (int64(px) - int64(x1)))
                let w1 = (e1x * (int64(py) - int64(y2))) - (e1y * (int64(px) - int64(x2)))
                let w2 = (e2x * (int64(py) - int64(y0))) - (e2y * (int64(px) - int64(x0)))
                if w0 >= 0L && w1 >= 0L && w2 >= 0L {
                    let sw0 = w0 >> downShift
                    let sw1 = w1 >> downShift
                    let sw2 = w2 >> downShift
                    let b = uint32(((sw0 * b0) + (sw1 * b1) + (sw2 * b2)) / scaledArea) & 0xFFU
                    let g = uint32(((sw0 * g0) + (sw1 * g1) + (sw2 * g2)) / scaledArea) & 0xFFU
                    let r = uint32(((sw0 * r0) + (sw1 * r1) + (sw2 * r2)) / scaledArea) & 0xFFU
                    let dstAddr = rowPtr + (uint64(px) * 4UL)
                    if allOpaque {
                        let pixel = 0xFF000000U | (r << 16) | (g << 8) | b
                        SipAbi.WriteU32(dstAddr, pixel)
                    } else {
                        let a = uint32(((sw0 * a0) + (sw1 * a1) + (sw2 * a2)) / scaledArea) & 0xFFU
                        if a > 0U {
                            VulkanUiPrimitives.BlendPixelSrcOver(dstAddr, (a << 24) | (r << 16) | (g << 8) | b, a)
                        }
                    }
                }
                px = px + 1
            }
            py = py + 1
        }
    }

    /// Blits a scissor-clipped rectangle from <paramref name="srcSlot"/> into <paramref name="dstSlot"/> using opaque, SrcOver, or premultiplied blending.
    /// @param srcSlot Zero-based source image slot.
    /// @param dstSlot Zero-based destination image slot.
    /// @param blendMode Zero for opaque row copy, 1 for straight SrcOver alpha blend, or 2 for premultiplied SrcOver.
    /// @param srcX Source region left X coordinate.
    /// @param srcY Source region top Y coordinate.
    /// @param dstX Destination region left X coordinate.
    /// @param dstY Destination region top Y coordinate.
    /// @param w Blit width in pixels.
    /// @param h Blit height in pixels.
    /// @param scX0 Active scissor inclusive left X bound.
    /// @param scY0 Active scissor inclusive top Y bound.
    /// @param scX1 Active scissor exclusive right X bound.
    /// @param scY1 Active scissor exclusive bottom Y bound.
    private func BlitImageRegion(
        srcSlot int32,
        dstSlot int32,
        blendMode uint32,
        srcX uint32,
        srcY uint32,
        dstX uint32,
        dstY uint32,
        w uint32,
        h uint32,
        scX0 uint32,
        scY0 uint32,
        scX1 uint32,
        scY1 uint32
    ) void {
        let sW = Width[srcSlot]
        let sH = Height[srcSlot]
        let dW = Width[dstSlot]
        let dH = Height[dstSlot]
        if srcX >= sW || srcY >= sH || dstX >= dW || dstY >= dH || w == 0U || h == 0U || scX0 >= scX1 || scY0 >= scY1 {
            return
        }

        var copyW = uint64(w)
        let remSrcW = uint64(sW - srcX)
        if copyW > remSrcW {
            copyW = remSrcW
        }
        let remDstW = uint64(dW - dstX)
        if copyW > remDstW {
            copyW = remDstW
        }

        var copyH = uint64(h)
        let remSrcH = uint64(sH - srcY)
        if copyH > remSrcH {
            copyH = remSrcH
        }
        let remDstH = uint64(dH - dstY)
        if copyH > remDstH {
            copyH = remDstH
        }

        let clipDstX0 = if dstX > scX0 {
            dstX
        } else {
            scX0
        }
        let clipDstY0 = if dstY > scY0 {
            dstY
        } else {
            scY0
        }
        let rawDstX1 = uint64(dstX) + copyW
        let rawDstY1 = uint64(dstY) + copyH
        let clipDstX1 = if rawDstX1 < uint64(scX1) {
            uint32(rawDstX1)
        } else {
            scX1
        }
        let clipDstY1 = if rawDstY1 < uint64(scY1) {
            uint32(rawDstY1)
        } else {
            scY1
        }
        if clipDstX0 >= clipDstX1 || clipDstY0 >= clipDstY1 {
            return
        }

        let adjSrcX = srcX + (clipDstX0 - dstX)
        let adjSrcY = srcY + (clipDstY0 - dstY)
        let copyW32 = clipDstX1 - clipDstX0
        let copyH32 = clipDstY1 - clipDstY0
        let srcBase = MappedVirt[srcSlot]
        let dstBase = MappedVirt[dstSlot]
        let srcStride = uint64(StrideBytes[srcSlot])
        let dstStride = uint64(StrideBytes[dstSlot])
        let rowBytes = uint64(copyW32) * 4UL
        let reverseRows = srcSlot == dstSlot && clipDstY0 > adjSrcY
        let reverseCols = srcSlot == dstSlot && clipDstY0 == adjSrcY && clipDstX0 > adjSrcX

        var step uint32 = 0U
        while step < copyH32 {
            let row = if reverseRows {
                (copyH32 - 1U) - step
            } else {
                step
            }
            let sRow = srcBase + (uint64(adjSrcY + row) * srcStride) + (uint64(adjSrcX) * 4UL)
            let dRow = dstBase + (uint64(clipDstY0 + row) * dstStride) + (uint64(clipDstX0) * 4UL)
            if blendMode == VulkanCapsuleProtocol.VkBlendOpaque && !reverseCols {
                SipAbi.MemCopy(dRow, sRow, rowBytes)
            } else if blendMode == VulkanCapsuleProtocol.VkBlendOpaque {
                var cStep uint32 = 0U
                while cStep < copyW32 {
                    let col = (copyW32 - 1U) - cStep
                    let px = SipAbi.ReadU32(sRow + (uint64(col) * 4UL))
                    SipAbi.WriteU32(dRow + (uint64(col) * 4UL), px)
                    cStep = cStep + 1U
                }
            } else if blendMode == VulkanCapsuleProtocol.VkBlendPremultiplied {
                var cStep uint32 = 0U
                while cStep < copyW32 {
                    let col = if reverseCols {
                        (copyW32 - 1U) - cStep
                    } else {
                        cStep
                    }
                    let sPx = SipAbi.ReadU32(sRow + (uint64(col) * 4UL))
                    VulkanUiPrimitives.BlendPixelPremultiplied(dRow + (uint64(col) * 4UL), sPx)
                    cStep = cStep + 1U
                }
            } else {
                var cStep uint32 = 0U
                while cStep < copyW32 {
                    let col = if reverseCols {
                        (copyW32 - 1U) - cStep
                    } else {
                        cStep
                    }
                    let sPx = SipAbi.ReadU32(sRow + (uint64(col) * 4UL))
                    let a = (sPx >> 24) & 0xFFU
                    if a > 0U {
                        VulkanUiPrimitives.BlendPixelSrcOver(dRow + (uint64(col) * 4UL), sPx, a)
                    }
                    cStep = cStep + 1U
                }
            }
            step = step + 1U
        }
    }
}
