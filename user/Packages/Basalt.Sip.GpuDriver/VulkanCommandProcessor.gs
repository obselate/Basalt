package Basalt.Sip.GpuDriver

import Basalt.Sip.Common

/// Bounds-checked Ring-3 Vulkan command-buffer processor executing render passes, compute tiles, integer-barycentric triangles, and image blits.
public shared class VulkanCommandProcessor {
    /// Maximum number of concurrently registered image VMOs tracked by GPUDRV.EXE.
    public const MaxImages int32 = 64

    /// Virtual base address for mapped registered image VMOs (64 MB stride per slot).
    public const ImageMapBase uint64 = 0x0000008100000000UL

    /// Per-slot virtual address stride (64 MB) for mapped registered image VMOs supporting up to 4K scanout surfaces.
    public const ImageMapStride uint64 = 0x04000000UL

    /// Per-slot active flags (non-zero when image slot is registered).
    public var Active[]uint32 = [64]uint32{}

    /// Per-slot owning client session index (0..14).
    public var OwnerSession[]int32 = [64]int32{}

    /// Per-slot derived VMO capability handles.
    public var VmoHandle[]uint64 = [64]uint64{}

    /// Per-slot mapped Ring-3 virtual base addresses.
    public var MappedVirt[]uint64 = [64]uint64{}

    /// Per-slot page-aligned mapped byte lengths.
    public var ByteLength[]uint64 = [64]uint64{}

    /// Per-slot image widths in pixels.
    public var Width[]uint32 = [64]uint32{}

    /// Per-slot image heights in pixels.
    public var Height[]uint32 = [64]uint32{}

    /// Per-slot row strides in bytes.
    public var StrideBytes[]uint32 = [64]uint32{}

    /// Per-slot writable mapping flags (1 when mapped RW, 0 when mapped RO).
    public var IsWritable[]uint32 = [64]uint32{}

    /// Per-slot VirtIO GPU 2D resource identifiers.
    public var VirtioResId[]uint32 = [64]uint32{}

    /// Per-slot bound non-identity VT-d IOVAs.
    public var BoundIova[]uint64 = [64]uint64{}

    /// Registers a client-transferred image VMO grant, maps it locally, and attaches it to hardware VirtIO GPU VT-d DMA.
    /// @param sessionIdx Owning client session index (0..7).
    /// @param imgVmo Linearly received derived VMO grant handle.
    /// @param width Image width in pixels.
    /// @param height Image height in pixels.
    /// @param strideBytes Row stride in bytes.
    /// @param byteLen Page-aligned VMO byte length.
    /// @param outImageId Receives the one-based image identifier (1..16).
    /// @param outIova Receives the bound non-identity VT-d IOVA, or 0 in GOP fallback mode.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func RegisterImage(
        sessionIdx int32,
        imgVmo uint64,
        width uint32,
        height uint32,
        strideBytes uint32,
        byteLen uint64,
        out outImageId uint32,
        out outIova uint64
    ) int32 {
        outImageId = 0U
        outIova = 0UL
        if imgVmo == 0UL || width == 0U || height == 0U || width > 4096U || height > 4096U {
            return SipServiceProtocol.RpcErrInvalid
        }
        let minStride = uint64(width) * 4UL
        if (strideBytes & 3U) != 0U ||
            uint64(strideBytes) < minStride ||
            (byteLen & 4095UL) != 0UL ||
            byteLen > ImageMapStride {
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

        let mapAddr = ImageMapBase + (uint64(slot) * ImageMapStride)
        var mapped uint64 = 0UL
        var writable uint32 = 1U
        if SipAbi.VmoMap(0UL, imgVmo, mapAddr, 0UL, byteLen, SipAbi.ProtReadWrite, out mapped) != 0L {
            writable = 0U
            if SipAbi.VmoMap(0UL, imgVmo, mapAddr, 0UL, byteLen, SipAbi.ProtRead, out mapped) != 0L {
                return SipServiceProtocol.RpcErrDenied
            }
        }

        var resId uint32 = 0U
        var iova uint64 = 0UL
        if !VirtioGpuDevice.AttachImageResource(uint32(slot), imgVmo, byteLen, width, height, out resId, out iova) {
            let _ = SipAbi.VmoUnmap(0UL, imgVmo, mapAddr, 0UL, byteLen)
            return SipServiceProtocol.RpcErrIo
        }

        Active[slot] = 1U
        OwnerSession[slot] = sessionIdx
        VmoHandle[slot] = imgVmo
        MappedVirt[slot] = mapAddr
        ByteLength[slot] = byteLen
        Width[slot] = width
        Height[slot] = height
        StrideBytes[slot] = strideBytes
        IsWritable[slot] = writable
        VirtioResId[slot] = resId
        BoundIova[slot] = iova

        outImageId = uint32(slot + 1)
        outIova = iova
        return SipServiceProtocol.RpcOk
    }

    /// Detaches, unbinds, unmaps, and closes a registered image slot belonging to <paramref name="sessionIdx"/>.
    /// @param sessionIdx Calling client session index, or -1 to force teardown during shutdown.
    /// @param imageId One-based image identifier (1..16).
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

        VirtioGpuDevice.DetachImageResource(vmo, resId, iova)
        if vmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, vmo, mapAddr, 0UL, byteLen)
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
        IsWritable[slot] = 0U
        VirtioResId[slot] = 0U
        BoundIova[slot] = 0UL
        return SipServiceProtocol.RpcOk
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
                if Active[slot] == 0U || OwnerSession[slot] != sessionIdx || IsWritable[slot] == 0U {
                    return SipServiceProtocol.RpcErrDenied
                }
                activeSlot = slot
                lastRenderedSlot = slot
                if loadOp == 1U {
                    FillRect(slot, 0U, 0U, Width[slot], Height[slot], clearColor)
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
                FillRect(activeSlot, rx, ry, rw, rh, color)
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
                RasterizeGradientTriangle(activeSlot, x0, y0, c0, x1, y1, c1, x2, y2, c2)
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
                if Active[srcSlot] == 0U || OwnerSession[srcSlot] != sessionIdx {
                    return SipServiceProtocol.RpcErrDenied
                }
                BlitImageRegion(srcSlot, activeSlot, blendMode, srcX, srcY, dstX, dstY, bw, bh)
            } else if cmdType == VulkanCapsuleProtocol.VkCmdComputeXorPattern {
                if pktLen != 32UL || activeSlot < 0 {
                    return SipServiceProtocol.RpcErrInvalid
                }
                let rx = SipAbi.ReadU32(p + 0x08UL)
                let ry = SipAbi.ReadU32(p + 0x0CUL)
                let rw = SipAbi.ReadU32(p + 0x10UL)
                let rh = SipAbi.ReadU32(p + 0x14UL)
                let seedMask = SipAbi.ReadU32(p + 0x18UL)
                ComputeXorTile(activeSlot, rx, ry, rw, rh, seedMask)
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

    /// Fills a clipped axis-aligned rectangle in target image <paramref name="slot"/> with <paramref name="colorBgra"/> using 64-bit REP STOSQ stores.
    /// @param slot Zero-based registered target image slot.
    /// @param x Left X pixel coordinate.
    /// @param y Top Y pixel coordinate.
    /// @param w Rectangle width in pixels.
    /// @param h Rectangle height in pixels.
    /// @param colorBgra 32-bit B8G8R8A8 color value.
    private func FillRect(slot int32, x uint32, y uint32, w uint32, h uint32, colorBgra uint32) void {
        let imgW = Width[slot]
        let imgH = Height[slot]
        if x >= imgW || y >= imgH || w == 0U || h == 0U {
            return
        }
        var endX = x + w
        if endX > imgW || endX < x {
            endX = imgW
        }
        var endY = y + h
        if endY > imgH || endY < y {
            endY = imgH
        }
        let baseVirt = MappedVirt[slot]
        let stride = uint64(StrideBytes[slot])
        let fillW = uint64(endX - x)
        if x == 0U && endX == imgW && stride == (uint64(imgW) * 4UL) {
            SipAbi.FillU32(baseVirt + (uint64(y) * stride), colorBgra, uint64(endY - y) * fillW)
            return
        }
        let xOff = uint64(x) * 4UL
        var py = y
        while py < endY {
            SipAbi.FillU32(baseVirt + (uint64(py) * stride) + xOff, colorBgra, fillW)
            py = py + 1U
        }
    }

    /// Fills a clipped tile with a deterministic compute-style XOR pattern.
    /// @param slot Zero-based registered target image slot.
    /// @param x Region left X coordinate.
    /// @param y Region top Y coordinate.
    /// @param w Region width in pixels.
    /// @param h Region height in pixels.
    /// @param seedMask Deterministic 32-bit bias.
    private func ComputeXorTile(slot int32, x uint32, y uint32, w uint32, h uint32, seedMask uint32) void {
        let imgW = Width[slot]
        let imgH = Height[slot]
        if x >= imgW || y >= imgH || w == 0U || h == 0U {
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
        let baseVirt = MappedVirt[slot]
        let stride = uint64(StrideBytes[slot])
        var dy uint32 = 0U
        while dy < copyH {
            let rowPtr = baseVirt + (uint64(y + dy) * stride) + (uint64(x) * 4UL)
            var dx uint32 = 0U
            while dx < copyW {
                let val = (((dx ^ dy) * 7U) + seedMask) & 0xFFU
                let r = val & 0x7FU
                let g = (val * 3U) & 0x7FU
                let b = (val * 5U) & 0xFFU
                let bgra = 0xFF000000U | (r << 16) | (g << 8) | b
                SipAbi.WriteU32(rowPtr + (uint64(dx) * 4UL), bgra)
                dx = dx + 1U
            }
            dy = dy + 1U
        }
    }

    /// Rasterizes a deterministic integer-barycentric gradient triangle into target image <paramref name="slot"/>.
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
        inC2 uint32
    ) void {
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

        let limX = int32(Width[slot]) - 1
        let limY = int32(Height[slot]) - 1
        if minX < 0 {
            minX = 0
        }
        if minY < 0 {
            minY = 0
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
        let b1 = int64(c1 & 0xFFU)
        let g1 = int64((c1 >> 8) & 0xFFU)
        let r1 = int64((c1 >> 16) & 0xFFU)
        let b2 = int64(c2 & 0xFFU)
        let g2 = int64((c2 >> 8) & 0xFFU)
        let r2 = int64((c2 >> 16) & 0xFFU)

        let e0x = int64(x2) - int64(x1)
        let e0y = int64(y2) - int64(y1)
        let e1x = int64(x0) - int64(x2)
        let e1y = int64(y0) - int64(y2)
        let e2x = int64(x1) - int64(x0)
        let e2y = int64(y1) - int64(y0)
        let downShift = if area > 0x000000007FFFFFFFL {
            24
        } else {
            0
        }
        let scaledArea = if downShift > 0 {
            let sa = area >> downShift
            if sa > 0L {
                sa
            } else {
                1L
            }
        } else {
            area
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
                    let pixel = 0xFF000000U | (r << 16) | (g << 8) | b
                    SipAbi.WriteU32(rowPtr + (uint64(px) * 4UL), pixel)
                }
                px = px + 1
            }
            py = py + 1
        }
    }

    /// Blits a clipped rectangle from <paramref name="srcSlot"/> into <paramref name="dstSlot"/> using opaque copy or SrcOver alpha blending.
    /// @param srcSlot Zero-based source image slot.
    /// @param dstSlot Zero-based destination image slot.
    /// @param blendMode Zero for opaque row copy, or 1 for SrcOver alpha blend.
    /// @param srcX Source region left X coordinate.
    /// @param srcY Source region top Y coordinate.
    /// @param dstX Destination region left X coordinate.
    /// @param dstY Destination region top Y coordinate.
    /// @param w Blit width in pixels.
    /// @param h Blit height in pixels.
    private func BlitImageRegion(
        srcSlot int32,
        dstSlot int32,
        blendMode uint32,
        srcX uint32,
        srcY uint32,
        dstX uint32,
        dstY uint32,
        w uint32,
        h uint32
    ) void {
        let sW = Width[srcSlot]
        let sH = Height[srcSlot]
        let dW = Width[dstSlot]
        let dH = Height[dstSlot]
        if srcX >= sW || srcY >= sH || dstX >= dW || dstY >= dH || w == 0U || h == 0U {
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
        if copyW == 0UL || copyH == 0UL {
            return
        }

        let copyW32 = uint32(copyW)
        let copyH32 = uint32(copyH)
        let srcBase = MappedVirt[srcSlot]
        let dstBase = MappedVirt[dstSlot]
        let srcStride = uint64(StrideBytes[srcSlot])
        let dstStride = uint64(StrideBytes[dstSlot])
        let rowBytes = copyW * 4UL
        let reverseRows = srcSlot == dstSlot && dstY > srcY
        let reverseCols = srcSlot == dstSlot && dstY == srcY && dstX > srcX

        var step uint32 = 0U
        while step < copyH32 {
            let row = if reverseRows {
                (copyH32 - 1U) - step
            } else {
                step
            }
            let sRow = srcBase + (uint64(srcY + row) * srcStride) + (uint64(srcX) * 4UL)
            let dRow = dstBase + (uint64(dstY + row) * dstStride) + (uint64(dstX) * 4UL)
            if blendMode == 0U && !reverseCols {
                SipAbi.MemCopy(dRow, sRow, rowBytes)
            } else if blendMode == 0U {
                var cStep uint32 = 0U
                while cStep < copyW32 {
                    let col = (copyW32 - 1U) - cStep
                    let px = SipAbi.ReadU32(sRow + (uint64(col) * 4UL))
                    SipAbi.WriteU32(dRow + (uint64(col) * 4UL), px)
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
                    if a == 255U {
                        SipAbi.WriteU32(dRow + (uint64(col) * 4UL), sPx)
                    } else if a > 0U {
                        let dPx = SipAbi.ReadU32(dRow + (uint64(col) * 4UL))
                        let invA = 255U - a
                        let ob = (((sPx & 0xFFU) * a) + ((dPx & 0xFFU) * invA)) / 255U
                        let og = ((((sPx >> 8) & 0xFFU) * a) + (((dPx >> 8) & 0xFFU) * invA)) / 255U
                        let orv = ((((sPx >> 16) & 0xFFU) * a) + (((dPx >> 16) & 0xFFU) * invA)) / 255U
                        let blended = 0xFF000000U | (orv << 16) | (og << 8) | ob
                        SipAbi.WriteU32(dRow + (uint64(col) * 4UL), blended)
                    }
                    cStep = cStep + 1U
                }
            }
            step = step + 1U
        }
    }
}
