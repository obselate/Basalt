package Basalt.Sip.GpuDriver

import Basalt.Sip.Common

/// Deterministic integer fixed-point 2D UI rasterizer implementing Goo-aligned rounded rectangles, exterior drop shadows, linear gradients, and R8 alpha mask blits.
public shared class VulkanUiPrimitives {
    /// Rasterizes a scissor-clipped anti-aliased SDF rounded rectangle with optional inner border and corner flags.
    /// @param dstBase Mapped writable virtual base address of the BGRA8888 target image.
    /// @param dstStride Target image row stride in bytes.
    /// @param scX0 Active scissor inclusive left X bound.
    /// @param scY0 Active scissor inclusive top Y bound.
    /// @param scX1 Active scissor exclusive right X bound.
    /// @param scY1 Active scissor exclusive bottom Y bound.
    /// @param rx Rectangle left X coordinate.
    /// @param ry Rectangle top Y coordinate.
    /// @param rw Rectangle width in pixels.
    /// @param rh Rectangle height in pixels.
    /// @param inRadiusPx Requested corner radius in pixels.
    /// @param inBorderPx Inner border stroke thickness in pixels (0 for fill only).
    /// @param fillBgra 32-bit B8G8R8A8 interior fill color.
    /// @param borderBgra 32-bit B8G8R8A8 border stroke color.
    /// @param cornerFlags Corner mask (0 = all corners, 1 = top corners only, 2 = bottom corners only).
    public func DrawRoundedRect(
        dstBase uint64,
        dstStride uint64,
        scX0 uint32,
        scY0 uint32,
        scX1 uint32,
        scY1 uint32,
        rx int32,
        ry int32,
        rw uint32,
        rh uint32,
        inRadiusPx uint32,
        inBorderPx uint32,
        fillBgra uint32,
        borderBgra uint32,
        cornerFlags uint32
    ) void {
        if rw == 0U || rh == 0U || scX0 >= scX1 || scY0 >= scY1 {
            return
        }
        let maxR = if rw < rh {
            rw / 2U
        } else {
            rh / 2U
        }
        let r = if inRadiusPx > maxR {
            maxR
        } else {
            inRadiusPx
        }
        let borderPx = if inBorderPx > maxR {
            maxR
        } else {
            inBorderPx
        }

        let x0i = if int64(rx) > int64(scX0) {
            int64(rx)
        } else {
            int64(scX0)
        }
        let y0i = if int64(ry) > int64(scY0) {
            int64(ry)
        } else {
            int64(scY0)
        }
        let rxEnd = int64(rx) + int64(rw)
        let ryEnd = int64(ry) + int64(rh)
        let x1i = if rxEnd < int64(scX1) {
            rxEnd
        } else {
            int64(scX1)
        }
        let y1i = if ryEnd < int64(scY1) {
            ryEnd
        } else {
            int64(scY1)
        }
        if x0i >= x1i || y0i >= y1i {
            return
        }

        let fillA = (fillBgra >> 24) & 0xFFU
        let borderA = (borderBgra >> 24) & 0xFFU
        if fillA == 0U && (borderPx == 0U || borderA == 0U) {
            return
        }

        let roundTop = cornerFlags == 0U || cornerFlags == 1U
        let roundBot = cornerFlags == 0U || cornerFlags == 2U
        let rTop = if roundTop {
            r
        } else {
            0U
        }
        let rBot = if roundBot {
            r
        } else {
            0U
        }
        let fastTop = int64(ry) +
            int64(
            if rTop > borderPx {
                rTop
            } else {
                borderPx
            }
        )
        let fastBot = ryEnd - int64(
            if rBot > borderPx {
                rBot
            } else {
                borderPx
            }
        )
        let innerX0 = if (int64(rx) + int64(borderPx)) > x0i {
            int64(rx) + int64(borderPx)
        } else {
            x0i
        }
        let innerX1 = if (rxEnd - int64(borderPx)) < x1i {
            rxEnd - int64(borderPx)
        } else {
            x1i
        }

        let halfW256 = int64(rw) * 128L
        let halfH256 = int64(rh) * 128L
        let border256 = int64(borderPx) * 256L

        var py = y0i
        while py < y1i {
            let rowPtr = dstBase + (uint64(py) * dstStride)
            if py >= fastTop && py < fastBot && fillA == 255U && innerX0 < innerX1 {
                if borderPx > 0U && borderA > 0U {
                    var lx = x0i
                    while lx < innerX0 {
                        BlendPixelSrcOver(rowPtr + (uint64(lx) * 4UL), borderBgra, borderA)
                        lx = lx + 1L
                    }
                }
                SipAbi.FillU32(rowPtr + (uint64(innerX0) * 4UL), fillBgra, uint64(innerX1 - innerX0))
                if borderPx > 0U && borderA > 0U {
                    var rxp = innerX1
                    while rxp < x1i {
                        BlendPixelSrcOver(rowPtr + (uint64(rxp) * 4UL), borderBgra, borderA)
                        rxp = rxp + 1L
                    }
                }
                py = py + 1L
                continue
            }

            let cy256 = ((py - int64(ry)) * 256L) + 128L - halfH256
            let activeR = if cy256 < 0L {
                rTop
            } else {
                rBot
            }
            let r256 = int64(activeR) * 256L
            let absY = if cy256 < 0L {
                -cy256
            } else {
                cy256
            }
            let qy = absY - halfH256 + r256

            var px = x0i
            while px < x1i {
                let cx256 = ((px - int64(rx)) * 256L) + 128L - halfW256
                let absX = if cx256 < 0L {
                    -cx256
                } else {
                    cx256
                }
                let qx = absX - halfW256 + r256
                let dist256 = EvalRoundedBoxSdf256(qx, qy, r256)
                let outerCov = SdfToCoverage255(dist256)
                if outerCov > 0U {
                    let dstAddr = rowPtr + (uint64(px) * 4UL)
                    if borderPx == 0U || borderA == 0U {
                        let effA = (fillA * outerCov) / 255U
                        if effA > 0U {
                            BlendPixelSrcOver(dstAddr, fillBgra, effA)
                        }
                    } else {
                        let innerCov = SdfToCoverage255(dist256 + border256)
                        if innerCov == 255U {
                            if fillA > 0U {
                                BlendPixelSrcOver(dstAddr, fillBgra, fillA)
                            }
                        } else if innerCov == 0U {
                            let effB = (borderA * outerCov) / 255U
                            if effB > 0U {
                                BlendPixelSrcOver(dstAddr, borderBgra, effB)
                            }
                        } else {
                            let fillPart = (fillA * innerCov) / 255U
                            if fillPart > 0U {
                                BlendPixelSrcOver(dstAddr, fillBgra, fillPart)
                            }
                            let ringCov = if outerCov > innerCov {
                                outerCov - innerCov
                            } else {
                                0U
                            }
                            let borderPart = (borderA * ringCov) / 255U
                            if borderPart > 0U {
                                BlendPixelSrcOver(dstAddr, borderBgra, borderPart)
                            }
                        }
                    }
                }
                px = px + 1L
            }
            py = py + 1L
        }
    }

    /// Rasterizes a scissor-clipped exterior-only rounded drop shadow with smooth quadratic falloff.
    /// @param dstBase Mapped writable virtual base address of the BGRA8888 target image.
    /// @param dstStride Target image row stride in bytes.
    /// @param scX0 Active scissor inclusive left X bound.
    /// @param scY0 Active scissor inclusive top Y bound.
    /// @param scX1 Active scissor exclusive right X bound.
    /// @param scY1 Active scissor exclusive bottom Y bound.
    /// @param bx Casting box left X coordinate.
    /// @param by Casting box top Y coordinate.
    /// @param bw Casting box width in pixels.
    /// @param bh Casting box height in pixels.
    /// @param radiusPx Casting box corner radius in pixels.
    /// @param blurPx Shadow blur radius in pixels.
    /// @param spreadPx Outward shadow spread in pixels.
    /// @param colorBgra 32-bit B8G8R8A8 shadow color including alpha.
    /// @param offsetX Horizontal shadow offset in pixels.
    /// @param offsetY Vertical shadow offset in pixels.
    public func DrawBoxShadow(
        dstBase uint64,
        dstStride uint64,
        scX0 uint32,
        scY0 uint32,
        scX1 uint32,
        scY1 uint32,
        bx int32,
        by int32,
        bw uint32,
        bh uint32,
        radiusPx uint32,
        blurPx uint32,
        spreadPx int32,
        colorBgra uint32,
        offsetX int32,
        offsetY int32
    ) void {
        let shadowA = (colorBgra >> 24) & 0xFFU
        if bw == 0U || bh == 0U || shadowA == 0U || scX0 >= scX1 || scY0 >= scY1 {
            return
        }
        let clampedBlur = if blurPx > 64U {
            64U
        } else {
            blurPx
        }
        let expand = int64(clampedBlur) +
            int64(
            if spreadPx > 0 {
                spreadPx
            } else {
                0
            }
        )
        let sx = int64(bx) + int64(offsetX) - int64(spreadPx)
        let sy = int64(by) + int64(offsetY) - int64(spreadPx)
        let sw = int64(bw) + (int64(spreadPx) * 2L)
        let sh = int64(bh) + (int64(spreadPx) * 2L)
        if sw <= 0L || sh <= 0L {
            return
        }

        let boundX0 = int64(bx) + int64(offsetX) - expand
        let boundY0 = int64(by) + int64(offsetY) - expand
        let boundX1 = int64(bx) + int64(offsetX) + int64(bw) + expand
        let boundY1 = int64(by) + int64(offsetY) + int64(bh) + expand

        let x0i = if boundX0 > int64(scX0) {
            boundX0
        } else {
            int64(scX0)
        }
        let y0i = if boundY0 > int64(scY0) {
            boundY0
        } else {
            int64(scY0)
        }
        let x1i = if boundX1 < int64(scX1) {
            boundX1
        } else {
            int64(scX1)
        }
        let y1i = if boundY1 < int64(scY1) {
            boundY1
        } else {
            int64(scY1)
        }
        if x0i >= x1i || y0i >= y1i {
            return
        }

        let maxR = if sw < sh {
            sw / 2L
        } else {
            sh / 2L
        }
        let rClamped = if int64(radiusPx) > maxR {
            maxR
        } else {
            int64(radiusPx)
        }
        let r256 = rClamped * 256L
        let halfW256 = sw * 128L
        let halfH256 = sh * 128L
        let blur256 = if clampedBlur > 0U {
            int64(clampedBlur) * 256L
        } else {
            256L
        }

        let skipX0 = int64(bx) + rClamped
        let skipX1 = int64(bx) + int64(bw) - rClamped
        let skipY0 = int64(by) + rClamped
        let skipY1 = int64(by) + int64(bh) - rClamped

        var py = y0i
        while py < y1i {
            let rowPtr = dstBase + (uint64(py) * dstStride)
            let cy256 = ((py - sy) * 256L) + 128L - halfH256
            let absY = if cy256 < 0L {
                -cy256
            } else {
                cy256
            }
            let qy = absY - halfH256 + r256
            let inSkipBandY = py >= skipY0 && py < skipY1 && skipX0 < skipX1

            var px = x0i
            while px < x1i {
                if inSkipBandY && px >= skipX0 && px < skipX1 {
                    px = skipX1
                    continue
                }
                let cx256 = ((px - sx) * 256L) + 128L - halfW256
                let absX = if cx256 < 0L {
                    -cx256
                } else {
                    cx256
                }
                let qx = absX - halfW256 + r256
                let dist256 = EvalRoundedBoxSdf256(qx, qy, r256)
                if dist256 < blur256 {
                    let cov = if dist256 <= 0L {
                        255U
                    } else {
                        let rem = blur256 - dist256
                        let t = uint64((rem * 255L) / blur256)
                        uint32((t * t) / 255UL)
                    }
                    let effA = (shadowA * cov) / 255U
                    if effA > 0U {
                        BlendPixelSrcOver(rowPtr + (uint64(px) * 4UL), colorBgra, effA)
                    }
                }
                px = px + 1L
            }
            py = py + 1L
        }
    }

    /// Rasterizes a scissor-clipped vertical or horizontal linear gradient rectangle with optional corner rounding and alpha blending.
    /// @param dstBase Mapped writable virtual base address of the BGRA8888 target image.
    /// @param dstStride Target image row stride in bytes.
    /// @param scX0 Active scissor inclusive left X bound.
    /// @param scY0 Active scissor inclusive top Y bound.
    /// @param scX1 Active scissor exclusive right X bound.
    /// @param scY1 Active scissor exclusive bottom Y bound.
    /// @param rx Rectangle left X coordinate.
    /// @param ry Rectangle top Y coordinate.
    /// @param rw Rectangle width in pixels.
    /// @param rh Rectangle height in pixels.
    /// @param startBgra Start edge B8G8R8A8 color.
    /// @param endBgra End edge B8G8R8A8 color.
    /// @param inRadiusPx Optional corner radius in pixels.
    /// @param flags Gradient orientation and blend flags (VkGradFlagHorizontal, VkGradFlagAlphaBlend, bits 8..9 corner mask).
    public func DrawLinearGradientRect(
        dstBase uint64,
        dstStride uint64,
        scX0 uint32,
        scY0 uint32,
        scX1 uint32,
        scY1 uint32,
        rx int32,
        ry int32,
        rw uint32,
        rh uint32,
        startBgra uint32,
        endBgra uint32,
        inRadiusPx uint32,
        flags uint32
    ) void {
        if rw == 0U || rh == 0U || scX0 >= scX1 || scY0 >= scY1 {
            return
        }
        let x0i = if int64(rx) > int64(scX0) {
            int64(rx)
        } else {
            int64(scX0)
        }
        let y0i = if int64(ry) > int64(scY0) {
            int64(ry)
        } else {
            int64(scY0)
        }
        let rxEnd = int64(rx) + int64(rw)
        let ryEnd = int64(ry) + int64(rh)
        let x1i = if rxEnd < int64(scX1) {
            rxEnd
        } else {
            int64(scX1)
        }
        let y1i = if ryEnd < int64(scY1) {
            ryEnd
        } else {
            int64(scY1)
        }
        if x0i >= x1i || y0i >= y1i {
            return
        }

        let horiz = (flags & VulkanCapsuleProtocol.VkGradFlagHorizontal) != 0U
        let alphaBlend = (flags & VulkanCapsuleProtocol.VkGradFlagAlphaBlend) != 0U
        let cornerMode = (flags >> 8) & 3U
        let maxR = if rw < rh {
            rw / 2U
        } else {
            rh / 2U
        }
        let r = if inRadiusPx > maxR {
            maxR
        } else {
            inRadiusPx
        }
        let rTop = if cornerMode == 0U || cornerMode == 1U {
            r
        } else {
            0U
        }
        let rBot = if cornerMode == 0U || cornerMode == 2U {
            r
        } else {
            0U
        }

        let b0 = int64(startBgra & 0xFFU)
        let g0 = int64((startBgra >> 8) & 0xFFU)
        let r0 = int64((startBgra >> 16) & 0xFFU)
        let a0 = int64((startBgra >> 24) & 0xFFU)
        let b1 = int64(endBgra & 0xFFU)
        let g1 = int64((endBgra >> 8) & 0xFFU)
        let r1 = int64((endBgra >> 16) & 0xFFU)
        let a1 = int64((endBgra >> 24) & 0xFFU)
        let denomX = if rw > 1U {
            int64(rw - 1U)
        } else {
            1L
        }
        let denomY = if rh > 1U {
            int64(rh - 1U)
        } else {
            1L
        }
        let halfW256 = int64(rw) * 128L
        let halfH256 = int64(rh) * 128L
        let fastTop = int64(ry) + int64(rTop)
        let fastBot = ryEnd - int64(rBot)

        var py = y0i
        while py < y1i {
            let rowPtr = dstBase + (uint64(py) * dstStride)
            if !horiz {
                let ty = py - int64(ry)
                let cb = uint32(b0 + (((b1 - b0) * ty) / denomY)) & 0xFFU
                let cg = uint32(g0 + (((g1 - g0) * ty) / denomY)) & 0xFFU
                let cr = uint32(r0 + (((r1 - r0) * ty) / denomY)) & 0xFFU
                let ca = uint32(a0 + (((a1 - a0) * ty) / denomY)) & 0xFFU
                let rowCol = (ca << 24) | (cr << 16) | (cg << 8) | cb
                if py >= fastTop && py < fastBot && (!alphaBlend || ca == 255U) {
                    SipAbi.FillU32(rowPtr + (uint64(x0i) * 4UL), 0xFF000000U | rowCol, uint64(x1i - x0i))
                    py = py + 1L
                    continue
                }
                let cy256 = (ty * 256L) + 128L - halfH256
                let activeR = if cy256 < 0L {
                    rTop
                } else {
                    rBot
                }
                let r256 = int64(activeR) * 256L
                let absY = if cy256 < 0L {
                    -cy256
                } else {
                    cy256
                }
                let qy = absY - halfH256 + r256
                var px = x0i
                while px < x1i {
                    let cov = if activeR == 0U {
                        255U
                    } else {
                        let cx256 = ((px - int64(rx)) * 256L) + 128L - halfW256
                        let absX = if cx256 < 0L {
                            -cx256
                        } else {
                            cx256
                        }
                        SdfToCoverage255(EvalRoundedBoxSdf256(absX - halfW256 + r256, qy, r256))
                    }
                    let effA = if alphaBlend {
                        (ca * cov) / 255U
                    } else {
                        cov
                    }
                    if effA > 0U {
                        BlendPixelSrcOver(rowPtr + (uint64(px) * 4UL), rowCol, effA)
                    }
                    px = px + 1L
                }
            } else {
                let ty = py - int64(ry)
                let cy256 = (ty * 256L) + 128L - halfH256
                let activeR = if cy256 < 0L {
                    rTop
                } else {
                    rBot
                }
                let r256 = int64(activeR) * 256L
                let absY = if cy256 < 0L {
                    -cy256
                } else {
                    cy256
                }
                let qy = absY - halfH256 + r256
                var px = x0i
                while px < x1i {
                    let tx = px - int64(rx)
                    let cb = uint32(b0 + (((b1 - b0) * tx) / denomX)) & 0xFFU
                    let cg = uint32(g0 + (((g1 - g0) * tx) / denomX)) & 0xFFU
                    let cr = uint32(r0 + (((r1 - r0) * tx) / denomX)) & 0xFFU
                    let ca = uint32(a0 + (((a1 - a0) * tx) / denomX)) & 0xFFU
                    let col = (ca << 24) | (cr << 16) | (cg << 8) | cb
                    let cov = if activeR == 0U {
                        255U
                    } else {
                        let cx256 = (tx * 256L) + 128L - halfW256
                        let absX = if cx256 < 0L {
                            -cx256
                        } else {
                            cx256
                        }
                        SdfToCoverage255(EvalRoundedBoxSdf256(absX - halfW256 + r256, qy, r256))
                    }
                    let effA = if alphaBlend {
                        (ca * cov) / 255U
                    } else {
                        cov
                    }
                    if effA > 0U {
                        BlendPixelSrcOver(rowPtr + (uint64(px) * 4UL), col, effA)
                    }
                    px = px + 1L
                }
            }
            py = py + 1L
        }
    }

    /// Blits a scissor-clipped R8_UNORM alpha coverage mask or glyph atlas tile into the BGRA8888 target with foreground tint.
    /// @param srcBase Mapped readable virtual base address of the R8_UNORM source mask image.
    /// @param srcW Source mask image width in pixels.
    /// @param srcH Source mask image height in pixels.
    /// @param srcStride Source mask image row stride in bytes.
    /// @param dstBase Mapped writable virtual base address of the BGRA8888 target image.
    /// @param dstStride Target image row stride in bytes.
    /// @param scX0 Active scissor inclusive left X bound.
    /// @param scY0 Active scissor inclusive top Y bound.
    /// @param scX1 Active scissor exclusive right X bound.
    /// @param scY1 Active scissor exclusive bottom Y bound.
    /// @param srcX Source left X coordinate.
    /// @param srcY Source top Y coordinate.
    /// @param dstX Destination left X coordinate.
    /// @param dstY Destination top Y coordinate.
    /// @param w Region width in pixels.
    /// @param h Region height in pixels.
    /// @param tintBgra 32-bit B8G8R8A8 tint color including alpha.
    public func BlitAlphaMask(
        srcBase uint64,
        srcW uint32,
        srcH uint32,
        srcStride uint64,
        dstBase uint64,
        dstStride uint64,
        scX0 uint32,
        scY0 uint32,
        scX1 uint32,
        scY1 uint32,
        srcX uint32,
        srcY uint32,
        dstX int32,
        dstY int32,
        w uint32,
        h uint32,
        tintBgra uint32
    ) void {
        let tintA = (tintBgra >> 24) & 0xFFU
        if tintA == 0U || w == 0U || h == 0U || srcX >= srcW || srcY >= srcH || scX0 >= scX1 || scY0 >= scY1 {
            return
        }
        var copyW = uint64(w)
        let remSrcW = uint64(srcW - srcX)
        if copyW > remSrcW {
            copyW = remSrcW
        }
        var copyH = uint64(h)
        let remSrcH = uint64(srcH - srcY)
        if copyH > remSrcH {
            copyH = remSrcH
        }

        let x0i = if int64(dstX) > int64(scX0) {
            int64(dstX)
        } else {
            int64(scX0)
        }
        let y0i = if int64(dstY) > int64(scY0) {
            int64(dstY)
        } else {
            int64(scY0)
        }
        let dxEnd = int64(dstX) + int64(copyW)
        let dyEnd = int64(dstY) + int64(copyH)
        let x1i = if dxEnd < int64(scX1) {
            dxEnd
        } else {
            int64(scX1)
        }
        let y1i = if dyEnd < int64(scY1) {
            dyEnd
        } else {
            int64(scY1)
        }
        if x0i >= x1i || y0i >= y1i {
            return
        }

        let startOffX = uint64(x0i - int64(dstX))
        let startOffY = uint64(y0i - int64(dstY))
        let visW = uint64(x1i - x0i)
        let visH = uint64(y1i - y0i)

        var row uint64 = 0UL
        while row < visH {
            let sRow = srcBase + ((uint64(srcY) + startOffY + row) * srcStride) + uint64(srcX) + startOffX
            let dRow = dstBase + ((uint64(y0i) + row) * dstStride) + (uint64(x0i) * 4UL)
            var col uint64 = 0UL
            while col < visW {
                let cov = uint32(SipAbi.ReadU8(sRow + col))
                if cov > 0U {
                    let effA = if tintA == 255U {
                        cov
                    } else {
                        (cov * tintA) / 255U
                    }
                    if effA > 0U {
                        BlendPixelSrcOver(dRow + (col * 4UL), tintBgra, effA)
                    }
                }
                col = col + 1UL
            }
            row = row + 1UL
        }
    }

    /// Evaluates the signed distance to a rounded box in 8-bit fixed-point (256 = 1 pixel).
    /// @param qx Horizontal distance from corner center in 1/256 px units.
    /// @param qy Vertical distance from corner center in 1/256 px units.
    /// @param r256 Corner radius in 1/256 px units.
    /// @returns Signed distance in 1/256 px units (negative inside, positive outside).
    private func EvalRoundedBoxSdf256(qx int64, qy int64, r256 int64) int64 {
        let ox = if qx > 0L {
            qx
        } else {
            0L
        }
        let oy = if qy > 0L {
            qy
        } else {
            0L
        }
        let outsideLen = if ox > 0L && oy > 0L {
            int64(Isqrt64((uint64(ox) * uint64(ox)) + (uint64(oy) * uint64(oy))))
        } else {
            ox + oy
        }
        let maxQ = if qx > qy {
            qx
        } else {
            qy
        }
        let insideDist = if maxQ < 0L {
            maxQ
        } else {
            0L
        }
        return (outsideLen + insideDist) - r256
    }

    /// Converts an 8-bit fixed-point signed distance into 0..255 anti-aliased edge coverage.
    /// @param dist256 Signed distance in 1/256 px units.
    /// @returns Coverage in the range 0..255.
    private func SdfToCoverage255(dist256 int64) uint32 {
        if dist256 <= -128L {
            return 255U
        }
        if dist256 >= 128L {
            return 0U
        }
        let cov = 128L - dist256
        return if cov >= 255L {
            255U
        } else {
            uint32(cov)
        }
    }

    /// Blends a single BGRA8888 source pixel over <paramref name="dstAddr"/> using straight-alpha SrcOver with effective alpha <paramref name="alpha"/>.
    /// @param dstAddr Writable destination pixel virtual address.
    /// @param srcBgra Packed 32-bit B8G8R8A8 source color.
    /// @param alpha Effective source alpha in the range 1..255.
    private func BlendPixelSrcOver(dstAddr uint64, srcBgra uint32, alpha uint32) void {
        if alpha >= 255U {
            SipAbi.WriteU32(dstAddr, 0xFF000000U | srcBgra)
            return
        }
        let dPx = SipAbi.ReadU32(dstAddr)
        let invA = 255U - alpha
        let ob = (((srcBgra & 0xFFU) * alpha) + ((dPx & 0xFFU) * invA)) / 255U
        let og = ((((srcBgra >> 8) & 0xFFU) * alpha) + (((dPx >> 8) & 0xFFU) * invA)) / 255U
        let orv = ((((srcBgra >> 16) & 0xFFU) * alpha) + (((dPx >> 16) & 0xFFU) * invA)) / 255U
        SipAbi.WriteU32(dstAddr, 0xFF000000U | (orv << 16) | (og << 8) | ob)
    }

    /// Computes the exact integer floor square root of an unsigned 64-bit integer.
    /// @param n Non-negative 64-bit integer input.
    /// @returns Floor of sqrt(n).
    private func Isqrt64(n uint64) uint64 {
        if n == 0UL {
            return 0UL
        }
        var x = n
        var y = (x + 1UL) >> 1
        while y < x {
            x = y
            y = (x + (n / x)) >> 1
        }
        return x
    }
}
